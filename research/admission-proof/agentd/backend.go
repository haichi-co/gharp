package agentd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"gharp.local/admissionproof/protocol"
)

// Backend implements protocol.Agent on the Docker CLI. Wrap it in a
// protocol.DurableAgent: that supplies the journal, epoch ledger, lifetime lock
// and the one-active-lease rule. The backend repeats the epoch and
// one-at-a-time checks so that it is safe on its own.
//
// The backend never claims that a GitHub registration is absent or can never
// appear (RegistrationAbsent and NoFutureRegistration stay false): it has no
// GitHub credential, and that settlement belongs to the broker (#59). Cleanup
// reports only local facts about the dedicated daemon.
type Backend struct {
	cfg    Config
	docker dockerRunner
	log    *slog.Logger

	mu     sync.Mutex
	epoch  uint64
	active *run
	// retired maps each cleaned request to whether this process saw its effects
	// settle, so that a repeated Cleanup gives the same verdict.
	retired map[string]bool
}

// run is the in-memory view of the one active lease. It is lost on restart, and
// everything that depends on it then falls back to the conservative answer.
type run struct {
	plan              plan
	cfgID, runID      string
	configured, begun bool
	// uncertain: a mutating Docker call failed or was cut short, so the daemon
	// may still complete it later.
	uncertain bool
}

type plan struct {
	key           protocol.Key
	name, cfgName string
	repoURL       string
	labels        string
}

var (
	_ protocol.Agent  = (*Backend)(nil)
	_ protocol.Prober = (*Backend)(nil)
)

// NewBackend uses the Docker CLI named by the configuration.
func NewBackend(c Config, log *slog.Logger) *Backend {
	return newBackend(c, newCLI(c.Docker), log)
}

func newBackend(c Config, d dockerRunner, log *slog.Logger) *Backend {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Backend{cfg: c, docker: d, log: log, retired: map[string]bool{}}
}

const (
	ownerLabel = "gharp.owner"
	leaseLabel = "gharp.lease"
	ownerValue = "gharp-agent"
	cfgSuffix  = "-cfg"

	// Formats shared with the fake daemon in tests; real Docker is host-only.
	infoFormat      = `{{.ID}}|{{.DockerRootDir}}|{{json .SecurityOptions}}`
	networkFormat   = `{{.ID}}|{{.Driver}}`
	containerFormat = `{{.Id}}|{{.Name}}|{{index .Config.Labels "gharp.owner"}}|{{index .Config.Labels "gharp.lease"}}`
	volumeFormat    = `{{.Name}}|{{.Driver}}|{{json .Options}}|{{index .Labels "gharp.owner"}}|{{index .Labels "gharp.lease"}}`
	stateFormat     = `{{json .State}}`
	neverRanFormat  = `{"Id":{{json .Id}},"Restart":{{json .HostConfig.RestartPolicy.Name}},"State":{{json .State}}}`
)

var (
	repoURL  = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$`)
	ident    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	idLine   = regexp.MustCompile(`^GHARP_RUNNER_ID=([1-9][0-9]{0,17})$`)
	hexID    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	volName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	daemonID = regexp.MustCompile(`^[A-Za-z0-9:_-]{8,128}$`)
)

// plan validates every value that will reach argv before any effect.
func (b *Backend) plan(l protocol.Lease) (plan, error) {
	var p plan
	k := l.Key
	if l.Manifest == nil || k.StoreID != b.cfg.BrokerStoreID || !ident.MatchString(k.LeaseID) || !ident.MatchString(k.RequestID) || !ident.MatchString(k.StoreID) {
		return p, protocol.ErrQuarantined
	}
	m := l.Manifest
	q := m.Request
	m2 := repoURL.FindStringSubmatch(q.RepoURL)
	if m.Namespace != b.cfg.Namespace || q.Image != b.cfg.Image || l.Receipt.Image != b.cfg.Image || m2 == nil || m2[1] == "." || m2[1] == ".." || m2[2] == "." || m2[2] == ".." {
		return p, protocol.ErrQuarantined
	}
	if q.RunnerName != q.ContainerName || !strings.HasPrefix(q.ContainerName, b.cfg.Namespace) || !objectName.MatchString(q.ContainerName) || len(q.ContainerName)+len(cfgSuffix) > 128 {
		return p, protocol.ErrQuarantined
	}
	parts := strings.Split(q.Labels, ",")
	for _, x := range parts {
		if !labelFormat.MatchString(x) {
			return p, protocol.ErrQuarantined
		}
	}
	if got, err := protocol.LabelDigest(parts); err != nil || got != l.Receipt.LabelsDigest {
		return p, protocol.ErrQuarantined
	}
	want, err := protocol.LabelDigest(b.cfg.Labels)
	if err != nil || want != l.Receipt.LabelsDigest {
		return p, protocol.ErrQuarantined
	}
	return plan{key: k, name: q.ContainerName, cfgName: q.ContainerName + cfgSuffix, repoURL: q.RepoURL, labels: q.Labels}, nil
}

func ownership(p plan) []string {
	return []string{"--label", leaseLabel + "=" + p.key.LeaseID, "--label", ownerLabel + "=" + ownerValue}
}

// create builds the exact argv for one container. There is no host network, no
// privilege, no capability, no device, no published port and no bind mount; the
// only mounts are the lease's own named volume and bounded tmpfs.
func (b *Backend) create(p plan, name, mode string, cfgPhase bool) []string {
	a := []string{"create", "--name", name, "--pull", "never", "--restart", "no",
		"--user", runnerUser, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true",
		"--cpus", runnerCPUs, "--memory", runnerMemory, "--memory-swap", runnerMemory, "--pids-limit", runnerPIDs,
		"--network", b.cfg.Docker.Network}
	a = append(a, ownership(p)...)
	a = append(a, "--mount", "type=volume,source="+p.name+",target="+b.cfg.Runner.StateDir)
	for _, t := range b.cfg.Runner.Tmpfs {
		exec := "noexec"
		if t.Exec {
			exec = "exec"
		}
		a = append(a, "--tmpfs", t.Path+":rw,nosuid,nodev,"+exec+",size="+t.Size+",uid="+runnerUID+",gid="+runnerUID+",mode=0700")
	}
	if cfgPhase {
		// stdin carries the token; keep nothing the process prints.
		a = append(a, "--interactive", "--log-driver", "none")
	} else {
		a = append(a, "--log-driver", "local", "--log-opt", "max-size=10m", "--log-opt", "max-file=1", "--log-opt", "compress=false")
	}
	a = append(a, "--entrypoint", b.cfg.Runner.Entrypoint, b.cfg.Image, mode, "--state-dir", b.cfg.Runner.StateDir)
	if cfgPhase {
		a = append(a, "--url", p.repoURL, "--name", p.name, "--labels", p.labels)
	}
	return a
}

func (b *Backend) fenced(k protocol.Key) error {
	if b.epoch == 0 || k.StoreID != b.cfg.BrokerStoreID || k.Epoch != b.epoch {
		return protocol.ErrFenced
	}
	return nil
}

// Verify is run before any effect: the daemon must be the dedicated rootless
// one (data root, security options, remembered identity) and the dedicated
// network must exist with the expected driver. Anything unreadable refuses.
func (b *Backend) Verify(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.verify(ctx)
}

func (b *Backend) verify(ctx context.Context) error {
	out, err := b.docker.Run(ctx, nil, "info", "--format", infoFormat)
	if err != nil {
		return protocol.ErrQuarantined
	}
	f := strings.Split(strings.TrimSpace(string(out)), "|")
	var opts []string
	if len(f) != 3 || !daemonID.MatchString(f[0]) || f[1] != b.cfg.DataRoot || json.Unmarshal([]byte(f[2]), &opts) != nil || !slices.Contains(opts, "name=rootless") {
		return protocol.ErrQuarantined
	}
	out, err = b.docker.Run(ctx, nil, "network", "inspect", "--format", networkFormat, b.cfg.Docker.Network)
	n := strings.Split(strings.TrimSpace(string(out)), "|")
	if err != nil || len(n) != 2 || !hexID.MatchString(n[0]) || n[1] != "bridge" {
		return protocol.ErrQuarantined
	}
	if err = b.pin(".daemon", f[0]); err != nil {
		return err
	}
	return b.pin(".network", n[0])
}

// pin remembers an identity (the daemon's, the network's) beside the journal on
// first use and compares against it afterwards, so cleanup cannot silently
// address another daemon behind the same socket path, nor a network that was
// deleted and recreated under the same name.
func (b *Backend) pin(suffix, id string) error {
	path := b.cfg.Store.Path + suffix
	switch have, err := os.ReadFile(path); {
	case err == nil:
		if strings.TrimSpace(string(have)) != id {
			return protocol.ErrQuarantined
		}
		return nil
	case !os.IsNotExist(err):
		return protocol.ErrQuarantined
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return protocol.ErrQuarantined
	}
	_, err = f.WriteString(id + "\n")
	if cerr := f.Close(); err != nil || cerr != nil {
		_ = os.Remove(path)
		return protocol.ErrQuarantined
	}
	return nil
}

// object is one container or volume on the dedicated daemon. A volume that is
// not a plain local volume never carries an owner.
type object struct{ id, name, owner, lease string }

func (o object) ownedBy(lease string) bool {
	return o.owner == ownerValue && o.lease == lease && lease != ""
}

type inventory struct{ containers, volumes []object }

func (v inventory) all() []object { return append(slices.Clone(v.containers), v.volumes...) }

// onlyOwnedBy reports whether the daemon holds nothing but this lease's objects.
func (v inventory) onlyOwnedBy(lease string) bool {
	return !slices.ContainsFunc(v.all(), func(o object) bool { return !o.ownedBy(lease) })
}

// lines splits complete output; an empty output has no lines. A scanner
// failure (a line over its limit) is an error, never a shorter listing.
func lines(out []byte) ([]string, error) {
	var l []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if t := strings.TrimRight(sc.Text(), "\r"); t != "" {
			l = append(l, t)
		}
	}
	if sc.Err() != nil {
		return nil, protocol.ErrQuarantined
	}
	return l, nil
}

// oneToOne reports whether the inspected keys are exactly the listed ones,
// each once: a repeated row would hide a missing one behind a matching count.
func oneToOne(listed, got []string) bool {
	if len(listed) != len(got) {
		return false
	}
	for i, k := range got {
		if !slices.Contains(listed, k) || slices.Index(got, k) != i {
			return false
		}
	}
	return true
}

func (b *Backend) rows(ctx context.Context, want int, args ...string) ([][]string, error) {
	out, err := b.docker.Run(ctx, nil, args...)
	if err != nil {
		return nil, protocol.ErrQuarantined
	}
	ls, err := lines(out)
	if err != nil {
		return nil, err
	}
	var rows [][]string
	for _, l := range ls {
		f := strings.Split(l, "|")
		if len(f) != want {
			return nil, protocol.ErrQuarantined
		}
		rows = append(rows, f)
	}
	return rows, nil
}

func column(rows [][]string) []string {
	k := make([]string, len(rows))
	for i, r := range rows {
		k[i] = r[0]
	}
	return k
}

// inventory lists everything on the daemon, by ID, with its labels. Output
// that is truncated, malformed or inconsistent fails as a whole.
func (b *Backend) inventory(ctx context.Context) (inventory, error) {
	var v inventory
	out, err := b.docker.Run(ctx, nil, "ps", "--all", "--quiet", "--no-trunc")
	if err != nil {
		return v, protocol.ErrQuarantined
	}
	ids, err := lines(out)
	if err != nil {
		return v, err
	}
	for i, id := range ids {
		if !hexID.MatchString(id) || slices.Index(ids, id) != i {
			return v, protocol.ErrQuarantined
		}
	}
	if len(ids) > 0 {
		rows, err := b.rows(ctx, 4, append([]string{"container", "inspect", "--format", containerFormat}, ids...)...)
		if err != nil || !oneToOne(ids, column(rows)) {
			return v, protocol.ErrQuarantined
		}
		for _, r := range rows {
			v.containers = append(v.containers, object{r[0], strings.TrimPrefix(r[1], "/"), r[2], r[3]})
		}
	}
	out, err = b.docker.Run(ctx, nil, "volume", "ls", "--quiet")
	if err != nil {
		return v, protocol.ErrQuarantined
	}
	names, err := lines(out)
	if err != nil {
		return v, err
	}
	for i, n := range names {
		if !volName.MatchString(n) || slices.Index(names, n) != i {
			return v, protocol.ErrQuarantined
		}
	}
	if len(names) > 0 {
		rows, err := b.rows(ctx, 5, append([]string{"volume", "inspect", "--format", volumeFormat}, names...)...)
		if err != nil || !oneToOne(names, column(rows)) {
			return v, protocol.ErrQuarantined
		}
		for _, r := range rows {
			o := object{id: r[0], name: r[0], owner: r[3], lease: r[4]}
			if r[1] != "local" || (r[2] != "null" && r[2] != "{}") {
				o.owner = "" // a host-backed or plugin volume is never ours
			}
			v.volumes = append(v.volumes, o)
		}
	}
	return v, nil
}

// Fence records the owner epoch and inventories the daemon. Any object that is
// not provably this lease's own is untracked work, so `NoUntrackedWork` is
// false; an unreadable or inconsistent inventory is an error, never "empty".
func (b *Backend) Fence(ctx context.Context, o protocol.Owner, l *protocol.Lease) (protocol.FenceProof, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if o.StoreID != b.cfg.BrokerStoreID || o.Epoch == 0 || o.Epoch < b.epoch {
		return protocol.FenceProof{}, protocol.ErrFenced
	}
	b.epoch = o.Epoch
	lease := ""
	switch {
	case l != nil && ident.MatchString(l.Key.LeaseID):
		lease = l.Key.LeaseID
	case l == nil && b.active != nil:
		lease = b.active.plan.key.LeaseID
	}
	if err := b.verify(ctx); err != nil {
		return protocol.FenceProof{}, err
	}
	inv, err := b.inventory(ctx)
	if err != nil {
		return protocol.FenceProof{}, err
	}
	clean := inv.onlyOwnedBy(lease)
	b.log.Info("fence", "epoch", o.Epoch, "untracked", !clean)
	return protocol.FenceProof{Owner: o, OldRequestsFenced: true, NoUntrackedWork: clean}, nil
}

// effect runs one mutating call; a failure leaves the outcome uncertain.
func (b *Backend) effect(ctx context.Context, r *run, stdin io.Reader, args ...string) ([]byte, error) {
	out, err := b.docker.Run(ctx, stdin, args...)
	if err != nil {
		r.uncertain = true
		return nil, protocol.ErrQuarantined
	}
	return out, nil
}

// launch is effect for the calls that create or start the job's objects. A
// failure is uncertain unless the daemon itself answered with an error and
// proof then shows that nothing ran and nothing can still run.
func (b *Backend) launch(ctx context.Context, r *run, step string, proof func(context.Context) bool, stdin io.Reader, args ...string) ([]byte, error) {
	out, err := b.docker.Run(ctx, stdin, args...)
	if err == nil {
		return out, nil
	}
	if errors.Is(err, errDaemonAnswered) && proof(ctx) && ctx.Err() == nil {
		b.log.Warn("start refused by the daemon; nothing ran", "request", r.plan.key.RequestID, "step", step)
		return nil, protocol.ErrRefused
	}
	r.uncertain = true
	return nil, protocol.ErrQuarantined
}

// noContainer proves a refused creation: a complete inventory taken after the
// error holds no container and nothing that is not this lease's own.
func (b *Backend) noContainer(lease string) func(context.Context) bool {
	return func(ctx context.Context) bool {
		inv, err := b.inventory(ctx)
		return err == nil && len(inv.containers) == 0 && inv.onlyOwnedBy(lease)
	}
}

// neverRan proves a refused start: the container, addressed by ID, is still
// only created, has never had a process, and will not be restarted.
func (b *Backend) neverRan(id string) func(context.Context) bool {
	return func(ctx context.Context) bool {
		var c struct {
			ID      string `json:"Id"`
			Restart string
			State   struct {
				Status, StartedAt string
				Running           bool
				Pid               *int
			}
		}
		out, err := b.docker.Run(ctx, nil, "container", "inspect", "--format", neverRanFormat, id)
		if err != nil || json.Unmarshal(out, &c) != nil {
			return false
		}
		s := c.State
		return c.ID == id && c.Restart == "no" && s.Status == "created" && !s.Running && s.StartedAt == neverStarted && s.Pid != nil && *s.Pid == 0
	}
}

const neverStarted = "0001-01-01T00:00:00Z"

func (b *Backend) created(ctx context.Context, r *run, step string, args []string) (string, error) {
	out, err := b.launch(ctx, r, step, b.noContainer(r.plan.key.LeaseID), nil, args...)
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(out))
	if !hexID.MatchString(id) {
		r.uncertain = true
		return "", protocol.ErrQuarantined
	}
	return id, nil
}

// Configure registers the ephemeral runner in a configure-only container whose
// stdin carries the token. The token is copied once into a private buffer that
// is wiped on return; it is never an argument, an environment variable, a file
// or a log value. The container then exits and is removed; the registration
// lives only in the lease's volume. The daemon must be empty before the first
// creation, so no stranger's object can be reused or adopted.
func (b *Backend) Configure(ctx context.Context, l protocol.Lease, input io.Reader) (protocol.BootstrapProof, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, err := b.plan(l)
	if err != nil {
		return protocol.BootstrapProof{}, err
	}
	if err = b.fenced(l.Key); err != nil {
		return protocol.BootstrapProof{}, err
	}
	if _, done := b.retired[l.Key.RequestID]; done {
		return protocol.BootstrapProof{}, protocol.ErrReplay
	}
	if b.active != nil {
		return protocol.BootstrapProof{}, protocol.ErrBusy
	}
	// Up to the volume creation below every call only reads, and the checks
	// above exclude an earlier attempt, so a failure here is proof that nothing
	// of this lease exists or can still appear (#98). Cleanup must still show an
	// empty daemon before the slot is released.
	untouched := func(step string) (protocol.BootstrapProof, error) {
		b.log.Warn("configure failed; no docker change was made", "request", p.key.RequestID, "step", step)
		return protocol.BootstrapProof{}, protocol.ErrUntouched
	}
	token, err := io.ReadAll(io.LimitReader(input, 4097))
	defer wipe(token)
	if err != nil || len(token) == 0 || len(token) > 4096 || bytes.ContainsAny(token, "\x00\r\n") {
		return untouched("token")
	}
	line := append(append(make([]byte, 0, len(token)+1), token...), '\n')
	defer wipe(line)
	if err = b.verify(ctx); err != nil {
		return untouched("daemon check")
	}
	inv, err := b.inventory(ctx)
	if err != nil {
		return untouched("inventory")
	}
	if len(inv.all()) != 0 {
		return untouched("daemon not empty")
	}
	r := &run{plan: p}
	b.active = r
	if _, err = b.launch(ctx, r, "volume create", b.noContainer(p.key.LeaseID), nil, "volume", "create", "--driver", "local", "--label", leaseLabel+"="+p.key.LeaseID, "--label", ownerLabel+"="+ownerValue, p.name); err != nil {
		return protocol.BootstrapProof{}, err
	}
	// Docker returns an existing volume of that name without error: read it back.
	if inv, err = b.inventory(ctx); err != nil || len(inv.containers) != 0 || len(inv.volumes) != 1 || !inv.volumes[0].ownedBy(p.key.LeaseID) || inv.volumes[0].name != p.name {
		r.uncertain = true
		return protocol.BootstrapProof{}, protocol.ErrQuarantined
	}
	if r.cfgID, err = b.created(ctx, r, "create", b.create(p, p.cfgName, "configure", true)); err != nil {
		return protocol.BootstrapProof{}, err
	}
	out, err := b.launch(ctx, r, "start", b.neverRan(r.cfgID), bytes.NewReader(line), "start", "--attach", "--interactive", r.cfgID)
	defer wipe(out)
	if err != nil {
		return protocol.BootstrapProof{}, err
	}
	id, ok := runnerID(out)
	st, err := b.inspect(ctx, r.cfgID)
	if !ok || err != nil || st.Status != "exited" || st.ExitCode != 0 {
		return protocol.BootstrapProof{}, protocol.ErrQuarantined
	}
	if _, err = b.effect(ctx, r, nil, "rm", "--volumes", r.cfgID); err != nil {
		return protocol.BootstrapProof{}, err
	}
	r.configured = true
	b.log.Info("configured", "request", p.key.RequestID, "runner", id)
	return protocol.BootstrapProof{Key: l.Key, RunnerID: id, ProcessExited: true, InputClosed: true, TokenRemoved: true, ListenerNotStarted: true}, nil
}

type state struct {
	Status   string
	ExitCode int
}

func (b *Backend) inspect(ctx context.Context, id string) (state, error) {
	var s state
	out, err := b.docker.Run(ctx, nil, "container", "inspect", "--format", stateFormat, id)
	if err != nil || json.Unmarshal(out, &s) != nil {
		return state{}, protocol.ErrQuarantined
	}
	return s, nil
}

// runnerID accepts exactly one GHARP_RUNNER_ID line and ignores all other
// output, which is never logged. Truncated output never reaches here.
func runnerID(out []byte) (int64, bool) {
	var id int64
	n := 0
	ls, err := lines(out)
	if err != nil {
		return 0, false
	}
	for _, l := range ls {
		if m := idLine.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			id, _ = strconv.ParseInt(m[1], 10, 64)
			n++
		}
	}
	return id, n == 1 && id > 0
}

func wipe(b []byte) { clear(b) }

// Start creates and starts the listener container from the configured volume.
func (b *Backend) Start(ctx context.Context, k protocol.Key) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.fenced(k); err != nil {
		return err
	}
	r := b.active
	if r == nil || r.plan.key != k || !r.configured || r.begun || r.uncertain {
		return protocol.ErrReplay
	}
	if err := b.verify(ctx); err != nil {
		return err
	}
	inv, err := b.inventory(ctx)
	// Docker would silently recreate a missing volume as an empty one.
	if err != nil || len(inv.containers) != 0 || len(inv.volumes) != 1 || !inv.volumes[0].ownedBy(k.LeaseID) || inv.volumes[0].name != r.plan.name {
		return protocol.ErrQuarantined
	}
	r.begun = true
	if r.runID, err = b.created(ctx, r, "create", b.create(r.plan, r.plan.name, "listen", false)); err != nil {
		return err
	}
	if _, err = b.launch(ctx, r, "start", b.neverRan(r.runID), nil, "start", r.runID); err != nil {
		return err
	}
	st, err := b.inspect(ctx, r.runID)
	if err != nil || (st.Status != "running" && st.Status != "exited") {
		return protocol.ErrQuarantined
	}
	b.log.Info("started", "request", k.RequestID)
	return nil
}

// Running says whether this lease's listener container still runs. The durable
// agent calls it only for a lease whose Start it recorded as committed, so the
// in-memory run is restored after a restart, as settled: a later Cleanup that
// fails once can then still be retried to completion.
func (b *Backend) Running(ctx context.Context, o protocol.Owner, l protocol.Lease) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, err := b.plan(l)
	if err != nil {
		return false, err
	}
	if o.StoreID != b.cfg.BrokerStoreID || o.Epoch == 0 || o.Epoch != b.epoch || l.Key.Epoch > o.Epoch {
		return false, protocol.ErrFenced
	}
	if b.active != nil && b.active.plan.key != p.key {
		return false, protocol.ErrQuarantined
	}
	if _, done := b.retired[p.key.RequestID]; done {
		return false, nil
	}
	if b.active == nil {
		b.active = &run{plan: p, configured: true, begun: true}
	}
	if err = b.verify(ctx); err != nil {
		return false, err
	}
	inv, err := b.inventory(ctx)
	if err != nil {
		return false, err
	}
	mine := slices.DeleteFunc(slices.Clone(inv.containers), func(c object) bool { return !c.ownedBy(p.key.LeaseID) })
	if len(mine) == 0 {
		return false, nil
	}
	if len(mine) != 1 || mine[0].name != p.name {
		return false, protocol.ErrQuarantined
	}
	st, err := b.inspect(ctx, mine[0].id)
	if err != nil {
		return false, err
	}
	switch st.Status {
	case "exited", "dead", "created":
		return false, nil
	case "running":
		if !inv.onlyOwnedBy(p.key.LeaseID) || len(inv.volumes) != 1 || inv.volumes[0].name != p.name {
			return false, protocol.ErrQuarantined
		}
		b.active.runID = mine[0].id
		return true, nil
	}
	return false, protocol.ErrQuarantined
}

// Cleanup removes this lease's own containers and volumes, by ID and only when
// inspected as carrying this lease's labels, then requires a complete and empty
// inventory: a stranger, a leftover anonymous volume or another lease's object
// is never deleted and keeps the lease. It reports local facts only; the
// registration fields stay false (see Backend). A nil error always means a
// complete inventory showed the daemon empty, also for a lease this backend
// never saw.
func (b *Backend) Cleanup(ctx context.Context, o protocol.Owner, l protocol.Lease) (protocol.ExitProof, error) {
	return b.cleanup(ctx, o, l, false)
}

// CleanupAfterStart accepts the durable agent's committed record of a start or
// of a refused or untouched launch for this lease. Configure and Start return success only
// after their Docker mutations complete, ErrRefused only when the refused
// call can never take effect, and ErrUntouched only before any mutation. The daemon checks and exit checks are still required.
func (b *Backend) CleanupAfterStart(ctx context.Context, o protocol.Owner, l protocol.Lease) (protocol.ExitProof, error) {
	return b.cleanup(ctx, o, l, true)
}

func (b *Backend) cleanup(ctx context.Context, o protocol.Owner, l protocol.Lease, startRecorded bool) (protocol.ExitProof, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, err := b.plan(l)
	if err != nil {
		return protocol.ExitProof{}, err
	}
	if o.StoreID != b.cfg.BrokerStoreID || o.Epoch == 0 || o.Epoch != b.epoch || l.Key.Epoch > o.Epoch {
		return protocol.ExitProof{}, protocol.ErrFenced
	}
	if b.active != nil && b.active.plan.key != p.key {
		return protocol.ExitProof{}, protocol.ErrQuarantined
	}
	if err = b.verify(ctx); err != nil {
		return protocol.ExitProof{}, err
	}
	inv, err := b.inventory(ctx)
	if err != nil {
		return protocol.ExitProof{}, err
	}
	for _, c := range inv.containers {
		if c.ownedBy(p.key.LeaseID) {
			// Results are ignored on purpose: the inventory below is the verdict.
			_, _ = b.docker.Run(ctx, nil, "stop", "--time", "5", c.id)
			_, _ = b.docker.Run(ctx, nil, "rm", "--force", "--volumes", c.id)
		}
	}
	for _, v := range inv.volumes {
		if v.ownedBy(p.key.LeaseID) {
			_, _ = b.docker.Run(ctx, nil, "volume", "rm", "--force", v.name)
		}
	}
	if inv, err = b.inventory(ctx); err != nil {
		return protocol.ExitProof{}, err
	}
	if len(inv.all()) != 0 {
		return protocol.ExitProof{}, protocol.ErrQuarantined
	}
	settled, retired := b.retired[p.key.RequestID]
	if !retired {
		settled = startRecorded
		if b.active != nil {
			settled = !b.active.uncertain
		}
	}
	b.retired[p.key.RequestID] = settled
	b.active = nil
	b.log.Info("cleaned", "request", p.key.RequestID, "settled", settled)
	return protocol.ExitProof{Owner: o, LeaseID: p.key.LeaseID, RequestID: p.key.RequestID, StartsSettled: settled, RuntimeExited: settled, BootstrapExited: settled}, nil
}
