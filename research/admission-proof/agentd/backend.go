package agentd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"gharp.local/admissionproof/protocol"
)

// Settler is the one thing the agent cannot do itself: ask GitHub whether the
// runner registration is gone and can never appear. It has no default; the
// agent holds no GitHub credential. Without a Settler a cleanup that may have
// seen a registration token is never certified and the lease stays quarantined.
type Settler interface {
	RegistrationSettled(context.Context, protocol.Lease) (absent, noFuture bool, err error)
}

// Backend implements protocol.Agent on the Docker CLI. Wrap it in a
// protocol.DurableAgent: that supplies the journal, epoch ledger, lifetime lock
// and the one-active-lease rule. The backend repeats the epoch and
// one-at-a-time checks so that it is safe on its own.
type Backend struct {
	cfg     Config
	docker  dockerRunner
	settler Settler
	log     *slog.Logger

	mu      sync.Mutex
	epoch   uint64
	active  *run
	retired map[string]bool
}

// run is the in-memory view of the one active lease. It is lost on restart, and
// everything that depends on it then falls back to the conservative answer.
type run struct {
	plan                         plan
	lease                        protocol.Lease
	delivered, configured, begun bool
}

type plan struct {
	key                        protocol.Key
	name, cfgName              string
	repoURL, labels, runnerPin string
}

var _ protocol.Agent = (*Backend)(nil)

// NewBackend uses the Docker CLI named by the configuration.
func NewBackend(c Config, s Settler, log *slog.Logger) *Backend {
	return newBackend(c, newCLI(c.Docker), s, log)
}

func newBackend(c Config, d dockerRunner, s Settler, log *slog.Logger) *Backend {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Backend{cfg: c, docker: d, settler: s, log: log, retired: map[string]bool{}}
}

var (
	repoURL  = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$`)
	ident    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	idLine   = regexp.MustCompile(`^GHARP_RUNNER_ID=([1-9][0-9]{0,17})$`)
	cfgSufix = "-cfg"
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
	if q.RunnerName != q.ContainerName || !strings.HasPrefix(q.ContainerName, b.cfg.Namespace) || !objectName.MatchString(q.ContainerName) || len(q.ContainerName)+len(cfgSufix) > 128 {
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
	return plan{key: k, name: q.ContainerName, cfgName: q.ContainerName + cfgSufix, repoURL: q.RepoURL, labels: q.Labels}, nil
}

// create builds the exact argv for one container. There is no host network, no
// privilege, no capability, no device, no published port and no bind mount; the
// only mounts are the lease's own named volume and bounded tmpfs.
func (b *Backend) create(p plan, name, mode string, cfgPhase bool) []string {
	a := []string{"create", "--name", name, "--pull", "never", "--restart", "no",
		"--user", runnerUser, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true",
		"--cpus", runnerCPUs, "--memory", runnerMemory, "--memory-swap", runnerMemory, "--pids-limit", runnerPIDs,
		"--network", b.cfg.Docker.Network,
		"--label", "gharp.agent=1", "--label", "gharp.lease=" + p.key.LeaseID, "--label", "gharp.request=" + p.key.RequestID,
		"--mount", "type=volume,source=" + p.name + ",target=" + b.cfg.Runner.StateDir}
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
		a = append(a, "--log-driver", "local", "--log-opt", "max-size=10m", "--log-opt", "max-file=1")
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

func (b *Backend) listNames(ctx context.Context, args ...string) (map[string]bool, error) {
	out, err := b.docker.Run(ctx, nil, args...)
	if err != nil {
		return nil, protocol.ErrQuarantined
	}
	set := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		for _, n := range strings.Split(strings.TrimSpace(sc.Text()), ",") {
			if n = strings.TrimPrefix(strings.TrimSpace(n), "/"); n != "" {
				set[n] = true
			}
		}
	}
	return set, nil
}
func (b *Backend) containers(ctx context.Context) (map[string]bool, error) {
	return b.listNames(ctx, "ps", "--all", "--no-trunc", "--format", "{{.Names}}")
}
func (b *Backend) volumes(ctx context.Context) (map[string]bool, error) {
	return b.listNames(ctx, "volume", "ls", "--quiet")
}

type state struct {
	Status    string
	ExitCode  int
	StartedAt string
}

func (s state) neverStarted() bool {
	return s.Status == "created" && strings.HasPrefix(s.StartedAt, "0001-01-01")
}
func (b *Backend) inspect(ctx context.Context, name string) (state, error) {
	var s state
	out, err := b.docker.Run(ctx, nil, "container", "inspect", "--format", "{{json .State}}", name)
	if err != nil || json.Unmarshal(out, &s) != nil {
		return state{}, protocol.ErrQuarantined
	}
	return s, nil
}

// Fence records the owner epoch and inventories the daemon. Every container or
// volume that does not belong to the named lease is untracked work; an
// inventory that fails or names a stranger never certifies "no untracked work".
func (b *Backend) Fence(ctx context.Context, o protocol.Owner, l *protocol.Lease) (protocol.FenceProof, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if o.StoreID != b.cfg.BrokerStoreID || o.Epoch == 0 || o.Epoch < b.epoch {
		return protocol.FenceProof{}, protocol.ErrFenced
	}
	b.epoch = o.Epoch
	tracked := map[string]bool{}
	switch {
	case l != nil:
		if p, err := b.plan(*l); err == nil {
			tracked[p.name], tracked[p.cfgName] = true, true
		}
	case b.active != nil:
		tracked[b.active.plan.name], tracked[b.active.plan.cfgName] = true, true
	}
	cs, err := b.containers(ctx)
	if err != nil {
		return protocol.FenceProof{}, err
	}
	vs, err := b.volumes(ctx)
	if err != nil {
		return protocol.FenceProof{}, err
	}
	clean := true
	for n := range cs {
		clean = clean && tracked[n]
	}
	for n := range vs {
		clean = clean && tracked[n]
	}
	b.log.Info("fence", "epoch", o.Epoch, "untracked", !clean)
	return protocol.FenceProof{Owner: o, OldRequestsFenced: true, NoUntrackedWork: clean}, nil
}

// Configure registers the ephemeral runner in a configure-only container whose
// stdin carries the token. The token is copied once into a private buffer that
// is wiped on return; it is never an argument, an environment variable, a file
// or a log value. The container then exits and is removed; the registration
// lives only in the lease's volume.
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
	if b.retired[l.Key.RequestID] {
		return protocol.BootstrapProof{}, protocol.ErrReplay
	}
	if b.active != nil {
		return protocol.BootstrapProof{}, protocol.ErrBusy
	}
	token, err := io.ReadAll(io.LimitReader(input, 4097))
	defer wipe(token)
	if err != nil || len(token) == 0 || len(token) > 4096 || bytes.ContainsAny(token, "\x00\r\n") {
		return protocol.BootstrapProof{}, protocol.ErrQuarantined
	}
	line := append(append(make([]byte, 0, len(token)+1), token...), '\n')
	defer wipe(line)
	r := &run{plan: p, lease: l}
	b.active = r
	if _, err = b.docker.Run(ctx, nil, "volume", "create", "--label", "gharp.agent=1", "--label", "gharp.request="+p.key.RequestID, p.name); err != nil {
		return protocol.BootstrapProof{}, protocol.ErrQuarantined
	}
	if _, err = b.docker.Run(ctx, nil, b.create(p, p.cfgName, "configure", true)...); err != nil {
		return protocol.BootstrapProof{}, protocol.ErrQuarantined
	}
	// From here the token may be in the daemon and a registration may follow.
	r.delivered = true
	out, err := b.docker.Run(ctx, bytes.NewReader(line), "start", "--attach", "--interactive", p.cfgName)
	defer wipe(out)
	if err != nil {
		return protocol.BootstrapProof{}, protocol.ErrQuarantined
	}
	id, ok := runnerID(out)
	st, err := b.inspect(ctx, p.cfgName)
	if !ok || err != nil || st.Status != "exited" || st.ExitCode != 0 {
		return protocol.BootstrapProof{}, protocol.ErrQuarantined
	}
	if _, err = b.docker.Run(ctx, nil, "rm", "--volumes", p.cfgName); err != nil {
		return protocol.BootstrapProof{}, protocol.ErrQuarantined
	}
	r.configured = true
	b.log.Info("configured", "request", p.key.RequestID, "runner", id)
	return protocol.BootstrapProof{Key: l.Key, RunnerID: id, ProcessExited: true, InputClosed: true, TokenRemoved: true, ListenerNotStarted: true}, nil
}

// runnerID accepts exactly one GHARP_RUNNER_ID line and ignores all other
// output, which is never logged.
func runnerID(out []byte) (int64, bool) {
	var id int64
	n := 0
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if m := idLine.FindStringSubmatch(strings.TrimSpace(sc.Text())); m != nil {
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
	if r == nil || r.plan.key != k || !r.configured || r.begun {
		return protocol.ErrReplay
	}
	r.begun = true
	if _, err := b.docker.Run(ctx, nil, b.create(r.plan, r.plan.name, "listen", false)...); err != nil {
		return protocol.ErrQuarantined
	}
	if _, err := b.docker.Run(ctx, nil, "start", r.plan.name); err != nil {
		return protocol.ErrQuarantined
	}
	st, err := b.inspect(ctx, r.plan.name)
	if err != nil || (st.Status != "running" && st.Status != "exited") {
		return protocol.ErrQuarantined
	}
	b.log.Info("started", "request", k.RequestID)
	return nil
}

// Cleanup removes every container and volume of the lease, then proves absence
// by inventory. Each removal is retried safely: a missing object is success
// only if the inventory agrees, and any CLI error that leaves the object in
// place, or an inventory that cannot be read, keeps the lease.
func (b *Backend) Cleanup(ctx context.Context, o protocol.Owner, l protocol.Lease) (protocol.ExitProof, error) {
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
	before, err := b.containers(ctx)
	if err != nil {
		return protocol.ExitProof{}, err
	}
	// A configure container that never started cannot have delivered a token.
	never := b.active != nil && !b.active.delivered
	if !never && before[p.cfgName] && !before[p.name] {
		if st, e := b.inspect(ctx, p.cfgName); e == nil && st.neverStarted() {
			never = true
		}
	}
	for _, n := range []string{p.name, p.cfgName} {
		// Results are ignored on purpose: the inventory below is the verdict.
		_, _ = b.docker.Run(ctx, nil, "stop", "--time", "5", n)
		_, _ = b.docker.Run(ctx, nil, "rm", "--force", "--volumes", n)
	}
	_, _ = b.docker.Run(ctx, nil, "volume", "rm", "--force", p.name)
	cs, err := b.containers(ctx)
	if err != nil {
		return protocol.ExitProof{}, err
	}
	vs, err := b.volumes(ctx)
	if err != nil {
		return protocol.ExitProof{}, err
	}
	if cs[p.name] || cs[p.cfgName] || vs[p.name] {
		return protocol.ExitProof{}, protocol.ErrQuarantined
	}
	absent, noFuture := never, never
	if !never {
		if b.settler == nil {
			// The registration may exist or appear later. Only GitHub can say.
			b.log.Warn("registration not settled", "request", p.key.RequestID)
			return protocol.ExitProof{}, protocol.ErrQuarantined
		}
		var e error
		if absent, noFuture, e = b.settler.RegistrationSettled(ctx, l); e != nil || !absent || !noFuture {
			return protocol.ExitProof{}, protocol.ErrQuarantined
		}
	}
	b.retired[p.key.RequestID] = true
	b.active = nil
	b.log.Info("cleaned", "request", p.key.RequestID, "never_delivered", never)
	return protocol.ExitProof{Owner: o, LeaseID: p.key.LeaseID, RequestID: p.key.RequestID, StartsSettled: true, RuntimeExited: true, BootstrapExited: true, RegistrationAbsent: absent, NoFutureRegistration: noFuture}, nil
}
