package protocol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const agentStoreID = "independent-agent"

type agentBackend struct {
	before                               func(string)
	configure                            func(context.Context, Lease, io.Reader) (BootstrapProof, error)
	start                                func(context.Context, Key) error
	cleanup                              func(context.Context, Owner, Lease) (ExitProof, error)
	fence                                func(context.Context, Owner, *Lease) (FenceProof, error)
	configures, starts, cleanups, fences atomic.Int64
}

func (b *agentBackend) check(method string) {
	if b.before != nil {
		b.before(method)
	}
}
func (b *agentBackend) Fence(ctx context.Context, o Owner, l *Lease) (FenceProof, error) {
	b.check("fence")
	b.fences.Add(1)
	if b.fence != nil {
		return b.fence(ctx, o, l)
	}
	return FenceProof{o, true, true}, nil
}
func (b *agentBackend) Configure(ctx context.Context, l Lease, r io.Reader) (BootstrapProof, error) {
	b.check("configure")
	b.configures.Add(1)
	if b.configure != nil {
		return b.configure(ctx, l, r)
	}
	if _, err := io.Copy(io.Discard, r); err != nil {
		return BootstrapProof{}, err
	}
	return BootstrapProof{l.Key, 1234, true, true, true, true}, nil
}
func (b *agentBackend) Start(ctx context.Context, k Key) error {
	b.check("start")
	b.starts.Add(1)
	if b.start != nil {
		return b.start(ctx, k)
	}
	return nil
}
func (b *agentBackend) Cleanup(ctx context.Context, o Owner, l Lease) (ExitProof, error) {
	b.check("cleanup")
	b.cleanups.Add(1)
	if b.cleanup != nil {
		return b.cleanup(ctx, o, l)
	}
	return certificate(o, l), nil
}
func agentPolicy() RuntimePolicy {
	l := transportLease()
	return RuntimePolicy{l.Key.StoreID, l.Manifest.Namespace, l.Receipt.Image, []string{"pilot", "linux", "self-hosted"}}
}

type agentFixture struct {
	t       *testing.T
	agent   *DurableAgent
	backend *agentBackend
	path    string
	now     time.Time
	lease   Lease
	owner   Owner
}

func newAgentFixture(t *testing.T) *agentFixture {
	t.Helper()
	f := &agentFixture{t: t, backend: &agentBackend{}, path: filepath.Join(t.TempDir(), "agent.db"), now: time.Now(), lease: transportLease()}
	f.lease.TokenExpiresUnix = f.now.Add(30 * time.Minute).Unix()
	f.owner = Owner{f.lease.Key.StoreID, 1}
	var err error
	f.agent, err = ProvisionAgent(context.Background(), f.path, agentStoreID, agentPolicy(), f.backend, func() time.Time { return f.now }, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.agent.Close() })
	f.backend.before = func(method string) {
		s, e := openStore(context.Background(), f.path, agentStoreID, 1)
		if e != nil {
			t.Fatal(e)
		}
		defer s.Close()
		e = s.change(context.Background(), nil, func(st *state) error {
			a := st.Agent
			if method == "fence" {
				if a.Ready || a.Epoch == 0 {
					t.Fatal("fence effect before durable intent")
				}
				return nil
			}
			expected := map[string]string{"configure": "configuring", "start": "starting", "cleanup": "cleaning"}[method]
			if got := a.Records[a.Active].Status; a.Active == "" || got != expected && !(method == "cleanup" && got == "unseen") {
				t.Fatal("effect before durable intent", method)
			}
			return nil
		})
		if e != nil {
			t.Fatal(e)
		}
	}
	return f
}
func (f *agentFixture) fence() {
	f.t.Helper()
	if _, e := f.agent.Fence(context.Background(), f.owner, nil); e != nil {
		f.t.Fatal(e)
	}
}
func (f *agentFixture) configure() {
	f.t.Helper()
	if _, e := f.agent.Configure(context.Background(), f.lease, strings.NewReader(tokenCanary)); e != nil {
		f.t.Fatal(e)
	}
}
func (f *agentFixture) snapshot() agentState {
	f.t.Helper()
	var out agentState
	if e := f.agent.change(context.Background(), func(a *agentState) error { out = *a; return nil }); e != nil {
		f.t.Fatal(e)
	}
	return out
}

func TestIndependentAgentLifecycleAndRetiredHistory(t *testing.T) {
	f := newAgentFixture(t)
	ctx := context.Background()
	f.fence()
	f.configure()
	if e := f.agent.Start(ctx, f.lease.Key); e != nil {
		t.Fatal(e)
	}
	p, e := f.agent.Cleanup(ctx, f.owner, f.lease)
	if e != nil || !p.NoFutureRegistration {
		t.Fatal(e)
	}
	st := f.snapshot()
	if st.Active != "" || st.Records[f.lease.Key.RequestID].Status != "retired" {
		t.Fatal("retirement not atomic")
	}
	input := &observedReader{}
	if _, e = f.agent.Configure(ctx, f.lease, input); e != ErrReplay || input.reads != 0 {
		t.Fatal("retired configure replayed")
	}
	if e = f.agent.Start(ctx, f.lease.Key); e != ErrReplay {
		t.Fatal("retired start replayed")
	}
	if _, e = f.agent.Cleanup(ctx, f.owner, f.lease); e != nil || f.backend.cleanups.Load() != 1 {
		t.Fatal("retired cleanup repeated effect")
	}
	next := Owner{f.owner.StoreID, 2}
	if _, e = f.agent.Fence(ctx, next, &f.lease); e != nil {
		t.Fatal("settled lease recovery failed", e)
	}
	p, e = f.agent.Cleanup(ctx, next, f.lease)
	if e != nil || p.Owner != next || f.backend.cleanups.Load() != 1 {
		t.Fatal("settled certificate not reusable for successor")
	}
	if e = f.agent.Start(ctx, f.lease.Key); e != ErrFenced {
		t.Fatal("stale start not fenced")
	}
	if e = f.agent.Close(); e != nil {
		t.Fatal(e)
	}
	files, e := os.ReadDir(filepath.Dir(f.path))
	if e != nil {
		t.Fatal(e)
	}
	for _, file := range files {
		if file.IsDir() {
			continue
		}
		raw, e := os.ReadFile(filepath.Join(filepath.Dir(f.path), file.Name()))
		if e != nil {
			t.Fatal(e)
		}
		if bytes.Contains(raw, []byte(tokenCanary)) {
			t.Fatal("token in agent durable storage")
		}
	}
}

func TestIndependentAgentRejectsPolicyAndIdentityBeforeEffects(t *testing.T) {
	for _, mode := range []string{"namespace", "image", "labels", "broker", "expired", "future-expiry"} {
		t.Run(mode, func(t *testing.T) {
			f := newAgentFixture(t)
			f.fence()
			l := f.lease
			m := *l.Manifest
			l.Manifest = &m
			switch mode {
			case "namespace":
				m.Namespace = "other-"
				m.Request.RunnerName = "other-4-1234abcd"
				m.Request.ContainerName = m.Request.RunnerName
			case "image":
				l.Receipt.Image = "other@sha256:" + strings.Repeat("d", 64)
				m.Request.Image = l.Receipt.Image
			case "labels":
				m.Request.Labels = "other"
				l.Receipt.LabelsDigest, _ = LabelDigest([]string{"other"})
			case "broker":
				l.Key.StoreID = "other-broker"
			case "expired":
				l.TokenExpiresUnix = f.now.Unix()
			case "future-expiry":
				l.TokenExpiresUnix = f.now.Add(2 * time.Hour).Unix()
			}
			input := &observedReader{}
			if _, e := f.agent.Configure(context.Background(), l, input); e == nil || input.reads != 0 || f.backend.configures.Load() != 0 || f.snapshot().Active != "" {
				t.Fatal("policy/identity denial caused effect")
			}
		})
	}
}
func TestIndependentAgentExclusiveOpenAndPinnedStore(t *testing.T) {
	f := newAgentFixture(t)
	ctx := context.Background()
	if _, e := OpenAgent(ctx, f.path, agentStoreID, agentPolicy(), &agentBackend{}, time.Now, time.Second); e != ErrBusy {
		t.Fatal("second service acquired ownership", e)
	}
	if e := f.agent.Close(); e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"missing", "wrong-id", "wrong-policy"} {
		t.Run(mode, func(t *testing.T) {
			path, id, policy := f.path, agentStoreID, agentPolicy()
			switch mode {
			case "missing":
				path = filepath.Join(t.TempDir(), "missing.db")
			case "wrong-id":
				id = "wrong"
			case "wrong-policy":
				policy.Namespace = "other-"
			}
			if _, e := OpenAgent(ctx, path, id, policy, &agentBackend{}, time.Now, time.Second); e != ErrStore {
				t.Fatal("invalid open accepted", e)
			}
		})
	}
	reopened, e := OpenAgent(ctx, f.path, agentStoreID, agentPolicy(), &agentBackend{}, time.Now, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
}
func TestIndependentAgentCorruptionAndNoImplicitAttach(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"corrupt", "plain-store"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.db")
			if mode == "corrupt" {
				if e := os.WriteFile(path, []byte("not sqlite"), 0600); e != nil {
					t.Fatal(e)
				}
			} else {
				s, e := Provision(ctx, path, agentStoreID)
				if e != nil {
					t.Fatal(e)
				}
				_ = s.Close()
			}
			if _, e := OpenAgent(ctx, path, agentStoreID, agentPolicy(), &agentBackend{}, time.Now, time.Second); e != ErrStore {
				t.Fatal("bad store attached", e)
			}
		})
	}
}
func TestIndependentAgentFenceFailureStillAdvancesEpoch(t *testing.T) {
	f := newAgentFixture(t)
	f.fence()
	f.configure()
	ctx := context.Background()
	bad := f.lease
	m := *bad.Manifest
	bad.Manifest = &m
	m.Request.Image = "bad:latest"
	next := Owner{f.owner.StoreID, 2}
	if _, e := f.agent.Fence(ctx, next, &bad); e == nil {
		t.Fatal("bad fence metadata accepted")
	}
	st := f.snapshot()
	if st.Epoch != 2 || st.Ready {
		t.Fatal("failed fence left old owner enabled")
	}
	if e := f.agent.Start(ctx, f.lease.Key); e != ErrFenced || f.backend.starts.Load() != 0 {
		t.Fatal("old start escaped failed fence")
	}
}
func TestIndependentAgentUntrackedWorkCannotBeHidden(t *testing.T) {
	f := newAgentFixture(t)
	f.fence()
	f.configure()
	p, e := f.agent.Fence(context.Background(), Owner{f.owner.StoreID, 2}, nil)
	if e != nil || p.NoUntrackedWork {
		t.Fatal("broker omission hid active key")
	}
	l := f.lease
	l.Key.Epoch = 2
	l.Key.RequestID = "new-request"
	l.Key.LeaseID = "new-lease"
	l.Receipt.JobID = 5
	m := *l.Manifest
	l.Manifest = &m
	m.Request.RunnerName = "fixture-5-1234abcd"
	m.Request.ContainerName = m.Request.RunnerName
	if _, e = f.agent.Configure(context.Background(), l, &observedReader{}); e != ErrQuarantined || f.backend.configures.Load() != 1 {
		t.Fatal("untracked work allowed start")
	}
}
func TestIndependentAgentUnknownEffectOutcomesNeverRelease(t *testing.T) {
	for _, mode := range []string{"configure", "start", "cleanup"} {
		t.Run(mode, func(t *testing.T) {
			f := newAgentFixture(t)
			f.fence()
			ctx := context.Background()
			switch mode {
			case "configure":
				f.backend.configure = func(context.Context, Lease, io.Reader) (BootstrapProof, error) {
					return BootstrapProof{}, errors.New(tokenCanary)
				}
				if _, e := f.agent.Configure(ctx, f.lease, strings.NewReader(tokenCanary)); e != ErrQuarantined {
					t.Fatal(e)
				}
			case "start":
				f.configure()
				f.backend.start = func(context.Context, Key) error { return errors.New(tokenCanary) }
				if e := f.agent.Start(ctx, f.lease.Key); e != ErrQuarantined {
					t.Fatal(e)
				}
			case "cleanup":
				f.configure()
				f.backend.cleanup = func(context.Context, Owner, Lease) (ExitProof, error) { return ExitProof{}, errors.New(tokenCanary) }
				if _, e := f.agent.Cleanup(ctx, f.owner, f.lease); e != ErrQuarantined {
					t.Fatal(e)
				}
			}
			st := f.snapshot()
			if st.Active == "" || st.Records[st.Active].Status != "unknown" {
				t.Fatal("uncertain effect not retained")
			}
			if e := f.agent.Start(ctx, f.lease.Key); e != ErrReplay {
				t.Fatal("unknown start retried")
			}
		})
	}
}
func TestIndependentAgentRejectsIncompleteExitProof(t *testing.T) {
	for _, field := range []string{"owner", "lease", "request", "starts", "runtime", "bootstrap"} {
		t.Run(field, func(t *testing.T) {
			f := newAgentFixture(t)
			f.fence()
			f.configure()
			f.backend.cleanup = func(_ context.Context, o Owner, l Lease) (ExitProof, error) {
				p := certificate(o, l)
				switch field {
				case "owner":
					p.Owner.Epoch++
				case "lease":
					p.LeaseID = "other"
				case "request":
					p.RequestID = "other"
				case "starts":
					p.StartsSettled = false
				case "runtime":
					p.RuntimeExited = false
				case "bootstrap":
					p.BootstrapExited = false
				}
				p.RegistrationAbsent, p.NoFutureRegistration = false, false
				return p, nil
			}
			if _, e := f.agent.Cleanup(context.Background(), f.owner, f.lease); e != ErrQuarantined || f.snapshot().Active == "" {
				t.Fatal("incomplete proof released key")
			}
		})
	}
}
func TestIndependentAgentCloseAndFenceJoinInFlightEffect(t *testing.T) {
	f := newAgentFixture(t)
	f.fence()
	entered, release := make(chan struct{}), make(chan struct{})
	f.backend.configure = func(ctx context.Context, l Lease, r io.Reader) (BootstrapProof, error) {
		close(entered)
		<-release
		_, _ = io.Copy(io.Discard, r)
		return BootstrapProof{l.Key, 1234, true, true, true, true}, nil
	}
	result := make(chan error, 1)
	go func() {
		_, e := f.agent.Configure(context.Background(), f.lease, strings.NewReader(tokenCanary))
		result <- e
	}()
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, e := f.agent.Fence(ctx, Owner{f.owner.StoreID, 2}, &f.lease); e == nil || f.backend.fences.Load() != 1 {
		t.Fatal("fence overtook configure")
	}
	closing := make(chan error, 1)
	started := make(chan struct{})
	go func() { close(started); closing <- f.agent.Close() }()
	<-started
	select {
	case <-closing:
		t.Fatal("close overtook active effect")
	case <-time.After(30 * time.Millisecond):
	}
	if _, e := OpenAgent(context.Background(), f.path, agentStoreID, agentPolicy(), &agentBackend{}, time.Now, time.Second); e != ErrBusy {
		t.Fatal("close released ownership before joining effect")
	}
	close(release)
	if e := <-result; e != nil {
		t.Fatal(e)
	}
	if e := <-closing; e != nil {
		t.Fatal(e)
	}
	reopened, e := OpenAgent(context.Background(), f.path, agentStoreID, agentPolicy(), &agentBackend{}, time.Now, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	if e = reopened.Start(context.Background(), f.lease.Key); e != ErrFenced {
		t.Fatal("reopen resumed old work")
	}
}

func TestAgentProcessHelper(t *testing.T) {
	mode := os.Getenv("GHARP_AGENT_PROCESS_HELPER")
	if mode == "" {
		return
	}
	backend := &agentBackend{}
	backend.before = func(method string) {
		if method == mode {
			fmt.Println("ready")
			for {
				time.Sleep(time.Second)
			}
		}
	}
	a, e := OpenAgent(context.Background(), os.Getenv("GHARP_AGENT_PROCESS_PATH"), agentStoreID, agentPolicy(), backend, time.Now, 10*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	l := transportLease()
	l.TokenExpiresUnix = time.Now().Add(30 * time.Minute).Unix()
	o := Owner{l.Key.StoreID, 1}
	if _, e = a.Fence(context.Background(), o, nil); e != nil {
		t.Fatal(e)
	}
	if _, e = a.Configure(context.Background(), l, strings.NewReader(tokenCanary)); e != nil {
		t.Fatal(e)
	}
	if mode == "start" {
		if e = a.Start(context.Background(), l.Key); e != nil {
			t.Fatal(e)
		}
	}
	if mode == "cleanup" || mode == "retired" {
		if _, e = a.Cleanup(context.Background(), o, l); e != nil {
			t.Fatal(e)
		}
	}
	if mode == "retired" {
		fmt.Println("ready")
		for {
			time.Sleep(time.Second)
		}
	}
	t.Fatal("helper failed to block at intent")
}
func TestIndependentAgentKilledIntentIsNotReplayed(t *testing.T) {
	for _, mode := range []string{"fence", "configure", "start", "cleanup", "retired"} {
		t.Run(mode, func(t *testing.T) {
			f := newAgentFixture(t)
			if e := f.agent.Close(); e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAgentProcessHelper$", "-test.timeout=30s")
			cmd.Env = append(childEnv(), "GHARP_AGENT_PROCESS_HELPER="+mode, "GHARP_AGENT_PROCESS_PATH="+f.path, "GORACE=atexit_sleep_ms=0")
			stderr := &bytes.Buffer{}
			cmd.Stderr = stderr
			stdout, e := cmd.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			defer func() {
				if cmd.ProcessState == nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()
			line, e := bufio.NewReader(stdout).ReadString('\n')
			if e != nil || strings.TrimSpace(line) != "ready" {
				t.Fatalf("helper readiness: %v %q %s", e, line, stderr.String())
			}
			if _, e = OpenAgent(ctx, f.path, agentStoreID, agentPolicy(), &agentBackend{}, time.Now, time.Second); e != ErrBusy {
				t.Fatal("child ownership not exclusive")
			}
			if e = cmd.Process.Kill(); e != nil {
				t.Fatal(e)
			}
			if e = cmd.Wait(); e == nil {
				t.Fatal("helper not killed")
			}
			backend := &agentBackend{}
			a, e := OpenAgent(ctx, f.path, agentStoreID, agentPolicy(), backend, time.Now, time.Second)
			if e != nil {
				t.Fatal(e)
			}
			defer a.Close()
			var st agentState
			if e = a.change(ctx, func(s *agentState) error { st = *s; return nil }); e != nil {
				t.Fatal(e)
			}
			if st.Epoch != 1 || st.Ready {
				t.Fatal("intent epoch lost or resumed")
			}
			var lease *Lease
			if st.Active != "" {
				r := st.Records[st.Active]
				if r.Status != "unknown" {
					t.Fatal("old intent not quarantined")
				}
				lease = &r.Lease
			}
			if _, e = a.Fence(ctx, Owner{f.owner.StoreID, 2}, lease); e != nil {
				t.Fatal(e)
			}
			if backend.configures.Load() != 0 || backend.starts.Load() != 0 {
				t.Fatal("recovery replayed external start")
			}
			if lease != nil {
				if _, e = a.Cleanup(ctx, Owner{f.owner.StoreID, 2}, *lease); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "retired" {
				if len(st.Records) != 1 {
					t.Fatal("retired history lost")
				}
				r := st.Records[f.lease.Key.RequestID]
				if r.Status != "retired" {
					t.Fatal("retirement not persisted")
				}
				if _, e = a.Cleanup(ctx, Owner{f.owner.StoreID, 2}, r.Lease); e != nil || backend.cleanups.Load() != 0 {
					t.Fatal("settled cleanup effect repeated after crash")
				}
				replay := r.Lease
				replay.Key.Epoch = 2
				replay.Key.RequestID = "reused-job"
				replay.Key.LeaseID = "reused-job"
				if _, e = a.Configure(ctx, replay, &observedReader{}); e != ErrReplay {
					t.Fatal("retired job history not enforced after crash")
				}
			}
		})
	}
}
func TestIndependentAgentSupervisorTLSIntegration(t *testing.T) {
	f := newGatewayFixture(t)
	ctx := context.Background()
	backend := &agentBackend{}
	policy := RuntimePolicy{f.owner.StoreID, f.cfg.Namespace, f.cfg.Image, f.cfg.Labels}
	a, e := ProvisionAgent(ctx, filepath.Join(t.TempDir(), "agent.db"), agentStoreID, policy, backend, func() time.Time { return f.now }, 5*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	remote, _, _, _, _ := transportFixture(t, a)
	issuer := issuerFunc(func(context.Context, Receipt) (Secret, error) {
		return Secret{[]byte(tokenCanary), f.now.Add(time.Hour)}, nil
	})
	gate, sup, owner, e := RecoverGateway(ctx, f.store, f.cfg, f.authority, fixtureTiming, issuer, remote, func() time.Time { return f.now }, 5*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	adapter, e := NewCommandAdapter(sup, f.cfg.Namespace)
	if e != nil {
		t.Fatal(e)
	}
	q := transportLease().Manifest.Request
	q.RepoURL = "https://github.com/" + f.id.FullName
	if f.send(gate, f.body, "workflow_job", "integrated", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if e := adapter.Launch(r.Context(), owner, q, "integrated", "integrated"); e != nil {
			t.Fatal(e)
		}
		w.WriteHeader(202)
	})) != 202 {
		t.Fatal("integrated admission failed")
	}
	if e = sup.Drain(ctx, owner); e != nil {
		t.Fatal(e)
	}
	if backend.configures.Load() != 1 || backend.starts.Load() != 1 || backend.cleanups.Load() != 1 {
		t.Fatal("integrated effects not exact")
	}
	if e = a.change(ctx, func(st *agentState) error {
		if st.Active != "" || st.Records["integrated"].Status != "retired" {
			t.Fatal("agent retirement missing")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if l, e := f.store.Current(ctx); e != nil || l != nil {
		t.Fatal("broker lease not retired")
	}
}

func TestIndependentAgentBackendPanicKeepsIntentAndRedacts(t *testing.T) {
	f := newAgentFixture(t)
	f.fence()
	f.backend.configure = func(context.Context, Lease, io.Reader) (BootstrapProof, error) { panic(tokenCanary) }
	remote, _, _, _, _ := transportFixture(t, f.agent)
	body, _ := json.Marshal(agentRequest{Version: 2, Method: "configure", Lease: &f.lease, Token: []byte(tokenCanary)})
	response, err := remote.client.Post(remote.endpoint, "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal("panic escaped HTTP containment", err)
	}
	defer response.Body.Close()
	out, _ := io.ReadAll(response.Body)
	if response.StatusCode != 503 || strings.TrimSpace(string(out)) != "quarantined" || bytes.Contains(out, []byte(tokenCanary)) {
		t.Fatal("panic did not become fixed redacted denial")
	}
	st := f.snapshot()
	if st.Active == "" || st.Records[st.Active].Status != "configuring" {
		t.Fatal("panic lost prior durable intent")
	}
	if err := f.agent.Start(context.Background(), f.lease.Key); err != ErrReplay {
		t.Fatal("panic permitted later start")
	}
}

func TestIndependentAgentConflictingBindingAndSecondSlotRejected(t *testing.T) {
	f := newAgentFixture(t)
	f.fence()
	f.configure()
	ctx := context.Background()
	conflict := f.lease
	m := *conflict.Manifest
	conflict.Manifest = &m
	m.Request.RunnerName = "fixture-4-deadbeef"
	m.Request.ContainerName = m.Request.RunnerName
	if _, err := f.agent.Configure(ctx, conflict, &observedReader{}); err != ErrReplay {
		t.Fatal("same key accepted conflicting manifest")
	}
	other := f.lease
	n := *other.Manifest
	other.Manifest = &n
	other.Key.RequestID = "second-request"
	other.Key.LeaseID = "second-lease"
	other.Receipt.JobID = 5
	n.Request.RunnerName = "fixture-5-1234abcd"
	n.Request.ContainerName = n.Request.RunnerName
	if _, err := f.agent.Configure(ctx, other, &observedReader{}); err != ErrBusy {
		t.Fatal("second active key accepted")
	}
	other.Key.LeaseID = f.lease.Key.LeaseID
	if _, err := f.agent.Configure(ctx, other, &observedReader{}); err != ErrReplay {
		t.Fatal("lease identity reused")
	}
	if f.backend.configures.Load() != 1 {
		t.Fatal("rejected configure invoked backend")
	}
}

func (f *agentFixture) second() Lease {
	l := f.lease
	m := *l.Manifest
	l.Manifest = &m
	l.Key.RequestID = "second-request"
	l.Key.LeaseID = "second-lease"
	l.Receipt.JobID = 5
	m.Request.RunnerName = "fixture-5-1234abcd"
	m.Request.ContainerName = m.Request.RunnerName
	return l
}

// cleanLocally leaves the fixture's lease in the cleaned state.
func (f *agentFixture) cleanLocally() ExitProof {
	f.t.Helper()
	f.fence()
	f.configure()
	f.backend.cleanup = func(_ context.Context, o Owner, l Lease) (ExitProof, error) {
		return ExitProof{o, l.Key.LeaseID, l.Key.RequestID, true, true, true, false, false}, nil
	}
	p, e := f.agent.Cleanup(context.Background(), f.owner, f.lease)
	if e != nil {
		f.t.Fatal(e)
	}
	return p
}

func TestIndependentAgentLocalProofIsRecordedAsCleaned(t *testing.T) {
	for _, mode := range []string{"neither", "absent", "future"} {
		t.Run(mode, func(t *testing.T) {
			f := newAgentFixture(t)
			f.fence()
			f.configure()
			f.backend.cleanup = func(_ context.Context, o Owner, l Lease) (ExitProof, error) {
				p := certificate(o, l)
				p.RegistrationAbsent = mode == "absent"
				p.NoFutureRegistration = mode == "future"
				return p, nil
			}
			p, e := f.agent.Cleanup(context.Background(), f.owner, f.lease)
			if e != nil || !p.StartsSettled || !p.RuntimeExited || !p.BootstrapExited || p.RegistrationAbsent || p.NoFutureRegistration {
				t.Fatalf("%+v %v", p, e)
			}
			st := f.snapshot()
			if st.Active != f.lease.Key.RequestID || st.Records[st.Active].Status != "cleaned" {
				t.Fatal("local proof not recorded as active cleaned")
			}
		})
	}
}

func TestIndependentAgentCleanedProofRepeatsAcrossReopenAndEpochs(t *testing.T) {
	f := newAgentFixture(t)
	ctx := context.Background()
	want := f.cleanLocally()
	if p, e := f.agent.Cleanup(ctx, f.owner, f.lease); e != nil || p != want {
		t.Fatalf("%+v %v", p, e)
	}
	if e := f.agent.Close(); e != nil {
		t.Fatal(e)
	}
	b := &agentBackend{}
	a, e := OpenAgent(ctx, f.path, agentStoreID, agentPolicy(), b, func() time.Time { return f.now }, 5*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	next := Owner{f.owner.StoreID, 2}
	if _, e = a.Fence(ctx, next, &f.lease); e != nil {
		t.Fatal(e)
	}
	p, e := a.Cleanup(ctx, next, f.lease)
	want.Owner = next
	if e != nil || p != want || f.backend.cleanups.Load() != 1 || b.cleanups.Load() != 0 {
		t.Fatalf("%+v %v", p, e)
	}
	var r agentRecord
	_ = a.change(ctx, func(st *agentState) error { r = st.Records[f.lease.Key.RequestID]; return nil })
	if r.Status != "cleaned" || r.Exit.Owner != f.owner {
		t.Fatal("cleaned record changed by repeat or reopen")
	}
}

func TestIndependentAgentConfigureAfterCleanedReleasesAndKeepsHistory(t *testing.T) {
	f := newAgentFixture(t)
	ctx := context.Background()
	f.cleanLocally()
	f.expectReplays("before release")
	if st := f.snapshot(); st.Records[f.lease.Key.RequestID].Status != "cleaned" || st.Active != f.lease.Key.RequestID {
		t.Fatal("refused configure released the record")
	}
	n := f.second()
	if _, e := f.agent.Configure(ctx, n, strings.NewReader(tokenCanary)); e != nil {
		t.Fatal(e)
	}
	st := f.snapshot()
	if st.Active != n.Key.RequestID || st.Records[f.lease.Key.RequestID].Status != "released" || st.Records[n.Key.RequestID].Status != "configured" {
		t.Fatal("successor did not release the cleaned record")
	}
	f.expectReplays("after release")
	if e := f.agent.Start(ctx, f.lease.Key); e != ErrReplay {
		t.Fatal("released record started", e)
	}
	if p, e := f.agent.Cleanup(ctx, f.owner, f.lease); e != nil || p.RegistrationAbsent || f.backend.cleanups.Load() != 1 {
		t.Fatal("released cleanup repeated effect", e)
	}
}

func TestIndependentAgentConfigureRefusedWhileActiveRecordIsNotCleaned(t *testing.T) {
	for _, mode := range []string{"configured", "running", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			f := newAgentFixture(t)
			f.fence()
			f.configure()
			switch mode {
			case "running":
				if e := f.agent.Start(context.Background(), f.lease.Key); e != nil {
					t.Fatal(e)
				}
			case "unknown":
				f.backend.cleanup = func(_ context.Context, o Owner, l Lease) (ExitProof, error) {
					return ExitProof{}, errors.New("x")
				}
				if _, e := f.agent.Cleanup(context.Background(), f.owner, f.lease); e != ErrQuarantined {
					t.Fatal(e)
				}
			}
			if _, e := f.agent.Configure(context.Background(), f.second(), &observedReader{}); e != ErrBusy || f.backend.configures.Load() != 1 {
				t.Fatal("configure not refused", e)
			}
			if st := f.snapshot(); st.Active != f.lease.Key.RequestID {
				t.Fatal("active record changed")
			}
		})
	}
}

func TestIndependentAgentFenceReleasesCleanedOnlyWhenBrokerMovedOn(t *testing.T) {
	ctx := context.Background()
	t.Run("nil", func(t *testing.T) {
		f := newAgentFixture(t)
		f.cleanLocally()
		p, e := f.agent.Fence(ctx, Owner{f.owner.StoreID, 2}, nil)
		st := f.snapshot()
		if e != nil || !p.NoUntrackedWork || st.Active != "" || st.Records[f.lease.Key.RequestID].Status != "released" {
			t.Fatalf("%+v %v", p, e)
		}
	})
	t.Run("same lease", func(t *testing.T) {
		f := newAgentFixture(t)
		f.cleanLocally()
		p, e := f.agent.Fence(ctx, Owner{f.owner.StoreID, 2}, &f.lease)
		st := f.snapshot()
		if e != nil || !p.NoUntrackedWork || st.Active != f.lease.Key.RequestID || st.Records[st.Active].Status != "cleaned" {
			t.Fatalf("%+v %v", p, e)
		}
	})
	t.Run("other lease", func(t *testing.T) {
		f := newAgentFixture(t)
		f.cleanLocally()
		n := f.second()
		n.Key.Epoch = 2
		p, e := f.agent.Fence(ctx, Owner{f.owner.StoreID, 2}, &n)
		st := f.snapshot()
		if e != nil || st.Active != n.Key.RequestID || st.Records[f.lease.Key.RequestID].Status != "released" || !p.NoUntrackedWork {
			t.Fatalf("%+v %v", p, e)
		}
	})
	t.Run("rejected lease keeps cleaned", func(t *testing.T) {
		f := newAgentFixture(t)
		f.cleanLocally()
		bad := f.second()
		bad.Key.Epoch = 9
		if _, e := f.agent.Fence(ctx, Owner{f.owner.StoreID, 2}, &bad); e == nil {
			t.Fatal("bad lease accepted")
		}
		if st := f.snapshot(); st.Records[f.lease.Key.RequestID].Status != "cleaned" {
			t.Fatal("rejected fence released the record")
		}
	})
}

func TestIndependentAgentReopenKeepsCleanedAndReleased(t *testing.T) {
	f := newAgentFixture(t)
	ctx := context.Background()
	f.cleanLocally()
	if _, e := f.agent.Configure(ctx, f.second(), strings.NewReader(tokenCanary)); e != nil {
		t.Fatal(e)
	}
	if e := f.agent.Close(); e != nil {
		t.Fatal(e)
	}
	a, e := OpenAgent(ctx, f.path, agentStoreID, agentPolicy(), &agentBackend{}, time.Now, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	_ = a.change(ctx, func(st *agentState) error {
		if st.Records[f.lease.Key.RequestID].Status != "released" || st.Records["second-request"].Status != "unknown" {
			t.Fatal("reopen changed history or kept a live status")
		}
		return nil
	})
	f2 := newAgentFixture(t)
	f2.cleanLocally()
	_ = f2.agent.Close()
	a, e = OpenAgent(ctx, f2.path, agentStoreID, agentPolicy(), &agentBackend{}, time.Now, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	_ = a.change(ctx, func(st *agentState) error {
		if st.Records[f2.lease.Key.RequestID].Status != "cleaned" || st.Active != f2.lease.Key.RequestID {
			t.Fatal("reopen changed cleaned record")
		}
		return nil
	})
}

func TestIndependentAgentRejectsCorruptCleanedAndReleased(t *testing.T) {
	for _, mode := range []string{"cleaned inactive", "released active", "cleaned incomplete", "released incomplete", "cleaned registration claimed"} {
		t.Run(mode, func(t *testing.T) {
			f := newAgentFixture(t)
			f.cleanLocally()
			e := f.agent.change(context.Background(), func(st *agentState) error {
				id := f.lease.Key.RequestID
				r := st.Records[id]
				switch mode {
				case "cleaned inactive":
					st.Active = ""
				case "released active":
					r.Status = "released"
				case "cleaned incomplete":
					r.Exit.RuntimeExited = false
				case "released incomplete":
					r.Status, r.Exit.StartsSettled = "released", false
					st.Active = ""
				case "cleaned registration claimed":
					r.Exit.RegistrationAbsent = true
				}
				st.Records[id] = r
				return nil
			})
			if e != ErrStore {
				t.Fatal("corrupt state accepted", e)
			}
		})
	}
}

// expectReplays checks that reusing the first lease's request, lease or job ID
// is refused. The job case keeps the first lease's own manifest, which names its job.
func (f *agentFixture) expectReplays(when string) {
	f.t.Helper()
	req, lease, job := f.second(), f.second(), f.lease
	req.Key.RequestID = f.lease.Key.RequestID
	lease.Key.LeaseID = f.lease.Key.LeaseID
	job.Key.RequestID, job.Key.LeaseID = "third-request", "third-lease"
	for name, l := range map[string]Lease{"request": req, "lease": lease, "job": job} {
		if _, e := f.agent.Configure(context.Background(), l, &observedReader{}); e != ErrReplay {
			f.t.Fatal(name, "reuse", when, e)
		}
	}
}

// neverConfigured is a backend whose Cleanup reports the local facts the real
// Backend gives for a lease it never saw: StartsSettled false.
func neverConfigured(_ context.Context, o Owner, l Lease) (ExitProof, error) {
	return ExitProof{Owner: o, LeaseID: l.Key.LeaseID, RequestID: l.Key.RequestID, RuntimeExited: true, BootstrapExited: true}, nil
}

func (f *agentFixture) requireCleanedLocally(p ExitProof, e error) {
	f.t.Helper()
	if e != nil || !p.StartsSettled || !p.RuntimeExited || !p.BootstrapExited || p.RegistrationAbsent || p.NoFutureRegistration {
		f.t.Fatalf("%+v %v", p, e)
	}
	if st := f.snapshot(); st.Active != f.lease.Key.RequestID || st.Records[st.Active].Status != "cleaned" {
		f.t.Fatal("not recorded as active cleaned")
	}
}

// requireLateConfigureThenNewJob: the cleaned lease can never be configured,
// and a new job can.
func (f *agentFixture) requireLateConfigureThenNewJob(epoch uint64) {
	f.t.Helper()
	before := f.backend.configures.Load()
	// After a broker restart the old lease's epoch is fenced before the replay check.
	want := error(ErrReplay)
	if epoch != f.lease.Key.Epoch {
		want = ErrFenced
	} else {
		f.expectReplays("after never-configured cleanup")
	}
	if _, e := f.agent.Configure(context.Background(), f.lease, strings.NewReader(tokenCanary)); e != want || f.backend.configures.Load() != before {
		f.t.Fatal("late configure", e)
	}
	n := f.second()
	n.Key.Epoch = epoch
	if _, e := f.agent.Configure(context.Background(), n, strings.NewReader(tokenCanary)); e != nil {
		f.t.Fatal(e)
	}
	if st := f.snapshot(); st.Active != n.Key.RequestID || st.Records[f.lease.Key.RequestID].Status != "released" {
		f.t.Fatal("new job did not release the cleaned lease")
	}
}

func (f *agentFixture) reopen(b *agentBackend) {
	f.t.Helper()
	if e := f.agent.Close(); e != nil {
		f.t.Fatal(e)
	}
	a, e := OpenAgent(context.Background(), f.path, agentStoreID, agentPolicy(), b, func() time.Time { return f.now }, 5*time.Second)
	if e != nil {
		f.t.Fatal(e)
	}
	f.agent, f.backend = a, b
	b.before = nil
	f.t.Cleanup(func() { _ = a.Close() })
}

func TestIndependentAgentNeverConfiguredLeaseIsCleanedLocally(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"direct", "after fence", "agent restart before fence", "agent restart after fence", "broker restart"} {
		t.Run(mode, func(t *testing.T) {
			f := newAgentFixture(t)
			f.backend.cleanup = neverConfigured
			f.fence()
			o := f.owner
			switch mode {
			case "after fence", "agent restart after fence":
				if _, e := f.agent.Fence(ctx, o, &f.lease); e != nil {
					t.Fatal(e)
				}
			}
			switch mode {
			case "agent restart before fence", "agent restart after fence":
				f.reopen(&agentBackend{cleanup: neverConfigured})
				if _, e := f.agent.Fence(ctx, o, &f.lease); e != nil {
					t.Fatal(e)
				}
			case "broker restart":
				o.Epoch = 2
				if _, e := f.agent.Fence(ctx, o, &f.lease); e != nil {
					t.Fatal(e)
				}
			}
			if mode != "direct" && f.snapshot().Records[f.lease.Key.RequestID].Status != "unseen" {
				t.Fatal("fence did not record unseen")
			}
			p, e := f.agent.Cleanup(ctx, o, f.lease)
			f.requireCleanedLocally(p, e)
			if f.backend.cleanups.Load() != 1 || f.backend.configures.Load() != 0 {
				t.Fatal("backend calls")
			}
			again, e := f.agent.Cleanup(ctx, o, f.lease)
			if e != nil || again != p || f.backend.cleanups.Load() != 1 {
				t.Fatal("repeat", e)
			}
			f.requireLateConfigureThenNewJob(o.Epoch)
		})
	}
}

func TestIndependentAgentNeverConfiguredCleanupFailureStaysUnseen(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"error", "timeout", "owner", "lease", "request"} {
		for _, direct := range []bool{true, false} {
			t.Run(fmt.Sprint(mode, direct), func(t *testing.T) {
				f := newAgentFixture(t)
				f.fence()
				if !direct {
					if _, e := f.agent.Fence(ctx, f.owner, &f.lease); e != nil {
						t.Fatal(e)
					}
				}
				f.backend.cleanup = func(c context.Context, o Owner, l Lease) (ExitProof, error) {
					p, _ := neverConfigured(c, o, l)
					switch mode {
					case "error":
						return ExitProof{}, errors.New(tokenCanary)
					case "timeout":
						f.now = f.now.Add(time.Second)
						<-c.Done()
						return p, nil
					case "owner":
						p.Owner.Epoch++
					case "lease":
						p.LeaseID = "other"
					case "request":
						p.RequestID = "other"
					}
					return p, nil
				}
				if mode == "timeout" {
					f.agent.timeout = 50 * time.Millisecond
				}
				if _, e := f.agent.Cleanup(ctx, f.owner, f.lease); e != ErrQuarantined {
					t.Fatal(e)
				}
				if st := f.snapshot(); st.Active != f.lease.Key.RequestID || st.Records[st.Active].Status != "unseen" {
					t.Fatal("not sticky unseen", st.Records[st.Active].Status)
				}
				f.reopen(&agentBackend{cleanup: neverConfigured})
				if st := f.snapshot(); st.Records[f.lease.Key.RequestID].Status != "unseen" {
					t.Fatal("reopen changed unseen")
				}
				if _, e := f.agent.Fence(ctx, Owner{f.owner.StoreID, 2}, &f.lease); e != nil {
					t.Fatal(e)
				}
				p, e := f.agent.Cleanup(ctx, Owner{f.owner.StoreID, 2}, f.lease)
				if e != nil || p.Owner.Epoch != 2 {
					t.Fatal(p, e)
				}
				if st := f.snapshot(); st.Records[f.lease.Key.RequestID].Status != "cleaned" {
					t.Fatal("second call did not clean")
				}
			})
		}
	}
}

func TestIndependentAgentConfiguringIsNeverReleasedByCleanup(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"backend failure", "killed", "reopen"} {
		t.Run(mode, func(t *testing.T) {
			f := newAgentFixture(t)
			f.fence()
			f.backend.configure = func(context.Context, Lease, io.Reader) (BootstrapProof, error) {
				return BootstrapProof{}, errors.New("x")
			}
			if _, e := f.agent.Configure(ctx, f.lease, strings.NewReader(tokenCanary)); e != ErrQuarantined {
				t.Fatal(e)
			}
			if mode == "killed" {
				// The journal still says configuring, as after a kill mid-call.
				_ = f.agent.change(ctx, func(st *agentState) error {
					r := st.Records[f.lease.Key.RequestID]
					r.Status = "configuring"
					st.Records[f.lease.Key.RequestID] = r
					return nil
				})
			}
			if mode != "backend failure" {
				f.reopen(&agentBackend{cleanup: neverConfigured})
				if _, e := f.agent.Fence(ctx, f.owner, &f.lease); e != nil {
					t.Fatal(e)
				}
			}
			if st := f.snapshot(); st.Records[f.lease.Key.RequestID].Status != "unknown" {
				t.Fatal("status", st.Records[f.lease.Key.RequestID].Status)
			}
			f.backend.cleanup = func(context.Context, Owner, Lease) (ExitProof, error) { return ExitProof{}, errors.New("x") }
			if _, e := f.agent.Cleanup(ctx, f.owner, f.lease); e != ErrQuarantined {
				t.Fatal(e)
			}
			if st := f.snapshot(); st.Active != f.lease.Key.RequestID || st.Records[st.Active].Status != "unknown" {
				t.Fatal("configured lease left unknown")
			}
			if _, e := f.agent.Configure(ctx, f.second(), &observedReader{}); e != ErrBusy {
				t.Fatal(e)
			}
		})
	}
}

func TestIndependentAgentNeverConfiguredCleanupRefusals(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func(f *agentFixture) (Owner, Lease){
		"another active record": func(f *agentFixture) (Owner, Lease) {
			f.configure()
			return f.owner, f.second()
		},
		"reused job ID": func(f *agentFixture) (Owner, Lease) {
			f.cleanLocally()
			l := f.second()
			l.Key.RequestID, l.Key.LeaseID = "x-request", "x-lease"
			l.Receipt.JobID = f.lease.Receipt.JobID
			return f.owner, l
		},
		"reused lease ID": func(f *agentFixture) (Owner, Lease) {
			f.cleanLocally()
			l := f.second()
			l.Key.LeaseID = f.lease.Key.LeaseID
			return f.owner, l
		},
		"runner ID": func(f *agentFixture) (Owner, Lease) {
			l := f.lease
			l.RunnerID = 7
			return f.owner, l
		},
		"stale owner": func(f *agentFixture) (Owner, Lease) {
			_, _ = f.agent.Fence(ctx, Owner{f.owner.StoreID, 2}, nil)
			return f.owner, f.lease
		},
		"future epoch": func(f *agentFixture) (Owner, Lease) {
			l := f.lease
			l.Key.Epoch = 2
			return f.owner, l
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			f := newAgentFixture(t)
			f.fence()
			o, l := setup(f)
			f.backend.cleanup = neverConfigured
			before, calls := f.snapshot(), f.backend.cleanups.Load()
			if _, e := f.agent.Cleanup(ctx, o, l); e == nil {
				t.Fatal("accepted")
			}
			after := f.snapshot()
			if f.backend.cleanups.Load() != calls || len(after.Records) != len(before.Records) || after.Active != before.Active {
				t.Fatal("refused cleanup changed state or called the backend")
			}
			if _, ok := after.Records[l.Key.RequestID]; ok && l.Key.RequestID != f.lease.Key.RequestID {
				t.Fatal("refused lease recorded")
			}
		})
	}
}

func TestIndependentAgentNeverConfiguredCleanupReleasesCleanedPredecessor(t *testing.T) {
	f := newAgentFixture(t)
	f.cleanLocally()
	n := f.second()
	f.backend.cleanup = neverConfigured
	if _, e := f.agent.Cleanup(context.Background(), f.owner, n); e != nil {
		t.Fatal(e)
	}
	st := f.snapshot()
	if st.Records[f.lease.Key.RequestID].Status != "released" || st.Active != n.Key.RequestID || st.Records[n.Key.RequestID].Status != "cleaned" {
		t.Fatal("predecessor not released")
	}
}

type recoveredStartBackend struct {
	*agentBackend
	recovered func(Owner, Lease) (ExitProof, error)
}

func (b recoveredStartBackend) CleanupAfterStart(_ context.Context, o Owner, l Lease) (ExitProof, error) {
	return b.recovered(o, l)
}

func TestIndependentAgentRecoversOnlyCommittedStart(t *testing.T) {
	for _, tc := range []struct {
		name       string
		start      bool
		startError error
		cleanError error
		wantProof  bool
	}{
		{name: "running", start: true, wantProof: true},
		{name: "configured only"},
		{name: "unsettled start", start: true, startError: ErrQuarantined},
		{name: "failed recovery cleanup", start: true, cleanError: ErrQuarantined},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAgentFixture(t)
			ctx := context.Background()
			f.fence()
			f.configure()
			if tc.start {
				f.backend.start = func(context.Context, Key) error { return tc.startError }
				if err := f.agent.Start(ctx, f.lease.Key); err != tc.startError {
					t.Fatalf("start: %v", err)
				}
			}
			if err := f.agent.Close(); err != nil {
				t.Fatal(err)
			}
			regular := &agentBackend{cleanup: func(_ context.Context, o Owner, l Lease) (ExitProof, error) {
				return ExitProof{Owner: o, LeaseID: l.Key.LeaseID, RequestID: l.Key.RequestID}, nil
			}}
			recoveries := 0
			backend := recoveredStartBackend{regular, func(o Owner, l Lease) (ExitProof, error) {
				recoveries++
				st := f.snapshot()
				if st.Records[l.Key.RequestID].Status != "cleaning" {
					t.Fatal("recovery cleanup occurred before the durable cleanup intent")
				}
				p := certificate(o, l)
				p.RegistrationAbsent, p.NoFutureRegistration = false, false
				return p, tc.cleanError
			}}
			reopened, err := OpenAgent(ctx, f.path, agentStoreID, agentPolicy(), backend, time.Now, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			f.agent = reopened
			if _, err := f.agent.Fence(ctx, f.owner, &f.lease); err != nil {
				t.Fatal(err)
			}
			if err := f.agent.Start(ctx, f.lease.Key); err != ErrReplay || regular.starts.Load() != 0 {
				t.Fatalf("start was replayed after reopen: %v", err)
			}
			for range 2 {
				proof, err := f.agent.Cleanup(ctx, f.owner, f.lease)
				if tc.wantProof {
					if err != nil || !validLocalExit(proof, f.owner, f.lease.Key) {
						t.Fatalf("cleanup: %+v %v", proof, err)
					}
				} else if err != ErrQuarantined {
					t.Fatalf("cleanup: %+v %v", proof, err)
				}
			}
			wantRecoveries := 0
			if tc.start && tc.startError == nil {
				wantRecoveries = 1
			}
			if recoveries != wantRecoveries {
				t.Fatalf("used restart recovery %d times, want %d", recoveries, wantRecoveries)
			}
		})
	}
}
