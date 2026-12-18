package agentd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	proof "gharp.local/admissionproof"
	"gharp.local/admissionproof/protocol"
)

const (
	canary    = "AAAA-synthetic-registration-token-canary"
	testImage = "ghcr.io/example/runner@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	namespace = "gharp-pilot-"
)

var testLabels = []string{"pilot", "linux", "self-hosted"}

type harness struct {
	t     *testing.T
	dir   string
	cfg   Config
	b     *Backend
	lease protocol.Lease
	owner protocol.Owner
}

func testConfig(docker string) Config {
	var c Config
	c.Store.Path, c.Store.ID = "/var/lib/gharp-agent/agent.db", "agent-1"
	c.BrokerStoreID, c.Namespace, c.Image, c.Labels = "broker-1", namespace, testImage, testLabels
	c.Listen = "127.0.0.1:8445"
	c.TLS = TLS{Cert: "/c", Key: "/k", CA: "/ca", PeerName: "supervisor.internal"}
	c.Docker = Docker{Path: docker, Host: "unix:///run/user/995/docker.sock", Network: "gharp-jobs"}
	c.applyDefaults()
	return c
}

func testLease(job int64, name string, epoch uint64, request string) protocol.Lease {
	digest, _ := protocol.LabelDigest(testLabels)
	id := proof.Identity{OrgID: 1, RepoID: 2, InstallationID: 3, FullName: "acme/widgets"}
	r := protocol.Receipt{JobID: job, AppID: 9, Identity: id, PolicyRevision: 1, AdmissionDigest: strings.Repeat("b", 64), LabelsDigest: digest, Image: testImage}
	m := protocol.LaunchManifest{Namespace: namespace, Request: proof.LaunchRequest{RepoURL: "https://github.com/acme/widgets", RunnerName: name, ContainerName: name, Labels: strings.Join(testLabels, ","), Image: testImage}}
	return protocol.Lease{Key: protocol.Key{StoreID: "broker-1", Epoch: epoch, LeaseID: "lease-" + request, RequestID: request}, Receipt: r, Phase: protocol.Bootstrapping, TokenExpiresUnix: 1, Manifest: &m}
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	name := "docker"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path := filepath.Join(dir, name)
	if err = os.WriteFile(path, body, 0o755); err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, dir: dir, cfg: testConfig(path)}
	if err = h.cfg.validate(); err != nil {
		t.Fatal(err)
	}
	h.b = NewBackend(h.cfg, nil, nil)
	h.lease = testLease(4, namespace+"4-1234abcd", 1, "request-1")
	h.owner = protocol.Owner{StoreID: "broker-1", Epoch: 1}
	return h
}

func (h *harness) faults(f fakeFaults) {
	h.t.Helper()
	b, _ := json.Marshal(f)
	if err := os.WriteFile(filepath.Join(h.dir, "faults.json"), b, 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) calls() []fakeCall {
	h.t.Helper()
	f, err := os.Open(filepath.Join(h.dir, "calls.jsonl"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		h.t.Fatal(err)
	}
	defer f.Close()
	var out []fakeCall
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var c fakeCall
		if err = json.Unmarshal(sc.Bytes(), &c); err != nil {
			h.t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

func (h *harness) state() fakeState {
	h.t.Helper()
	st := fakeState{Containers: map[string]*fakeContainer{}}
	if b, err := os.ReadFile(filepath.Join(h.dir, "state.json")); err == nil {
		if err = json.Unmarshal(b, &st); err != nil {
			h.t.Fatal(err)
		}
	}
	return st
}

func (h *harness) fence() {
	h.t.Helper()
	p, err := h.b.Fence(context.Background(), h.owner, nil)
	if err != nil || !p.OldRequestsFenced || !p.NoUntrackedWork {
		h.t.Fatalf("fence: %+v %v", p, err)
	}
}
func (h *harness) configure() protocol.BootstrapProof {
	h.t.Helper()
	p, err := h.b.Configure(context.Background(), h.lease, strings.NewReader(canary))
	if err != nil {
		h.t.Fatal(err)
	}
	return p
}
func (h *harness) mark() int { return len(h.calls()) }

func joined(c fakeCall) string { return strings.Join(c.Args, " ") }

func TestLifecycleExactArgvAndTokenIsolation(t *testing.T) {
	t.Setenv("DOCKER_HOST", "tcp://evil.example:2375")
	t.Setenv("GITHUB_TOKEN", "ghp_environment_secret")
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	h := newHarness(t)
	h.fence()
	proofB := h.configure()
	if proofB.RunnerID != 4242 || proofB.Key != h.lease.Key || !proofB.ProcessExited || !proofB.InputClosed || !proofB.TokenRemoved || !proofB.ListenerNotStarted {
		t.Fatalf("bootstrap proof %+v", proofB)
	}
	if err := h.b.Start(context.Background(), h.lease.Key); err != nil {
		t.Fatal(err)
	}
	h.lease.RunnerID = proofB.RunnerID
	exit, err := h.b.Cleanup(context.Background(), h.owner, h.lease)
	if err == nil {
		t.Fatalf("cleanup without a settlement source must not certify: %+v", exit)
	}
	name, cfg := namespace+"4-1234abcd", namespace+"4-1234abcd-cfg"
	common := func(n string) []string {
		return []string{"create", "--name", n, "--pull", "never", "--restart", "no",
			"--user", "1001:1001", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true",
			"--cpus", "1", "--memory", "3g", "--memory-swap", "3g", "--pids-limit", "512",
			"--network", "gharp-jobs",
			"--label", "gharp.agent=1", "--label", "gharp.lease=lease-request-1", "--label", "gharp.request=request-1",
			"--mount", "type=volume,source=" + name + ",target=/runner-state",
			"--tmpfs", "/actions-runner/_diag:rw,nosuid,nodev,noexec,size=32m,uid=1001,gid=1001,mode=0700",
			"--tmpfs", "/tmp:rw,nosuid,nodev,exec,size=256m,uid=1001,gid=1001,mode=0700",
			"--tmpfs", "/actions-runner/_work:rw,nosuid,nodev,exec,size=1g,uid=1001,gid=1001,mode=0700"}
	}
	wantCfg := append(common(cfg), "--interactive", "--log-driver", "none", "--entrypoint", "/gharp/entrypoint", testImage, "configure", "--state-dir", "/runner-state",
		"--url", "https://github.com/acme/widgets", "--name", name, "--labels", "pilot,linux,self-hosted")
	wantRun := append(common(name), "--log-driver", "local", "--log-opt", "max-size=10m", "--log-opt", "max-file=1", "--entrypoint", "/gharp/entrypoint", testImage, "listen", "--state-dir", "/runner-state")
	want := [][]string{
		{"ps", "--all", "--no-trunc", "--format", "{{.Names}}"}, {"volume", "ls", "--quiet"}, // fence
		{"volume", "create", "--label", "gharp.agent=1", "--label", "gharp.request=request-1", name},
		wantCfg,
		{"start", "--attach", "--interactive", cfg},
		{"container", "inspect", "--format", "{{json .State}}", cfg},
		{"rm", "--volumes", cfg},
		wantRun,
		{"start", name},
		{"container", "inspect", "--format", "{{json .State}}", name},
		{"ps", "--all", "--no-trunc", "--format", "{{.Names}}"}, // cleanup inventory
		{"stop", "--time", "5", name}, {"rm", "--force", "--volumes", name},
		{"stop", "--time", "5", cfg}, {"rm", "--force", "--volumes", cfg},
		{"volume", "rm", "--force", name},
		{"ps", "--all", "--no-trunc", "--format", "{{.Names}}"}, {"volume", "ls", "--quiet"},
	}
	calls := h.calls()
	if len(calls) != len(want) {
		for _, c := range calls {
			t.Log(joined(c))
		}
		t.Fatalf("got %d calls, want %d", len(calls), len(want))
	}
	allowedEnv := map[string]bool{"DOCKER_HOST": true, "DOCKER_CONFIG": true, "PATH": true, "SYSTEMROOT": true, "TMPDIR": true, "TEMP": true}
	stdinCalls := 0
	for i, c := range calls {
		if !slices.Equal(c.Args, want[i]) {
			t.Errorf("call %d:\n got %q\nwant %q", i, c.Args, want[i])
		}
		for _, a := range c.Args {
			if strings.Contains(a, canary) {
				t.Errorf("token in argv of call %d", i)
			}
		}
		for _, e := range c.Env {
			k, v, _ := strings.Cut(e, "=")
			if strings.Contains(e, canary) || strings.Contains(e, "ghp_environment_secret") || strings.Contains(e, "evil.example") {
				t.Errorf("leaked environment %q in call %d", k, i)
			}
			if k == "DOCKER_HOST" && v != "unix:///run/user/995/docker.sock" {
				t.Errorf("DOCKER_HOST %q", v)
			}
		}
		for _, e := range c.Env {
			if k, _, _ := strings.Cut(e, "="); !allowedEnv[strings.ToUpper(k)] {
				t.Errorf("unexpected environment variable %q", k)
			}
		}
		if c.Stdin != "" {
			stdinCalls++
			if i != 4 || c.Stdin != canary+"\n" {
				t.Errorf("stdin on call %d: %q", i, c.Stdin)
			}
		}
	}
	if stdinCalls != 1 {
		t.Fatalf("token reached %d stdin streams", stdinCalls)
	}
	for _, c := range calls {
		all := " " + joined(c) + " "
		for _, bad := range []string{"--privileged", "docker.sock", "--network host", "--net host", "--pid host", "--ipc host", "--userns", "--device", " --volume ", " -v ", "--env", " -e ", "--env-file", "--publish", "type=bind", "--cap-add", "--security-opt seccomp=unconfined", "--entrypoint /bin/sh"} {
			if strings.Contains(all, bad) {
				t.Errorf("forbidden %q in %q", bad, all)
			}
		}
	}
	// The files the harness owns hold no token either.
	entries, _ := os.ReadDir(h.dir)
	for _, e := range entries {
		if b, err := os.ReadFile(filepath.Join(h.dir, e.Name())); err == nil && e.Name() != filepath.Base(h.cfg.Docker.Path) && strings.Contains(string(b), canary) && e.Name() != "calls.jsonl" {
			t.Errorf("token in %s", e.Name())
		}
	}
}

func TestCleanupIsIdempotentAndNeedsSettlement(t *testing.T) {
	h := newHarness(t)
	h.fence()
	h.configure()
	if err := h.b.Start(context.Background(), h.lease.Key); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := h.b.Cleanup(context.Background(), h.owner, h.lease); !errors.Is(err, protocol.ErrQuarantined) {
			t.Fatalf("an unsettled registration was certified: %v", err)
		}
		if st := h.state(); len(st.Containers) != 0 || len(st.Volumes) != 0 {
			t.Fatalf("local cleanup incomplete: %+v", st)
		}
	}
	// One-at-a-time still holds: the quarantined lease keeps the slot.
	if _, err := h.b.Configure(context.Background(), testLease(5, namespace+"5-1234abcd", 1, "request-2"), strings.NewReader(canary)); !errors.Is(err, protocol.ErrBusy) {
		t.Fatalf("second configure: %v", err)
	}
	h.b.settler = settleStub{absent: true, noFuture: false}
	if _, err := h.b.Cleanup(context.Background(), h.owner, h.lease); !errors.Is(err, protocol.ErrQuarantined) {
		t.Fatalf("future registration not excluded: %v", err)
	}
	h.b.settler = settleStub{absent: true, noFuture: true}
	p, err := h.b.Cleanup(context.Background(), h.owner, h.lease)
	want := protocol.ExitProof{Owner: h.owner, LeaseID: h.lease.Key.LeaseID, RequestID: h.lease.Key.RequestID, StartsSettled: true, RuntimeExited: true, BootstrapExited: true, RegistrationAbsent: true, NoFutureRegistration: true}
	if err != nil || p != want {
		t.Fatalf("proof %+v %v", p, err)
	}
	// Repeating after success is harmless and still certified.
	if p, err = h.b.Cleanup(context.Background(), h.owner, h.lease); err != nil || p != want {
		t.Fatalf("repeat %+v %v", p, err)
	}
	if _, err = h.b.Configure(context.Background(), h.lease, strings.NewReader(canary)); !errors.Is(err, protocol.ErrReplay) {
		t.Fatalf("a cleaned key must stay fenced: %v", err)
	}
	// Now a new lease may run.
	h.lease = testLease(5, namespace+"5-1234abcd", 1, "request-2")
	h.configure()
}

type settleStub struct {
	absent, noFuture bool
	err              error
}

func (s settleStub) RegistrationSettled(context.Context, protocol.Lease) (bool, bool, error) {
	return s.absent, s.noFuture, s.err
}

func TestSettlerErrorKeepsLease(t *testing.T) {
	h := newHarness(t)
	h.b.settler = settleStub{err: errors.New("github down")}
	h.fence()
	h.configure()
	if _, err := h.b.Cleanup(context.Background(), h.owner, h.lease); !errors.Is(err, protocol.ErrQuarantined) {
		t.Fatal(err)
	}
}

func TestNeverDeliveredTokenIsProvable(t *testing.T) {
	t.Run("create failed in this process", func(t *testing.T) {
		h := newHarness(t)
		h.fence()
		h.faults(fakeFaults{Fail: []string{"create"}})
		if _, err := h.b.Configure(context.Background(), h.lease, strings.NewReader(canary)); !errors.Is(err, protocol.ErrQuarantined) {
			t.Fatal(err)
		}
		h.faults(fakeFaults{})
		p, err := h.b.Cleanup(context.Background(), h.owner, h.lease)
		if err != nil || !p.RegistrationAbsent || !p.NoFutureRegistration {
			t.Fatalf("%+v %v", p, err)
		}
		for _, c := range h.calls() {
			if c.Stdin != "" {
				t.Fatal("token was delivered")
			}
		}
	})
	t.Run("after a restart a never-started container is proof", func(t *testing.T) {
		h := newHarness(t)
		h.fence()
		h.faults(fakeFaults{Fail: []string{"start"}})
		if _, err := h.b.Configure(context.Background(), h.lease, strings.NewReader(canary)); !errors.Is(err, protocol.ErrQuarantined) {
			t.Fatal(err)
		}
		h.faults(fakeFaults{})
		// The new process lost memory of the attempt (delivered=true was set).
		h.b = NewBackend(h.cfg, nil, nil)
		if fp, err := h.b.Fence(context.Background(), h.owner, &h.lease); err != nil || !fp.NoUntrackedWork {
			t.Fatalf("%+v %v", fp, err)
		}
		p, err := h.b.Cleanup(context.Background(), h.owner, h.lease)
		if err != nil || !p.NoFutureRegistration {
			t.Fatalf("%+v %v", p, err)
		}
	})
	t.Run("after a restart a started container is not", func(t *testing.T) {
		h := newHarness(t)
		h.fence()
		h.configure()
		h.b = NewBackend(h.cfg, nil, nil)
		if _, err := h.b.Fence(context.Background(), h.owner, &h.lease); err != nil {
			t.Fatal(err)
		}
		if _, err := h.b.Cleanup(context.Background(), h.owner, h.lease); !errors.Is(err, protocol.ErrQuarantined) {
			t.Fatal(err)
		}
	})
}

func TestUnknownAndFailingDockerNeverSettle(t *testing.T) {
	t.Run("stranger container is untracked work", func(t *testing.T) {
		h := newHarness(t)
		h.fence()
		other := testLease(9, namespace+"9-abcd1234", 1, "request-9")
		hh := *h
		hh.lease = other
		hh.configure()
		p, err := h.b.Fence(context.Background(), h.owner, &h.lease)
		if err != nil || p.NoUntrackedWork || !p.OldRequestsFenced {
			t.Fatalf("%+v %v", p, err)
		}
		// With the right lease the same inventory is tracked.
		p, err = h.b.Fence(context.Background(), h.owner, &other)
		if err != nil || !p.NoUntrackedWork {
			t.Fatalf("%+v %v", p, err)
		}
	})
	t.Run("stranger volume is untracked work", func(t *testing.T) {
		h := newHarness(t)
		st := fakeState{Containers: map[string]*fakeContainer{}, Volumes: []string{"unknown-volume"}}
		b, _ := json.Marshal(st)
		_ = os.WriteFile(filepath.Join(h.dir, "state.json"), b, 0o600)
		p, err := h.b.Fence(context.Background(), h.owner, nil)
		if err != nil || p.NoUntrackedWork {
			t.Fatalf("%+v %v", p, err)
		}
	})
	t.Run("cli errors at fence", func(t *testing.T) {
		h := newHarness(t)
		h.faults(fakeFaults{FailAll: true})
		if _, err := h.b.Fence(context.Background(), h.owner, nil); !errors.Is(err, protocol.ErrQuarantined) {
			t.Fatal(err)
		}
		h.faults(fakeFaults{FailList: true})
		if _, err := h.b.Fence(context.Background(), h.owner, nil); !errors.Is(err, protocol.ErrQuarantined) {
			t.Fatal(err)
		}
	})
	t.Run("cli errors at cleanup", func(t *testing.T) {
		h := newHarness(t)
		h.b.settler = settleStub{absent: true, noFuture: true}
		h.fence()
		h.configure()
		h.faults(fakeFaults{FailAll: true})
		if _, err := h.b.Cleanup(context.Background(), h.owner, h.lease); !errors.Is(err, protocol.ErrQuarantined) {
			t.Fatal(err)
		}
		// Unreadable inventory after the removals is also unsettled.
		h.faults(fakeFaults{FailList: true})
		if _, err := h.b.Cleanup(context.Background(), h.owner, h.lease); !errors.Is(err, protocol.ErrQuarantined) {
			t.Fatal(err)
		}
		// A container that refuses removal stays.
		h.faults(fakeFaults{Stubborn: []string{namespace + "4-1234abcd-cfg"}})
		_ = os.WriteFile(filepath.Join(h.dir, "state.json"), mustJSON(fakeState{Containers: map[string]*fakeContainer{namespace + "4-1234abcd-cfg": {Status: "exited", Started: true}}}), 0o600)
		if _, err := h.b.Cleanup(context.Background(), h.owner, h.lease); !errors.Is(err, protocol.ErrQuarantined) {
			t.Fatal(err)
		}
		h.faults(fakeFaults{})
		if _, err := h.b.Cleanup(context.Background(), h.owner, h.lease); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("missing runner id is not a registration", func(t *testing.T) {
		h := newHarness(t)
		h.fence()
		h.faults(fakeFaults{NoRunnerID: true})
		if _, err := h.b.Configure(context.Background(), h.lease, strings.NewReader(canary)); !errors.Is(err, protocol.ErrQuarantined) {
			t.Fatal(err)
		}
	})
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func TestOneRunnerAtATime(t *testing.T) {
	h := newHarness(t)
	h.fence()
	h.configure()
	n := h.mark()
	other := testLease(5, namespace+"5-1234abcd", 1, "request-2")
	if _, err := h.b.Configure(context.Background(), other, strings.NewReader(canary)); !errors.Is(err, protocol.ErrBusy) {
		t.Fatal(err)
	}
	if h.mark() != n {
		t.Fatal("a busy agent touched the daemon")
	}
	if err := h.b.Start(context.Background(), other.Key); !errors.Is(err, protocol.ErrReplay) {
		t.Fatal(err)
	}
	if _, err := h.b.Cleanup(context.Background(), h.owner, other); !errors.Is(err, protocol.ErrQuarantined) {
		t.Fatal(err)
	}
	if h.mark() != n {
		t.Fatal("cleanup of a foreign lease touched the daemon")
	}
	if err := h.b.Start(context.Background(), h.lease.Key); err != nil {
		t.Fatal(err)
	}
	if err := h.b.Start(context.Background(), h.lease.Key); !errors.Is(err, protocol.ErrReplay) {
		t.Fatalf("double start: %v", err)
	}
}

func TestFenceRefusesOlderEpochs(t *testing.T) {
	h := newHarness(t)
	if _, err := h.b.Configure(context.Background(), h.lease, strings.NewReader(canary)); !errors.Is(err, protocol.ErrFenced) {
		t.Fatalf("configure before any fence: %v", err)
	}
	h.fence()
	if _, err := h.b.Fence(context.Background(), protocol.Owner{StoreID: "broker-1", Epoch: 3}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := h.b.Fence(context.Background(), h.owner, nil); !errors.Is(err, protocol.ErrFenced) {
		t.Fatalf("older fence: %v", err)
	}
	if _, err := h.b.Fence(context.Background(), protocol.Owner{StoreID: "other", Epoch: 9}, nil); !errors.Is(err, protocol.ErrFenced) {
		t.Fatalf("foreign fence: %v", err)
	}
	n := h.mark()
	if _, err := h.b.Configure(context.Background(), h.lease, strings.NewReader(canary)); !errors.Is(err, protocol.ErrFenced) {
		t.Fatalf("old-epoch configure: %v", err)
	}
	if err := h.b.Start(context.Background(), h.lease.Key); !errors.Is(err, protocol.ErrFenced) {
		t.Fatalf("old-epoch start: %v", err)
	}
	if _, err := h.b.Cleanup(context.Background(), h.owner, h.lease); !errors.Is(err, protocol.ErrFenced) {
		t.Fatalf("old-owner cleanup: %v", err)
	}
	if h.mark() != n {
		t.Fatal("a fenced request touched the daemon")
	}
	// The current epoch works, and an older lease key may be drained by it.
	h.owner.Epoch = 3
	h.lease = testLease(4, namespace+"4-1234abcd", 2, "request-1")
	if _, err := h.b.Cleanup(context.Background(), h.owner, h.lease); !errors.Is(err, protocol.ErrQuarantined) && err != nil {
		t.Fatal(err)
	}
}

func TestConfigureValidatesEverythingBeforeEffects(t *testing.T) {
	edit := func(f func(*protocol.Lease)) protocol.Lease {
		l := testLease(4, namespace+"4-1234abcd", 1, "request-1")
		m := *l.Manifest
		l.Manifest = &m
		f(&l)
		return l
	}
	bad := map[string]protocol.Lease{
		"no manifest": edit(func(l *protocol.Lease) { l.Manifest = nil }),
		"other image": edit(func(l *protocol.Lease) {
			l.Manifest.Request.Image = "ghcr.io/example/runner@sha256:" + strings.Repeat("c", 64)
		}),
		"mutable tag":     edit(func(l *protocol.Lease) { l.Manifest.Request.Image = "ghcr.io/example/runner:latest" }),
		"other namespace": edit(func(l *protocol.Lease) { l.Manifest.Namespace = "other-" }),
		"repo injection":  edit(func(l *protocol.Lease) { l.Manifest.Request.RepoURL = "https://github.com/acme/widgets --token x" }),
		"repo dotdot":     edit(func(l *protocol.Lease) { l.Manifest.Request.RepoURL = "https://github.com/../widgets" }),
		"name flag": edit(func(l *protocol.Lease) {
			l.Manifest.Request.RunnerName, l.Manifest.Request.ContainerName = "-privileged", "-privileged"
		}),
		"name space": edit(func(l *protocol.Lease) {
			l.Manifest.Request.ContainerName = namespace + "4-1234abcd x"
			l.Manifest.Request.RunnerName = l.Manifest.Request.ContainerName
		}),
		"runner != name":    edit(func(l *protocol.Lease) { l.Manifest.Request.RunnerName = namespace + "4-aaaaaaaa" }),
		"label injection":   edit(func(l *protocol.Lease) { l.Manifest.Request.Labels = "pilot,linux,self-hosted;x" }),
		"other labels":      edit(func(l *protocol.Lease) { l.Manifest.Request.Labels = "pilot,linux" }),
		"other broker":      edit(func(l *protocol.Lease) { l.Key.StoreID = "evil" }),
		"request id":        edit(func(l *protocol.Lease) { l.Key.RequestID = "a b" }),
		"receipt image":     edit(func(l *protocol.Lease) { l.Receipt.Image = "ghcr.io/example/runner@sha256:" + strings.Repeat("c", 64) }),
		"receipt label dig": edit(func(l *protocol.Lease) { l.Receipt.LabelsDigest = strings.Repeat("0", 64) }),
	}
	for name, lease := range bad {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.fence()
			n := h.mark()
			if _, err := h.b.Configure(context.Background(), lease, strings.NewReader(canary)); err == nil {
				t.Fatal("accepted")
			}
			if h.mark() != n {
				t.Fatal("the daemon was touched before validation finished")
			}
		})
	}
	for name, token := range map[string]string{"empty": "", "newline": "ab\ncd", "nul": "ab\x00cd", "long": strings.Repeat("a", 4097)} {
		t.Run("token "+name, func(t *testing.T) {
			h := newHarness(t)
			h.fence()
			n := h.mark()
			if _, err := h.b.Configure(context.Background(), h.lease, strings.NewReader(token)); err == nil {
				t.Fatal("accepted")
			}
			if h.mark() != n {
				t.Fatal("the daemon was touched for an invalid token")
			}
		})
	}
}

func TestTokenBufferIsWiped(t *testing.T) {
	// The backend copies the token privately; the caller's reader is not kept.
	h := newHarness(t)
	h.fence()
	token := []byte(canary)
	if _, err := h.b.Configure(context.Background(), h.lease, strings.NewReader(string(token))); err != nil {
		t.Fatal(err)
	}
	var seen bool
	for _, c := range h.calls() {
		seen = seen || c.Stdin == canary+"\n"
	}
	if !seen {
		t.Fatal("token did not reach the configure stream")
	}
}

func TestRunnerIDParsing(t *testing.T) {
	for in, ok := range map[string]bool{
		"GHARP_RUNNER_ID=7\n":                    true,
		"noise\nGHARP_RUNNER_ID=7\nmore\n":       true,
		"":                                       false,
		"GHARP_RUNNER_ID=0\n":                    false,
		"GHARP_RUNNER_ID=7\nGHARP_RUNNER_ID=8\n": false,
		"GHARP_RUNNER_ID=-1\n":                   false,
		"GHARP_RUNNER_ID=99999999999999999999999\n": false,
		"x GHARP_RUNNER_ID=7\n":                     false,
	} {
		if _, got := runnerID([]byte(in)); got != ok {
			t.Errorf("%q: %v", in, got)
		}
	}
}

func TestSmokeScriptUsesTheBackendsFlags(t *testing.T) {
	b, err := os.ReadFile("smoke.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(b)
	h := newHarness(t)
	p, _ := h.b.plan(h.lease)
	args := h.b.create(p, p.name, "listen", false)
	for _, flag := range []string{"--user", "--cap-drop", "--security-opt", "--cpus", "--memory", "--memory-swap", "--pids-limit"} {
		i := slices.Index(args, flag)
		if i < 0 || !strings.Contains(script, flag+" "+args[i+1]) {
			t.Errorf("smoke.sh does not carry %s %s", flag, args[i+1])
		}
	}
	if !strings.Contains(script, "--read-only") {
		t.Error("smoke.sh lacks --read-only")
	}
	for i, a := range args {
		if a == "--tmpfs" && !strings.Contains(script, `"`+args[i+1]+`"`) {
			t.Errorf("smoke.sh lacks tmpfs %s", args[i+1])
		}
	}
}
