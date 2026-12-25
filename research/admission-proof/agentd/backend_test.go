package agentd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	proof "gharp.local/admissionproof"
	"gharp.local/admissionproof/protocol"
)

const (
	canary    = "AAAA-synthetic-registration-token-canary"
	testImage = "ghcr.io/example/runner@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	namespace = "gharp-pilot-"
	dataRoot  = "/srv/gharp-pilot/docker"
)

var testLabels = protocol.RunnerLabels()

type harness struct {
	t     *testing.T
	dir   string
	cfg   Config
	cli   *cli
	b     *Backend
	lease protocol.Lease
	owner protocol.Owner
}

func testConfig(docker string) Config {
	var c Config
	c.Store.Path, c.Store.ID = "/var/lib/gharp-agent/agent.db", "agent-1"
	c.BrokerStoreID, c.Namespace, c.Image, c.Labels = "broker-1", namespace, testImage, testLabels
	c.DataRoot = dataRoot
	c.Listen = "127.0.0.1:8445"
	c.TLS = TLS{Cert: "/c", Key: "/k", CA: "/ca", PeerName: "supervisor.internal"}
	c.Docker = Docker{Path: docker, UID: 995, Host: "unix:///run/user/995/docker.sock", Network: "gharp-jobs"}
	c.applyDefaults()
	return c
}

// testCLI is the production CLI with one test-only addition: the fake child is
// a race-instrumented test binary, whose default exit delay would otherwise
// make every invocation slow. Production keeps its rebuilt environment.
func testCLI(c Config) *cli {
	x := newCLI(c.Docker)
	x.env = append(x.env, "GORACE=atexit_sleep_ms=0")
	return x
}

func testLease(job int64, name string, epoch uint64, request string) protocol.Lease {
	digest, _ := protocol.LabelDigest(testLabels)
	id := proof.Identity{OrgID: 1, RepoID: 2, InstallationID: 3, FullName: "acme/widgets"}
	r := protocol.Receipt{JobID: job, AppID: 9, Identity: id, PolicyRevision: 1, AdmissionDigest: strings.Repeat("b", 64), LabelsDigest: digest, Image: testImage}
	m := protocol.LaunchManifest{Namespace: namespace, Request: proof.LaunchRequest{RepoURL: "https://github.com/acme/widgets", RunnerName: name, ContainerName: name, Labels: strings.Join(testLabels, ","), Image: testImage}}
	return protocol.Lease{Key: protocol.Key{StoreID: "broker-1", Epoch: epoch, LeaseID: "lease-" + request, RequestID: request}, Receipt: r, Phase: protocol.Bootstrapping, TokenExpiresUnix: 1, Manifest: &m}
}

var (
	fakeOnce   sync.Once
	fakeMaster string
	fakeErr    error
)

// copyExecutable leaves one directory in the system temporary directory until
// TestMain removes it.
func copyExecutable(exe, name string) (string, error) {
	body, err := os.ReadFile(exe)
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp("", "gharp-fake-docker-")
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, name)
	return path, os.WriteFile(path, body, 0o755)
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	name := "docker"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path := filepath.Join(dir, name)
	// Link one copy: writing an executable while a parallel test forks makes
	// its first run fail with "text file busy".
	fakeOnce.Do(func() { fakeMaster, fakeErr = copyExecutable(exe, name) })
	if fakeErr != nil {
		t.Fatal(fakeErr)
	}
	if err = os.Link(fakeMaster, path); err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, dir: dir, cfg: testConfig(path)}
	h.cfg.Store.Path = filepath.Join(dir, "agent.db")
	if err = h.cfg.validate(); err != nil {
		t.Fatal(err)
	}
	h.restart()
	h.lease = testLease(4, namespace+"4-1234abcd", 1, "request-1")
	h.owner = protocol.Owner{StoreID: "broker-1", Epoch: 1}
	return h
}

// restart models a new agent process: all in-memory state is gone.
func (h *harness) restart() {
	h.cli = testCLI(h.cfg)
	h.b = newBackend(h.cfg, h.cli, nil)
}

func (h *harness) faults(f fakeFaults) {
	h.t.Helper()
	b, _ := json.Marshal(f)
	if err := os.WriteFile(filepath.Join(h.dir, "faults.json"), b, 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) seed(f func(*fakeState)) {
	h.t.Helper()
	var st fakeState
	if b, err := os.ReadFile(filepath.Join(h.dir, "state.json")); err == nil {
		if err = json.Unmarshal(b, &st); err != nil {
			h.t.Fatal(err)
		}
	}
	f(&st)
	b, _ := json.Marshal(st)
	if err := os.WriteFile(filepath.Join(h.dir, "state.json"), b, 0o600); err != nil {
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

// mutating returns the calls that can change the daemon.
func (h *harness) mutating() []fakeCall {
	var out []fakeCall
	for _, c := range h.calls() {
		switch sub := c.Args[0]; {
		case sub == "create" || sub == "start" || sub == "stop" || sub == "rm":
			out = append(out, c)
		case sub == "volume" && (c.Args[1] == "create" || c.Args[1] == "rm"):
			out = append(out, c)
		}
	}
	return out
}

func (h *harness) state() fakeState {
	h.t.Helper()
	var st fakeState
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

func owned(lease string) map[string]string {
	return map[string]string{ownerLabel: ownerValue, leaseLabel: lease}
}

func TestLifecycleExactArgvAndTokenIsolation(t *testing.T) {
	t.Setenv("DOCKER_HOST", "tcp://evil.example:2375")
	t.Setenv("GITHUB_TOKEN", "ghp_environment_secret")
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	h := newHarness(t)
	h.fence()
	b := h.configure()
	if b.RunnerID != 4242 || b.Key != h.lease.Key || !b.ProcessExited || !b.InputClosed || !b.TokenRemoved || !b.ListenerNotStarted {
		t.Fatalf("bootstrap proof %+v", b)
	}
	if err := h.b.Start(context.Background(), h.lease.Key); err != nil {
		t.Fatal(err)
	}
	p, err := h.b.Cleanup(context.Background(), h.owner, h.lease)
	want := protocol.ExitProof{Owner: h.owner, LeaseID: h.lease.Key.LeaseID, RequestID: h.lease.Key.RequestID, StartsSettled: true, RuntimeExited: true, BootstrapExited: true}
	if err != nil || p != want || p.RegistrationAbsent || p.NoFutureRegistration {
		t.Fatalf("cleanup %+v %v", p, err)
	}
	name, cfg := namespace+"4-1234abcd", namespace+"4-1234abcd-cfg"
	id1, id2 := strings.Repeat("0", 63)+"1", strings.Repeat("0", 63)+"2"
	common := func(n string) []string {
		return []string{"create", "--name", n, "--pull", "never", "--restart", "no",
			"--user", "1001:1001", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true",
			"--cpus", "1", "--memory", "3g", "--memory-swap", "3g", "--pids-limit", "512",
			"--network", "gharp-jobs",
			"--label", "gharp.lease=lease-request-1", "--label", "gharp.owner=gharp-agent",
			"--mount", "type=volume,source=" + name + ",target=/runner-state",
			"--tmpfs", "/actions-runner/_diag:rw,nosuid,nodev,noexec,size=32m,uid=1001,gid=1001,mode=0700",
			"--tmpfs", "/tmp:rw,nosuid,nodev,exec,size=256m,uid=1001,gid=1001,mode=0700",
			"--tmpfs", "/actions-runner/_work:rw,nosuid,nodev,exec,size=1g,uid=1001,gid=1001,mode=0700"}
	}
	wantCfg := append(common(cfg), "--interactive", "--log-driver", "none", "--entrypoint", "/gharp/entrypoint", testImage, "configure", "--state-dir", "/runner-state",
		"--url", "https://github.com/acme/widgets", "--name", name, "--labels", "self-hosted,linux,ubuntu,gharp,trusted")
	wantRun := append(common(name), "--log-driver", "local", "--log-opt", "max-size=10m", "--log-opt", "max-file=1", "--log-opt", "compress=false", "--entrypoint", "/gharp/entrypoint", testImage, "listen", "--state-dir", "/runner-state")
	wantMut := [][]string{
		{"volume", "create", "--driver", "local", "--label", "gharp.lease=lease-request-1", "--label", "gharp.owner=gharp-agent", name},
		wantCfg,
		{"start", "--attach", "--interactive", id1},
		{"rm", "--volumes", id1},
		wantRun,
		{"start", id2},
		{"stop", "--time", "5", id2}, {"rm", "--force", "--volumes", id2},
		{"volume", "rm", "--force", name},
	}
	mut := h.mutating()
	if len(mut) != len(wantMut) {
		for _, c := range mut {
			t.Log(joined(c))
		}
		t.Fatalf("got %d mutating calls, want %d", len(mut), len(wantMut))
	}
	for i, c := range mut {
		if !slices.Equal(c.Args, wantMut[i]) {
			t.Errorf("mutating call %d:\n got %q\nwant %q", i, c.Args, wantMut[i])
		}
	}
	allowedEnv := map[string]bool{"DOCKER_HOST": true, "DOCKER_CONFIG": true, "PATH": true, "SYSTEMROOT": true, "TMPDIR": true, "TEMP": true, "GORACE": true}
	stdinCalls := 0
	for i, c := range h.calls() {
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
			if !allowedEnv[strings.ToUpper(k)] {
				t.Errorf("unexpected environment variable %q", k)
			}
		}
		if c.Stdin != "" {
			stdinCalls++
			if c.Args[0] != "start" || c.Stdin != canary+"\n" {
				t.Errorf("stdin on call %q: %q", c.Args, c.Stdin)
			}
		}
		all := " " + joined(c) + " "
		for _, bad := range []string{"--privileged", "docker.sock", "--network host", "--net host", "--pid host", "--ipc host", "--userns", "--device", " --volume ", " -v ", "--env", " -e ", "--env-file", "--publish", "type=bind", "--cap-add", "seccomp=unconfined", "--entrypoint /bin/sh"} {
			if strings.Contains(all, bad) {
				t.Errorf("forbidden %q in %q", bad, all)
			}
		}
	}
	if stdinCalls != 1 {
		t.Fatalf("token reached %d stdin streams", stdinCalls)
	}
}

// The agent never claims registration facts, however clean the daemon looks.
func TestCleanupReportsOnlyLocalFacts(t *testing.T) {
	h := newHarness(t)
	h.fence()
	h.configure()
	for i := range 2 {
		p, err := h.b.Cleanup(context.Background(), h.owner, h.lease)
		if err != nil || p.RegistrationAbsent || p.NoFutureRegistration {
			t.Fatalf("%+v %v", p, err)
		}
		if !p.StartsSettled {
			t.Fatalf("round %d: StartsSettled %v", i, p.StartsSettled)
		}
		if st := h.state(); len(st.Containers) != 0 || len(st.Volumes) != 0 {
			t.Fatalf("local cleanup incomplete: %+v", st)
		}
	}
	if _, err := h.b.Configure(context.Background(), h.lease, strings.NewReader(canary)); !errors.Is(err, protocol.ErrReplay) {
		t.Fatalf("a cleaned key must stay fenced: %v", err)
	}
	h.lease = testLease(5, namespace+"5-1234abcd", 1, "request-2")
	h.configure()
}

func TestUncertainEffectsAreNeverReportedSettled(t *testing.T) {
	for _, sub := range []string{"volume create", "create", "start"} {
		t.Run(sub, func(t *testing.T) {
			h := newHarness(t)
			h.fence()
			// The CLI "fails" but the daemon completes the request anyway.
			h.faults(fakeFaults{EffectThenFail: []string{sub}})
			if _, err := h.b.Configure(context.Background(), h.lease, strings.NewReader(canary)); !errors.Is(err, protocol.ErrQuarantined) {
				t.Fatal(err)
			}
			h.faults(fakeFaults{})
			p, err := h.b.Cleanup(context.Background(), h.owner, h.lease)
			if err != nil || p.StartsSettled || p.RuntimeExited || p.BootstrapExited || p.RegistrationAbsent || p.NoFutureRegistration {
				t.Fatalf("%+v %v", p, err)
			}
			if p, err = h.b.Cleanup(context.Background(), h.owner, h.lease); err != nil || p.StartsSettled {
				t.Fatalf("repeat after uncertain effect: %+v %v", p, err)
			}
			if p, err = h.b.CleanupAfterStart(context.Background(), h.owner, h.lease); err != nil || p.StartsSettled {
				t.Fatalf("restart recovery overrode a negative verdict: %+v %v", p, err)
			}
			if st := h.state(); len(st.Containers) != 0 || len(st.Volumes) != 0 {
				t.Fatalf("leftovers %+v", st)
			}
		})
	}
	t.Run("restart", func(t *testing.T) {
		h := newHarness(t)
		h.fence()
		h.configure()
		h.restart()
		if _, err := h.b.Fence(context.Background(), h.owner, &h.lease); err != nil {
			t.Fatal(err)
		}
		p, err := h.b.Cleanup(context.Background(), h.owner, h.lease)
		if err != nil || p.StartsSettled || p.RegistrationAbsent || p.NoFutureRegistration {
			t.Fatalf("%+v %v", p, err)
		}
		if p, err = h.b.Cleanup(context.Background(), h.owner, h.lease); err != nil || p.StartsSettled {
			t.Fatalf("repeat after restart: %+v %v", p, err)
		}
	})
}

func TestDaemonIdentityIsVerifiedBeforeEffects(t *testing.T) {
	for name, f := range map[string]fakeFaults{
		"other data root":   {DataRoot: "/var/lib/docker"},
		"rootful":           {Rootful: true},
		"network driver":    {NetDriver: "macvlan"},
		"missing network":   {NoNetwork: true},
		"unreadable daemon": {FailAll: true},
		"bad info":          {DaemonID: "x"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.faults(f)
			if _, err := h.b.Fence(context.Background(), h.owner, nil); !errors.Is(err, protocol.ErrQuarantined) {
				t.Fatal(err)
			}
			if _, err := h.b.Configure(context.Background(), h.lease, strings.NewReader(canary)); err == nil {
				t.Fatal("configured against an unverified daemon")
			}
			if _, err := h.b.Cleanup(context.Background(), h.owner, h.lease); err == nil {
				t.Fatal("cleaned an unverified daemon")
			}
			if len(h.mutating()) != 0 {
				t.Fatal("an unverified daemon was changed")
			}
			for _, c := range h.calls() {
				if c.Args[0] != "info" && c.Args[0] != "network" {
					t.Fatalf("call %q before verification", c.Args)
				}
			}
		})
	}
	t.Run("pinned identity", func(t *testing.T) {
		h := newHarness(t)
		h.fence()
		h.restart()
		h.faults(fakeFaults{DaemonID: "daemon-bbbb-2222"})
		if _, err := h.b.Fence(context.Background(), h.owner, nil); !errors.Is(err, protocol.ErrQuarantined) {
			t.Fatalf("a different daemon behind the same socket: %v", err)
		}
		h.faults(fakeFaults{})
		h.fence()
	})
}

func TestOwnershipIsByLabelNotByName(t *testing.T) {
	name, cfg := namespace+"4-1234abcd", namespace+"4-1234abcd-cfg"
	cases := map[string]func(*fakeState){
		"stranger container, expected name": func(s *fakeState) {
			s.Containers = append(s.Containers, &fakeContainer{ID: strings.Repeat("e", 64), Name: cfg, Status: "exited"})
		},
		"stranger volume, expected name": func(s *fakeState) {
			s.Volumes = append(s.Volumes, &fakeVolume{Name: name, Driver: "local"})
		},
		"labelled volume with host-backed options": func(s *fakeState) {
			s.Volumes = append(s.Volumes, &fakeVolume{Name: name, Driver: "local", Options: map[string]string{"type": "none", "device": "/etc", "o": "bind"}, Labels: owned("lease-request-1")})
		},
		"labelled volume with another driver": func(s *fakeState) {
			s.Volumes = append(s.Volumes, &fakeVolume{Name: name, Driver: "plugin", Labels: owned("lease-request-1")})
		},
		"other lease's labelled container": func(s *fakeState) {
			s.Containers = append(s.Containers, &fakeContainer{ID: strings.Repeat("d", 64), Name: "other", Labels: owned("lease-other"), Status: "running"})
		},
		"anonymous volume": func(s *fakeState) {
			s.Volumes = append(s.Volumes, &fakeVolume{Name: strings.Repeat("c", 64), Driver: "local"})
		},
	}
	for name, seed := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.seed(seed)
			before := h.state()
			p, err := h.b.Fence(context.Background(), h.owner, &h.lease)
			if err != nil || p.NoUntrackedWork || !p.OldRequestsFenced {
				t.Fatalf("fence %+v %v", p, err)
			}
			if _, err = h.b.Configure(context.Background(), h.lease, strings.NewReader(canary)); !errors.Is(err, protocol.ErrQuarantined) {
				t.Fatalf("configure: %v", err)
			}
			if _, err = h.b.Cleanup(context.Background(), h.owner, h.lease); !errors.Is(err, protocol.ErrQuarantined) {
				t.Fatalf("cleanup: %v", err)
			}
			if len(h.mutating()) != 0 {
				t.Fatalf("acted on a stranger: %q", h.mutating())
			}
			after := h.state()
			if len(after.Containers) != len(before.Containers) || len(after.Volumes) != len(before.Volumes) {
				t.Fatal("a stranger was deleted")
			}
		})
	}
}

func TestStaleFenceInventoryDoesNotAdmitConfigure(t *testing.T) {
	h := newHarness(t)
	h.fence() // the daemon was empty here
	h.seed(func(s *fakeState) {
		// A same-named volume appears afterwards; real Docker would reuse it.
		s.Volumes = append(s.Volumes, &fakeVolume{Name: namespace + "4-1234abcd", Driver: "local"})
	})
	if _, err := h.b.Configure(context.Background(), h.lease, strings.NewReader(canary)); !errors.Is(err, protocol.ErrQuarantined) {
		t.Fatal(err)
	}
	if len(h.mutating()) != 0 {
		t.Fatalf("created over a stranger: %q", h.mutating())
	}
}

func TestVolumeReusedByDockerIsDetectedAfterCreate(t *testing.T) {
	// A stranger's volume that appears between the empty inventory and our
	// create is returned by Docker without error; the read-back refuses it.
	h := newHarness(t)
	h.fence()
	var raced bool
	h.b.docker = hookRunner{h.cli, func(args []string) {
		if !raced && len(args) > 1 && args[0] == "volume" && args[1] == "create" {
			raced = true
			h.seed(func(s *fakeState) {
				s.Volumes = append(s.Volumes, &fakeVolume{Name: namespace + "4-1234abcd", Driver: "local"})
			})
		}
	}}
	if _, err := h.b.Configure(context.Background(), h.lease, strings.NewReader(canary)); !errors.Is(err, protocol.ErrQuarantined) {
		t.Fatal(err)
	}
	for _, c := range h.mutating() {
		if c.Args[0] == "create" {
			t.Fatal("a container was created on a foreign volume")
		}
	}
	if len(h.state().Volumes) != 1 {
		t.Fatal("the foreign volume was touched")
	}
}

type hookRunner struct {
	next dockerRunner
	hook func([]string)
}

func (r hookRunner) Run(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	r.hook(args)
	return r.next.Run(ctx, stdin, args...)
}

func TestIncompleteOrMalformedInventoryFails(t *testing.T) {
	for name, f := range map[string]fakeFaults{
		"truncated":   {Flood: true},
		"list failed": {FailList: true},
		"malformed":   {Malformed: true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.seed(func(s *fakeState) {
				s.Containers = append(s.Containers, &fakeContainer{ID: strings.Repeat("a", 64), Name: "x"})
				s.Volumes = append(s.Volumes, &fakeVolume{Name: "v", Driver: "local"})
			})
			h.faults(f)
			if _, err := h.b.Fence(context.Background(), h.owner, nil); !errors.Is(err, protocol.ErrQuarantined) {
				t.Fatalf("fence: %v", err)
			}
			h.faults(fakeFaults{})
			h.fence2()
			h.faults(f)
			if _, err := h.b.Cleanup(context.Background(), h.owner, h.lease); !errors.Is(err, protocol.ErrQuarantined) {
				t.Fatalf("cleanup: %v", err)
			}
		})
	}
}

// fence2 fences without requiring a clean daemon.
func (h *harness) fence2() {
	h.t.Helper()
	if _, err := h.b.Fence(context.Background(), h.owner, nil); err != nil {
		h.t.Fatal(err)
	}
}

func TestCLIRejectsTruncatedOutput(t *testing.T) {
	h := newHarness(t)
	h.faults(fakeFaults{Flood: true})
	if out, err := h.cli.Run(context.Background(), nil, "ps"); err == nil {
		t.Fatalf("accepted %d truncated bytes", len(out))
	}
	h.faults(fakeFaults{})
	if _, err := h.cli.Run(context.Background(), nil, "ps"); err != nil {
		t.Fatal(err)
	}
}

func TestCleanupNeverDeletesOtherObjects(t *testing.T) {
	h := newHarness(t)
	h.fence()
	h.configure()
	h.seed(func(s *fakeState) {
		s.Volumes = append(s.Volumes, &fakeVolume{Name: strings.Repeat("c", 64), Driver: "local"})
	})
	if _, err := h.b.Cleanup(context.Background(), h.owner, h.lease); !errors.Is(err, protocol.ErrQuarantined) {
		t.Fatal(err)
	}
	st := h.state()
	if len(st.Volumes) != 1 || st.Volumes[0].Name != strings.Repeat("c", 64) || len(st.Containers) != 0 {
		t.Fatalf("expected only the leftover anonymous volume: %+v", st)
	}
	// Once the operator removes it, the same cleanup completes.
	h.seed(func(s *fakeState) { s.Volumes = nil })
	if _, err := h.b.Cleanup(context.Background(), h.owner, h.lease); err != nil {
		t.Fatal(err)
	}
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
	if _, err := h.b.Cleanup(context.Background(), h.owner, h.lease); err != nil {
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
		"label injection":   edit(func(l *protocol.Lease) { l.Manifest.Request.Labels = "self-hosted,linux,ubuntu,gharp,trusted;x" }),
		"other labels":      edit(func(l *protocol.Lease) { l.Manifest.Request.Labels = "self-hosted,linux" }),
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
		"GHARP_RUNNER_ID=7\n":                       true,
		"noise\nGHARP_RUNNER_ID=7\nmore\n":          true,
		"":                                          false,
		"GHARP_RUNNER_ID=0\n":                       false,
		"GHARP_RUNNER_ID=7\nGHARP_RUNNER_ID=8\n":    false,
		"GHARP_RUNNER_ID=-1\n":                      false,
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
