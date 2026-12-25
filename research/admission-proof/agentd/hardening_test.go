package agentd

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gharp.local/admissionproof/protocol"
)

func TestStartRequiresExactlyTheLeasesVolume(t *testing.T) {
	for name, f := range map[string]func(*fakeState){
		"missing":     func(s *fakeState) { s.Volumes = nil },
		"other lease": func(s *fakeState) { s.Volumes[0].Labels = owned("lease-other") },
		"other name":  func(s *fakeState) { s.Volumes[0].Name = "elsewhere" },
		"extra volume": func(s *fakeState) {
			s.Volumes = append(s.Volumes, &fakeVolume{Name: "extra", Driver: "local", Labels: owned("lease-request-1")})
		},
		"unlabelled": func(s *fakeState) { s.Volumes[0].Labels = nil },
		"not plain":  func(s *fakeState) { s.Volumes[0].Options = map[string]string{"device": "/"} },
		"not local":  func(s *fakeState) { s.Volumes[0].Driver = "plugin" },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.fence()
			h.configure()
			h.seed(f)
			before := len(h.mutating())
			if err := h.b.Start(context.Background(), h.lease.Key); !errors.Is(err, protocol.ErrQuarantined) {
				t.Fatalf("start: %v", err)
			}
			if len(h.mutating()) != before {
				t.Fatalf("a mutating call before refusing: %q", h.mutating()[before:])
			}
		})
	}
}

func TestDefaultConfigurationLoadsAndRunsTheLifecycle(t *testing.T) {
	c := testConfig(filepath.Join(os.TempDir(), "docker"))
	got, err := LoadConfig(writeConfig(t, c))
	if err != nil || got.Docker.NetworkDriver != "bridge" {
		t.Fatalf("%v", err)
	}
	h := newHarness(t)
	h.fence()
	h.configure()
	if err := h.b.Start(context.Background(), h.lease.Key); err != nil {
		t.Fatal(err)
	}
	if _, err := h.b.Cleanup(context.Background(), h.owner, h.lease); err != nil {
		t.Fatal(err)
	}
	st := h.state()
	if len(st.Containers) != 0 || len(st.Volumes) != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestNetworkIdentityIsValidatedAndPinned(t *testing.T) {
	for name, f := range map[string]fakeFaults{
		"short id":   {NetID: "abc"},
		"upper id":   {NetID: strings.Repeat("A", 64)},
		"not bridge": {NetDriver: "overlay"},
		"empty":      {NetDriver: "|"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.faults(f)
			if _, err := h.b.Fence(context.Background(), h.owner, nil); !errors.Is(err, protocol.ErrQuarantined) {
				t.Fatal(err)
			}
			if _, err := os.Stat(h.cfg.Store.Path + ".network"); err == nil {
				t.Fatal("pinned an invalid id")
			}
		})
	}
	t.Run("pin survives a restart", func(t *testing.T) {
		h := newHarness(t)
		h.fence()
		b, err := os.ReadFile(h.cfg.Store.Path + ".network")
		if err != nil || strings.TrimSpace(string(b)) != strings.Repeat("0", 61)+"abc" {
			t.Fatalf("%q %v", b, err)
		}
		h.restart()
		h.fence()
		h.restart()
		h.faults(fakeFaults{NetID: strings.Repeat("d", 64)})
		n := h.mark()
		if _, err := h.b.Fence(context.Background(), h.owner, nil); !errors.Is(err, protocol.ErrQuarantined) {
			t.Fatalf("a recreated network: %v", err)
		}
		if _, err := h.b.Configure(context.Background(), h.lease, strings.NewReader(canary)); err == nil {
			t.Fatal("configured on a different network")
		}
		if _, err := h.b.Cleanup(context.Background(), h.owner, h.lease); err == nil {
			t.Fatal("cleaned through a different network")
		}
		if len(h.mutating()) != 0 {
			t.Fatalf("mutated: %q", h.mutating())
		}
		for _, c := range h.calls()[n:] {
			if c.Args[0] != "info" && c.Args[0] != "network" {
				t.Fatalf("call %q after the identity changed", c.Args)
			}
		}
		h.faults(fakeFaults{})
		h.fence()
	})
}

func TestConfigRefusesHardeningMistakes(t *testing.T) {
	docker := filepath.Join(os.TempDir(), "docker")
	diag := func(size string, exec bool) func(*Config) {
		return func(c *Config) { c.Runner.Tmpfs = []Tmpfs{{Path: diagPath, Size: size, Exec: exec}} }
	}
	set := func(state, entry string, list ...Tmpfs) func(*Config) {
		return func(c *Config) {
			c.Runner.StateDir, c.Runner.Entrypoint, c.Runner.Tmpfs = state, entry, append(list, Tmpfs{Path: diagPath, Size: "32m"})
		}
	}
	bad := map[string]func(*Config){
		"overlay driver":       func(c *Config) { c.Docker.NetworkDriver = "overlay" },
		"macvlan driver":       func(c *Config) { c.Docker.NetworkDriver = "macvlan" },
		"diag size":            diag("64m", false),
		"diag exec":            diag("32m", true),
		"diag unit":            diag("32768k", false),
		"tmpfs inside state":   set("/runner-state", "/gharp/entrypoint", Tmpfs{Path: "/runner-state/x", Size: "1m"}),
		"tmpfs contains state": set("/data/state", "/gharp/entrypoint", Tmpfs{Path: "/data", Size: "1m"}),
		"tmpfs inside tmpfs":   set("/runner-state", "/gharp/entrypoint", Tmpfs{Path: "/tmp", Size: "1m"}, Tmpfs{Path: "/tmp/x", Size: "1m"}),
		"tmpfs contains tmpfs": set("/runner-state", "/gharp/entrypoint", Tmpfs{Path: "/tmp/x", Size: "1m"}, Tmpfs{Path: "/tmp", Size: "1m"}),
		"tmpfs inside _diag":   set("/runner-state", "/gharp/entrypoint", Tmpfs{Path: diagPath + "/x", Size: "1m"}),
		"tmpfs is entrypoint":  set("/runner-state", "/gharp/entrypoint", Tmpfs{Path: "/gharp/entrypoint", Size: "1m"}),
		"tmpfs contains entry": set("/runner-state", "/gharp/entrypoint", Tmpfs{Path: "/gharp", Size: "1m"}),
	}
	for name, f := range bad {
		t.Run(name, func(t *testing.T) {
			c := testConfig(docker)
			f(&c)
			if _, err := LoadConfig(writeConfig(t, c)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	t.Run("whole segments only", func(t *testing.T) {
		c := testConfig(docker)
		set("/runner-state", "/gharp/entrypoint", Tmpfs{Path: "/tmp", Size: "1m"}, Tmpfs{Path: "/tmpfoo", Size: "1m"}, Tmpfs{Path: "/runner", Size: "1m"}, Tmpfs{Path: "/gharpx", Size: "1m"})(&c)
		if _, err := LoadConfig(writeConfig(t, c)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("exact _diag is accepted", func(t *testing.T) {
		c := testConfig(docker)
		diag("32m", false)(&c)
		if _, err := LoadConfig(writeConfig(t, c)); err != nil {
			t.Fatal(err)
		}
	})
}

type stubRunner func(args []string) ([]byte, error)

func (s stubRunner) Run(_ context.Context, _ io.Reader, args ...string) ([]byte, error) {
	return s(args)
}

func TestListingErrorsFailClosed(t *testing.T) {
	long := []byte(strings.Repeat("a", 70<<10) + "\n")
	if l, err := lines(long); err == nil || l != nil {
		t.Fatalf("a line over the scanner limit: %d lines, %v", len(l), err)
	}
	if l, err := lines([]byte("a\r\n\nb\n")); err != nil || len(l) != 2 {
		t.Fatalf("%q %v", l, err)
	}
	if _, ok := runnerID(append([]byte("GHARP_RUNNER_ID=7\n"), long...)); ok {
		t.Fatal("a runner id accepted from output that could not be scanned")
	}
	for name, cmd := range map[string][]string{"containers": {"ps"}, "volumes": {"volume", "ls"}} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.b.docker = stubRunner(func(args []string) ([]byte, error) {
				switch {
				case slices.Equal(args[:min(len(args), len(cmd))], cmd):
					return long, nil
				case args[0] == "ps" || args[0] == "volume":
					return nil, nil
				}
				return h.cli.Run(context.Background(), nil, args...)
			})
			if _, err := h.b.Fence(context.Background(), h.owner, nil); !errors.Is(err, protocol.ErrQuarantined) {
				t.Fatalf("fence: %v", err)
			}
			if _, err := h.b.Cleanup(context.Background(), h.owner, h.lease); err == nil {
				t.Fatal("cleanup accepted an unscannable listing")
			}
		})
	}
}

func TestRepeatedInspectRowIsAnError(t *testing.T) {
	for name, seed := range map[string]func(*fakeState){
		"containers": func(s *fakeState) {
			s.Containers = []*fakeContainer{{ID: strings.Repeat("a", 64), Name: "x"}, {ID: strings.Repeat("b", 64), Name: "y"}}
		},
		"volumes": func(s *fakeState) {
			s.Volumes = []*fakeVolume{{Name: "v1", Driver: "local"}, {Name: "v2", Driver: "local"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.seed(seed)
			h.faults(fakeFaults{Repeat: true})
			if _, err := h.b.Fence(context.Background(), h.owner, nil); !errors.Is(err, protocol.ErrQuarantined) {
				t.Fatalf("fence: %v", err)
			}
			if _, err := h.b.Cleanup(context.Background(), h.owner, h.lease); err == nil {
				t.Fatal("cleanup")
			}
			if len(h.mutating()) != 0 {
				t.Fatalf("mutated: %q", h.mutating())
			}
			h.faults(fakeFaults{})
			h.fence2()
		})
	}
}

// smoke runs smoke.sh with a stub docker that only logs its calls.
func smoke(t *testing.T, path string, args ...string) (out string, code int, calls string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	stub := filepath.Join(dir, "docker")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\necho \"$*\" >> "+log+"\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	base := []string{"smoke.sh", "--image", testImage, "--uid", "995", "--data-root", dataRoot, "--docker", stub}
	cmd := exec.Command("/bin/sh", append(base, args...)...)
	cmd.Env = []string{"PATH=" + path}
	b, err := cmd.CombinedOutput()
	code = 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	c, _ := os.ReadFile(log)
	return string(b), code, string(c)
}

func TestSmokeScriptHardening(t *testing.T) {
	path := os.Getenv("PATH")
	store := filepath.Join(t.TempDir(), "agent.db")
	t.Run("dry run makes no docker call and names this run", func(t *testing.T) {
		out, code, calls := smoke(t, path, "--agent-store", store)
		if code != 0 || calls != "" || !strings.Contains(out, "Dry run only") {
			t.Fatalf("%d %q %q", code, out, calls)
		}
		again, _, _ := smoke(t, path, "--agent-store", store)
		suffix := func(s string) string {
			_, rest, _ := strings.Cut(s, "gharp-smoke-net-")
			return strings.Fields(rest)[0]
		}
		if !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(suffix(out)) || suffix(out) == suffix(again) {
			t.Fatalf("suffixes %q %q", suffix(out), suffix(again))
		}
	})
	t.Run("agent store is required", func(t *testing.T) {
		for _, a := range [][]string{nil, {"--agent-store", ""}, {"--agent-store", "relative/agent.db"}} {
			if out, code, calls := smoke(t, path, a...); code != 2 || calls != "" || !strings.Contains(out, "REFUSED") {
				t.Fatalf("%q: %d %q", a, code, out)
			}
		}
	})
	t.Run("refuses while the agent holds its lock", func(t *testing.T) {
		flock, err := exec.LookPath("flock")
		if err != nil {
			t.Skip("no flock")
		}
		lock := store + ".lock"
		if err = os.WriteFile(lock, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		holder := exec.Command(flock, lock, "sleep", "60")
		if err = holder.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = holder.Process.Kill(); _ = holder.Wait() }()
		for i := 0; exec.Command(flock, "-n", lock, "true").Run() == nil; i++ {
			if i > 200 {
				t.Fatal("the holder never took the lock")
			}
			time.Sleep(20 * time.Millisecond)
		}
		out, code, calls := smoke(t, path, "--agent-store", store, "--execute")
		if code != 2 || calls != "" || !strings.Contains(out, "holds") {
			t.Fatalf("%d %q %q", code, out, calls)
		}
	})
	t.Run("refuses root before creating the lock file", func(t *testing.T) {
		if _, err := exec.LookPath("flock"); err != nil {
			t.Skip("no flock")
		}
		store := filepath.Join(t.TempDir(), "agent.db")
		bin := t.TempDir()
		if err := os.WriteFile(filepath.Join(bin, "id"), []byte("#!/bin/sh\necho 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		out, code, calls := smoke(t, bin+string(os.PathListSeparator)+path, "--agent-store", store, "--execute")
		if code != 2 || calls != "" || !strings.Contains(out, "must not run as root") {
			t.Fatalf("%d %q %q", code, out, calls)
		}
		// A root-owned lock file would lock the agent's account out.
		if _, err := os.Stat(store + ".lock"); !os.IsNotExist(err) {
			t.Fatal("lock file created before the root check", err)
		}
	})
	t.Run("holds the agent lock until exit even when initially absent", func(t *testing.T) {
		real, err := exec.LookPath("flock")
		if err != nil {
			t.Skip("no flock")
		}
		store := filepath.Join(t.TempDir(), "agent.db")
		bin := t.TempDir()
		// The wrapper takes the lock as the script asks, then checks that an
		// independent open cannot take it while the script is alive.
		wrapper := "#!/bin/sh\n'" + real + "' \"$@\" || exit $?\nif '" + real + "' -n '" + store + ".lock' true; then echo LOCK_NOT_HELD >&2; else echo LOCK_HELD >&2; fi\n"
		if err := os.WriteFile(filepath.Join(bin, "flock"), []byte(wrapper), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bin, "id"), []byte("#!/bin/sh\necho 1000\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		out, code, calls := smoke(t, bin+string(os.PathListSeparator)+path, "--agent-store", store, "--execute")
		if code != 2 || calls != "" || !strings.Contains(out, "LOCK_HELD") || strings.Contains(out, "LOCK_NOT_HELD") {
			t.Fatalf("%d %q %q", code, out, calls)
		}
		if err := exec.Command(real, "-n", store+".lock", "true").Run(); err != nil {
			t.Fatal("lock was not released on exit", err)
		}
	})
	t.Run("refuses when flock is missing", func(t *testing.T) {
		bin := t.TempDir()
		if err := os.WriteFile(store+".lock", nil, 0o600); err != nil {
			t.Fatal(err)
		}
		for _, tool := range []string{"grep", "od", "tr", "cat"} {
			p, err := exec.LookPath(tool)
			if err != nil {
				t.Skip(tool)
			}
			if err = os.Symlink(p, filepath.Join(bin, tool)); err != nil {
				t.Fatal(err)
			}
		}
		out, code, calls := smoke(t, bin, "--agent-store", store, "--execute")
		if code != 2 || calls != "" || !strings.Contains(out, "flock is missing") {
			t.Fatalf("%d %q %q", code, out, calls)
		}
	})
	t.Run("script text", func(t *testing.T) {
		b, _ := os.ReadFile("smoke.sh")
		s := string(b)
		for _, want := range []string{"trap 'exit 130' INT", "trap 'exit 143' TERM", "trap cleanup EXIT", `{{.Driver}}`, `= local ]`} {
			if !strings.Contains(s, want) {
				t.Errorf("smoke.sh lacks %q", want)
			}
		}
		if strings.Contains(s, "gharp.smoke=1") || strings.Contains(s, `= 1 ]`) {
			t.Error("a fixed label value is left")
		}
	})
}

// Only a CLI that exited by itself with the daemon's answer may open the check
// for a refused launch.
func TestCLIRecognisesTheDaemonsAnswer(t *testing.T) {
	for name, c := range map[string]struct {
		f    fakeFaults
		want bool
	}{
		"answered":      {fakeFaults{Refuse: []string{"volume create"}}, true},
		"killed":        {fakeFaults{Refuse: []string{"volume create"}, RefuseKilled: true}, false},
		"truncated":     {fakeFaults{Refuse: []string{"volume create"}, RefuseFlood: true}, false},
		"other failure": {fakeFaults{Fail: []string{"volume create"}}, false},
		"other text":    {fakeFaults{Refuse: []string{"volume create"}, RefuseText: "failed to connect to the docker API"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.faults(c.f)
			_, err := h.cli.Run(context.Background(), nil, "volume", "create", "v")
			if !errors.Is(err, errDocker) || errors.Is(err, errDaemonAnswered) != c.want {
				t.Fatal(err)
			}
			if strings.Contains(err.Error(), "synthetic-refusal") {
				t.Fatal("the daemon's text escaped")
			}
		})
	}
}
