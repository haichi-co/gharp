package agentd

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
)

// realRunner drives the real CLI. It changes only what a CI daemon cannot
// supply: the rootless identity, and the runner image's entrypoint, which a
// shell script in a small image stands in for. Once, it also spoils one call so
// that the real daemon refuses it.
type realRunner struct {
	next    dockerRunner
	image   string
	mu      sync.Mutex
	refuse  string // the step still to spoil
	refused []string
}

func (r *realRunner) Run(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	if args[0] == "info" {
		return []byte("daemon-real-test|" + dataRoot + `|["name=rootless"]` + "\n"), nil
	}
	if args[0] == "create" {
		i := slices.Index(args, "--entrypoint")
		script := "sleep 600"
		listen := args[i+3] == "listen"
		if !listen {
			script = "read -r token && echo GHARP_RUNNER_ID=4242"
		}
		entry := "/bin/sh"
		r.mu.Lock()
		spoil := r.refuse
		if spoil == "create cfg" && !listen || spoil == "start cfg" && !listen || spoil == "start run" && listen {
			r.refuse = ""
		} else {
			spoil = ""
		}
		r.mu.Unlock()
		if spoil == "start cfg" {
			entry = "/gharp-no-such-entrypoint"
		}
		args = append(slices.Clone(args[:i]), "--entrypoint", entry, r.image, "-c", script)
		switch spoil {
		case "create cfg":
			j := slices.Index(args, "--memory-swap")
			args[j-1], args[j+1] = "1m", "1m"
		case "start run":
			// Without it the daemon refused the listener's start (issue 95).
			j := slices.Index(args, "compress=false")
			args = slices.Delete(args, j-1, j+1)
		}
	}
	out, err := r.next.Run(ctx, stdin, args...)
	if errors.Is(err, errDaemonAnswered) {
		r.mu.Lock()
		r.refused = append(r.refused, args[0])
		r.mu.Unlock()
	}
	return out, err
}

// TestRealDaemonRefusedStartThenSecondJob needs a disposable daemon with no
// containers or volumes. CI sets both variables.
func TestRealDaemonRefusedStartThenSecondJob(t *testing.T) {
	image := os.Getenv("GHARP_REAL_DOCKER_IMAGE")
	if os.Getenv("GHARP_REAL_DOCKER") != "1" || image == "" {
		t.Skip("set GHARP_REAL_DOCKER=1 and GHARP_REAL_DOCKER_IMAGE to use a disposable Docker daemon")
	}
	if runtime.GOOS != "linux" {
		t.Skip("needs Linux")
	}
	path, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal(err)
	}
	docker := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(path, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if docker("ps", "-aq") != "" || docker("volume", "ls", "-q") != "" {
		t.Fatal("the daemon is not empty; this test refuses to use it")
	}
	for step, call := range map[string]string{"create cfg": "create", "start cfg": "start", "start run": "start"} {
		t.Run(step, func(t *testing.T) {
			testRealRefusal(t, path, image, step, call)
		})
	}
}

func testRealRefusal(t *testing.T, path, image, step, call string) {
	docker := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(path, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	h := newHarness(t)
	h.cfg.Image = image
	h.cfg.Docker.Network = "gharp-real-test"
	docker("network", "create", h.cfg.Docker.Network)
	owned := "label=" + ownerLabel + "=" + ownerValue
	t.Cleanup(func() {
		if ids := strings.Fields(docker("ps", "-aq", "--filter", owned)); len(ids) > 0 {
			docker(append([]string{"rm", "-f", "-v"}, ids...)...)
		}
		if names := strings.Fields(docker("volume", "ls", "-q", "--filter", owned)); len(names) > 0 {
			docker(append([]string{"volume", "rm"}, names...)...)
		}
		docker("network", "rm", h.cfg.Docker.Network)
	})
	real := &realRunner{next: newCLI(Docker{Path: path, Host: "unix:///var/run/docker.sock"}), image: image, refuse: step}
	c := newChainOn(t, h, real)

	c.queueRefused(1)
	c.waitRetired()
	real.mu.Lock()
	refused := slices.Clone(real.refused)
	real.mu.Unlock()
	if !slices.Equal(refused, []string{call}) {
		t.Fatal("the daemon refused ", refused)
	}
	if left := docker("ps", "-aq") + docker("volume", "ls", "-q"); left != "" {
		t.Fatal("leftovers ", left)
	}
	c.queue(2)
	var states []struct {
		Name  string
		State struct{ Status string }
	}
	if err := json.Unmarshal([]byte(docker("container", "inspect", assembledName(2))), &states); err != nil || len(states) != 1 || states[0].State.Status != "running" {
		t.Fatal("job 2 is not running ", states, err)
	}
	// The broker settles job 2 only after it completes; remove it now.
	c.stopBroker()
	c.stopAgent()
}
