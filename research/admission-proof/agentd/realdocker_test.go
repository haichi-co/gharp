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
// shell script in a small image stands in for. Once, it drops the log option
// whose absence made a real daemon refuse the listener's start (issue 95).
type realRunner struct {
	next    dockerRunner
	image   string
	mu      sync.Mutex
	refuse  bool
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
		args = append(slices.Clone(args[:i]), "--entrypoint", "/bin/sh", r.image, "-c", script)
		r.mu.Lock()
		if listen && r.refuse {
			r.refuse = false
			j := slices.Index(args, "compress=false")
			args = slices.Delete(args, j-1, j+1)
		}
		r.mu.Unlock()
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
	real := &realRunner{next: newCLI(Docker{Path: path, Host: "unix:///var/run/docker.sock"}), image: image, refuse: true}
	c := newChainOn(t, h, real)

	c.queueRefused(1)
	c.waitRetired()
	real.mu.Lock()
	refused := slices.Clone(real.refused)
	real.mu.Unlock()
	if !slices.Equal(refused, []string{"start"}) {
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
