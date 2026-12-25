package agentd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"
)

// Docker runs one CLI invocation. Implementations take an argv slice and never
// a shell string, and an error never carries command output.
type dockerRunner interface {
	Run(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error)
}

var errDocker = errors.New("docker command failed")

// errDaemonAnswered is a failure in which the CLI exited by itself and printed
// an answer from the daemon. It only opens the check for a refused launch: the
// daemon's inventory and inspect results are the proof. The text is never
// returned or logged.
var errDaemonAnswered = fmt.Errorf("%w: the daemon answered with an error", errDocker)

var daemonAnswer = []byte("Error response from daemon: ")

func answered(stderr []byte) bool {
	return bytes.HasPrefix(stderr, daemonAnswer) || bytes.Contains(stderr, append([]byte{'\n'}, daemonAnswer...))
}

const outputLimit = 64 << 10

// cli is the production dockerRunner. The environment is rebuilt from nothing:
// the caller's DOCKER_*, proxy and credential variables never reach the CLI.
type cli struct {
	path string
	env  []string
}

func newCLI(d Docker) *cli {
	env := []string{"DOCKER_HOST=" + d.Host}
	if d.ConfigDir != "" {
		env = append(env, "DOCKER_CONFIG="+d.ConfigDir)
	}
	// Needed only to locate libraries and temp space; carries no credentials.
	for _, k := range []string{"PATH", "SYSTEMROOT", "TMPDIR", "TEMP"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return &cli{path: d.Path, env: env}
}

type limitedBuffer struct {
	buf  bytes.Buffer
	n    int
	over bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	room := l.n - l.buf.Len()
	if len(p) > room {
		l.over = true
	}
	if room > 0 {
		l.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

func (c *cli) Run(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, c.path, args...)
	cmd.Env = c.env
	cmd.Stdin = stdin
	out := &limitedBuffer{n: outputLimit}
	cmd.Stdout = out
	// stderr can echo input: it is bounded, only matched, and wiped.
	errOut := &limitedBuffer{n: outputLimit}
	errOut.buf.Grow(outputLimit) // never reallocated, so the wipe below is whole
	cmd.Stderr = errOut
	defer func() { clear(errOut.buf.Bytes()) }()
	cmd.WaitDelay = 5 * time.Second
	// A truncated listing is never a complete one: treat it as failure.
	if err := cmd.Run(); err != nil || out.over {
		clear(out.buf.Bytes())
		var exit *exec.ExitError
		// A killed or cancelled CLI proves nothing about the daemon.
		if !out.over && ctx.Err() == nil && errors.As(err, &exit) && exit.Exited() && answered(errOut.buf.Bytes()) {
			return nil, errDaemonAnswered
		}
		return nil, errDocker
	}
	return out.buf.Bytes(), nil
}
