package deploytest

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gharp.local/admissionproof/agentd"
	"gharp.local/admissionproof/protocol"
)

const (
	runnerToken = "AAAA-secret-registration-token"
	runnerBase  = "docker.io/myoung34/github-runner@sha256:88b207ee728a50a43bbdd66af5d8c5e93ff88a01713a3928b4d58718ae0ad92f"
	runnerURL   = "https://github.com/example-org/example.repo"
	runnerName  = "gharp-pilot-1-0a1b2c3d"
)

var runnerLabels = strings.Join(protocol.RunnerLabels(), ",")

// match returns the first group of the one match of pattern in a runner-image file.
func match(t *testing.T, file, pattern string) string {
	t.Helper()
	m := regexp.MustCompile(pattern).FindAllStringSubmatch(read(t, "runner-image/"+file), -1)
	if len(m) != 1 {
		t.Fatalf("%s: %d matches of %q", file, len(m), pattern)
	}
	return m[0][1]
}

// image is the entrypoint over temporary runner and state directories.
type image struct{ sh, dir, root, state, copy, script string }

func newImage(t *testing.T) image {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	i := image{sh, dir, filepath.Join(dir, "root"), filepath.Join(dir, "state"), filepath.Join(dir, "state", "runner"), filepath.Join(dir, "entrypoint")}
	for _, d := range []string{filepath.Join(i.root, "bin"), filepath.Join(i.root, "externals", "node24"), filepath.Join(i.root, "_diag"), filepath.Join(i.root, "_work"), i.state} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	script := read(t, "runner-image/entrypoint")
	for name, path := range map[string]string{"RUNNER_ROOT=/actions-runner": i.root, "STATE_DIR=/runner-state": i.state} {
		if strings.Count(script, "\n"+name+"\n") != 1 {
			t.Fatalf("entrypoint needs exactly one line %s", name)
		}
		variable, _, _ := strings.Cut(name, "=")
		script = strings.Replace(script, "\n"+name+"\n", "\n"+variable+"='"+path+"'\n", 1)
	}
	i.put(t, i.script, script)
	i.put(t, filepath.Join(i.root, ".setup_info"), "{}")
	i.config(t, `{"agentId": 4242, "agentName": "x"}`, 0)
	i.put(t, filepath.Join(i.root, "bin", "Runner.Listener"), "#!/bin/sh\nprintf '%s\\n' \"$@\" >'"+i.dir+"/listener.argv'\nprintf '%s' \"$HOME\" >'"+i.dir+"/listener.home'\nprintf '%s' \"$0\" >'"+i.dir+"/listener.path'\n")
	return i
}

func (i image) put(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
		t.Fatal(err)
	}
}

// config stubs config.sh: it records what it got, prints noise with a forged id
// line and writes the runner's state through the root links.
func (i image) config(t *testing.T, runner string, exit int) {
	t.Helper()
	i.put(t, filepath.Join(i.root, "config.sh"), `#!/bin/sh
log='`+i.dir+`'
printf '%s\n' "$@" >"$log/config.argv"
printf '%s' "${ACTIONS_RUNNER_INPUT_TOKEN-}" >"$log/config.token"
printf '%s' "$HOME" >"$log/config.home"
printf '%s' "$0" >"$log/config.path"
echo 'GHARP_RUNNER_ID=999'
echo 'noise' >&2
printf '%s\n' "${ACTIONS_RUNNER_INPUT_TOKEN-}" >&2
printf '\357\273\277%s\n' '`+runner+`' >"${0%/*}/.runner"
echo '{}' >"${0%/*}/.credentials"
exit `+string(rune('0'+exit))+"\n")
}

func (i image) run(t *testing.T, stdin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var out, errOut bytes.Buffer
	c := exec.Command(i.sh, append([]string{i.script}, args...)...)
	c.Env = []string{"PATH=" + os.Getenv("PATH")}
	c.Stdin, c.Stdout, c.Stderr = strings.NewReader(stdin), &out, &errOut
	var exit *exec.ExitError
	if err := c.Run(); err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return out.String(), errOut.String(), c.ProcessState.ExitCode()
}

// log returns what a stub recorded; ok is false if it never ran.
func (i image) log(t *testing.T, name string) (string, bool) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(i.dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return "", false
	} else if err != nil {
		t.Fatal(err)
	}
	return string(b), true
}

func (i image) configureArgs() []string {
	return []string{"configure", "--state-dir", i.state, "--url", runnerURL, "--name", runnerName, "--labels", runnerLabels}
}

func TestRunnerEntrypointConfigure(t *testing.T) {
	for _, token := range []string{runnerToken, strings.Repeat("a", 4096)} {
		i := newImage(t)
		out, errOut, code := i.run(t, token+"\n", i.configureArgs()...)
		if code != 0 || out != "GHARP_RUNNER_ID=4242\n" {
			t.Fatalf("code %d, stdout %q, stderr %q", code, out, errOut)
		}
		argv, _ := i.log(t, "config.argv")
		want := []string{"--unattended", "--ephemeral", "--disableupdate", "--no-default-labels",
			"--url", runnerURL, "--name", runnerName, "--labels", runnerLabels, "--work", i.state + "/_work"}
		if got := strings.Split(strings.TrimSuffix(argv, "\n"), "\n"); !slices.Equal(got, want) {
			t.Errorf("config.sh argv = %q, want %q", got, want)
		}
		if strings.Contains(argv, token) || strings.Contains(out+errOut, token) {
			t.Error("the token is in argv or output")
		}
		if got, _ := i.log(t, "config.token"); got != token {
			t.Error("config.sh did not get the token in its environment")
		}
		if home, _ := i.log(t, "config.home"); home != "/tmp" {
			t.Errorf("HOME = %q", home)
		}
		// It ran from the copy in the volume, with the registration written there.
		if path, _ := i.log(t, "config.path"); path != filepath.Join(i.copy, "config.sh") {
			t.Errorf("config.sh ran from %q", path)
		}
		for _, f := range []string{".runner", ".credentials", ".setup_info", "bin/Runner.Listener"} {
			if info, err := os.Lstat(filepath.Join(i.copy, f)); err != nil || !info.Mode().IsRegular() {
				t.Errorf("%s not copied: %v", f, err)
			}
		}
		for _, f := range []string{"_diag", "_work", "externals"} {
			if target, err := os.Readlink(filepath.Join(i.copy, f)); err != nil || target != filepath.Join(i.root, f) {
				t.Errorf("%s not linked to the image: %q %v", f, target, err)
			}
		}
		if _, err := os.Lstat(filepath.Join(i.root, ".runner")); !errors.Is(err, os.ErrNotExist) {
			t.Error("registration written into the image's root")
		}
		if _, err := os.Stat(filepath.Join(i.state, "configure.log")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("configure output persisted in the volume: %v", err)
		}
	}
}

func TestRunnerEntrypointConfigureFails(t *testing.T) {
	for name, c := range map[string]struct {
		runner string
		exit   int
	}{
		"config.sh fails": {`{"agentId": 4242}`, 1},
		"no id":           {`{"poolId": 1}`, 0},
		"zero id":         {`{"agentId": 0}`, 0},
		"string id":       {`{"agentId": "4242"}`, 0},
		"two ids":         {`{"agentId": 1, "agentId": 2}`, 0},
	} {
		t.Run(name, func(t *testing.T) {
			i := newImage(t)
			i.config(t, c.runner, c.exit)
			out, errOut, code := i.run(t, runnerToken+"\n", i.configureArgs()...)
			if code != 1 || out != "" || errOut == "" || strings.Contains(errOut, runnerToken) {
				t.Fatalf("code %d, stdout %q, stderr %q", code, out, errOut)
			}
		})
	}
}

func TestRunnerEntrypointRefusesBeforeConfig(t *testing.T) {
	// set replaces one of the nine arguments.
	set := func(n int, v string) func([]string) []string {
		return func(a []string) []string { a[n] = v; return a }
	}
	const url, name, labels, ok = 4, 6, 8, runnerToken + "\n"
	for what, c := range map[string]struct {
		args  func([]string) []string
		stdin string
		code  int
	}{
		"wrong state dir":   {set(2, "/elsewhere"), ok, 1},
		"missing argument":  {func(a []string) []string { return a[:8] }, ok, 2},
		"missing pair":      {func(a []string) []string { return a[:7] }, ok, 2},
		"extra argument":    {func(a []string) []string { return append(a, "--replace") }, ok, 2},
		"reordered":         {func(a []string) []string { return []string{a[0], a[1], a[2], a[5], a[6], a[3], a[4], a[7], a[8]} }, ok, 2},
		"http URL":          {set(url, "http://github.com/o/r"), ok, 1},
		"other host":        {set(url, "https://example.com/o/r"), ok, 1},
		"organization URL":  {set(url, "https://github.com/o"), ok, 1},
		"deep URL":          {set(url, "https://github.com/o/r/x"), ok, 1},
		"dot owner":         {set(url, "https://github.com/./r"), ok, 1},
		"dot-dot repo":      {set(url, "https://github.com/o/.."), ok, 1},
		"URL query":         {set(url, "https://github.com/o/r?x"), ok, 1},
		"empty name":        {set(name, ""), ok, 1},
		"uppercase name":    {set(name, "Runner"), ok, 1},
		"option name":       {set(name, "-x"), ok, 1},
		"long name":         {set(name, strings.Repeat("a", 102)), ok, 1},
		"empty labels":      {set(labels, ""), ok, 1},
		"empty label":       {set(labels, "a,,b"), ok, 1},
		"trailing comma":    {set(labels, "a,"), ok, 1},
		"uppercase label":   {set(labels, "a,Linux"), ok, 1},
		"dotted label":      {set(labels, "a.b"), ok, 1},
		"glob label":        {set(labels, "a,*"), ok, 1},
		"long label":        {set(labels, strings.Repeat("a", 129)), ok, 1},
		"no token":          {nil, "", 1},
		"empty token":       {nil, "\n", 1},
		"4097-byte token":   {nil, strings.Repeat("a", 4097) + "\n", 1},
		"token with CR":     {nil, runnerToken + "\r\n", 1},
		"unterminated line": {nil, runnerToken, 1},
	} {
		t.Run(what, func(t *testing.T) {
			i := newImage(t)
			args := i.configureArgs()
			if c.args != nil {
				args = c.args(args)
			}
			out, errOut, code := i.run(t, c.stdin, args...)
			if code != c.code || out != "" || errOut == "" || strings.Contains(errOut, runnerToken) {
				t.Fatalf("code %d, want %d; stdout %q, stderr %q", code, c.code, out, errOut)
			}
			if _, ran := i.log(t, "config.argv"); ran {
				t.Fatal("config.sh ran")
			}
		})
	}
	t.Run("existing runner copy", func(t *testing.T) {
		i := newImage(t)
		if err := os.Mkdir(i.copy, 0o700); err != nil {
			t.Fatal(err)
		}
		out, _, code := i.run(t, ok, i.configureArgs()...)
		if _, ran := i.log(t, "config.argv"); code != 1 || out != "" || ran {
			t.Fatalf("code %d, stdout %q, config.sh ran %v", code, out, ran)
		}
	})
}

func TestRunnerEntrypointListen(t *testing.T) {
	i := newImage(t)
	refused := func(state string) {
		t.Helper()
		_, _, code := i.run(t, "", "listen", "--state-dir", state)
		if _, ran := i.log(t, "listener.argv"); code != 1 || ran {
			t.Fatalf("code %d, listener ran %v", code, ran)
		}
	}
	refused(i.state)
	if _, _, code := i.run(t, runnerToken+"\n", i.configureArgs()...); code != 0 {
		t.Fatal("configure failed")
	}
	i.put(t, filepath.Join(i.copy, ".credentials"), "")
	refused(i.state)
	if err := os.Remove(filepath.Join(i.copy, ".runner")); err != nil {
		t.Fatal(err)
	}
	i.put(t, filepath.Join(i.copy, ".credentials"), "{}")
	refused(i.state)
	i.put(t, filepath.Join(i.copy, ".runner"), "{}")
	refused("/elsewhere")
	for _, d := range []string{"_work", "home"} {
		if info, err := os.Stat(filepath.Join(i.state, d)); err != nil || !info.IsDir() {
			t.Errorf("configure did not create %s in the volume: %v", d, err)
		}
	}

	if _, errOut, code := i.run(t, "", "listen", "--state-dir", i.state); code != 0 {
		t.Fatalf("code %d, stderr %q", code, errOut)
	}
	if argv, _ := i.log(t, "listener.argv"); argv != "run\n" {
		t.Errorf("listener argv = %q", argv)
	}
	if home, _ := i.log(t, "listener.home"); home != i.state+"/home" {
		t.Errorf("HOME = %q", home)
	}
	if path, _ := i.log(t, "listener.path"); path != filepath.Join(i.copy, "bin", "Runner.Listener") {
		t.Errorf("listener ran from %q", path)
	}
}

func TestRunnerEntrypointUsage(t *testing.T) {
	i := newImage(t)
	for _, args := range [][]string{nil, {"run"}, {"listen"}, {"listen", "--state-dir", i.state, "x"}, {"configure"}} {
		out, errOut, code := i.run(t, "", args...)
		if code != 2 || out != "" || !strings.Contains(errOut, "usage:") {
			t.Errorf("%q: code %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
}

func TestRunnerImageAgreesWithTheAgent(t *testing.T) {
	if got := match(t, "Dockerfile", `(?m)^ARG BASE=(\S+)$`); got != runnerBase {
		t.Errorf("ARG BASE=%s", got)
	}
	if got := match(t, "Dockerfile", `(?m)^FROM (\S+)$`); got != "${BASE}" {
		t.Errorf("FROM %s", got)
	}
	if got := strings.Fields(match(t, "entrypoint", `(?m)^LINKED='([^']*)'$`)); !slices.Equal(got, []string{"_diag", "_work", "externals"}) {
		t.Errorf("entrypoint links %q", got)
	}
	if strings.Contains(read(t, "runner-image/Dockerfile"), "ln -s") {
		t.Error("the Dockerfile must not link state files: the runner reads a dangling link as a file")
	}

	// Without a runner section the agent applies its defaults.
	var doc map[string]any
	if err := json.Unmarshal([]byte(fill(t, read(t, "etc/agent.json.example"))), &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "runner")
	raw, _ := json.Marshal(doc)
	a, err := agentd.LoadConfig(write(t, "agent.json", string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	root := match(t, "entrypoint", `(?m)^RUNNER_ROOT=(\S+)$`)
	state := match(t, "entrypoint", `(?m)^STATE_DIR=(\S+)$`)
	docker := read(t, "runner-image/Dockerfile")
	if a.Runner.StateDir != state {
		t.Errorf("state dir: agent %q, entrypoint %q", a.Runner.StateDir, state)
	}
	for _, want := range []string{
		"COPY --chown=0:0 entrypoint " + a.Runner.Entrypoint + "\n",
		"ENTRYPOINT [\"" + a.Runner.Entrypoint + "\"]\n",
		"install -d -o 1001 -g 1001 -m 0700 " + a.Runner.StateDir + "\n",
		"\nUSER 1001:1001\nENTRYPOINT",
	} {
		if !strings.Contains(docker, want) {
			t.Errorf("Dockerfile lacks %q", want)
		}
	}
	var tmpfs []string
	for _, m := range agentd.DefaultTmpfs() {
		tmpfs = append(tmpfs, m.Path)
	}
	// Work and caches live in the lease's volume, which is on disk, so no
	// tmpfs counts them against the job's memory.
	work := match(t, "entrypoint", `(?m)^WORK_DIR="\$STATE_DIR(/\S+)"$`)
	cache := match(t, "Dockerfile", `(?m)^ENV AGENT_TOOLSDIRECTORY=(\S+)$`)
	if !strings.HasPrefix(cache, state+work+"/") {
		t.Errorf("tool cache %q is not in the work directory %q", cache, state+work)
	}
	// The runner's diagnostics, and temporary files.
	if want := []string{root + "/_diag", "/tmp"}; !slices.Equal(tmpfs, want) || !slices.Equal(a.Runner.Tmpfs, agentd.DefaultTmpfs()) {
		t.Errorf("tmpfs = %q, the image expects %q", tmpfs, want)
	}
}
