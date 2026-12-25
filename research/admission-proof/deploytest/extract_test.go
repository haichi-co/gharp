package deploytest

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The broker counts any volume on the job daemon as untracked work (#92), so
// the extract script has to leave the daemon empty. The fake daemon keeps the
// image's anonymous volume unless the container is removed with its volumes.
func TestExtractManagerLeavesDaemonEmpty(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell and Unix sockets")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	// A short path: Unix socket names are limited to about 100 bytes.
	dir, err := os.MkdirTemp("", "x")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "docker.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	// The script insists on a non-root user and a rootless runtime path; a
	// test has neither, so only those two guards are replaced.
	script := read(t, "bin/extract-manager.sh")
	for _, guard := range []string{`[ "$(id -u)" != 0 ] ||`, `case $SOCKET in /run/user/[0-9]*/docker.sock) ;;`} {
		if strings.Count(script, guard) != 1 {
			t.Fatalf("extract-manager.sh needs exactly one guard %s", guard)
		}
	}
	script = strings.Replace(script, `[ "$(id -u)" != 0 ] ||`, `true ||`, 1)
	script = strings.Replace(script, `case $SOCKET in /run/user/[0-9]*/docker.sock) ;;`, `case $SOCKET in *) ;;`, 1)

	docker := `#!/bin/sh
s='` + dir + `'
echo "$*" >>"$s/argv"
case "$1" in
info) echo '["name=rootless"]' ;;
create) : >"$s/container"; : >"$s/volume"; echo cid ;;
cp) echo binary >"$3" ;;
rm)
	shift
	rm -f "$s/container"
	for a in "$@"; do
		case "$a" in -v | --volumes) rm -f "$s/volume" ;; esac
	done ;;
pull | rmi) ;;
*) exit 1 ;;
esac
`
	for name, content := range map[string]string{"extract.sh": script, "docker": docker} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "manager")
	cmd := exec.Command(bash, filepath.Join(dir, "extract.sh"), "--docker", filepath.Join(dir, "docker"), "--out", out, "--socket", socket)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("extract: %v\n%s", err, b)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatal(err)
	}
	// Only what the script created is removed: that container and its volumes.
	argv, err := os.ReadFile(filepath.Join(dir, "argv"))
	if err != nil {
		t.Fatal(err)
	}
	var removals []string
	for _, call := range strings.Split(string(argv), "\n") {
		if strings.HasPrefix(call, "rm ") || strings.HasPrefix(call, "volume ") || strings.Contains(call, "prune") {
			removals = append(removals, call)
		}
	}
	if len(removals) != 1 || removals[0] != "rm -f -v cid" {
		t.Errorf("removals = %q", removals)
	}
	for _, left := range []string{"container", "volume"} {
		if _, err := os.Stat(filepath.Join(dir, left)); !os.IsNotExist(err) {
			t.Errorf("the %s is still on the daemon", left)
		}
	}
}
