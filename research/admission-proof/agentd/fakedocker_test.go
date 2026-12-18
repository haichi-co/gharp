package agentd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The test binary doubles as a fake docker executable: harness copies it to a
// file named docker, and this TestMain turns into the fake when run that way.
// It logs every argv, the whole environment and any stdin, and keeps a tiny
// container/volume model in a directory beside itself.
func TestMain(m *testing.M) {
	exe, _ := os.Executable()
	if strings.TrimSuffix(filepath.Base(exe), ".exe") == "docker" {
		os.Exit(fakeDocker(filepath.Dir(exe), os.Args[1:]))
	}
	os.Exit(m.Run())
}

type fakeContainer struct {
	Args    []string
	Status  string
	Started bool
}
type fakeState struct {
	Containers map[string]*fakeContainer
	Volumes    []string
}
type fakeFaults struct {
	// FailAll makes every invocation exit 1 before any effect.
	FailAll bool
	// Fail lists subcommands (first argv word, or "volume create") that exit 1.
	Fail []string
	// Stubborn containers survive rm.
	Stubborn []string
	// NoRunnerID makes the configure container print no runner id.
	NoRunnerID bool
	// FailList makes ps and volume ls fail.
	FailList bool
}
type fakeCall struct {
	Args  []string
	Env   []string
	Stdin string
}

func fakeDocker(dir string, args []string) int {
	var faults fakeFaults
	if b, err := os.ReadFile(filepath.Join(dir, "faults.json")); err == nil {
		_ = json.Unmarshal(b, &faults)
	}
	call := fakeCall{Args: args, Env: os.Environ()}
	stateFile := filepath.Join(dir, "state.json")
	st := fakeState{Containers: map[string]*fakeContainer{}}
	if b, err := os.ReadFile(stateFile); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	save := func() {
		b, _ := json.Marshal(st)
		_ = os.WriteFile(stateFile, b, 0o600)
	}
	logCall := func() {
		b, _ := json.Marshal(call)
		f, _ := os.OpenFile(filepath.Join(dir, "calls.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		_, _ = f.Write(append(b, '\n'))
		_ = f.Close()
	}
	flagValue := func(name string) string {
		i := slices.Index(args, name)
		if i < 0 || i+1 >= len(args) {
			return ""
		}
		return args[i+1]
	}
	last := args[len(args)-1]
	sub := args[0]
	if sub == "volume" || sub == "container" {
		sub += " " + args[1]
	}
	attached := slices.Contains(args, "--attach")
	if sub == "start" && attached {
		b, _ := io.ReadAll(os.Stdin)
		call.Stdin = string(b)
	}
	logCall()
	if faults.FailAll || slices.Contains(faults.Fail, sub) || faults.FailList && (sub == "ps" || sub == "volume ls") {
		return 1
	}
	switch sub {
	case "create":
		name := flagValue("--name")
		if _, ok := st.Containers[name]; ok {
			return 125
		}
		st.Containers[name] = &fakeContainer{Args: args, Status: "created"}
	case "start":
		c := st.Containers[last]
		if c == nil {
			return 1
		}
		c.Started = true
		if attached {
			c.Status = "exited"
			fmt.Println("registering runner")
			if !faults.NoRunnerID {
				fmt.Println("GHARP_RUNNER_ID=4242")
			}
		} else {
			c.Status = "running"
		}
	case "stop":
		c := st.Containers[last]
		if c == nil {
			return 1
		}
		if c.Status == "running" {
			c.Status = "exited"
		}
	case "rm":
		if st.Containers[last] == nil {
			return 1
		}
		if slices.Contains(faults.Stubborn, last) {
			return 1
		}
		delete(st.Containers, last)
	case "volume create":
		if slices.Contains(st.Volumes, last) {
			return 1
		}
		st.Volumes = append(st.Volumes, last)
	case "volume rm":
		if !slices.Contains(st.Volumes, last) {
			return 1
		}
		st.Volumes = slices.DeleteFunc(st.Volumes, func(v string) bool { return v == last })
	case "volume ls":
		for _, v := range st.Volumes {
			fmt.Println(v)
		}
	case "ps":
		for n := range st.Containers {
			fmt.Println(n)
		}
	case "container inspect":
		c := st.Containers[last]
		if c == nil {
			return 1
		}
		started := "0001-01-01T00:00:00Z"
		if c.Started {
			started = "2026-12-18T00:00:00Z"
		}
		fmt.Printf("{\"Status\":%q,\"ExitCode\":0,\"StartedAt\":%q}\n", c.Status, started)
	default:
		return 2
	}
	save()
	return 0
}
