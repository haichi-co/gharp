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
// It logs every argv, the whole environment and any stdin, and keeps a small
// container/volume model in a directory beside itself.
func TestMain(m *testing.M) {
	exe, _ := os.Executable()
	if strings.TrimSuffix(filepath.Base(exe), ".exe") == "docker" {
		os.Exit(fakeDocker(filepath.Dir(exe), os.Args[1:]))
	}
	code := m.Run()
	if fakeMaster != "" {
		_ = os.RemoveAll(filepath.Dir(fakeMaster))
	}
	os.Exit(code)
}

type fakeContainer struct {
	ID, Name string
	Labels   map[string]string
	Status   string
	Started  bool
}
type fakeVolume struct {
	Name, Driver string
	Options      map[string]string
	Labels       map[string]string
}
type fakeState struct {
	Counter    int
	Containers []*fakeContainer
	Volumes    []*fakeVolume
}
type fakeFaults struct {
	// FailAll makes every invocation exit 1 before any effect.
	FailAll bool
	// Fail lists subcommands (first argv word, or "volume create") that exit 1
	// before any effect.
	Fail []string
	// EffectThenFail applies the effect but exits 1, like a killed CLI whose
	// request the daemon still completes.
	EffectThenFail []string
	// Refuse lists steps ("volume create", "create cfg", "create run",
	// "start cfg", "start run") that the daemon answers with an error before
	// any effect. EffectThenRefuse applies the effect first.
	Refuse, EffectThenRefuse []string
	// RefuseText replaces the daemon's answer on stderr.
	RefuseText string
	// RefuseKilled dies by signal, and RefuseFlood overfills stdout, after
	// printing the answer.
	RefuseKilled, RefuseFlood bool
	// Fields of the never-ran inspect to overrule, and a failure of it.
	Ran     map[string]any
	Restart string
	FailRan bool
	OtherID bool
	// Stubborn container names survive rm.
	Stubborn []string
	// NoRunnerID makes the configure container print no runner id.
	NoRunnerID bool
	// FailList makes ps and volume ls fail.
	FailList bool
	// Flood makes ps print more than the CLI wrapper's output limit.
	Flood bool
	// Malformed makes inspect listings garbage.
	Malformed bool
	// Daemon identity knobs; empty means the dedicated rootless daemon.
	DaemonID, DataRoot, NetDriver, NetID string
	Rootful, NoNetwork                   bool
	// Repeat makes inspect repeat its first row in place of its last.
	Repeat bool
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
	var st fakeState
	if b, err := os.ReadFile(stateFile); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	flagValue := func(name string) string {
		i := slices.Index(args, name)
		if i < 0 || i+1 >= len(args) {
			return ""
		}
		return args[i+1]
	}
	labels := func() map[string]string {
		m := map[string]string{}
		for i, a := range args {
			if a == "--label" && i+1 < len(args) {
				k, v, _ := strings.Cut(args[i+1], "=")
				m[k] = v
			}
		}
		return m
	}
	find := func(ref string) *fakeContainer {
		for _, c := range st.Containers {
			if c.ID == ref || c.Name == ref {
				return c
			}
		}
		return nil
	}
	sub := args[0]
	if sub == "volume" || sub == "container" || sub == "network" {
		sub += " " + args[1]
	}
	last := args[len(args)-1]
	attached := slices.Contains(args, "--attach")
	if sub == "start" && attached {
		b, _ := io.ReadAll(os.Stdin)
		call.Stdin = string(b)
	}
	{
		b, _ := json.Marshal(call)
		f, _ := os.OpenFile(filepath.Join(dir, "calls.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		_, _ = f.Write(append(b, '\n'))
		_ = f.Close()
	}
	if faults.FailAll || slices.Contains(faults.Fail, sub) || faults.FailList && (sub == "ps" || sub == "volume ls") {
		return 1
	}
	code := 0
	if slices.Contains(faults.EffectThenFail, sub) {
		code = 1
	}
	format := flagValue("--format")
	step := sub
	if sub == "create" || sub == "start" {
		name := flagValue("--name")
		if c := find(last); sub == "start" && c != nil {
			name = c.Name
		}
		if strings.HasSuffix(name, cfgSuffix) {
			step += " cfg"
		} else {
			step += " run"
		}
	}
	refuse := func() int {
		fmt.Fprintln(os.Stderr, "Unable to find something")
		fmt.Fprintln(os.Stderr, orDefault(faults.RefuseText, "Error response from daemon: synthetic-refusal"))
		if faults.RefuseFlood {
			fmt.Println(strings.Repeat("a", outputLimit+1))
		}
		if faults.RefuseKilled {
			p, _ := os.FindProcess(os.Getpid())
			_ = p.Kill()
			select {}
		}
		return 1
	}
	if slices.Contains(faults.Refuse, step) {
		return refuse()
	}
	switch sub {
	case "info":
		id, root := orDefault(faults.DaemonID, "daemon-aaaa-1111"), orDefault(faults.DataRoot, "/srv/gharp-pilot/docker")
		opts := `["name=seccomp,profile=builtin","name=rootless"]`
		if faults.Rootful {
			opts = `["name=seccomp,profile=builtin"]`
		}
		fmt.Printf("%s|%s|%s\n", id, root, opts)
		return 0
	case "network inspect":
		if faults.NoNetwork {
			return 1
		}
		fmt.Printf("%s|%s\n", orDefault(faults.NetID, fmt.Sprintf("%064x", 0xabc)), orDefault(faults.NetDriver, "bridge"))
		return 0
	case "create":
		name := flagValue("--name")
		if find(name) != nil {
			return 125
		}
		st.Counter++
		c := &fakeContainer{ID: fmt.Sprintf("%064x", st.Counter), Name: name, Labels: labels(), Status: "created"}
		st.Containers = append(st.Containers, c)
		fmt.Println(c.ID)
	case "start":
		c := find(last)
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
		c := find(last)
		if c == nil {
			return 1
		}
		if c.Status == "running" {
			c.Status = "exited"
		}
	case "rm":
		c := find(last)
		if c == nil || slices.Contains(faults.Stubborn, c.Name) {
			return 1
		}
		st.Containers = slices.DeleteFunc(st.Containers, func(x *fakeContainer) bool { return x == c })
	case "volume create":
		// Real Docker returns an existing volume of that name without error.
		if !slices.ContainsFunc(st.Volumes, func(v *fakeVolume) bool { return v.Name == last }) {
			st.Volumes = append(st.Volumes, &fakeVolume{Name: last, Driver: orDefault(flagValue("--driver"), "local"), Labels: labels()})
		}
		fmt.Println(last)
	case "volume rm":
		if !slices.ContainsFunc(st.Volumes, func(v *fakeVolume) bool { return v.Name == last }) {
			return 1
		}
		st.Volumes = slices.DeleteFunc(st.Volumes, func(v *fakeVolume) bool { return v.Name == last })
	case "volume ls":
		for _, v := range st.Volumes {
			fmt.Println(v.Name)
		}
	case "ps":
		if faults.Flood {
			for range 2000 {
				fmt.Println(strings.Repeat("a", 64))
			}
			return 0
		}
		for _, c := range st.Containers {
			fmt.Println(c.ID)
		}
		return 0
	case "container inspect":
		refs := args[slices.Index(args, "--format")+2:]
		if faults.Malformed && format != stateFormat {
			fmt.Println("garbage")
			return 0
		}
		if faults.Repeat && len(refs) > 1 {
			refs = append(refs[:len(refs)-1:len(refs)-1], refs[0])
		}
		for _, ref := range refs {
			c := find(ref)
			if c == nil {
				return 1
			}
			switch format {
			case neverRanFormat:
				if faults.FailRan {
					return 1
				}
				st := map[string]any{"Status": c.Status, "Running": c.Status == "running", "Pid": 0, "StartedAt": neverStarted}
				if c.Started {
					st["StartedAt"] = "2026-01-01T00:00:00Z"
				}
				if c.Status == "running" {
					st["Pid"] = 4242
				}
				for k, v := range faults.Ran {
					st[k] = v
				}
				id := c.ID
				if faults.OtherID {
					id = strings.Repeat("f", 64)
				}
				b, _ := json.Marshal(map[string]any{"Id": id, "Restart": orDefault(faults.Restart, "no"), "State": st})
				fmt.Println(string(b))
			case stateFormat:
				fmt.Printf("{\"Status\":%q,\"ExitCode\":0}\n", c.Status)
			case containerFormat:
				fmt.Printf("%s|/%s|%s|%s\n", c.ID, c.Name, c.Labels[ownerLabel], c.Labels[leaseLabel])
			default:
				return 3
			}
		}
		return 0
	case "volume inspect":
		if format != volumeFormat {
			return 3
		}
		if faults.Malformed {
			fmt.Println("garbage")
			return 0
		}
		names := args[slices.Index(args, "--format")+2:]
		if faults.Repeat && len(names) > 1 {
			names = append(names[:len(names)-1:len(names)-1], names[0])
		}
		for _, name := range names {
			i := slices.IndexFunc(st.Volumes, func(v *fakeVolume) bool { return v.Name == name })
			if i < 0 {
				return 1
			}
			v := st.Volumes[i]
			opts := "null"
			if len(v.Options) > 0 {
				b, _ := json.Marshal(v.Options)
				opts = string(b)
			}
			fmt.Printf("%s|%s|%s|%s|%s\n", v.Name, v.Driver, opts, v.Labels[ownerLabel], v.Labels[leaseLabel])
		}
		return 0
	default:
		return 2
	}
	b, _ := json.Marshal(st)
	// Replace it whole: a test may read the state while this process writes it.
	tmp := fmt.Sprintf("%s.%d", stateFile, os.Getpid())
	if os.WriteFile(tmp, b, 0o600) != nil || os.Rename(tmp, stateFile) != nil {
		return 4
	}
	if slices.Contains(faults.EffectThenRefuse, step) {
		return refuse()
	}
	return code
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
