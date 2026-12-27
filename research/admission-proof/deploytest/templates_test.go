// Package deploytest checks that the deploy/etc templates load through the real
// loaders and agree with each other. It touches no host and no network.
package deploytest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"gharp.local/admissionproof/agentd"
	"gharp.local/admissionproof/broker"
	"gharp.local/admissionproof/fallback"
	"gharp.local/admissionproof/ghrepo"
	"gharp.local/admissionproof/protocol"
)

const deployDir = "../../../deploy"

var (
	digest      = "sha256:" + strings.Repeat("ab", 32)
	placeholder = regexp.MustCompile(`<[A-Z_0-9]+>`)
)

func read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(deployDir, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// fill replaces every placeholder with a dummy value that passes validation.
func fill(t *testing.T, s string) string {
	t.Helper()
	s = strings.NewReplacer(
		"<RUNNER_IMAGE_REF>@sha256:<64_HEX>", "registry.example/runner@"+digest,
		"<DOCKER_CLI_ABSOLUTE_PATH>", "/usr/bin/docker", // no longer in the templates
		"<PILOT_DOCKER_DATA_ROOT>", "/srv/gharp-pilot/docker",
		"<PUBLIC_HOST>", "gharp.example.com",
	).Replace(s)
	if p := placeholder.FindString(s); p != "" && p != "<FROM_DOPPLER>" {
		t.Fatalf("placeholder %s has no dummy value", p)
	}
	return s
}

func write(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func loadBroker(t *testing.T) broker.Config {
	t.Helper()
	c, err := broker.LoadConfig(write(t, "broker.json", fill(t, read(t, "etc/broker.json.example"))))
	if err != nil {
		t.Fatalf("broker template: %v", err)
	}
	return c
}

func loadAgent(t *testing.T) agentd.Config {
	t.Helper()
	c, err := agentd.LoadConfig(write(t, "agent.json", fill(t, read(t, "etc/agent.json.example"))))
	if err != nil {
		t.Fatalf("agent template: %v", err)
	}
	return c
}

// envFile parses the manager.env template: KEY=value, optional single quotes.
func envFile(t *testing.T) map[string]string {
	t.Helper()
	env := map[string]string{}
	for _, line := range strings.Split(fill(t, read(t, "etc/manager.env.example")), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(line, "#") {
			continue
		}
		env[k] = strings.Trim(v, "'")
	}
	return env
}

// genTLSName returns a DNS identity assigned in gen-tls.sh.
func genTLSName(t *testing.T, variable string) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^` + variable + `=(\S+)$`).FindStringSubmatch(read(t, "bin/gen-tls.sh"))
	if m == nil {
		t.Fatalf("gen-tls.sh has no %s", variable)
	}
	return m[1]
}

func TestAllowlistTemplateIsRefusedUntilEdited(t *testing.T) {
	raw := read(t, "etc/allowlist.json.example")
	if _, err := ghrepo.ParseAllowlist(strings.NewReader(raw)); err == nil {
		t.Fatal("the unedited allowlist template was accepted")
	}
	edited := strings.Replace(raw, `"appId": 0`, `"appId": 123`, 1)
	for n := 1; strings.Contains(edited, `"id": 0`); n++ {
		edited = strings.Replace(edited, `"id": 0`, `"id": `+strconv.Itoa(n), 1)
	}
	a, err := ghrepo.ParseAllowlist(strings.NewReader(edited))
	if err != nil || len(a.Orgs) == 0 || len(a.Users) == 0 || len(a.Repos) == 0 {
		t.Fatalf("the template shape does not load once IDs are filled in: %v", err)
	}
}

func TestBrokerAndAgentTemplatesLoad(t *testing.T) {
	loadBroker(t)
	a := loadAgent(t)
	if a.Docker.UID != 995 || a.DataRoot != "/srv/gharp-pilot/data" || a.Docker.Path != "/opt/gharp-pilot/29.10.1/bin/docker" {
		t.Fatalf("agent uid/dataRoot = %d, %q", a.Docker.UID, a.DataRoot)
	}
}

func TestTemplatesAgree(t *testing.T) {
	b, a, env := loadBroker(t), loadAgent(t), envFile(t)

	if b.Image != a.Image || b.Image != env["RUNNER_IMAGE"] {
		t.Errorf("image differs: broker %q agent %q manager %q", b.Image, a.Image, env["RUNNER_IMAGE"])
	}
	labels := strings.Join(b.Labels, ",")
	if labels != strings.Join(a.Labels, ",") || labels != env["RUNNER_LABELS"] {
		t.Errorf("labels differ: broker %q agent %q manager %q", labels, strings.Join(a.Labels, ","), env["RUNNER_LABELS"])
	}
	if !protocol.IsRunnerLabels(b.Labels) {
		t.Errorf("labels %q are not the runner set %q", b.Labels, protocol.RunnerLabels())
	}
	// The manager's command registers the pinned set, not the job's labels.
	if want := `"` + labels + `{{/* {{.Labels}} */}}"`; !strings.Contains(env["RUNNER_COMMAND"], want) {
		t.Errorf("RUNNER_COMMAND lacks %s", want)
	}
	if want := env["RUNNER_NAME_PREFIX"] + env["GHARP_INSTANCE_ID"] + "-"; b.Namespace != want || a.Namespace != want {
		t.Errorf("namespace: broker %q agent %q, manager implies %q", b.Namespace, a.Namespace, want)
	}
	if b.Store.ID != a.BrokerStoreID {
		t.Errorf("broker store id %q != agent brokerStoreId %q", b.Store.ID, a.BrokerStoreID)
	}
	if a.Store.ID == b.Store.ID {
		t.Errorf("broker and agent share the store id %q", a.Store.ID)
	}

	// The broker dials the agent where the agent listens.
	if b.Agent.URL != "https://"+a.Listen {
		t.Errorf("broker agent.url %q does not match agent listen %q", b.Agent.URL, a.Listen)
	}

	// TLS identities: each side expects the name gen-tls.sh gives the other.
	for _, c := range []struct{ what, got, variable string }{
		{"broker -> agent peerName", b.Agent.TLS.PeerName, "AGENT"},
		{"agent -> supervisor peerName", a.TLS.PeerName, "SUPERVISOR"},
		{"broker command peerName", b.Command.TLS.PeerName, "MANAGER_COMMAND"},
		{"broker reconciler peerName", b.Reconciler.TLS.PeerName, "MANAGER_RECONCILER"},
		{"manager command server name", env["GHARP_COMMAND_SERVER_NAME"], "BROKER_COMMAND"},
		{"manager reconciler server name", env["GHARP_RECONCILE_SERVER_NAME"], "BROKER_RECONCILER"},
	} {
		if want := genTLSName(t, c.variable); c.got != want {
			t.Errorf("%s = %q, gen-tls.sh issues %q", c.what, c.got, want)
		}
	}
	// Both sides of each mutual-TLS pair trust the same CA file.
	if b.Agent.TLS.CA != a.TLS.CA {
		t.Errorf("agent role CA differs: broker %q agent %q", b.Agent.TLS.CA, a.TLS.CA)
	}
	if b.Command.TLS.CA != env["GHARP_COMMAND_CA"] || b.Reconciler.TLS.CA != env["GHARP_RECONCILE_CA"] {
		t.Errorf("command or reconciler CA differs between broker.json and manager.env")
	}
	for _, p := range []struct{ name, got, want string }{
		{"command endpoint", env["GHARP_COMMAND_ENDPOINT"], "https://" + b.Command.Listen},
		{"reconciler endpoint", env["GHARP_RECONCILE_ENDPOINT"], "https://" + b.Reconciler.Listen},
		{"webhook manager URL port", b.Webhook.Manager, "http://127.0.0.1:" + env["PORT"]},
	} {
		if p.got != p.want {
			t.Errorf("%s = %q, want %q", p.name, p.got, p.want)
		}
	}

	// Units point at the same files and socket as the templates.
	if want := "-allowlist " + b.Allowlist + " "; !strings.Contains(read(t, "systemd/gharp-ghapi.service"), want) {
		t.Errorf("gharp-ghapi.service does not start with %q", want)
	}
	if want := " -slot-url http://" + b.Slot.Listen + "/slot "; b.Slot.Listen == "" || !strings.Contains(read(t, "systemd/gharp-ghapi.service"), want) {
		t.Errorf("gharp-ghapi.service does not ask the broker's slot endpoint with %q", want)
	}
	if want := "/run/user/" + strconv.Itoa(a.Docker.UID) + "/docker.sock"; !strings.Contains(read(t, "systemd/gharp-agent.service"), want) || a.Docker.Host != "unix://"+want {
		t.Errorf("agent unit and agent.json disagree on the socket %s", want)
	}
	if !strings.Contains(read(t, "systemd/gharp-agent.service"), "\nUpholds=gharp-broker.service\n") {
		t.Error("agent unit must uphold the broker after restart (#67)")
	}
	unit := read(t, "systemd/gharp-broker.service")
	for _, want := range []string{"BindsTo=gharp-agent.service", "After=network-online.target gharp-agent.service"} {
		if !strings.Contains(unit, want) {
			t.Errorf("gharp-broker.service lacks %q (#67)", want)
		}
	}
}

func TestRemovingARequiredFieldIsRefused(t *testing.T) {
	cases := []struct {
		file  string
		paths []string
		load  func(string) error
	}{
		{"etc/agent.json.example", []string{"dataRoot", "docker.uid", "docker.host", "docker.path", "docker.network", "brokerStoreId", "namespace", "image", "labels", "listen", "store.path", "store.id", "tls.cert", "tls.key", "tls.ca", "tls.peerName"},
			func(p string) error { _, err := agentd.LoadConfig(p); return err }},
		{"etc/broker.json.example", []string{"store.id", "namespace", "image", "labels", "webhook.listen", "webhook.manager", "command.listen", "command.tls.peerName", "reconciler.tls.ca", "agent.url", "agent.tls.cert"},
			func(p string) error { _, err := broker.LoadConfig(p); return err }},
	}
	for _, c := range cases {
		for _, path := range c.paths {
			var doc map[string]any
			if err := json.Unmarshal([]byte(fill(t, read(t, c.file))), &doc); err != nil {
				t.Fatal(err)
			}
			if !remove(doc, strings.Split(path, ".")) {
				t.Fatalf("%s has no %s", c.file, path)
			}
			out, _ := json.Marshal(doc)
			if c.load(write(t, "x.json", string(out))) == nil {
				t.Errorf("%s without %s was accepted", c.file, path)
			}
		}
	}
}

func remove(m map[string]any, path []string) bool {
	v, ok := m[path[0]]
	if !ok {
		return false
	}
	if len(path) == 1 {
		delete(m, path[0])
		return true
	}
	sub, ok := v.(map[string]any)
	return ok && remove(sub, path[1:])
}

func TestDeploymentScriptsExecutable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no Unix executable mode")
	}
	for _, name := range []string{"extract-manager.sh", "fetch-secrets.sh", "gen-tls.sh", "gen-unregistered-pem.sh", "seed-manager.py", "gharp-status"} {
		info, err := os.Stat(filepath.Join(deployDir, "bin", name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o111 != 0o111 {
			t.Errorf("%s must be executable, got %v", name, info.Mode())
		}
	}
}

// The shipped fallback config parses, changes nothing until dry_run is turned
// off, and the unit that loads it keeps its state.
func TestFallbackExampleIsSafe(t *testing.T) {
	c, err := fallback.Parse([]byte(read(t, "etc/fallback.toml.example")))
	if err != nil {
		t.Fatal(err)
	}
	if rule := c.For("any/repo"); !c.DryRun || rule.Wait != time.Hour || rule.Action != fallback.ActionGitHub {
		t.Errorf("dry_run %v, %+v", c.DryRun, rule)
	}
	unit := read(t, "systemd/gharp-ghapi.service")
	for _, want := range []string{"-fallback-config /etc/gharp/fallback.toml ", "-fallback-state /var/lib/gharp-ghapi/fallback.db", "\nStateDirectory=gharp-ghapi\n"} {
		if !strings.Contains(unit, want) {
			t.Errorf("gharp-ghapi.service lacks %q", want)
		}
	}
}

// The unit passes the budget token, and starts while the owner has not made it.
func TestBudgetTokenIsOptional(t *testing.T) {
	unit := read(t, "systemd/gharp-ghapi.service")
	for _, want := range []string{
		"\nLoadCredential=budget-token:/etc/gharp/secrets/budget-token\n",
		"\nSetCredential=budget-token:\\n\n",
		" -budget-token-file %d/budget-token\n",
	} {
		if !strings.Contains(strings.ReplaceAll(unit, "\r\n", "\n"), want) {
			t.Errorf("gharp-ghapi.service lacks %q", want)
		}
	}
}

// The published pilot image (run 51290603636) is pinned in all three templates.
func TestTemplatesPinThePublishedRunnerImage(t *testing.T) {
	const published = "ghcr.io/haichi-co/gharp-runner@sha256:cd963d2f2f418a0e7197e363702647bdf47662b4c6c627b00aab28fa2b242bd3"
	if b, a := loadBroker(t), loadAgent(t); b.Image != published || a.Image != published {
		t.Errorf("broker %q, agent %q", b.Image, a.Image)
	}
	if !strings.Contains(read(t, "etc/manager.env.example"), "\nRUNNER_IMAGE="+published+"\n") {
		t.Error("manager.env does not pin the published image")
	}
}
