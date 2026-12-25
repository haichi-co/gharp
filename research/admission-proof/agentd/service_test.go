package agentd

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gharp.local/admissionproof/fixture"
	"gharp.local/admissionproof/protocol"
)

func writeConfig(t *testing.T, c Config) string {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "agent.json")
	if err = os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfigIsStrictAndPinsImmutableImage(t *testing.T) {
	good := testConfig(filepath.Join(os.TempDir(), "docker"))
	if _, err := LoadConfig(writeConfig(t, good)); err != nil {
		t.Fatal(err)
	}
	mut := map[string]func(*Config){
		"tag image":         func(c *Config) { c.Image = "ghcr.io/example/runner:latest" },
		"tag and digest":    func(c *Config) { c.Image = "ghcr.io/example/runner:1@sha256:" + strings.Repeat("a", 64) },
		"short digest":      func(c *Config) { c.Image = "ghcr.io/example/runner@sha256:abc" },
		"host network":      func(c *Config) { c.Docker.Network = "host" },
		"bridge network":    func(c *Config) { c.Docker.Network = "bridge" },
		"container network": func(c *Config) { c.Docker.Network = "container:abc" },
		"tcp daemon":        func(c *Config) { c.Docker.Host = "tcp://127.0.0.1:2375" },
		"host socket":       func(c *Config) { c.Docker.Host = "unix:///var/run/docker.sock" },
		"dotted socket":     func(c *Config) { c.Docker.Host = "unix:///run/user/995/./docker.sock" },
		"traversal socket":  func(c *Config) { c.Docker.Host = "unix:///run/user/995/../../../var/run/docker.sock" },
		"other uid socket":  func(c *Config) { c.Docker.Host = "unix:///run/user/996/docker.sock" },
		"zero uid":          func(c *Config) { c.Docker.UID = 0; c.Docker.Host = "unix:///run/user/0/docker.sock" },
		"no data root":      func(c *Config) { c.DataRoot = "" },
		"relative data":     func(c *Config) { c.DataRoot = "srv/docker" },
		"dirty data root":   func(c *Config) { c.DataRoot = "/srv//docker/" },
		"relative docker":   func(c *Config) { c.Docker.Path = "docker" },
		"public listen":     func(c *Config) { c.Listen = "0.0.0.0:8445" },
		"no namespace dash": func(c *Config) { c.Namespace = "gharp-pilot" },
		"no labels":         func(c *Config) { c.Labels = nil },
		"bad label":         func(c *Config) { c.Labels = []string{"a b"} },
		"label subset":      func(c *Config) { c.Labels = []string{"self-hosted", "linux"} },
		"extra label":       func(c *Config) { c.Labels = append(protocol.RunnerLabels(), "host") },
		"relative state":    func(c *Config) { c.Runner.StateDir = "state" },
		"tmpfs dup":         func(c *Config) { c.Runner.Tmpfs = []Tmpfs{{Path: "/tmp", Size: "1m"}, {Path: "/tmp", Size: "1m"}} },
		"tmpfs unbounded":   func(c *Config) { c.Runner.Tmpfs = []Tmpfs{{Path: "/tmp", Size: ""}} },
		"tmpfs over state":  func(c *Config) { c.Runner.Tmpfs = []Tmpfs{{Path: c.Runner.StateDir, Size: "1m"}} },
		"newline":           func(c *Config) { c.Docker.Network = "a\nb" },
	}
	for name, f := range mut {
		t.Run(name, func(t *testing.T) {
			c := testConfig(filepath.Join(os.TempDir(), "docker"))
			f(&c)
			if _, err := LoadConfig(writeConfig(t, c)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	t.Run("_diag is always required", func(t *testing.T) {
		for _, list := range [][]Tmpfs{{}, {{Path: "/tmp", Size: "8m"}}} {
			c := testConfig(filepath.Join(os.TempDir(), "docker"))
			c.Runner.Tmpfs = list
			got, err := LoadConfig(writeConfig(t, c))
			if err != nil || !slices.ContainsFunc(got.Runner.Tmpfs, func(x Tmpfs) bool { return x.Path == diagPath && x.Size == "32m" }) {
				t.Fatalf("%+v %v", got.Runner.Tmpfs, err)
			}
		}
	})
	raw := func(s string) string {
		p := filepath.Join(t.TempDir(), "c.json")
		_ = os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	b, _ := json.Marshal(good)
	for name, body := range map[string]string{
		"unknown field": strings.Replace(string(b), `{"store"`, `{"token":"x","store"`, 1),
		"duplicate key": strings.Replace(string(b), `{"store"`, `{"listen":"127.0.0.1:1","store"`, 1),
		"trailing":      string(b) + "{}",
	} {
		if _, err := LoadConfig(raw(body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

type remote struct {
	dir    string
	cfg    Config
	svc    *Service
	agent  *protocol.RemoteAgent
	lease  protocol.Lease
	owner  protocol.Owner
	docker *harness
}

func startRemote(t *testing.T) *remote {
	t.Helper()
	h := newHarness(t)
	dir := t.TempDir()
	ca := fixture.NewCA(t)
	serverCert, serverKey, caPath := ca.Write(t, dir, "agent", ca.Leaf(t, "agent.internal"))
	supervisor := ca.Leaf(t, "supervisor.internal")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	c := h.cfg
	c.Store.Path, c.Store.ID = filepath.Join(dir, "agent.db"), "agent-1"
	c.Listen = addr
	c.TLS = TLS{Cert: serverCert, Key: serverKey, CA: caPath, PeerName: "supervisor.internal"}
	if _, err = LoadConfig(writeConfig(t, c)); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err = Provision(ctx, c, Options{}); err != nil {
		t.Fatal(err)
	}
	svc, err := Start(ctx, c, Options{Docker: h.cli})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close(context.Background()) })
	if _, err = Start(ctx, c, Options{Docker: h.cli}); !errors.Is(err, protocol.ErrBusy) {
		t.Fatalf("second instance: %v", err)
	}
	agent, err := protocol.NewRemoteAgent("https://"+addr, protocol.TransportConfig{Certificate: supervisor, Roots: ca.Pool, PeerName: "agent.internal", Timeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(agent.Close)
	lease := h.lease
	lease.TokenExpiresUnix = time.Now().Add(30 * time.Minute).Unix()
	return &remote{dir, c, svc, agent, lease, h.owner, h}
}

func TestServedAgentFollowsTheProtocol(t *testing.T) {
	r := startRemote(t)
	ctx := context.Background()
	f, err := r.agent.Fence(ctx, r.owner, nil)
	if err != nil || !f.NoUntrackedWork || !f.OldRequestsFenced {
		t.Fatalf("%+v %v", f, err)
	}
	b, err := r.agent.Configure(ctx, r.lease, strings.NewReader(canary))
	if err != nil || b.RunnerID != 4242 || !b.TokenRemoved || !b.ListenerNotStarted {
		t.Fatalf("%+v %v", b, err)
	}
	// A second runner at the same time is refused before it reaches Docker.
	other := testLease(5, namespace+"5-1234abcd", 1, "request-2")
	other.TokenExpiresUnix = r.lease.TokenExpiresUnix
	if _, err = r.agent.Configure(ctx, other, strings.NewReader(canary)); err == nil {
		t.Fatal("second concurrent runner")
	}
	if err = r.agent.Start(ctx, r.lease.Key); err != nil {
		t.Fatal(err)
	}
	// A new owner epoch fences the old one.
	next := protocol.Owner{StoreID: r.owner.StoreID, Epoch: 2}
	l := r.lease
	l.RunnerID = b.RunnerID
	f, err = r.agent.Fence(ctx, next, &l)
	if err != nil || !f.NoUntrackedWork {
		t.Fatalf("%+v %v", f, err)
	}
	if _, err = r.agent.Cleanup(ctx, r.owner, l); !errors.Is(err, protocol.ErrFenced) {
		t.Fatalf("old owner cleanup: %v", err)
	}
	// Local cleanup is proven and repeatable; the registration is never
	// certified here, so the broker settles it. A new job is then accepted.
	for range 2 {
		p, err := r.agent.Cleanup(ctx, next, l)
		if err != nil || !p.StartsSettled || !p.RuntimeExited || !p.BootstrapExited || p.RegistrationAbsent || p.NoFutureRegistration {
			t.Fatalf("local proof: %+v %v", p, err)
		}
	}
	if st := r.docker.state(); len(st.Containers) != 0 || len(st.Volumes) != 0 {
		t.Fatalf("leftovers %+v", st)
	}
	n := testLease(6, namespace+"6-1234abcd", 2, "request-3")
	n.TokenExpiresUnix = r.lease.TokenExpiresUnix
	if _, err = r.agent.Configure(ctx, n, strings.NewReader(canary)); err != nil {
		t.Fatalf("configure after local cleanup: %v", err)
	}
	for _, c := range r.docker.calls() {
		for _, a := range c.Args {
			if strings.Contains(a, canary) {
				t.Fatal("token in argv")
			}
		}
	}
}

func TestServiceRefusesAnUnverifiedDaemon(t *testing.T) {
	h := newHarness(t)
	h.faults(fakeFaults{Rootful: true})
	c := h.cfg
	dir := t.TempDir()
	ca := fixture.NewCA(t)
	cert, key, caPath := ca.Write(t, dir, "agent", ca.Leaf(t, "agent.internal"))
	c.Store.Path = filepath.Join(dir, "agent.db")
	c.TLS = TLS{Cert: cert, Key: key, CA: caPath, PeerName: "supervisor.internal"}
	if err := Provision(context.Background(), c, Options{Docker: h.cli}); err != nil {
		t.Fatal(err)
	}
	if _, err := Start(context.Background(), c, Options{Docker: h.cli}); err == nil {
		t.Fatal("started against a rootful daemon")
	}
}

// A lease the agent never configured is cleaned over the wire with the real
// Backend, which has never seen it, and then cannot be configured late.
func TestServedAgentCleansANeverConfiguredLease(t *testing.T) {
	r := startRemote(t)
	ctx := context.Background()
	if _, err := r.agent.Fence(ctx, r.owner, nil); err != nil {
		t.Fatal(err)
	}
	p, err := r.agent.Cleanup(ctx, r.owner, r.lease)
	if err != nil || !p.StartsSettled || !p.RuntimeExited || !p.BootstrapExited || p.RegistrationAbsent || p.NoFutureRegistration {
		t.Fatalf("local proof: %+v %v", p, err)
	}
	if st := r.docker.state(); len(st.Containers) != 0 || len(st.Volumes) != 0 {
		t.Fatalf("leftovers %+v", st)
	}
	// The wire reports every refusal but a fence as quarantine.
	if _, err = r.agent.Configure(ctx, r.lease, strings.NewReader(canary)); err == nil {
		t.Fatal("late configure accepted")
	}
	if st := r.docker.state(); len(st.Containers) != 0 || len(st.Volumes) != 0 {
		t.Fatalf("late configure reached docker %+v", st)
	}
	n := testLease(6, namespace+"6-1234abcd", 1, "request-3")
	n.TokenExpiresUnix = r.lease.TokenExpiresUnix
	if _, err = r.agent.Configure(ctx, n, strings.NewReader(canary)); err != nil {
		t.Fatalf("configure after cleanup: %v", err)
	}
}
