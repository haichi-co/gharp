package protocol

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	proof "gharp.local/admissionproof"
)

type commandTransportFixture struct {
	f          *gatewayFixture
	remote     *RemoteCommand
	config     TransportConfig
	ca         testCA
	endpoint   string
	request    proof.LaunchRequest
	minted     *atomic.Int64
	supervisor *Supervisor
}

func newCommandTransportFixture(t *testing.T) *commandTransportFixture {
	t.Helper()
	f := newGatewayFixture(t)
	agent, _, _, _, _ := transportFixture(t)
	minted := &atomic.Int64{}
	issuer := issuerFunc(func(context.Context, Receipt) (Secret, error) {
		minted.Add(1)
		return Secret{[]byte(tokenCanary), f.now.Add(time.Hour)}, nil
	})
	sup, err := NewSupervisor(f.store, f.gateway, issuer, agent, func() time.Time { return f.now }, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := NewCommandAdapter(sup, f.cfg.Namespace)
	if err != nil {
		t.Fatal(err)
	}
	if f.send(f.gateway, f.body, "workflow_job", "queued", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })) != 200 {
		t.Fatal("queue fixture failed")
	}
	ca := newTestCA(t)
	sc := TransportConfig{ca.leaf(t, "launch.test"), ca.pool, "manager.test", 5 * time.Second}
	server, err := NewCommandServer(sc, adapter, f.owner)
	if err != nil {
		t.Fatal(err)
	}
	server.ErrorLog = log.New(io.Discard, "", 0)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(tls.NewListener(l, server.TLSConfig)) }()
	t.Cleanup(func() { _ = server.Close(); <-done })
	cc := TransportConfig{ca.leaf(t, "manager.test"), ca.pool, "launch.test", 5 * time.Second}
	endpoint := "https://" + l.Addr().String()
	remote, err := NewRemoteCommand(endpoint, cc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remote.Close)
	q := proof.LaunchRequest{RepoURL: "https://github.com/" + f.id.FullName, RunnerName: "fixture-4-1234abcd", ContainerName: "fixture-4-1234abcd", Labels: strings.Join(RunnerLabels(), ","), Image: f.cfg.Image}
	return &commandTransportFixture{f, remote, cc, ca, endpoint, q, minted, sup}
}
func TestCommandTransportLaunchReplayAndFields(t *testing.T) {
	x := newCommandTransportFixture(t)
	ctx := context.Background()
	bad := x.request
	bad.Image = "other:latest"
	if x.remote.Launch(ctx, bad, "bad", "bad") == nil || x.minted.Load() != 0 {
		t.Fatal("bad command minted")
	}
	if err := x.remote.Launch(ctx, x.request, "valid", "valid"); err != nil {
		t.Fatal(err)
	}
	if x.remote.Launch(ctx, x.request, "replayed", "replayed") == nil || x.minted.Load() != 1 {
		t.Fatal("replay minted")
	}
}
func TestCommandTransportRejectsAgentRoleAndTokenFrames(t *testing.T) {
	x := newCommandTransportFixture(t)
	valid, _ := json.Marshal(commandRequest{1, x.request, "lease", "request"})
	for _, mode := range []string{"token", "agent-route", "agent-method", "oversize", "duplicate", "unknown-version"} {
		t.Run(mode, func(t *testing.T) {
			body, path := string(valid), "/launch/v1"
			switch mode {
			case "token":
				body = strings.TrimSuffix(body, "}") + `,"Token":"` + tokenCanary + `"}`
			case "agent-route":
				path = "/agent/v2"
			case "agent-method":
				body = `{"Version":1,"Method":"start","Key":{"StoreID":"fixture-journal","Epoch":1,"LeaseID":"lease","RequestID":"request"}}`
			case "oversize":
				body = strings.Repeat(" ", frameLimit+1)
			case "duplicate":
				body = strings.TrimSuffix(body, "}") + `,"version":1}`
			case "unknown-version":
				body = strings.Replace(body, `"Version":1`, `"Version":2`, 1)
			}
			resp, err := x.remote.rpc.client.Post(x.endpoint+path, "application/json", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			out, _ := io.ReadAll(resp.Body)
			if resp.StatusCode == 200 || strings.Contains(string(out), tokenCanary) {
				t.Fatal("invalid frame accepted or leaked")
			}
		})
	}
	if x.minted.Load() != 0 {
		t.Fatal("invalid role/frame minted")
	}
	// A trusted leaf with the wrong role is rejected even under the same CA.
	wrong := x.config
	wrong.Certificate = x.ca.leaf(t, "supervisor.test")
	c, err := NewRemoteCommand(x.endpoint, wrong)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.Launch(context.Background(), x.request, "wrong-role", "wrong-role") == nil || x.minted.Load() != 0 {
		t.Fatal("wrong-role client authorized")
	}
}
func TestCommandTransportCancellationNeverRetriesMint(t *testing.T) {
	x := newCommandTransportFixture(t)
	entered := make(chan struct{})
	x.supervisor.Issuer = issuerFunc(func(ctx context.Context, _ Receipt) (Secret, error) {
		x.minted.Add(1)
		close(entered)
		<-ctx.Done()
		return Secret{}, ctx.Err()
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- x.remote.Launch(ctx, x.request, "cancel", "cancel") }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("issuer not reached")
	}
	cancel()
	if <-done == nil || x.minted.Load() != 1 {
		t.Fatal("uncertain mint retried")
	}
	lease, err := x.f.store.Current(context.Background())
	if err != nil || lease == nil {
		t.Fatal("uncertain call lost physical lease")
	}
}

func TestCommandProcessHelper(t *testing.T) {
	if os.Getenv("GHARP_COMMAND_PROCESS_HELPER") != "1" {
		return
	}
	args := os.Args
	for i, arg := range args {
		if arg == "--" {
			if RunLaunchCommand(context.Background(), args[i+1:], os.Getenv) != nil {
				fmt.Fprintln(os.Stderr, "launch denied")
				os.Exit(1)
			}
			os.Exit(0)
		}
	}
	os.Exit(2)
}
func (x *commandTransportFixture) process(t *testing.T, args []string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	certPath, keyPath, caPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), filepath.Join(dir, "ca.pem")
	key, err := x509.MarshalPKCS8PrivateKey(x.config.Certificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for path, b := range map[string][]byte{certPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: x.config.Certificate.Certificate[0]}), keyPath: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), caPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: x.ca.cert.Raw})} {
		if err = os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	argv := append([]string{"-test.run=^TestCommandProcessHelper$", "--"}, args...)
	cmd := exec.CommandContext(ctx, os.Args[0], argv...)
	cmd.Env = append(childEnv(), "GHARP_COMMAND_PROCESS_HELPER=1", "GHARP_COMMAND_ENDPOINT="+x.endpoint, "GHARP_COMMAND_CERT="+certPath, "GHARP_COMMAND_KEY="+keyPath, "GHARP_COMMAND_CA="+caPath, "GHARP_COMMAND_SERVER_NAME=launch.test", "GHARP_COMMAND_TIMEOUT=5s", "GORACE=atexit_sleep_ms=0")
	out, err := cmd.CombinedOutput()
	return string(out), err
}
func TestCommandProcessAuthenticatedLaunch(t *testing.T) {
	x := newCommandTransportFixture(t)
	q := x.request
	args := []string{q.RepoURL, q.RunnerName, q.ContainerName, q.Labels, q.Image}
	out, err := x.process(t, args)
	if err != nil || out != "" || x.minted.Load() != 1 {
		t.Fatalf("valid command failed: %v output=%q", err, out)
	}
	lease, err := x.f.store.Current(context.Background())
	if err != nil || lease == nil || lease.Phase != Running || len(lease.Key.LeaseID) != 32 || len(lease.Key.RequestID) != 32 {
		t.Fatal("child did not create durable launch")
	}
	out, err = x.process(t, args)
	if err == nil || strings.TrimSpace(out) != "launch denied" || x.minted.Load() != 1 {
		t.Fatal("child replay not denied")
	}
}
func TestCommandProcessRejectsExtraTokenArgument(t *testing.T) {
	x := newCommandTransportFixture(t)
	q := x.request
	args := []string{q.RepoURL, q.RunnerName, q.ContainerName, q.Labels, q.Image, tokenCanary}
	out, err := x.process(t, args)
	if err == nil || strings.Contains(out, tokenCanary) || strings.TrimSpace(out) != "launch denied" || x.minted.Load() != 0 {
		t.Fatal("extra token argument leaked or authorized")
	}
	lease, err := x.f.store.Current(context.Background())
	if err != nil || lease != nil {
		t.Fatal("extra argument consumed lease")
	}
}
func TestCommandCLIRequiresExplicitValidConfiguration(t *testing.T) {
	lookups := 0
	getenv := func(string) string { lookups++; return "" }
	if RunLaunchCommand(context.Background(), []string{"too", "few"}, getenv) == nil || lookups != 0 {
		t.Fatal("bad argument count accessed credentials")
	}
	args := []string{"repo", "name", "container", "labels", "image"}
	if RunLaunchCommand(context.Background(), args, getenv) == nil {
		t.Fatal("missing trust configuration allowed")
	}
	for _, raw := range []string{"-1s", "3m", "invalid"} {
		if RunLaunchCommand(context.Background(), args, func(string) string { return raw }) == nil {
			t.Fatal("bad timeout accepted")
		}
	}
}

func TestCommandTransportOldOwnerAndPlaintextDenied(t *testing.T) {
	x := newCommandTransportFixture(t)
	ctx := context.Background()
	adapter, err := NewCommandAdapter(x.supervisor, x.f.cfg.Namespace)
	if err != nil {
		t.Fatal(err)
	}
	c := TransportConfig{x.ca.leaf(t, "launch.test"), x.ca.pool, "manager.test", time.Second}
	server, err := NewCommandServer(c, adapter, x.f.owner)
	if err != nil {
		t.Fatal(err)
	}
	plain := httptest.NewServer(server.Handler)
	defer plain.Close()
	body, _ := json.Marshal(commandRequest{1, x.request, "plain", "plain"})
	response, err := plain.Client().Post(plain.URL+"/launch/v1", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != 403 || x.minted.Load() != 0 {
		t.Fatal("plaintext bypassed authentication")
	}
	if _, err = x.f.store.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	if x.remote.Launch(ctx, x.request, "stale", "stale") == nil || x.minted.Load() != 0 {
		t.Fatal("old server owner minted")
	}
	if _, err = NewCommandServer(c, &CommandAdapter{}, x.f.owner); err == nil {
		t.Fatal("uninitialized adapter accepted")
	}
}
