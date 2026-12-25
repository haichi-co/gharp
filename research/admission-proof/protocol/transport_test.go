package protocol

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

type transportBackend struct {
	mu      sync.Mutex
	calls   int
	token   []byte
	lease   Lease
	cleaned Lease
	err     error
	wait    bool
	entered chan struct{}
}

func (b *transportBackend) effect(ctx context.Context) error {
	b.mu.Lock()
	b.calls++
	err, wait, entered := b.err, b.wait, b.entered
	b.mu.Unlock()
	if entered != nil {
		close(entered)
	}
	if wait {
		<-ctx.Done()
		return ctx.Err()
	}
	return err
}
func (b *transportBackend) count() int { b.mu.Lock(); defer b.mu.Unlock(); return b.calls }
func (b *transportBackend) Fence(ctx context.Context, o Owner, _ *Lease) (FenceProof, error) {
	return FenceProof{o, true, true}, b.effect(ctx)
}
func (b *transportBackend) Configure(ctx context.Context, lease Lease, r io.Reader) (BootstrapProof, error) {
	v, e := io.ReadAll(r)
	if e != nil {
		return BootstrapProof{}, e
	}
	b.mu.Lock()
	b.token = v
	b.lease = lease
	b.mu.Unlock()
	return BootstrapProof{lease.Key, 1, true, true, true, true}, b.effect(ctx)
}
func (b *transportBackend) Start(ctx context.Context, _ Key) error { return b.effect(ctx) }
func (b *transportBackend) Cleanup(ctx context.Context, o Owner, l Lease) (ExitProof, error) {
	b.mu.Lock()
	b.cleaned = l
	b.mu.Unlock()
	return ExitProof{o, l.Key.LeaseID, l.Key.RequestID, true, true, true, true, true}, b.effect(ctx)
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T) testCA {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if e != nil {
		t.Fatal(e)
	}
	c, e = x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return testCA{c, k, pool}
}
func (c testCA) leaf(t *testing.T, name string) tls.Certificate {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: serial, DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, e := x509.CreateCertificate(rand.Reader, cert, c.cert, &k.PublicKey, c.key)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}
func transportFixture(t *testing.T, override ...Agent) (*RemoteAgent, *transportBackend, TransportConfig, string, testCA) {
	t.Helper()
	ca := newTestCA(t)
	sc := TransportConfig{ca.leaf(t, "agent.test"), ca.pool, "supervisor.test", time.Second}
	backend := &transportBackend{}
	var served Agent = backend
	if len(override) > 0 {
		served = override[0]
	}
	server, e := NewAgentServer(sc, served)
	if e != nil {
		t.Fatal(e)
	}
	server.ErrorLog = log.New(io.Discard, "", 0)
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(tls.NewListener(l, server.TLSConfig)) }()
	t.Cleanup(func() { _ = server.Close(); <-done })
	cc := TransportConfig{ca.leaf(t, "supervisor.test"), ca.pool, "agent.test", time.Second}
	endpoint := "https://" + l.Addr().String()
	client, e := NewRemoteAgent(endpoint, cc)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(client.Close)
	return client, backend, cc, endpoint, ca
}
func transportKey() Key { return Key{"store", 1, "lease", "request"} }

func transportLease() Lease {
	r := testReceipt(4)
	r.LabelsDigest, _ = LabelDigest(RunnerLabels())
	m := LaunchManifest{Namespace: "fixture-"}
	m.Request.RepoURL = "https://github.com/" + r.Identity.FullName
	m.Request.RunnerName = "fixture-4-1234abcd"
	m.Request.ContainerName = m.Request.RunnerName
	m.Request.Labels = strings.Join(RunnerLabels(), ",")
	m.Request.Image = r.Image
	return Lease{Key: transportKey(), Receipt: r, Phase: Bootstrapping, TokenExpiresUnix: time.Now().Add(time.Hour).Unix(), Manifest: &m}
}

func TestTransportRoundTrip(t *testing.T) {
	a, b, _, _, _ := transportFixture(t)
	ctx := context.Background()
	k := transportKey()
	o := Owner{k.StoreID, k.Epoch}
	l := Lease{Key: k}
	f, e := a.Fence(ctx, o, &l)
	if e != nil || f.Owner != o || !f.OldRequestsFenced {
		t.Fatalf("fence: %v", e)
	}
	p, e := a.Configure(ctx, transportLease(), strings.NewReader("synthetic-canary"))
	if e != nil || p.Key != k || !p.TokenRemoved {
		t.Fatalf("configure: %v", e)
	}
	if e = a.Start(ctx, k); e != nil {
		t.Fatal(e)
	}
	x, e := a.Cleanup(ctx, o, l)
	if e != nil || !x.NoFutureRegistration {
		t.Fatalf("cleanup: %v", e)
	}
	if b.count() != 4 || string(b.token) != "synthetic-canary" {
		t.Fatal("wrong backend delivery")
	}
}

func TestTransportPeerDenial(t *testing.T) {
	_, b, c, endpoint, ca := transportFixture(t)
	foreign := newTestCA(t)
	for _, mode := range []string{"no-client", "untrusted-client", "wrong-client-name", "wrong-server-name", "untrusted-server"} {
		t.Run(mode, func(t *testing.T) {
			tc := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: c.Roots, ServerName: c.PeerName, Certificates: []tls.Certificate{c.Certificate}}
			switch mode {
			case "no-client":
				tc.Certificates = nil
			case "untrusted-client":
				tc.Certificates = []tls.Certificate{foreign.leaf(t, "supervisor.test")}
			case "wrong-client-name":
			case "wrong-server-name":
				tc.ServerName = "other.test"
			case "untrusted-server":
				tc.RootCAs = foreign.pool
			}
			if mode == "wrong-client-name" {
				tc.Certificates = []tls.Certificate{ca.leaf(t, "other.test")}
			}
			tr := &http.Transport{TLSClientConfig: tc}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: time.Second}
			resp, e := client.Post(endpoint+"/agent/v2", "application/json", strings.NewReader(`{"Version":1,"Method":"start","Key":{"StoreID":"store","Epoch":1,"LeaseID":"lease","RequestID":"request"}}`))
			if resp != nil {
				_ = resp.Body.Close()
			}
			if e == nil {
				t.Fatal("unauthorized peer accepted")
			}
		})
	}
	if b.count() != 0 {
		t.Fatal("denied peer reached backend")
	}
}

func TestTransportFrameDenial(t *testing.T) {
	a, b, _, _, _ := transportFixture(t)
	good, _ := json.Marshal(agentRequest{Version: 2, Method: "start", Key: transportKey()})
	cases := []struct{ name, body, path, method string }{{"unknown-field", strings.TrimSuffix(string(good), "}") + `,"Extra":true}`, "/agent/v2", "POST"}, {"duplicate", strings.TrimSuffix(string(good), "}") + `,"version":1}`, "/agent/v2", "POST"}, {"trailing", string(good) + ` {}`, "/agent/v2", "POST"}, {"oversize", strings.Repeat(" ", frameLimit+1), "/agent/v2", "POST"}, {"version", strings.Replace(string(good), `"Version":2`, `"Version":1`, 1), "/agent/v2", "POST"}, {"method", strings.Replace(string(good), `"start"`, `"admit"`, 1), "/agent/v2", "POST"}, {"route", string(good), "/launch", "POST"}, {"verb", string(good), "/agent/v2", "GET"}, {"query", string(good), "/agent/v2?token=bad", "POST"}, {"empty-key", `{"Version":1,"Method":"start"}`, "/agent/v2", "POST"}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, e := http.NewRequest(tc.method, strings.TrimSuffix(a.endpoint, "/agent/v2")+tc.path, strings.NewReader(tc.body))
			if e != nil {
				t.Fatal(e)
			}
			req.Header.Set("Content-Type", "application/json")
			resp, e := a.client.Do(req)
			if e != nil {
				t.Fatal(e)
			}
			defer resp.Body.Close()
			if resp.StatusCode == 200 {
				t.Fatal("invalid frame accepted")
			}
		})
	}
	if b.count() != 0 {
		t.Fatal("invalid frame reached backend")
	}
}

func TestTransportErrorAndCancellation(t *testing.T) {
	a, b, _, _, _ := transportFixture(t)
	b.err = errors.New("synthetic-canary backend secret")
	e := a.Start(context.Background(), transportKey())
	if e != ErrQuarantined || strings.Contains(e.Error(), "canary") || b.count() != 1 {
		t.Fatal("error leaked or retried")
	}
	b.mu.Lock()
	b.err = ErrFenced
	b.mu.Unlock()
	if a.Start(context.Background(), transportKey()) != ErrFenced {
		t.Fatal("fenced error lost")
	}
	b.mu.Lock()
	b.err = nil
	b.wait = true
	b.entered = make(chan struct{})
	b.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- a.Start(ctx, transportKey()) }()
	select {
	case <-b.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("backend not entered")
	}
	cancel()
	if <-result != ErrQuarantined {
		t.Fatal("cancel succeeded")
	}
	if b.count() != 3 {
		t.Fatal("canceled effect retried")
	}
}

func TestTransportInvalidConfiguration(t *testing.T) {
	if _, e := NewAgentServer(TransportConfig{}, &transportBackend{}); e == nil {
		t.Fatal("invalid server")
	}
	_, _, c, endpoint, _ := transportFixture(t)
	for _, u := range []string{"http://127.0.0.1", endpoint + "/path", endpoint + "?query=x", endpoint + "#fragment"} {
		if _, e := NewRemoteAgent(u, c); e == nil {
			t.Fatal("invalid endpoint")
		}
	}
}

func TestTransportSupervisorDurableLifecycle(t *testing.T) {
	remote, _, _, _, _ := transportFixture(t)
	f, adapter, q := commandFixture(t)
	f.supervisor.Agent = remote
	owner, err := f.supervisor.Recover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err = adapter.Launch(context.Background(), owner, q, "tls-lease", "tls-request"); err != nil {
		t.Fatal(err)
	}
	lease, err := f.store.Current(context.Background())
	if err != nil || lease == nil || lease.Phase != Running || lease.Manifest == nil {
		t.Fatal("durable bound running state absent")
	}
	if err = f.supervisor.Drain(context.Background(), owner); err != nil {
		t.Fatal(err)
	}
	lease, err = f.store.Current(context.Background())
	if err != nil || lease != nil {
		t.Fatal("retirement not persisted")
	}
	if err = adapter.Launch(context.Background(), owner, q, "tls-replay", "tls-replay"); err != ErrReplay {
		t.Fatalf("replay allowed: %v", err)
	}
}
func TestTransportConfigureBounds(t *testing.T) {
	a, b, _, _, _ := transportFixture(t)
	for _, token := range []string{"", strings.Repeat("x", 4097)} {
		if _, err := a.Configure(context.Background(), transportLease(), strings.NewReader(token)); err != ErrQuarantined {
			t.Fatal("invalid token accepted")
		}
	}
	if b.count() != 0 {
		t.Fatal("bad token reached backend")
	}
}

// The "running" method crosses the wire, and an agent without it, like an older
// one, answers with an error: unknown, never "not running".
func TestTransportRunning(t *testing.T) {
	ctx := context.Background()
	owner, lease := Owner{"store", 2}, transportLease()
	client, _, _, _, _ := transportFixture(t, probingAgent{&agentBackend{}, true, nil})
	if running, err := client.Running(ctx, owner, lease); err != nil || !running {
		t.Fatal(running, err)
	}
	older, _, _, _, _ := transportFixture(t)
	if running, err := older.Running(ctx, owner, lease); err != ErrQuarantined || running {
		t.Fatal(running, err)
	}
}
