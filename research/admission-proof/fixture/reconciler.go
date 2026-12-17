package fixture

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	proof "gharp.local/admissionproof"
	"gharp.local/admissionproof/protocol"
)

// ReconcileBackend has synthetic effects only. AllowCleanup controls whether
// the fixture can supply the full settlement certificate, not a Docker action.
type ReconcileBackend struct {
	AllowCleanup atomic.Bool
	Cleanups     atomic.Int64
}

func (b *ReconcileBackend) Fence(_ context.Context, o protocol.Owner, _ *protocol.Lease) (protocol.FenceProof, error) {
	return protocol.FenceProof{Owner: o, OldRequestsFenced: true, NoUntrackedWork: true}, nil
}
func (b *ReconcileBackend) Configure(_ context.Context, l protocol.Lease, r io.Reader) (protocol.BootstrapProof, error) {
	_, err := io.Copy(io.Discard, r)
	return protocol.BootstrapProof{Key: l.Key, RunnerID: 1234, ProcessExited: true, InputClosed: true, TokenRemoved: true, ListenerNotStarted: true}, err
}
func (b *ReconcileBackend) Start(context.Context, protocol.Key) error { return nil }
func (b *ReconcileBackend) Cleanup(_ context.Context, o protocol.Owner, l protocol.Lease) (protocol.ExitProof, error) {
	b.Cleanups.Add(1)
	return protocol.ExitProof{Owner: o, LeaseID: l.Key.LeaseID, RequestID: l.Key.RequestID, StartsSettled: true, RuntimeExited: true, BootstrapExited: true, RegistrationAbsent: true, NoFutureRegistration: b.AllowCleanup.Load()}, nil
}

type ReconcilerHarness struct {
	Store           *protocol.Store
	Supervisor      *protocol.Supervisor
	Owner           protocol.Owner
	Name, Namespace string
	Now             time.Time
	Env             map[string]string
	Backend         *ReconcileBackend
}

func NewReconciler(t testing.TB) *ReconcilerHarness {
	t.Helper()
	h := NewRepository(t)
	ctx := context.Background()
	store, err := protocol.Provision(ctx, filepath.Join(t.TempDir(), "broker.db"), "reconcile-fixture")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	backend := &ReconcileBackend{}
	backend.AllowCleanup.Store(true)
	issuer := reconcileIssuer{now: h.Now}
	gate, sup, owner, err := protocol.RecoverGateway(ctx, store, h.Config, RepositoryAuthority{Fixture: h.Authority}, RepositoryTiming, issuer, backend, func() time.Time { return h.Now }, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err = gate.ReplacePolicy(ctx, RepositoryPolicy(h.Policy)); err != nil {
		t.Fatal(err)
	}
	adapter, err := protocol.NewCommandAdapter(sup, h.Config.Namespace)
	if err != nil {
		t.Fatal(err)
	}
	name := h.Config.Namespace + "1-1234abcd"
	request := proof.LaunchRequest{RepoURL: "https://github.com/" + h.Policy.Entries[0].FullName, RunnerName: name, ContainerName: name, Labels: strings.Join(h.Config.Labels, ","), Image: h.Config.Image}
	if h.Post(gate.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := adapter.Launch(r.Context(), owner, request, "fixture-lease", "fixture-request"); err != nil {
			t.Fatal(err)
		}
		w.WriteHeader(202)
	})), "workflow_job", "fixture", h.Body(1, "queued")).Code != 202 {
		t.Fatal("fixture did not bind launch")
	}
	reconcile, err := protocol.NewReconcilerAdapter(sup, owner, h.Config.Namespace)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic-reconcile-ca"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	leaf := func(name string, serial int64) tls.Certificate {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
		der, e := x509.CreateCertificate(rand.Reader, cert, ca, &key.PublicKey, caKey)
		if e != nil {
			t.Fatal(e)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	serverCert, clientCert := leaf("reconcile.test", 2), leaf("manager.test", 3)
	server, err := protocol.NewReconcilerServer(protocol.TransportConfig{Certificate: serverCert, Roots: pool, PeerName: "manager.test", Timeout: 5 * time.Second}, reconcile)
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
	dir := t.TempDir()
	certPath, keyPath, caPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), filepath.Join(dir, "ca.pem")
	keyDER, err := x509.MarshalPKCS8PrivateKey(clientCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for path, b := range map[string][]byte{certPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientCert.Certificate[0]}), keyPath: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), caPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})} {
		if err = os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	env := map[string]string{"GHARP_RECONCILE_ENDPOINT": "https://" + l.Addr().String(), "GHARP_RECONCILE_CERT": certPath, "GHARP_RECONCILE_KEY": keyPath, "GHARP_RECONCILE_CA": caPath, "GHARP_RECONCILE_SERVER_NAME": "reconcile.test", "GHARP_RECONCILE_TIMEOUT": "5s"}
	return &ReconcilerHarness{store, sup, owner, name, h.Config.Namespace, h.Now, env, backend}
}

type reconcileIssuer struct{ now time.Time }

func (i reconcileIssuer) Mint(context.Context, protocol.Receipt) (protocol.Secret, error) {
	return protocol.Secret{Value: []byte("synthetic-reconciler-token"), ExpiresAt: i.now.Add(time.Hour)}, nil
}
