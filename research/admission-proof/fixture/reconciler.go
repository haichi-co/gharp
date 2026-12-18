package fixture

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	proof "gharp.local/admissionproof"
	"gharp.local/admissionproof/protocol"
)

// ReconcileBackend has synthetic effects only. Like the real agent it reports
// local cleanup facts only; the registration facts need a Settler, unless
// ClaimRegistration lets the fixture assert them as a harness without one.
type ReconcileBackend struct {
	ClaimRegistration atomic.Bool
	Cleanups          atomic.Int64
	Configures        atomic.Int64
}

func (b *ReconcileBackend) Fence(_ context.Context, o protocol.Owner, _ *protocol.Lease) (protocol.FenceProof, error) {
	return protocol.FenceProof{Owner: o, OldRequestsFenced: true, NoUntrackedWork: true}, nil
}
func (b *ReconcileBackend) Configure(_ context.Context, l protocol.Lease, r io.Reader) (protocol.BootstrapProof, error) {
	b.Configures.Add(1)
	_, err := io.Copy(io.Discard, r)
	return protocol.BootstrapProof{Key: l.Key, RunnerID: 1234, ProcessExited: true, InputClosed: true, TokenRemoved: true, ListenerNotStarted: true}, err
}
func (b *ReconcileBackend) Start(context.Context, protocol.Key) error { return nil }
func (b *ReconcileBackend) Cleanup(_ context.Context, o protocol.Owner, l protocol.Lease) (protocol.ExitProof, error) {
	b.Cleanups.Add(1)
	claim := b.ClaimRegistration.Load()
	return protocol.ExitProof{Owner: o, LeaseID: l.Key.LeaseID, RequestID: l.Key.RequestID, StartsSettled: true, RuntimeExited: true, BootstrapExited: true, RegistrationAbsent: claim, NoFutureRegistration: claim}, nil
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
	backend.ClaimRegistration.Store(true)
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
	ca := NewCA(t)
	serverCert, clientCert := ca.Leaf(t, "reconcile.test"), ca.Leaf(t, "manager.test")
	server, err := protocol.NewReconcilerServer(protocol.TransportConfig{Certificate: serverCert, Roots: ca.Pool, PeerName: "manager.test", Timeout: 5 * time.Second}, reconcile)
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
	certPath, keyPath, caPath := ca.Write(t, t.TempDir(), "manager", clientCert)
	env := map[string]string{"GHARP_RECONCILE_ENDPOINT": "https://" + l.Addr().String(), "GHARP_RECONCILE_CERT": certPath, "GHARP_RECONCILE_KEY": keyPath, "GHARP_RECONCILE_CA": caPath, "GHARP_RECONCILE_SERVER_NAME": "reconcile.test", "GHARP_RECONCILE_TIMEOUT": "5s"}
	return &ReconcilerHarness{store, sup, owner, name, h.Config.Namespace, h.Now, env, backend}
}

type reconcileIssuer struct{ now time.Time }

func (i reconcileIssuer) Mint(context.Context, protocol.Receipt) (protocol.Secret, error) {
	return protocol.Secret{Value: []byte("synthetic-reconciler-token"), ExpiresAt: i.now.Add(time.Hour)}, nil
}
