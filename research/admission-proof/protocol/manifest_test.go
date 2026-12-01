package protocol

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestBoundManifestPersistsAndReachesAgentUnchanged(t *testing.T) {
	f, adapter, q := commandFixture(t)
	remote, backend, _, _, _ := transportFixture(t)
	f.supervisor.Agent = remote
	ctx := context.Background()
	if err := adapter.Launch(ctx, f.owner, q, "bound-lease", "bound-request"); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, f.path, storeID)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	lease, err := reopened.Current(ctx)
	if err != nil || lease == nil || lease.Manifest == nil || lease.Manifest.Namespace != "fixture-" || lease.Manifest.Request != q {
		t.Fatal("manifest not persisted")
	}
	backend.mu.Lock()
	configured := backend.lease
	backend.mu.Unlock()
	if configured.Manifest == nil || *configured.Manifest != *lease.Manifest || configured.Key != lease.Key || configured.Receipt != lease.Receipt || configured.Phase != Bootstrapping || configured.TokenExpiresUnix != lease.TokenExpiresUnix {
		t.Fatal("agent did not receive exact committed configuration")
	}
	// Mutating a returned value cannot modify the already committed journal.
	lease.Manifest.Request.Image = "changed:latest"
	again, err := reopened.Current(ctx)
	if err != nil || again.Manifest.Request != q {
		t.Fatal("returned manifest aliases persistent state")
	}
	if err = f.store.Revoke(ctx, f.owner, 4); err != nil {
		t.Fatal(err)
	}
	again, err = reopened.Current(ctx)
	if err != nil || again.Phase != Quarantined || again.Manifest.Request != q {
		t.Fatal("revocation lost manifest")
	}
	if _, err = f.supervisor.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	cleaned := backend.cleaned
	backend.mu.Unlock()
	if cleaned.Manifest == nil || cleaned.Manifest.Request != q {
		t.Fatal("successor cleanup lost bound manifest")
	}
}

type observedReader struct{ reads int }

func (r *observedReader) Read([]byte) (int, error) { r.reads++; return 0, io.EOF }

func TestAgentConfigureRejectsManifestTamperingBeforeDelivery(t *testing.T) {
	mutations := map[string]func(*Lease){
		"missing":   func(l *Lease) { l.Manifest = nil },
		"namespace": func(l *Lease) { l.Manifest.Namespace = "other-" },
		"name": func(l *Lease) {
			l.Manifest.Request.RunnerName = "fixture-99-1234abcd"
			l.Manifest.Request.ContainerName = l.Manifest.Request.RunnerName
		},
		"container":  func(l *Lease) { l.Manifest.Request.ContainerName = "other" },
		"repository": func(l *Lease) { l.Manifest.Request.RepoURL = "https://github.com/other/repo" },
		"image":      func(l *Lease) { l.Manifest.Request.Image = "other:latest" },
		"labels":     func(l *Lease) { l.Manifest.Request.Labels = "self-hosted,linux,other" },
		"job":        func(l *Lease) { l.Receipt.JobID++ },
		"phase":      func(l *Lease) { l.Phase = Running },
		"expiry":     func(l *Lease) { l.TokenExpiresUnix = 0 },
	}
	a, backend, _, _, _ := transportFixture(t)
	for name, change := range mutations {
		t.Run(name, func(t *testing.T) {
			lease := transportLease()
			change(&lease)
			input := &observedReader{}
			if _, err := a.Configure(context.Background(), lease, input); err != ErrQuarantined || input.reads != 0 {
				t.Fatal("invalid manifest consumed token input")
			}
			// Bypass client validation to exercise the authenticated server boundary.
			body, _ := json.Marshal(agentRequest{Version: 2, Method: "configure", Lease: &lease, Token: []byte(tokenCanary)})
			resp, err := a.client.Post(a.endpoint, "application/json", strings.NewReader(string(body)))
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				t.Fatal("server accepted invalid manifest")
			}
		})
	}
	if backend.count() != 0 {
		t.Fatal("tampered configuration reached backend")
	}
}

func TestAgentV1FramesAndRouteCannotDowngrade(t *testing.T) {
	a, backend, _, _, _ := transportFixture(t)
	lease := transportLease()
	for _, path := range []string{a.endpoint, strings.TrimSuffix(a.endpoint, "/agent/v2") + "/agent/v1"} {
		body, _ := json.Marshal(agentRequest{Version: 1, Method: "configure", Key: lease.Key, Token: []byte(tokenCanary)})
		resp, err := a.client.Post(path, "application/json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatal("v1 configuration accepted")
		}
	}
	if backend.count() != 0 {
		t.Fatal("legacy frame reached backend")
	}
}

func TestBoundReserveRejectsManifestBeforeConsumingReceipt(t *testing.T) {
	f, _, q := commandFixture(t)
	ctx := context.Background()
	q.Image = "other:latest"
	if _, err := f.store.reserve(ctx, f.owner, 4, "bad", "bad", &LaunchManifest{"fixture-", q}); err != ErrQuarantined {
		t.Fatal("invalid manifest reserved")
	}
	lease, err := f.store.Current(ctx)
	if err != nil || lease != nil || f.mints != 0 {
		t.Fatal("invalid manifest caused effect")
	}
}

func TestLegacyUnboundLaunchCannotConfigureRemoteAgent(t *testing.T) {
	f := newProtocolFixture(t)
	remote, backend, _, _, _ := transportFixture(t)
	f.supervisor.Agent = remote
	if err := f.supervisor.Launch(context.Background(), f.owner, 1, "legacy", "legacy"); err != ErrQuarantined {
		t.Fatal("unbound remote launch succeeded")
	}
	if backend.count() != 0 {
		t.Fatal("unbound lease reached agent")
	}
	lease, err := f.store.Current(context.Background())
	if err != nil || lease == nil || lease.Phase != Quarantined {
		t.Fatal("failed legacy attempt released lease")
	}
}
