package protocol

import (
	"context"
	"net/http"
	"testing"
	"time"

	proof "gharp.local/admissionproof"
)

type bindingAuthority struct {
	f                                     *gatewayFixture
	status                                string
	runner                                int64
	registered, poison, quarantine, stale bool
}

func (b *bindingAuthority) Observe(ctx context.Context, _ string, _ int64) (proof.Snapshot, error) {
	s := b.f.authority.snapshot
	l, err := b.f.store.Current(ctx)
	if err != nil {
		return proof.Snapshot{}, err
	}
	if l != nil && (l.Phase == Running || l.Phase == StartRequested || b.registered && l.Phase == Registered) {
		s.JobStatus = b.status
		s.JobRunnerID = b.runner
		if b.poison {
			if err = b.f.gateway.ReplacePolicy(ctx, proof.Policy{Version: 2, ExpiresAt: b.f.now.Add(time.Hour)}); err != nil {
				return proof.Snapshot{}, err
			}
		}
		if b.quarantine {
			if err = b.f.store.Quarantine(ctx, b.f.owner, l.Key); err != nil {
				return proof.Snapshot{}, err
			}
		}
		if b.stale {
			s.ObservedAt = b.f.now.Add(-b.f.cfg.MaxSnapshotAge)
		}
	}
	return s, nil
}
func TestOwnedInProgressBindingCompletesLaunch(t *testing.T) {
	f := newGatewayFixture(t)
	f.gateway.authority = &bindingAuthority{f: f, status: "in_progress", runner: 1234}
	backend := &agentBackend{}
	backend.start = func(ctx context.Context, _ Key) error {
		r, err := f.store.Receipt(ctx, 4)
		if err != nil {
			return err
		}
		return f.gateway.Check(ctx, r)
	}
	issuer := issuerFunc(func(context.Context, Receipt) (Secret, error) {
		return Secret{[]byte(tokenCanary), f.now.Add(time.Hour)}, nil
	})
	sup, err := NewSupervisor(f.store, f.gateway, issuer, backend, func() time.Time { return f.now }, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := NewCommandAdapter(sup, f.cfg.Namespace)
	if err != nil {
		t.Fatal(err)
	}
	// Admit independently, then exercise the actual post-start Check call.
	f.send(f.gateway, f.body, "workflow_job", "queued", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	q := transportLease().Manifest.Request
	if err = adapter.Launch(context.Background(), f.owner, q, "owned", "owned"); err != nil {
		t.Fatalf("owned in_progress binding was quarantined: %v", err)
	}
	held, err := f.store.Current(context.Background())
	if err != nil || held == nil || held.Phase != Running {
		t.Fatal("owned binding not retained as running")
	}
}

func TestPostStartBindingMatrix(t *testing.T) {
	cases := []struct {
		name, status                                   string
		runner                                         int64
		registered, poison, quarantine, stale, allowed bool
	}{
		{name: "queued-unbound", status: "queued", allowed: true},
		{name: "queued-owned", status: "queued", runner: 1234, allowed: true},
		{name: "queued-foreign", status: "queued", runner: 9999},
		{name: "progress-owned", status: "in_progress", runner: 1234, allowed: true},
		{name: "progress-missing", status: "in_progress"},
		{name: "progress-foreign", status: "in_progress", runner: 9999},
		{name: "completed", status: "completed", runner: 1234},
		{name: "cancelled", status: "cancelled"},
		{name: "assigned-before-start", status: "in_progress", runner: 1234, registered: true},
		{name: "policy-removed-during-read", status: "in_progress", runner: 1234, poison: true},
		{name: "quarantined-during-read", status: "in_progress", runner: 1234, quarantine: true},
		{name: "stale-owned", status: "in_progress", runner: 1234, stale: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newGatewayFixture(t)
			ctx := context.Background()
			f.gateway.authority = &bindingAuthority{f, tc.status, tc.runner, tc.registered, tc.poison, tc.quarantine, tc.stale}
			backend := &agentBackend{}
			mints := 0
			issuer := issuerFunc(func(context.Context, Receipt) (Secret, error) {
				mints++
				return Secret{[]byte(tokenCanary), f.now.Add(time.Hour)}, nil
			})
			sup, err := NewSupervisor(f.store, f.gateway, issuer, backend, func() time.Time { return f.now }, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			adapter, err := NewCommandAdapter(sup, f.cfg.Namespace)
			if err != nil {
				t.Fatal(err)
			}
			if f.send(f.gateway, f.body, "workflow_job", "queued", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })) != 200 {
				t.Fatal("ingress positive control failed")
			}
			q := transportLease().Manifest.Request
			err = adapter.Launch(ctx, f.owner, q, "matrix", "matrix")
			held, readErr := f.store.Current(ctx)
			if readErr != nil || held == nil {
				t.Fatal("binding lost held lease")
			}
			if tc.allowed {
				if err != nil || held.Phase != Running {
					t.Fatal("owned binding denied", err)
				}
			} else {
				if err != ErrQuarantined || held.Phase != Quarantined {
					t.Fatal("invalid binding granted", err, held.Phase)
				}
			}
			expectedStarts := int64(1)
			if tc.registered {
				expectedStarts = 0
			}
			if backend.starts.Load() != expectedStarts || mints != 1 {
				t.Fatal("unexpected start/mint count")
			}
			if retry := adapter.Launch(ctx, f.owner, q, "retry", "retry"); retry == nil || backend.starts.Load() != expectedStarts || mints != 1 {
				t.Fatal("binding check replayed launch")
			}
		})
	}
}

func TestQueuedAdmissionRejectsAlreadyAssignedJob(t *testing.T) {
	f := newGatewayFixture(t)
	f.authority.snapshot.JobRunnerID = 1234
	if f.send(f.gateway, f.body, "workflow_job", "already-assigned", noForward(t)) != 200 {
		t.Fatal("unexpected denial response")
	}
	if _, err := f.store.Receipt(context.Background(), 4); err != ErrReplay {
		t.Fatal("assigned queued job gained receipt")
	}
}

func TestQuarantinedAndLostLeaseCannotRegainAuthority(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(map[bool]string{false: "quarantined", true: "missing-held"}[lost], func(t *testing.T) {
			f := newGatewayFixture(t)
			ctx := context.Background()
			f.send(f.gateway, f.body, "workflow_job", "queued", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
			l, err := f.store.Reserve(ctx, f.owner, 4, "held", "held")
			if err != nil {
				t.Fatal(err)
			}
			if lost {
				err = f.store.change(ctx, &f.owner, func(st *state) error { st.Held = nil; return nil })
			} else {
				err = f.store.Quarantine(ctx, f.owner, l.Key)
			}
			if err != nil {
				t.Fatal(err)
			}
			r, err := f.store.Receipt(ctx, 4)
			if err != nil {
				t.Fatal(err)
			}
			if f.gateway.Check(ctx, r) != ErrQuarantined {
				t.Fatal("unknown lease regained authority")
			}
		})
	}
}
