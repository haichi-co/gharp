package protocol

import (
	"bytes"
	"context"
	"net/http"
	"testing"
	"time"
)

// This models lifecycle events after a hypothetical assignment; it does not
// simulate GitHub scheduling or prove that either job actually executes.
func TestAssignmentCompletionDiagnostic(t *testing.T) {
	for _, tc := range []struct {
		name                              string
		alternateKnown, triggerCompletion bool
	}{
		{name: "trigger-completes", triggerCompletion: true},
		{name: "unknown-alternate-completes"},
		{name: "admitted-alternate-completes", alternateKnown: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGatewayFixture(t)
			ctx := context.Background()
			nextCalls := 0
			next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { nextCalls++; w.WriteHeader(200) })
			if f.send(f.gateway, f.body, "workflow_job", "trigger-queued", next) != 200 || nextCalls != 1 {
				t.Fatal("trigger admission failed")
			}
			alternate := bytes.Replace(f.body, []byte(`"id":4,"labels"`), []byte(`"id":5,"labels"`), 1)
			if tc.alternateKnown {
				f.authority.snapshot.JobID = 5
				if f.send(f.gateway, alternate, "workflow_job", "alternate-queued", next) != 200 || nextCalls != 2 {
					t.Fatal("alternate admission failed")
				}
				f.authority.snapshot.JobID = 4
			}
			mints := 0
			backend := &agentBackend{}
			sup, err := NewSupervisor(f.store, f.gateway, issuerFunc(func(context.Context, Receipt) (Secret, error) {
				mints++
				return Secret{[]byte(tokenCanary), f.now.Add(time.Hour)}, nil
			}), backend, func() time.Time { return f.now }, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			adapter, err := NewCommandAdapter(sup, f.cfg.Namespace)
			if err != nil {
				t.Fatal(err)
			}
			q := transportLease().Manifest.Request
			if err = adapter.Launch(ctx, f.owner, q, "lease", "request"); err != nil {
				t.Fatal(err)
			}
			event := alternate
			if tc.triggerCompletion {
				event = f.body
			}
			event = bytes.Replace(event, []byte(`"queued"`), []byte(`"completed"`), 1)
			before := nextCalls
			if f.send(f.gateway, event, "workflow_job", "completion", next) != 200 {
				t.Fatal("completion failed")
			}
			wantForward := tc.alternateKnown || tc.triggerCompletion
			if (nextCalls == before+1) != wantForward {
				t.Fatalf("completion forward=%v", nextCalls > before)
			}
			held, err := f.store.Current(ctx)
			if err != nil || held == nil {
				t.Fatal("held lease lost", err)
			}
			want := Running
			if tc.triggerCompletion {
				want = Quarantined
			}
			if held.Phase != want || held.Receipt.JobID != 4 {
				t.Fatalf("held=%+v want phase %s", held, want)
			}
			if _, err = f.store.Reserve(ctx, f.owner, 4, "replay", "replay"); err != ErrReplay {
				t.Fatalf("spent trigger reserve: %v", err)
			}
			if f.send(f.gateway, f.body, "workflow_job", "trigger-replay", noForward(t)) != 200 {
				t.Fatal("replay response")
			}
			// Explicit drain is a separate action; completion for job 5 did not request it.
			if err = sup.Drain(ctx, f.owner); err != nil {
				t.Fatalf("explicit drain: %v", err)
			}
			if current, err := f.store.Current(ctx); err != nil || current != nil {
				t.Fatal("drain did not retire", err)
			}
			if _, err = f.store.Reserve(ctx, f.owner, 4, "after-drain", "after-drain"); err != ErrReplay {
				t.Fatalf("retired trigger replay: %v", err)
			}
			if tc.alternateKnown {
				if _, err = f.store.Reserve(ctx, f.owner, 5, "alternate-replay", "alternate-replay"); err != ErrReplay {
					t.Fatalf("completed alternate replay: %v", err)
				}
			}
			if mints != 1 || backend.starts.Load() != 1 || backend.cleanups.Load() != 1 {
				t.Fatal("unexpected repeated effects")
			}
		})
	}
}
