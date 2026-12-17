package protocol

import (
	"context"
	"net/http"
	"testing"
)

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
			if lost {
				if err != ErrStore {
					t.Fatal("inconsistent tombstone accepted", err)
				}
				// Corrupt the durable bytes externally. Any subsequent
				// authorization must fail closed even if the caller kept D.
				r, readErr := f.store.Receipt(ctx, 4)
				if readErr != nil {
					t.Fatal(readErr)
				}
				if _, err = f.store.db.Exec("UPDATE journal SET state=json_remove(state, '$.Held')"); err != nil {
					t.Fatal(err)
				}
				if f.gateway.Check(ctx, r) != ErrStore {
					t.Fatal("corrupt lease gained authority")
				}
				return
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
