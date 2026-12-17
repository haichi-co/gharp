package protocol

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Keep the connection open across the kill. The parent chooses which side
// of SQLite COMMIT to interrupt, without installing hooks in the broker.
func crashAssignment(t *testing.T, s *Store, mode string) {
	ctx := context.Background()
	c, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	exec := func(query string, args ...any) {
		if _, err := c.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("BEGIN IMMEDIATE")
	var raw []byte
	var st state
	if c.QueryRowContext(ctx, "SELECT state FROM journal").Scan(&raw) != nil || json.Unmarshal(raw, &st) != nil || !s.valid(&st) {
		t.Fatal("invalid starting journal")
	}
	l := *st.Held
	r := st.Receipts[4]
	current := reconciliation{lease: l, demand: r, actual: st.Assignments[r.ActualJobID]}
	switch {
	case strings.Contains(mode, "explicit"):
		requestDrain(&st, "explicit")
	default:
		phase := "in_progress"
		if strings.Contains(mode, "terminal") {
			phase = "completed"
		}
		job := JobObservation{JobID: 5, Identity: r.Receipt.Identity, AppID: r.Receipt.AppID, RunnerID: l.RunnerID, RunnerName: l.Manifest.Request.RunnerName, Status: phase, ObservedAt: r.StartedAt}
		if !applyAssignment(&st, current, job, r.StartedAt) {
			t.Fatal("assignment denied")
		}
	}
	raw, err = s.encode(&st)
	if err != nil || !s.valid(&st) {
		t.Fatal("invalid transaction")
	}
	exec("UPDATE journal SET state=?", raw)
	if strings.HasSuffix(mode, "after") {
		exec("COMMIT")
	}
	fmt.Println("ready")
	for {
		time.Sleep(time.Second)
	}
}

func TestV2AssignmentCommitCrash(t *testing.T) {
	for _, action := range []string{"bind", "terminal"} {
		testCrash(t, action)
	}
}
func TestV2CleanupCrashAndProof(t *testing.T) { testCrash(t, "explicit") }

func testCrash(t *testing.T, action string) {
	for _, side := range []string{"before", "after"} {
		t.Run(action+"/"+side, func(t *testing.T) {
			ctx := context.Background()
			f := newV2Fixture(t)
			l, receipt := f.launch()
			f.job(5, 0, "queued")
			f.status(f.event(5, 0, "queued", "alternate"), 202)
			if action == "terminal" {
				f.bind(l, 5)
			}
			if err := f.store.Close(); err != nil {
				t.Fatal(err)
			}
			cmd, _, _ := helper(t, "v2-"+action+"-"+side, f.path)
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if cmd.Wait() == nil {
				t.Fatal("expected process kill")
			}
			s, err := Open(ctx, f.path, storeID)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			f.store = s
			f.supervisor, err = NewSupervisor(s, denyAdmission{}, f.supervisor.Issuer, f.backend, f.now, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			r, a := f.read()
			bound := action == "terminal" || action == "bind" && side == "after"
			drained := action != "bind" && side == "after"
			if r.Receipt != receipt || r.Key != l.Key || (a.JobID == 5) != bound || (a.Phase == "completed") != (action == "terminal" && drained) || (r.Drain != "") != drained {
				t.Fatalf("wrong commit boundary: %q %q", r.Drain, a.Phase)
			}
			if err = s.change(ctx, &f.owner, func(st *state) error {
				if (st.Receipts[5].State == "consumed") != bound || (st.Held.Phase == Quarantined) != drained {
					return ErrStore
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			old := f.owner
			f.owner, err = f.supervisor.Recover(ctx)
			if err != ErrQuarantined || f.owner.Epoch != old.Epoch+1 || f.backend.fences.Load() != 1 {
				t.Fatal("recovery skipped fence or accepted partial proof", err)
			}
			if f.supervisor.DrainKey(ctx, old, l.Key) != ErrFenced || s.Advance(ctx, old, l.Key, StartRequested, Running, 0) != ErrFenced {
				t.Fatal("old owner not fenced")
			}
			f.effects(2, 1, 1, 1)
			f.advance(2 * time.Hour)
			for name, invalid := range map[string]func(*ExitProof){
				"store":     func(p *ExitProof) { p.Owner.StoreID = "other" },
				"epoch":     func(p *ExitProof) { p.Owner = old },
				"lease":     func(p *ExitProof) { p.LeaseID = "other" },
				"request":   func(p *ExitProof) { p.RequestID = "other" },
				"starts":    func(p *ExitProof) { p.StartsSettled = false },
				"runtime":   func(p *ExitProof) { p.RuntimeExited = false },
				"bootstrap": func(p *ExitProof) { p.BootstrapExited = false },
				"absent":    func(p *ExitProof) { p.RegistrationAbsent = false },
				"future":    func(p *ExitProof) { p.NoFutureRegistration = false },
			} {
				p := certificate(f.owner, *l)
				invalid(&p)
				if s.Retire(ctx, f.owner, p) != ErrQuarantined {
					t.Fatal("invalid proof accepted", name)
				}
			}
			reason := "recovery"
			if drained {
				reason = "explicit"
				if action == "terminal" {
					reason = "completed"
				}
			}
			f.drain(l, reason, 2, 1, 1)
			_, history := f.read()
			if history != a || s.Retire(ctx, f.owner, certificate(f.owner, *l)) != ErrQuarantined {
				t.Fatal("lost history or retired twice")
			}
		})
	}
}
