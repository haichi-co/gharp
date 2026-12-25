package protocol

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func journal(t *testing.T, s *Store, fn func(*state)) {
	t.Helper()
	if err := s.change(context.Background(), nil, func(st *state) error { fn(st); return nil }); err != nil {
		t.Fatal(err)
	}
}

func sizes(t *testing.T, s *Store) (receipts, assignments, deliveries, ingress int) {
	journal(t, s, func(st *state) {
		receipts, assignments = len(st.Receipts), len(st.Assignments)
		if st.Gateway != nil {
			deliveries, ingress = len(st.Gateway.Deliveries), len(st.Gateway.Ingress)
		}
	})
	return
}

// age moves the gateway's clock and GitHub's observations forward.
func (f *gatewayFixture) age(d time.Duration) {
	f.now = f.now.Add(d)
	f.authority.mu.Lock()
	f.authority.snapshot.ObservedAt = f.now
	f.authority.mu.Unlock()
}

func accept() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) })
}

func TestRetentionReplayAfterPruningIsHarmless(t *testing.T) {
	f := newGatewayFixture(t)
	completed := bytes.Replace(f.body, []byte(`"queued"`), []byte(`"completed"`), 1)
	running := bytes.Replace(f.body, []byte(`"queued"`), []byte(`"in_progress"`), 1)
	if f.send(f.gateway, f.body, "workflow_job", "queued", accept()) != 202 {
		t.Fatal("not admitted")
	}
	if f.send(f.gateway, completed, "workflow_job", "completed", accept()) != 202 {
		t.Fatal("completion not forwarded")
	}
	f.age(historyRetention - time.Minute)
	journal(t, f.store, func(*state) {})
	if r, _, d, _ := sizes(t, f.store); r != 1 || d != 2 {
		t.Fatal("pruned inside retention", r, d)
	}
	f.age(2 * time.Minute)
	journal(t, f.store, func(*state) {})
	if r, _, d, i := sizes(t, f.store); r != 0 || d != 0 || i != 0 {
		t.Fatal("kept past retention", r, d, i)
	}
	// GitHub now says what it says about any job this old.
	f.authority.snapshot.JobStatus = "completed"
	_, g := f.reopen()
	for _, replay := range []struct {
		body     []byte
		delivery string
	}{{f.body, "queued"}, {f.body, "queued-again"}, {running, "running"}, {completed, "completed"}} {
		if code := f.send(g, replay.body, "workflow_job", replay.delivery, noForward(t)); code != 200 {
			t.Fatal(replay.delivery, code)
		}
	}
	if r, a, d, _ := sizes(t, f.store); r != 0 || a != 0 || d != 0 {
		t.Fatal("replay journaled", r, a, d)
	}
	if _, err := f.store.Reserve(context.Background(), f.owner, 4, "lease", "request"); err != ErrReplay {
		t.Fatal("pruned job reserved", err)
	}
}

func TestRetentionKeepsUnfinishedWork(t *testing.T) {
	for _, status := range []string{"pending", "retry", "admitted"} {
		t.Run(status, func(t *testing.T) {
			f := newGatewayFixture(t)
			f.send(f.gateway, f.body, "workflow_job", "queued", accept())
			journal(t, f.store, func(st *state) {
				if status == "admitted" {
					return
				}
				d := st.Gateway.Deliveries["queued"]
				d.Status = status
				st.Gateway.Deliveries["queued"] = d
				markDemand(st, 4, "completed", f.now)
			})
			f.age(10 * historyRetention)
			journal(t, f.store, func(*state) {})
			if r, _, d, i := sizes(t, f.store); r != 1 || d != 1 || i != 1 {
				t.Fatal("dropped", r, d, i)
			}
		})
	}
}

func TestRetentionKeepsLiveAndWaitingJobsThenDropsThem(t *testing.T) {
	f := newV2Fixture(t)
	f.store.setClock(f.now) // the fixture replaces the gateway's clock
	f.job(5, 0, "queued")
	f.status(f.event(5, 0, "queued", "queue-5"), 202)
	l, _ := f.launch()
	f.bind(l, 5)
	_, _, held, _ := sizes(t, f.store)
	f.advance(2 * historyRetention)
	journal(t, f.store, func(*state) {})
	if r, a, d, _ := sizes(t, f.store); r != 2 || a != 1 || d != held {
		t.Fatal("dropped under a live lease", r, a, d)
	}
	f.job(5, assignedRunner, "completed")
	f.status(f.event(5, assignedRunner, "completed", "end-5"), 202)
	f.drain(l, "completed", 3, 1, 1)
	// Job 4 did not run, so it is waiting again and keeps job 5 with it.
	f.advance(2 * historyRetention)
	journal(t, f.store, func(*state) {})
	if r, a, _, _ := sizes(t, f.store); r != 2 || a != 1 {
		t.Fatal("dropped a waiting job", r, a)
	}
	f.status(f.event(4, 0, "cancelled", "end-4"), 202)
	f.advance(historyRetention + time.Hour)
	journal(t, f.store, func(*state) {})
	if r, a, d, i := sizes(t, f.store); r != 0 || a != 0 || d != 0 || i != 0 {
		t.Fatal("kept", r, a, d, i)
	}
}

// A lease held longer than the retention, as after a long outage, is not dropped
// by the transaction that ends it: the manager still has to read "gone".
func TestRetentionAgesAJobFromTheEndOfItsLaunch(t *testing.T) {
	f := newV2Fixture(t)
	f.store.setClock(f.now)
	l, _ := f.launch()
	if err := f.store.Quarantine(context.Background(), f.owner, l.Key); err != nil {
		t.Fatal(err)
	}
	f.advance(2 * historyRetention)
	// Settled with no word from GitHub, so only the end of the launch is new.
	f.settled.Store(true)
	waitV2(t, func() bool {
		_ = f.supervisor.DrainKey(context.Background(), f.owner, l.Key)
		held, err := f.store.Current(context.Background())
		return err == nil && held == nil
	})
	a, err := NewReconcilerAdapter(f.supervisor, f.owner, "fixture-")
	if err != nil {
		t.Fatal(err)
	}
	name := f.request(4).RunnerName
	if present, err := a.Inspect(context.Background(), name); err != nil || present {
		t.Fatal("ended runner not answered gone", present, err)
	}
	f.advance(historyRetention + time.Hour)
	journal(t, f.store, func(*state) {})
	if r, _, _, _ := sizes(t, f.store); r != 0 {
		t.Fatal("kept", r)
	}
}

// A launch and the job its runner took are linked, so neither goes alone.
func TestRetentionDropsLinkedJobsTogether(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	old := now.Add(-2 * historyRetention)
	for _, c := range []struct {
		name                    string
		launch, taken, assigned time.Time
		kept                    int
	}{
		{"all-old", old, old, old, 0},
		{"recent-launch", now, old, old, 2},
		{"recent-job", old, now, old, 2},
		{"recent-assignment", old, old, now, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := &state{
				Receipts: map[int64]record{
					4: {State: "terminal", LifecycleAt: c.launch},
					5: {State: "consumed", ConsumedBy: 4, LifecycleAt: c.taken},
				},
				Assignments: map[int64]assignment{5: {JobID: 5, LaunchJobID: 4, Latest: c.assigned}},
			}
			pruneHistory(st, now)
			if len(st.Receipts) != c.kept || len(st.Assignments) != c.kept/2 {
				t.Fatal(len(st.Receipts), len(st.Assignments))
			}
		})
	}
}

// A journal filled by an older broker opens as it is, shrinks when the gateway
// attaches, and takes new work.
func TestRetentionAtTheSizeLimitAcrossRestart(t *testing.T) {
	f := newGatewayFixture(t)
	ctx := context.Background()
	const jobs = 6000
	var seed record
	f.send(f.gateway, f.body, "workflow_job", "queued", accept())
	journal(t, f.store, func(st *state) { seed = st.Receipts[4] })
	f.store.Close()
	s, err := Open(ctx, f.path, storeID)
	if err != nil {
		t.Fatal(err)
	}
	fill := func(n int) error {
		return s.change(ctx, nil, func(st *state) error {
			for range n {
				job := int64(1000 + len(st.Receipts))
				r := seed
				r.Receipt.JobID, r.State, r.Lifecycle = job, "revoked", "completed"
				r.Receipt.AdmissionDigest = fmt.Sprintf("%064x", job)
				st.Receipts[job] = r
				for _, kind := range []string{"queued", "completed"} {
					id := fmt.Sprintf("%s-%032d", kind, job)
					st.Gateway.Ingress[id] = r.Receipt.AdmissionDigest
					st.Gateway.Deliveries[id] = gatewayDelivery{Digest: r.Receipt.AdmissionDigest, Semantic: fmt.Sprintf("%064d", job), Status: "done", Kind: kind, Epoch: 1, JobID: job}
				}
				st.Gateway.Ingress[fmt.Sprintf("orphan-%032d", job)] = fixtureTrust
			}
			return nil
		})
	}
	added := 0
	for step := jobs; step > 0; step /= 2 {
		for fill(step) == nil {
			added += step
		}
	}
	if fill(1) != ErrStore {
		t.Fatal("not at the limit")
	}
	s.Close()
	t.Logf("journal full at %d finished jobs", added)

	f.age(historyRetention + time.Hour)
	s, g := f.reopen()
	// Only the admitted job 4 and its delivery stay.
	if r, _, d, i := sizes(t, s); r != 1 || d != 1 || i != 1 {
		t.Fatal("not pruned on attach", r, d, i)
	}
	next := bytes.Replace(f.body, []byte(`"id":4,`), []byte(`"id":6,`), 1)
	f.authority.snapshot.JobID = 6
	if code := f.send(g, next, "workflow_job", "next", accept()); code != 202 {
		t.Fatal("no room for new work", code)
	}
}

func TestDeliveryWithoutARecordIsNotJournaled(t *testing.T) {
	f := newGatewayFixture(t)
	hosted := bytes.Replace(f.body, []byte(`["self-hosted","linux","trusted"]`), []byte(`["ubuntu-latest"]`), 1)
	if f.send(f.gateway, hosted, "workflow_job", "hosted", noForward(t)) != 200 {
		t.Fatal("hosted job refused")
	}
	if _, _, d, i := sizes(t, f.store); d != 0 || i != 0 {
		t.Fatal("journaled", d, i)
	}
}
