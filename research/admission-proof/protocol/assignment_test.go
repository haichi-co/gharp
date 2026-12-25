package protocol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	proof "gharp.local/admissionproof"
)

const assignedRunner = 1234
const otherRunner = 4321

type assignmentAuthority struct {
	mu               sync.Mutex
	now              func() time.Time
	scope            ScopeSnapshot
	jobs             map[int64]JobObservation
	candidates       []JobObservation
	incomplete       bool
	scopeErr, jobErr error
	beforeJob        func()
}

func (a *assignmentAuthority) ObserveScope(context.Context, proof.Identity) (ScopeSnapshot, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.scope, a.scopeErr
}
func (a *assignmentAuthority) ObserveJob(_ context.Context, _ proof.Identity, id int64) (JobObservation, error) {
	a.mu.Lock()
	v, ok := a.jobs[id]
	err, before := a.jobErr, a.beforeJob
	a.mu.Unlock()
	if before != nil {
		before()
	}
	if err == nil && !ok {
		err = errors.New("fixture 404")
	}
	return v, err
}
func (a *assignmentAuthority) FindAssignments(context.Context, proof.Identity, int64, time.Time) (AssignmentScan, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return AssignmentScan{append([]JobObservation(nil), a.candidates...), !a.incomplete, a.now()}, nil
}

type v2Fixture struct {
	*gatewayFixture
	a               *assignmentAuthority
	supervisor      *Supervisor
	command         *CommandAdapter
	backend         *agentBackend
	now             func() time.Time
	clock           atomic.Int64
	mints, forwards atomic.Int64
	settled         atomic.Bool
}

func newV2Fixture(t *testing.T) *v2Fixture { return timedFixture(t, fixtureTiming) }
func timedFixture(t *testing.T, timing Timing) *v2Fixture {
	f := &v2Fixture{gatewayFixture: timedGateway(t, timing), backend: &agentBackend{}}
	f.now = func() time.Time { return f.gatewayFixture.now.Add(time.Duration(f.clock.Load())) }
	f.gateway.now = f.now
	f.a = &assignmentAuthority{now: f.now, jobs: map[int64]JobObservation{}, scope: ScopeSnapshot{
		Identity: f.id, AppID: f.cfg.AppID, AccountID: f.id.OrgID, OwnerType: "Organization",
		Visibility: "private", Selected: true, ObservedAt: f.now(),
	}}
	f.gateway.authority = f.a
	f.backend.cleanup = func(_ context.Context, o Owner, l Lease) (ExitProof, error) {
		p := certificate(o, l)
		p.NoFutureRegistration = f.settled.Load()
		return p, nil
	}
	var err error
	f.supervisor, err = NewSupervisor(f.store, f.gateway, issuerFunc(func(context.Context, Receipt) (Secret, error) {
		f.mints.Add(1)
		return Secret{[]byte(tokenCanary), f.now().Add(time.Hour)}, nil
	}), f.backend, f.now, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	f.command, err = NewCommandAdapter(f.supervisor, f.cfg.Namespace)
	if err != nil {
		t.Fatal(err)
	}
	f.job(4, 0, "queued")
	return f
}

func (f *v2Fixture) advance(elapsed time.Duration) {
	f.a.mu.Lock()
	defer f.a.mu.Unlock()
	f.clock.Add(int64(elapsed))
	f.a.scope.ObservedAt = f.now()
}

func (f *v2Fixture) job(id, runner int64, status string) JobObservation {
	f.a.mu.Lock()
	defer f.a.mu.Unlock()
	v := JobObservation{Identity: f.id, AppID: f.cfg.AppID, JobID: id, RunnerID: runner,
		RunID: 90, RunAttempt: 1, Status: status, ObservedAt: f.now(), Labels: f.cfg.Labels}
	if status == "completed" {
		v.Conclusion = "success"
	}
	if runner == assignedRunner {
		v.RunnerName = f.request(4).RunnerName
	} else if runner != 0 {
		v.RunnerName = "another-runner"
	}
	f.a.jobs[id] = v
	return v
}

func (f *v2Fixture) scan(candidates ...JobObservation) {
	f.a.mu.Lock()
	defer f.a.mu.Unlock()
	f.a.candidates = candidates
}

func (f *v2Fixture) request(id int64) proof.LaunchRequest {
	name := fmt.Sprintf("fixture-%d-1234abcd", id)
	return proof.LaunchRequest{RepoURL: "https://github.com/" + f.id.FullName,
		RunnerName: name, ContainerName: name, Image: f.cfg.Image, Labels: strings.Join(f.cfg.Labels, ",")}
}

func (f *v2Fixture) event(id, runner int64, action, delivery string) int {
	return f.eventScope(f.id, id, runner, action, delivery)
}

func (f *v2Fixture) eventScope(scope proof.Identity, id, runner int64, action, delivery string) int {
	result := "success"
	if action == "cancelled" {
		action, result, runner = "completed", "cancelled", 0
	}
	body, err := json.Marshal(map[string]any{
		"action": action,
		"repository": map[string]any{"id": scope.RepoID, "full_name": scope.FullName, "private": true,
			"visibility": "private", "owner": map[string]any{"id": scope.OrgID, "type": "Organization"}},
		"installation": map[string]any{"id": scope.InstallationID},
		"workflow_job": map[string]any{"id": id, "runner_id": runner, "labels": f.cfg.Labels, "conclusion": result},
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return f.send(f.gateway, body, "workflow_job", delivery, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.forwards.Add(1)
		w.WriteHeader(202)
	}))
}

func (f *v2Fixture) status(got, want int) {
	f.t.Helper()
	if got != want {
		f.t.Fatalf("HTTP status %d, want %d", got, want)
	}
}

func (f *v2Fixture) launch() (*Lease, Receipt) {
	f.t.Helper()
	ctx := context.Background()
	f.status(f.event(4, 0, "queued", "queue-4"), 202)
	r, err := f.store.Receipt(ctx, 4)
	if err != nil {
		f.t.Fatal(err)
	}
	if err = f.command.Launch(ctx, f.owner, f.request(4), "lease", "request"); err != nil {
		f.t.Fatal(err)
	}
	l, err := f.store.Current(ctx)
	if err != nil || l == nil || l.Receipt != r {
		f.t.Fatal("launch receipt changed or lease missing", err)
	}
	return l, r
}

func (f *v2Fixture) read() (record, assignment) {
	f.t.Helper()
	var launch record
	var a assignment
	err := f.store.change(context.Background(), &f.owner, func(st *state) error {
		launch = st.Receipts[4]
		actual := launch.ActualJobID
		if n := len(launch.Earlier); actual == 0 && n > 0 {
			actual = launch.Earlier[n-1].ActualJobID // The launch was set aside (#108).
		}
		a = st.Assignments[actual]
		return nil
	})
	if err != nil {
		f.t.Fatal(err)
	}
	var raw []byte
	if err = f.store.db.QueryRow("SELECT state FROM journal").Scan(&raw); err != nil || bytes.Contains(raw, []byte(tokenCanary)) {
		f.t.Fatal("journal unreadable or contains token", err)
	}
	return launch, a
}

func (f *v2Fixture) effects(forwards, mints, starts, cleanups int64) {
	f.t.Helper()
	if f.forwards.Load() != forwards || f.mints.Load() != mints || f.backend.starts.Load() != starts ||
		f.backend.cleanups.Load() != cleanups {
		f.t.Fatalf("forwards/mints/starts/cleanups = %d/%d/%d/%d, want %d/%d/%d/%d", f.forwards.Load(),
			f.mints.Load(), f.backend.starts.Load(), f.backend.cleanups.Load(), forwards, mints, starts, cleanups)
	}
}

func waitV2(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("worker did not observe the durable intent")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// settledAtLeast checks the effect counters when cleanup may have run again.
// A quarantined lease is retried on every poll, by design, until its proof is
// complete, so a slow runner can see more than one attempt.
func (f *v2Fixture) effectsWithRetries(forwards, mints, starts, minCleanups int64) {
	f.t.Helper()
	if f.forwards.Load() != forwards || f.mints.Load() != mints || f.backend.starts.Load() != starts ||
		f.backend.cleanups.Load() < minCleanups {
		f.t.Fatalf("forwards/mints/starts/cleanups = %d/%d/%d/%d, want %d/%d/%d/at least %d", f.forwards.Load(),
			f.mints.Load(), f.backend.starts.Load(), f.backend.cleanups.Load(), forwards, mints, starts, minCleanups)
	}
}

// ended reports that the launch under key is over: spent, or set aside because
// it did not run its job (#108).
func ended(r record, key Key) bool {
	return r.State == "terminal" && r.Key == key ||
		len(r.Earlier) > 0 && r.Earlier[len(r.Earlier)-1].Key == key
}

func (f *v2Fixture) drain(l *Lease, reason string, forwards, mints, starts int64) {
	f.t.Helper()
	ctx := context.Background()
	waitV2(f.t, func() bool { return f.backend.cleanups.Load() >= 1 })
	// The effect counter advances on entry. Wait for the partial result
	// before issuing an explicit retry, which would otherwise coalesce.
	f.supervisor.cleanup.Lock()
	f.supervisor.cleanup.Unlock()
	held, err := f.store.Current(ctx)
	r, _ := f.read()
	if err != nil || held == nil || held.Key != l.Key || held.Receipt != l.Receipt || held.Phase != Quarantined || r.Drain != reason {
		f.t.Fatalf("incomplete proof changed the lease or drain reason: lease=%v reason=%q err=%v", held, r.Drain, err)
	}
	f.effectsWithRetries(forwards, mints, starts, 1)
	f.settled.Store(true)
	// The watcher may retire the lease first; the proof is then already settled.
	// A cleanup the watcher has in flight makes the explicit one report busy
	// rather than queue a second physical attempt; try again until it finishes.
	waitV2(f.t, func() bool {
		err = f.supervisor.DrainKey(ctx, f.owner, l.Key)
		return err == nil || err == ErrPhase
	})
	// An active watcher may be retiring the lease at the same moment.
	waitV2(f.t, func() bool { held, _ := f.store.Current(ctx); return held == nil })
	f.supervisor.cleanup.Lock()
	f.supervisor.cleanup.Unlock()
	held, err = f.store.Current(ctx)
	r, _ = f.read()
	if err != nil || held != nil || !ended(r, l.Key) || r.Receipt != l.Receipt {
		f.t.Fatal("matching proof did not atomically retire the exact lease", err)
	}
	retired := f.backend.cleanups.Load()
	if err = f.supervisor.DrainKey(ctx, f.owner, l.Key); err != ErrPhase {
		f.t.Fatal("retired key still grants cleanup", err)
	}
	f.supervisor.cleanup.Lock()
	f.supervisor.cleanup.Unlock()
	if f.backend.cleanups.Load() != retired {
		f.t.Fatal("cleanup ran for a retired key")
	}
	f.effectsWithRetries(forwards, mints, starts, 2)
}

func TestV2TriggerAssignment(t *testing.T) {
	f := newV2Fixture(t)
	f.backend.start = func(context.Context, Key) error {
		f.scan(f.job(4, assignedRunner, "in_progress"))
		return nil
	}
	l, r := f.launch()
	demand, a := f.read()
	if a.JobID != 4 || a.Key != l.Key || a.Phase != "in_progress" || a.RunnerID != assignedRunner || demand.Receipt != r || l.Phase != Running {
		t.Fatal("trigger assignment missing or demand overwritten")
	}
	f.effects(1, 1, 1, 0)
}

func testAlternate(t *testing.T, known bool) {
	f := newV2Fixture(t)
	l, r := f.launch()
	forwards := int64(1)
	if known {
		f.job(5, 0, "queued")
		f.status(f.event(5, 0, "queued", "queue-5"), 202)
		forwards++
	}
	job := f.job(5, assignedRunner, "in_progress")
	job.Labels = []string{"self-hosted"} // actual assignment can request a subset
	f.a.mu.Lock()
	f.a.jobs[5] = job
	f.a.mu.Unlock()
	if known {
		f.status(f.event(5, assignedRunner, "in_progress", "actual-5"), 202)
		forwards++
	} else {
		f.status(f.event(5, assignedRunner, "in_progress", "actual-5"), 200)
	}
	launch, a := f.read()
	if launch.Receipt != r || a.JobID != 5 || a.Key != l.Key || a.RunnerID != l.RunnerID || a.Phase != "in_progress" {
		t.Fatal("alternate assignment did not bind")
	}
	if err := f.store.change(context.Background(), &f.owner, func(st *state) error {
		d, exists := st.Receipts[5]
		if known != exists || exists && (d.State != "consumed" || d.ConsumedBy != 4 || d.Key != (Key{})) {
			t.Fatal("alternate receipt history incorrect")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.job(5, 0, "queued")
	f.status(f.event(5, 0, "queued", "late-5"), 200)
	if _, err := f.store.Reserve(context.Background(), f.owner, 5, "late", "late"); err != ErrReplay {
		t.Fatal("actual assignment reserved a second lease", err)
	}
	f.effects(forwards, 1, 1, 0)
}

func TestV2KnownAlternate(t *testing.T)   { testAlternate(t, true) }
func TestV2UnknownAlternate(t *testing.T) { testAlternate(t, false) }

func TestV2ActualCompletion(t *testing.T) {
	for _, tc := range []struct {
		name  string
		id    int64
		known bool
	}{
		{"trigger", 4, true}, {"alternate-known", 5, true}, {"alternate-unknown", 5, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newV2Fixture(t)
			l, _ := f.launch()
			forwards := int64(1)
			if tc.known && tc.id != 4 {
				f.job(tc.id, 0, "queued")
				f.status(f.event(tc.id, 0, "queued", "alternate"), 202)
				forwards++
			}
			f.job(tc.id, assignedRunner, "in_progress")
			if err := f.gateway.Reconcile(context.Background(), f.owner, l.Key, tc.id); err != nil {
				t.Fatal(err)
			}
			f.job(tc.id, assignedRunner, "completed")
			want := 200
			if tc.known {
				want = 202
				forwards++
			}
			f.status(f.event(tc.id, assignedRunner, "completed", "actual-complete"), want)
			_, a := f.read()
			if a.JobID != tc.id || a.Phase != "completed" || a.Conclusion != "success" {
				t.Fatal("actual completion missing")
			}
			f.drain(l, "completed", forwards, 1, 1)
			f.status(f.event(tc.id, assignedRunner, "in_progress", "late"), 200)
			f.effects(forwards, 1, 1, 2)
		})
	}
}

func TestV2CompletionFirst(t *testing.T) {
	for _, known := range []bool{false, true} {
		t.Run(fmt.Sprint(known), func(t *testing.T) {
			f := newV2Fixture(t)
			l, _ := f.launch()
			forwards, want := int64(1), 200
			if known {
				f.job(5, 0, "queued")
				f.status(f.event(5, 0, "queued", "alternate"), 202)
				forwards, want = 3, 202
			}
			f.job(5, assignedRunner, "completed")
			f.status(f.event(5, assignedRunner, "completed", "first"), want)
			_, a := f.read()
			if a.JobID != 5 || a.Phase != "completed" || a.Source != "api" {
				t.Fatal("completion-first did not bind through fresh observation")
			}
			f.status(f.event(5, assignedRunner, "in_progress", "late"), 200)
			f.drain(l, "completed", forwards, 1, 1)
		})
	}
}

func TestV2TriggerElsewhere(t *testing.T) {
	for _, action := range []string{"completed", "cancelled", "in_progress"} {
		t.Run(action, func(t *testing.T) {
			for _, cancelBeforeBinding := range []bool{false, true} {
				t.Run(fmt.Sprint(cancelBeforeBinding), func(t *testing.T) {
					f := newV2Fixture(t)
					l, r := f.launch()
					bind := func() {
						f.job(5, assignedRunner, "in_progress")
						f.status(f.event(5, assignedRunner, "in_progress", "alternate"), 200)
					}
					if !cancelBeforeBinding {
						bind()
					}
					f.status(f.event(4, otherRunner, action, "trigger-elsewhere"), 202)
					if cancelBeforeBinding {
						bind()
					}
					d, a := f.read()
					if d.Receipt != r || d.Drain != "" || demandQueued(d) || a.JobID != 5 || a.Phase != "in_progress" || a.Key != l.Key {
						t.Fatal("trigger event altered alternate lease")
					}
					f.effects(2, 1, 1, 0)
				})
			}
		})
	}
}

func TestV2PreStartDemandLost(t *testing.T) {
	for _, phase := range []Phase{Reserved, Minting, TokenReady, Bootstrapping, Registered} {
		for _, action := range []string{"completed", "cancelled", "in_progress"} {
			t.Run(string(phase)+"/"+action, func(t *testing.T) {
				f := newV2Fixture(t)
				ctx := context.Background()
				l, r := f.prestart(phase)
				f.status(f.event(4, otherRunner, action, "lost"), 202)
				if f.gateway.CheckDemand(ctx, r) != ErrQuarantined {
					t.Fatal("terminal demand still permits an effect")
				}
				f.drain(&l, "demand", 2, 0, 0)
			})
		}
	}
}

func TestV2StartRace(t *testing.T) {
	f := newV2Fixture(t)
	ctx := context.Background()
	f.status(f.event(4, 0, "queued", "queue"), 202)
	entered, ack := make(chan Key, 1), make(chan struct{})
	f.backend.start = func(_ context.Context, k Key) error { entered <- k; <-ack; return nil }
	result := make(chan error, 1)
	go func() { result <- f.command.Launch(ctx, f.owner, f.request(4), "lease", "request") }()
	var key Key
	select {
	case key = <-entered:
	case err := <-result:
		t.Fatal("start not called", err)
	case <-time.After(5 * time.Second):
		t.Fatal("start hung")
	}
	if err := f.gateway.ReplacePolicy(ctx, RepoPolicy{}); err != nil {
		t.Fatal(err)
	}
	close(ack)
	if err := <-result; err == nil {
		t.Fatal("late start ack resurrected revoked key")
	}
	l, err := f.store.Current(ctx)
	if err != nil || l == nil || l.Key != key {
		t.Fatal("start race lost lease", err)
	}
	f.drain(l, "scope", 1, 1, 1)
}

func TestV2NoAssignmentTimeout(t *testing.T) {
	for _, incomplete := range []bool{false, true} {
		t.Run(fmt.Sprint(incomplete), func(t *testing.T) {
			f := newV2Fixture(t)
			f.a.incomplete = incomplete
			l, _ := f.launch()
			f.advance(59 * time.Second)
			if err := f.supervisor.Reconcile(context.Background(), f.owner, l.Key, 0); err != nil {
				t.Fatal(err)
			}
			f.effects(1, 1, 1, 0)
			f.advance(time.Second)
			if err := f.supervisor.Reconcile(context.Background(), f.owner, l.Key, 0); err != nil && err != ErrPhase { // worker may already have committed timeout
				t.Fatal(err)
			}
			_, a := f.read()
			if a.JobID != 0 {
				t.Fatal("empty scan invented assignment")
			}
			f.drain(l, "assignment-timeout", 1, 1, 1)
		})
	}
}

func TestV2LostWebhook(t *testing.T) {
	f := newV2Fixture(t)
	l, _ := f.launch()
	f.scan(f.job(5, assignedRunner, "in_progress"))
	if err := f.supervisor.Reconcile(context.Background(), f.owner, l.Key, 0); err != nil {
		t.Fatal(err)
	}
	_, a := f.read()
	if a.JobID != 5 || a.Phase != "in_progress" {
		t.Fatal("poll did not bind lost delivery")
	}
	f.job(5, assignedRunner, "completed")
	if err := f.supervisor.Reconcile(context.Background(), f.owner, l.Key, 0); err != nil {
		t.Fatal(err)
	}
	_, a = f.read()
	if a.JobID != 5 || a.Phase != "completed" {
		t.Fatal("poll did not complete")
	}
	f.drain(l, "completed", 1, 1, 1)
}

func TestV2KnownCompletionOutage(t *testing.T) {
	for _, known := range []bool{false, true} {
		t.Run(fmt.Sprint(known), func(t *testing.T) {
			f := newV2Fixture(t)
			l, _ := f.launch()
			var forwards int64 = 1
			want := 200
			if known {
				f.job(5, 0, "queued")
				f.status(f.event(5, 0, "queued", "alternate"), 202)
				forwards, want = 3, 202
			}
			f.job(5, assignedRunner, "in_progress")
			if err := f.gateway.Reconcile(context.Background(), f.owner, l.Key, 5); err != nil {
				t.Fatal(err)
			}
			reason := "completed"
			if known {
				f.advance(time.Hour)
				f.gateway.notify()
				waitV2(t, func() bool { return f.backend.cleanups.Load() == 1 })
				reason = "runtime-timeout" // the runtime limit won, but completion must still be recorded
			}
			f.a.mu.Lock()
			f.a.scopeErr, f.a.jobErr = errors.New(tokenCanary), errors.New(tokenCanary)
			f.a.mu.Unlock()
			f.status(f.event(5, assignedRunner, "completed", "known-complete"), want)
			_, a := f.read()
			if a.Source != "signed-completion" || a.Phase != "completed" {
				t.Fatal("known completion lost during outage")
			}
			f.drain(l, reason, forwards, 1, 1)
		})
	}
}

func TestV2UnboundCompletionOutage(t *testing.T) {
	f := newV2Fixture(t)
	l, _ := f.launch()
	f.a.mu.Lock()
	f.a.jobErr = errors.New(tokenCanary)
	f.a.mu.Unlock()
	f.status(f.event(5, assignedRunner, "completed", "unknown-complete"), 503)
	_, a := f.read()
	if a.JobID != 0 {
		t.Fatal("signed hint invented assignment")
	}
	f.keeps(l)
}

// keeps fails unless the lease still runs, with no drain and nothing removed.
func (f *v2Fixture) keeps(l *Lease) {
	f.t.Helper()
	held, err := f.store.Current(context.Background())
	if err != nil || held == nil || held.Key != l.Key || held.Phase != Running {
		f.t.Fatalf("lease %+v %v", held, err)
	}
	if r, _ := f.read(); r.Drain != "" || f.backend.cleanups.Load() != 0 {
		f.t.Fatal("drained", r.Drain, f.backend.cleanups.Load())
	}
}

func (f *v2Fixture) bind(l *Lease, id int64) {
	f.t.Helper()
	f.job(id, assignedRunner, "in_progress")
	if err := f.gateway.Reconcile(context.Background(), f.owner, l.Key, id); err != nil {
		f.t.Fatal(err)
	}
}

func (f *v2Fixture) prestart(phase Phase) (Lease, Receipt) {
	ctx := context.Background()
	f.status(f.event(4, 0, "queued", "queue"), 202)
	r, err := f.store.Receipt(ctx, 4)
	if err != nil {
		f.t.Fatal(err)
	}
	q := LaunchManifest{f.cfg.Namespace, f.request(4)}
	l, err := f.store.reserve(ctx, f.owner, r.JobID, "pre", "pre", &q, f.now())
	if err != nil {
		f.t.Fatal(err)
	}
	step := func(from, to Phase) {
		if err := f.store.Advance(ctx, f.owner, l.Key, from, to, f.now().Add(time.Hour).Unix()); err != nil {
			f.t.Fatal(err)
		}
	}
	if phase != Reserved {
		step(Reserved, Minting)
	}
	if phase == TokenReady || phase == Bootstrapping || phase == Registered {
		step(Minting, TokenReady)
	}
	if phase == Bootstrapping || phase == Registered {
		step(TokenReady, Bootstrapping)
	}
	if phase == Registered {
		if err = f.store.Registered(ctx, f.owner, l.Key, BootstrapProof{l.Key, assignedRunner, true, true, true, true}); err != nil {
			f.t.Fatal(err)
		}
	}
	go f.supervisor.watch(f.gateway, f.owner, l.Key)
	return l, r
}
