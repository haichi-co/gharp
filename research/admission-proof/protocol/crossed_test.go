package protocol

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	proof "gharp.local/admissionproof"
)

// Crossed assignments (#108): GitHub gives a lease's runner to another job.

func (f *v2Fixture) queueJob(id int64) {
	f.t.Helper()
	f.job(id, 0, "queued")
	f.status(f.event(id, 0, "queued", fmt.Sprint("queue-", id)), 202)
}

func (f *v2Fixture) named(id int64, suffix string) proof.LaunchRequest {
	q := f.request(id)
	q.RunnerName = fmt.Sprintf("fixture-%d-%s", id, suffix)
	q.ContainerName = q.RunnerName
	return q
}

func (f *v2Fixture) start(q proof.LaunchRequest, lease string) (*Lease, error) {
	f.t.Helper()
	if err := f.command.Launch(context.Background(), f.owner, q, lease, lease); err != nil {
		return nil, err
	}
	return f.store.Current(context.Background())
}

// on reports job id as GitHub would once the lease's runner holds it.
func (f *v2Fixture) on(l *Lease, id int64, status string) {
	f.t.Helper()
	v := f.job(id, l.RunnerID, status)
	v.RunnerName = l.Manifest.Request.RunnerName
	f.a.mu.Lock()
	defer f.a.mu.Unlock()
	f.a.jobs[id] = v
}

func (f *v2Fixture) record(id int64) (r record) {
	f.t.Helper()
	if err := f.store.change(context.Background(), &f.owner, func(st *state) error {
		r = st.Receipts[id]
		return nil
	}); err != nil {
		f.t.Fatal(err)
	}
	return r
}

func (f *v2Fixture) assigned(id int64) (a assignment) {
	f.t.Helper()
	if err := f.store.change(context.Background(), &f.owner, func(st *state) error {
		a = st.Assignments[id]
		return nil
	}); err != nil {
		f.t.Fatal(err)
	}
	return a
}

// release drains the lease with a complete proof.
func (f *v2Fixture) release(l *Lease) {
	f.t.Helper()
	f.settled.Store(true)
	defer f.settled.Store(false)
	waitV2(f.t, func() bool {
		_ = f.supervisor.DrainKey(context.Background(), f.owner, l.Key)
		held, err := f.store.Current(context.Background())
		return err == nil && held == nil
	})
}

// cross runs job 5 on job 4's runner to completion, leaving the lease held.
func cross(t *testing.T) (*v2Fixture, *Lease) {
	t.Helper()
	f := newV2Fixture(t)
	l, _ := f.launch()
	f.queueJob(5)
	f.on(l, 5, "in_progress")
	f.status(f.event(5, l.RunnerID, "in_progress", "run-5"), 202)
	f.on(l, 5, "completed")
	f.status(f.event(5, l.RunnerID, "completed", "done-5"), 202)
	return f, l
}

// A job whose own launch is already spent is still bound, not removed.
func TestCrossedJobWithSpentLaunchIsBound(t *testing.T) {
	f := newV2Fixture(t)
	f.queueJob(5)
	first, err := f.start(f.request(5), "spent")
	if err != nil {
		t.Fatal(err)
	}
	f.release(first) // No assignment, and not a timeout: it stays spent.
	if r := f.record(5); r.State != "terminal" || len(r.Earlier) != 0 {
		t.Fatal("unexpected re-arm", r.State)
	}
	l, _ := f.launch()
	f.on(l, 5, "in_progress")
	f.status(f.event(5, l.RunnerID, "in_progress", "run-5"), 202)
	held, err := f.store.Current(context.Background())
	if err != nil || held.Phase != Running || f.assigned(5).Key != l.Key {
		t.Fatal("running job not bound", err)
	}
	f.on(l, 5, "completed")
	f.status(f.event(5, l.RunnerID, "completed", "done-5"), 202)
	f.release(l)
	if r := f.record(4); r.State != "admitted" || len(r.Earlier) != 1 || r.Earlier[0].ActualJobID != 5 {
		t.Fatal("displaced job not eligible", r.State)
	}
	if r := f.record(5); r.State != "terminal" {
		t.Fatal("job that ran became eligible", r.State)
	}
}

// A label GitHub can match but gharp would not admit: it is left to finish.
func TestCrossedLinuxOnlyJobIsBound(t *testing.T) {
	f := newV2Fixture(t)
	l, _ := f.launch()
	f.on(l, 9, "in_progress")
	f.a.mu.Lock()
	v := f.a.jobs[9]
	v.Labels = []string{"linux"}
	f.a.jobs[9] = v
	f.a.mu.Unlock()
	if err := f.supervisor.Reconcile(context.Background(), f.owner, l.Key, 9); err != nil {
		t.Fatal(err)
	}
	if held, _ := f.store.Current(context.Background()); held.Phase != Running || f.assigned(9).Key != l.Key {
		t.Fatal("job not bound")
	}
}

// Restart between binding and re-arm, then duplicate and late deliveries.
func TestCrossedRestartDuplicatesAndRelaunch(t *testing.T) {
	ctx := context.Background()
	f, l := cross(t)
	s, gate := f.reopen()
	gate.now, gate.authority = f.now, f.a
	supervisor, err := NewSupervisor(s, gate, f.supervisor.Issuer, f.backend, f.now, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	f.settled.Store(true)
	f.store, f.gateway, f.supervisor = s, gate, supervisor
	if f.owner, err = supervisor.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	gate.owner = f.owner
	f.command, err = NewCommandAdapter(supervisor, f.cfg.Namespace)
	if err != nil {
		t.Fatal(err)
	}
	f.settled.Store(false)

	ran := f.assigned(5)
	check := func(when string) {
		t.Helper()
		r := f.record(4)
		if r.State != "admitted" || r.Lifecycle != "queued" || r.Key != (Key{}) || len(r.Earlier) != 1 || r.Earlier[0].Key != l.Key {
			t.Fatal(when, "displaced job not eligible", r.State, r.Lifecycle)
		}
		if a := f.assigned(5); a != ran || a.Phase != "completed" || f.record(5).Lifecycle != "completed" {
			t.Fatal(when, "the job that ran changed")
		}
	}
	check("after restart")
	f.job(4, 0, "queued")
	f.status(f.event(4, 0, "queued", "queue-4"), 200)
	f.status(f.event(4, 0, "queued", "queue-4-again"), 200)
	f.status(f.event(5, 0, "queued", "queue-5"), 200)
	f.event(5, l.RunnerID, "in_progress", "run-5")
	f.event(5, l.RunnerID, "in_progress", "run-5-late")
	f.event(5, l.RunnerID, "completed", "done-5")
	f.event(5, l.RunnerID, "completed", "done-5-late")
	check("after redelivery")

	if present, err := (&ReconcilerAdapter{supervisor, f.owner, f.cfg.Namespace}).Inspect(ctx, f.request(4).RunnerName); err != nil || present {
		t.Fatal("old runner not gone", present, err)
	}
	if _, err := f.start(f.request(4), "again"); !errors.Is(err, ErrRetired) && !errors.Is(err, ErrQuarantined) {
		t.Fatal("old runner name launched again", err)
	}
	check("after the old name")
	next, err := f.start(f.named(4, "99999999"), "next")
	if err != nil {
		t.Fatal(err)
	}
	f.on(next, 4, "in_progress")
	f.status(f.event(4, next.RunnerID, "in_progress", "run-4"), 202)
	if f.assigned(4).Key != next.Key || f.assigned(5) != ran || f.backend.starts.Load() != 2 {
		t.Fatal("relaunch did not bind")
	}
}

// A late webhook for the job that ran must not disturb the next lease.
func TestCrossedLateWebhookLeavesNextLeaseAlone(t *testing.T) {
	f, l := cross(t)
	f.release(l)
	f.job(4, 0, "queued")
	next, err := f.start(f.named(4, "99999999"), "next")
	if err != nil {
		t.Fatal(err)
	}
	f.event(5, l.RunnerID, "in_progress", "run-5-late")
	f.event(5, l.RunnerID, "completed", "done-5-late")
	if held, _ := f.store.Current(context.Background()); held == nil || held.Key != next.Key || held.Phase != Running {
		t.Fatal("late webhook drained the next lease")
	}
}

func TestCrossedCancelledDisplacedJob(t *testing.T) {
	for _, when := range []string{"while the other job runs", "after the re-arm"} {
		t.Run(when, func(t *testing.T) {
			f := newV2Fixture(t)
			l, _ := f.launch()
			f.on(l, 5, "in_progress")
			if err := f.supervisor.Reconcile(context.Background(), f.owner, l.Key, 5); err != nil {
				t.Fatal(err)
			}
			cancel := func() {
				f.job(4, 0, "completed")
				f.status(f.event(4, 0, "cancelled", "cancel-4"), 202)
				f.status(f.event(4, 0, "cancelled", "cancel-4"), 200)
			}
			if when == "while the other job runs" {
				cancel()
				if held, _ := f.store.Current(context.Background()); held.Phase != Running {
					t.Fatal("cancelling the displaced job drained the runner")
				}
				f.release(l)
			} else {
				f.release(l)
				cancel()
			}
			if r := f.record(4); r.State != "revoked" || r.Lifecycle != "completed" {
				t.Fatal("cancelled job still eligible", r.State, r.Lifecycle)
			}
			if _, err := f.start(f.named(4, "99999999"), "next"); err == nil || f.mints.Load() != 1 {
				t.Fatal("cancelled job launched", err)
			}
		})
	}
}

// Every webhook lost for a short job: the job becomes eligible, and GitHub's
// fresh answer refuses the relaunch.
func TestUnlearnedRearmNeverRunsAFinishedJob(t *testing.T) {
	for _, status := range []string{"completed", "in_progress"} {
		t.Run(status, func(t *testing.T) {
			f := newV2Fixture(t)
			l, _ := f.launch()
			f.on(l, 4, status) // The broker never hears of it and the scan is empty.
			f.advance(time.Minute)
			_ = f.supervisor.Reconcile(context.Background(), f.owner, l.Key, -1)
			f.release(l)
			f.on(l, 4, status) // What GitHub answers now.
			if r := f.record(4); r.State != "admitted" || len(r.Earlier) != 1 {
				t.Fatal("not eligible", r.State, len(r.Earlier))
			}
			if _, err := f.start(f.named(4, "99999999"), "next"); err == nil || f.mints.Load() != 1 || f.backend.starts.Load() != 1 {
				t.Fatal("a job GitHub does not report as queued was launched", err)
			}
			if r := f.record(4); r.State != "revoked" {
				t.Fatal("still eligible", r.State)
			}
		})
	}
}

func TestUnlearnedRearmIsLimited(t *testing.T) {
	f := newV2Fixture(t)
	var lines []string
	var mu sync.Mutex
	f.supervisor.Log = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	f.queueJob(4)
	for i := range maxUnlearned + 1 {
		f.job(4, 0, "queued")
		l, err := f.start(f.named(4, fmt.Sprintf("%08d", i)), fmt.Sprint("lease", i))
		if err != nil {
			t.Fatal(i, err)
		}
		f.advance(time.Minute)
		_ = f.supervisor.Reconcile(context.Background(), f.owner, l.Key, 0)
		f.release(l)
	}
	if r := f.record(4); r.State != "terminal" || len(r.Earlier) != maxUnlearned {
		t.Fatal("limit not applied", r.State, len(r.Earlier))
	}
	mu.Lock()
	defer mu.Unlock()
	if log := strings.Join(lines, "\n"); !strings.Contains(log, "job not made eligible again: job=4 ") {
		t.Fatal("not logged", log)
	}
}

func TestEarlierIsValidatedOnRead(t *testing.T) {
	f, l := cross(t)
	f.release(l)
	for name, edit := range map[string]func(*record){
		"too many":   func(r *record) { r.Earlier = append(r.Earlier, make([]spentLaunch, maxEarlier)...) },
		"reused IDs": func(r *record) { r.Earlier = append(r.Earlier, r.Earlier[0]) },
		"no drain":   func(r *record) { r.Earlier[0].Drain = "" },
		"no proof":   func(r *record) { r.Earlier[0].Exit.RuntimeExited = false },
		"own job":    func(r *record) { r.Earlier[0].ActualJobID = 4 },
		"unbacked":   func(r *record) { r.Earlier[0].ActualJobID = 77 },
		"name":       func(r *record) { r.Earlier[0].Manifest.Request.RunnerName = "other" },
		"epoch":      func(r *record) { r.Earlier[0].Key.Epoch += 100 },
		"store":      func(r *record) { r.Earlier[0].Key.StoreID, r.Earlier[0].Exit.Owner.StoreID = "other", "other" },
		"dropped":    func(r *record) { r.Earlier = nil },
	} {
		err := f.store.change(context.Background(), &f.owner, func(st *state) error {
			r := st.Receipts[4]
			r.Earlier = append([]spentLaunch(nil), r.Earlier...)
			edit(&r)
			st.Receipts[4] = r
			return nil
		})
		if err != ErrStore {
			t.Error(name, "accepted", err)
		}
	}
}

type busyAuthority struct {
	*assignmentAuthority
	mu     sync.Mutex
	busy   bool
	err    error
	calls  int
	during func()
}

func (b *busyAuthority) RunnerBusy(context.Context, Lease) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls++
	if b.during != nil {
		b.during()
	}
	return b.busy, b.err
}

func (b *busyAuthority) answer(busy bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.busy, b.err = busy, err
}

func (b *busyAuthority) asked() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.calls
}

func busyFixture(t *testing.T, maxRuntime time.Duration) (*v2Fixture, *busyAuthority, *Lease) {
	t.Helper()
	f := timedFixture(t, Timing{time.Second, 20 * time.Millisecond, 100 * time.Millisecond, maxRuntime})
	b := &busyAuthority{assignmentAuthority: f.a, busy: true}
	f.gateway.authority = b
	l, _ := f.launch()
	return f, b, l
}

func (f *v2Fixture) drainReason() string { return f.record(4).Drain }

// Only a clear "not busy" times a runner out as unassigned.
func TestBusyOrUnknownRunnerIsKept(t *testing.T) {
	f, b, l := busyFixture(t, time.Hour)
	for _, answer := range []error{nil, errors.New("github")} {
		b.answer(answer == nil, answer)
		from := b.asked()
		waitV2(t, func() bool { return b.asked() >= from+3 })
		// The scan's deadline must not remove it either, nor may a drain that
		// finds the timeout already committed.
		f.advance(2 * time.Minute)
		if err := f.supervisor.Reconcile(context.Background(), f.owner, l.Key, 0); err != nil {
			t.Fatal(err)
		}
		if held, _ := f.store.Current(context.Background()); held.Phase != Running || f.backend.cleanups.Load() != 0 {
			t.Fatal("removed a runner not known to be idle", f.drainReason())
		}
	}
	f.settled.Store(true)
	b.answer(false, nil)
	waitV2(t, func() bool { held, err := f.store.Current(context.Background()); return err == nil && held == nil })
	if r := f.record(4); len(r.Earlier) != 1 || r.Earlier[0].Drain != "assignment-timeout" {
		t.Fatal("idle runner not timed out", r.Drain)
	}
}

// A runner that turns busy between the decision and the removal is kept.
func TestRunnerCheckedAgainBeforeRemoval(t *testing.T) {
	f, b, l := busyFixture(t, time.Hour)
	if err := f.store.change(context.Background(), &f.owner, func(st *state) error {
		requestDrain(st, "assignment-timeout")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.supervisor.DrainKey(context.Background(), f.owner, l.Key); err != ErrQuarantined && err != ErrPhase {
		t.Fatal(err)
	}
	waitV2(t, func() bool { held, _ := f.store.Current(context.Background()); return held.Phase == Running })
	if f.backend.cleanups.Load() != 0 || b.asked() == 0 {
		t.Fatal("removed without asking again")
	}
}

// A job learned after the assignment wait is bound, not timed out.
func TestBusyRunnerBindsLateAssignment(t *testing.T) {
	f, b, l := busyFixture(t, time.Hour)
	waitV2(t, func() bool { return b.asked() >= 2 })
	f.advance(2 * time.Minute)
	f.on(l, 5, "in_progress")
	if err := f.supervisor.Reconcile(context.Background(), f.owner, l.Key, 5); err != nil {
		t.Fatal(err)
	}
	if f.assigned(5).Key != l.Key || f.backend.cleanups.Load() != 0 {
		t.Fatal("late assignment not bound")
	}
}

func TestMaxRuntimeStillEndsABusyRunner(t *testing.T) {
	f, _, _ := busyFixture(t, 500*time.Millisecond)
	waitV2(t, func() bool { return f.backend.cleanups.Load() > 0 })
	if reason := f.drainReason(); reason != "runtime-timeout" {
		t.Fatal(reason)
	}
}

// A failed cleanup removed nothing, so the next attempt asks again.
func TestRunnerCheckedAgainAfterAFailedCleanup(t *testing.T) {
	f := newV2Fixture(t)
	b := &busyAuthority{assignmentAuthority: f.a}
	f.gateway.authority = b
	l, _ := f.launch()
	f.backend.cleanup = func(context.Context, Owner, Lease) (ExitProof, error) {
		b.answer(true, nil) // GitHub gives the runner, still alive, a job.
		return ExitProof{}, errors.New("daemon unreachable")
	}
	if err := f.store.change(context.Background(), &f.owner, func(st *state) error {
		requestDrain(st, "assignment-timeout")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for range 2 { // The attempt that fails, then the watcher's retry of it.
		_ = f.supervisor.DrainKey(context.Background(), f.owner, l.Key)
	}
	held, err := f.store.Current(context.Background())
	if err != nil || held.Phase != Running || f.backend.cleanups.Load() != 1 {
		t.Fatal("a busy runner was removed again", err, f.backend.cleanups.Load())
	}
}

// A conflict that arrives while GitHub is being asked is not withdrawn.
func TestConflictDuringBusyCheckStays(t *testing.T) {
	f := newV2Fixture(t)
	b := &busyAuthority{assignmentAuthority: f.a, busy: true}
	f.gateway.authority = b
	l, _ := f.launch()
	drain := func(reason string) {
		if err := f.store.change(context.Background(), &f.owner, func(st *state) error {
			requestDrain(st, reason)
			return nil
		}); err != nil {
			t.Error(err)
		}
	}
	drain("assignment-timeout")
	b.during = func() { drain("conflict") }
	_ = f.supervisor.DrainKey(context.Background(), f.owner, l.Key)
	held, err := f.store.Current(context.Background())
	if err != nil || held.Phase != Quarantined || f.drainReason() != "conflict" {
		t.Fatal("conflict withdrawn", err, f.drainReason())
	}
}

func TestUnlearnedRearmAtMaximumRuntime(t *testing.T) {
	f, b, _ := busyFixture(t, 500*time.Millisecond)
	b.answer(false, errors.New("github"))
	f.settled.Store(true)
	waitV2(t, func() bool { held, err := f.store.Current(context.Background()); return err == nil && held == nil })
	if r := f.record(4); r.State != "admitted" || len(r.Earlier) != 1 || r.Earlier[0].Drain != "runtime-timeout" {
		t.Fatal("not eligible", r.State)
	}
}

// A name answered "gone" while the job's launch is in the lease stays refused
// after the job is made eligible again.
func TestGoneNameStaysRetiredAcrossRearm(t *testing.T) {
	f := newV2Fixture(t)
	l, _ := f.launch()
	late := f.named(4, "deadbeef")
	reconciler := &ReconcilerAdapter{f.supervisor, f.owner, f.cfg.Namespace}
	if present, err := reconciler.Inspect(context.Background(), late.RunnerName); err != nil || present {
		t.Fatal(present, err)
	}
	f.on(l, 5, "in_progress")
	if err := f.supervisor.Reconcile(context.Background(), f.owner, l.Key, 5); err != nil {
		t.Fatal(err)
	}
	f.release(l)
	f.job(4, 0, "queued")
	if _, err := f.start(late, "late"); !errors.Is(err, ErrRetired) {
		t.Fatal("a name reported gone launched", err)
	}
}
