package protocol

import (
	"context"
	"errors"
	"testing"
	"time"
)

// probingAgent is an agent that answers for a held lease's listener.
type probingAgent struct {
	*agentBackend
	running bool
	err     error
}

func (p probingAgent) Running(context.Context, Owner, Lease) (bool, error) { return p.running, p.err }

// restartBroker is a new broker process over the same journal.
func (f *v2Fixture) restartBroker(authority RepoAuthority, agent Agent) error {
	f.t.Helper()
	gate, supervisor, owner, err := RecoverGatewayWith(context.Background(), f.store, f.cfg, authority, f.gateway.timing,
		f.supervisor.Issuer, agent, f.now, 5*time.Second, Settlement{})
	if err != nil {
		return err
	}
	f.gateway, f.supervisor, f.owner = gate, supervisor, owner
	return nil
}

// cycle returns once the lease's watcher has had time for several polls.
func cycle() { time.Sleep(200 * time.Millisecond) }

func (f *v2Fixture) held() Lease {
	f.t.Helper()
	l, err := f.store.Current(context.Background())
	if err != nil || l == nil {
		f.t.Fatal("no lease", err)
	}
	return *l
}

// gone waits until the lease has been drained and retired.
func (f *v2Fixture) gone(reason string) {
	f.t.Helper()
	waitV2(f.t, func() bool { l, err := f.store.Current(context.Background()); return err == nil && l == nil })
	r := f.record(4)
	got := r.Drain
	if got == "" && len(r.Earlier) > 0 {
		got = r.Earlier[len(r.Earlier)-1].Drain // Set aside to launch again.
	}
	if got != reason {
		f.t.Fatal("drain reason ", got, " want ", reason)
	}
}

var quick = Timing{time.Second, 20 * time.Millisecond, 100 * time.Millisecond, time.Hour}

// boundFixture runs job 5 on the launch of job 4.
func boundFixture(t *testing.T) (*v2Fixture, *Lease) {
	t.Helper()
	f := timedFixture(t, quick)
	f.settled.Store(true)
	l, _ := f.launch()
	f.job(5, assignedRunner, "in_progress")
	if err := f.gateway.Reconcile(context.Background(), f.owner, l.Key, 5); err != nil {
		t.Fatal(err)
	}
	return f, l
}

func TestSuccessorTakesOverARunningLease(t *testing.T) {
	ctx := context.Background()
	f, l := boundFixture(t)
	before, _ := f.read()
	old, oldOwner := f.supervisor, f.owner
	f.advance(30 * time.Minute)
	f.job(5, assignedRunner, "in_progress")
	if err := f.restartBroker(f.a, probingAgent{f.backend, true, nil}); err != nil {
		t.Fatal(err)
	}
	cycle()
	f.keeps(l)
	if after, _ := f.read(); !after.StartedAt.Equal(before.StartedAt) {
		t.Fatal("time already used was not kept")
	}
	// The owner that launched it can no longer touch it.
	if err := old.DrainKey(ctx, oldOwner, l.Key); err != ErrFenced {
		t.Fatal("old owner drained", err)
	}
	if err := old.Reconcile(ctx, oldOwner, l.Key, 0); err == nil {
		t.Fatal("old owner reconciled")
	}
	// The new one sees the job end.
	f.job(5, assignedRunner, "completed")
	f.gone("completed")
}

func TestTakeoverDoesNotExtendMaxRuntime(t *testing.T) {
	f, l := boundFixture(t)
	f.advance(59 * time.Minute)
	f.job(5, assignedRunner, "in_progress")
	if err := f.restartBroker(f.a, probingAgent{f.backend, true, nil}); err != nil {
		t.Fatal(err)
	}
	cycle()
	f.keeps(l)
	f.advance(2 * time.Minute)
	f.gone("runtime-timeout")
}

func TestSuccessorDrainsAListenerThatIsGone(t *testing.T) {
	f, _ := boundFixture(t)
	if err := f.restartBroker(f.a, probingAgent{f.backend, false, nil}); err != nil {
		t.Fatal(err)
	}
	f.gone("recovery")
}

func TestSuccessorWaitsWhileTheRuntimeIsUnknown(t *testing.T) {
	f, l := boundFixture(t)
	if err := f.restartBroker(f.a, probingAgent{f.backend, false, errors.New("docker")}); err != ErrQuarantined {
		t.Fatal("started over an unknown runtime", err)
	}
	held := f.held()
	if held.Key != l.Key || held.Phase != Running || f.backend.cleanups.Load() != 0 {
		t.Fatalf("touched %+v", held)
	}
	// Nothing new can start either, and a later start takes it over.
	if err := f.restartBroker(f.a, probingAgent{f.backend, true, nil}); err != nil {
		t.Fatal(err)
	}
	cycle()
	f.keeps(l)
}

func TestTakenOverLeaseLosesScope(t *testing.T) {
	for name, lose := range map[string]func(*v2Fixture){
		"removed from the allowlist": func(f *v2Fixture) {
			if err := f.gateway.ReplacePolicy(context.Background(), RepoPolicy{}); err != nil {
				f.t.Fatal(err)
			}
		},
		"App removed": func(f *v2Fixture) {
			f.a.mu.Lock()
			defer f.a.mu.Unlock()
			f.a.scopeErr = ErrScopeLost
		},
		"another repository": func(f *v2Fixture) {
			f.a.mu.Lock()
			defer f.a.mu.Unlock()
			f.a.scope.Identity.RepoID++
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := boundFixture(t)
			if err := f.restartBroker(f.a, probingAgent{f.backend, true, nil}); err != nil {
				t.Fatal(err)
			}
			lose(f)
			f.gone("scope")
		})
	}
}

// The completion of a taken-over job still reaches the manager when the lease
// is already draining.
func TestTakenOverDrainingLeaseForwardsCompletion(t *testing.T) {
	// Assignment timeout is not under test; keep the lease available under load.
	timing := quick
	timing.AssignmentWait = 10 * time.Minute
	f := timedFixture(t, timing)
	l, _ := f.launch()
	// Job 5 is admitted too, so the manager has a row for it, and then runs on
	// the runner of job 4.
	f.queueJob(5)
	f.job(5, assignedRunner, "in_progress")
	if err := f.gateway.Reconcile(context.Background(), f.owner, l.Key, 5); err != nil {
		t.Fatal(err)
	}
	if err := f.restartBroker(f.a, probingAgent{f.backend, true, nil}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.quarantine(context.Background(), f.owner, l.Key, "runtime-timeout"); err != nil {
		t.Fatal(err)
	}
	forwards := f.forwards.Load()
	f.status(f.event(5, assignedRunner, "completed", "late-completion"), 202)
	if _, a := f.read(); f.forwards.Load() != forwards+1 || a.Phase != "completed" {
		t.Fatal("completion swallowed", a.Phase)
	}
}

// Reads that prove nothing, over many polls, keep the runner, and the maximum
// runtime still ends it.
func TestOutageKeepsTheRunnerUntilMaxRuntime(t *testing.T) {
	for name, outage := range map[string]func(*v2Fixture){
		"bound job": func(f *v2Fixture) {},
		"after take-over": func(f *v2Fixture) {
			if err := f.restartBroker(f.a, probingAgent{f.backend, true, nil}); err != nil {
				f.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, l := boundFixture(t)
			f.a.mu.Lock()
			f.a.scopeErr, f.a.jobErr = errors.New("github"), errors.New("github")
			f.a.mu.Unlock()
			outage(f)
			cycle()
			f.keeps(l)
			f.advance(2 * time.Hour)
			f.gone("runtime-timeout")
		})
	}
}

// A timeout for want of a job that a restart interrupted is withdrawn for a
// listener that still runs.
func TestTakeoverWithdrawsAnUnfinishedAssignmentTimeout(t *testing.T) {
	f := timedFixture(t, quick)
	l, _ := f.launch()
	if err := f.store.quarantine(context.Background(), f.owner, l.Key, "assignment-timeout"); err != nil {
		t.Fatal(err)
	}
	b := &busyAuthority{assignmentAuthority: f.a, busy: true}
	if err := f.restartBroker(b, probingAgent{f.backend, true, nil}); err != nil {
		t.Fatal(err)
	}
	cycle()
	if held := f.held(); held.Phase != Running || f.drainReason() != "" || f.backend.cleanups.Load() != 0 {
		t.Fatalf("removed %+v %s", held, f.drainReason())
	}
}
