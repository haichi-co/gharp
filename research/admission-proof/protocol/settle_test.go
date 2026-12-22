package protocol

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fakeSettler struct {
	calls  int
	listed bool
	err    error
}

func (f *fakeSettler) Remove(context.Context, Lease) (bool, error) {
	f.calls++
	return f.listed, f.err
}

func TestSettledNeedsEveryLocalFactAndTheGrace(t *testing.T) {
	now := time.Unix(1000, 0)
	f := &fakeSettler{listed: true}
	s := &Supervisor{Now: func() time.Time { return now }, settle: Settlement{Settler: f, Grace: time.Minute}, absent: map[Key]time.Time{}}
	owner := Owner{StoreID: "s", Epoch: 3}
	l := Lease{Key: Key{LeaseID: "l", RequestID: "r"}}
	local := ExitProof{Owner: owner, LeaseID: "l", RequestID: "r", StartsSettled: true, RuntimeExited: true, BootstrapExited: true}
	done := func(p ExitProof) bool { return p.RegistrationAbsent && p.NoFutureRegistration }
	settle := func(p ExitProof) (bool, bool) {
		out, pending := s.settled(context.Background(), owner, l, p)
		return done(out), pending
	}
	with := func(edit func(*ExitProof)) ExitProof { p := local; edit(&p); return p }

	// Another missing fact, or a proof for another owner, lease or request:
	// GitHub is not even asked, and not pending.
	for name, p := range map[string]ExitProof{
		"starts":    with(func(p *ExitProof) { p.StartsSettled = false }),
		"runtime":   with(func(p *ExitProof) { p.RuntimeExited = false }),
		"bootstrap": with(func(p *ExitProof) { p.BootstrapExited = false }),
		"owner":     with(func(p *ExitProof) { p.Owner.Epoch++ }),
		"lease":     with(func(p *ExitProof) { p.LeaseID = "other" }),
		"request":   with(func(p *ExitProof) { p.RequestID = "other" }),
	} {
		if ok, pending := settle(p); ok || pending || f.calls != 0 {
			t.Fatal("settled or pending with a local fact wrong", name, f.calls)
		}
	}
	// First confirmation (the runner had to be deleted) starts the grace.
	if ok, pending := settle(local); ok || !pending {
		t.Fatal("settled at once or not pending", ok, pending)
	}
	f.listed = false
	now = now.Add(time.Minute - time.Second)
	if ok, pending := settle(local); ok || !pending {
		t.Fatal("settled inside the grace or not pending", ok, pending)
	}
	// An error forgets the grace but stays pending.
	f.err = errors.New("github")
	now = now.Add(time.Hour)
	if ok, pending := settle(local); ok || !pending {
		t.Fatal("settled on error or not pending", ok, pending)
	}
	f.err = nil
	if ok, pending := settle(local); ok || !pending {
		t.Fatal("grace survived an error", ok, pending)
	}
	// A missing local fact after absence was seen restarts the grace too.
	now = now.Add(time.Minute - time.Second)
	if ok, _ := settle(with(func(p *ExitProof) { p.RuntimeExited = false })); ok {
		t.Fatal("settled with a local fact missing")
	}
	now = now.Add(time.Second)
	if ok, pending := settle(local); ok || !pending {
		t.Fatal("grace survived a missing local fact", ok, pending)
	}
	now = now.Add(time.Minute)
	if ok, pending := settle(local); !ok || pending {
		t.Fatal("not settled after the grace", ok, pending)
	}
	// Registration facts already asserted: nothing to wait for.
	calls := f.calls
	if ok, pending := settle(with(func(p *ExitProof) { p.RegistrationAbsent, p.NoFutureRegistration = true, true })); !ok || pending || f.calls != calls {
		t.Fatal("asserted proof was changed or asked again", ok, pending)
	}
	// Without a settler nothing changes and nothing is pending.
	s.settle = Settlement{}
	if ok, pending := settle(local); ok || pending {
		t.Fatal("settled or pending without a settler", ok, pending)
	}
}

// cleanupFails fails the next n cleanups and otherwise reports the local facts
// only, as the real agent does.
type cleanupFails struct {
	*testAgent
	fail int
}

func (a *cleanupFails) Cleanup(_ context.Context, o Owner, l Lease) (ExitProof, error) {
	if a.fail > 0 {
		a.fail--
		return ExitProof{}, errors.New("cleanup")
	}
	p := certificate(o, l)
	p.RegistrationAbsent, p.NoFutureRegistration = false, false
	return p, nil
}

func TestFailedCleanupBetweenGoodObservationsRestartsGrace(t *testing.T) {
	ctx := context.Background()
	f := newProtocolFixture(t)
	agent := &cleanupFails{testAgent: f.agent}
	f.supervisor.Agent = agent
	settler := &fakeSettler{}
	f.supervisor.settle = Settlement{Settler: settler, Grace: time.Minute}
	if err := f.supervisor.Launch(ctx, f.owner, 1, "lease-one", "request-one"); err != nil {
		t.Fatal(err)
	}
	drain := func(want error) {
		t.Helper()
		if err := f.supervisor.Drain(ctx, f.owner); err != want {
			t.Fatal("drain", err, "want", want)
		}
	}
	drain(ErrQuarantined) // First good observation.
	f.now = f.now.Add(time.Minute - time.Second)
	agent.fail = 1
	drain(ErrQuarantined) // Cleanup error: the grace is forgotten.
	calls := settler.calls
	f.now = f.now.Add(2 * time.Second)
	drain(ErrQuarantined) // Would have settled had the grace survived.
	if settler.calls != calls+1 {
		t.Fatal("settler calls", settler.calls, calls)
	}
	f.now = f.now.Add(time.Minute)
	drain(nil)
	if l, err := f.store.Current(ctx); err != nil || l != nil {
		t.Fatal("lease not retired", l, err)
	}
}

func TestRecoverToleratesOnlyPendingSettlement(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		settler *fakeSettler
		fail    int
		ok      bool
	}{
		"waiting for GitHub":      {settler: &fakeSettler{err: errors.New("github")}, ok: true},
		"cleanup error":           {settler: &fakeSettler{}, fail: 1},
		"cleanup error no settle": {fail: 1},
		"unproven, no settler":    {},
	} {
		t.Run(name, func(t *testing.T) {
			f := newProtocolFixture(t)
			agent := &cleanupFails{testAgent: f.agent}
			f.supervisor.Agent = agent
			if err := f.supervisor.Launch(ctx, f.owner, 1, "lease-one", "request-one"); err != nil {
				t.Fatal(err)
			}
			agent.fail = c.fail
			if c.settler != nil {
				f.supervisor.settle = Settlement{Settler: c.settler, Grace: time.Minute}
			}
			if _, err := f.supervisor.Recover(ctx); (err == nil) != c.ok {
				t.Fatal("recover", err)
			}
		})
	}
}
