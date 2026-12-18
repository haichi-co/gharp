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
	l := Lease{Key: Key{LeaseID: "l", RequestID: "r"}}
	local := ExitProof{StartsSettled: true, RuntimeExited: true, BootstrapExited: true}
	done := func(p ExitProof) bool { return p.RegistrationAbsent && p.NoFutureRegistration }

	// Another missing fact: GitHub is not even asked.
	for _, p := range []ExitProof{{RuntimeExited: true, BootstrapExited: true}, {StartsSettled: true, BootstrapExited: true}, {StartsSettled: true, RuntimeExited: true}} {
		if done(s.settled(context.Background(), l, p)) || f.calls != 0 {
			t.Fatal("settled with a local fact missing", p, f.calls)
		}
	}
	// First confirmation (the runner had to be deleted) starts the grace.
	if done(s.settled(context.Background(), l, local)) {
		t.Fatal("settled at once")
	}
	f.listed = false
	now = now.Add(time.Minute - time.Second)
	if done(s.settled(context.Background(), l, local)) {
		t.Fatal("settled inside the grace")
	}
	// An error forgets the grace.
	f.err = errors.New("github")
	now = now.Add(time.Hour)
	if done(s.settled(context.Background(), l, local)) {
		t.Fatal("settled on error")
	}
	f.err = nil
	if done(s.settled(context.Background(), l, local)) {
		t.Fatal("grace survived an error")
	}
	now = now.Add(time.Minute)
	if !done(s.settled(context.Background(), l, local)) {
		t.Fatal("not settled after the grace")
	}
	// Without a settler nothing changes.
	s.settle = Settlement{}
	if done(s.settled(context.Background(), l, local)) {
		t.Fatal("settled without a settler")
	}
}
