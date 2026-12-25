package agentd

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"gharp.local/admissionproof/protocol"
)

// untouched are the failures Configure can meet before its first Docker change.
// Each spoils the daemon after the fence that admitted the lease, and returns
// what repairs it.
var untouched = map[string]func(*harness) (repair func()){
	"daemon unreadable": faulted(fakeFaults{FailAll: true}),
	"other daemon":      faulted(fakeFaults{DaemonID: "daemon-bbbb-2222"}),
	"no job network":    faulted(fakeFaults{NoNetwork: true}),
	"listing fails":     faulted(fakeFaults{FailList: true}),
	"daemon not empty": func(h *harness) func() {
		h.seed(func(s *fakeState) { s.Volumes = append(s.Volumes, &fakeVolume{Name: "stranger", Driver: "local"}) })
		return func() { h.seed(func(s *fakeState) { s.Volumes = nil }) }
	},
}

func faulted(f fakeFaults) func(*harness) func() {
	return func(h *harness) func() {
		h.faults(f)
		return func() { h.faults(fakeFaults{}) }
	}
}

// The slot is released once the daemon can be shown empty, without manual steps,
// and not before. The proof survives agent restarts.
func TestUntouchedLaunchIsSettled(t *testing.T) {
	for name, spoil := range untouched {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			// Pin the daemon and network identities first.
			h.fence()
			a := h.agent(h.b, true)
			if _, err := a.Fence(context.Background(), h.owner, nil); err != nil {
				t.Fatal(err)
			}
			repair := spoil(h)
			h.lease.TokenExpiresUnix = time.Now().Add(time.Minute).Unix()
			if _, err := a.Configure(context.Background(), h.lease, strings.NewReader(canary)); !errors.Is(err, protocol.ErrQuarantined) {
				t.Fatal(err)
			}
			if p, err := a.Cleanup(context.Background(), h.owner, h.lease); !errors.Is(err, protocol.ErrQuarantined) || p.StartsSettled {
				t.Fatalf("released while spoiled: %+v %v", p, err)
			}
			if got := h.mutating(); len(got) != 0 {
				t.Fatalf("changed the daemon: %q", got)
			}
			repair()
			h.requireSettles(h.reopen(a))
		})
	}
}

// The request expiring during a read leaves nothing outstanding.
func TestExpiredBeforeAnyChangeIsSettled(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	armed := false
	h.b = newBackend(h.cfg, afterRunner{h.cli, func(args []string) {
		if armed && args[0] == "info" {
			cancel()
		}
	}}, nil)
	a := h.agent(h.b, true)
	if _, err := a.Fence(context.Background(), h.owner, nil); err != nil {
		t.Fatal(err)
	}
	armed = true
	h.lease.TokenExpiresUnix = time.Now().Add(time.Minute).Unix()
	if _, err := a.Configure(ctx, h.lease, strings.NewReader(canary)); !errors.Is(err, protocol.ErrQuarantined) {
		t.Fatal(err)
	}
	armed = false
	h.requireSettles(h.reopen(a))
}

// A failed first mutation is not covered: its outcome is unknown.
func TestFailedFirstChangeStaysQuarantined(t *testing.T) {
	h := newHarness(t)
	a := h.agent(h.b, true)
	h.faults(fakeFaults{Fail: []string{"volume create"}})
	if err := h.drive(a, false); !errors.Is(err, protocol.ErrQuarantined) {
		t.Fatal(err)
	}
	h.faults(fakeFaults{})
	a = h.reopen(a)
	if p, err := a.Cleanup(context.Background(), h.owner, h.lease); !errors.Is(err, protocol.ErrQuarantined) || p.StartsSettled {
		t.Fatalf("%+v %v", p, err)
	}
}
