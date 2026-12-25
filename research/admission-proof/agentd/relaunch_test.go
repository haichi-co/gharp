package agentd

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"gharp.local/admissionproof/protocol"
)

// A job whose runner was given another job is launched again (#108), through
// the real agent journal and backend.
func TestRelaunchOfTheSameJob(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	policy := protocol.RuntimePolicy{BrokerStoreID: "broker-1", Namespace: namespace, Image: testImage, Labels: testLabels}
	path := filepath.Join(t.TempDir(), "agent.db")
	var a *protocol.DurableAgent
	open := func(create bool) {
		t.Helper()
		var err error
		h.restart()
		if create {
			a, err = protocol.ProvisionAgent(ctx, path, "agent-1", policy, h.b, time.Now, time.Minute)
		} else {
			a, err = protocol.OpenAgent(ctx, path, "agent-1", policy, h.b, time.Now, time.Minute)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	open(true)
	defer func() { _ = a.Close() }()

	lease := func(job int64, epoch uint64, n string) protocol.Lease {
		l := testLease(job, namespace+strconv.FormatInt(job, 10)+"-"+strings.Repeat(n, 8), epoch, "request-"+n)
		l.Key.LeaseID = "lease-" + n
		l.TokenExpiresUnix = time.Now().Add(30 * time.Minute).Unix()
		return l
	}
	fence := func(epoch uint64, l *protocol.Lease) error {
		_, err := a.Fence(ctx, protocol.Owner{StoreID: "broker-1", Epoch: epoch}, l)
		return err
	}
	configure := func(l protocol.Lease) (protocol.Lease, error) {
		p, err := a.Configure(ctx, l, strings.NewReader("registration-token"))
		l.RunnerID = p.RunnerID
		return l, err
	}
	run := func(l protocol.Lease) protocol.Lease {
		t.Helper()
		l, err := configure(l)
		if err == nil {
			err = a.Start(ctx, l.Key)
		}
		if err != nil {
			t.Fatal(l.Key.RequestID, err)
		}
		return l
	}
	clean := func(epoch uint64, l protocol.Lease) {
		t.Helper()
		if _, err := a.Cleanup(ctx, protocol.Owner{StoreID: "broker-1", Epoch: epoch}, l); err != nil {
			t.Fatal(l.Key.RequestID, err)
		}
	}

	if err := fence(1, nil); err != nil {
		t.Fatal(err)
	}
	first := run(lease(4, 1, "a"))
	// Nothing of an unfinished launch may be doubled.
	if _, err := configure(lease(4, 1, "b")); !errors.Is(err, protocol.ErrReplay) {
		t.Fatal("second launch of a running job", err)
	}
	doubled := lease(4, 1, "b")
	if err := fence(1, &doubled); !errors.Is(err, protocol.ErrQuarantined) {
		t.Fatal("fence with a second launch of a running job", err)
	}
	if err := fence(1, &first); err != nil {
		t.Fatal(err)
	}
	clean(1, first)
	second := run(lease(4, 1, "c"))
	for name, l := range map[string]protocol.Lease{"the first request": lease(4, 1, "a"), "the second": lease(4, 1, "c")} {
		if _, err := configure(l); !errors.Is(err, protocol.ErrReplay) {
			t.Fatal("replayed", name, err)
		}
	}
	if err := a.Start(ctx, first.Key); !errors.Is(err, protocol.ErrReplay) {
		t.Fatal("replayed start", err)
	}
	// A restart reads a journal with two launches of one job, and a fence by
	// the next owner keeps the second.
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	open(false)
	if err := fence(2, &second); err != nil {
		t.Fatal("fence after a relaunch", err)
	}
	if running, err := a.Running(ctx, protocol.Owner{StoreID: "broker-1", Epoch: 2}, second); err != nil || !running {
		t.Fatal("relaunch not confirmed", running, err)
	}
	clean(2, second)

	// The state the server was left in: the broker holds a third launch that the
	// agent has no record of. The fence accepts it and it can be released.
	other := run(lease(5, 2, "d"))
	clean(2, other)
	third := lease(4, 2, "e")
	if err := fence(3, &third); err != nil {
		t.Fatal("fence with an unseen relaunch", err)
	}
	clean(3, third)
	if err := fence(3, nil); err != nil {
		t.Fatal(err)
	}
	run(lease(4, 3, "f"))
}
