package protocol

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	proof "gharp.local/admissionproof"
)

func retiredNames(t *testing.T, s *Store) map[string]int64 {
	t.Helper()
	out := map[string]int64{}
	if err := s.change(context.Background(), nil, func(st *state) error {
		for k, v := range st.Retired {
			out[k] = v
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func named(q proof.LaunchRequest, name string) proof.LaunchRequest {
	q.RunnerName, q.ContainerName = name, name
	return q
}

func reconcilerFixture(t *testing.T) (*protocolFixture, *CommandAdapter, *ReconcilerAdapter, proof.LaunchRequest, *[]string) {
	t.Helper()
	f, command, q := commandFixture(t)
	var lines []string
	f.supervisor.Log = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	a, err := NewReconcilerAdapter(f.supervisor, f.owner, "fixture-")
	if err != nil {
		t.Fatal(err)
	}
	return f, command, a, q, &lines
}

func TestGoneRetiresANameThatNeverHeldALease(t *testing.T) {
	f, command, a, q, lines := reconcilerFixture(t)
	ctx := context.Background()
	if exists, err := a.Inspect(ctx, q.RunnerName); err != nil || exists {
		t.Fatal("never-leased name not gone", exists, err)
	}
	if err := a.Remove(ctx, q.RunnerName); err != nil || f.agent.cleanups != 0 {
		t.Fatal("removing a never-leased name", err)
	}
	// The promise survives a restart of the broker.
	reopened, err := Open(ctx, f.path, storeID)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if retiredNames(t, reopened)[q.RunnerName] != 4 {
		t.Fatal("retirement not committed")
	}
	if err = command.Launch(ctx, f.owner, q, "late", "late"); err != ErrRetired || f.mints != 0 {
		t.Fatal("retired name launched", err)
	}
	// The receipt is untouched, so the job's next name runs.
	next := named(q, "fixture-4-0000000a")
	if err = command.Launch(ctx, f.owner, next, "next", "next"); err != nil {
		t.Fatal("next name refused", err)
	}
	// The launch may yet be set aside (#108), so the entry stays while it is held.
	if len(retiredNames(t, f.store)) != 1 {
		t.Fatal("entry dropped although its job may launch again")
	}
	if exists, err := a.Inspect(ctx, q.RunnerName); err != nil || exists || len(retiredNames(t, f.store)) != 1 {
		t.Fatal("spent job", exists, err)
	}
	if exists, err := a.Inspect(ctx, next.RunnerName); err != nil || !exists {
		t.Fatal("held name not present", err)
	}
	logged := strings.Join(*lines, "\n")
	if !strings.Contains(logged, "retired: job=4 runner=fixture-4-1234abcd") || !strings.Contains(logged, "reason=runner name is retired") || strings.Contains(logged, tokenCanary) {
		t.Fatal("log", logged)
	}
}

func TestNameInFlightIsPresentAndNotRetired(t *testing.T) {
	f, _, a, q, _ := reconcilerFixture(t)
	done := f.supervisor.flight.add(q.RunnerName)
	if exists, err := a.Inspect(context.Background(), q.RunnerName); err != nil || !exists {
		t.Fatal("launch in flight reported gone", err)
	}
	if err := a.Remove(context.Background(), q.RunnerName); err == nil {
		t.Fatal("launch in flight removed")
	}
	if len(retiredNames(t, f.store)) != 0 {
		t.Fatal("launch in flight retired")
	}
	done()
	if exists, err := a.Inspect(context.Background(), q.RunnerName); err != nil || exists {
		t.Fatal("finished launch still present", err)
	}
}

func TestUncertainLaunchStillHoldsAndQuarantines(t *testing.T) {
	f, command, a, q, _ := reconcilerFixture(t)
	f.agent.configureError = true
	ctx := context.Background()
	if err := command.Launch(ctx, f.owner, q, "uncertain", "uncertain"); err != ErrQuarantined {
		t.Fatal(err)
	}
	l, err := f.store.Current(ctx)
	if err != nil || l == nil || l.Phase != Quarantined {
		t.Fatal("lease not quarantined", l, err)
	}
	if exists, err := a.Inspect(ctx, q.RunnerName); err != nil || !exists || len(retiredNames(t, f.store)) != 0 {
		t.Fatal("uncertain launch reported gone", err)
	}
}

// A reservation and a "gone" answer for one name can never both succeed. The
// reservation is made directly, without the in-flight mark that would otherwise
// hide the race.
func TestReserveAndInspectRaceHasOneWinner(t *testing.T) {
	wins := map[bool]int{}
	for i := range 40 {
		f, command, a, q, _ := reconcilerFixture(t)
		ctx := context.Background()
		r, err := f.store.Receipt(ctx, 4)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var reserveErr, inspectErr error
		var present bool
		reserve := func() {
			_, reserveErr = f.store.reserveChecked(ctx, f.owner, r.JobID, "race", "race", &LaunchManifest{command.namespace, q}, f.now, nil)
		}
		inspect := func() { present, inspectErr = a.Inspect(ctx, q.RunnerName) }
		first, second := reserve, inspect
		if i%2 == 1 {
			first, second = inspect, reserve
		}
		wg.Go(first)
		wg.Go(second)
		wg.Wait()
		if inspectErr != nil {
			t.Fatal(inspectErr)
		}
		reserved := reserveErr == nil
		if reserved != present || !reserved && !errors.Is(reserveErr, ErrRetired) {
			t.Fatalf("reserve=%v present=%v", reserveErr, present)
		}
		wins[reserved]++
	}
	t.Log("reservation won", wins[true], "inspect won", wins[false])
}

func TestFailedCommitIsNeverGone(t *testing.T) {
	f, _, a, q, _ := reconcilerFixture(t)
	ctx := context.Background()
	// A deferred foreign key fails at COMMIT and nowhere earlier.
	for _, statement := range []string{
		`CREATE TABLE parent (id INTEGER PRIMARY KEY)`,
		`CREATE TABLE child (id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)`,
		`CREATE TRIGGER fail_commit AFTER UPDATE ON journal BEGIN INSERT INTO child VALUES(1); END`,
	} {
		if _, err := f.store.db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if exists, err := a.Inspect(ctx, q.RunnerName); err == nil || exists {
		t.Fatal("uncommitted retirement answered", exists, err)
	}
	if err := a.Remove(ctx, q.RunnerName); err == nil {
		t.Fatal("uncommitted retirement removed")
	}
	if _, err := f.store.db.ExecContext(ctx, `DROP TRIGGER fail_commit`); err != nil {
		t.Fatal(err)
	}
	if len(retiredNames(t, f.store)) != 0 {
		t.Fatal("failed commit left an entry")
	}
}

func TestFullRetiredListRefusesInsteadOfForgetting(t *testing.T) {
	f, command, a, q, _ := reconcilerFixture(t)
	ctx := context.Background()
	other := testReceipt(5)
	other.LabelsDigest, _ = LabelDigest(RunnerLabels())
	if err := f.store.Admit(ctx, f.owner, other); err != nil {
		t.Fatal(err)
	}
	if err := f.store.change(ctx, &f.owner, func(st *state) error {
		st.Retired = map[string]int64{}
		for i := range maxRetired {
			st.Retired[fmt.Sprintf("fixture-4-%08x", i)] = 4
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if exists, err := a.Inspect(ctx, "fixture-5-0000000a"); err != ErrRetiredFull || exists {
		t.Fatal("full list", exists, err)
	}
	fresh := named(q, "fixture-5-0000000b")
	if err := command.Launch(ctx, f.owner, fresh, "full", "full"); err != ErrRetiredFull {
		t.Fatal("launch with a full list", err)
	}
	// Names already retired stay answered and refused.
	if exists, err := a.Inspect(ctx, "fixture-4-00000000"); err != nil || exists {
		t.Fatal("retired name", err)
	}
	// Once job 4 cannot launch, its entries go.
	if err := f.store.Revoke(ctx, f.owner, 4); err != nil {
		t.Fatal(err)
	}
	if err := command.Launch(ctx, f.owner, named(q, "fixture-5-0000000c"), "room", "room"); err != nil {
		t.Fatal(err)
	}
	if n := len(retiredNames(t, f.store)); n != 0 {
		t.Fatal("entries left", n)
	}
}

// A cancelled waiting job's entry goes with the next journal write, so an older
// broker can read the journal once nothing is waiting.
func TestRevokedJobsEntryIsDroppedAtOnce(t *testing.T) {
	f, _, a, q, _ := reconcilerFixture(t)
	ctx := context.Background()
	if _, err := a.Inspect(ctx, q.RunnerName); err != nil || len(retiredNames(t, f.store)) != 1 {
		t.Fatal("not retired", err)
	}
	if err := f.store.Revoke(ctx, f.owner, 4); err != nil {
		t.Fatal(err)
	}
	if n := len(retiredNames(t, f.store)); n != 0 {
		t.Fatal("entry kept", n)
	}
}

func TestStaleAllowlistRevisionCannotLaunch(t *testing.T) {
	r := testReceipt(4)
	st := &state{Receipts: map[int64]record{4: {Receipt: r, State: "admitted"}}, Gateway: &gatewayState{Revision: r.PolicyRevision}}
	if !launchable(st, 4) {
		t.Fatal("current revision refused")
	}
	st.Gateway.Revision++
	if launchable(st, 4) {
		t.Fatal("stale revision launchable")
	}
}
