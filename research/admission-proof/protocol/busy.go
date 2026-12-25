package protocol

import "context"

// BusyChecker is an authority that can say whether a lease's runner is running
// a job. With one, a runner is timed out as unassigned only on a clear "no".
type BusyChecker interface {
	RunnerBusy(context.Context, Lease) (bool, error)
}

func (g *DurableGateway) asksBusy() bool {
	_, ok := g.authority.(BusyChecker)
	return ok
}

// idle is true only when GitHub clearly says the lease's runner has no job.
func (g *DurableGateway) idle(ctx context.Context, l Lease) bool {
	checker, ok := g.authority.(BusyChecker)
	if !ok {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, g.timing.OperationTimeout)
	defer cancel()
	busy, err := checker.RunnerBusy(ctx, l)
	return err == nil && ctx.Err() == nil && !busy
}

func unassigned(st *state, key Key) (*Lease, bool) {
	l, err := held(st, key)
	if err != nil || l.Phase != Running && l.Phase != StartRequested {
		return nil, false
	}
	r := st.Receipts[l.Receipt.JobID]
	return l, r.ActualJobID == 0 && !r.StartedAt.IsZero()
}

// timeoutIfIdle quarantines an overdue unassigned lease whose runner is idle.
// Otherwise the lease stays and is asked about again at the next poll.
func (g *DurableGateway) timeoutIfIdle(ctx context.Context, owner Owner, key Key) {
	var lease Lease
	found := false
	if g.store.change(ctx, &owner, func(st *state) error {
		if l, ok := unassigned(st, key); ok {
			lease, found = *l, true
		}
		return nil
	}) != nil || !found || !g.idle(ctx, lease) {
		return
	}
	if g.store.change(ctx, &owner, func(st *state) error {
		if _, ok := unassigned(st, key); ok {
			requestDrain(st, "assignment-timeout")
		}
		return nil
	}) == nil {
		g.notify()
	}
}

// keepBusy returns a lease that timed out unassigned to running when its runner
// is not clearly idle. kept means it must not be removed now.
func (s *Supervisor) keepBusy(ctx context.Context, g *DurableGateway, owner Owner, l Lease) (kept bool, err error) {
	timedOut := false
	if err = s.Store.change(ctx, &owner, func(st *state) error {
		r := st.Receipts[l.Receipt.JobID]
		timedOut = r.Drain == "assignment-timeout" && r.ActualJobID == 0 && !r.StartedAt.IsZero()
		return nil
	}); err != nil || !timedOut || g.idle(ctx, l) {
		return false, err
	}
	err = s.Store.change(ctx, &owner, func(st *state) error {
		current, err := held(st, l.Key)
		if err != nil {
			return err
		}
		r := st.Receipts[l.Receipt.JobID]
		if r.Drain != "assignment-timeout" {
			return nil // A conflict or lost scope arrived while GitHub was asked.
		}
		current.Phase, r.Drain = Running, ""
		st.Receipts[l.Receipt.JobID] = r
		kept = true
		return nil
	})
	return kept, err
}
