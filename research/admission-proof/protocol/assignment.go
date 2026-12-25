package protocol

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	proof "gharp.local/admissionproof"
)

type ScopeSnapshot struct {
	Identity              proof.Identity
	AppID, AccountID      int64
	OwnerType, Visibility string
	// Selected: the installation token reaches this repository.
	Selected, Suspended bool
	ObservedAt          time.Time
}

type JobObservation struct {
	Identity                                  proof.Identity
	AppID, JobID, RunnerID, RunID, RunAttempt int64
	RunnerName, Status, Conclusion            string
	Labels                                    []string
	ObservedAt                                time.Time
}

type AssignmentScan struct {
	Candidates []JobObservation
	Complete   bool
	ObservedAt time.Time
}

type RepoAuthority interface {
	ObserveScope(context.Context, proof.Identity) (ScopeSnapshot, error)
	ObserveJob(context.Context, proof.Identity, int64) (JobObservation, error)
	FindAssignments(context.Context, proof.Identity, int64, time.Time) (AssignmentScan, error)
}

// Allowed is one allowlist entry, an account or a "owner/repo" name. A nonzero
// ID must equal the numeric ID GitHub reports; names match without case.
type Allowed struct {
	Name string
	ID   int64
	// OwnerID is set on a repository entry only, and only for a repository of a
	// user account: it is that account's ID. Zero means an organization's.
	OwnerID int64 `json:",omitempty"`
}

// RepoPolicy is the allowlist, the only authority on what is served. An
// organization or user entry admits every repository that account owns. A
// user's ID is required. No entry crosses from one kind of account to the other.
type RepoPolicy struct {
	Orgs, Repos []Allowed
	Users       []Allowed `json:",omitempty"`
}

// Allows reports whether the allowlist names the identity's organization or repository.
func (p RepoPolicy) Allows(id proof.Identity) bool {
	owner, _, _ := strings.Cut(id.FullName, "/")
	match := func(e Allowed, name string, actual int64) bool {
		return strings.EqualFold(e.Name, name) && (e.ID == 0 || e.ID == actual)
	}
	repository := func(e Allowed) bool {
		if id.Personal != (e.OwnerID != 0) || id.Personal && e.OwnerID != id.OrgID {
			return false
		}
		return match(e, id.FullName, id.RepoID)
	}
	account := func(e Allowed) bool { return match(e, owner, id.OrgID) }
	accounts := p.Orgs
	if id.Personal {
		accounts = p.Users
		// A user's ID is required, so an entry without one matches nothing.
		account = func(e Allowed) bool { return e.ID != 0 && match(e, owner, id.OrgID) }
	}
	return slices.ContainsFunc(accounts, account) || slices.ContainsFunc(p.Repos, repository)
}

type Timing struct {
	OperationTimeout, PollInterval, AssignmentWait, MaxRuntime time.Duration
}

func (t Timing) valid(age time.Duration) bool {
	return t.OperationTimeout > 0 && t.OperationTimeout < age &&
		t.PollInterval > 0 && t.PollInterval < age-t.OperationTimeout &&
		t.AssignmentWait > 0 && t.AssignmentWait < t.MaxRuntime
}

type assignment struct {
	Identity                                  proof.Identity
	AppID, JobID, RunnerID, RunID, RunAttempt int64
	LaunchJobID                               int64
	Key                                       Key
	First, Latest                             time.Time
	Phase, Conclusion, Source                 string
	Revision                                  uint64
}

func timestamp(t time.Time) bool { return !t.IsZero() && t.Location() == time.UTC }

func conclusion(value string) string {
	switch value {
	case "success", "failure", "cancelled", "skipped", "timed_out", "action_required", "neutral", "stale", "startup_failure":
		return value
	}
	return "unknown"
}

func validateAssignments(st *state) bool {
	if st.Version != 2 || st.Assignments == nil || st.Agent != nil && len(st.Assignments) != 0 {
		return false
	}
	for id, a := range st.Assignments {
		launch, exists := launchOf(st.Receipts[a.LaunchJobID], a.Key)
		if !exists || launch.ActualJobID != id || a.JobID != id || id <= 0 ||
			a.Identity != st.Receipts[a.LaunchJobID].Receipt.Identity || a.AppID != st.Receipts[a.LaunchJobID].Receipt.AppID || a.RunnerID != launch.RunnerID || a.RunnerID <= 0 ||
			!validKey(a.Key) || a.RunID < 0 || a.RunAttempt < 0 ||
			!timestamp(a.First) || !timestamp(a.Latest) || a.Latest.Before(a.First) ||
			a.First.Before(launch.StartedAt) || launch.StartedAt.IsZero() || a.Revision == 0 ||
			(a.Phase != "in_progress" && a.Phase != "completed") ||
			(a.Phase == "completed" && (conclusion(a.Conclusion) != a.Conclusion || launch.Drain == "")) ||
			(a.Phase == "in_progress" && a.Conclusion != "") ||
			(a.Source != "api" && a.Source != "signed-completion") || a.Source == "signed-completion" && a.Phase != "completed" {
			return false
		}
		if r, ok := st.Receipts[id]; ok && id != a.LaunchJobID {
			// Its own launch, if it has had one, is over and ran something else.
			if r.Receipt.Identity != a.Identity || r.Receipt.AppID != a.AppID || r.Key != (Key{}) && r.State != "terminal" ||
				(r.State != "consumed" && r.State != "revoked" && r.State != "terminal") ||
				(r.State == "consumed" && r.ConsumedBy != a.LaunchJobID) {
				return false
			}
		}
	}
	return true
}

func requestDrain(st *state, reason string) {
	l := st.Held
	l.Phase = Quarantined
	r := st.Receipts[l.Receipt.JobID]
	// The first reason stays, except that a conflict or a lost scope replaces a
	// timeout, which keepBusy may yet withdraw.
	if r.Drain == "" || r.Drain == "assignment-timeout" && (reason == "conflict" || reason == "scope") {
		r.Drain = reason
	}
	st.Receipts[l.Receipt.JobID] = r
}

func validDrain(s string) bool {
	switch s {
	case "", "explicit", "recovery", "effect", "demand", "scope", "authority", "assignment-timeout", "runtime-timeout", "conflict", "completed":
		return true
	}
	return false
}

func demandQueued(r record) bool {
	return r.Lifecycle == "" || r.Lifecycle == "queued"
}

func markDemand(st *state, id int64, phase string, at time.Time) {
	r := st.Receipts[id]
	if r.Lifecycle == "completed" || r.Lifecycle == "revoked" || at.Before(r.LifecycleAt) {
		return
	}
	r.Lifecycle, r.LifecycleAt = phase, at.UTC()
	if r.State == "admitted" {
		r.State = "revoked"
	}
	st.Receipts[id] = r
	if st.Held != nil && st.Held.Receipt.JobID == id && r.StartedAt.IsZero() {
		requestDrain(st, "demand")
	}
}

func (g *DurableGateway) fresh(at time.Time) bool {
	age := g.now().Sub(at)
	return !at.IsZero() && age >= 0 && age < g.cfg.MaxSnapshotAge
}

func (g *DurableGateway) scope(ctx context.Context, id proof.Identity) (ScopeSnapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, g.timing.OperationTimeout)
	defer cancel()
	v, err := g.authority.ObserveScope(ctx, id)
	if errors.Is(err, ErrScopeLost) {
		return v, ErrQuarantined
	}
	if err != nil || ctx.Err() != nil || !g.fresh(v.ObservedAt) {
		return v, ErrStore
	}
	if v.Identity != id || v.AppID != g.cfg.AppID || v.AccountID != id.OrgID ||
		v.OwnerType != id.AccountType() || v.Visibility != "private" || !v.Selected || v.Suspended {
		return v, ErrQuarantined
	}
	return v, nil
}

func (g *DurableGateway) job(ctx context.Context, id proof.Identity, jobID int64) (JobObservation, error) {
	ctx, cancel := context.WithTimeout(ctx, g.timing.OperationTimeout)
	defer cancel()
	v, err := g.authority.ObserveJob(ctx, id, jobID)
	if errors.Is(err, ErrScopeLost) {
		return v, ErrQuarantined
	}
	if err != nil || ctx.Err() != nil || !g.fresh(v.ObservedAt) {
		return v, ErrStore
	}
	if v.Identity != id || v.AppID != g.cfg.AppID || v.JobID != jobID || jobID <= 0 ||
		v.RunnerID < 0 || v.RunID < 0 || v.RunAttempt < 0 || len(v.RunnerName) > 255 {
		return v, ErrQuarantined
	}
	return v, nil
}

func (g *DurableGateway) checkScope(st *state, r Receipt, scope ScopeSnapshot) error {
	if !g.fresh(scope.ObservedAt) {
		return ErrStore
	}
	if !g.policyAllows(st, r.Identity) || r.AppID != g.cfg.AppID ||
		r.Image != g.cfg.Image || r.LabelsDigest != g.labels {
		return ErrQuarantined
	}
	return nil
}

type reconciliation struct {
	lease  Lease
	demand record
	actual assignment
	policy uint64
}

func (g *DurableGateway) snapshot(st *state, owner Owner, key Key) (reconciliation, error) {
	l, err := held(st, key)
	if err != nil {
		return reconciliation{}, err
	}
	// An older key is a lease this owner took over.
	if owner != g.owner || key.Epoch > owner.Epoch || st.AckEpoch != owner.Epoch {
		return reconciliation{}, ErrFenced
	}
	r := st.Receipts[l.Receipt.JobID]
	if st.Gateway == nil || st.Gateway.ConfigDigest != g.configDigest ||
		l.Manifest == nil || (l.Phase != StartRequested && l.Phase != Running) || r.StartedAt.IsZero() {
		return reconciliation{}, ErrPhase
	}
	return reconciliation{*l, r, st.Assignments[r.ActualJobID], st.Gateway.Revision}, nil
}

// Reconcile independently verifies repository scope and the job on this exact
// key. A hint selects a job to observe and never supplies binding authority.
func (g *DurableGateway) Reconcile(ctx context.Context, owner Owner, key Key, hintJobID int64) error {
	return g.reconcile(ctx, owner, key, hintJobID, gatewayEvent{})
}

func (g *DurableGateway) reconcile(ctx context.Context, owner Owner, key Key, hintJobID int64, claim gatewayEvent) error {
	// At most one fresh read after a competing observation. Never reuse
	// data obtained against the previous phase or binding revision.
	err := g.observeAndCommit(ctx, owner, key, hintJobID, claim)
	if err == ErrPhase && ctx.Err() == nil {
		return g.observeAndCommit(ctx, owner, key, hintJobID, claim)
	}
	return err
}

func (g *DurableGateway) observeAndCommit(ctx context.Context, owner Owner, key Key, hintJobID int64, claim gatewayEvent) error {
	if owner != g.owner || key.Epoch > owner.Epoch {
		return ErrFenced
	}
	var before reconciliation
	if err := g.store.change(ctx, &owner, func(st *state) error {
		var err error
		before, err = g.snapshot(st, owner, key)
		return err
	}); err != nil {
		return err
	}
	scope, observedErr := g.scope(ctx, before.lease.Receipt.Identity)
	var v JobObservation
	var scanAt time.Time
	reason := ""
	if observedErr == nil {
		if hintJobID == 0 && before.actual.JobID != 0 {
			hintJobID = before.actual.JobID
		}
		if hintJobID == 0 {
			var scanErr error
			hintJobID, scanAt, scanErr = g.discover(ctx, before)
			if scanErr != nil {
				observedErr, reason = scanErr, "conflict"
			}
		}
		if hintJobID > 0 && observedErr == nil {
			v, observedErr = g.job(ctx, before.lease.Receipt.Identity, hintJobID)
			if observedErr == nil && claim.Job.RunnerID != 0 && (v.RunnerID != claim.Job.RunnerID ||
				claim.Job.RunID > 0 && v.RunID > 0 && claim.Job.RunID != v.RunID ||
				claim.Job.RunAttempt > 0 && v.RunAttempt > 0 && claim.Job.RunAttempt != v.RunAttempt) {
				observedErr, reason = ErrStore, "conflict"
			}
		}
	}
	commitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), g.timing.OperationTimeout)
	defer cancel()
	err := g.store.change(commitCtx, &owner, func(st *state) error {
		current, err := g.snapshot(st, owner, key)
		if err != nil {
			return err
		}
		if current.policy != before.policy || current.actual != before.actual ||
			current.demand.ScopeAt != before.demand.ScopeAt || current.lease.Phase != before.lease.Phase ||
			current.demand.StartedAt != before.demand.StartedAt {
			return ErrPhase // Another observation or policy change won the transaction.
		}
		if !g.policyAllows(st, current.lease.Receipt.Identity) {
			observedErr, reason = ErrQuarantined, "scope"
		} else if observedErr == nil {
			observedErr = g.checkScope(st, current.lease.Receipt, scope)
			if observedErr == ErrQuarantined {
				reason = "scope"
			}
			if scope.ObservedAt.Before(current.demand.ScopeAt) || g.now().Before(current.demand.StartedAt) {
				observedErr = ErrStore
			}
		}
		if observedErr == nil && (v.JobID != 0 && !g.fresh(v.ObservedAt) || !scanAt.IsZero() && !g.fresh(scanAt)) {
			observedErr = ErrStore
		}
		if observedErr != nil {
			// A failed, slow, stale or unclear read proves nothing, so it does
			// not remove a runner: the lease stays and is asked about again, up
			// to its maximum runtime.
			if observedErr == ErrStore && reason == "" {
				return nil
			}
			if reason == "" {
				switch {
				case v.JobID != 0:
					reason = "conflict"
				default:
					reason = "scope"
				}
			}
			requestDrain(st, reason)
			return nil
		}
		r := current.demand
		r.ScopeAt = scope.ObservedAt.UTC()
		st.Receipts[r.Receipt.JobID] = r
		elapsed := g.now().Sub(r.StartedAt)
		switch {
		case elapsed < 0:
			requestDrain(st, "authority")
			return nil
		case elapsed >= g.timing.MaxRuntime:
			requestDrain(st, "runtime-timeout")
			return nil
		case current.actual.JobID == 0 && v.JobID == 0 && elapsed >= g.timing.AssignmentWait && !g.asksBusy():
			requestDrain(st, "assignment-timeout")
			return nil
		}
		if v.JobID > 0 && !applyAssignment(st, current, v, g.now()) {
			observedErr = ErrQuarantined
			requestDrain(st, "conflict")
		}
		return nil
	})
	if err != nil {
		return err
	}
	return observedErr
}

func (g *DurableGateway) discover(ctx context.Context, r reconciliation) (int64, time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, g.timing.OperationTimeout)
	defer cancel()
	// Use a zero lower bound to include jobs queued before the demand receipt.
	// An implementation that exhausts its page budget must report incomplete.
	scan, err := g.authority.FindAssignments(ctx, r.lease.Receipt.Identity, r.lease.RunnerID, time.Time{})
	if err != nil || ctx.Err() != nil || !scan.Complete || len(scan.Candidates) > 1000 || !g.fresh(scan.ObservedAt) {
		return 0, time.Time{}, nil
	}
	var id int64
	for _, v := range scan.Candidates {
		if v.RunnerID != r.lease.RunnerID {
			continue
		}
		if v.JobID <= 0 || v.Identity != r.lease.Receipt.Identity || v.AppID != r.lease.Receipt.AppID ||
			id != 0 && id != v.JobID {
			return 0, scan.ObservedAt, ErrQuarantined
		}
		id = v.JobID
	}
	return id, scan.ObservedAt, nil
}

func applyAssignment(st *state, current reconciliation, v JobObservation, now time.Time) bool {
	l, a := current.lease, current.actual
	if v.RunnerID != l.RunnerID {
		if a.JobID == v.JobID {
			return false
		}
		if r, ok := st.Receipts[v.JobID]; ok && r.Receipt.Identity == v.Identity && r.Receipt.AppID == v.AppID {
			if v.Status == "completed" {
				markDemand(st, v.JobID, "completed", now)
			} else if v.RunnerID > 0 && v.Status == "in_progress" {
				markDemand(st, v.JobID, "assigned-elsewhere", now)
			}
		}
		return true
	}

	if v.RunnerName != l.Manifest.Request.RunnerName || (v.Status != "in_progress" && v.Status != "completed") ||
		(a.JobID != 0 && (a.JobID != v.JobID || a.RunID != 0 && v.RunID != 0 && a.RunID != v.RunID ||
			a.RunAttempt != 0 && v.RunAttempt != 0 && a.RunAttempt != v.RunAttempt)) {
		return false
	}
	if a.JobID == 0 {
		// GitHub picks which queued job a runner takes (#108). Any job of this
		// repository that no runner has had is bound, whatever became of its own
		// admission: the job is running, and refusing it would stop it.
		if st.Assignments[v.JobID].JobID != 0 || v.ObservedAt.Before(current.demand.StartedAt) {
			return false
		}
		if v.JobID != l.Receipt.JobID {
			if r, ok := st.Receipts[v.JobID]; ok {
				if r.Receipt.Identity != v.Identity || r.Receipt.AppID != v.AppID {
					return false
				}
				if r.State == "admitted" {
					r.State, r.ConsumedBy = "consumed", l.Receipt.JobID
					st.Receipts[v.JobID] = r
				}
			}
		}
		a = assignment{Identity: v.Identity, AppID: v.AppID, JobID: v.JobID, RunnerID: v.RunnerID,
			LaunchJobID: l.Receipt.JobID, Key: l.Key, First: v.ObservedAt.UTC()}
		r := st.Receipts[l.Receipt.JobID]
		r.ActualJobID = v.JobID
		st.Receipts[l.Receipt.JobID] = r
	}
	if v.ObservedAt.Before(a.Latest) {
		return false
	}
	if a.Phase == "completed" {
		return true
	}
	if v.RunID > 0 {
		a.RunID = v.RunID
	}
	if v.RunAttempt > 0 {
		a.RunAttempt = v.RunAttempt
	}
	a.Latest, a.Phase, a.Source = v.ObservedAt.UTC(), v.Status, "api"
	a.Revision++
	if v.Status == "completed" {
		a.Conclusion = conclusion(v.Conclusion)
		if _, ok := st.Receipts[v.JobID]; ok {
			markDemand(st, v.JobID, "completed", v.ObservedAt)
		}
		requestDrain(st, "completed")
	}
	st.Assignments[v.JobID] = a
	return true
}
