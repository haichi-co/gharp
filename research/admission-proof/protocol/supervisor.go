package protocol

import (
	"context"
	"io"
	"sync"
	"time"
)

type Secret struct {
	Value     []byte
	ExpiresAt time.Time
}
type Issuer interface {
	Mint(context.Context, Receipt) (Secret, error)
}
type Authority interface {
	Check(context.Context, Receipt) error
}

// Agent is the sole runtime/bootstrap authority. Durable bookkeeping and TLS are
// reference implementations; external runtime/bootstrap effects need a backend.
// Implementations must reject old epochs and permanently fence
// a cleaned key, join pending starts and settle remote registration before proof.
// Cleanup returns a nil error only when a complete inventory showed the daemon
// empty of the lease's objects; any doubt is an error.
type Agent interface {
	Fence(context.Context, Owner, *Lease) (FenceProof, error)
	Configure(context.Context, Lease, io.Reader) (BootstrapProof, error)
	Start(context.Context, Key) error
	Cleanup(context.Context, Owner, Lease) (ExitProof, error)
}

// Settler removes the lease's own runner registration from GitHub and confirms
// it is gone. It returns an error unless the runner is confirmed absent now;
// listed reports whether it had to delete the runner. It never touches another
// runner and never mints a registration token.
type Settler interface {
	Remove(ctx context.Context, l Lease) (listed bool, err error)
}

// Settlement lets the broker, which holds the GitHub credential, prove the two
// registration facts the agent cannot. The zero value keeps the lease
// quarantined until an agent proves them. Grace is how long the runner must
// stay continuously absent before a registration still in flight when the
// container was killed is ruled out.
type Settlement struct {
	Settler Settler
	Grace   time.Duration
	// Log, if set, is the Log of both supervisors. It is set before either
	// starts a goroutine.
	Log func(format string, args ...any)
}

type Supervisor struct {
	Store     *Store
	Authority Authority
	Issuer    Issuer
	Agent     Agent
	Now       func() time.Time
	Timeout   time.Duration
	cleanup   *sync.Mutex
	settle    Settlement
	// absent is when each lease's runner was first confirmed absent. It lives
	// in memory only, so a restart restarts the grace. Guarded by cleanup.
	absent map[Key]time.Time
	// removed marks leases whose cleanup succeeded, so nothing of theirs runs.
	// Guarded by cleanup.
	removed map[Key]bool
	// adopted is the running lease taken over from an earlier owner. It is set
	// before any goroutine of this supervisor starts.
	adopted Key
	flight  *inflight
	// Log receives one line for each refused launch and retired name. It never
	// gets a token. Nil discards them.
	Log func(format string, args ...any)
}

func (s *Supervisor) logf(format string, args ...any) {
	if s.Log != nil {
		s.Log(format, args...)
	}
}

func NewSupervisor(store *Store, authority Authority, issuer Issuer, agent Agent, now func() time.Time, timeout time.Duration) (*Supervisor, error) {
	if store == nil || authority == nil || issuer == nil || agent == nil || now == nil || timeout <= 0 {
		return nil, ErrStore
	}
	return &Supervisor{Store: store, Authority: authority, Issuer: issuer, Agent: agent, Now: now, Timeout: timeout, cleanup: new(sync.Mutex), flight: new(inflight), absent: map[Key]time.Time{}, removed: map[Key]bool{}}, nil
}

// settled completes an exit proof whose only missing facts are the two
// registration ones. The proof must name this owner and lease and assert the
// three local facts; otherwise the settler is not asked and the grace is
// forgotten. A GitHub error and a runner that was listed again (it is deleted
// and the grace starts over) leave the proof as it is. pending reports that
// GitHub may yet confirm the facts, so the lease is only waiting, not broken.
func (s *Supervisor) settled(ctx context.Context, owner Owner, l Lease, p ExitProof) (out ExitProof, pending bool) {
	local := p.Owner == owner && p.LeaseID == l.Key.LeaseID && p.RequestID == l.Key.RequestID && p.StartsSettled && p.RuntimeExited && p.BootstrapExited
	if !local {
		delete(s.absent, l.Key)
		return p, false
	}
	if s.settle.Settler == nil || p.RegistrationAbsent && p.NoFutureRegistration {
		return p, false
	}
	listed, err := s.settle.Settler.Remove(ctx, l)
	if err != nil {
		delete(s.absent, l.Key)
		return p, true
	}
	now := s.Now()
	first, seen := s.absent[l.Key]
	if listed || !seen || now.Before(first) {
		s.absent[l.Key] = now
		return p, true
	}
	if now.Sub(first) >= s.settle.Grace {
		p.RegistrationAbsent, p.NoFutureRegistration = true, true
		return p, false
	}
	return p, true
}

// Prober is an Agent that can say whether a lease's listener still runs. false
// with a nil error means it clearly does not; an error means unknown.
type Prober interface {
	Running(context.Context, Owner, Lease) (bool, error)
}

// takeOver decides what becomes of a lease that may be running a job when a new
// owner finds it. A listener the agent confirms keeps running under this owner,
// with the time it has used; one that is clearly gone is drained. While the
// agent cannot tell, nothing changes and the successor does not start.
func (s *Supervisor) takeOver(ctx context.Context, owner Owner) (bool, error) {
	var l Lease
	ask := false
	if err := s.Store.change(ctx, &owner, func(st *state) error {
		if st.Held == nil {
			return nil
		}
		l = *st.Held
		r := st.Receipts[l.Receipt.JobID]
		// A timeout for want of a job may have been about to be withdrawn.
		ask = l.Phase == StartRequested || l.Phase == Running ||
			r.Drain == "assignment-timeout" && r.ActualJobID == 0 && !r.StartedAt.IsZero()
		return nil
	}); err != nil || !ask {
		return false, err
	}
	running := false
	if prober, ok := s.Agent.(Prober); ok {
		var err error
		if running, err = prober.Running(ctx, owner, l); err != nil {
			s.logf("lease kept: job=%d the agent cannot tell whether its runner runs", l.Receipt.JobID)
			return false, ErrQuarantined
		}
	}
	err := s.Store.change(ctx, &owner, func(st *state) error {
		current, err := held(st, l.Key)
		if err != nil {
			return err
		}
		if !running {
			requestDrain(st, "recovery")
			return nil
		}
		r := st.Receipts[l.Receipt.JobID]
		current.Phase, r.Drain = Running, ""
		st.Receipts[l.Receipt.JobID] = r
		return nil
	})
	if err == nil && running {
		s.adopted = l.Key
		s.logf("lease taken over: job=%d request=%s its runner is still running", l.Receipt.JobID, l.Key.RequestID)
	}
	return running, err
}

// redrain keeps draining a lease left quarantined by an earlier process, which
// no watcher owns, until it retires or is replaced.
func (s *Supervisor) redrain(owner Owner, key Key, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-s.Store.done:
			return
		case <-ticker.C:
		}
		if err := s.DrainKey(context.Background(), owner, key); err != ErrQuarantined && err != ErrStore {
			return
		}
	}
}

func (s *Supervisor) Recover(ctx context.Context) (Owner, error) {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	owner, err := s.Store.Acquire(ctx)
	if err != nil {
		return owner, err
	}
	l, err := s.Store.Current(ctx)
	if err != nil {
		return owner, err
	}
	p, err := s.Agent.Fence(ctx, owner, l)
	if err != nil {
		if l != nil {
			s.logf("lease kept: job=%d the agent does not answer for the runtime", l.Receipt.JobID)
		}
		return owner, ErrQuarantined
	}
	if err = s.Store.AckFence(ctx, owner, p); err != nil {
		return owner, err
	}
	adopted := false
	if l != nil {
		if adopted, err = s.takeOver(ctx, owner); err != nil {
			return owner, err
		}
	}
	if l != nil && !adopted {
		// A lease only waiting for GitHub to confirm the registration facts may
		// need several attempts across the grace; the caller starts them (see
		// RecoverGatewayWith). Any other failure, such as a cleanup error or an
		// incomplete local proof, fails startup.
		if pending, err := s.attempt(ctx, owner, nil, false); err != nil && !(pending && err == ErrQuarantined) {
			return owner, err
		}
	}
	if !p.NoUntrackedWork {
		return owner, ErrQuarantined
	}
	return owner, nil
}

func wipe(value []byte) {
	for i := range value {
		value[i] = 0
	}
}

// configure uses a synchronous private stream: token is not an argument, env
// variable, journal value or temporary file. Real process/runner translation is
// still an agent responsibility. Tests exercise an actual child stdin pipe.
func (s *Supervisor) configure(ctx context.Context, lease Lease, token []byte) (BootstrapProof, error) {
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	go func() { _, err := writer.Write(token); _ = writer.CloseWithError(err); done <- err }()
	p, err := s.Agent.Configure(ctx, lease, reader)
	_ = reader.Close()
	writeErr := <-done
	if err != nil || writeErr != nil {
		return BootstrapProof{}, ErrQuarantined
	}
	return p, nil
}

func (s *Supervisor) fail(ctx context.Context, owner Owner, key Key, err error) error {
	// An expired request context must not turn a failed write into a release.
	// If quarantine cannot commit, the prior durable phase still holds the slot.
	commit, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.Timeout)
	defer cancel()
	_ = s.Store.quarantine(commit, owner, key, "effect")
	if err == ErrFenced {
		return err
	}
	return ErrQuarantined
}

func (s *Supervisor) Launch(ctx context.Context, owner Owner, jobID int64, leaseID, requestID string) error {
	return s.launch(ctx, owner, jobID, leaseID, requestID, nil)
}
func (s *Supervisor) demandPermit(ctx context.Context, r Receipt) (func(*state) error, error) {
	if gate, ok := s.Authority.(*DurableGateway); ok {
		return gate.demandPermit(ctx, r)
	}
	return nil, s.Authority.Check(ctx, r)
}

func (s *Supervisor) Reconcile(ctx context.Context, owner Owner, key Key, hintJobID int64) error {
	gate, ok := s.Authority.(*DurableGateway)
	if !ok {
		return ErrStore
	}
	err := gate.Reconcile(ctx, owner, key, hintJobID)
	gate.notify()
	return err
}

// The worker belongs to the lease, independent of the command and webhook
// contexts. A successor never resumes old launch effects: it watches a lease it
// takes over and drains any other.
func (s *Supervisor) watch(gate *DurableGateway, owner Owner, key Key) {
	ticker := time.NewTicker(gate.timing.PollInterval)
	defer ticker.Stop()
	deadline := time.NewTimer(0)
	defer deadline.Stop()
	alarm := deadline.C
	wake := gate.subscribe()
	var last, origin time.Time
	attempted := false
	unread := 0
	for {
		poll, due := false, false
		select {
		case <-s.Store.done:
			return
		case <-ticker.C:
			poll = true
		case <-alarm:
			alarm, due = nil, true
		case <-wake:
		}
		wake = gate.subscribe()
		ctx, cancel := context.WithTimeout(context.Background(), s.Timeout)
		var phase Phase
		var remaining time.Duration
		overdue := false
		err := s.Store.change(ctx, &owner, func(st *state) error {
			l, err := held(st, key)
			if err != nil {
				return err
			}
			r := st.Receipts[l.Receipt.JobID]
			if l.Phase == Running || l.Phase == StartRequested {
				now := gate.now()
				ok := gate.policyAllows(st, l.Receipt.Identity)
				limit, reason := gate.timing.MaxRuntime, "runtime-timeout"
				if r.ActualJobID == 0 {
					limit, reason = gate.timing.AssignmentWait, "assignment-timeout"
				}
				elapsed := now.Sub(r.StartedAt)
				if origin.IsZero() {
					origin = time.Now().Add(-max(elapsed, 0))
				}
				// A frozen or backward wall clock cannot extend the lease.
				spent := max(elapsed, time.Since(origin))
				// Past the assignment wait a runner that may be running a job we
				// have not learned of is kept until GitHub says it is not (#108).
				if r.ActualJobID == 0 && spent >= limit && gate.asksBusy() {
					overdue = spent < gate.timing.MaxRuntime
					limit, reason = gate.timing.MaxRuntime, "runtime-timeout"
				}
				remaining = limit - spent
				switch {
				case now.Before(last) || now.Before(r.StartedAt) || now.Before(r.ScopeAt):
					requestDrain(st, "authority")
				case !ok:
					requestDrain(st, "scope")
				case remaining <= 0:
					requestDrain(st, reason)
				}
				last = now
			}
			phase = l.Phase
			return nil
		})
		cancel()
		if err == ErrStore {
			continue
		}
		if err != nil {
			return
		}
		if phase == Quarantined {
			if poll || !attempted {
				attempted = true
				if s.drain(context.Background(), owner, &key, true) == nil {
					return
				}
			}
			continue
		}
		if phase != Running && phase != StartRequested {
			continue
		}
		attempted = false
		deadline.Reset(remaining)
		alarm = deadline.C
		if poll || overdue && due {
			read, stop := context.WithTimeout(context.Background(), min(remaining, s.Timeout))
			readErr := gate.Reconcile(read, owner, key, 0)
			stop()
			switch {
			case readErr == ErrStore:
				// Logged at the first failure and then every sixth.
				if unread%6 == 0 {
					s.logf("lease kept: request=%s no clear answer from GitHub (%d reads in a row); next time limit in %s", key.RequestID, unread+1, remaining.Round(time.Second))
				}
				unread++
			case readErr == nil && unread > 0:
				s.logf("lease read again: request=%s after %d failed reads", key.RequestID, unread)
				unread = 0
			}
			if overdue {
				gate.timeoutIfIdle(context.Background(), owner, key)
			}
			// Re-read the committed phase with a fresh cleanup budget.
			gate.notify()
		}
	}
}

func (s *Supervisor) launch(ctx context.Context, owner Owner, jobID int64, leaseID, requestID string, manifest *LaunchManifest) error {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	r, err := s.Store.Receipt(ctx, jobID)
	if err != nil {
		return err
	}
	gate, durable := s.Authority.(*DurableGateway)
	if durable && (manifest == nil || manifest.Namespace != gate.cfg.Namespace || !validLaunchManifest(r, *manifest) || owner != gate.owner) {
		return ErrQuarantined
	}
	check, err := s.demandPermit(ctx, r)
	if err != nil {
		s.logf("launch refused: job=%d reason=job not admitted for launch: %v", jobID, err)
		return ErrQuarantined
	}
	l, err := s.Store.reserveChecked(ctx, owner, jobID, leaseID, requestID, manifest, s.Now(), check)
	if err != nil {
		return err
	}
	key := l.Key
	if durable {
		go s.watch(gate, owner, key)
		defer gate.notify()
	}
	check, err = s.demandPermit(ctx, r)
	if err != nil {
		return s.fail(ctx, owner, key, err)
	}
	if err = s.Store.advanceChecked(ctx, owner, key, Reserved, Minting, 0, s.Now, check); err != nil {
		return s.fail(ctx, owner, key, err)
	}
	secret, err := s.Issuer.Mint(ctx, r)
	defer wipe(secret.Value)
	if err != nil || len(secret.Value) == 0 || len(secret.Value) > 4096 || !secret.ExpiresAt.After(s.Now()) || secret.ExpiresAt.After(s.Now().Add(time.Hour)) {
		return s.fail(ctx, owner, key, ErrQuarantined)
	}
	if err = s.Store.Advance(ctx, owner, key, Minting, TokenReady, secret.ExpiresAt.Unix()); err != nil {
		return s.fail(ctx, owner, key, err)
	}
	check, err = s.demandPermit(ctx, r)
	if err != nil || !secret.ExpiresAt.After(s.Now()) {
		return s.fail(ctx, owner, key, ErrQuarantined)
	}
	if err = s.Store.advanceChecked(ctx, owner, key, TokenReady, Bootstrapping, 0, s.Now, check); err != nil {
		return s.fail(ctx, owner, key, err)
	}
	committed, err := s.Store.Current(ctx)
	if err != nil || committed == nil || committed.Key != key || committed.Phase != Bootstrapping {
		return s.fail(ctx, owner, key, ErrQuarantined)
	}
	p, err := s.configure(ctx, *committed, secret.Value)
	wipe(secret.Value)
	if err != nil {
		return s.fail(ctx, owner, key, err)
	}
	if err = s.Store.Registered(ctx, owner, key, p); err != nil {
		return s.fail(ctx, owner, key, err)
	}
	check, err = s.demandPermit(ctx, r)
	if err != nil || !secret.ExpiresAt.After(s.Now()) {
		return s.fail(ctx, owner, key, ErrQuarantined)
	}
	if err = s.Store.advanceChecked(ctx, owner, key, Registered, StartRequested, 0, s.Now, check); err != nil {
		return s.fail(ctx, owner, key, err)
	}
	if durable {
		if err = s.Store.change(ctx, &owner, func(st *state) error {
			l, err := held(st, key)
			if err != nil || l.Phase != StartRequested || !gate.policyAllows(st, r.Identity) || !secret.ExpiresAt.After(s.Now()) {
				return ErrQuarantined
			}
			return nil
		}); err != nil {
			return s.fail(ctx, owner, key, err)
		}
	}
	if durable {
		gate.notify()
	}
	if s.Agent.Start(ctx, key) != nil {
		return s.fail(ctx, owner, key, ErrQuarantined)
	}
	if err = s.Store.Advance(ctx, owner, key, StartRequested, Running, 0); err != nil {
		return s.fail(ctx, owner, key, err)
	}
	if durable {
		// The job runs by now, so an unclear read is left to the watcher.
		if err = gate.Reconcile(ctx, owner, key, 0); err != nil && err != ErrPhase && err != ErrStore {
			return err
		}
		return nil
	}
	if s.Authority.Check(ctx, r) != nil {
		return s.fail(ctx, owner, key, ErrQuarantined)
	}
	return nil
}

// Drain is explicit completion/revocation/recovery, not a healthy-job poll. It
// never retries token mint or bootstrap from an uncertain durable phase.
func (s *Supervisor) Drain(ctx context.Context, owner Owner) error {
	return s.drain(ctx, owner, nil, false)
}
func (s *Supervisor) DrainKey(ctx context.Context, owner Owner, key Key) error {
	return s.drain(ctx, owner, &key, false)
}
func (s *Supervisor) drain(ctx context.Context, owner Owner, expected *Key, requireIntent bool) error {
	_, err := s.attempt(ctx, owner, expected, requireIntent)
	return err
}

// attempt is one drain. pending is true when the only thing missing is GitHub's
// confirmation (see settled).
func (s *Supervisor) attempt(ctx context.Context, owner Owner, expected *Key, requireIntent bool) (pending bool, err error) {
	// Do not queue another physical attempt behind an unresolved cleanup. A busy
	// lock is not an observation, so the grace is left alone.
	if !s.cleanup.TryLock() {
		return false, ErrQuarantined
	}
	defer s.cleanup.Unlock()
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	var l *Lease
	err = s.Store.change(ctx, &owner, func(st *state) error {
		l = st.Held
		if l == nil || expected != nil && l.Key != *expected {
			if expected != nil {
				return ErrPhase
			}
			return nil
		}
		if st.AckEpoch != owner.Epoch || requireIntent && (l.Key.Epoch != owner.Epoch && l.Key != s.adopted || st.Receipts[l.Receipt.JobID].Drain == "") {
			return ErrQuarantined
		}
		requestDrain(st, "explicit")
		return nil
	})
	if err != nil || l == nil {
		return false, err
	}
	// A runner that timed out unassigned is asked about once more, directly
	// before each removal attempt until one succeeds, in case GitHub has given it
	// a job meanwhile.
	if gate, ok := s.Authority.(*DurableGateway); ok && !s.removed[l.Key] && (l.Key.Epoch == owner.Epoch || l.Key == s.adopted) && gate.asksBusy() {
		kept, err := s.keepBusy(ctx, gate, owner, *l)
		if err != nil || kept {
			return false, ErrQuarantined
		}
	}
	p, err := s.Agent.Cleanup(ctx, owner, *l)
	if err != nil {
		// A failed cleanup breaks the continuous absence the grace needs.
		delete(s.absent, l.Key)
		return false, ErrQuarantined
	}
	s.removed[l.Key] = true
	p, pending = s.settled(ctx, owner, *l, p)
	note, err := s.Store.retire(ctx, owner, p)
	if err == nil {
		delete(s.absent, l.Key)
		delete(s.removed, l.Key)
		if note != "" {
			s.logf("%s", note)
		}
	}
	return pending, err
}
