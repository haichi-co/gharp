package protocol

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type RuntimePolicy struct {
	BrokerStoreID, Namespace, Image string
	Labels                          []string
}
type agentPins struct{ BrokerStoreID, Namespace, Image, LabelsDigest string }

func (p agentPins) valid() bool {
	if !identifier.MatchString(p.BrokerStoreID) || !image.MatchString(p.Image) || !digest.MatchString(p.LabelsDigest) || len(p.Namespace) > 128 || p.Namespace != strings.ToLower(p.Namespace) || !strings.HasSuffix(p.Namespace, "-") {
		return false
	}
	_, err := LabelDigest([]string{p.Namespace})
	return err == nil
}
func (p agentPins) allows(l Lease) bool {
	return validKey(l.Key) && validPhase(l.Phase) && l.Key.StoreID == p.BrokerStoreID && validReceipt(l.Receipt) && l.Manifest != nil && validLaunchManifest(l.Receipt, *l.Manifest) && l.Manifest.Namespace == p.Namespace && l.Receipt.Image == p.Image && l.Receipt.LabelsDigest == p.LabelsDigest
}

type agentRecord struct {
	Lease     Lease
	Status    string
	Bootstrap BootstrapProof
	Exit      ExitProof
}
type agentState struct {
	Pins               agentPins
	Epoch              uint64
	Ready, NoUntracked bool
	Active             string
	Records            map[string]agentRecord
}

func validBootstrap(p BootstrapProof, k Key) bool {
	return p.Key == k && p.RunnerID > 0 && p.ProcessExited && p.InputClosed && p.TokenRemoved && p.ListenerNotStarted
}
func validExit(p ExitProof, o Owner, k Key) bool {
	return p.Owner == o && p.LeaseID == k.LeaseID && p.RequestID == k.RequestID && p.StartsSettled && p.RuntimeExited && p.BootstrapExited && p.RegistrationAbsent && p.NoFutureRegistration
}

// validLocalExit is the proof of local cleanup alone: the agent holds no GitHub
// credential, so both registration facts must stay false here.
func validLocalExit(p ExitProof, o Owner, k Key) bool {
	return p.Owner == o && p.LeaseID == k.LeaseID && p.RequestID == k.RequestID && p.StartsSettled && p.RuntimeExited && p.BootstrapExited && !p.RegistrationAbsent && !p.NoFutureRegistration
}
func sameBinding(a, b Lease) bool {
	return a.Key == b.Key && a.Receipt == b.Receipt && a.Manifest != nil && b.Manifest != nil && *a.Manifest == *b.Manifest && a.TokenExpiresUnix == b.TokenExpiresUnix
}

// settled says this record's launch is over: nothing of it runs and nothing of
// it can still appear. Only then may the same job be launched again (#108).
func (r agentRecord) settled() bool {
	return r.Status == "retired" || r.Status == "cleaned" || r.Status == "released"
}

// unfinishedLaunch reports a launch of this job that is not settled.
func unfinishedLaunch(records map[string]agentRecord, job int64) bool {
	for _, r := range records {
		if r.Lease.Receipt.JobID == job && !r.settled() {
			return true
		}
	}
	return false
}

func validAgentState(st *state) bool {
	a := st.Agent
	if a == nil {
		return true
	}
	if st.Epoch != 0 || st.AckEpoch != 0 || st.NoUntrackedWork || st.Gateway != nil || st.Held != nil || len(st.Receipts) != 0 || !a.Pins.valid() || a.Records == nil || a.Epoch > math.MaxInt64 || a.Ready && a.Epoch == 0 || a.NoUntracked && !a.Ready {
		return false
	}
	leases, jobs := map[string]bool{}, map[int64]bool{}
	active := ""
	for id, r := range a.Records {
		k := r.Lease.Key
		if id != k.RequestID || !a.Pins.allows(r.Lease) || k.Epoch > a.Epoch || !validPhase(r.Lease.Phase) || leases[k.LeaseID] || !r.settled() && jobs[r.Lease.Receipt.JobID] {
			return false
		}
		leases[k.LeaseID] = true
		jobs[r.Lease.Receipt.JobID] = jobs[r.Lease.Receipt.JobID] || !r.settled()
		switch r.Status {
		case "unseen", "configuring", "configured", "starting", "running", "cleaning", "unknown", "refused", "retired", "cleaned", "released":
		default:
			return false
		}
		if r.Bootstrap != (BootstrapProof{}) && !validBootstrap(r.Bootstrap, k) {
			return false
		}
		if (r.Status == "configured" || r.Status == "starting" || r.Status == "running") && !validBootstrap(r.Bootstrap, k) {
			return false
		}
		if r.Status == "retired" || r.Status == "cleaned" || r.Status == "released" {
			valid := validLocalExit
			if r.Status == "retired" {
				valid = validExit
			}
			if !valid(r.Exit, r.Exit.Owner, k) || r.Exit.Owner.StoreID != a.Pins.BrokerStoreID || r.Exit.Owner.Epoch < k.Epoch || r.Exit.Owner.Epoch > a.Epoch {
				return false
			}
		}
		if r.Status != "retired" && r.Status != "released" {
			if active != "" {
				return false
			}
			active = id
		}
	}
	return active == a.Active
}

// releaseCleaned retires a "cleaned" active record once the broker has moved
// on. The broker has one lease slot and cannot reserve another lease until the
// old one is retired in its store, so a request for a different lease (or none)
// from the current fenced owner proves that retirement.
func releaseCleaned(st *agentState, next string) {
	if r, ok := st.Records[st.Active]; ok && r.Status == "cleaned" && r.Lease.Key.RequestID != next {
		r.Status = "released"
		st.Records[st.Active] = r
		st.Active = ""
	}
}

// A backend can opt in to recovering a committed start. It must return from
// Configure and Start successfully only after every launch effect has settled,
// and return ErrRefused only when the refused call can never take effect, or
// ErrUntouched only when it made no call that could change anything.
// CleanupAfterStart can then use either kind of evidence after revalidating the lease
// and verifying runtime and bootstrap exit.
type cleanupAfterStart interface {
	CleanupAfterStart(context.Context, Owner, Lease) (ExitProof, error)
}

// DurableAgent owns a separate pinned journal and a lifetime OS lock. Backend
// certificates remain necessary: this controller cannot settle unknown external
// calls or infer GitHub settlement from local state.
//
// A lease ends "retired" when the backend proved the registration gone, or
// "cleaned" when it proved only local cleanup. A lease that never reached
// "configuring" is "unseen" (see Cleanup) and ends "cleaned" the same way. A cleaned record stays active
// and repeats its proof; it becomes "released" (inactive history) once the
// broker moves on, see releaseCleaned. A launch the backend proved refused is
// "refused": it survives restarts and failed cleanups, so that the proof is not
// lost, and ends "cleaned". The agent never claims a registration fact itself.
type DurableAgent struct {
	store   *Store
	lock    *os.File
	gate    chan struct{}
	closed  bool
	backend Agent
	pins    agentPins
	now     func() time.Time
	timeout time.Duration
	// Only the running record loaded on open can supply recovery evidence.
	recoveredRunning Key
}

var (
	_ Agent  = (*DurableAgent)(nil)
	_ Prober = (*DurableAgent)(nil)
)

func canonicalAgentPath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", ErrStore
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return "", ErrStore
	}
	return filepath.Join(parent, filepath.Base(abs)), nil
}
func agentLock(path string) (*os.File, error) {
	lockPath := path + ".lock"
	if info, err := os.Lstat(lockPath); err == nil {
		if !info.Mode().IsRegular() {
			return nil, ErrStore
		}
	} else if !os.IsNotExist(err) {
		return nil, ErrStore
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, ErrStore
	}
	if lockAgentFile(f) != nil {
		_ = f.Close()
		return nil, ErrBusy
	}
	return f, nil
}

// LockService holds an exclusive lifetime lock beside path, so that a second
// service instance stops before it takes over the store.
func LockService(path string) (io.Closer, error) {
	canonical, err := canonicalAgentPath(path + ".service")
	if err != nil {
		return nil, err
	}
	f, err := agentLock(canonical)
	if err != nil {
		return nil, err // Never a typed nil in the interface.
	}
	return f, nil
}
func ProvisionAgent(ctx context.Context, path, id string, p RuntimePolicy, b Agent, now func() time.Time, timeout time.Duration) (*DurableAgent, error) {
	return openAgent(ctx, path, id, p, b, now, timeout, true)
}
func OpenAgent(ctx context.Context, path, id string, p RuntimePolicy, b Agent, now func() time.Time, timeout time.Duration) (*DurableAgent, error) {
	return openAgent(ctx, path, id, p, b, now, timeout, false)
}
func openAgent(ctx context.Context, path, id string, p RuntimePolicy, b Agent, now func() time.Time, timeout time.Duration, provision bool) (*DurableAgent, error) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		return nil, ErrStore
	}
	labels, err := LabelDigest(p.Labels)
	pins := agentPins{p.BrokerStoreID, p.Namespace, p.Image, labels}
	if err != nil || !pins.valid() || b == nil || now == nil || timeout <= 0 || !identifier.MatchString(id) || id == p.BrokerStoreID {
		return nil, ErrStore
	}
	path, err = canonicalAgentPath(path)
	if err != nil {
		return nil, err
	}
	lock, err := agentLock(path)
	if err != nil {
		return nil, err
	}
	var s *Store
	if provision {
		s, err = provisionStore(ctx, path, id, 1)
	} else {
		s, err = openStore(ctx, path, id, 1)
	}
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	var recoveredRunning Key
	err = s.change(ctx, nil, func(st *state) error {
		if provision {
			st.Agent = &agentState{Pins: pins, Records: map[string]agentRecord{}}
		}
		a := st.Agent
		if a == nil || a.Pins != pins {
			return ErrStore
		}
		a.Ready = false
		a.NoUntracked = false
		for key, r := range a.Records {
			switch r.Status {
			case "running":
				// This commits only after a successful Start. The record
				// can only be cleaned up, since Start requires "configured".
				recoveredRunning = r.Lease.Key
			case "retired", "cleaned", "released", "unseen", "refused":
			default:
				r.Status = "unknown"
				a.Records[key] = r
			}
		}
		return nil
	})
	if err != nil {
		_ = s.Close()
		_ = lock.Close()
		return nil, err
	}
	return &DurableAgent{
		store: s, lock: lock, gate: make(chan struct{}, 1), backend: b, pins: pins,
		now: now, timeout: timeout, recoveredRunning: recoveredRunning,
	}, nil
}
func (a *DurableAgent) enter(ctx context.Context) error {
	select {
	case a.gate <- struct{}{}:
		if a.closed {
			<-a.gate
			return ErrStore
		}
		return nil
	case <-ctx.Done():
		return ErrQuarantined
	}
}
func (a *DurableAgent) leave() { <-a.gate }
func (a *DurableAgent) Close() error {
	a.gate <- struct{}{}
	defer a.leave()
	if a.closed {
		return nil
	}
	a.closed = true
	err := a.store.Close()
	lockErr := a.lock.Close()
	if err != nil {
		return err
	}
	return lockErr
}
func (a *DurableAgent) change(ctx context.Context, fn func(*agentState) error) error {
	return a.store.change(ctx, nil, func(st *state) error {
		if st.Agent == nil || st.Agent.Pins != a.pins {
			return ErrStore
		}
		return fn(st.Agent)
	})
}
func (a *DurableAgent) result(fn func(*agentState) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), a.timeout)
	defer cancel()
	return a.change(ctx, fn)
}
func (a *DurableAgent) unknown(id string) {
	_ = a.result(func(st *agentState) error {
		r, ok := st.Records[id]
		if !ok {
			return ErrQuarantined
		}
		r.Status = "unknown"
		st.Records[id] = r
		return nil
	})
}

// failed records a launch call that returned an error: "refused" with the
// backend's proof that no Docker change was made, or with its proof of a refusal
// and an unexpired request, otherwise "unknown". A lost write leaves the record
// as it was, which reopens as "unknown".
func (a *DurableAgent) failed(ctx context.Context, id string, err error) {
	if !errors.Is(err, ErrUntouched) && (!errors.Is(err, ErrRefused) || ctx.Err() != nil) {
		a.unknown(id)
		return
	}
	_ = a.result(func(st *agentState) error {
		r, ok := st.Records[id]
		if !ok {
			return ErrQuarantined
		}
		r.Status = "refused"
		st.Records[id] = r
		return nil
	})
}
func (a *DurableAgent) current(st *agentState, o Owner) bool {
	return o.StoreID == a.pins.BrokerStoreID && o.Epoch == st.Epoch && st.Ready
}

func (a *DurableAgent) Fence(ctx context.Context, o Owner, l *Lease) (FenceProof, error) {
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	if a.enter(ctx) != nil {
		return FenceProof{}, ErrQuarantined
	}
	defer a.leave()
	localKnown := true
	err := a.change(ctx, func(st *agentState) error {
		if !validOwner(o) || o.StoreID != a.pins.BrokerStoreID || o.Epoch < st.Epoch || o.Epoch > math.MaxInt64 {
			return ErrFenced
		}
		st.Epoch = o.Epoch
		st.Ready = false
		st.NoUntracked = false
		return nil
	})
	if err != nil {
		return FenceProof{}, err
	}
	err = a.change(ctx, func(st *agentState) error {
		if l != nil {
			if !a.pins.allows(*l) || l.Key.Epoch > o.Epoch {
				return ErrQuarantined
			}
		}
		next := ""
		if l != nil {
			next = l.Key.RequestID
		}
		releaseCleaned(st, next)
		if l != nil {
			if r, ok := st.Records[l.Key.RequestID]; ok {
				if !sameBinding(r.Lease, *l) {
					return ErrQuarantined
				}
			} else {
				if st.Active != "" || l.RunnerID != 0 {
					return ErrQuarantined
				}
				if unfinishedLaunch(st.Records, l.Receipt.JobID) {
					return ErrReplay
				}
				for _, r := range st.Records {
					if r.Lease.Key.LeaseID == l.Key.LeaseID {
						return ErrReplay
					}
				}
				st.Records[l.Key.RequestID] = agentRecord{Lease: *l, Status: "unseen"}
				st.Active = l.Key.RequestID
			}
		}
		if st.Active != "" && (l == nil || l.Key.RequestID != st.Active) {
			localKnown = false
		}
		return nil
	})
	if err != nil {
		return FenceProof{}, err
	}
	proof, err := a.backend.Fence(ctx, o, l)
	if err != nil || ctx.Err() != nil || proof.Owner != o || !proof.OldRequestsFenced {
		return FenceProof{}, ErrQuarantined
	}
	proof.NoUntrackedWork = proof.NoUntrackedWork && localKnown
	if err = a.result(func(st *agentState) error { st.Ready = true; st.NoUntracked = proof.NoUntrackedWork; return nil }); err != nil {
		return FenceProof{}, err
	}
	return proof, nil
}

func (a *DurableAgent) Configure(ctx context.Context, l Lease, input io.Reader) (BootstrapProof, error) {
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	if a.enter(ctx) != nil {
		return BootstrapProof{}, ErrQuarantined
	}
	defer a.leave()
	if !validConfigureLease(l) || !a.pins.allows(l) || l.TokenExpiresUnix <= a.now().Unix() || l.TokenExpiresUnix > a.now().Add(time.Hour).Unix() {
		return BootstrapProof{}, ErrQuarantined
	}
	err := a.change(ctx, func(st *agentState) error {
		if !a.current(st, Owner{l.Key.StoreID, l.Key.Epoch}) {
			return ErrFenced
		}
		if !st.NoUntracked {
			return ErrQuarantined
		}
		if unfinishedLaunch(st.Records, l.Receipt.JobID) {
			return ErrReplay
		}
		for _, r := range st.Records {
			if r.Lease.Key.RequestID == l.Key.RequestID || r.Lease.Key.LeaseID == l.Key.LeaseID {
				return ErrReplay
			}
		}
		releaseCleaned(st, l.Key.RequestID)
		if st.Active != "" {
			return ErrBusy
		}
		st.Records[l.Key.RequestID] = agentRecord{Lease: l, Status: "configuring"}
		st.Active = l.Key.RequestID
		return nil
	})
	if err != nil {
		return BootstrapProof{}, err
	}
	proof, err := a.backend.Configure(ctx, l, input)
	if err != nil || ctx.Err() != nil || !validBootstrap(proof, l.Key) {
		a.failed(ctx, l.Key.RequestID, err)
		return BootstrapProof{}, ErrQuarantined
	}
	err = a.result(func(st *agentState) error {
		r := st.Records[l.Key.RequestID]
		r.Status = "configured"
		r.Bootstrap = proof
		st.Records[l.Key.RequestID] = r
		return nil
	})
	if err != nil {
		return BootstrapProof{}, err
	}
	return proof, nil
}
func (a *DurableAgent) Start(ctx context.Context, k Key) error {
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	if a.enter(ctx) != nil {
		return ErrQuarantined
	}
	defer a.leave()
	err := a.change(ctx, func(st *agentState) error {
		if !a.current(st, Owner{k.StoreID, k.Epoch}) {
			return ErrFenced
		}
		r, ok := st.Records[k.RequestID]
		if !ok || r.Lease.Key != k || r.Status != "configured" || st.Active != k.RequestID || !st.NoUntracked {
			return ErrReplay
		}
		r.Status = "starting"
		st.Records[k.RequestID] = r
		return nil
	})
	if err != nil {
		return err
	}
	if err = a.backend.Start(ctx, k); err != nil || ctx.Err() != nil {
		a.failed(ctx, k.RequestID, err)
		return ErrQuarantined
	}
	return a.result(func(st *agentState) error {
		r := st.Records[k.RequestID]
		r.Status = "running"
		st.Records[k.RequestID] = r
		return nil
	})
}

// Running confirms a listener only for the exact lease whose Start this journal
// records as committed. Any other record is clearly not running it.
func (a *DurableAgent) Running(ctx context.Context, o Owner, l Lease) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	if a.enter(ctx) != nil {
		return false, ErrQuarantined
	}
	defer a.leave()
	if !a.pins.allows(l) {
		return false, ErrQuarantined
	}
	committed := false
	err := a.change(ctx, func(st *agentState) error {
		if !a.current(st, o) {
			return ErrFenced
		}
		r, ok := st.Records[l.Key.RequestID]
		if !ok || !sameBinding(r.Lease, l) {
			return ErrQuarantined
		}
		committed = r.Status == "running" && st.Active == l.Key.RequestID
		return nil
	})
	if err != nil || !committed {
		return false, err
	}
	backend, ok := a.backend.(Prober)
	if !ok {
		return false, nil
	}
	running, err := backend.Running(ctx, o, l)
	if err != nil || ctx.Err() != nil {
		return false, ErrQuarantined
	}
	return running, nil
}

func (a *DurableAgent) Cleanup(ctx context.Context, o Owner, l Lease) (ExitProof, error) {
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	if a.enter(ctx) != nil {
		return ExitProof{}, ErrQuarantined
	}
	defer a.leave()
	if !a.pins.allows(l) {
		return ExitProof{}, ErrQuarantined
	}
	var old agentRecord
	err := a.change(ctx, func(st *agentState) error {
		if !a.current(st, o) {
			return ErrFenced
		}
		r, ok := st.Records[l.Key.RequestID]
		if !ok {
			// Configure journals "configuring" before any backend call, so a
			// lease without a record never caused an effect through this journal.
			releaseCleaned(st, l.Key.RequestID)
			if st.Active != "" || l.RunnerID != 0 || l.Key.Epoch > o.Epoch {
				return ErrQuarantined
			}
			if unfinishedLaunch(st.Records, l.Receipt.JobID) {
				return ErrQuarantined
			}
			for _, x := range st.Records {
				if x.Lease.Key.LeaseID == l.Key.LeaseID {
					return ErrQuarantined
				}
			}
			r = agentRecord{Lease: l, Status: "unseen"}
			st.Records[l.Key.RequestID] = r
			st.Active = l.Key.RequestID
			old = r
			return nil
		}
		if !sameBinding(r.Lease, l) {
			return ErrQuarantined
		}
		old = r
		if r.Status == "retired" || r.Status == "cleaned" || r.Status == "released" {
			return nil
		}
		if st.Active != l.Key.RequestID {
			return ErrQuarantined
		}
		if l.RunnerID > 0 && l.RunnerID != r.Bootstrap.RunnerID {
			return ErrQuarantined
		}
		if r.Status == "unseen" || r.Status == "refused" {
			return nil // Sticky: a failed attempt must not turn it into unknown.
		}
		r.Status = "cleaning"
		st.Records[l.Key.RequestID] = r
		return nil
	})
	if err != nil {
		return ExitProof{}, err
	}
	if old.Status == "retired" || old.Status == "cleaned" || old.Status == "released" {
		p := old.Exit
		p.Owner = o
		return p, nil
	}
	unseen, refused := old.Status == "unseen", old.Status == "refused"
	if old.Bootstrap.RunnerID > 0 {
		l.RunnerID = old.Bootstrap.RunnerID
	}
	var proof ExitProof
	if backend, ok := a.backend.(cleanupAfterStart); ok && (refused || old.Status == "running" && a.recoveredRunning == l.Key) {
		proof, err = backend.CleanupAfterStart(ctx, o, l)
	} else {
		proof, err = a.backend.Cleanup(ctx, o, l)
	}
	status := "retired"
	if unseen {
		// Nothing was ever configured here, so the backend only removes leftovers
		// and verifies an empty daemon: a nil error is a complete empty inventory.
		status = "cleaned"
		if err == nil && ctx.Err() == nil && proof.Owner == o && proof.LeaseID == l.Key.LeaseID && proof.RequestID == l.Key.RequestID {
			proof.StartsSettled, proof.RuntimeExited, proof.BootstrapExited = true, true, true
			proof.RegistrationAbsent, proof.NoFutureRegistration = false, false
		} else {
			return ExitProof{}, ErrQuarantined
		}
	} else if err == nil && ctx.Err() == nil && !validExit(proof, o, l.Key) {
		// Local cleanup alone: record it, never claim the registration facts.
		proof.RegistrationAbsent, proof.NoFutureRegistration = false, false
		status = "cleaned"
		if !validLocalExit(proof, o, l.Key) {
			err = ErrQuarantined
		}
	}
	if err != nil || ctx.Err() != nil {
		if !refused {
			a.unknown(l.Key.RequestID)
		}
		return ExitProof{}, ErrQuarantined
	}
	err = a.result(func(st *agentState) error {
		r := st.Records[l.Key.RequestID]
		r.Status = status
		r.Exit = proof
		st.Records[l.Key.RequestID] = r
		if status == "retired" {
			st.Active = ""
		}
		return nil
	})
	if err != nil {
		return ExitProof{}, err
	}
	return proof, nil
}
