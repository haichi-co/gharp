package protocol

import (
	"context"
	"sync"
)

// A launch can be refused after the manager's launcher has stopped watching it,
// which leaves the manager a runner row for a runner that never existed (#106).
// The reconciler may answer "gone" for such a name only if it can never start
// later, so the answer retires the name in the same journal transaction.
//
// An entry is dropped only once no launch under it can succeed for another
// reason: its job's receipt can no longer be "admitted", the job has an
// assignment, or the allowlist has a newer revision than the receipt. All are
// permanent. A "spent" receipt is not: its lease may set the launch aside and
// admit the job again (rearm.go), so its names are kept. Every journal transaction drops
// such entries. They are never dropped by age. A full list refuses new
// reservations and retirements.
const maxRetired = 1024

// launchable reports whether any name of this job could still reserve a lease.
func launchable(st *state, job int64) bool {
	r, ok := st.Receipts[job]
	// Revisions only rise, and admission for launch requires the current one.
	stale := st.Gateway != nil && r.Receipt.PolicyRevision != st.Gateway.Revision
	return ok && !stale && (r.State == "admitted" || r.State == "spent") && st.Assignments[job].JobID == 0
}

func pruneRetired(st *state) {
	for name, job := range st.Retired {
		if !launchable(st, job) {
			delete(st.Retired, name)
		}
	}
}

func validRetired(st *state) bool {
	if len(st.Retired) > maxRetired {
		return false
	}
	for name, job := range st.Retired {
		if _, ok := st.Receipts[job]; !ok || job <= 0 || !identifier.MatchString(name) {
			return false
		}
	}
	return true
}

// admission is what the journal knows about a job, for the launch and its log.
func (s *Store) admission(ctx context.Context, job int64) (r Receipt, status, lifecycle string, err error) {
	err = s.change(ctx, nil, func(st *state) error {
		v, ok := st.Receipts[job]
		if !ok {
			return ErrReplay
		}
		r, status, lifecycle = v.Receipt, v.State, v.Lifecycle
		return nil
	})
	return r, status, lifecycle, err
}

// retired is the early refusal; reserveChecked is the one that decides.
func (s *Store) retired(ctx context.Context, name string) (bool, error) {
	found := false
	err := s.change(ctx, nil, func(st *state) error {
		_, found = st.Retired[name]
		return nil
	})
	return found, err
}

// inflight holds the runner names whose launch request the broker is serving.
// It only spares a healthy launch from being retired; safety does not rest on
// it, so losing it in a restart is harmless.
type inflight struct {
	mu    sync.Mutex
	names map[string]int
}

func (f *inflight) add(name string) (done func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.names == nil {
		f.names = map[string]int{}
	}
	f.names[name]++
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.names[name]--; f.names[name] <= 0 {
			delete(f.names, name)
		}
	}
}

func (f *inflight) has(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.names[name] > 0
}
