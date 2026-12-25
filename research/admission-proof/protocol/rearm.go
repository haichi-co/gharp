package protocol

import (
	"fmt"
	"slices"
	"time"
)

// GitHub, not gharp, picks which queued job a runner takes, so a launch can end
// without having run the job it was made for (#108). Such a job is made
// eligible to launch again. Eligibility is not permission: every launch still
// needs a fresh answer from GitHub that the job is queued and has no runner.

const (
	// maxEarlier bounds the launches one job can have kept.
	maxEarlier = 64
	// maxUnlearned is how often a job is made eligible again after a runner for
	// which no assignment was ever learned.
	maxUnlearned = 3
)

// spentLaunch is a launch that ran another job, or none we know of. It stays so
// that the assignment it made keeps its proof and its names are never reused.
type spentLaunch struct {
	Key                   Key
	Manifest              LaunchManifest
	RunnerID, ActualJobID int64
	StartedAt             time.Time
	Drain                 string
	Exit                  ExitProof
}

// launchOf returns the launch of r that the key names, current or earlier.
func launchOf(r record, key Key) (spentLaunch, bool) {
	if key == (Key{}) {
		return spentLaunch{}, false
	}
	if r.Key == key {
		return spentLaunch{Key: key, RunnerID: r.RunnerID, ActualJobID: r.ActualJobID, StartedAt: r.StartedAt, Drain: r.Drain}, true
	}
	for _, e := range r.Earlier {
		if e.Key == key {
			return e, true
		}
	}
	return spentLaunch{}, false
}

func (r record) usedEarlier(leaseID, requestID string) bool {
	return slices.ContainsFunc(r.Earlier, func(e spentLaunch) bool {
		return e.Key.LeaseID == leaseID || e.Key.RequestID == requestID
	})
}

func (r record) hadRunner(name string) bool {
	return slices.ContainsFunc(r.Earlier, func(e spentLaunch) bool { return e.Manifest.Request.RunnerName == name })
}

// rearm moves the ended launch of r aside if it did not run r's job, and
// reports what it decided. An empty note means there is nothing to say.
func rearm(st *state, r *record) string {
	id := r.Receipt.JobID
	if r.Manifest == nil || r.Exit == nil || r.ActualJobID == id || st.Assignments[id].JobID != 0 {
		return ""
	}
	why := fmt.Sprintf("its runner ran job %d", r.ActualJobID)
	if r.ActualJobID == 0 {
		// Only a runner that timed out unassigned; other failures stay spent. A
		// runner kept as busy, or not known to be idle, ends at maximum runtime.
		if r.Drain != "assignment-timeout" && r.Drain != "runtime-timeout" {
			return ""
		}
		why = "no assignment was learned for its runner"
		unlearned := 0
		for _, e := range r.Earlier {
			if e.ActualJobID == 0 {
				unlearned++
			}
		}
		if unlearned >= maxUnlearned {
			return fmt.Sprintf("job not made eligible again: job=%d reason=%s %d times; it needs the fallback or a manual re-run", id, why, unlearned+1)
		}
	}
	if len(r.Earlier) >= maxEarlier {
		return fmt.Sprintf("job not made eligible again: job=%d reason=it has had %d launches; it needs the fallback or a manual re-run", id, len(r.Earlier)+1)
	}
	r.Earlier = append(slices.Clone(r.Earlier), spentLaunch{r.Key, *r.Manifest, r.RunnerID, r.ActualJobID, r.StartedAt, r.Drain, *r.Exit})
	r.State = "admitted"
	note := fmt.Sprintf("job eligible again: job=%d reason=%s", id, why)
	if !demandQueued(*r) {
		r.State = "revoked"
		note = fmt.Sprintf("job not made eligible again: job=%d reason=it is no longer queued", id)
	}
	r.LeaseID, r.RequestID, r.Key, r.Manifest, r.BoundAtUnix = "", "", Key{}, nil, 0
	r.RunnerID, r.ActualJobID, r.Drain, r.Exit = 0, 0, "", nil
	r.StartedAt, r.ScopeAt = time.Time{}, time.Time{}
	return note
}

// validEarlier checks a record's earlier launches and claims their IDs.
func validEarlier(st *state, id int64, r record, leases, requests map[string]bool) bool {
	if len(r.Earlier) > maxEarlier {
		return false
	}
	for _, e := range r.Earlier {
		a := st.Assignments[e.ActualJobID]
		if !validKey(e.Key) || e.Key.Epoch > st.Epoch || !identifier.MatchString(e.Key.LeaseID) || !identifier.MatchString(e.Key.RequestID) ||
			leases[e.Key.LeaseID] || requests[e.Key.RequestID] ||
			!validLaunchManifest(r.Receipt, e.Manifest) || e.RunnerID < 0 ||
			!e.StartedAt.IsZero() && (!timestamp(e.StartedAt) || e.RunnerID <= 0) ||
			e.Drain == "" || !validDrain(e.Drain) ||
			!validExit(e.Exit, e.Exit.Owner, e.Key) || e.Exit.Owner.StoreID != e.Key.StoreID ||
			e.Exit.Owner.Epoch < e.Key.Epoch || e.Exit.Owner.Epoch > st.Epoch ||
			e.ActualJobID < 0 || e.ActualJobID == id ||
			e.ActualJobID != 0 && (a.LaunchJobID != id || a.Key != e.Key) {
			return false
		}
		leases[e.Key.LeaseID], requests[e.Key.RequestID] = true, true
	}
	return true
}
