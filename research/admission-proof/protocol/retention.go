package protocol

import "time"

// historyRetention is how long a finished job and its deliveries are kept (#115).
// GitHub can redeliver a webhook for 3 days, queues a self-hosted job for at
// most 24 hours and runs it for at most 5 days. 7 days is beyond all of them, so
// a pruned job can no longer be queued, and a replay of one of its deliveries is
// refused by GitHub's own answer about the job.
const historyRetention = 7 * 24 * time.Hour

// pruneHistory drops the receipts, assignments and deliveries of jobs that have
// been over for longer than historyRetention. Jobs whose launches and
// assignments name each other are kept or dropped together. Kept in full: the
// held lease, every admitted job, every delivery that is pending or waiting for
// a retry, anything without a known time, and installation removals.
func pruneHistory(st *state, now time.Time) {
	cutoff := now.Add(-historyRetention)
	parent := map[int64]int64{}
	var group func(int64) int64
	group = func(id int64) int64 {
		if p, ok := parent[id]; ok && p != id {
			parent[id] = group(p)
			return parent[id]
		}
		return id
	}
	for id, a := range st.Assignments {
		if from, to := group(id), group(a.LaunchJobID); from != to {
			parent[from] = to
		}
	}
	keep := map[int64]bool{}
	if st.Held != nil {
		keep[group(st.Held.Receipt.JobID)] = true
	}
	for id, r := range st.Receipts {
		last := latest(r.LifecycleAt, r.ScopeAt, r.StartedAt)
		for _, e := range r.Earlier {
			last = latest(last, e.StartedAt)
		}
		if r.State == "admitted" || last.IsZero() || !last.Before(cutoff) {
			keep[group(id)] = true
		}
	}
	for id, a := range st.Assignments {
		if !a.Latest.Before(cutoff) {
			keep[group(id)] = true
		}
	}
	if st.Gateway != nil {
		gone := map[string]bool{}
		for _, d := range st.Gateway.Deliveries {
			if d.JobID != 0 && (d.Status == "pending" || d.Status == "retry") {
				keep[group(d.JobID)] = true
			}
		}
		for id, d := range st.Gateway.Deliveries {
			if d.JobID != 0 && !keep[group(d.JobID)] {
				delete(st.Gateway.Deliveries, id)
				gone[d.Digest] = true
			}
		}
		// Another ID that carried one of those bodies goes with it.
		if len(gone) > 0 {
			for _, d := range st.Gateway.Deliveries {
				delete(gone, d.Digest)
			}
			for id, hash := range st.Gateway.Ingress {
				if gone[hash] {
					delete(st.Gateway.Ingress, id)
				}
			}
		}
	}
	// group needs the links, so decide every record before deleting any.
	for id := range st.Assignments {
		if !keep[group(id)] {
			delete(st.Assignments, id)
		}
	}
	for id := range st.Receipts {
		if !keep[group(id)] {
			delete(st.Receipts, id)
		}
	}
}

func latest(times ...time.Time) (last time.Time) {
	for _, t := range times {
		if t.After(last) {
			last = t
		}
	}
	return last
}

// hasBody reports whether a delivery with these exact bytes is recorded. Only
// such IDs are remembered, so that each one ages out with its delivery.
func hasBody(g *gatewayState, hash string) bool {
	for _, d := range g.Deliveries {
		if d.Digest == hash {
			return true
		}
	}
	return false
}

// dropUnmatchedIngress removes the IDs that older brokers kept for bodies they
// recorded no delivery for. Nothing reads them but the check that one ID keeps
// one body.
func dropUnmatchedIngress(g *gatewayState) {
	recorded := map[string]bool{}
	for _, d := range g.Deliveries {
		recorded[d.Digest] = true
	}
	for id, hash := range g.Ingress {
		if !recorded[hash] {
			delete(g.Ingress, id)
		}
	}
}
