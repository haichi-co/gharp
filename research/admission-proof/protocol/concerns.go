package protocol

import (
	"slices"
	"strings"
	"sync"
	"time"
)

// runsOn reports whether an event's job ran on the lease's runner. Runner IDs
// are numbered per repository, so the number means nothing unless the
// installation and repository are the lease's own.
func runsOn(l Lease, e gatewayEvent) bool {
	return e.Job.RunnerID > 0 && e.Job.RunnerID == l.RunnerID && l.Receipt.Identity.SameRepository(e.identity())
}

// concerns reports whether a delivery may touch the journal: it names something
// the allowlist covers, or something the journal already holds.
func (g *DurableGateway) concerns(st *state, kind string, e gatewayEvent) bool {
	switch kind {
	case "workflow_job":
		id := e.identity()
		return g.policyAllows(st, id) ||
			st.Held != nil && st.Held.Receipt.Identity.SameRepository(id) ||
			st.Receipts[e.Job.ID].Receipt.Identity.SameRepository(id) && id.RepoID > 0 ||
			st.Assignments[e.Job.ID].Identity.SameRepository(id) && id.RepoID > 0
	case "installation", "installation_repositories":
		install := e.Installation.ID
		if install <= 0 {
			return false
		}
		for _, r := range st.Receipts {
			if r.Receipt.Identity.InstallationID == install {
				return true
			}
		}
		// No receipt yet: a removal must still stop an admission in flight.
		p := st.Gateway.Policy
		if p == nil {
			return false
		}
		account := e.Installation.Account
		for _, o := range slices.Concat(p.Orgs, p.Users) {
			if strings.EqualFold(o.Name, account.Login) && (o.ID == 0 || o.ID == account.ID) {
				return true
			}
		}
		for _, r := range p.Repos {
			if owner, _, _ := strings.Cut(r.Name, "/"); strings.EqualFold(owner, account.Login) {
				return true
			}
		}
	}
	return false
}

// ignoredDeliveries counts what concerns turned away since the last log line.
type ignoredDeliveries struct {
	mu    sync.Mutex
	count int
	next  time.Time
}

func (g *DurableGateway) ignore() {
	g.ignored.mu.Lock()
	defer g.ignored.mu.Unlock()
	g.ignored.count++
	now := g.now()
	if g.Log == nil || now.Before(g.ignored.next) {
		return
	}
	g.Log("ignored %d deliveries for installations, owners or repositories outside the allowlist", g.ignored.count)
	g.ignored.count, g.ignored.next = 0, now.Add(time.Minute)
}
