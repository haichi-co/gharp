package fixture

import (
	"context"
	"strings"
	"testing"
	"time"

	proof "gharp.local/admissionproof"
	"gharp.local/admissionproof/protocol"
)

// RepositoryAuthority converts synthetic fixture inventory to typed v2
// observations. It never uses the request identity as evidence.
type RepositoryAuthority struct{ Fixture *Authority }

var RepositoryTiming = protocol.Timing{OperationTimeout: 5 * time.Second, PollInterval: 10 * time.Second,
	AssignmentWait: time.Minute, MaxRuntime: time.Hour}

func NewRepository(t testing.TB) *Harness {
	h := New(t)
	id := h.Policy.Entries[0]
	id.FullName = "haichi-co/repo"
	h.Policy.Entries = []proof.Identity{id}
	h.Config.MaxSnapshotAge = 30 * time.Second
	h.SetJob(1, id)
	return h
}

func RepositoryPolicy(p proof.Policy) protocol.RepoPolicy {
	out := protocol.RepoPolicy{Version: p.Version, ExpiresAt: p.ExpiresAt}
	for _, id := range p.Entries {
		out.Entries = append(out.Entries, protocol.RepoTrust{Identity: id, Digest: strings.Repeat("b", 64), ExpiresAt: p.ExpiresAt})
	}
	return out
}

func (a RepositoryAuthority) ObserveScope(ctx context.Context, id proof.Identity) (protocol.ScopeSnapshot, error) {
	v, err := a.Fixture.Observe(ctx, id.FullName, 0)
	return protocol.ScopeSnapshot{Identity: v.Identity, AppID: v.AppID, AccountID: v.AccountID,
		OwnerType: v.OwnerType, Visibility: v.Visibility, Selection: v.Selection, Selected: v.Selected,
		Suspended: v.Suspended, RepoRunnerAllowed: v.Private, TrustDigest: strings.Repeat("b", 64), ObservedAt: v.ObservedAt}, err
}

func (a RepositoryAuthority) ObserveJob(ctx context.Context, id proof.Identity, jobID int64) (protocol.JobObservation, error) {
	v, err := a.Fixture.Observe(ctx, id.FullName, jobID)
	return protocol.JobObservation{Identity: v.Identity, AppID: v.AppID, JobID: v.JobID, RunnerID: v.JobRunnerID,
		Status: v.JobStatus, Labels: v.Labels, ObservedAt: v.ObservedAt}, err
}

func (a RepositoryAuthority) FindAssignments(context.Context, proof.Identity, int64, time.Time) (protocol.AssignmentScan, error) {
	return protocol.AssignmentScan{}, nil
}
