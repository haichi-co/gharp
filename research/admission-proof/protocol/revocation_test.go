package protocol

import (
	"encoding/json"
	"testing"
	"time"

	proof "gharp.local/admissionproof"
)

func TestRevocationNeedsALaterReviewOfEachRepository(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	entry := func(repo int64, reviewed time.Time) RepoTrust {
		return RepoTrust{Identity: proof.Identity{InstallationID: 30, RepoID: repo}, ReviewedAt: reviewed}
	}
	installation := &gatewayState{Revocations: map[string]uint64{scopeKey(30, 0): 1}, RevokedAt: map[string]time.Time{scopeKey(30, 0): at}}
	// Reviewing one repository again says nothing about another, even one that
	// was left out of an earlier policy and then returned.
	if !reviewedSinceRevocation(installation, entry(20, at.Add(time.Minute))) {
		t.Fatal("later review refused")
	}
	for name, reviewed := range map[string]time.Time{"older": at.Add(-time.Minute), "same instant": at, "unset": {}} {
		if reviewedSinceRevocation(installation, entry(21, reviewed)) {
			t.Error(name, "review lifted revocation")
		}
	}
	untimed := &gatewayState{Revocations: map[string]uint64{scopeKey(30, 20): 1}}
	if reviewedSinceRevocation(untimed, entry(20, at.Add(time.Hour))) {
		t.Error("revocation without a time lapsed")
	}
}

func TestNoInstalledReviewLiftsALaterRevocation(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	future := RepoTrust{Identity: proof.Identity{InstallationID: 30, RepoID: 20}, ReviewedAt: at.Add(time.Hour)}
	now := at
	gateway := &DurableGateway{now: func() time.Time { return now }}
	for _, kind := range []string{"installation", "installation_repositories"} {
		st := &state{Gateway: &gatewayState{Revision: 1, Revocations: map[string]uint64{}, Policy: &RepoPolicy{Entries: []RepoTrust{future}}}}
		var e gatewayEvent
		if err := json.Unmarshal([]byte(`{"action":"deleted","installation":{"id":30},"repositories_removed":[{"id":20}]}`), &e); err != nil {
			t.Fatal(err)
		}
		now = at
		gateway.revokeInstallation(st, kind, e)
		now = at.Add(-time.Hour) // A clock set back must not lower the cutoff.
		gateway.revokeInstallation(st, kind, e)
		if reviewedSinceRevocation(st.Gateway, future) {
			t.Error(kind, "installed review lifted revocation")
		}
		later := future
		later.ReviewedAt = future.ReviewedAt.Add(time.Second)
		if !reviewedSinceRevocation(st.Gateway, later) {
			t.Error(kind, "new review refused")
		}
	}
}
