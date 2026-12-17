package protocol

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	proof "gharp.local/admissionproof"
)

type gatewayDelivery struct {
	Digest, Status, Kind string
	Semantic             string
	Epoch                uint64
	JobID                int64
}
type gatewayState struct {
	ConfigDigest string
	Revision     uint64
	Policy       *RepoPolicy
	Deliveries   map[string]gatewayDelivery
	Ingress      map[string]string
	Revocations  map[string]uint64
	// RevokedAt is the time a review must be later than to lift each revocation.
	RevokedAt map[string]time.Time `json:",omitempty"`
}

func validGatewayState(g *gatewayState) bool {
	if g == nil {
		return true
	}
	if !digest.MatchString(g.ConfigDigest) || g.Deliveries == nil || g.Ingress == nil || g.Revocations == nil {
		return false
	}
	if g.Policy != nil && (g.Policy.Version != g.Revision || !validPolicy(*g.Policy)) {
		return false
	}
	for id, hash := range g.Ingress {
		if len(id) == 0 || len(id) > 128 || !digest.MatchString(hash) {
			return false
		}
	}
	for key, rev := range g.Revocations {
		install, repo, ok := strings.Cut(key, "/")
		i, e1 := strconv.ParseInt(install, 10, 64)
		r, e2 := strconv.ParseInt(repo, 10, 64)
		if !ok || e1 != nil || e2 != nil || i <= 0 || r < 0 || rev > g.Revision || key != scopeKey(i, r) {
			return false
		}
	}
	for id, d := range g.Deliveries {
		if len(id) == 0 || len(id) > 128 || g.Ingress[id] != d.Digest || !digest.MatchString(d.Digest) || !digest.MatchString(d.Semantic) || d.Kind == "" || d.Epoch == 0 || d.JobID < 0 || (d.Status != "observed" && d.Status != "pending" && d.Status != "retry" && d.Status != "done") {
			return false
		}
	}
	return true
}
func pilotOrg(name string) bool {
	owner, _, _ := strings.Cut(name, "/")
	switch strings.ToLower(owner) {
	case "haichi-co", "attention-spa", "dhdarchive":
		return true
	}
	return false
}

func scopeKey(installation, repo int64) string {
	return strconv.FormatInt(installation, 10) + "/" + strconv.FormatInt(repo, 10)
}

func validPolicy(p RepoPolicy) bool {
	if p.Version == 0 || p.ExpiresAt.IsZero() {
		return false
	}
	names := map[string]bool{}
	repos := map[int64]bool{}
	for _, entry := range p.Entries {
		id := entry.Identity
		r := Receipt{JobID: 1, AppID: 1, Identity: id, PolicyRevision: 1, AdmissionDigest: strings.Repeat("a", 64), LabelsDigest: strings.Repeat("b", 64), Image: "fixture@sha256:" + strings.Repeat("c", 64)}
		if !pilotOrg(id.FullName) || !digest.MatchString(entry.Digest) || entry.ExpiresAt.IsZero() || !validReceipt(r) || names[id.FullName] || repos[id.RepoID] {
			return false
		}
		names[id.FullName] = true
		repos[id.RepoID] = true
	}
	return true
}

type DurableGateway struct {
	store                *Store
	owner                Owner
	cfg                  proof.Config
	labels, configDigest string
	authority            RepoAuthority
	timing               Timing
	wake                 *workerSignal
	now                  func() time.Time
}

type denyAdmission struct{}

func (denyAdmission) Check(context.Context, Receipt) error { return ErrQuarantined }

// RecoverGateway assembles a successor without admitting against a stale owner.
// Recover performs only fence/cleanup operations with admission denied; attach
// the restored policy and expose the launch-capable supervisor only afterward.
func RecoverGateway(ctx context.Context, s *Store, c proof.Config, a RepoAuthority, timing Timing, issuer Issuer, agent Agent, now func() time.Time, timeout time.Duration) (*DurableGateway, *Supervisor, Owner, error) {
	recovery, err := NewSupervisor(s, denyAdmission{}, issuer, agent, now, timeout)
	if err != nil {
		return nil, nil, Owner{}, err
	}
	owner, err := recovery.Recover(ctx)
	if err != nil {
		return nil, nil, owner, err
	}
	gate, err := NewDurableGateway(ctx, s, owner, c, a, timing, now)
	if err != nil {
		return nil, nil, owner, err
	}
	supervisor, err := NewSupervisor(s, gate, issuer, agent, now, timeout)
	if err != nil {
		return nil, nil, owner, err
	}
	return gate, supervisor, owner, nil
}

func NewDurableGateway(ctx context.Context, s *Store, o Owner, c proof.Config, a RepoAuthority, timing Timing, now func() time.Time) (*DurableGateway, error) {
	labels, err := LabelDigest(c.Labels)
	if s == nil || a == nil || now == nil || err != nil || c.AppID <= 0 || len(c.WebhookSecret) == 0 || !timing.valid(c.MaxSnapshotAge) || !image.MatchString(c.Image) || !strings.HasSuffix(c.Namespace, "-") {
		return nil, ErrStore
	}
	if _, err = LabelDigest([]string{c.Namespace}); err != nil || c.Namespace != strings.ToLower(c.Namespace) {
		return nil, ErrStore
	}
	pilot := strings.ToLower(c.PilotLabel)
	if pilot == "self-hosted" || pilot == "linux" || pilot == "trusted" || pilot == "" {
		return nil, ErrStore
	}
	found := false
	for _, l := range c.Labels {
		if strings.ToLower(l) == pilot {
			found = true
		}
	}
	if !found {
		return nil, ErrStore
	}
	pin, _ := json.Marshal(struct {
		AppID                           int64
		Namespace, Image, Labels, Pilot string
		MaxAge                          time.Duration
		Timing                          Timing
		Registration                    string
	}{c.AppID, c.Namespace, c.Image, labels, pilot, c.MaxSnapshotAge, timing, "v2-repository-ephemeral"})
	sum := sha256.Sum256(pin)
	configDigest := hex.EncodeToString(sum[:])
	err = s.change(ctx, &o, func(st *state) error {
		if st.Gateway == nil {
			st.Gateway = &gatewayState{ConfigDigest: configDigest, Deliveries: map[string]gatewayDelivery{}, Ingress: map[string]string{}, Revocations: map[string]uint64{}}
		}
		if st.Gateway.ConfigDigest != configDigest {
			return ErrStore
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.WebhookSecret = slices.Clone(c.WebhookSecret)
	c.Labels = slices.Clone(c.Labels)
	return &DurableGateway{s, o, c, labels, configDigest, a, timing, &workerSignal{ch: make(chan struct{})}, now}, nil
}

// Broadcast so an exiting worker cannot consume its successor's wakeup.
type workerSignal struct {
	mu sync.Mutex
	ch chan struct{}
}

func (g *DurableGateway) subscribe() <-chan struct{} {
	g.wake.mu.Lock()
	defer g.wake.mu.Unlock()
	return g.wake.ch
}
func (g *DurableGateway) notify() {
	g.wake.mu.Lock()
	defer g.wake.mu.Unlock()
	close(g.wake.ch)
	g.wake.ch = make(chan struct{})
}

func revokeRecord(st *state, id int64, at time.Time, reason string) {
	if st.Held != nil && st.Held.Receipt.JobID == id {
		requestDrain(st, reason)
	}
	markDemand(st, id, "revoked", at)
}

func (g *DurableGateway) ReplacePolicy(ctx context.Context, p RepoPolicy) error {
	defer g.notify()
	denied := false
	err := g.store.change(ctx, &g.owner, func(st *state) error {
		gate := st.Gateway
		if gate == nil || gate.ConfigDigest != g.configDigest {
			return ErrStore
		}
		old := gate.Policy
		valid := validPolicy(p) && p.Version > gate.Revision && p.ExpiresAt.After(g.now())
		if p.Version > gate.Revision {
			gate.Revision = p.Version
		}
		if valid {
			p.ExpiresAt = p.ExpiresAt.UTC()
			p.Entries = slices.Clone(p.Entries)
			for i := range p.Entries {
				p.Entries[i].ExpiresAt = p.Entries[i].ExpiresAt.UTC()
				p.Entries[i].ReviewedAt = p.Entries[i].ReviewedAt.UTC()
			}
			gate.Policy = &p
		} else {
			gate.Policy = nil
			denied = true
		}
		for id, r := range st.Receipts {
			entry, ok := g.trust(st, r.Receipt.Identity)
			if !ok || old != nil && !slices.ContainsFunc(old.Entries, func(v RepoTrust) bool {
				return v.Identity == entry.Identity && v.Digest == entry.Digest
			}) {
				revokeRecord(st, id, g.now(), "scope")
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if denied {
		return ErrQuarantined
	}
	return nil
}

// Installed reports whether exactly this policy, at this version, is the one
// stored. A service that restarts uses it to avoid replacing a policy with
// itself, which ReplacePolicy rejects as poison. It changes nothing.
func (g *DurableGateway) Installed(ctx context.Context, p RepoPolicy) (bool, error) {
	found := false
	err := g.store.change(ctx, &g.owner, func(st *state) error {
		gate := st.Gateway
		if gate == nil || gate.ConfigDigest != g.configDigest {
			return ErrStore
		}
		old := gate.Policy
		found = old != nil && old.Version == p.Version && gate.Revision == p.Version && old.ExpiresAt.Equal(p.ExpiresAt) &&
			slices.EqualFunc(old.Entries, p.Entries, func(a, b RepoTrust) bool {
				return a.Identity == b.Identity && a.Digest == b.Digest && a.ExpiresAt.Equal(b.ExpiresAt) && a.ReviewedAt.Equal(b.ReviewedAt)
			})
		return nil
	})
	return found, err
}

func (g *DurableGateway) trust(st *state, id proof.Identity) (RepoTrust, bool) {
	p := st.Gateway
	if p == nil || p.ConfigDigest != g.configDigest || p.Policy == nil || !g.now().Before(p.Policy.ExpiresAt) {
		return RepoTrust{}, false
	}
	for _, entry := range p.Policy.Entries {
		if entry.Identity == id && g.now().Before(entry.ExpiresAt) && reviewedSinceRevocation(p, entry) {
			return entry, true
		}
	}
	return RepoTrust{}, false
}

// reviewedSinceRevocation reports whether the entry's review is later than
// every revocation that covers it. A revocation never lapses with a newer
// policy version, and one with no recorded time never lapses.
func reviewedSinceRevocation(g *gatewayState, entry RepoTrust) bool {
	id := entry.Identity
	for _, key := range []string{scopeKey(id.InstallationID, 0), scopeKey(id.InstallationID, id.RepoID)} {
		if _, revoked := g.Revocations[key]; !revoked {
			continue
		}
		if at, ok := g.RevokedAt[key]; !ok || !entry.ReviewedAt.After(at) {
			return false
		}
	}
	return true
}

func (g *DurableGateway) policyAllows(st *state, id proof.Identity) bool {
	_, ok := g.trust(st, id)
	return ok
}

type demandObservation struct {
	scope ScopeSnapshot
	job   JobObservation
}

func (g *DurableGateway) observeDemand(ctx context.Context, id proof.Identity, jobID int64) (demandObservation, error) {
	scope, err := g.scope(ctx, id)
	if err != nil {
		return demandObservation{}, err
	}
	job, err := g.job(ctx, id, jobID)
	if err != nil {
		return demandObservation{}, err
	}
	labels, err := LabelDigest(job.Labels)
	if err != nil || labels != g.labels || job.Status != "queued" || job.RunnerID != 0 || job.RunnerName != "" {
		return demandObservation{scope, job}, ErrQuarantined
	}
	return demandObservation{scope, job}, nil
}

func (g *DurableGateway) checkDemandState(st *state, r Receipt) error {
	v, ok := st.Receipts[r.JobID]
	if !ok || v.Receipt != r || !demandQueued(v) || (v.State != "admitted" && v.State != "spent") ||
		st.Assignments[r.JobID].JobID != 0 || !g.policyAllows(st, r.Identity) || r.PolicyRevision != st.Gateway.Revision {
		return ErrQuarantined
	}
	if v.State == "spent" && (st.Held == nil || st.Held.Receipt != r || st.Held.Phase == Quarantined || !v.StartedAt.IsZero()) {
		return ErrQuarantined
	}
	for _, d := range st.Gateway.Deliveries {
		if d.JobID == r.JobID && d.Digest == r.AdmissionDigest && d.Kind == "queued" {
			return nil
		}
	}
	return ErrQuarantined
}

func (g *DurableGateway) demandPermit(ctx context.Context, r Receipt) (func(*state) error, error) {
	if err := g.store.change(ctx, &g.owner, func(st *state) error { return g.checkDemandState(st, r) }); err != nil {
		return nil, err
	}
	observation, err := g.observeDemand(ctx, r.Identity, r.JobID)
	if err != nil {
		job := observation.job
		if job.Status == "completed" || job.Status == "in_progress" && job.RunnerID > 0 {
			markCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), g.timing.OperationTimeout)
			defer cancel()
			_ = g.store.change(markCtx, &g.owner, func(st *state) error {
				if st.Receipts[r.JobID].Receipt == r && g.fresh(job.ObservedAt) && g.checkScope(st, r, observation.scope) == nil {
					phase := "assigned-elsewhere"
					if job.Status == "completed" {
						phase = "completed"
					}
					markDemand(st, r.JobID, phase, job.ObservedAt)
				}
				return nil
			})
		}
		return nil, err
	}
	return func(st *state) error {
		if err := g.checkDemandState(st, r); err != nil {
			return err
		}
		if !g.fresh(observation.job.ObservedAt) {
			return ErrStore
		}
		if err := g.checkScope(st, r, observation.scope); err != nil {
			return err
		}
		// Record scope only when it remains relevant to the committed launch.
		v := st.Receipts[r.JobID]
		if observation.scope.ObservedAt.Before(v.ScopeAt) || observation.job.ObservedAt.Before(v.LifecycleAt) {
			return ErrStore
		}
		if v.Manifest != nil {
			v.ScopeAt = observation.scope.ObservedAt.UTC()
			st.Receipts[r.JobID] = v
		}
		return nil
	}, nil
}

func (g *DurableGateway) Check(ctx context.Context, r Receipt) error {
	return g.CheckDemand(ctx, r)
}

func (g *DurableGateway) CheckDemand(ctx context.Context, r Receipt) error {
	check, err := g.demandPermit(ctx, r)
	if err == nil {
		err = g.store.change(ctx, &g.owner, check)
	}
	if err != nil {
		// A pre-start observation cannot revoke a lease that has since started.
		write, cancel := context.WithTimeout(context.WithoutCancel(ctx), g.timing.OperationTimeout)
		defer cancel()
		if writeErr := g.store.change(write, &g.owner, func(st *state) error {
			if l := st.Held; l != nil && l.Receipt == r && l.Key.Epoch == g.owner.Epoch && st.Receipts[r.JobID].StartedAt.IsZero() {
				reason := "scope"
				if err == ErrStore {
					reason = "authority"
				}
				requestDrain(st, reason)
			}
			return nil
		}); writeErr != nil {
			return writeErr
		}
		g.notify()
	}
	return err
}

// Only fields necessary for admission are decoded. Real webhook payloads contain
// additional fields; duplicate JSON keys are rejected before this extraction.
type gatewayEvent struct {
	Action     string `json:"action"`
	Repository struct {
		ID         int64  `json:"id"`
		FullName   string `json:"full_name"`
		Private    bool   `json:"private"`
		Visibility string `json:"visibility"`
		Owner      struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"owner"`
	} `json:"repository"`
	Installation struct {
		ID int64 `json:"id"`
	} `json:"installation"`
	Job struct {
		ID         int64    `json:"id"`
		RunnerID   int64    `json:"runner_id"`
		RunID      int64    `json:"run_id"`
		RunAttempt int64    `json:"run_attempt"`
		RunnerName string   `json:"runner_name"`
		Conclusion string   `json:"conclusion"`
		Labels     []string `json:"labels"`
	} `json:"workflow_job"`
	Removed []struct {
		ID int64 `json:"id"`
	} `json:"repositories_removed"`
}

func (e gatewayEvent) identity() proof.Identity {
	return proof.Identity{OrgID: e.Repository.Owner.ID, RepoID: e.Repository.ID, InstallationID: e.Installation.ID, FullName: e.Repository.FullName}
}

func deliveryStatus(gate *gatewayState, id, hash, semantic string) int {
	if recorded, ok := gate.Ingress[id]; ok && recorded != hash {
		return http.StatusConflict
	}
	for _, d := range gate.Deliveries {
		if d.Semantic == semantic {
			switch d.Status {
			case "pending":
				return http.StatusServiceUnavailable
			case "done", "observed":
				return http.StatusOK
			}
		}
	}
	return 0
}

func (g *DurableGateway) prepare(ctx context.Context, kind string, e gatewayEvent, delivery, hash, semantic string) (bool, int) {
	var revision uint64
	status := 0
	queued := kind == "workflow_job" && e.Action == "queued"
	err := g.store.change(ctx, &g.owner, func(st *state) error {
		gate := st.Gateway
		if gate == nil || gate.ConfigDigest != g.configDigest {
			return ErrStore
		}
		revision = gate.Revision
		status = deliveryStatus(gate, delivery, hash, semantic)
		if status != http.StatusConflict {
			gate.Ingress[delivery] = hash
		}
		if status == 0 && queued {
			r := st.Receipts[e.Job.ID]
			if !g.policyAllows(st, e.identity()) || st.Assignments[e.Job.ID].JobID != 0 ||
				(r.State != "" && r.State != "admitted") {
				status = http.StatusOK
			}
		}
		return nil
	})
	if err != nil {
		return false, http.StatusServiceUnavailable
	}
	if status != 0 {
		return false, status
	}

	var observation demandObservation
	if queued {
		labels, labelErr := LabelDigest(e.Job.Labels)
		if labelErr != nil || labels != g.labels || !e.validScope() || e.Job.ID <= 0 || e.Job.RunnerID != 0 {
			return false, http.StatusOK
		}
		observation, err = g.observeDemand(ctx, e.identity(), e.Job.ID)
		if err != nil {
			if err == ErrStore {
				return false, http.StatusServiceUnavailable
			}
			return false, http.StatusOK
		}
	}

	// Finish durable transitions even if the request disconnects. The worker
	// reads committed drain intents independently of delivery acknowledgements.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), g.timing.OperationTimeout)
	defer cancel()
	if kind == "workflow_job" && (e.Action == "completed" || e.Action == "in_progress") {
		if status = g.lifecycle(ctx, e); status != 0 {
			g.notify()
			return false, status
		}
	}
	forward := false
	err = g.store.change(ctx, &g.owner, func(st *state) error {
		gate := st.Gateway
		status = deliveryStatus(gate, delivery, hash, semantic)
		if status != 0 {
			return nil
		}
		jobID, action := int64(0), kind
		switch kind {
		case "workflow_job":
			jobID, action = e.Job.ID, e.Action
			r, exists := st.Receipts[jobID]
			switch action {
			case "queued":
				receipt := Receipt{jobID, g.cfg.AppID, e.identity(), gate.Revision, hash, g.labels, g.cfg.Image}
				if gate.Revision != revision || !validReceipt(receipt) || st.Assignments[jobID].JobID != 0 ||
					(exists && (r.Receipt != receipt || r.State != "admitted" || !demandQueued(r))) {
					return nil
				}
				if !g.fresh(observation.job.ObservedAt) {
					return ErrStore
				}
				if err := g.checkScope(st, receipt, observation.scope); err != nil {
					if err == ErrStore {
						return err
					}
					return nil
				}
				for _, d := range gate.Deliveries {
					if d.JobID == jobID && d.Kind == "queued" && d.Status != "retry" {
						if d.Status == "pending" {
							status = http.StatusServiceUnavailable
						}
						return nil
					}
				}
				if !exists {
					st.Receipts[jobID] = record{Receipt: receipt, State: "admitted", Lifecycle: "queued", LifecycleAt: observation.job.ObservedAt.UTC()}
				}
			case "completed", "in_progress":
				actual := st.Assignments[jobID]
				if actual.JobID != 0 && (actual.RunnerID != e.Job.RunnerID || actual.Identity != e.identity() ||
					action == "completed" && actual.Phase != "completed" || action == "in_progress" && actual.Phase == "completed") {
					return nil
				}
				if l := st.Held; l != nil && e.Job.RunnerID > 0 && l.RunnerID == e.Job.RunnerID &&
					(actual.Key != l.Key || (action == "completed" && actual.Phase != "completed")) {
					return nil
				}
				if !exists {
					// A verified alternate without a queue has no upstream row.
					// Deduplicate its observation without inventing a receipt.
					if actual.JobID != 0 {
						gate.Deliveries[delivery] = gatewayDelivery{Digest: hash, Semantic: semantic, Status: "observed", Kind: action, Epoch: g.owner.Epoch, JobID: jobID}
					}
					return nil
				}
				if r.Receipt.Identity != e.identity() || action == "in_progress" && r.Lifecycle == "completed" || !hasQueue(gate, jobID, true) {
					return nil
				}
			default:
				return nil
			}
		case "installation", "installation_repositories":
			if !g.revokeInstallation(st, kind, e) {
				return nil
			}
		default:
			return nil
		}

		// Commit intent before forwarding any signed bytes.
		gate.Deliveries[delivery] = gatewayDelivery{
			Digest: hash, Semantic: semantic, Status: "pending", Kind: action, Epoch: g.owner.Epoch, JobID: jobID,
		}
		forward = true
		return nil
	})
	if err != nil {
		return false, http.StatusServiceUnavailable
	}
	if status == 0 {
		status = http.StatusOK
	}
	if !queued {
		g.notify()
	}
	return forward, status
}

func (e gatewayEvent) validScope() bool {
	return e.Repository.Private && e.Repository.Visibility == "private" && e.Repository.Owner.Type == "Organization"
}

func hasQueue(g *gatewayState, id int64, successful bool) bool {
	for _, d := range g.Deliveries {
		if d.JobID == id && d.Kind == "queued" && (!successful || d.Status == "done") {
			return true
		}
	}
	return false
}

func (g *DurableGateway) revokeInstallation(st *state, kind string, e gatewayEvent) bool {
	removal := kind == "installation" && (e.Action == "deleted" || e.Action == "suspend") ||
		kind == "installation_repositories" && len(e.Removed) > 0
	if !removal || e.Installation.ID <= 0 {
		return false
	}
	gate := st.Gateway
	if gate.RevokedAt == nil {
		gate.RevokedAt = map[string]time.Time{}
	}
	revoke := func(repo int64) {
		key := scopeKey(e.Installation.ID, repo)
		// No review already installed may lift this, even one dated in the
		// future or one that a clock set back makes look later.
		cutoff := g.now().UTC()
		if previous := gate.RevokedAt[key]; previous.After(cutoff) {
			cutoff = previous
		}
		if gate.Policy != nil {
			for _, entry := range gate.Policy.Entries {
				id := entry.Identity
				covered := id.InstallationID == e.Installation.ID && (repo == 0 || id.RepoID == repo)
				if covered && entry.ReviewedAt.After(cutoff) {
					cutoff = entry.ReviewedAt
				}
			}
		}
		gate.Revocations[key], gate.RevokedAt[key] = gate.Revision, cutoff
	}
	if kind == "installation" {
		revoke(0)
	} else {
		for _, repo := range e.Removed {
			if repo.ID > 0 {
				revoke(repo.ID)
			}
		}
	}
	known := false
	for id, r := range st.Receipts {
		if r.Receipt.Identity.InstallationID != e.Installation.ID {
			continue
		}
		if kind == "installation" || slices.ContainsFunc(e.Removed, func(repo struct {
			ID int64 `json:"id"`
		}) bool {
			return repo.ID == r.Receipt.Identity.RepoID
		}) {
			known = true
			revokeRecord(st, id, g.now(), "scope")
		}
	}
	return known
}

// lifecycle records signed demand facts and permits an exact known completion
// to drain during an outage. All new assignments require a separate API read.
func (g *DurableGateway) lifecycle(ctx context.Context, e gatewayEvent) int {
	var key Key
	status := 0
	err := g.store.change(ctx, &g.owner, func(st *state) error {
		l := st.Held
		owned := l != nil && e.Job.RunnerID > 0 && e.Job.RunnerID == l.RunnerID
		if owned && (l.Receipt.Identity != e.identity() || !e.validScope() ||
			e.Job.RunnerName != "" && (l.Manifest == nil || e.Job.RunnerName != l.Manifest.Request.RunnerName)) {
			requestDrain(st, "conflict")
			status = http.StatusOK
			return nil
		}
		if !e.validScope() || e.Job.ID <= 0 || e.Job.RunID < 0 || e.Job.RunAttempt < 0 || e.Job.RunnerID < 0 || len(e.Job.RunnerName) > 255 {
			status = http.StatusOK
			return nil
		}
		a := st.Assignments[e.Job.ID]
		if a.JobID != 0 && (a.Identity != e.identity() || a.RunnerID != e.Job.RunnerID ||
			a.RunID > 0 && e.Job.RunID != 0 && a.RunID != e.Job.RunID ||
			a.RunAttempt > 0 && e.Job.RunAttempt != 0 && a.RunAttempt != e.Job.RunAttempt) {
			if l != nil && a.Key == l.Key && (owned || a.Identity == e.identity() && e.Job.RunnerID > 0) {
				requestDrain(st, "conflict")
			}
			status = http.StatusOK
			return nil
		}
		r, known := st.Receipts[e.Job.ID]
		if known && r.Receipt.Identity == e.identity() {
			switch {
			case e.Action == "completed" && (!owned || a.JobID > 0 || l.Receipt.JobID == e.Job.ID):
				markDemand(st, e.Job.ID, "completed", g.now())
			case e.Job.RunnerID > 0 && !owned:
				markDemand(st, e.Job.ID, "assigned-elsewhere", g.now())
			}
		}
		if l == nil || l.Key.Epoch != g.owner.Epoch {
			return nil
		}

		if !owned {
			return nil
		}
		launch := st.Receipts[l.Receipt.JobID]
		if launch.ActualJobID != 0 && launch.ActualJobID != e.Job.ID {
			requestDrain(st, "conflict")
			status = http.StatusOK
			return nil
		}
		if a.Key == l.Key && a.JobID != 0 && e.Action == "completed" {
			if a.Phase != "completed" {
				a.Phase, a.Conclusion, a.Source = "completed", conclusion(e.Job.Conclusion), "signed-completion"
				a.Revision++
				st.Assignments[a.JobID] = a
			}
			requestDrain(st, "completed")
			return nil
		}
		if l.Phase == Running || l.Phase == StartRequested {
			key = l.Key
		} else {
			status = http.StatusOK
		}
		return nil
	})
	if err != nil {
		return http.StatusServiceUnavailable
	}
	if status != 0 || key == (Key{}) {
		return status
	}
	err = g.reconcile(ctx, g.owner, key, e.Job.ID, e)
	switch err {
	case nil:
		return 0
	case ErrQuarantined:
		return http.StatusOK
	default:
		return http.StatusServiceUnavailable
	}
}

func (g *DurableGateway) finish(ctx context.Context, id, hash string, success bool) error {
	return g.store.change(ctx, &g.owner, func(st *state) error {
		d, ok := st.Gateway.Deliveries[id]
		if !ok || d.Digest != hash || d.Epoch != g.owner.Epoch || d.Status != "pending" {
			return ErrQuarantined
		}
		d.Status = "retry"
		if success {
			d.Status = "done"
		}
		st.Gateway.Deliveries[id] = d
		return nil
	})
}
func (g *DurableGateway) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if next == nil || r.Method != "POST" || r.URL.Path != "/github/webhook" || r.URL.RawPath != "" || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		if enc := r.Header.Get("Content-Encoding"); len(r.Header.Values("Content-Encoding")) > 1 || enc != "" && enc != "identity" {
			http.Error(w, "encoding", 400)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, proof.MaxBodyBytes))
		_ = r.Body.Close()
		if err != nil {
			http.Error(w, "body", 413)
			return
		}
		if len(r.Header.Values("X-Hub-Signature-256")) != 1 || !hmac.Equal([]byte(r.Header.Get("X-Hub-Signature-256")), []byte(proof.Sign(g.cfg.WebhookSecret, body))) {
			http.Error(w, "signature", 401)
			return
		}
		delivery, kind := r.Header.Get("X-GitHub-Delivery"), r.Header.Get("X-GitHub-Event")
		if len(r.Header.Values("X-GitHub-Delivery")) != 1 || len(r.Header.Values("X-GitHub-Event")) != 1 || len(delivery) == 0 || len(delivery) > 128 {
			http.Error(w, "headers", 400)
			return
		}
		var e gatewayEvent
		if uniqueJSON(json.NewDecoder(bytes.NewReader(body))) != nil || json.Unmarshal(body, &e) != nil {
			http.Error(w, "json", 400)
			return
		}
		sum := sha256.Sum256(append([]byte(kind+"\x00"), body...))
		hash := hex.EncodeToString(sum[:])
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.UseNumber()
		var value any
		if decoder.Decode(&value) != nil {
			http.Error(w, "json", 400)
			return
		}
		canonical, err := json.Marshal(value)
		if err != nil {
			http.Error(w, "json", 400)
			return
		}
		semantic := sha256.Sum256(append([]byte(kind+"\x00"), canonical...))
		forward, status := g.prepare(r.Context(), kind, e, delivery, hash, hex.EncodeToString(semantic[:]))
		if !forward {
			w.WriteHeader(status)
			return
		}
		clone := r.Clone(r.Context())
		clone.Body = io.NopCloser(bytes.NewReader(body))
		clone.ContentLength = int64(len(body))
		recorder := httptest.NewRecorder()
		next.ServeHTTP(recorder, clone)
		if g.finish(r.Context(), delivery, hash, recorder.Code >= 200 && recorder.Code < 300) != nil {
			http.Error(w, "journal", 503)
			return
		}
		for k, values := range recorder.Header() {
			for _, v := range values {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(recorder.Code)
		_, _ = w.Write(recorder.Body.Bytes())
	})
}
