package protocol

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"time"

	proof "gharp.local/admissionproof"
)

type gatewayDelivery struct {
	Digest, Status string
	Epoch          uint64
	JobID          int64
}
type gatewayState struct {
	ConfigDigest string
	Revision     uint64
	Policy       *proof.Policy
	Deliveries   map[string]gatewayDelivery
}

func validGatewayState(g *gatewayState) bool {
	if g == nil {
		return true
	}
	if !digest.MatchString(g.ConfigDigest) || g.Deliveries == nil {
		return false
	}
	if g.Policy != nil && (g.Policy.Version != g.Revision || !validPolicy(*g.Policy)) {
		return false
	}
	for id, d := range g.Deliveries {
		if len(id) == 0 || len(id) > 128 || !digest.MatchString(d.Digest) || d.Epoch == 0 || d.JobID < 0 || (d.Status != "pending" && d.Status != "retry" && d.Status != "done") {
			return false
		}
	}
	return true
}
func validPolicy(p proof.Policy) bool {
	if p.Version == 0 || p.ExpiresAt.IsZero() {
		return false
	}
	names := map[string]bool{}
	repos := map[int64]bool{}
	for _, id := range p.Entries {
		r := Receipt{JobID: 1, AppID: 1, Identity: id, PolicyRevision: 1, AdmissionDigest: strings.Repeat("a", 64), LabelsDigest: strings.Repeat("b", 64), Image: "fixture@sha256:" + strings.Repeat("c", 64)}
		if !validReceipt(r) || names[id.FullName] || repos[id.RepoID] {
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
	authority            proof.Authority
	now                  func() time.Time
}

type denyAdmission struct{}

func (denyAdmission) Check(context.Context, Receipt) error { return ErrQuarantined }

// RecoverGateway assembles a successor without admitting against a stale owner.
// Recover performs only fence/cleanup operations with admission denied; attach
// the restored policy and expose the launch-capable supervisor only afterward.
func RecoverGateway(ctx context.Context, s *Store, c proof.Config, a proof.Authority, issuer Issuer, agent Agent, now func() time.Time, timeout time.Duration) (*DurableGateway, *Supervisor, Owner, error) {
	recovery, err := NewSupervisor(s, denyAdmission{}, issuer, agent, now, timeout)
	if err != nil {
		return nil, nil, Owner{}, err
	}
	owner, err := recovery.Recover(ctx)
	if err != nil {
		return nil, nil, owner, err
	}
	gate, err := NewDurableGateway(ctx, s, owner, c, a, now)
	if err != nil {
		return nil, nil, owner, err
	}
	supervisor, err := NewSupervisor(s, gate, issuer, agent, now, timeout)
	if err != nil {
		return nil, nil, owner, err
	}
	return gate, supervisor, owner, nil
}

func NewDurableGateway(ctx context.Context, s *Store, o Owner, c proof.Config, a proof.Authority, now func() time.Time) (*DurableGateway, error) {
	labels, err := LabelDigest(c.Labels)
	if s == nil || a == nil || now == nil || err != nil || c.AppID <= 0 || len(c.WebhookSecret) == 0 || c.MaxSnapshotAge <= 0 || !image.MatchString(c.Image) || !strings.HasSuffix(c.Namespace, "-") {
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
	}{c.AppID, c.Namespace, c.Image, labels, pilot, c.MaxSnapshotAge})
	sum := sha256.Sum256(pin)
	configDigest := hex.EncodeToString(sum[:])
	err = s.change(ctx, &o, func(st *state) error {
		if st.Gateway == nil {
			st.Gateway = &gatewayState{ConfigDigest: configDigest, Deliveries: map[string]gatewayDelivery{}}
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
	return &DurableGateway{s, o, c, labels, configDigest, a, now}, nil
}
func revokeRecord(st *state, id int64) {
	r := st.Receipts[id]
	if r.State != "terminal" {
		r.State = "revoked"
		st.Receipts[id] = r
	}
	if st.Held != nil && st.Held.Receipt.JobID == id {
		st.Held.Phase = Quarantined
	}
}
func (g *DurableGateway) ReplacePolicy(ctx context.Context, p proof.Policy) error {
	denied := false
	err := g.store.change(ctx, &g.owner, func(st *state) error {
		gate := st.Gateway
		if gate == nil || gate.ConfigDigest != g.configDigest {
			return ErrStore
		}
		valid := validPolicy(p) && p.Version > gate.Revision && p.ExpiresAt.After(g.now())
		if p.Version > gate.Revision {
			gate.Revision = p.Version
		}
		if valid {
			p.Entries = slices.Clone(p.Entries)
			gate.Policy = &p
		} else {
			gate.Policy = nil
			denied = true
		}
		for id, r := range st.Receipts {
			if !valid || !slices.Contains(p.Entries, r.Receipt.Identity) {
				revokeRecord(st, id)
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
func (g *DurableGateway) policyAllows(st *state, id proof.Identity) bool {
	p := st.Gateway
	if p == nil || p.ConfigDigest != g.configDigest || p.Policy == nil || !g.now().Before(p.Policy.ExpiresAt) {
		return false
	}
	return slices.Contains(p.Policy.Entries, id)
}
func (g *DurableGateway) observe(ctx context.Context, id proof.Identity, job int64, owned int64) error {
	snap, err := g.authority.Observe(ctx, id.FullName, job)
	if err != nil {
		return ErrStore
	}
	age := g.now().Sub(snap.ObservedAt)
	if age < 0 || age >= g.cfg.MaxSnapshotAge || snap.ObservedAt.IsZero() {
		return ErrStore
	}
	if snap.Identity != id || snap.AppID != g.cfg.AppID || snap.AccountID != id.OrgID || snap.OwnerType != "Organization" || !snap.Private || snap.Visibility != "private" || snap.Selection != "selected" || !snap.Selected || snap.Suspended {
		return ErrQuarantined
	}
	if job > 0 {
		labels, e := LabelDigest(snap.Labels)
		if e != nil || labels != g.labels || snap.JobID != job {
			return ErrQuarantined
		}
		allowed := snap.JobStatus == "queued" && snap.JobRunnerID == 0
		if owned > 0 && snap.JobRunnerID == owned && (snap.JobStatus == "queued" || snap.JobStatus == "in_progress") {
			allowed = true
		}
		if !allowed {
			return ErrQuarantined
		}
	}
	return nil
}

// Check implements Supervisor Authority. Check both before and after the API
// observation so concurrent policy/lifecycle changes cannot reuse its old read.
func (g *DurableGateway) Check(ctx context.Context, r Receipt) error {
	ownedRunner := int64(0)
	check := func(st *state) error {
		ownedRunner = 0
		v, ok := st.Receipts[r.JobID]
		if !ok || v.Receipt != r || v.State == "revoked" || v.State == "terminal" || r.AppID != g.cfg.AppID || r.LabelsDigest != g.labels || r.Image != g.cfg.Image || !g.policyAllows(st, r.Identity) || r.PolicyRevision > st.Gateway.Revision {
			return ErrQuarantined
		}
		if v.State == "spent" && (st.Held == nil || st.Held.Receipt != r) {
			return ErrQuarantined
		}
		if st.Held != nil && st.Held.Receipt.JobID == r.JobID {
			if st.Held.Phase == Quarantined {
				return ErrQuarantined
			}
			if st.Held.Phase == StartRequested || st.Held.Phase == Running {
				ownedRunner = st.Held.RunnerID
			}
		}
		for _, d := range st.Gateway.Deliveries {
			if d.JobID == r.JobID && d.Digest == r.AdmissionDigest {
				return nil
			}
		}
		return ErrQuarantined
	}
	if err := g.store.change(ctx, &g.owner, check); err != nil {
		return err
	}
	if err := g.observe(ctx, r.Identity, r.JobID, ownedRunner); err != nil {
		return err
	}
	return g.store.change(ctx, &g.owner, check)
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
		ID     int64    `json:"id"`
		Labels []string `json:"labels"`
	} `json:"workflow_job"`
	Removed []struct {
		ID int64 `json:"id"`
	} `json:"repositories_removed"`
}

func (e gatewayEvent) identity() proof.Identity {
	return proof.Identity{OrgID: e.Repository.Owner.ID, RepoID: e.Repository.ID, InstallationID: e.Installation.ID, FullName: e.Repository.FullName}
}

func (g *DurableGateway) prepare(ctx context.Context, kind string, e gatewayEvent, delivery, hash string) (bool, int) {
	status := http.StatusOK
	forward := false
	stop := false
	if err := g.store.change(ctx, &g.owner, func(st *state) error {
		gate := st.Gateway
		if gate == nil || gate.ConfigDigest != g.configDigest {
			return ErrStore
		}
		if d, ok := gate.Deliveries[delivery]; ok {
			if d.Digest != hash {
				status = 409
				stop = true
			} else if d.Status == "done" {
				stop = true
			} else if d.Status == "pending" {
				status = 503
				stop = true
			}
		}
		if kind == "workflow_job" && e.Action == "queued" && !g.policyAllows(st, e.identity()) {
			stop = true
		}
		return nil
	}); err != nil {
		return false, 503
	}
	if stop {
		return false, status
	}
	// Only queued admission requires live authority. Cleanup is based on signed,
	// known stable identities and must remain usable during an authority outage.
	if kind == "workflow_job" && e.Action == "queued" {
		labels, err := LabelDigest(e.Job.Labels)
		if err != nil || labels != g.labels || !e.Repository.Private || e.Repository.Visibility != "private" || e.Repository.Owner.Type != "Organization" {
			return false, status
		}
		if err = g.observe(ctx, e.identity(), e.Job.ID, 0); err != nil {
			if errors.Is(err, ErrStore) {
				status = 503
			}
			return false, status
		}
	}
	err := g.store.change(ctx, &g.owner, func(st *state) error {
		gate := st.Gateway
		if gate == nil || gate.ConfigDigest != g.configDigest {
			return ErrStore
		}
		if d, ok := gate.Deliveries[delivery]; ok {
			if d.Digest != hash {
				status = 409
				return nil
			}
			if d.Status == "done" {
				return nil
			}
			if d.Status == "pending" {
				status = 503
				return nil
			}
		}
		jobID := int64(0)
		known := false
		switch kind {
		case "workflow_job":
			id := e.identity()
			r, exists := st.Receipts[e.Job.ID]
			jobID = e.Job.ID
			switch e.Action {
			case "queued":
				receipt := Receipt{e.Job.ID, g.cfg.AppID, id, gate.Revision, hash, g.labels, g.cfg.Image}
				if !validReceipt(receipt) || !g.policyAllows(st, id) {
					return nil
				}
				if exists {
					if r.Receipt != receipt || r.State != "admitted" {
						return nil
					}
				} else {
					st.Receipts[e.Job.ID] = record{Receipt: receipt, State: "admitted"}
				}
				for _, d := range gate.Deliveries {
					if d.JobID == e.Job.ID {
						if d.Status == "done" {
							return nil
						}
						if d.Status == "pending" {
							status = 503
							return nil
						}
					}
				}
				known = true
			case "completed", "in_progress":
				if exists && r.Receipt.Identity == id {
					known = true
					if e.Action == "completed" {
						revokeRecord(st, e.Job.ID)
					}
				}
			}
		case "installation", "installation_repositories":
			removal := kind == "installation" && (e.Action == "deleted" || e.Action == "suspend") || kind == "installation_repositories" && len(e.Removed) > 0
			if removal && e.Installation.ID > 0 {
				for id, r := range st.Receipts {
					if r.Receipt.Identity.InstallationID != e.Installation.ID {
						continue
					}
					match := kind == "installation"
					for _, repo := range e.Removed {
						if repo.ID == r.Receipt.Identity.RepoID {
							match = true
						}
					}
					if match {
						known = true
						revokeRecord(st, id)
					}
				}
			}
		}
		if !known {
			return nil
		}
		gate.Deliveries[delivery] = gatewayDelivery{hash, "pending", g.owner.Epoch, jobID}
		forward = true
		return nil
	})
	if err != nil {
		return false, 503
	}
	return forward, status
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
		forward, status := g.prepare(r.Context(), kind, e, delivery, hash)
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
