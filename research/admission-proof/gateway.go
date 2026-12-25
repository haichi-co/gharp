package admissionproof

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
)

const MaxBodyBytes = 1 << 20

type eventRepo struct {
	ID         int64  `json:"id"`
	FullName   string `json:"full_name"`
	Private    bool   `json:"private"`
	Visibility string `json:"visibility"`
	Owner      struct {
		ID   int64  `json:"id"`
		Type string `json:"type"`
	} `json:"owner"`
}
type event struct {
	Action       string    `json:"action"`
	Repository   eventRepo `json:"repository"`
	Installation struct {
		ID      int64 `json:"id"`
		Account struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"account"`
	} `json:"installation"`
	WorkflowJob struct {
		ID     int64    `json:"id"`
		Labels []string `json:"labels"`
	} `json:"workflow_job"`
	Removed []eventRepo `json:"repositories_removed"`
}

func Sign(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// Gateway wraps a webhook handler in-process for research tests. It has no
// listener, reverse-proxy transport, GitHub credentials or deployment defaults.
func (c *Controller) Gateway(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/github/webhook" || r.URL.RawPath != "" || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		if encoding := r.Header.Get("Content-Encoding"); encoding != "" && encoding != "identity" {
			http.Error(w, "encoding", 400)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
		_ = r.Body.Close()
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				http.Error(w, "size", 413)
			} else {
				http.Error(w, "body", 400)
			}
			return
		}
		if len(r.Header.Values("X-Hub-Signature-256")) != 1 || !hmac.Equal([]byte(r.Header.Get("X-Hub-Signature-256")), []byte(Sign(c.cfg.WebhookSecret, body))) {
			http.Error(w, "signature", 401)
			return
		}
		if len(r.Header.Values("X-GitHub-Delivery")) != 1 || len(r.Header.Values("X-GitHub-Event")) != 1 {
			http.Error(w, "headers", 400)
			return
		}
		deliveryID := r.Header.Get("X-GitHub-Delivery")
		kind := r.Header.Get("X-GitHub-Event")
		if len(deliveryID) == 0 || len(deliveryID) > 128 {
			http.Error(w, "delivery", 400)
			return
		}
		var ev event
		if json.Unmarshal(body, &ev) != nil {
			http.Error(w, "json", 400)
			return
		}
		digestBytes := sha256.Sum256(append([]byte(kind+"\x00"), body...))
		digest := hex.EncodeToString(digestBytes[:])
		forward, status := c.prepare(r, kind, ev, deliveryID, digest)
		if !forward {
			w.WriteHeader(status)
			return
		}
		clone := r.Clone(r.Context())
		clone.Body = io.NopCloser(bytes.NewReader(body))
		clone.ContentLength = int64(len(body))
		recorder := httptest.NewRecorder()
		next.ServeHTTP(recorder, clone)
		c.finish(kind, ev, deliveryID, digest, recorder.Code >= 200 && recorder.Code < 300)
		for k, vs := range recorder.Header() {
			w.Header()[k] = vs
		}
		w.WriteHeader(recorder.Code)
		_, _ = w.Write(recorder.Body.Bytes())
	})
}

func (c *Controller) prepare(r *http.Request, kind string, ev event, deliveryID, digest string) (bool, int) {
	j := c.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	if d := j.deliveries[deliveryID]; d != nil {
		if d.Digest != digest {
			return false, 409
		}
		if d.Done {
			return false, 200
		}
	}
	var job *receipt
	switch kind {
	case "workflow_job":
		id := Identity{OrgID: ev.Repository.Owner.ID, RepoID: ev.Repository.ID, InstallationID: ev.Installation.ID, FullName: ev.Repository.FullName}
		if !validIdentity(id) || ev.WorkflowJob.ID <= 0 {
			return false, 400
		}
		job = j.receipts[ev.WorkflowJob.ID]
		switch ev.Action {
		case "queued":
			labels, err := canonicalLabels(ev.WorkflowJob.Labels)
			if err != nil || labels != c.labels || !ev.Repository.Private || ev.Repository.Visibility != "private" || ev.Repository.Owner.Type != "Organization" {
				return false, 200
			}
			if job != nil && (job.Digest != digest || job.Identity != id || job.Terminal || job.Revoked || job.Used) {
				return false, 200
			}
			if err = c.verifyLocked(r.Context(), id, ev.WorkflowJob.ID, labels); err != nil {
				if errors.Is(err, ErrUnavailable) {
					return false, 503
				}
				return false, 200
			}
			if job != nil && job.Forwarded {
				return false, 200
			}
			if job != nil && job.Forwarding {
				return false, 503
			}
			if job == nil {
				job = &receipt{Identity: id, JobID: ev.WorkflowJob.ID, Labels: labels, Digest: digest}
				j.receipts[job.JobID] = job
			}
			job.Forwarding = true
		case "completed", "in_progress":
			if job == nil || job.Identity != id {
				return false, 200
			}
			if ev.Action == "completed" {
				job.Terminal = true
			}
		default:
			return false, 200
		}
	case "installation", "installation_repositories":
		if ev.Installation.ID <= 0 {
			return false, 400
		}
		known := false
		for _, ticket := range j.receipts {
			if ticket.InstallationID == ev.Installation.ID {
				known = true
			}
		}
		var configured *Identity
		if j.policy != nil {
			for _, id := range j.policy.Entries {
				if id.InstallationID == ev.Installation.ID {
					copy := id
					configured = &copy
					known = true
					break
				}
			}
		}
		if !known {
			return false, 200
		}
		removal := kind == "installation" && (ev.Action == "deleted" || ev.Action == "suspend") || kind == "installation_repositories" && len(ev.Removed) > 0
		if removal {
			for _, ticket := range j.receipts {
				if ticket.InstallationID != ev.Installation.ID {
					continue
				}
				if kind == "installation" {
					ticket.Revoked = true
					ticket.Terminal = true
				} else {
					for _, repo := range ev.Removed {
						if repo.ID == ticket.RepoID {
							ticket.Revoked = true
							ticket.Terminal = true
						}
					}
				}
			}
		} else {
			if !(kind == "installation" && (ev.Action == "created" || ev.Action == "unsuspend") || kind == "installation_repositories" && ev.Action == "added") || configured == nil {
				return false, 200
			}
			if ev.Installation.Account.ID != 0 && (ev.Installation.Account.ID != configured.OrgID || ev.Installation.Account.Type != "Organization") {
				return false, 200
			}
			if err := c.verifyLocked(r.Context(), *configured, 0, ""); err != nil {
				if errors.Is(err, ErrUnavailable) {
					return false, 503
				}
				return false, 200
			}
		}
	default:
		return false, 200
	}
	j.deliveries[deliveryID] = &delivery{Digest: digest}
	return true, 200
}

func (c *Controller) finish(kind string, ev event, deliveryID, digest string, success bool) {
	j := c.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	if d := j.deliveries[deliveryID]; d != nil && d.Digest == digest {
		d.Done = success
	}
	if kind == "workflow_job" && ev.Action == "queued" {
		if job := j.receipts[ev.WorkflowJob.ID]; job != nil {
			job.Forwarding = false
			job.Forwarded = success
		}
	}
}
