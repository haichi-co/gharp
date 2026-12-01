package admissionproof_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	proof "gharp.local/admissionproof"
	"gharp.local/admissionproof/fixture"
)

func changed(body []byte, fn func(map[string]any)) []byte {
	var v map[string]any
	if err := json.Unmarshal(body, &v); err != nil {
		panic(err)
	}
	fn(v)
	return fixture.JSON(v)
}
func live(h *fixture.Harness, fn func(*proof.Snapshot)) {
	s := h.Authority.Get(1)
	fn(&s)
	h.Authority.Set(1, s)
}
func request(t *testing.T, h *fixture.Harness, body []byte, mutate func(*http.Request), next http.Handler) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("POST", "/github/webhook", bytes.NewReader(body))
	r.Header.Set("X-GitHub-Event", "workflow_job")
	r.Header.Set("X-GitHub-Delivery", "fixture-delivery")
	r.Header.Set("X-Hub-Signature-256", proof.Sign(h.Config.WebhookSecret, body))
	if mutate != nil {
		mutate(r)
	}
	w := httptest.NewRecorder()
	h.Controller.Gateway(next).ServeHTTP(w, r)
	return w
}

func TestIngressMatrix(t *testing.T) {
	cases := []struct {
		name    string
		setup   func(*fixture.Harness)
		body    func([]byte) []byte
		want    int
		forward int
	}{
		{name: "approved-private-positive-control", want: 200, forward: 1},
		{name: "unapproved-org", setup: func(h *fixture.Harness) { live(h, func(s *proof.Snapshot) { s.OrgID = 999; s.AccountID = 999 }) }, want: 200},
		{name: "unlisted-private-repo", setup: func(h *fixture.Harness) { live(h, func(s *proof.Snapshot) { s.RepoID = 999 }) }, want: 200},
		{name: "wrong-installation", setup: func(h *fixture.Harness) { live(h, func(s *proof.Snapshot) { s.InstallationID = 999 }) }, want: 200},
		{name: "wrong-app", setup: func(h *fixture.Harness) { live(h, func(s *proof.Snapshot) { s.AppID = 999 }) }, want: 200},
		{name: "installation-account-mismatch", setup: func(h *fixture.Harness) { live(h, func(s *proof.Snapshot) { s.AccountID = 999 }) }, want: 200},
		{name: "user-account", setup: func(h *fixture.Harness) { live(h, func(s *proof.Snapshot) { s.OwnerType = "User" }) }, want: 200},
		{name: "public-now", setup: func(h *fixture.Harness) {
			live(h, func(s *proof.Snapshot) { s.Private = false; s.Visibility = "public" })
		}, want: 200},
		{name: "internal-now", setup: func(h *fixture.Harness) { live(h, func(s *proof.Snapshot) { s.Visibility = "internal" }) }, want: 200},
		{name: "missing-visibility", setup: func(h *fixture.Harness) { live(h, func(s *proof.Snapshot) { s.Visibility = "" }) }, want: 200},
		{name: "contradictory-private-bit", setup: func(h *fixture.Harness) { live(h, func(s *proof.Snapshot) { s.Private = false }) }, want: 200},
		{name: "all-repositories-drift", setup: func(h *fixture.Harness) { live(h, func(s *proof.Snapshot) { s.Selection = "all" }) }, want: 200},
		{name: "removed-from-selection", setup: func(h *fixture.Harness) { live(h, func(s *proof.Snapshot) { s.Selected = false }) }, want: 200},
		{name: "suspended", setup: func(h *fixture.Harness) { live(h, func(s *proof.Snapshot) { s.Suspended = true }) }, want: 200},
		{name: "renamed", setup: func(h *fixture.Harness) { live(h, func(s *proof.Snapshot) { s.FullName = "fixture-org/renamed" }) }, want: 200},
		{name: "transferred", setup: func(h *fixture.Harness) {
			live(h, func(s *proof.Snapshot) { s.OrgID = 99; s.FullName = "new-owner/repo" })
		}, want: 200},
		{name: "job-in-progress", setup: func(h *fixture.Harness) { live(h, func(s *proof.Snapshot) { s.JobStatus = "in_progress" }) }, want: 200},
		{name: "wrong-job-id", setup: func(h *fixture.Harness) { live(h, func(s *proof.Snapshot) { s.JobID = 2 }) }, want: 200},
		{name: "api-401", setup: func(h *fixture.Harness) { h.Authority.Fail(errors.New("fixture 401")) }, want: 503},
		{name: "api-403", setup: func(h *fixture.Harness) { h.Authority.Fail(errors.New("fixture 403")) }, want: 503},
		{name: "api-404", setup: func(h *fixture.Harness) { h.Authority.Fail(errors.New("fixture 404")) }, want: 503},
		{name: "api-429", setup: func(h *fixture.Harness) { h.Authority.Fail(errors.New("fixture 429")) }, want: 503},
		{name: "api-outage", setup: func(h *fixture.Harness) { h.Authority.Fail(errors.New("fixture offline")) }, want: 503},
		{name: "stale-at-boundary", setup: func(h *fixture.Harness) {
			live(h, func(s *proof.Snapshot) { s.ObservedAt = h.Now.Add(-h.Config.MaxSnapshotAge) })
		}, want: 503},
		{name: "future-clock", setup: func(h *fixture.Harness) {
			live(h, func(s *proof.Snapshot) { s.ObservedAt = h.Now.Add(time.Nanosecond) })
		}, want: 503},
		{name: "never-observed", setup: func(h *fixture.Harness) { live(h, func(s *proof.Snapshot) { s.ObservedAt = time.Time{} }) }, want: 503},
		{name: "empty-allowlist", setup: func(h *fixture.Harness) {
			p := h.Policy
			p.Version++
			p.Entries = nil
			if err := h.Controller.ReplacePolicy(p); err != nil {
				t.Fatal(err)
			}
		}, want: 200},
		{name: "expired-policy", setup: func(h *fixture.Harness) { h.Now = h.Policy.ExpiresAt }, want: 200},
		{name: "invalid-reload-fails-closed", setup: func(h *fixture.Harness) {
			p := h.Policy
			p.Version++
			p.Entries = append(p.Entries, p.Entries[0])
			if h.Controller.ReplacePolicy(p) == nil {
				t.Fatal("duplicate accepted")
			}
		}, want: 200},
		{name: "payload-public", body: func(b []byte) []byte {
			return changed(b, func(v map[string]any) { v["repository"].(map[string]any)["visibility"] = "public" })
		}, want: 200},
		{name: "payload-missing-private", body: func(b []byte) []byte {
			return changed(b, func(v map[string]any) { delete(v["repository"].(map[string]any), "private") })
		}, want: 200},
		{name: "payload-identity-spoof", body: func(b []byte) []byte {
			return changed(b, func(v map[string]any) { v["repository"].(map[string]any)["id"] = 999 })
		}, want: 200},
		{name: "missing-stable-id", body: func(b []byte) []byte {
			return changed(b, func(v map[string]any) { v["repository"].(map[string]any)["id"] = 0 })
		}, want: 400},
		{name: "generic-labels-only", body: func(b []byte) []byte {
			return changed(b, func(v map[string]any) {
				v["workflow_job"].(map[string]any)["labels"] = []string{"self-hosted", "Linux", "trusted"}
			})
		}, want: 200},
		{name: "extra-label", body: func(b []byte) []byte {
			return changed(b, func(v map[string]any) {
				v["workflow_job"].(map[string]any)["labels"] = []string{"self-hosted", "Linux", "trusted", "pilot-only", "extra"}
			})
		}, want: 200},
		{name: "comma-ambiguity", body: func(b []byte) []byte {
			return changed(b, func(v map[string]any) {
				v["workflow_job"].(map[string]any)["labels"] = []string{"self-hosted,Linux", "trusted", "pilot-only"}
			})
		}, want: 200},
		{name: "bad-json", body: func([]byte) []byte { return []byte("{") }, want: 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := fixture.New(t)
			body := h.Body(1, "queued")
			if tc.setup != nil {
				tc.setup(h)
			}
			if tc.body != nil {
				body = tc.body(body)
			}
			calls := 0
			w := request(t, h, body, nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls++; w.WriteHeader(200) }))
			if w.Code != tc.want || calls != tc.forward || h.Runtime.Starts() != 0 {
				t.Fatalf("status=%d forwards=%d starts=%d", w.Code, calls, h.Runtime.Starts())
			}
		})
	}
}

func TestTransportBoundary(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*http.Request)
		body   []byte
		want   int
	}{
		{"bad-hmac", func(r *http.Request) { r.Header.Set("X-Hub-Signature-256", "sha256=bad") }, nil, 401},
		{"multiple-signatures", func(r *http.Request) { r.Header.Add("X-Hub-Signature-256", "sha256=bad") }, nil, 401},
		{"tampered-raw-bytes", func(r *http.Request) {
			r.Header.Set("X-Hub-Signature-256", proof.Sign([]byte("wrong"), []byte("original")))
		}, nil, 401},
		{"missing-delivery", func(r *http.Request) { r.Header.Del("X-GitHub-Delivery") }, nil, 400},
		{"missing-kind", func(r *http.Request) { r.Header.Del("X-GitHub-Event") }, nil, 400},
		{"compressed-body", func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, nil, 400},
		{"admin-patch", func(r *http.Request) { r.Method = "PATCH"; r.URL.Path = "/admin/app-config" }, nil, 404},
		{"manual-retry-endpoint", func(r *http.Request) { r.URL.Path = "/jobs/1/retry" }, nil, 404},
		{"setup-endpoint", func(r *http.Request) { r.Method = "GET"; r.URL.Path = "/setup" }, nil, 404},
		{"query-string", func(r *http.Request) { r.URL.RawQuery = "admin=1" }, nil, 404},
		{"oversized-body", nil, bytes.Repeat([]byte("x"), proof.MaxBodyBytes+1), 413},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := fixture.New(t)
			body := tc.body
			if body == nil {
				body = h.Body(1, "queued")
			}
			n := 0
			w := request(t, h, body, tc.mutate, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { n++ }))
			if w.Code != tc.want || n != 0 {
				t.Fatalf("status=%d forwarded=%d", w.Code, n)
			}
		})
	}
}

func TestExactBytesDedupeAndRetry(t *testing.T) {
	h := fixture.New(t)
	body := append(h.Body(1, "queued"), '\n')
	calls := 0
	fail := true
	gateway := h.Controller.Gateway(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		if !bytes.Equal(buf.Bytes(), body) {
			t.Error("signed bytes changed")
		}
		if r.Header.Get("X-Hub-Signature-256") != proof.Sign(h.Config.WebhookSecret, body) {
			t.Error("signature changed")
		}
		if fail {
			w.WriteHeader(503)
		} else {
			w.WriteHeader(200)
		}
	}))
	if h.Post(gateway, "workflow_job", "a", body).Code != 503 {
		t.Fatal("expected downstream failure")
	}
	fail = false
	if h.Post(gateway, "workflow_job", "a", body).Code != 200 {
		t.Fatal("redelivery failed")
	}
	h.Post(gateway, "workflow_job", "a", body)
	h.Post(gateway, "workflow_job", "new-header-same-body", body)
	if calls != 2 {
		t.Fatalf("forward count=%d", calls)
	}
	h.SetJob(2, h.Policy.Entries[0])
	if h.Post(gateway, "workflow_job", "a", h.Body(2, "queued")).Code != 409 {
		t.Fatal("delivery ID body conflict accepted")
	}
}

func TestExplicitPolicyAdditionAndIndependentOrganizations(t *testing.T) {
	h := fixture.New(t)
	count := 0
	g := h.Controller.Gateway(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { count++ }))
	second := proof.Identity{OrgID: 11, RepoID: 21, InstallationID: 31, FullName: "fixture-two/repo"}
	third := proof.Identity{OrgID: 12, RepoID: 22, InstallationID: 32, FullName: "fixture-three/repo"}
	h.SetJob(2, second)
	h.SetJob(3, third)
	h.Post(g, "workflow_job", "unknown", h.Body(2, "queued"))
	if count != 0 {
		t.Fatal("discovery authorized repository")
	}
	p := h.Policy
	p.Version++
	p.Entries = append(p.Entries, second, third)
	if err := h.Controller.ReplacePolicy(p); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{1, 2, 3} {
		h.Post(g, "workflow_job", "approved-"+string(rune('0'+id)), h.Body(id, "queued"))
	}
	if count != 3 {
		t.Fatalf("expected explicitly approved organizations, got %d", count)
	}
}

func TestCleanupSurvivesRevocationAndOutageWithoutResurrection(t *testing.T) {
	for _, kind := range []string{"completed", "installation-deleted", "installation-suspend", "repository-removed"} {
		t.Run(kind, func(t *testing.T) {
			h := fixture.New(t)
			h.Admit(t, 1)
			queued := h.Body(1, "queued")
			calls := 0
			g := h.Controller.Gateway(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
			p := h.Policy
			p.Version++
			p.Entries = nil
			if err := h.Controller.ReplacePolicy(p); err != nil {
				t.Fatal(err)
			}
			h.Authority.Fail(errors.New("offline"))
			eventKind := "workflow_job"
			body := h.Body(1, "completed")
			if kind != "completed" {
				action := "deleted"
				eventKind = "installation"
				v := map[string]any{"action": action, "installation": map[string]any{"id": 30}}
				if kind == "installation-suspend" {
					v["action"] = "suspend"
				}
				if kind == "repository-removed" {
					eventKind = "installation_repositories"
					v["action"] = "removed"
					v["repositories_removed"] = []map[string]any{{"id": 20, "full_name": "fixture-org/repo"}}
				}
				body = fixture.JSON(v)
			}
			if h.Post(g, eventKind, "cleanup", body).Code != 200 || calls != 1 {
				t.Fatal("cleanup dropped on failed current admission")
			}
			h.Authority.Fail(nil)
			p.Version++
			p.Entries = h.Policy.Entries
			if err := h.Controller.ReplacePolicy(p); err != nil {
				t.Fatal(err)
			}
			h.Post(g, "workflow_job", "replay", queued)
			if h.Controller.Launch(context.Background(), h.Request(1)) == nil || calls != 1 || h.Runtime.Starts() != 0 {
				t.Fatal("terminal job resurrected")
			}
		})
	}
}

func TestInstallationDiscoveryAndReplay(t *testing.T) {
	h := fixture.New(t)
	calls := 0
	g := h.Controller.Gateway(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	body := fixture.JSON(map[string]any{"action": "created", "installation": map[string]any{"id": 30, "account": map[string]any{"id": 10, "type": "Organization"}}, "repositories": []map[string]any{{"id": 20, "full_name": "fixture-org/repo"}}})
	h.Post(g, "installation", "created", body)
	if calls != 1 {
		t.Fatal("approved installation not forwarded")
	}
	s := h.Authority.Get(0)
	s.Suspended = true
	h.Authority.Set(0, s)
	h.Post(g, "installation", "replayed-old-event", body)
	if calls != 1 {
		t.Fatal("stale lifecycle restored authorization")
	}
}

func TestDispatchRevalidatesAndRejectsBypass(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(*fixture.Harness)
		mutate func(*proof.LaunchRequest)
	}{
		{name: "no-ingress-receipt", setup: func(h *fixture.Harness) { h.SetJob(2, h.Policy.Entries[0]) }, mutate: func(r *proof.LaunchRequest) { r.RunnerName = "fixture-pool-2-abcdef01"; r.ContainerName = r.RunnerName }},
		{name: "revoked-after-ingress", setup: func(h *fixture.Harness) {
			p := h.Policy
			p.Version++
			p.Entries = nil
			_ = h.Controller.ReplacePolicy(p)
		}},
		{name: "public-after-ingress", setup: func(h *fixture.Harness) {
			live(h, func(s *proof.Snapshot) { s.Visibility = "public"; s.Private = false })
		}},
		{name: "api-error-after-ingress", setup: func(h *fixture.Harness) { h.Authority.Fail(errors.New("secret-fixture-error")) }},
		{name: "cancelled-job", setup: func(h *fixture.Harness) { live(h, func(s *proof.Snapshot) { s.JobStatus = "completed" }) }},
		{name: "changed-labels", setup: func(h *fixture.Harness) { live(h, func(s *proof.Snapshot) { s.Labels = []string{"self-hosted"} }) }},
		{name: "generic-label-bypass", mutate: func(r *proof.LaunchRequest) { r.Labels = "self-hosted,Linux,trusted" }},
		{name: "mutable-image", mutate: func(r *proof.LaunchRequest) { r.Image = "fixture:latest" }},
		{name: "different-namespace", mutate: func(r *proof.LaunchRequest) { r.RunnerName = "other-1-abcdef01"; r.ContainerName = r.RunnerName }},
		{name: "ambiguous-name", mutate: func(r *proof.LaunchRequest) {
			r.RunnerName = "fixture-pool-+1-abcdef01"
			r.ContainerName = r.RunnerName
		}},
		{name: "different-container-name", mutate: func(r *proof.LaunchRequest) { r.ContainerName = "arbitrary" }},
		{name: "url-userinfo", mutate: func(r *proof.LaunchRequest) { r.RepoURL = "https://user@github.com/fixture-org/repo" }},
		{name: "url-foreign-host", mutate: func(r *proof.LaunchRequest) { r.RepoURL = "https://github.com.evil.invalid/fixture-org/repo" }},
		{name: "url-query", mutate: func(r *proof.LaunchRequest) { r.RepoURL += "?token=synthetic" }},
		{name: "url-fragment", mutate: func(r *proof.LaunchRequest) { r.RepoURL += "#anything" }},
		{name: "url-encoded-separator", mutate: func(r *proof.LaunchRequest) { r.RepoURL = "https://github.com/fixture-org%2frepo" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := fixture.New(t)
			h.Admit(t, 1)
			r := h.Request(1)
			if tc.setup != nil {
				tc.setup(h)
			}
			if tc.mutate != nil {
				tc.mutate(&r)
			}
			err := h.Controller.Launch(context.Background(), r)
			if err == nil || h.Runtime.Starts() != 0 || strings.Contains(err.Error(), "secret-fixture-error") {
				t.Fatalf("bypass/error leak: err=%v starts=%d", err, h.Runtime.Starts())
			}
		})
	}
}

func TestPhysicalLeaseOutlivesLogicalCompletionAndRetry(t *testing.T) {
	h := fixture.New(t)
	h.SetJob(2, h.Policy.Entries[0])
	h.Admit(t, 1)
	h.Admit(t, 2)
	ctx := context.Background()
	first := h.Request(1)
	if err := h.Controller.Launch(ctx, first); err != nil {
		t.Fatal(err)
	}
	if h.Controller.Launch(ctx, first) == nil {
		t.Fatal("same-job retry started twice")
	}
	h.Post(h.Controller.Gateway(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})), "workflow_job", "done", h.Body(1, "completed"))
	if !errors.Is(h.Controller.Reconcile(ctx), proof.ErrBusy) {
		t.Fatal("completion released physical lease")
	}
	if !errors.Is(h.Controller.Launch(ctx, h.Request(2)), proof.ErrBusy) {
		t.Fatal("overlapping runtime accepted")
	}
	h.Runtime.Set(first.ContainerName, proof.Exited)
	if err := h.Controller.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.Controller.Launch(ctx, h.Request(2)); err != nil {
		t.Fatal(err)
	}
	if h.Runtime.Starts() != 2 || h.Runtime.MaxLive != 1 {
		t.Fatal("physical ceiling violated")
	}
}

func TestUncertainStartAndEmptyInventoryCannotReleaseLease(t *testing.T) {
	h := fixture.New(t)
	h.SetJob(2, h.Policy.Entries[0])
	h.Admit(t, 1)
	h.Admit(t, 2)
	ctx := context.Background()
	first := h.Request(1)
	h.Runtime.StartFailure(errors.New("ambiguous timeout"))
	if !errors.Is(h.Controller.Launch(ctx, first), proof.ErrUnavailable) {
		t.Fatal("start uncertainty ignored")
	}
	h.Runtime.HideInventory(true)
	if !errors.Is(h.Controller.Reconcile(ctx), proof.ErrBusy) {
		t.Fatal("empty inventory released pending transaction")
	}
	if h.Controller.Launch(ctx, h.Request(2)) == nil || h.Runtime.Starts() != 1 {
		t.Fatal("second create issued")
	}
	h.Runtime.InspectFailure(errors.New("unreachable"))
	if !errors.Is(h.Controller.Reconcile(ctx), proof.ErrUnavailable) {
		t.Fatal("unknown status treated as exit")
	}
	h.Runtime.InspectFailure(nil)
	h.Runtime.Set(first.ContainerName, proof.Exited)
	h.Runtime.StartFailure(nil)
	if err := h.Controller.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.Controller.Launch(ctx, h.Request(2)); err != nil {
		t.Fatal(err)
	}
}

func TestOrphanAndRuntimeOutageBlockNewStarts(t *testing.T) {
	for _, name := range []string{"orphan", "outage"} {
		t.Run(name, func(t *testing.T) {
			h := fixture.New(t)
			h.Admit(t, 1)
			if name == "orphan" {
				h.Runtime.Set("unclaimed", proof.Running)
			} else {
				h.Runtime.InventoryFailure(errors.New("daemon down"))
			}
			if h.Controller.Launch(context.Background(), h.Request(1)) == nil || h.Runtime.Starts() != 0 {
				t.Fatal("runtime uncertainty admitted a start")
			}
		})
	}
}

func TestFreshSupervisorMustRecoverBeforeAdmission(t *testing.T) {
	h := fixture.New(t)
	c, err := proof.New(h.Config, h.Authority, h.Runtime, proof.NewMemoryJournal(), func() time.Time { return h.Now })
	if err != nil {
		t.Fatal(err)
	}
	if err = c.ReplacePolicy(h.Policy); err != nil {
		t.Fatal(err)
	}
	h.Controller = c
	count := 0
	gateway := c.Gateway(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { count++ }))
	if h.Post(gateway, "workflow_job", "before-recovery", h.Body(1, "queued")).Code != 503 || count != 0 {
		t.Fatal("uninitialized supervisor admitted event")
	}
	h.Runtime.Set("orphan", proof.Unknown)
	if !errors.Is(c.Recover(context.Background()), proof.ErrBusy) {
		t.Fatal("unknown orphan accepted as recovered")
	}
	h.Runtime.Set("orphan", proof.Exited)
	if err = c.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.Admit(t, 1)
}

func TestFailedRevocationStopAndCancellationNeverPermitExtraStart(t *testing.T) {
	h := fixture.New(t)
	h.SetJob(2, h.Policy.Entries[0])
	h.Admit(t, 1)
	h.Admit(t, 2)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(h.Controller.Launch(ctx, h.Request(1)), proof.ErrUnavailable) || h.Runtime.Starts() != 0 {
		t.Fatal("cancelled dispatch started")
	}
	if err := h.Controller.Launch(context.Background(), h.Request(1)); err != nil {
		t.Fatal(err)
	}
	p := h.Policy
	p.Version++
	p.Entries = nil
	if err := h.Controller.ReplacePolicy(p); err != nil {
		t.Fatal(err)
	}
	h.Runtime.StopFailure(errors.New("fixture stop failed"))
	if !errors.Is(h.Controller.Reconcile(context.Background()), proof.ErrUnavailable) {
		t.Fatal("failed stop acknowledged as exit")
	}
	p.Version++
	p.Entries = h.Policy.Entries
	if err := h.Controller.ReplacePolicy(p); err != nil {
		t.Fatal(err)
	}
	if h.Controller.Launch(context.Background(), h.Request(2)) == nil || h.Runtime.Starts() != 1 {
		t.Fatal("unknown revoked runtime released")
	}
}

func TestConcurrentOrganizationsShareOnePhysicalLease(t *testing.T) {
	h := fixture.New(t)
	second := proof.Identity{OrgID: 11, RepoID: 21, InstallationID: 31, FullName: "fixture-two/repo"}
	h.SetJob(2, second)
	p := h.Policy
	p.Version++
	p.Entries = append(p.Entries, second)
	if err := h.Controller.ReplacePolicy(p); err != nil {
		t.Fatal(err)
	}
	h.Admit(t, 1)
	h.Admit(t, 2)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, id := range []int64{1, 2} {
		wg.Add(1)
		go func() { defer wg.Done(); results <- h.Controller.Launch(context.Background(), h.Request(id)) }()
	}
	wg.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		} else if !errors.Is(err, proof.ErrBusy) {
			t.Fatal(err)
		}
	}
	if success != 1 || h.Runtime.Starts() != 1 || h.Runtime.MaxLive != 1 {
		t.Fatal("concurrent starts escaped shared lease")
	}
}

func TestReplacementControllerRetainsSharedModelJournal(t *testing.T) {
	h := fixture.New(t)
	h.SetJob(2, h.Policy.Entries[0])
	h.Admit(t, 1)
	h.Admit(t, 2)
	ctx := context.Background()
	if err := h.Controller.Launch(ctx, h.Request(1)); err != nil {
		t.Fatal(err)
	}
	replacement, err := proof.New(h.Config, h.Authority, h.Runtime, h.Journal, func() time.Time { return h.Now })
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(replacement.Recover(ctx), proof.ErrBusy) || !errors.Is(replacement.Launch(ctx, h.Request(2)), proof.ErrBusy) || h.Runtime.Starts() != 1 {
		t.Fatal("replacement controller forgot live lease")
	}
}

func TestReconciliationResolvesTheLeaseRepositoryAcrossOrganizations(t *testing.T) {
	h := fixture.New(t)
	second := proof.Identity{OrgID: 11, RepoID: 21, InstallationID: 31, FullName: "fixture-two/repo"}
	h.SetJob(2, second)
	p := h.Policy
	p.Version++
	p.Entries = append(p.Entries, second)
	if err := h.Controller.ReplacePolicy(p); err != nil {
		t.Fatal(err)
	}
	h.Admit(t, 1)
	if err := h.Controller.Launch(context.Background(), h.Request(1)); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(h.Controller.Reconcile(context.Background()), proof.ErrBusy) || h.Runtime.Stops() != 0 {
		t.Fatal("wrong organization state revoked the live lease")
	}
}

func TestObservedRevocationDuringStartRequiresVerifiedCleanup(t *testing.T) {
	h := fixture.New(t)
	h.SetJob(2, h.Policy.Entries[0])
	h.Admit(t, 1)
	h.Admit(t, 2)
	h.Runtime.DelayStop(true)
	h.Runtime.OnStart(func() { s := h.Authority.Get(1); s.Private = false; s.Visibility = "public"; h.Authority.Set(1, s) })
	if !errors.Is(h.Controller.Launch(context.Background(), h.Request(1)), proof.ErrDenied) || h.Runtime.Stops() != 1 {
		t.Fatal("observed in-flight revocation not stopped")
	}
	if !errors.Is(h.Controller.Reconcile(context.Background()), proof.ErrBusy) {
		t.Fatal("stop acknowledgement treated as exit")
	}
	if h.Controller.Launch(context.Background(), h.Request(2)) == nil || h.Runtime.Starts() != 1 {
		t.Fatal("lease released while revoked start still exists")
	}
}

func TestReconciliationObservesRepositoryAndAuthorityFailure(t *testing.T) {
	for _, name := range []string{"visibility-change", "authority-outage", "policy-expiry"} {
		t.Run(name, func(t *testing.T) {
			h := fixture.New(t)
			h.Admit(t, 1)
			if err := h.Controller.Launch(context.Background(), h.Request(1)); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "visibility-change":
				s := h.Authority.Get(0)
				s.Private = false
				s.Visibility = "public"
				h.Authority.Set(0, s)
			case "authority-outage":
				h.Authority.Fail(errors.New("offline"))
			case "policy-expiry":
				h.Now = h.Policy.ExpiresAt
			}
			if err := h.Controller.Reconcile(context.Background()); err != nil || h.Runtime.Stops() != 1 {
				t.Fatalf("revocation reconciliation err=%v stops=%d", err, h.Runtime.Stops())
			}
		})
	}
}

// Diagnostic counterexample, not a desired guarantee: replacing memory storage
// loses terminal-job history after the physical runtime exits. Production needs
// a real durable journal before a no-fork safety verdict can be made.
func TestLostMemoryJournalCounterexample(t *testing.T) {
	h := fixture.New(t)
	h.Admit(t, 1)
	ctx := context.Background()
	r := h.Request(1)
	if err := h.Controller.Launch(ctx, r); err != nil {
		t.Fatal(err)
	}
	h.Post(h.Controller.Gateway(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})), "workflow_job", "completed-before-loss", h.Body(1, "completed"))
	h.Runtime.Set(r.ContainerName, proof.Exited)
	c, err := proof.New(h.Config, h.Authority, h.Runtime, proof.NewMemoryJournal(), func() time.Time { return h.Now })
	if err != nil {
		t.Fatal(err)
	}
	if err = c.ReplacePolicy(h.Policy); err != nil {
		t.Fatal(err)
	}
	if err = c.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	h.Controller = c
	h.Admit(t, 1)
	if err = c.Launch(ctx, r); err != nil {
		t.Fatal(err)
	}
	if h.Runtime.Starts() != 2 {
		t.Fatal("counterexample did not exercise lost tombstone")
	}
}

func TestUnsafeConfigurationAndNamesFailClosed(t *testing.T) {
	h := fixture.New(t)
	for _, name := range []string{"", "fixture-pool-0-abcdef01", "fixture-pool-01-abcdef01", "fixture-pool-+1-abcdef01", "fixture-pool-1-dead", "fixture-pool-9223372036854775808-abcdef01", "fixture-pool-1-1234567890123456789"} {
		if _, err := proof.JobIDFromName(h.Config.Namespace, name); err == nil {
			t.Fatalf("invalid name %q accepted", name)
		}
	}
	if _, err := proof.New(h.Config, h.Authority, h.Runtime, &proof.MemoryJournal{}, func() time.Time { return h.Now }); err == nil {
		t.Fatal("zero-value journal accepted")
	}
	for _, change := range []func(*proof.Config){func(c *proof.Config) { c.WebhookSecret = nil }, func(c *proof.Config) { c.MaxSnapshotAge = 0 }, func(c *proof.Config) { c.PilotLabel = "self-hosted" }, func(c *proof.Config) { c.Image = "latest" }, func(c *proof.Config) { c.Namespace = "" }, func(c *proof.Config) { c.Labels = []string{"pilot-only", "pilot-only"} }} {
		cfg := h.Config
		change(&cfg)
		if _, err := proof.New(cfg, h.Authority, h.Runtime, h.Journal, func() time.Time { return h.Now }); err == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
}
