package fallback

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"gharp.local/admissionproof/ghapi"
)

const quickMove = "[default]\nwait = \"1m\"\naction = \"github\"\n"

func TestActionGuardRefusesCachedAndPartialPublicRepo(t *testing.T) {
	for _, partial := range []bool{false, true} {
		t.Run(map[bool]string{false: "cached", true: "partial discovery"}[partial], func(t *testing.T) {
			h := newHarness(t, quickMove)
			h.add(1, &job{Name: "build"})
			h.cycle(0)
			h.expect("", "")
			h.repos[0].private = false
			elapsed := time.Minute
			if partial {
				h.discoveryStatus = 500
				elapsed = discoveryAge
			}
			h.cycle(elapsed)
			h.expect("", "")
			if n := h.count("action guard acme/app"); n != 1 {
				t.Fatalf("guard calls %d, requests %v", n, h.fake.budget.asked)
			}
			h.cycle(Interval)
			if n := h.count("action guard acme/app"); n != 1 {
				t.Fatal("metadata refusal did not pause additional mutation attempts")
			}
			notices, _ := h.c.store.Notices()
			if len(notices) != 1 || !strings.Contains(notices[0], ghapi.ErrActionTargetNonPrivate.Error()) {
				t.Fatal(notices)
			}
			if strings.Contains(h.logs.String(), "refused to cancel a run") {
				t.Fatal("metadata denial treated as Actions permission")
			}
		})
	}
}

func TestActionGuardRefusesPublicRecovery(t *testing.T) {
	for _, succeeded := range []bool{false, true} {
		t.Run(map[bool]string{false: "whole", true: "failed-only"}[succeeded], func(t *testing.T) {
			h := newHarness(t, quickMove)
			jobs := []*job{{Name: "build"}}
			if succeeded {
				jobs = append(jobs, &job{Name: "done", Status: "completed", Conclusion: "success"})
			}
			r := h.add(1, jobs...)
			h.cycle(0)
			h.cycle(time.Minute)
			h.expect("cancel 1", "1/1 cancel_sent")
			h.repos[0].private = false
			h.settle()
			h.expect("cancel 1", "1/1 rerunning")
			if len(r.attempts) != 1 {
				t.Fatal("new attempt on non-private repository")
			}
			records, _ := h.c.store.Records()
			if records[0].Tries != 0 {
				t.Fatal("metadata refusal consumed recovery retries")
			}
			h.cycle(discoveryAge)
			h.expect("cancel 1", "1/1 abandoned")
			records, _ = h.c.store.Records()
			if !strings.Contains(records[0].Note, "previous state: rerunning") {
				t.Fatal("lost prior state", records)
			}
		})
	}
}

func TestActionGuardRefusesRetryAfterUncertainCancel(t *testing.T) {
	h := newHarness(t, quickMove)
	r := h.add(1, &job{Name: "build"})
	r.slow = true
	h.lose["cancel"] = true
	h.cycle(0)
	h.cycle(time.Minute)
	h.expect("cancel 1", "1/1 cancelling")
	h.repos[0].private = false
	h.settle()
	h.expect("cancel 1", "1/1 cancelling")
	// Earlier effect can still become visible while metadata is unverified.
	complete(r.latest())
	h.cycle(Interval)
	h.expect("cancel 1", "1/1 rerunning")
	h.repos[0].private = true
	h.cycle(discoveryAge)
	h.settle()
	h.expect("cancel 1, rerun 1", "1/1 moved")
}

func TestActionGuardDoesNotLosePriorRerunReceipt(t *testing.T) {
	h := newHarness(t, quickMove)
	r := h.add(1, &job{Name: "build"})
	h.lose["rerun"] = true
	h.cycle(0)
	h.cycle(time.Minute)
	h.cycle(Interval)
	h.expect("cancel 1, rerun 1", "1/1 rerunning")
	if len(r.attempts) != 2 {
		t.Fatal("lost response fixture did not start another attempt")
	}
	h.repos[0].private = false
	h.settle()
	h.expect("cancel 1, rerun 1", "1/1 moved")
}

func TestActionGuardFirstAndRecoveryRateLimit(t *testing.T) {
	for _, recovery := range []bool{false, true} {
		t.Run(map[bool]string{false: "first", true: "recovery"}[recovery], func(t *testing.T) {
			h := newHarness(t, quickMove)
			h.add(1, &job{Name: "build"})
			h.cycle(0)
			if recovery {
				h.cycle(time.Minute)
				h.expect("cancel 1", "1/1 cancel_sent")
			}
			h.fake.budget.actionGuardStatus = http.StatusTooManyRequests
			h.now = h.now.Add(Interval)
			if err := h.c.Cycle(context.Background()); !errors.Is(err, errLimited) {
				t.Errorf("expected rate-limit cycle stop, got %v", err)
			}
			if recovery {
				h.expect("cancel 1", "1/1 rerunning")
			} else {
				h.expect("", "")
			}
			h.fake.budget.actionGuardStatus = 0
			h.settle()
			h.expect("cancel 1, rerun 1", "1/1 moved")
		})
	}
}

func actionMetadata() map[string]any {
	return map[string]any{"private": true, "visibility": "private", "id": int64(1), "full_name": "Acme/App", "owner": map[string]any{"id": int64(9)}}
}

func TestActionGuardStrictMetadata(t *testing.T) {
	cases := []struct {
		name   string
		status int
		raw    string
		change func(map[string]any)
		want   error
	}{
		{"public", 0, "", func(m map[string]any) { m["private"] = false; m["visibility"] = "public" }, ghapi.ErrActionTargetNonPrivate},
		{"internal", 0, "", func(m map[string]any) { m["visibility"] = "internal" }, ghapi.ErrActionTargetNonPrivate},
		{"missing visibility", 0, "", func(m map[string]any) { delete(m, "visibility") }, ghapi.ErrActionTargetUnverified},
		{"wrong id", 0, "", func(m map[string]any) { m["id"] = 2 }, ghapi.ErrActionTargetUnverified},
		{"wrong owner", 0, "", func(m map[string]any) { m["owner"] = map[string]any{"id": 10} }, ghapi.ErrActionTargetUnverified},
		{"wrong name", 0, "", func(m map[string]any) { m["full_name"] = "acme/other" }, ghapi.ErrActionTargetUnverified},
		{"contradictory private", 0, "", func(m map[string]any) { m["visibility"] = "public" }, ghapi.ErrActionTargetUnverified},
		{"contradictory internal", 0, "", func(m map[string]any) { m["private"] = false; m["visibility"] = "internal" }, ghapi.ErrActionTargetUnverified},
		{"denied", 403, "denied", nil, ghapi.ErrActionTargetUnverified},
		{"not found", 404, "", nil, ghapi.ErrActionTargetUnverified},
		{"server error", 500, "", nil, ghapi.ErrActionTargetUnverified},
		{"not modified", 304, "", nil, ghapi.ErrActionTargetUnverified},
		{"rate limit", 429, "", nil, ghapi.ErrActionTargetLimited},
		{"secondary limit", 403, "secondary rate limit", nil, ghapi.ErrActionTargetLimited},
		{"duplicate case alias", 0, `{"id":1,"full_name":"acme/app","private":true,"PRIVATE":false,"visibility":"private","owner":{"id":9}}`, nil, ghapi.ErrActionTargetUnverified},
		{"duplicate nested owner", 0, `{"id":1,"full_name":"acme/app","private":true,"visibility":"private","owner":{"id":9,"id":10}}`, nil, ghapi.ErrActionTargetUnverified},
		{"null", 0, `{"id":1,"full_name":"acme/app","private":null,"visibility":"private","owner":{"id":9}}`, nil, ghapi.ErrActionTargetUnverified},
		{"null with public", 0, `{"id":1,"full_name":"acme/app","private":null,"visibility":"public","owner":{"id":9}}`, nil, ghapi.ErrActionTargetUnverified},
		{"invalid json", 0, `{"id":1`, nil, ghapi.ErrActionTargetUnverified},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, quickMove)
			h.add(1, &job{Name: "build"})
			h.cycle(0)
			h.fake.budget.actionGuardMetadata = actionMetadata()
			if tc.change != nil {
				tc.change(h.fake.budget.actionGuardMetadata)
			}
			h.fake.budget.actionGuardStatus, h.fake.budget.actionGuardRaw = tc.status, tc.raw
			repo := h.c.gh.repos[0]
			_, err := h.c.gh.app.CancelRun(context.Background(), h.c.gh.installation(repo), 1)
			if !errors.Is(err, tc.want) || !errors.Is(err, ghapi.ErrNotSent) {
				t.Fatalf("expected %v / ErrNotSent, got %v", tc.want, err)
			}
			if tc.want == ghapi.ErrActionTargetUnverified && (errors.Is(err, ghapi.ErrActionTargetNonPrivate) || errors.Is(err, ghapi.ErrActionTargetLimited)) {
				t.Fatal("incorrectly classified uncertain metadata", err)
			}
			h.expect("", "")
			if n := h.count("action guard acme/app"); n != 1 {
				t.Fatal(n)
			}
		})
	}
}

func TestActionGuardFreshPrivateAndTransientRecovery(t *testing.T) {
	h := newHarness(t, quickMove)
	h.add(1, &job{Name: "build"})
	h.cycle(0)
	h.fake.budget.actionGuardStatus = 403
	h.cycle(time.Minute)
	h.expect("", "")
	h.fake.budget.actionGuardStatus = 0
	h.cycle(discoveryAge)
	h.expect("cancel 1", "1/1 cancel_sent")
	h.fake.budget.actionGuardStatus = 500
	h.settle()
	h.expect("cancel 1", "1/1 rerunning")
	// No new mutation attempt and no consumed retries while paused.
	records, _ := h.c.store.Records()
	if records[0].Tries != 0 {
		t.Fatal(records)
	}
	h.fake.budget.actionGuardStatus = 0
	h.cycle(discoveryAge)
	h.settle()
	h.expect("cancel 1, rerun 1", "1/1 moved")
	notices, _ := h.c.store.Notices()
	if len(notices) != 0 {
		t.Fatal(notices)
	}
	// Every mutation directly follows the same-token unconditional metadata read.
	for i, r := range h.fake.budget.asked {
		if strings.HasPrefix(r, "POST /repos/acme/app/actions/runs/") {
			if i < 2 || h.fake.budget.asked[i-1] != "action guard acme/app" || h.fake.budget.asked[i-2] != "GET /repos/acme/app" {
				t.Fatalf("missing immediate guard: %v", h.fake.budget.asked)
			}
		}
	}
}

func TestActionGuardTransportFailureAndNoRecoveryAgeing(t *testing.T) {
	h := newHarness(t, quickMove)
	h.add(1, &job{Name: "build"})
	h.cycle(0)
	h.cycle(time.Minute)
	h.expect("cancel 1", "1/1 cancel_sent")
	h.fake.budget.actionGuardTransportErr = true
	h.cycle(Interval)
	h.expect("cancel 1", "1/1 rerunning")
	records, _ := h.c.store.Records()
	record := records[0]
	record.Tries = giveUpTries - maxTries
	if err := h.c.store.put(record); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		h.cycle(discoveryAge)
		h.expect("cancel 1", "1/1 rerunning")
		records, _ = h.c.store.Records()
		if records[0].Tries != record.Tries {
			t.Fatal("metadata refusal aged recovery", records)
		}
	}
	h.fake.budget.actionGuardTransportErr = false
	h.cycle(discoveryAge)
	h.settle()
	h.expect("cancel 1, rerun 1", "1/1 moved")
}

func TestActionGuardObservedCancelClearsNotice(t *testing.T) {
	for _, pending := range []bool{false, true} {
		t.Run(map[bool]string{false: "last pending action", true: "another pending action"}[pending], func(t *testing.T) {
			h := newHarness(t, strings.Replace(quickMove, "github", "cancel", 1))
			r := h.add(1, &job{Name: "build"})
			r.slow = true
			h.lose["cancel"] = true
			h.cycle(0)
			h.cycle(time.Minute)
			h.expect("cancel 1", "1/1 cancelling")
			want := ghapi.ErrActionTargetUnverified
			if pending {
				h.fake.budget.actionGuardStatus = 500
			} else {
				h.repos[0].private = false
				want = ghapi.ErrActionTargetNonPrivate
			}
			h.cycle(Interval)
			h.expect("cancel 1", "1/1 cancelling")
			targetNotice := "acme/app: " + want.Error()
			notices, err := h.c.store.Notices()
			if err != nil || len(notices) != 1 || notices[0] != targetNotice {
				t.Fatalf("expected metadata refusal, got %v, %v", notices, err)
			}
			if _, err := h.c.store.notify("acme/other", "unrelated repository problem", h.now); err != nil {
				t.Fatal(err)
			}
			var second *fakeRun
			if pending {
				second = h.add(2, &job{Name: "build"})
				second.slow = true
				// Another uncertain cancel survives from an earlier send.
				if err := h.c.store.put(Record{RepoID: 1, RunID: 2, Attempt: 1, Repo: "acme/app", State: StateCancelling, Action: ActionCancel, Jobs: []string{"build"}, Updated: h.now}); err != nil {
					t.Fatal(err)
				}
			}
			complete(r.latest())
			h.cycle(Interval)
			if pending {
				notices, err = h.c.store.Notices()
				if err != nil || !strings.Contains(strings.Join(notices, "\n"), targetNotice) {
					t.Fatalf("cleared notice with another action pending: %v, %v", notices, err)
				}
				complete(second.latest())
				h.cycle(Interval)
			}
			notices, err = h.c.store.Notices()
			if err != nil || len(notices) != 1 || notices[0] != "acme/other: unrelated repository problem" {
				t.Fatalf("standing notices after observed completion: %v, %v", notices, err)
			}
			if strings.Join(h.posts, ", ") != "cancel 1" || !h.c.targetPaused(1) {
				t.Fatalf("unexpected write or cleared pause: %v", h.posts)
			}
			records, err := h.c.store.Records()
			if err != nil || len(records) != 1+map[bool]int{true: 1}[pending] {
				t.Fatal(records, err)
			}
			for _, record := range records {
				if record.State != StateCancelled || record.Tries != 0 {
					t.Fatal(records)
				}
			}
		})
	}
}

func TestActionGuardObservedRerunClearsNotice(t *testing.T) {
	h := newHarness(t, quickMove)
	r := h.add(1, &job{Name: "build"})
	h.lose["rerun"] = true
	h.cycle(0)
	h.cycle(time.Minute)
	h.cycle(Interval)
	h.expect("cancel 1, rerun 1", "1/1 rerunning")
	// The accepted attempt is temporarily not visible to subsequent reads.
	later := r.latest()
	r.attempts = r.attempts[:1]
	h.fake.budget.actionGuardStatus = 500
	h.cycle(Interval)
	h.expect("cancel 1, rerun 1", "1/1 rerunning")
	notices, err := h.c.store.Notices()
	if err != nil || len(notices) != 1 || !strings.Contains(notices[0], ghapi.ErrActionTargetUnverified.Error()) {
		t.Fatal(notices, err)
	}
	r.attempts = append(r.attempts, later)
	h.cycle(Interval)
	h.expect("cancel 1, rerun 1", "1/1 moved")
	notices, err = h.c.store.Notices()
	if err != nil || len(notices) != 0 || !h.c.targetPaused(1) {
		t.Fatalf("standing notices after observed rerun: %v, %v", notices, err)
	}
}

func TestActionGuardObservedCancelPreservesOtherNotice(t *testing.T) {
	h := newHarness(t, strings.Replace(quickMove, "github", "cancel", 1))
	r := h.add(1, &job{Name: "build"})
	r.slow = true
	h.lose["cancel"] = true
	h.cycle(0)
	h.cycle(time.Minute)
	// A standing unrelated issue for the same repository takes precedence.
	if _, err := h.c.store.notify("acme/app", "other standing problem", h.now); err != nil {
		t.Fatal(err)
	}
	h.fake.budget.actionGuardStatus = 500
	h.cycle(Interval)
	complete(r.latest())
	h.cycle(Interval)
	h.expect("cancel 1", "1/1 cancelled")
	notices, err := h.c.store.Notices()
	if err != nil || len(notices) != 1 || notices[0] != "acme/app: other standing problem" {
		t.Fatal(notices, err)
	}
}
