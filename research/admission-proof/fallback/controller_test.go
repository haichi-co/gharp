package fallback

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"gharp.local/admissionproof/ghrepo"
)

var testKey = func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
}()

const botName = "gharp-test[bot]"

var selfHosted = []string{"self-hosted", "linux"}

// fake is GitHub with one installation of one organization and its repositories.
type fake struct {
	t         *testing.T
	now       time.Time
	write     string // the installation's Actions level
	repos     []fakeRepo
	runs      map[int64]*fakeRun
	posts     []string
	fail      map[string]int  // verb to the status it is answered with, once applied
	lose      map[string]bool // verb that takes effect but loses its answer
	onFetch   func(path string)
	unchanged int
	body      string // sent with a failed write
	strangers []any  // further installations of the now public App
	// owner is the type of the account "acme", and repoOwner, when set, what
	// its repositories say instead.
	owner, repoOwner string
	discoveryStatus  int // optional installation repository read failure
	// The budget feature's side of GitHub; see budget_test.go.
	budget fakeBudget
}

type fakeRepo struct {
	id      int64
	name    string
	private bool
}

type fakeRun struct {
	id       int64
	repo     string
	created  time.Time
	attempts []*fakeAttempt
	slow     bool // a cancel does not complete by itself
	path     string
	sha      string
}

type fakeAttempt struct {
	actor      string
	status     string
	conclusion string
	jobs       []*job
}

func (r *fakeRun) latest() *fakeAttempt { return r.attempts[len(r.attempts)-1] }

func (f *fake) add(id int64, jobs ...*job) *fakeRun {
	r := &fakeRun{id: id, repo: "acme/app", created: f.now, attempts: []*fakeAttempt{{actor: "person", status: "queued", jobs: jobs}}}
	for i, j := range jobs {
		if j.ID == 0 {
			j.ID = id*100 + int64(i)
		}
		if j.Status == "" {
			j.Status = "queued"
		}
		if j.Labels == nil {
			j.Labels = selfHosted
		}
		j.CreatedAt = f.now
		if j.Status == "in_progress" {
			j.RunnerID = 7
			r.latest().status = "in_progress"
		}
	}
	f.runs[id] = r
	return r
}

func complete(a *fakeAttempt) {
	for _, j := range a.jobs {
		if j.Status != "completed" {
			j.Status, j.Conclusion = "completed", "cancelled"
		}
	}
	a.status, a.conclusion = "completed", "cancelled"
}

// rerun starts a new attempt as actor; the fallback expression picks a hosted
// runner only for the App's bot.
func (f *fake) rerun(r *fakeRun, actor string, failedOnly bool, expression bool) {
	old := r.latest()
	next := &fakeAttempt{actor: actor, status: "queued"}
	for i, j := range old.jobs {
		copy := *j
		if !failedOnly || j.Conclusion != "success" {
			copy.ID = j.ID + 1000*int64(len(r.attempts)+1) + int64(i)
			copy.Status, copy.Conclusion, copy.RunnerID, copy.CreatedAt = "queued", "", 0, f.now
			copy.Labels = selfHosted
			if actor == botName && expression {
				copy.Labels = []string{"ubuntu-latest"}
			}
		}
		next.jobs = append(next.jobs, &copy)
	}
	r.attempts = append(r.attempts, next)
}

func (f *fake) RoundTrip(req *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	if req.URL.Host != "api.github.com" {
		f.t.Fatalf("request to %s", req.URL.Host)
	}
	if f.budget.actionGuardTransportErr && req.Method == http.MethodGet && req.URL.Path == "/repos/acme/app" && req.Header.Get("Authorization") == "Bearer t-write" {
		return nil, fmt.Errorf("metadata transport failed")
	}
	f.serve(w, req)
	if req.Method == http.MethodGet && w.Code == 200 {
		tag := fmt.Sprintf("%q", fmt.Sprintf("%x", sha256.Sum256(w.Body.Bytes())))
		if req.Header.Get("If-None-Match") == tag {
			f.unchanged++
			w = httptest.NewRecorder()
			w.Header().Set("ETag", tag)
			w.WriteHeader(304)
		} else {
			fresh := httptest.NewRecorder()
			fresh.Header().Set("ETag", tag)
			fresh.WriteHeader(200)
			_, _ = fresh.Write(w.Body.Bytes())
			w = fresh
		}
	}
	if req.Method == http.MethodPost && w.Code == 0 {
		return nil, fmt.Errorf("lost")
	}
	for verb := range f.lose {
		if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/"+verb) {
			delete(f.lose, verb)
			return nil, fmt.Errorf("lost")
		}
	}
	return w.Result(), nil
}

func (f *fake) serve(w *httptest.ResponseRecorder, req *http.Request) {
	path := req.URL.Path
	if f.onFetch != nil {
		f.onFetch(path)
	}
	if f.budget.serve(f, w, req) {
		return
	}
	send := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	switch {
	case path == "/app":
		send(200, map[string]any{"slug": "gharp-test"})
		return
	case path == "/app/installations":
		all := append(append([]any{}, f.strangers...), []any{map[string]any{"id": 5, "app_id": 1, "account": map[string]any{"login": "acme", "id": 9, "type": f.owner},
			"suspended_at": nil, "permissions": f.budget.permissions(f.write)}}...)
		page, _ := strconv.Atoi(req.URL.Query().Get("page"))
		first := min(max(page-1, 0)*pageSize, len(all))
		send(200, all[first:min(first+pageSize, len(all))])
		return
	case path == "/app/installations/5/access_tokens":
		var body struct {
			IDs         []int64           `json:"repository_ids"`
			Permissions map[string]string `json:"permissions"`
		}
		_ = json.NewDecoder(req.Body).Decode(&body)
		if body.Permissions["actions"] == "write" && (f.write != "write" || len(body.IDs) != 1) {
			send(422, map[string]string{"message": "not granted"})
			return
		}
		out := map[string]any{"token": "t-" + body.Permissions["actions"], "expires_at": f.now.Add(time.Hour), "permissions": body.Permissions}
		if len(body.IDs) == 1 {
			for _, r := range f.repos {
				if r.id == body.IDs[0] {
					out["repository_selection"] = "selected"
					out["repositories"] = []any{map[string]any{"id": r.id, "full_name": r.name, "owner": map[string]any{"id": 9}}}
				}
			}
		}
		send(201, out)
		return
	case path == "/installation/repositories":
		if f.discoveryStatus != 0 {
			send(f.discoveryStatus, nil)
			return
		}
		var list []any
		for _, r := range f.repos {
			visibility := "public"
			if r.private {
				visibility = "private"
			}
			list = append(list, map[string]any{"id": r.id, "full_name": r.name, "private": r.private, "visibility": visibility, "owner": map[string]any{"id": 9, "type": cmp.Or(f.repoOwner, f.owner)}})
		}
		send(200, map[string]any{"repositories": list})
		return
	}
	rest, ok := strings.CutPrefix(path, "/repos/")
	parts := strings.Split(rest, "/")
	if !ok || len(parts) < 4 {
		f.t.Fatalf("unexpected path %s", path)
	}
	repo := parts[0] + "/" + parts[1]
	if len(parts) == 4 {
		var list []any
		for _, r := range f.runs {
			if r.repo == repo && r.latest().status == req.URL.Query().Get("status") {
				list = append(list, f.runJSON(r))
			}
		}
		send(200, map[string]any{"workflow_runs": list})
		return
	}
	id, _ := strconv.ParseInt(parts[4], 10, 64)
	r := f.runs[id]
	if r == nil || r.repo != repo {
		send(404, nil)
		return
	}
	if req.Method == http.MethodPost {
		verb := parts[5]
		f.posts = append(f.posts, fmt.Sprintf("%s %d", verb, id))
		if req.Header.Get("Authorization") != "Bearer t-write" {
			f.t.Fatalf("%s without the write token", verb)
		}
		if status := f.fail[verb]; status != 0 {
			send(status, map[string]string{"message": f.body})
			return
		}
		a := r.latest()
		switch {
		case verb == "cancel" && a.status == "completed":
			send(409, nil)
		case verb == "cancel":
			if !r.slow {
				complete(a)
			}
			send(202, nil)
		case a.status != "completed":
			send(403, nil)
		default:
			f.rerun(r, botName, verb == "rerun-failed-jobs", true)
			send(201, nil)
		}
		return
	}
	switch {
	case len(parts) == 5:
		send(200, f.runJSON(r))
	case len(parts) == 8 && parts[5] == "attempts":
		n, _ := strconv.Atoi(parts[6])
		jobs := r.attempts[n-1].jobs
		send(200, map[string]any{"total_count": len(jobs), "jobs": jobs})
	default:
		f.t.Fatalf("unexpected path %s", path)
	}
}

func (f *fake) runJSON(r *fakeRun) map[string]any {
	a := r.latest()
	return map[string]any{"id": r.id, "run_attempt": len(r.attempts), "status": a.status, "conclusion": a.conclusion,
		"created_at": r.created, "path": r.path, "head_sha": r.sha, "triggering_actor": map[string]string{"login": a.actor}}
}

type harness struct {
	*fake
	t      *testing.T
	dir    string
	config string
	logs   bytes.Buffer
	c      *Controller
	// allowlist is what the controller is restarted with.
	allowlist ghrepo.Allowlist
}

func newHarness(t *testing.T, config string) *harness {
	return newOwnerHarness(t, config, "Organization", ghrepo.Allowlist{AppID: 1, Repos: []ghrepo.Repo{{FullName: "acme/app"}, {FullName: "acme/open"}}})
}

func newOwnerHarness(t *testing.T, config, owner string, allowlist ghrepo.Allowlist) *harness {
	dir := t.TempDir()
	h := &harness{t: t, dir: dir, config: config, allowlist: allowlist, fake: &fake{t: t, owner: owner, now: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), write: "write",
		repos: []fakeRepo{{1, "acme/app", true}, {2, "acme/open", false}, {3, "acme/unlisted", true}},
		runs:  map[int64]*fakeRun{}, fail: map[string]int{}, lose: map[string]bool{}}}
	h.fake.budget = newFakeBudget()
	h.save(config)
	h.restart()
	t.Cleanup(func() { h.c.Close() })
	return h
}

func (h *harness) save(config string) {
	h.t.Helper()
	if err := os.WriteFile(filepath.Join(h.dir, "fallback.toml"), []byte(config), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

// restart drops everything but the state file and the config file.
func (h *harness) restart() {
	h.t.Helper()
	if h.c != nil {
		h.c.Close()
	}
	c, err := New(Options{
		Allowlist:  h.allowlist,
		Key:        testKey,
		ConfigPath: filepath.Join(h.dir, "fallback.toml"),
		StatePath:  filepath.Join(h.dir, "state.db"),
		Transport:  h.fake,
		Now:        func() time.Time { return h.now },
		Logger:     slog.New(slog.NewTextHandler(&h.logs, nil)),

		BudgetTokenFile: filepath.Join(h.dir, "budget-token"),
	})
	if err != nil {
		h.t.Fatal(err)
	}
	h.c = c
}

func (h *harness) cycle(after time.Duration) {
	h.t.Helper()
	h.now = h.now.Add(after)
	if err := h.c.Cycle(context.Background()); err != nil {
		h.t.Log("cycle:", err)
	}
}

func (h *harness) settle() {
	for range 3 {
		h.cycle(Interval)
	}
}

func (h *harness) states() string {
	h.t.Helper()
	records, err := h.c.store.Records()
	if err != nil {
		h.t.Fatal(err)
	}
	var out []string
	for _, r := range records {
		out = append(out, fmt.Sprintf("%d/%d %s", r.RunID, r.Attempt, r.State))
	}
	return strings.Join(out, ", ")
}

func (h *harness) expect(posts, states string) {
	h.t.Helper()
	if got := strings.Join(h.posts, ", "); got != posts {
		h.t.Errorf("writes = %q, want %q\n%s", got, posts, h.logs.String())
	}
	if got := h.states(); got != states {
		h.t.Errorf("states = %q, want %q\n%s", got, states, h.logs.String())
	}
}

const move = "[default]\nwait = \"60m\"\naction = \"github\"\n"

func TestMovesAfterTheWaitOnly(t *testing.T) {
	h := newHarness(t, move)
	h.add(1, &job{Name: "build"})
	h.cycle(59 * time.Minute)
	h.expect("", "")
	h.cycle(time.Minute)
	h.settle()
	h.expect("cancel 1, rerun 1", "1/1 moved")
}

func TestCancelAndKeep(t *testing.T) {
	h := newHarness(t, "[default]\naction = \"cancel\"\n[repos.\"Acme/App\"]\naction = \"keep\"\n")
	h.add(1, &job{Name: "build"})
	h.cycle(2 * time.Hour)
	h.expect("", "")
	h.save("[default]\naction = \"cancel\"\n")
	h.settle()
	h.expect("cancel 1", "1/1 cancelled")
}

func TestMixedRuns(t *testing.T) {
	h := newHarness(t, move)
	running := h.add(1, &job{Name: "a", Status: "in_progress"}, &job{Name: "b"})
	h.add(2, &job{Name: "a"}, &job{Name: "hosted", Labels: []string{"ubuntu-latest"}})
	h.add(3, &job{Name: "a"}, &job{Name: "native", Labels: []string{"self-hosted", "linux", "host"}})
	h.add(4, &job{Name: "a"}, &job{Name: "gate", Status: "waiting"})
	h.add(5, &job{Name: "done", Status: "completed", Conclusion: "success"}, &job{Name: "b"})
	h.add(6, &job{Name: "a"}).repo = "acme/open"
	h.add(7, &job{Name: "a"}).repo = "acme/unlisted"
	h.cycle(2 * time.Hour)
	h.settle()
	h.expect("cancel 5, rerun-failed-jobs 5", "5/1 moved")

	// The running job ends: the run is taken up in a later cycle.
	done := running.latest().jobs[0]
	done.Status, done.Conclusion, running.latest().status = "completed", "failure", "queued"
	h.posts = nil
	h.settle()
	h.expect("cancel 1, rerun 1", "5/1 moved, 1/1 moved")
}

func TestWaitCountsFromWhenTheJobBecameQueued(t *testing.T) {
	h := newHarness(t, move)
	// behind needs: created long after the run.
	r := h.add(1, &job{Name: "first", Status: "completed", Conclusion: "success"}, &job{Name: "later"})
	r.created = h.now.Add(-5 * time.Hour)
	h.cycle(30 * time.Minute)
	h.expect("", "")
	// an approval gate: the two hours it held the job do not count.
	gated := h.add(2, &job{Name: "deploy", Status: "waiting"})
	gated.latest().status = "waiting"
	h.cycle(0)
	h.now = h.now.Add(2 * time.Hour)
	h.posts = nil
	gated.latest().status, gated.latest().jobs[0].Status = "queued", "queued"
	delete(h.runs, 1)
	h.cycle(0)
	h.expect("", "")
	h.cycle(59 * time.Minute)
	h.expect("", "")
	h.cycle(time.Minute)
	h.expect("cancel 2", "2/1 cancel_sent")
}

func TestJobStartedBetweenTheLastLookAndTheCancel(t *testing.T) {
	h := newHarness(t, move)
	r := h.add(1, &job{Name: "a"}, &job{Name: "b"})
	h.now = h.now.Add(2 * time.Hour)
	reads := 0
	h.onFetch = func(path string) {
		// The token for the cancel is minted after the last look.
		if path == "/app/installations/5/access_tokens" {
			if reads++; reads == 2 {
				j := r.latest().jobs[0]
				j.Status, j.RunnerID = "in_progress", 7
			}
		}
	}
	h.cycle(0)
	h.settle()
	h.expect("cancel 1, rerun 1", "1/1 moved")
	records, _ := h.c.store.Records()
	if !strings.Contains(records[0].Note, "started job was interrupted: a") {
		t.Errorf("note = %q", records[0].Note)
	}
}

func TestLoopGuardAndReturnToSelfHosted(t *testing.T) {
	h := newHarness(t, move)
	r := h.add(1, &job{Name: "build"})
	h.cycle(time.Hour)
	// The workflow lacks the expression.
	h.cycle(Interval)
	for _, j := range r.latest().jobs {
		j.Labels = selfHosted
	}
	h.cycle(Interval)
	h.expect("cancel 1, rerun 1", "1/1 returned_to_self_hosted")
	h.cycle(3 * time.Hour)
	// Not even without any memory.
	h.c.store.db.Exec("DELETE FROM runs")
	h.settle()
	h.expect("cancel 1, rerun 1", "")
}

func TestManualReRunIsMovedAgainUpToThreeTimes(t *testing.T) {
	h := newHarness(t, move)
	r := h.add(1, &job{Name: "build"})
	for range 4 {
		h.cycle(time.Hour)
		h.settle()
		complete(r.latest())
		h.rerun(r, "person", false, true)
	}
	h.expect("cancel 1, rerun 1, cancel 1, rerun 1, cancel 1, rerun 1", "1/1 moved, 1/3 moved, 1/5 moved, 1/7 capped")
}

// Each row of the crash table: stop after a step, start again.
func TestRestarts(t *testing.T) {
	t.Run("intent stored, cancel never sent", func(t *testing.T) {
		h := newHarness(t, move)
		h.add(1, &job{Name: "build"})
		h.now = h.now.Add(time.Hour)
		h.put(StateCancelling)
		h.restart()
		h.settle()
		h.expect("cancel 1, rerun 1", "1/1 moved")
	})
	t.Run("intent stored, a job started meanwhile", func(t *testing.T) {
		h := newHarness(t, move)
		h.add(1, &job{Name: "build", Status: "in_progress"}, &job{Name: "other"})
		h.put(StateCancelling)
		h.cycle(time.Hour)
		h.settle()
		h.expect("", "")
	})
	t.Run("intent stored, then the repository is set to keep", func(t *testing.T) {
		h := newHarness(t, move)
		h.add(1, &job{Name: "build"})
		h.now = h.now.Add(time.Hour)
		h.put(StateCancelling)
		h.save("[repos.\"acme/app\"]\naction = \"keep\"\n")
		h.restart()
		for range unsentTries + 2 {
			h.cycle(Interval)
		}
		h.expect("", "")
	})
	t.Run("cancel sent, answer lost", func(t *testing.T) {
		h := newHarness(t, move)
		h.add(1, &job{Name: "build"})
		h.lose["cancel"] = true
		h.cycle(time.Hour)
		h.expect("cancel 1", "1/1 cancelling")
		h.restart()
		h.settle()
		h.expect("cancel 1, rerun 1", "1/1 moved")
	})
	t.Run("cancel accepted, run still finishing", func(t *testing.T) {
		h := newHarness(t, move)
		r := h.add(1, &job{Name: "build"})
		r.slow = true
		h.cycle(time.Hour)
		h.restart()
		h.settle()
		h.expect("cancel 1", "1/1 cancel_sent")
		complete(r.latest())
		h.settle()
		h.expect("cancel 1, rerun 1", "1/1 moved")
	})
	t.Run("re-run sent, answer lost", func(t *testing.T) {
		h := newHarness(t, move)
		h.add(1, &job{Name: "build"})
		h.lose["rerun"] = true
		h.cycle(time.Hour)
		h.cycle(Interval)
		h.expect("cancel 1, rerun 1", "1/1 rerunning")
		h.restart()
		h.settle()
		h.expect("cancel 1, rerun 1", "1/1 moved")
	})
	t.Run("re-run never arrived", func(t *testing.T) {
		h := newHarness(t, move)
		r := h.add(1, &job{Name: "build"})
		complete(r.latest())
		h.put(StateRerunning)
		h.restart()
		h.settle()
		h.expect("rerun 1", "1/1 moved")
	})
	t.Run("someone else cancelled first", func(t *testing.T) {
		h := newHarness(t, move)
		h.add(1, &job{Name: "build"})
		h.fail["cancel"] = 409
		h.cycle(time.Hour)
		h.settle()
		h.expect("cancel 1", "1/1 abandoned")
	})
	t.Run("a refused re-run is kept, reported, and retried hourly", func(t *testing.T) {
		h := newHarness(t, move)
		h.add(1, &job{Name: "build"})
		h.fail["rerun"] = 403
		h.cycle(time.Hour)
		for range 4 * maxTries {
			h.cycle(Interval)
		}
		var out bytes.Buffer
		if err := Report(&out, h.c.store); err != nil || !strings.Contains(out.String(), "PROBLEM stalled") {
			t.Error(out.String(), err)
		}
		if n := len(h.posts); n > 1+maxTries+4 {
			t.Error("writes:", n)
		}
		delete(h.fail, "rerun")
		for range maxTries + 3 {
			h.cycle(Interval)
		}
		if got := h.states(); got != "1/1 moved" {
			t.Error(got)
		}
	})
	t.Run("lost answer, then a job slips in while another is queued", func(t *testing.T) {
		h := newHarness(t, move)
		r := h.add(1, &job{Name: "a"}, &job{Name: "b"})
		r.slow = true
		h.lose["cancel"] = true
		h.cycle(time.Hour)
		a := r.latest().jobs[0]
		a.Status, a.RunnerID, r.latest().status = "in_progress", 7, "in_progress"
		h.cycle(Interval)
		h.expect("cancel 1", "1/1 cancelling")
		complete(r.latest())
		h.settle()
		h.expect("cancel 1, rerun 1", "1/1 moved")
	})
}

func TestAFailedCancelNeverClaimsSomeoneElsesCancellation(t *testing.T) {
	for name, break_ := range map[string]func(*harness){
		"server error": func(h *harness) { h.fail["cancel"] = 500 },
		"rate limit":   func(h *harness) { h.fail["cancel"], h.body = 403, "secondary rate limit" },
		"no token":     func(h *harness) { h.fake.write = "read" },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, move)
			r := h.add(1, &job{Name: "build"})
			// The installation list still says write when the token is refused.
			h.cycle(time.Minute)
			break_(h)
			h.cycle(time.Hour)
			if got := h.states(); got != "" {
				t.Fatal(got)
			}
			if strings.Contains(h.logs.String(), "refused to cancel") {
				t.Error("taken for a missing permission")
			}
			complete(r.latest())
			h.posts = nil
			h.settle()
			h.expect("", "")
		})
	}
}

func TestAlwaysJobHoldingACancelledRunIsWaitedFor(t *testing.T) {
	h := newHarness(t, move)
	r := h.add(1, &job{Name: "build"})
	r.slow = true
	h.cycle(time.Hour)
	a := r.latest()
	a.jobs[0].Status, a.jobs[0].Conclusion = "completed", "cancelled"
	a.jobs = append(a.jobs, &job{ID: 999, Name: "notify", Status: "queued", Labels: selfHosted})
	for range 5 * maxTries {
		h.cycle(Interval)
	}
	h.expect("cancel 1", "1/1 cancel_sent")
	complete(a)
	h.settle()
	h.expect("cancel 1, rerun 1", "1/1 moved")
}

func TestAHoldInAYoungRunningRunIsNotCounted(t *testing.T) {
	h := newHarness(t, move)
	r := h.add(1, &job{Name: "build", Status: "in_progress"}, &job{Name: "deploy", Status: "pending"})
	h.cycle(0)
	h.cycle(54 * time.Minute)
	a := r.latest()
	a.jobs[0].Status, a.jobs[0].Conclusion = "completed", "success"
	a.jobs[1].Status, a.status = "queued", "queued"
	h.cycle(Interval)
	h.cycle(6 * time.Minute)
	h.expect("", "")
	h.cycle(time.Hour)
	h.settle()
	h.expect("cancel 1, rerun-failed-jobs 1", "1/1 moved")
	if h.unchanged == 0 {
		t.Error("no conditional request was answered 304")
	}
}

func TestJobsSharingAName(t *testing.T) {
	h := newHarness(t, move)
	h.add(1, &job{Name: "x", Status: "completed", Conclusion: "success"}, &job{Name: "x"})
	h.cycle(time.Hour)
	h.settle()
	h.expect("cancel 1, rerun-failed-jobs 1", "1/1 moved")
}

// put writes the row a crash would have left behind for run 1.
func (h *harness) put(state State) {
	h.t.Helper()
	if err := h.c.store.put(Record{RepoID: 1, RunID: 1, Attempt: 1, Repo: "acme/app", State: state, Action: ActionGitHub, Jobs: []string{"build"}, Updated: h.now}); err != nil {
		h.t.Fatal(err)
	}
}

func TestMissingPermissionIsReportedOnceAndNotRetried(t *testing.T) {
	h := newHarness(t, move)
	h.fake.write = "read"
	h.add(1, &job{Name: "build"})
	h.add(2, &job{Name: "build"})
	h.cycle(time.Hour)
	h.settle()
	h.restart()
	h.settle()
	h.expect("", "")
	if n := strings.Count(h.logs.String(), "has not granted"); n != 1 {
		t.Errorf("reported %d times", n)
	}
	var out bytes.Buffer
	if err := Report(&out, h.c.store); err != nil || !strings.Contains(out.String(), "PROBLEM acme/app") {
		t.Errorf("report %q %v", out.String(), err)
	}
	// Once granted, the next look at the installations picks it up.
	h.fake.write = "write"
	h.cycle(discoveryAge)
	h.settle()
	if got := h.states(); got != "1/1 moved, 2/1 moved" && got != "2/1 moved, 1/1 moved" {
		t.Error(got)
	}
	if notices, _ := h.c.store.Notices(); len(notices) != 0 {
		t.Error(notices)
	}
}

func TestRefusedWritePausesTheRepository(t *testing.T) {
	h := newHarness(t, move)
	h.add(1, &job{Name: "build"})
	h.fail["cancel"] = 403
	h.cycle(time.Hour)
	h.settle()
	h.expect("cancel 1", "")
	h.cycle(refusedPause)
	h.expect("cancel 1, cancel 1", "")
	if n := strings.Count(h.logs.String(), "refused to cancel"); n != 1 {
		t.Errorf("reported %d times", n)
	}
}

// The fake refuses any request for the stranger: no token is minted for an
// installation whose owner is not allowlisted.
func TestForeignInstallationIsIgnored(t *testing.T) {
	h := newHarness(t, move)
	// More of them than ten pages hold, all listed before ours.
	for i := range 1100 {
		h.fake.strangers = append(h.fake.strangers, map[string]any{"id": 100 + i, "app_id": 1,
			"account":      map[string]any{"login": fmt.Sprint("stranger-", i), "id": 1000 + i, "type": "Organization"},
			"suspended_at": nil, "permissions": map[string]string{"actions": "write"}})
	}
	h.add(1, &job{Name: "build"})
	h.cycle(time.Hour)
	h.settle()
	if got := h.states(); got != "1/1 moved" {
		t.Error(got)
	}
}

func TestBadConfig(t *testing.T) {
	h := newHarness(t, "[default]\naction = \"cancel\"\n")
	h.cycle(0)
	h.save("[default]\naction = \"githb\"\n")
	h.restart()
	h.add(1, &job{Name: "build"})
	h.cycle(time.Hour)
	h.expect("cancel 1", "1/1 cancel_sent")
	if !strings.Contains(h.logs.String(), "last valid settings stay") {
		t.Error(h.logs.String())
	}

	// Never a valid one: nothing is touched.
	h = newHarness(t, "nonsense =")
	h.add(1, &job{Name: "build"})
	h.cycle(5 * time.Hour)
	h.expect("", "")
}

func TestDryRun(t *testing.T) {
	h := newHarness(t, "dry_run = true\n")
	h.fake.write = "read"
	h.add(1, &job{Name: "build"})
	h.cycle(time.Hour)
	h.settle()
	h.expect("", "")
	if n := strings.Count(h.logs.String(), "would act"); n != 1 {
		t.Errorf("said %d times", n)
	}
}
