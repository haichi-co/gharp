package fallback

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gharp.local/admissionproof/ghrepo"
)

const (
	personal = "github_pat_invented0000000000"
	sha      = "0123456789abcdef0123456789abcdef01234567"
	buildYML = ".github/workflows/build.yml"
)

type fakeBudget struct {
	granted                 map[string]string // beyond actions
	used                    float64           // of the invented 12 dollars
	broken                  bool              // the usage report answers 500
	variables               map[string]string // by repository
	workflows               map[string]string // by file path
	writes                  []string          // variable writes
	asked                   []string          // every request and token permission
	guardStatus             int               // optional route metadata failure
	guardMetadata           map[string]any    // optional route metadata override
	guardRaw                string            // optional malformed route metadata response
	actionGuardStatus       int
	actionGuardMetadata     map[string]any
	actionGuardRaw          string
	actionGuardTransportErr bool
}

func newFakeBudget() fakeBudget {
	return fakeBudget{
		granted:   map[string]string{"organization_administration": "read", "actions_variables": "write", "contents": "read"},
		variables: map[string]string{}, workflows: map[string]string{},
	}
}

func (b *fakeBudget) permissions(actions string) map[string]string {
	out := maps.Clone(b.granted)
	out["actions"] = actions
	return out
}

func (b *fakeBudget) serve(f *fake, w *httptest.ResponseRecorder, req *http.Request) bool {
	path, auth := req.URL.Path, strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
	b.asked = append(b.asked, req.Method+" "+path)
	send := func(status int, v any) bool {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
		return true
	}
	need := func(token string) {
		if auth != token {
			f.t.Fatalf("%s %s with the wrong token %q", req.Method, path, auth)
		}
	}
	if path == "/app/installations/5/access_tokens" {
		raw, _ := io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(raw))
		var body struct {
			IDs         []int64           `json:"repository_ids"`
			Permissions map[string]string `json:"permissions"`
		}
		_ = json.Unmarshal(raw, &body)
		name := ""
		for _, p := range []string{"organization_administration", "actions_variables", "contents"} {
			if body.Permissions[p] != "" {
				name = p
			}
		}
		if name == "" {
			return false
		}
		level := body.Permissions[name]
		b.asked = append(b.asked, "token "+name+":"+level)
		if len(body.Permissions) != 2 {
			f.t.Fatalf("token for %v: one permission beside metadata", body.Permissions)
		}
		if got := b.granted[name]; got != "write" && got != level {
			return send(422, nil)
		}
		out := map[string]any{"token": name + ":" + level, "expires_at": f.now.Add(time.Hour), "permissions": body.Permissions}
		if name != "organization_administration" {
			if len(body.IDs) != 1 {
				f.t.Fatalf("%s token for %d repositories", name, len(body.IDs))
			}
			for _, r := range f.repos {
				if r.id == body.IDs[0] {
					out["repository_selection"] = "selected"
					out["repositories"] = []any{map[string]any{"id": r.id, "full_name": r.name, "owner": map[string]any{"id": 9}}}
				}
			}
		}
		return send(201, out)
	}
	if strings.HasSuffix(path, "/settings/billing/usage") {
		if path == "/users/acme/settings/billing/usage" {
			need(personal)
		} else {
			need("organization_administration:read")
		}
		if b.broken {
			return send(500, nil)
		}
		return send(200, map[string]any{"usageItems": []any{
			map[string]any{"product": "actions", "unitType": "Minutes", "grossAmount": b.used, "repositoryName": "app"},
			map[string]any{"product": "actions", "unitType": "Minutes", "grossAmount": 50.0, "repositoryName": "open"},
		}})
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) < 3 || parts[0] != "repos" {
		return false
	}
	repo := parts[1] + "/" + parts[2]
	switch {
	case len(parts) == 3:
		if auth == "t-write" {
			b.asked = append(b.asked, "action guard "+repo)
			if req.Header.Get("If-None-Match") != "" {
				f.t.Fatal("action guard used cached metadata")
			}
			if b.actionGuardStatus != 0 {
				return send(b.actionGuardStatus, map[string]any{"message": b.actionGuardRaw})
			}
			if b.actionGuardRaw != "" {
				w.WriteHeader(200)
				_, _ = w.Write([]byte(b.actionGuardRaw))
				return true
			}
			if b.actionGuardMetadata != nil {
				return send(200, b.actionGuardMetadata)
			}
		}
		if auth == "actions_variables:write" {
			b.asked = append(b.asked, "route guard "+repo)
			if req.Header.Get("If-None-Match") != "" {
				f.t.Fatal("route guard used cached metadata")
			}
			if b.guardStatus != 0 {
				return send(b.guardStatus, nil)
			}
			if b.guardRaw != "" {
				w.WriteHeader(200)
				_, _ = w.Write([]byte(b.guardRaw))
				return true
			}
			if b.guardMetadata != nil {
				return send(200, b.guardMetadata)
			}
		}
		for _, r := range f.repos {
			if r.name == repo {
				visibility := "public"
				if r.private {
					visibility = "private"
				}
				return send(200, map[string]any{"private": r.private, "visibility": visibility, "id": r.id, "full_name": r.name,
					"owner": map[string]any{"id": 9, "type": f.owner}})
			}
		}
		// A public repository can appear in the budget report even when not
		// installed (the personal-account fixture has only acme/app).
		if repo == "acme/open" {
			return send(200, map[string]any{"private": false, "visibility": "public"})
		}
		return send(404, nil)
	case len(parts) > 4 && parts[3] == "contents":
		need("contents:read")
		file := strings.Join(parts[4:], "/")
		text, ok := b.workflows[file]
		if !ok || req.URL.Query().Get("ref") != sha {
			return send(404, nil)
		}
		return send(200, map[string]any{"encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(text))})
	case len(parts) >= 5 && parts[4] == "variables":
		value, ok := b.variables[repo]
		if req.Method == http.MethodGet {
			if auth != "actions_variables:read" {
				need("actions_variables:write")
			}
			if !ok {
				return send(404, nil)
			}
			return send(200, map[string]any{"name": "GHARP_ROUTE", "value": value})
		}
		need("actions_variables:write")
		var body struct{ Name, Value string }
		_ = json.NewDecoder(req.Body).Decode(&body)
		b.writes = append(b.writes, req.Method+" "+repo+" "+body.Value)
		switch {
		case req.Method == http.MethodPost && !ok:
			b.variables[repo] = body.Value
			return send(201, nil)
		case req.Method == http.MethodPatch && ok:
			b.variables[repo] = body.Value
			return send(204, nil)
		case req.Method == http.MethodDelete && ok:
			delete(b.variables, repo)
			return send(204, nil)
		}
		return send(404, nil)
	}
	return false
}

const budgetOn = "[budget]\nenabled = true\n"

// count is how many requests or token permissions contain part.
func (h *harness) count(part string) int {
	n := 0
	for _, a := range h.fake.budget.asked {
		if strings.Contains(a, part) {
			n++
		}
	}
	return n
}

func (h *harness) writes(want ...string) {
	h.t.Helper()
	if got := h.fake.budget.writes; !slices.Equal(got, want) {
		h.t.Errorf("variable writes %q, want %q\n%s", got, want, h.logs.String())
	}
}

// workflowRun is a run of the build workflow with one waiting gharp job.
func (h *harness) workflowRun(id int64, workflow string) *fakeRun {
	r := h.add(id, &job{Name: "build"})
	r.path, r.sha = buildYML, sha
	if workflow != "" {
		h.fake.budget.workflows[buildYML] = workflow
	}
	return r
}

func TestRouteIsWrittenOnlyOnDifference(t *testing.T) {
	h := newHarness(t, budgetOn)
	h.cycle(0)
	h.settle()
	h.writes("POST acme/app hosted")
	h.fake.budget.used = 9
	h.cycle(time.Minute)
	h.writes("POST acme/app hosted") // not read again within the hour
	h.cycle(time.Hour)
	h.settle()
	h.writes("POST acme/app hosted", "PATCH acme/app self")
	h.restart()
	h.settle()
	h.writes("POST acme/app hosted", "PATCH acme/app self")
	// Changed by hand: corrected at the next look.
	h.fake.budget.variables["acme/app"] = "hosted"
	h.cycle(Interval)
	h.writes("POST acme/app hosted", "PATCH acme/app self", "PATCH acme/app self")

	var out bytes.Buffer
	if err := BudgetReport(&out, h.c.store, h.now); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"acme  state near  used $9.00 of $12.00 (75%)", `acme/app  GHARP_ROUTE "self"  wanted "self"`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("status lacks %q:\n%s", want, out.String())
		}
	}
}

func TestMonthChangeReadsAtOnce(t *testing.T) {
	h := newHarness(t, budgetOn)
	h.now = time.Date(2030, 1, 31, 23, 58, 0, 0, time.UTC)
	h.fake.budget.used = 12
	h.cycle(0)
	h.fake.budget.used = 0
	h.cycle(Interval)
	h.writes("POST acme/app self", "PATCH acme/app hosted")
	if n := h.count("/billing/usage"); n != 2 {
		t.Error("usage reads", n)
	}
}

func TestBudgetDryRunWritesNothing(t *testing.T) {
	h := newHarness(t, "dry_run = true\n"+budgetOn)
	h.cycle(0)
	h.settle()
	h.writes()
	if h.count("actions_variables:write") != 0 {
		t.Error("a write token in dry run")
	}
	if n := strings.Count(h.logs.String(), "would set GHARP_ROUTE"); n != 1 {
		t.Errorf("said %d times\n%s", n, h.logs.String())
	}
}

func TestBudgetOffAsksOnlyActionGuard(t *testing.T) {
	h := newHarness(t, move)
	h.workflowRun(1, "env:\n  GHARP_TIMEOUT: 1\n")
	h.cycle(59 * time.Minute)
	h.expect("", "")
	if n := h.count("action guard acme/app"); n != 0 {
		t.Errorf("action metadata checked before mutation was due: %d", n)
	}
	h.cycle(time.Minute)
	h.settle()
	h.expect("cancel 1, rerun 1", "1/1 moved")
	for _, part := range []string{"billing", "variables", "contents", "organization_administration", "GET /repos/acme/app "} {
		if n := h.count(part); n != 0 {
			t.Errorf("%d requests for %q: %q", n, part, h.fake.budget.asked)
		}
	}
	// The only repository metadata GETs are the freshly scoped action guards,
	// independent of budget mode. No budget visibility scan was introduced.
	if n := h.count("action guard acme/app"); n != 2 {
		t.Errorf("expected one metadata guard per mutation, got %d", n)
	}
	reads := 0
	for _, req := range h.fake.budget.asked {
		if req == "GET /repos/acme/app" {
			reads++
		}
	}
	if reads != 2 {
		t.Errorf("unexpected repository metadata reads: %d", reads)
	}
}

func TestWaitByState(t *testing.T) {
	// The config's own wait, 60 minutes here, is not used.
	for _, c := range []struct {
		name     string
		used     float64
		workflow string
		config   string
		after    time.Duration // the job moves at this age; 0 is at once
		never    bool
	}{
		{name: "under", used: 1},
		{name: "near", used: 9, after: 10 * time.Minute},
		{name: "over", used: 12, never: true},
		{name: "over with a timeout", used: 13, workflow: "env:\n  GHARP_TIMEOUT: \"1\"\n", never: true},
		{name: "keep", used: 1, config: "[default]\naction = \"keep\"\n", never: true},
		{name: "own timeout under", used: 1, workflow: "env:\n  GHARP_TIMEOUT: \"20\" # minutes\n", after: 20 * time.Minute},
		{name: "own timeout near", used: 9, workflow: "env:\n  GHARP_TIMEOUT: 0\n"},
		{name: "expression", used: 9, workflow: "env:\n  GHARP_TIMEOUT: ${{ vars.T }}\n", after: 10 * time.Minute},
		{name: "too long", used: 1, workflow: "env:\n  GHARP_TIMEOUT: 1381\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, c.config+budgetOn)
			h.fake.budget.used = c.used
			h.workflowRun(1, c.workflow)
			switch {
			case c.never:
				h.cycle(0)
				h.cycle(20 * time.Hour)
				h.settle()
				h.expect("", "")
				return
			case c.after > 0:
				h.cycle(0)
				h.cycle(c.after - time.Second)
				h.expect("", "")
				h.cycle(time.Second)
			default:
				h.cycle(0)
			}
			h.settle()
			h.expect("cancel 1, rerun 1", "1/1 moved")
		})
	}
}

func TestBadTimeoutIsSaidOnce(t *testing.T) {
	h := newHarness(t, budgetOn)
	h.fake.budget.used = 9
	h.workflowRun(1, "env:\n  GHARP_TIMEOUT: soon\n")
	h.workflowRun(2, "")
	h.cycle(0)
	h.settle()
	h.restart()
	h.expect("", "")
	if n := strings.Count(h.logs.String(), "GHARP_TIMEOUT not used"); n != 1 {
		t.Errorf("said %d times\n%s", n, h.logs.String())
	}
	if n := h.count("/contents/"); n != 1 {
		t.Error("the file was read", n, "times")
	}
}

func TestRunningJobIsUntouchedWithNoWait(t *testing.T) {
	h := newHarness(t, budgetOn)
	h.add(1, &job{Name: "a", Status: "in_progress"}, &job{Name: "b"})
	h.settle()
	h.expect("", "")
}

func TestMissingPermissionStopsOnlyItsFeature(t *testing.T) {
	t.Run("usage", func(t *testing.T) {
		h := newHarness(t, budgetOn)
		delete(h.fake.budget.granted, "organization_administration")
		h.workflowRun(1, "")
		h.cycle(0)
		h.expect("", "") // near: waits
		h.cycle(10 * time.Minute)
		h.settle()
		h.expect("cancel 1, rerun 1", "1/1 moved")
		h.writes("POST acme/app self")
		if h.count("billing") != 0 || h.count("organization_administration:") != 0 {
			t.Error(h.fake.budget.asked)
		}
	})
	t.Run("variables", func(t *testing.T) {
		for _, level := range []string{"", "read"} {
			h := newHarness(t, budgetOn)
			h.fake.budget.granted["actions_variables"] = level
			h.workflowRun(1, "")
			h.cycle(0)
			h.expect("", "") // no "hosted" to rely on: not moved at once
			h.cycle(10 * time.Minute)
			h.settle()
			h.writes()
			h.expect("cancel 1, rerun 1", "1/1 moved")
			if n := strings.Count(h.logs.String(), "GHARP_ROUTE is not set"); n != 1 {
				t.Error("said", n, "times", h.logs.String())
			}
		}
	})
	t.Run("contents", func(t *testing.T) {
		h := newHarness(t, budgetOn)
		delete(h.fake.budget.granted, "contents")
		h.workflowRun(1, "env:\n  GHARP_TIMEOUT: 600\n")
		h.workflowRun(2, "")
		h.cycle(0)
		h.settle()
		h.writes("POST acme/app hosted")
		if got := h.states(); !strings.Contains(got, "1/1 moved") || !strings.Contains(got, "2/1 moved") {
			t.Error(got)
		}
		if n := strings.Count(h.logs.String(), "GHARP_TIMEOUT is not read"); n != 1 || h.count("contents") != 0 {
			t.Error(n, h.fake.budget.asked)
		}
	})
	// The installation list says yes and the token is refused.
	t.Run("token refused", func(t *testing.T) {
		h := newHarness(t, budgetOn)
		h.cycle(0)
		h.fake.budget.granted["actions_variables"] = "read"
		h.fake.budget.used = 12
		h.workflowRun(1, "")
		h.c.gh.discovered = h.now.Add(time.Hour) // keep the old list
		h.c.gh.repos[0].granted = map[string]string{"actions_variables": "write", "organization_administration": "read"}
		h.cycle(time.Hour)
		h.settle()
		h.writes("POST acme/app hosted")
		if !strings.Contains(h.logs.String(), "refused to set GHARP_ROUTE") {
			t.Error(h.logs.String())
		}
	})
}

func TestFailedUsageReadStopsNothingAndHidesTheToken(t *testing.T) {
	h := newOwnerHarness(t, budgetOn, "User", ghrepo.Allowlist{AppID: 1, Users: []ghrepo.User{{Name: "acme", ID: 9}}})
	h.fake.repos = h.fake.repos[:1]
	h.workflowRun(1, "")

	// No token file, then an empty one: never read, so near.
	h.cycle(0)
	if err := os.WriteFile(filepath.Join(h.dir, "budget-token"), []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.cycle(time.Hour)
	if h.count("billing") != 0 {
		t.Error("read without a token")
	}
	h.writes("POST acme/app self")
	h.settle()
	h.expect("cancel 1, rerun 1", "1/1 moved")

	if err := os.WriteFile(filepath.Join(h.dir, "budget-token"), []byte(personal+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.cycle(time.Hour)
	h.writes("POST acme/app self", "PATCH acme/app hosted")
	h.fake.budget.broken = true
	h.cycle(time.Hour)
	h.writes("POST acme/app self", "PATCH acme/app hosted") // the last state stays
	var out bytes.Buffer
	_ = BudgetReport(&out, h.c.store, h.now)
	_ = Report(&out, h.c.store)
	if !strings.Contains(out.String(), "PROBLEM account acme: usage not read") {
		t.Error(out.String())
	}
	if all := out.String() + h.logs.String(); strings.Contains(all, personal) {
		t.Error("the token was written:", all)
	}
}

func (h *harness) options() Options {
	return Options{Allowlist: h.allowlist, Key: testKey, ConfigPath: filepath.Join(h.dir, "fallback.toml"),
		Transport: h.fake, Now: func() time.Time { return h.now }}
}

func TestPlanAndUndo(t *testing.T) {
	h := newHarness(t, "[budget]\nenabled = false\n")
	var out bytes.Buffer
	if err := BudgetPlan(context.Background(), h.options(), &out); err != nil {
		t.Fatal(err, out.String())
	}
	if want := "acme/app: GHARP_ROUTE unset -> \"hosted\" (acme is under)\n"; out.String() != want {
		t.Errorf("plan %q", out.String())
	}
	h.writes()

	h.save(budgetOn)
	h.cycle(0)
	out.Reset()
	if err := BudgetPlan(context.Background(), h.options(), &out); err != nil || out.Len() != 0 {
		t.Error("second plan:", err, out.String())
	}
	if err := BudgetUndo(context.Background(), h.options(), &out); err == nil || !strings.Contains(err.Error(), "enabled = false") {
		t.Error("undo while enabled:", err)
	}
	h.save("[budget]\nenabled = false\n")
	out.Reset()
	if err := BudgetUndo(context.Background(), h.options(), &out); err != nil || out.String() != "acme/app: GHARP_ROUTE deleted\n" {
		t.Error(err, out.String())
	}
	h.writes("POST acme/app hosted", "DELETE acme/app ")
	out.Reset()
	if err := BudgetUndo(context.Background(), h.options(), &out); err != nil || out.Len() != 0 {
		t.Error("second undo:", err, out.String())
	}
	// The timer, now off, sets nothing again.
	h.settle()
	if len(h.fake.budget.variables) != 0 {
		t.Error(h.fake.budget.variables)
	}

	h.fake.budget.granted["actions_variables"] = "read"
	out.Reset()
	if err := BudgetUndo(context.Background(), h.options(), &out); err == nil || !strings.Contains(out.String(), "PROBLEM acme/app") {
		t.Error("undo without the permission:", err, out.String())
	}
}

func TestParseTimeout(t *testing.T) {
	for file, want := range map[string]struct {
		minutes  int
		set, bad bool
	}{
		"on: push\n":     {},
		"env:\n  A: b\n": {},
		"env:\n  GHARP_TIMEOUT: \"20\"\njobs: {}\n":                     {minutes: 20, set: true},
		"\ufeffenv: # c\r\n  # d\r\n\r\n  'GHARP_TIMEOUT': '0' # e\r\n": {set: true},
		"env:\n  A: |\n    GHARP_TIMEOUT: 5\n  GHARP_TIMEOUT: 1380\n":   {minutes: 1380, set: true},
		"jobs:\n  a:\n    env:\n      GHARP_TIMEOUT: 5\n":               {},
		"env:\n  A: ${{ env.GHARP_TIMEOUT }}\n":                         {},
		"env: {}\njobs:\n  a:\n    env:\n      B: 1\n":                  {},
		"env:\n  GHARP_TIMEOUT: 1381\n":                                 {bad: true},
		"env:\n  GHARP_TIMEOUT: -1\n":                                   {bad: true},
		"env:\n  GHARP_TIMEOUT: 1.5\n":                                  {bad: true},
		"env:\n  GHARP_TIMEOUT: 010\n":                                  {bad: true},
		"env:\n  GHARP_TIMEOUT: \"20'\n":                                {bad: true},
		"env:\n  GHARP_TIMEOUT:\n":                                      {bad: true},
		"env:\n  GHARP_TIMEOUT: 2\n    0\n":                             {bad: true},
		"env:\n  GHARP_TIMEOUT: 2\n  GHARP_TIMEOUT: 3\n":                {bad: true},
		"env: { GHARP_TIMEOUT: 20 }\n":                                  {bad: true},
		"env:\n  { GHARP_TIMEOUT: 20 }\n":                               {bad: true},
		"env: {\n  GHARP_TIMEOUT: 20 }\n":                               {bad: true},
		"env:\n  GHARP_TIMEOUT: 20\nenv:\n  GHARP_TIMEOUT: 30\nx: 1\n":  {bad: true},
	} {
		minutes, set, err := parseTimeout([]byte(file))
		if (err != nil) != want.bad || minutes != want.minutes || set != want.set {
			t.Errorf("%q: %d %v %v", file, minutes, set, err)
		}
	}
	if maxTimeout != 1380 {
		t.Error(maxTimeout)
	}
}

// A run cancelled below the included amount must not be re-run on GitHub's
// runners after the account has reached it.
func TestRerunIsHeldWhileOver(t *testing.T) {
	h := newHarness(t, budgetOn)
	h.fake.budget.used = 9
	r := h.add(1, &job{Name: "build"})
	r.slow = true
	h.cycle(0)
	h.cycle(10 * time.Minute)
	h.expect("cancel 1", "1/1 cancel_sent")

	h.fake.budget.used = 12
	h.cycle(time.Hour)
	complete(r.latest())
	h.restart()
	for range giveUpTries + 2 {
		h.cycle(Interval)
	}
	h.expect("cancel 1", "1/1 rerunning")
	var out bytes.Buffer
	if err := Report(&out, h.c.store); err != nil || strings.Count(out.String(), heldBack) != 1 || !strings.Contains(out.String(), "PROBLEM held") {
		t.Error(out.String(), err)
	}

	// The amount is raised, or the month changes: re-run once.
	h.fake.budget.used = 0
	h.cycle(time.Hour)
	h.settle()
	h.expect("cancel 1, rerun 1", "1/1 moved")
	records, _ := h.c.store.Records()
	if records[0].Note != "" {
		t.Errorf("note = %q", records[0].Note)
	}
}

// Someone re-runs the held run by hand: it is theirs from then on.
func TestHeldRunReRunByHandIsLeftAlone(t *testing.T) {
	h := newHarness(t, budgetOn)
	h.fake.budget.used = 12
	r := h.add(1, &job{Name: "build"})
	complete(r.latest())
	h.put(StateRerunning)
	h.cycle(0)
	h.expect("", "1/1 rerunning")
	h.fake.rerun(r, "person", false, true)
	h.settle()
	h.expect("", "1/1 abandoned")
}

func TestPublicTransitionDoesNotWriteVariable(t *testing.T) {
	h := newHarness(t, budgetOn)
	h.cycle(0)
	h.writes("POST acme/app hosted")
	// The same ID and installation persist; the repo becomes public, and its
	// owner sets their own routing variable before the 15m discovery refresh.
	h.fake.repos[0].private = false
	h.fake.budget.variables["acme/app"] = "self"
	h.cycle(Interval)
	h.writes("POST acme/app hosted")
	if got := h.fake.budget.variables["acme/app"]; got != "self" {
		t.Fatalf("public repository variable overwritten: %q", got)
	}
}

func TestRouteWriteRequiresFreshPrivateMetadata(t *testing.T) {
	correct := func() map[string]any {
		return map[string]any{"id": int64(1), "full_name": "acme/app", "private": true,
			"visibility": "private", "owner": map[string]any{"id": 9}}
	}
	for _, tc := range []struct {
		name   string
		status int
		change func(map[string]any)
	}{
		{"public", 0, func(m map[string]any) { m["private"] = false; m["visibility"] = "public" }},
		{"internal", 0, func(m map[string]any) { m["visibility"] = "internal" }},
		{"missing visibility", 0, func(m map[string]any) { delete(m, "visibility") }},
		{"missing private", 0, func(m map[string]any) { delete(m, "private") }},
		{"different ID", 0, func(m map[string]any) { m["id"] = 2 }},
		{"different name", 0, func(m map[string]any) { m["full_name"] = "acme/other" }},
		{"different owner", 0, func(m map[string]any) { m["owner"] = map[string]any{"id": 10} }},
		{"denied", 403, nil}, {"missing", 404, nil}, {"failed", 500, nil}, {"rate limited", 429, nil}, {"not modified", 304, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, budgetOn)
			h.fake.budget.guardStatus = tc.status
			h.fake.budget.guardMetadata = correct()
			if tc.change != nil {
				tc.change(h.fake.budget.guardMetadata)
			}
			h.cycle(0)
			h.writes()
			if h.count("route guard acme/app") != 1 || !strings.Contains(h.logs.String(), "private visibility not verified") {
				t.Fatal(h.fake.budget.asked, h.logs.String())
			}
			h.fake.budget.guardStatus = 0
			h.fake.budget.guardMetadata = correct()
			h.cycle(Interval)
			h.writes("POST acme/app hosted")
			h.settle()
			if h.count("route guard acme/app") != 2 {
				t.Fatal("guard repeated with no drift", h.fake.budget.asked)
			}
		})
	}
}

func TestUndoChecksPrivateMetadataAfterDiscovery(t *testing.T) {
	h := newHarness(t, "[budget]\nenabled = false\n")
	h.fake.budget.variables["acme/app"] = "hosted"
	h.fake.onFetch = func(path string) {
		if path == "/repos/acme/app" {
			h.fake.repos[0].private = false
		}
	}
	var out bytes.Buffer
	if err := BudgetUndo(context.Background(), h.options(), &out); err == nil ||
		!strings.Contains(out.String(), "private visibility not verified") {
		t.Fatal(err, out.String())
	}
	h.writes()
	if h.fake.budget.variables["acme/app"] != "hosted" {
		t.Fatal("public route deleted")
	}
}

func TestRouteGuardRejectsAmbiguousMetadata(t *testing.T) {
	for _, raw := range []string{
		`{"id":1,"full_name":"acme/app","private":false,"PRIVATE":true,"visibility":"private","owner":{"id":9}}`,
		`{"id":1,"full_name":"acme/app","private":true,"visibility":"public","Visibility":"private","owner":{"id":9}}`,
		`{"id":1,"full_name":"acme/app","private":true,"visibility":"private","owner":{"id":10,"id":9}}`,
		`{"id":1,"full_name":"acme/app","private":null,"visibility":"private","owner":{"id":9}}`,
		`{broken`,
	} {
		h := newHarness(t, budgetOn)
		h.fake.budget.guardRaw = raw
		h.cycle(0)
		h.writes()
		if h.count("route guard acme/app") != 1 {
			t.Fatal(h.fake.budget.asked)
		}
	}
}
