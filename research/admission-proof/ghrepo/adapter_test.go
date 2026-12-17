package ghrepo_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	proof "gharp.local/admissionproof"
	"gharp.local/admissionproof/fixture"
	"gharp.local/admissionproof/ghrepo"
	"gharp.local/admissionproof/protocol"
)

var testKey = func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
}()

var now = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

var id = proof.Identity{OrgID: 10, RepoID: 20, InstallationID: 30, FullName: "haichi-co/repo"}

func records() ghrepo.Records {
	return ghrepo.Records{AppID: 55, Repositories: []ghrepo.Record{{InstallationID: 30, OwnerID: 10, RepositoryID: 20,
		FullName: "haichi-co/repo", ReviewedBy: "operator", ReviewedAt: now.Add(-time.Hour), ExpiresAt: now.Add(24 * time.Hour)}}}
}

type obj = map[string]any

// github is a fake api.github.com. Tests change answers per route.
type github struct {
	t        *testing.T
	mu       sync.Mutex
	calls    []string
	grants   []map[string]string
	job      obj
	runs     map[string][]int64
	jobs     map[int64][]any
	override func(route string, out obj) (int, obj)
}

func newGitHub(t *testing.T) *github {
	return &github{t: t, runs: map[string][]int64{}, jobs: map[int64][]any{}, job: jobAnswer(1, 500, "queued", 0, "")}
}

func jobAnswer(jobID, runID int64, status string, runner int64, name string) obj {
	out := obj{"id": jobID, "run_id": runID, "run_attempt": 1, "status": status,
		"run_url": "https://api.github.com/repos/haichi-co/repo/actions/runs/" + strconv.FormatInt(runID, 10),
		"labels":  []string{"self-hosted", "Linux", "trusted", "pilot-only"}, "runner_id": nil, "runner_name": nil}
	if runner != 0 {
		out["runner_id"], out["runner_name"] = runner, name
	}
	return out
}

func (g *github) RoundTrip(r *http.Request) (*http.Response, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if r.URL.Scheme != "https" || r.URL.Host != "api.github.com" {
		g.t.Error("unexpected destination", r.URL)
	}
	path, query := r.URL.Path, r.URL.Query()
	g.calls = append(g.calls, r.Method+" "+path)
	status, out, route := http.StatusOK, obj{}, ""
	switch {
	case path == "/app/installations/30":
		route = "installation"
		out = obj{"id": 30, "app_id": 55, "account": obj{"id": 10, "type": "Organization"}, "repository_selection": "selected", "suspended_at": nil}
	case path == "/app/installations/30/access_tokens":
		route = "token"
		var in struct {
			IDs         []int64           `json:"repository_ids"`
			Permissions map[string]string `json:"permissions"`
		}
		body, _ := io.ReadAll(r.Body)
		if json.Unmarshal(body, &in) != nil || !slices.Equal(in.IDs, []int64{20}) {
			g.t.Error("unexpected token request", string(body))
		}
		g.grants = append(g.grants, in.Permissions)
		status = http.StatusCreated
		out = obj{"token": "installation-token", "expires_at": now.Add(time.Hour), "permissions": maps.Clone(in.Permissions),
			"repository_selection": "selected", "repositories": []any{obj{"id": 20, "full_name": "haichi-co/repo", "owner": obj{"id": 10}}}}
	case path == "/repos/haichi-co/repo":
		route = "repository"
		out = obj{"id": 20, "full_name": "haichi-co/repo", "private": true, "visibility": "private", "owner": obj{"id": 10, "type": "Organization"}}
	case path == "/repos/haichi-co/repo/actions/jobs/1":
		route, out = "job", maps.Clone(g.job)
	case path == "/repos/haichi-co/repo/actions/runs":
		route = "runs"
		page, _ := strconv.Atoi(query.Get("page"))
		list := []any{}
		for i, run := range g.runs[query.Get("status")] {
			if i >= (page-1)*100 && i < page*100 {
				list = append(list, obj{"id": run})
			}
		}
		out = obj{"total_count": len(g.runs[query.Get("status")]), "workflow_runs": list}
	case strings.HasSuffix(path, "/jobs"):
		route = "run-jobs"
		if query.Get("filter") != "all" {
			g.t.Error("attempts filtered", r.URL.RawQuery)
		}
		run, _ := strconv.ParseInt(strings.Split(path, "/")[6], 10, 64)
		page, _ := strconv.Atoi(query.Get("page"))
		all := g.jobs[run]
		out = obj{"total_count": len(all), "jobs": append([]any{}, all[min((page-1)*100, len(all)):min(page*100, len(all))]...)}
	case path == "/repos/haichi-co/repo/actions/runners/registration-token":
		route, status = "registration", http.StatusCreated
		out = obj{"token": "registration-secret", "expires_at": now.Add(time.Hour)}
	default:
		g.t.Error("unexpected call", r.Method, path)
		status = http.StatusNotFound
	}
	if g.override != nil {
		if code, body := g.override(route, out); code != 0 {
			status, out = code, body
		}
	}
	w := httptest.NewRecorder()
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
	return w.Result(), nil
}

func (g *github) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.calls)
}

func adapter(t *testing.T, g *github, clock time.Time) *ghrepo.Adapter {
	t.Helper()
	a, err := ghrepo.New(ghrepo.Config{Records: records(), Key: testKey, Transport: g, Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func receipt() protocol.Receipt { return protocol.Receipt{JobID: 1, AppID: 55, Identity: id} }

// set replaces one field of one route's successful answer.
func set(route, key string, value any) func(string, obj) (int, obj) {
	return func(r string, out obj) (int, obj) {
		if r != route {
			return 0, nil
		}
		out[key] = value
		if route == "token" || route == "registration" {
			return http.StatusCreated, out
		}
		return http.StatusOK, out
	}
}

func fail(route string, status int) func(string, obj) (int, obj) {
	return func(r string, _ obj) (int, obj) {
		if r != route {
			return 0, nil
		}
		return status, obj{"message": "upstream-detail"}
	}
}

// drop removes one field of one route's successful answer.
func drop(route, key string) func(string, obj) (int, obj) {
	return func(r string, out obj) (int, obj) {
		if r != route {
			return 0, nil
		}
		delete(out, key)
		return http.StatusOK, out
	}
}

func TestShortListsAreIncomplete(t *testing.T) {
	for _, route := range []string{"runs", "run-jobs"} {
		g := newGitHub(t)
		g.runs["in_progress"], g.jobs[500] = []int64{500}, []any{jobAnswer(7, 500, "in_progress", 9, "runner")}
		g.override = set(route, "total_count", 2)
		scan, err := adapter(t, g, now).FindAssignments(context.Background(), id, 9, time.Time{})
		if err != nil || scan.Complete || len(scan.Candidates) != 0 {
			t.Error(route, scan, err)
		}
	}
}

func TestShiftingListCountIsIncomplete(t *testing.T) {
	g := newGitHub(t)
	g.runs["in_progress"] = []int64{500}
	for i := range 101 {
		g.jobs[500] = append(g.jobs[500], jobAnswer(int64(1000+i), 500, "in_progress", 9, "runner"))
	}
	pages := 0
	g.override = func(route string, out obj) (int, obj) {
		if route != "run-jobs" {
			return 0, nil
		}
		if pages++; pages == 1 {
			out["total_count"] = 200 // Drops to 101 on the second page.
		}
		return http.StatusOK, out
	}
	scan, err := adapter(t, g, now).FindAssignments(context.Background(), id, 9, time.Time{})
	if err != nil || scan.Complete || len(scan.Candidates) != 0 || pages != 2 {
		t.Fatal(scan.Complete, len(scan.Candidates), pages, err)
	}
}

func TestObservationsAndCredentialSeparation(t *testing.T) {
	g := newGitHub(t)
	a := adapter(t, g, now)
	ctx := context.Background()
	scope, err := a.ObserveScope(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	want := protocol.ScopeSnapshot{Identity: id, AppID: 55, AccountID: 10, OwnerType: "Organization", Visibility: "private",
		Selection: "selected", Selected: true, RepoRunnerAllowed: true, TrustDigest: records().Policy(1).Entries[0].Digest, ObservedAt: now}
	if scope != want {
		t.Fatalf("%+v", scope)
	}
	v, err := a.ObserveJob(ctx, id, 1)
	if err != nil || v.Status != "queued" || v.RunnerID != 0 || v.RunnerName != "" || v.RunID != 500 || v.Identity != id || v.AppID != 55 {
		t.Fatal(v, err)
	}
	secret, err := a.Mint(ctx, receipt())
	if err != nil || string(secret.Value) != "registration-secret" || !secret.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatal(err)
	}
	grants := []map[string]string{
		{"metadata": "read"},
		{"metadata": "read", "actions": "read"},
		{"metadata": "read", "administration": "write"},
	}
	if !slices.EqualFunc(g.grants, grants, maps.Equal[map[string]string, map[string]string]) {
		t.Fatal("wrong permissions", g.grants)
	}
}

func TestReportsDriftForTheGatewayToDeny(t *testing.T) {
	for name, c := range map[string]struct {
		change func(string, obj) (int, obj)
		check  func(protocol.ScopeSnapshot) bool
	}{
		"public":             {set("repository", "private", false), func(v protocol.ScopeSnapshot) bool { return v.Visibility != "private" }},
		"internal":           {set("repository", "visibility", "internal"), func(v protocol.ScopeSnapshot) bool { return v.Visibility == "internal" }},
		"all repositories":   {set("installation", "repository_selection", "all"), func(v protocol.ScopeSnapshot) bool { return v.Selection == "all" }},
		"suspended":          {set("installation", "suspended_at", now), func(v protocol.ScopeSnapshot) bool { return v.Suspended }},
		"other app":          {set("installation", "app_id", 56), func(v protocol.ScopeSnapshot) bool { return v.AppID == 56 }},
		"replaced repo":      {set("repository", "id", 21), func(v protocol.ScopeSnapshot) bool { return v.Identity != id }},
		"renamed repo":       {set("repository", "full_name", "haichi-co/renamed"), func(v protocol.ScopeSnapshot) bool { return v.Identity != id }},
		"other installation": {set("installation", "id", 31), func(v protocol.ScopeSnapshot) bool { return v.Identity != id }},
	} {
		g := newGitHub(t)
		g.override = c.change
		v, err := adapter(t, g, now).ObserveScope(context.Background(), id)
		if err != nil || !c.check(v) {
			t.Error(name, v, err)
		}
	}
}

func TestFailuresAreUnavailableAndNeverRetried(t *testing.T) {
	ctx := context.Background()
	scope := func(a *ghrepo.Adapter) error { _, err := a.ObserveScope(ctx, id); return err }
	job := func(a *ghrepo.Adapter) error { _, err := a.ObserveJob(ctx, id, 1); return err }
	scan := func(a *ghrepo.Adapter) error { _, err := a.FindAssignments(ctx, id, 9, time.Time{}); return err }
	mint := func(a *ghrepo.Adapter) error { _, err := a.Mint(ctx, receipt()); return err }
	for name, c := range map[string]struct {
		change func(string, obj) (int, obj)
		call   func(*ghrepo.Adapter) error
		calls  int
	}{
		"suspension omitted":   {drop("installation", "suspended_at"), scope, 1},
		"runner id omitted":    {drop("job", "runner_id"), job, 2},
		"runner name omitted":  {drop("job", "runner_name"), job, 2},
		"duplicate alias":      {set("job", "Runner_ID", 5), job, 2},
		"run total null":       {set("runs", "total_count", nil), scan, 2},
		"run total omitted":    {drop("runs", "total_count"), scan, 2},
		"not installed":        {fail("installation", 404), scope, 1},
		"not selected":         {fail("token", 422), scope, 2},
		"rate limited":         {fail("repository", 429), scope, 3},
		"owner mismatch":       {set("repository", "owner", obj{"id": 11, "type": "Organization"}), scope, 3},
		"broader token":        {set("token", "repository_selection", "all"), scope, 2},
		"job forbidden":        {fail("job", 403), job, 2},
		"job missing":          {fail("job", 404), job, 2},
		"job server error":     {fail("job", 500), job, 2},
		"job redirect":         {fail("job", 301), job, 2},
		"wrong job":            {set("job", "id", 2), job, 2},
		"job from other repo":  {set("job", "run_url", "https://api.github.com/repos/evil/repo/actions/runs/500"), job, 2},
		"runs rate limited":    {fail("runs", 403), scan, 2},
		"runs malformed":       {set("runs", "workflow_runs", nil), scan, 2},
		"mint refused":         {fail("registration", 403), mint, 2},
		"mint ambiguous":       {fail("registration", 502), mint, 2},
		"mint empty":           {set("registration", "token", ""), mint, 2},
		"mint expired":         {set("registration", "expires_at", now.Add(-time.Second)), mint, 2},
		"renamed before mint":  {set("token", "repositories", []any{obj{"id": 20, "full_name": "haichi-co/Repo", "owner": obj{"id": 10}}}), mint, 1},
		"write token withheld": {set("token", "permissions", obj{"metadata": "read"}), mint, 1},
	} {
		g := newGitHub(t)
		g.override = c.change
		err := c.call(adapter(t, g, now))
		if err == nil || g.count() != c.calls {
			t.Error(name, err, g.calls)
		} else if strings.Contains(err.Error(), "upstream-detail") || strings.Contains(err.Error(), "secret") {
			t.Error(name, "leaked response", err)
		}
	}
}

func TestUntrustedIdentityMakesNoCall(t *testing.T) {
	ctx := context.Background()
	other, foreign := id, id
	other.FullName = "haichi-co/other"
	foreign.InstallationID = 31
	for name, c := range map[string]struct {
		id    proof.Identity
		clock time.Time
	}{"not yet reviewed": {id, now.Add(-2 * time.Hour)}, "other name": {other, now}, "other installation": {foreign, now}, "expired": {id, now.Add(24 * time.Hour)}} {
		g := newGitHub(t)
		a := adapter(t, g, c.clock)
		r := receipt()
		r.Identity = c.id
		_, e1 := a.ObserveScope(ctx, c.id)
		_, e2 := a.ObserveJob(ctx, c.id, 1)
		_, e3 := a.FindAssignments(ctx, c.id, 9, time.Time{})
		_, e4 := a.Mint(ctx, r)
		if e1 == nil || e2 == nil || e3 == nil || e4 == nil || g.count() != 0 {
			t.Error(name, e1, e2, e3, e4, g.calls)
		}
	}
	g := newGitHub(t)
	r := receipt()
	r.AppID = 56
	if _, err := adapter(t, g, now).Mint(ctx, r); err == nil || g.count() != 0 {
		t.Error("foreign app receipt", g.calls)
	}
}

func TestAssignmentScanBounds(t *testing.T) {
	ctx := context.Background()
	filler := func(n int) (out []any) {
		for i := range n {
			out = append(out, jobAnswer(int64(1000+i), 500, "queued", 0, ""))
		}
		return out
	}
	find := func(g *github) protocol.AssignmentScan {
		t.Helper()
		scan, err := adapter(t, g, now).FindAssignments(ctx, id, 9, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		return scan
	}
	g := newGitHub(t)
	g.runs["in_progress"], g.runs["queued"] = []int64{500}, []int64{500}
	g.jobs[500] = append(filler(100), jobAnswer(7, 500, "in_progress", 9, "runner"))
	scan := find(g)
	if !scan.Complete || len(scan.Candidates) != 1 || scan.Candidates[0].JobID != 7 || scan.Candidates[0].RunnerName != "runner" {
		t.Fatal("paginated job not found exactly once", scan)
	}

	g = newGitHub(t)
	for run := range int64(7) { // Four run lists and six job pages fit the budget.
		g.runs["in_progress"] = append(g.runs["in_progress"], 600+run)
	}
	g.jobs[600] = []any{jobAnswer(7, 600, "in_progress", 9, "runner")}
	if scan = find(g); scan.Complete || len(scan.Candidates) != 0 {
		t.Fatal("page budget exceeded but complete", scan)
	}

	g = newGitHub(t)
	g.runs["in_progress"] = []int64{500}
	g.jobs[500] = filler(1001)
	if scan = find(g); scan.Complete {
		t.Fatal("too many jobs but complete")
	}

	if scan = find(newGitHub(t)); !scan.Complete || len(scan.Candidates) != 0 {
		t.Fatal("empty scan", scan)
	}
}

func TestRecordsFailClosed(t *testing.T) {
	entry := `{"installationId":30,"ownerId":10,"repositoryId":20,"fullName":"haichi-co/repo","reviewedBy":"me","reviewedAt":"2026-01-01T00:00:00Z","expiresAt":"2026-02-01T00:00:00Z"}`
	good := `{"appId":55,"repositories":[` + entry + `]}`
	r, err := ghrepo.ParseRecords(strings.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	changed := r.Repositories[0]
	changed.ReviewedBy = "someone else"
	if r.Repositories[0].Digest() == changed.Digest() {
		t.Fatal("changed review kept its digest")
	}
	for name, raw := range map[string]string{
		"unknown field": strings.Replace(good, `"appId":55`, `"appId":55,"digest":"x"`, 1),
		"no reviewer":   strings.Replace(good, `"me"`, `" "`, 1),
		"never expires": strings.Replace(good, `,"expiresAt":"2026-02-01T00:00:00Z"`, ``, 1),
		"already over":  strings.Replace(good, `2026-02-01`, `2025-01-01`, 1),
		"bad name":      strings.Replace(good, `haichi-co/repo`, `haichi-co/..`, 1),
		"duplicate":     strings.Replace(good, entry, entry+","+entry, 1),
		"no app":        strings.Replace(good, `"appId":55`, `"appId":0`, 1),
	} {
		if _, err := ghrepo.ParseRecords(strings.NewReader(raw)); err == nil {
			t.Error(name, "accepted")
		}
	}
}

// The real gateway and supervisor admit, mint and bind through the adapter.
func TestGatewayAdmitsMintsAndBindsThroughAdapter(t *testing.T) {
	h := fixture.NewRepository(t)
	g := newGitHub(t)
	a := adapter(t, g, h.Now)
	ctx := context.Background()
	store, err := protocol.Provision(ctx, filepath.Join(t.TempDir(), "broker.db"), "adapter-fixture")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	clock := func() time.Time { return h.Now }
	gate, supervisor, owner, err := protocol.RecoverGateway(ctx, store, h.Config, a, fixture.RepositoryTiming, a, &fixture.ReconcileBackend{}, clock, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err = gate.ReplacePolicy(ctx, records().Policy(1)); err != nil {
		t.Fatal(err)
	}
	command, err := protocol.NewCommandAdapter(supervisor, h.Config.Namespace)
	if err != nil {
		t.Fatal(err)
	}
	name := h.Config.Namespace + "1-1234abcd"
	request := proof.LaunchRequest{RepoURL: "https://github.com/" + id.FullName, RunnerName: name, ContainerName: name,
		Labels: strings.Join(h.Config.Labels, ","), Image: h.Config.Image}
	handler := gate.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := command.Launch(r.Context(), owner, request, "adapter-lease", "adapter-request"); err != nil {
			t.Error(err)
		}
		w.WriteHeader(202)
	}))
	if code := h.Post(handler, "workflow_job", "delivery", h.Body(1, "queued")).Code; code != 202 {
		t.Fatal("not admitted", code, g.calls)
	}
	held, err := store.Current(ctx)
	if err != nil || held == nil || held.Phase != protocol.Running {
		t.Fatal("not running", held, err)
	}
	g.mu.Lock()
	g.job = jobAnswer(1, 500, "in_progress", held.RunnerID, name)
	g.runs["in_progress"], g.jobs[500] = []int64{500}, []any{g.job}
	g.mu.Unlock()
	if err = supervisor.Reconcile(ctx, owner, held.Key, 0); err != nil {
		t.Fatal(err)
	}
	if held, err = store.Current(ctx); err != nil || held == nil || held.Phase != protocol.Running {
		t.Fatal("verified assignment quarantined", held, err)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	mints := 0
	for _, c := range g.calls {
		if strings.HasSuffix(c, "/registration-token") {
			mints++
		}
	}
	if mints != 1 || !slices.Contains(g.calls, "GET /repos/haichi-co/repo/actions/runs/500/jobs") {
		t.Fatal("expected one mint and a discovery scan", g.calls)
	}
}
