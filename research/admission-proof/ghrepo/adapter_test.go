package ghrepo_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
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

func allowlist() ghrepo.Allowlist {
	return ghrepo.Allowlist{AppID: 55, Repos: []ghrepo.Repo{{FullName: "Haichi-Co/Repo", ID: 20}}}
}

type obj = map[string]any

func newGitHub(t *testing.T) *fixture.GitHub {
	return fixture.NewGitHub(t, func() time.Time { return now })
}

func adapter(t *testing.T, g *fixture.GitHub, clock time.Time) *ghrepo.Adapter {
	t.Helper()
	return adapterFor(t, g, clock, allowlist())
}

func adapterFor(t *testing.T, g *fixture.GitHub, clock time.Time, list ghrepo.Allowlist) *ghrepo.Adapter {
	t.Helper()
	a, err := ghrepo.New(ghrepo.Config{Allowlist: list, Key: testKey, Transport: g, Now: func() time.Time { return clock }})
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

// both applies whichever change matches the route.
func both(a, b func(string, obj) (int, obj)) func(string, obj) (int, obj) {
	return func(r string, out obj) (int, obj) {
		if status, body := a(r, out); status != 0 {
			return status, body
		}
		return b(r, out)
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
		g.Runs["in_progress"], g.Jobs[500] = []int64{500}, []any{fixture.JobAnswer(7, 500, "in_progress", 9, "runner")}
		g.Override = set(route, "total_count", 2)
		scan, err := adapter(t, g, now).FindAssignments(context.Background(), id, 9, time.Time{})
		if err != nil || scan.Complete || len(scan.Candidates) != 0 {
			t.Error(route, scan, err)
		}
	}
}

func TestShiftingListCountIsIncomplete(t *testing.T) {
	g := newGitHub(t)
	g.Runs["in_progress"] = []int64{500}
	for i := range 101 {
		g.Jobs[500] = append(g.Jobs[500], fixture.JobAnswer(int64(1000+i), 500, "in_progress", 9, "runner"))
	}
	pages := 0
	g.Override = func(route string, out obj) (int, obj) {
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
		Selected: true, ObservedAt: now}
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
	if !slices.EqualFunc(g.Grants, grants, maps.Equal[map[string]string, map[string]string]) {
		t.Fatal("wrong permissions", g.Grants)
	}
}

func TestReportsDriftForTheGatewayToDeny(t *testing.T) {
	for name, c := range map[string]struct {
		change func(string, obj) (int, obj)
		check  func(protocol.ScopeSnapshot) bool
	}{
		"public":             {set("repository", "private", false), func(v protocol.ScopeSnapshot) bool { return v.Visibility != "private" }},
		"internal":           {set("repository", "visibility", "internal"), func(v protocol.ScopeSnapshot) bool { return v.Visibility == "internal" }},
		"other app":          {set("installation", "app_id", 56), func(v protocol.ScopeSnapshot) bool { return v.AppID == 56 }},
		"replaced repo":      {set("repository", "id", 21), func(v protocol.ScopeSnapshot) bool { return v.Identity != id }},
		"renamed repo":       {set("repository", "full_name", "haichi-co/renamed"), func(v protocol.ScopeSnapshot) bool { return v.Identity != id }},
		"other installation": {set("installation", "id", 31), func(v protocol.ScopeSnapshot) bool { return v.Identity != id }},
	} {
		g := newGitHub(t)
		g.Override = c.change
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
		"not selected":         {fail("token", 422), scope, 3},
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
		g.Override = c.change
		err := c.call(adapter(t, g, now))
		if err == nil || g.Count("") != c.calls {
			t.Error(name, err, g.Calls())
		} else if strings.Contains(err.Error(), "upstream-detail") || strings.Contains(err.Error(), "secret") {
			t.Error(name, "leaked response", err)
		}
	}
}

func TestUnlistedIdentityMakesNoCall(t *testing.T) {
	ctx := context.Background()
	other, otherOrg := id, id
	other.FullName = "haichi-co/other"
	otherOrg.FullName = "other-org/repo"
	for name, c := range map[string]struct {
		id   proof.Identity
		list ghrepo.Allowlist
	}{
		"other name":    {other, allowlist()},
		"other org":     {otherOrg, allowlist()},
		"wrong repo id": {id, ghrepo.Allowlist{AppID: 55, Repos: []ghrepo.Repo{{FullName: "haichi-co/repo", ID: 21}}}},
		"renamed repo":  {id, ghrepo.Allowlist{AppID: 55, Repos: []ghrepo.Repo{{FullName: "haichi-co/old", ID: 20}}}},
		"wrong org id":  {id, ghrepo.Allowlist{AppID: 55, Orgs: []ghrepo.Org{{Name: "haichi-co", ID: 11}}}},
		"empty":         {id, ghrepo.Allowlist{AppID: 55}},
	} {
		g := newGitHub(t)
		a := adapterFor(t, g, now, c.list)
		r := receipt()
		r.Identity = c.id
		_, e1 := a.ObserveScope(ctx, c.id)
		_, e2 := a.ObserveJob(ctx, c.id, 1)
		_, e3 := a.FindAssignments(ctx, c.id, 9, time.Time{})
		_, e4 := a.Mint(ctx, r)
		if e1 == nil || e2 == nil || e3 == nil || e4 == nil || g.Count("") != 0 {
			t.Error(name, e1, e2, e3, e4, g.Calls())
		}
	}
	// Positive controls: an organization entry, with or without its ID, reaches GitHub.
	for name, list := range map[string]ghrepo.Allowlist{
		"org":         {AppID: 55, Orgs: []ghrepo.Org{{Name: "Haichi-Co"}}},
		"org with id": {AppID: 55, Orgs: []ghrepo.Org{{Name: "haichi-co", ID: 10}}},
	} {
		g := newGitHub(t)
		if _, err := adapterFor(t, g, now, list).ObserveScope(ctx, id); err != nil || g.Count("") == 0 {
			t.Error(name, err)
		}
	}
	g := newGitHub(t)
	r := receipt()
	r.AppID = 56
	if _, err := adapter(t, g, now).Mint(ctx, r); err == nil || g.Count("") != 0 {
		t.Error("foreign app receipt", g.Calls())
	}
}

func TestAssignmentScanBounds(t *testing.T) {
	ctx := context.Background()
	filler := func(n int) (out []any) {
		for i := range n {
			out = append(out, fixture.JobAnswer(int64(1000+i), 500, "queued", 0, ""))
		}
		return out
	}
	find := func(g *fixture.GitHub) protocol.AssignmentScan {
		t.Helper()
		scan, err := adapter(t, g, now).FindAssignments(ctx, id, 9, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		return scan
	}
	g := newGitHub(t)
	g.Runs["in_progress"], g.Runs["queued"] = []int64{500}, []int64{500}
	g.Jobs[500] = append(filler(100), fixture.JobAnswer(7, 500, "in_progress", 9, "runner"))
	scan := find(g)
	if !scan.Complete || len(scan.Candidates) != 1 || scan.Candidates[0].JobID != 7 || scan.Candidates[0].RunnerName != "runner" {
		t.Fatal("paginated job not found exactly once", scan)
	}

	g = newGitHub(t)
	for run := range int64(7) { // Four run lists and six job pages fit the budget.
		g.Runs["in_progress"] = append(g.Runs["in_progress"], 600+run)
	}
	g.Jobs[600] = []any{fixture.JobAnswer(7, 600, "in_progress", 9, "runner")}
	if scan = find(g); scan.Complete || len(scan.Candidates) != 0 {
		t.Fatal("page budget exceeded but complete", scan)
	}

	g = newGitHub(t)
	g.Runs["in_progress"] = []int64{500}
	g.Jobs[500] = filler(1001)
	if scan = find(g); scan.Complete {
		t.Fatal("too many jobs but complete")
	}

	if scan = find(newGitHub(t)); !scan.Complete || len(scan.Candidates) != 0 {
		t.Fatal("empty scan", scan)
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
	if err = gate.ReplacePolicy(ctx, allowlist().Policy()); err != nil {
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
		t.Fatal("not admitted", code, g.Calls())
	}
	held, err := store.Current(ctx)
	if err != nil || held == nil || held.Phase != protocol.Running {
		t.Fatal("not running", held, err)
	}
	g.Lock()
	g.Job = fixture.JobAnswer(1, 500, "in_progress", held.RunnerID, name)
	g.Runs["in_progress"], g.Jobs[500] = []int64{500}, []any{g.Job}
	g.Unlock()
	if err = supervisor.Reconcile(ctx, owner, held.Key, 0); err != nil {
		t.Fatal(err)
	}
	if held, err = store.Current(ctx); err != nil || held == nil || held.Phase != protocol.Running {
		t.Fatal("verified assignment quarantined", held, err)
	}
	mints := 0
	for _, c := range g.Calls() {
		if strings.HasSuffix(c, "/registration-token") {
			mints++
		}
	}
	if mints != 1 || !slices.Contains(g.Calls(), "GET /repos/haichi-co/repo/actions/runs/500/jobs") {
		t.Fatal("expected one mint and a discovery scan", g.Calls())
	}
}

func lease(runnerID int64, name string) protocol.Lease {
	return protocol.Lease{Receipt: receipt(), RunnerID: runnerID,
		Manifest: &protocol.LaunchManifest{Request: proof.LaunchRequest{RunnerName: name}}}
}

func TestRemoveDeletesOnlyTheLeasesRunner(t *testing.T) {
	// A matching name alone does not prove ownership: refused, nothing deleted.
	g := newGitHub(t)
	g.Runners = []fixture.Runner{{ID: 1, Name: "pool-1x"}, {ID: 2, Name: "pool-1"}, {ID: 3, Name: "other"}}
	if _, err := adapter(t, g, now).Remove(context.Background(), lease(0, "pool-1")); err == nil || len(g.Deleted) != 0 || len(g.Runners) != 3 {
		t.Fatal(err, g.Deleted, g.Runners)
	}
	// The lease's own ID is deleted and confirmed; the other runners stay.
	listed, err := adapter(t, g, now).Remove(context.Background(), lease(2, "pool-1"))
	if err != nil || !listed || !slices.Equal(g.Deleted, []int64{2}) || len(g.Runners) != 2 {
		t.Fatal(listed, err, g.Deleted, g.Runners)
	}
	// Already gone: nothing is deleted, and the answer is still confirmed.
	listed, err = adapter(t, g, now).Remove(context.Background(), lease(2, "pool-1"))
	if err != nil || listed || len(g.Deleted) != 1 {
		t.Fatal(listed, err, g.Deleted)
	}
	// No runner ID and no such name: absent from two complete scans.
	g = newGitHub(t)
	g.Runners = []fixture.Runner{{ID: 1, Name: "pool-1x"}}
	if listed, err = adapter(t, g, now).Remove(context.Background(), lease(0, "pool-9")); err != nil || listed || len(g.Deleted) != 0 || g.Count("/actions/runners") != 2 {
		t.Fatal(listed, err, g.Deleted, g.Calls())
	}
}

// runnersN lists n runners with IDs 1..n, all named "pool-<id>".
func runnersN(n int) []fixture.Runner {
	var out []fixture.Runner
	for i := range n {
		out = append(out, fixture.Runner{ID: int64(i + 1), Name: "pool-" + strconv.Itoa(i+1)})
	}
	return out
}

// appearsOnSecondList adds a runner to the listing the second time it is read.
func appearsOnSecondList(g *fixture.GitHub, add fixture.Runner) func(string, obj) (int, obj) {
	lists := 0
	return func(route string, out obj) (int, obj) {
		if route == "runners" {
			lists++
			if lists == 2 {
				g.Runners = append(g.Runners, add)
				out["runners"] = append(out["runners"].([]any), obj{"id": add.ID, "name": add.Name})
				out["total_count"] = len(g.Runners)
			}
		}
		return 0, nil
	}
}

func TestRemoveConfirmsRunnerOnSecondPage(t *testing.T) {
	g := newGitHub(t)
	g.Runners = runnersN(101)
	listed, err := adapter(t, g, now).Remove(context.Background(), lease(101, "pool-101"))
	if err != nil || !listed || !slices.Equal(g.Deleted, []int64{101}) || len(g.Runners) != 100 {
		t.Fatal(listed, err, g.Deleted, len(g.Runners))
	}
}

func TestRemoveRefusesRepeatedIDAcrossPages(t *testing.T) {
	g := newGitHub(t)
	g.Runners = runnersN(100)
	lists := 0
	g.Override = func(route string, out obj) (int, obj) {
		if route == "runners" {
			lists++
			out["total_count"] = 101
			if lists == 2 {
				out["runners"] = []any{obj{"id": 1, "name": "pool-1"}}
			}
		}
		return 0, nil
	}
	if _, err := adapter(t, g, now).Remove(context.Background(), lease(101, "pool-101")); err == nil || len(g.Deleted) != 0 {
		t.Fatal(err, g.Deleted)
	}
}

func TestRemoveRefusesAmbiguityAndIncompleteAnswers(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		runners []fixture.Runner
		lease   protocol.Lease
		fail    func(string, obj) (int, obj)
	}{
		"two with the name":     {runners: []fixture.Runner{{ID: 1, Name: "n"}, {ID: 2, Name: "n"}}, lease: lease(0, "n")},
		"id and name disagree":  {runners: []fixture.Runner{{ID: 7, Name: "n"}}, lease: lease(8, "n")},
		"id under another name": {runners: []fixture.Runner{{ID: 7, Name: "m"}}, lease: lease(7, "n")},
		"list error":            {runners: []fixture.Runner{{ID: 7, Name: "n"}}, lease: lease(7, "n"), fail: fail("runners", 500)},
		"delete refused":        {runners: []fixture.Runner{{ID: 7, Name: "n"}}, lease: lease(7, "n"), fail: fail("runner-delete", 422)},
		"no manifest":           {lease: protocol.Lease{Receipt: receipt(), RunnerID: 7}},
		"unbound with the name": {runners: []fixture.Runner{{ID: 7, Name: "n"}}, lease: lease(0, "n")},
		"zero runner ID":        {runners: []fixture.Runner{{ID: 0, Name: "n"}}, lease: lease(0, "n")},
		"empty runner name":     {runners: []fixture.Runner{{ID: 7, Name: ""}}, lease: lease(7, "n")},
		"over-limit page": {lease: lease(7, "n"), fail: func(route string, out obj) (int, obj) {
			if route == "runners" {
				var list []any
				for i := range 101 {
					list = append(list, obj{"id": i + 1, "name": "x"})
				}
				out["runners"], out["total_count"] = list, 101
			}
			return 0, nil
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			g := newGitHub(t)
			g.Runners, g.Override = c.runners, c.fail
			if _, err := adapter(t, g, now).Remove(ctx, c.lease); err == nil {
				t.Fatal("settled")
			}
			if name != "delete refused" && len(g.Deleted) != 0 {
				t.Fatal("deleted", g.Deleted)
			}
		})
	}
	// A listing cut short is unknown, not empty.
	g := newGitHub(t)
	g.Override = func(route string, out obj) (int, obj) {
		if route == "runners" {
			out["total_count"] = 5
		}
		return 0, nil
	}
	if _, err := adapter(t, g, now).Remove(ctx, lease(0, "n")); err == nil {
		t.Fatal("short list settled")
	}
	// A runner that comes back after its deletion is not confirmed.
	g = newGitHub(t)
	g.Runners = []fixture.Runner{{ID: 7, Name: "n"}}
	g.AfterDelete = func(id int64) { g.Runners = append(g.Runners, fixture.Runner{ID: id, Name: "n"}) }
	if _, err := adapter(t, g, now).Remove(ctx, lease(7, "n")); err == nil {
		t.Fatal("reappeared runner settled")
	}
	// Absent by ID (404) and then reappearing under the same name with another ID.
	g = newGitHub(t)
	g.Override = appearsOnSecondList(g, fixture.Runner{ID: 8, Name: "n"})
	if _, err := adapter(t, g, now).Remove(ctx, lease(7, "n")); err == nil || len(g.Deleted) != 0 {
		t.Fatal("different-ID reappearance settled", err, g.Deleted)
	}
	// The same ID reappearing before the second list is not confirmed either.
	g = newGitHub(t)
	g.Override = appearsOnSecondList(g, fixture.Runner{ID: 7, Name: "n"})
	if _, err := adapter(t, g, now).Remove(ctx, lease(7, "n")); err == nil || len(g.Deleted) != 0 {
		t.Fatal("same-ID reappearance settled", err, g.Deleted)
	}
}

func TestRemoveRefusesUnlistedRepository(t *testing.T) {
	g := newGitHub(t)
	other := lease(7, "n")
	other.Receipt.Identity.FullName, other.Receipt.Identity.RepoID = "haichi-co/other", 99
	if _, err := adapter(t, g, now).Remove(context.Background(), other); err == nil || len(g.Calls()) != 0 {
		t.Fatal(err, g.Calls())
	}
}

func TestRunnerBusyNeedsAClearAnswer(t *testing.T) {
	g := newGitHub(t)
	a := adapter(t, g, now)
	g.Runners = []fixture.Runner{{ID: 2, Name: "pool-1", Busy: true}, {ID: 3, Name: "pool-3"}}
	for id, want := range map[int64]bool{2: true, 3: false, 4: false} { // 4 is absent.
		if busy, err := a.RunnerBusy(context.Background(), lease(id, "pool-1")); err != nil || busy != want {
			t.Fatal(id, busy, err)
		}
	}
	if _, err := a.RunnerBusy(context.Background(), lease(0, "pool-1")); err == nil {
		t.Fatal("answered without a runner ID")
	}
	for name, answer := range map[string]struct {
		status int
		body   obj
	}{
		"error":   {500, obj{}},
		"no busy": {200, obj{"id": 2, "name": "pool-1"}},
		"other":   {200, obj{"id": 9, "name": "pool-1", "busy": false}},
	} {
		g.Override = func(route string, _ obj) (int, obj) {
			if route == "runner" {
				return answer.status, answer.body
			}
			return 0, nil
		}
		if busy, err := a.RunnerBusy(context.Background(), lease(2, "pool-1")); err == nil {
			t.Fatal(name, "answered", busy)
		}
	}
}

// Only a clear answer says the access is gone. Anything else is unknown, which
// must not remove a running job (#110).
func TestOnlyAClearAnswerLosesScope(t *testing.T) {
	for name, c := range map[string]struct {
		change func(string, obj) (int, obj)
		lost   bool
	}{
		"App uninstalled":         {fail("installation", 404), true},
		"suspended":               {set("installation", "suspended_at", now), true},
		"repository removed":      {both(fail("token", 422), fail("repo-installation", 404)), true},
		"token request spammed":   {fail("token", 422), false},
		"unconfirmed removal":     {both(fail("token", 422), fail("repo-installation", 500)), false},
		"installation not found":  {fail("token", 404), true},
		"bad App credential":      {fail("installation", 401), false},
		"rate limited":            {fail("token", 403), false},
		"too many requests":       {fail("installation", 429), false},
		"server error":            {fail("token", 500), false},
		"repository read missing": {fail("repository", 404), false},
		"job missing":             {fail("job", 404), false},
	} {
		g := newGitHub(t)
		g.Override = c.change
		a := adapter(t, g, now)
		_, err := a.ObserveScope(context.Background(), id)
		if name == "job missing" {
			_, err = a.ObserveJob(context.Background(), id, 7)
		}
		if err == nil || errors.Is(err, protocol.ErrScopeLost) != c.lost {
			t.Error(name, err)
		}
	}
}
