package broker_test

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"gharp.local/admissionproof/fixture"
	"gharp.local/admissionproof/ghrepo"
	"gharp.local/admissionproof/protocol"
)

var (
	userEntry = ghrepo.User{Name: "Some-User", ID: 50}
	userRepo  = ghrepo.Repo{FullName: personal.FullName, ID: 60, OwnerType: "User", OwnerID: 50}
)

// newPersonalEnv lists one user account or repository and nothing else.
func newPersonalEnv(t *testing.T, users []ghrepo.User, orgs []ghrepo.Org, repos ...ghrepo.Repo) *env {
	t.Helper()
	e := newEnv(t)
	e.allowlist.Users, e.allowlist.Orgs, e.allowlist.Repos = users, orgs, repos
	e.writeAllowlist()
	e.start()
	return e
}

func (e *env) launch(repo fixture.Repo) {
	e.t.Helper()
	body := queued(repo, 1)
	if code := e.send("workflow_job", "d1", webhookSecret, body); code != http.StatusAccepted {
		e.t.Fatal(code, e.github.Calls())
	}
	e.assertLaunched(repo, 1, body)
	if !e.held().Receipt.Identity.Personal && repo.Personal {
		e.t.Fatal("receipt lost the owner type")
	}
}

// A user's repository is admitted, launched on a runner registered to that one
// repository, bound, settled and followed by the next job.
func TestPersonalRepositoryRunsJobs(t *testing.T) {
	for name, c := range map[string]struct {
		users []ghrepo.User
		repos []ghrepo.Repo
	}{
		"user entry":       {users: []ghrepo.User{userEntry}},
		"repository entry": {repos: []ghrepo.Repo{userRepo}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newPersonalEnv(t, c.users, nil, c.repos...)
			e.launch(personal)
			e.finishJobIn(personal)
			if got := e.deletes(); !slices.Equal(got, []string{"DELETE /repos/some-user/repo/actions/runners/1234"}) {
				t.Fatal("deletes", got)
			}
			e.github.Lock()
			e.github.Job = fixture.JobAnswer(1, 500, "queued", 0, "")
			e.github.Runs, e.github.Jobs = map[string][]int64{}, map[int64][]any{}
			e.github.Unlock()
			next := sibling
			if c.users == nil {
				// A repository entry admits that repository only.
				if code := e.send("workflow_job", "d2", webhookSecret, queued(sibling, 2)); code != http.StatusOK || e.held() != nil {
					t.Fatal("sibling admitted", code)
				}
				next = personal
			}
			if code := e.send("workflow_job", "d3", webhookSecret, queued(next, 3)); code != http.StatusAccepted || e.github.Count("/registration-token") != 2 {
				t.Fatal("next job", code, e.github.Calls())
			}
		})
	}
}

func TestPersonalRepositoryMismatchIsDenied(t *testing.T) {
	asOrg := func(r fixture.Repo) fixture.Repo { r.Personal = !r.Personal; return r }
	for name, c := range map[string]struct {
		users []ghrepo.User
		orgs  []ghrepo.Org
		repos []ghrepo.Repo
		repo  fixture.Repo // What the delivery says; personal by default.
		// What GitHub answers differently.
		route string
		patch object
		asked bool
	}{
		"organization entry for a user":             {orgs: []ghrepo.Org{{Name: "some-user", ID: 50}}},
		"plain repository entry":                    {repos: []ghrepo.Repo{{FullName: personal.FullName, ID: 60}}},
		"user entry for an organization":            {users: []ghrepo.User{{Name: "haichi-co", ID: 10}}, repo: mainRepo},
		"user repository entry for an organization": {repos: []ghrepo.Repo{{FullName: mainRepo.FullName, OwnerType: "User", OwnerID: 10}}, repo: mainRepo},
		"wrong user ID":                             {users: []ghrepo.User{{Name: "some-user", ID: 51}}},
		"wrong owner ID":                            {repos: []ghrepo.Repo{{FullName: personal.FullName, OwnerType: "User", OwnerID: 51}}},
		"delivery calls the user an organization":   {orgs: []ghrepo.Org{{Name: "some-user", ID: 50}}, repo: asOrg(personal), asked: true},
		"GitHub says organization": {users: []ghrepo.User{userEntry}, route: "repository",
			patch: object{"owner": object{"id": 50, "type": "Organization"}}, asked: true},
		"made public": {users: []ghrepo.User{userEntry}, route: "repository",
			patch: object{"private": false, "visibility": "public"}, asked: true},
		"transferred": {users: []ghrepo.User{userEntry}, route: "repository",
			patch: object{"owner": object{"id": 999, "type": "User"}}, asked: true},
		"suspended": {users: []ghrepo.User{userEntry}, route: "installation",
			patch: object{"suspended_at": time.Now()}, asked: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newPersonalEnv(t, c.users, c.orgs, c.repos...)
			if c.repo.ID == 0 {
				c.repo = personal
			}
			if c.route != "" {
				e.override(c.route, 0, c.patch)
			}
			// 503 is GitHub contradicting itself: still nothing admitted.
			if code := e.send("workflow_job", "d1", webhookSecret, queued(c.repo, 1)); code != http.StatusOK && code != http.StatusServiceUnavailable {
				t.Fatal("status", code, e.github.Calls())
			}
			if asked := len(e.github.Calls()) > 0; asked != c.asked {
				t.Error("GitHub calls", e.github.Calls())
			}
			if c.route != "" && e.overridden.Load() == 0 {
				t.Error("the denying answer was never served", e.github.Calls())
			}
			e.assertNothing()
		})
	}
}

// A running job's repository that stops qualifying loses the runner.
func TestPersonalRepositoryLosesService(t *testing.T) {
	removal := func(body object) func(*env) {
		return func(e *env) {
			kind := "installation"
			if body["repositories_removed"] != nil {
				kind = "installation_repositories"
			}
			e.send(kind, "removal", webhookSecret, fixture.JSON(body))
		}
	}
	for name, lose := range map[string]func(*env){
		"removed from the installation": removal(object{"action": "removed", "installation": object{"id": 40},
			"repositories_removed": []any{object{"id": personal.ID}}}),
		"App uninstalled": removal(object{"action": "deleted",
			"installation": object{"id": 40, "account": object{"id": 50, "login": "some-user", "type": "User"}}}),
		"delivery says another owner type": func(e *env) {
			other := personal
			other.Personal = false
			e.send("workflow_job", "converted", webhookSecret, fixture.JSON(event("in_progress", other,
				object{"id": 1, "labels": labels, "run_id": 500, "run_attempt": 1, "runner_id": 1234, "runner_name": jobName(1)})))
		},
		"made public": func(e *env) { e.override("repository", 0, object{"private": false, "visibility": "public"}) },
		// The token GitHub mints names the new owner.
		"transferred": func(e *env) {
			e.override("token", http.StatusCreated, object{"repositories": []any{object{"id": personal.ID, "full_name": personal.FullName, "owner": object{"id": 999}}}})
		},
		// GitHub keeps the account's ID and now calls it an organization.
		"account converted to an organization": func(e *env) {
			e.github.Lock()
			defer e.github.Unlock()
			e.github.Override = func(route string, out map[string]any) (int, map[string]any) {
				owner := object{"id": 50, "type": "Organization"}
				switch route {
				case "installation":
					out["account"] = owner
				case "repository":
					out["owner"] = owner
				default:
					return 0, nil
				}
				return http.StatusOK, out
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newPersonalEnv(t, []ghrepo.User{userEntry}, nil)
			e.launch(personal)
			lose(e)
			for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				if l := e.held(); l == nil || l.Phase == protocol.Quarantined {
					return
				}
				if time.Now().After(deadline) {
					t.Fatalf("job keeps its runner: %+v", e.held())
				}
			}
		})
	}
}
