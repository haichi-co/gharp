package fixture

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Repo is one repository the fake GitHub knows. Each owner, an organization
// unless Personal is set, has its own selected-repository installation of App 55.
type Repo struct {
	InstallationID, OwnerID, ID int64
	FullName                    string
	Personal                    bool
}

// OwnerType is the owner's type as GitHub spells it.
func (r Repo) OwnerType() string {
	if r.Personal {
		return "User"
	}
	return "Organization"
}

// GitHub is a fake api.github.com used as an HTTP transport. Tests change
// answers per route with Override. Lock guards the answer fields.
type GitHub struct {
	sync.Mutex
	t     testing.TB
	now   func() time.Time
	calls []string
	// Grants are the permissions of each installation token request.
	Grants []map[string]string
	Repos  []Repo
	Job    map[string]any // Answer for any job of the first repository.
	Runs   map[string][]int64
	Jobs   map[int64][]any
	// Runners are the registered runners of the first repository. Deleted lists
	// the IDs the broker deleted; AfterDelete may change Runners in response.
	Runners     []Runner
	Deleted     []int64
	AfterDelete func(id int64)
	Override    func(route string, out map[string]any) (int, map[string]any)
}

// Runner is one registered self-hosted runner.
type Runner struct {
	ID   int64
	Name string
	Busy bool
}

// NewGitHub knows installation 30 of organization 10 with haichi-co/repo (20).
func NewGitHub(t testing.TB, now func() time.Time) *GitHub {
	return &GitHub{t: t, now: now, Repos: []Repo{{InstallationID: 30, OwnerID: 10, ID: 20, FullName: "haichi-co/repo"}},
		Runs: map[string][]int64{}, Jobs: map[int64][]any{}, Job: JobAnswer(1, 500, "queued", 0, "")}
}

// JobAnswer is one job of haichi-co/repo as GitHub reports it.
func JobAnswer(jobID, runID int64, status string, runner int64, name string) map[string]any {
	out := map[string]any{"id": jobID, "run_id": runID, "run_attempt": 1, "status": status,
		"run_url": "https://api.github.com/repos/haichi-co/repo/actions/runs/" + strconv.FormatInt(runID, 10),
		"labels":  []string{"self-hosted", "Linux", "ubuntu", "gharp", "trusted"}, "runner_id": nil, "runner_name": nil}
	if runner != 0 {
		out["runner_id"], out["runner_name"] = runner, name
	}
	return out
}

func (g *GitHub) RoundTrip(r *http.Request) (*http.Response, error) {
	g.Lock()
	defer g.Unlock()
	if r.URL.Scheme != "https" || r.URL.Host != "api.github.com" {
		g.t.Error("unexpected destination", r.URL)
	}
	path, query := r.URL.Path, r.URL.Query()
	g.calls = append(g.calls, r.Method+" "+path)
	status, out, route := http.StatusOK, map[string]any{}, ""
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	var repo Repo
	for _, v := range g.Repos {
		if path == "/repos/"+v.FullName || strings.HasPrefix(path, "/repos/"+v.FullName+"/") ||
			path == "/app/installations/"+strconv.FormatInt(v.InstallationID, 10) && repo.ID == 0 {
			repo = v
		}
	}
	owner := map[string]any{"id": repo.OwnerID, "type": repo.OwnerType()}
	switch {
	case repo.ID != 0 && len(parts) == 3 && parts[0] == "app":
		route = "installation"
		out = map[string]any{"id": repo.InstallationID, "app_id": 55, "account": owner, "repository_selection": "selected", "suspended_at": nil}
	case r.Method == http.MethodPost && len(parts) == 4 && parts[0] == "app" && parts[3] == "access_tokens":
		route = "token"
		var in struct {
			IDs         []int64           `json:"repository_ids"`
			Permissions map[string]string `json:"permissions"`
		}
		body, _ := io.ReadAll(r.Body)
		i := -1
		if json.Unmarshal(body, &in) == nil && len(in.IDs) == 1 {
			i = slices.IndexFunc(g.Repos, func(v Repo) bool {
				return v.ID == in.IDs[0] && strconv.FormatInt(v.InstallationID, 10) == parts[2]
			})
		}
		if i < 0 {
			g.t.Error("unexpected token request", path, string(body))
			status = http.StatusUnprocessableEntity
			break
		}
		repo = g.Repos[i]
		g.Grants = append(g.Grants, in.Permissions)
		status = http.StatusCreated
		out = map[string]any{"token": "installation-token", "expires_at": g.now().Add(time.Hour), "permissions": maps.Clone(in.Permissions),
			"repository_selection": "selected", "repositories": []any{map[string]any{"id": repo.ID, "full_name": repo.FullName, "owner": map[string]any{"id": repo.OwnerID}}}}
	case repo.ID != 0 && len(parts) == 4 && parts[3] == "installation":
		route = "repo-installation"
		out = map[string]any{"id": repo.InstallationID}
	case repo.ID != 0 && len(parts) == 3 && parts[0] == "repos":
		route = "repository"
		out = map[string]any{"id": repo.ID, "full_name": repo.FullName, "private": true, "visibility": "private", "owner": owner}
	case repo.ID != 0 && len(parts) == 6 && parts[4] == "jobs":
		route, out = "job", maps.Clone(g.Job)
		id, _ := strconv.ParseInt(parts[5], 10, 64)
		out["id"] = id
		out["run_url"] = strings.Replace(out["run_url"].(string), g.Repos[0].FullName, repo.FullName, 1)
	case repo.ID != 0 && len(parts) == 5 && parts[4] == "runs":
		route = "runs"
		page, _ := strconv.Atoi(query.Get("page"))
		list := []any{}
		for i, run := range g.Runs[query.Get("status")] {
			if i >= (page-1)*100 && i < page*100 {
				list = append(list, map[string]any{"id": run})
			}
		}
		out = map[string]any{"total_count": len(g.Runs[query.Get("status")]), "workflow_runs": list}
	case repo.ID != 0 && len(parts) == 7 && parts[6] == "jobs":
		route = "run-jobs"
		if query.Get("filter") != "all" {
			g.t.Error("attempts filtered", r.URL.RawQuery)
		}
		run, _ := strconv.ParseInt(parts[5], 10, 64)
		page, _ := strconv.Atoi(query.Get("page"))
		all := g.Jobs[run]
		out = map[string]any{"total_count": len(all), "jobs": append([]any{}, all[min((page-1)*100, len(all)):min(page*100, len(all))]...)}
	case repo.ID != 0 && strings.HasSuffix(path, "/actions/runners/registration-token"):
		route, status = "registration", http.StatusCreated
		out = map[string]any{"token": "registration-secret", "expires_at": g.now().Add(time.Hour)}
	case repo.ID != 0 && len(parts) == 5 && parts[4] == "runners" && r.Method == http.MethodGet:
		route = "runners"
		page, _ := strconv.Atoi(query.Get("page"))
		list := []any{}
		for i, v := range g.Runners {
			if i >= (page-1)*100 && i < page*100 {
				list = append(list, map[string]any{"id": v.ID, "name": v.Name})
			}
		}
		out = map[string]any{"total_count": len(g.Runners), "runners": list}
	case repo.ID != 0 && len(parts) == 6 && parts[4] == "runners":
		id, _ := strconv.ParseInt(parts[5], 10, 64)
		i := slices.IndexFunc(g.Runners, func(v Runner) bool { return v.ID == id })
		route, status = "runner", http.StatusNotFound
		switch {
		case r.Method == http.MethodGet && i >= 0:
			status, out = http.StatusOK, map[string]any{"id": id, "name": g.Runners[i].Name, "busy": g.Runners[i].Busy}
		case r.Method == http.MethodDelete:
			route = "runner-delete"
			g.Deleted = append(g.Deleted, id)
			if i >= 0 {
				status = http.StatusNoContent
				g.Runners = slices.Delete(g.Runners, i, i+1)
				if g.AfterDelete != nil {
					g.AfterDelete(id)
				}
			}
		case r.Method != http.MethodGet:
			g.t.Error("unexpected call", r.Method, path)
		}
	default:
		g.t.Error("unexpected call", r.Method, path)
		status = http.StatusNotFound
	}
	if g.Override != nil {
		if code, body := g.Override(route, out); code != 0 {
			status, out = code, body
		}
	}
	w := httptest.NewRecorder()
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
	return w.Result(), nil
}

// Calls lists requests as "METHOD /path".
func (g *GitHub) Calls() []string {
	g.Lock()
	defer g.Unlock()
	return slices.Clone(g.calls)
}

// Count counts requests whose path ends with suffix.
func (g *GitHub) Count(suffix string) int {
	n := 0
	for _, call := range g.Calls() {
		if strings.HasSuffix(call, suffix) {
			n++
		}
	}
	return n
}
