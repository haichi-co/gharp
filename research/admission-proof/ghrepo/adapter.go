package ghrepo

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	proof "gharp.local/admissionproof"
	"gharp.local/admissionproof/ghapi"
	"gharp.local/admissionproof/protocol"
)

const (
	pageSize = 100
	// The accepted contract's scan budget. Exceeding it is "unknown", not "no".
	scanPages = 10
	scanJobs  = 1000
)

var (
	errUnavailable = errors.New("GitHub observation unavailable")
	errUntrusted   = errors.New("repository is not on the allowlist")

	// Run states that can hold a job already bound to a runner.
	activeRuns = []string{"queued", "in_progress", "waiting", "pending"}

	readScope  = map[string]string{"metadata": "read"}
	readJobs   = map[string]string{"metadata": "read", "actions": "read"}
	readAdmin  = map[string]string{"metadata": "read", "administration": "read"}
	writeAdmin = map[string]string{"metadata": "read", "administration": "write"}
)

// Config assembles an Adapter. Transport and Now are optional.
type Config struct {
	Allowlist Allowlist
	Key       *rsa.PrivateKey
	Transport http.RoundTripper
	Now       func() time.Time
}

// Adapter holds the App key, including its write authority, and must run apart
// from the upstream manager and from the read-only mediator. Every call mints a
// fresh single-repository token; nothing is cached or retried.
type Adapter struct {
	appID  int64
	app    *ghapi.App
	now    func() time.Time
	policy protocol.RepoPolicy
}

var (
	_ protocol.RepoAuthority = (*Adapter)(nil)
	_ protocol.Issuer        = (*Adapter)(nil)
)

// New validates the allowlist and key.
func New(c Config) (*Adapter, error) {
	if err := c.Allowlist.validate(); err != nil {
		return nil, err
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	app, err := ghapi.NewApp(c.Allowlist.AppID, c.Key, c.Transport, c.Now)
	if err != nil {
		return nil, err
	}
	return &Adapter{appID: c.Allowlist.AppID, app: app, now: c.Now, policy: c.Allowlist.Policy()}, nil
}

// trusted refuses, without calling GitHub, an identity the allowlist omits.
func (a *Adapter) trusted(id proof.Identity) error {
	if !a.policy.Allows(id) {
		return errUntrusted
	}
	return nil
}

// token asks GitHub for one listed repository. Success shows that the
// installation reaches it and that it still has the name the webhook gave.
func (a *Adapter) token(ctx context.Context, id proof.Identity, permissions map[string]string) (string, error) {
	if err := a.trusted(id); err != nil {
		return "", err
	}
	token, err := a.app.InstallationToken(ctx, ghapi.Installation{
		InstallationID: id.InstallationID, OwnerID: id.OrgID,
		Repositories: []ghapi.Repository{{ID: id.RepoID, FullName: id.FullName}},
	}, permissions)
	// GitHub refuses with 404 for an installation that is gone. A 422 can also
	// mean too many requests, so it counts only once GitHub confirms that the App
	// is not installed on the repository.
	if lost(err, http.StatusNotFound) || errors.Is(err, ghapi.ErrMismatch) ||
		lost(err, http.StatusUnprocessableEntity) && a.uninstalled(ctx, id) {
		return "", protocol.ErrScopeLost
	}
	if err != nil || len(token.Repositories) != 1 {
		return "", errUnavailable
	}
	// GitHub's spelling must equal the identity exactly.
	if token.Repositories[0].FullName != id.FullName {
		return "", protocol.ErrScopeLost
	}
	return token.Value, nil
}

// uninstalled is true only when GitHub clearly says the App is not installed
// on the repository.
func (a *Adapter) uninstalled(ctx context.Context, id proof.Identity) bool {
	jwt, err := a.app.JWT()
	if err != nil {
		return false
	}
	_, err = a.app.Call(ctx, http.MethodGet, "/repos/"+id.FullName+"/installation", jwt, nil, http.StatusOK)
	return lost(err, http.StatusNotFound)
}

// lost reports that GitHub answered with one of these statuses.
func lost(err error, statuses ...int) bool {
	var e *ghapi.StatusError
	return errors.As(err, &e) && slices.Contains(statuses, e.Status)
}

func (a *Adapter) get(ctx context.Context, path, bearer string, dst any, required ...string) error {
	raw, err := a.app.Call(ctx, http.MethodGet, path, bearer, nil, http.StatusOK)
	if err != nil {
		return errors.Join(errUnavailable, err)
	}
	if ghapi.DecodeResponse(raw, dst, required...) != nil {
		return errUnavailable
	}
	return nil
}

// ObserveScope reads the installation and repository from GitHub. Every
// reported fact comes from those responses, never from the request.
//
// The allowlist alone enrolls a repository; the installation mode is ignored.
func (a *Adapter) ObserveScope(ctx context.Context, id proof.Identity) (protocol.ScopeSnapshot, error) {
	var none protocol.ScopeSnapshot
	at := a.now().UTC()
	if err := a.trusted(id); err != nil {
		return none, err
	}
	jwt, err := a.app.JWT()
	if err != nil {
		return none, errUnavailable
	}
	var install struct {
		ID      int64 `json:"id"`
		AppID   int64 `json:"app_id"`
		Account struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"account"`
		SuspendedAt *time.Time `json:"suspended_at"`
	}
	if err = a.get(ctx, "/app/installations/"+strconv.FormatInt(id.InstallationID, 10), jwt, &install, "suspended_at"); err != nil {
		if lost(err, http.StatusNotFound) {
			return none, protocol.ErrScopeLost
		}
		return none, err
	}
	// A suspended installation gets no token, so say it here.
	if install.ID == id.InstallationID && install.SuspendedAt != nil {
		return none, protocol.ErrScopeLost
	}
	token, err := a.token(ctx, id, readScope)
	if err != nil {
		return none, err
	}
	var repo struct {
		ID         int64  `json:"id"`
		FullName   string `json:"full_name"`
		Private    bool   `json:"private"`
		Visibility string `json:"visibility"`
		Owner      struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"owner"`
	}
	if err = a.get(ctx, "/repos/"+id.FullName, token, &repo); err != nil {
		return none, err
	}
	if repo.Owner.ID != install.Account.ID || repo.Owner.Type != install.Account.Type {
		return none, errUnavailable
	}
	visibility := repo.Visibility
	if !repo.Private && visibility == "private" {
		visibility = "" // Contradictory answer.
	}
	return protocol.ScopeSnapshot{
		Identity: proof.Identity{OrgID: repo.Owner.ID, RepoID: repo.ID, InstallationID: install.ID, FullName: repo.FullName, Personal: repo.Owner.Type == "User"},
		AppID:    install.AppID, AccountID: install.Account.ID, OwnerType: install.Account.Type,
		Visibility: visibility, Selected: true, Suspended: install.SuspendedAt != nil, ObservedAt: at,
	}, nil
}

type job struct {
	ID         int64    `json:"id"`
	RunID      int64    `json:"run_id"`
	RunAttempt int64    `json:"run_attempt"`
	RunURL     string   `json:"run_url"`
	Status     string   `json:"status"`
	Conclusion string   `json:"conclusion"`
	RunnerID   int64    `json:"runner_id"`
	RunnerName string   `json:"runner_name"`
	Labels     []string `json:"labels"`
}

// decodeJob requires GitHub to state the runner, even when there is none.
func decodeJob(raw []byte) (job, error) {
	var v job
	if ghapi.DecodeResponse(raw, &v, "runner_id", "runner_name") != nil {
		return job{}, errUnavailable
	}
	return v, nil
}

// observation reports a job GitHub returned for this repository. The App and
// installation are those that just minted the single-repository token.
func (a *Adapter) observation(id proof.Identity, v job, at time.Time) (protocol.JobObservation, error) {
	run := "https://api.github.com/repos/" + id.FullName + "/actions/runs/" + strconv.FormatInt(v.RunID, 10)
	if v.ID <= 0 || v.RunID <= 0 || v.Status == "" || !strings.EqualFold(v.RunURL, run) {
		return protocol.JobObservation{}, errUnavailable
	}
	return protocol.JobObservation{
		Identity: id, AppID: a.appID, JobID: v.ID, RunnerID: v.RunnerID, RunID: v.RunID, RunAttempt: v.RunAttempt,
		RunnerName: v.RunnerName, Status: v.Status, Conclusion: v.Conclusion, Labels: v.Labels, ObservedAt: at,
	}, nil
}

// ObserveJob reads one job through the repository-scoped route.
func (a *Adapter) ObserveJob(ctx context.Context, id proof.Identity, jobID int64) (protocol.JobObservation, error) {
	var none protocol.JobObservation
	at := a.now().UTC()
	if jobID <= 0 {
		return none, errUnavailable
	}
	token, err := a.token(ctx, id, readJobs)
	if err != nil {
		return none, err
	}
	var raw json.RawMessage
	if err = a.get(ctx, "/repos/"+id.FullName+"/actions/jobs/"+strconv.FormatInt(jobID, 10), token, &raw); err != nil {
		return none, err
	}
	v, err := decodeJob(raw)
	if err != nil || v.ID != jobID {
		return none, errUnavailable
	}
	return a.observation(id, v, at)
}

// FindAssignments looks for the runner among the jobs of active runs. It does
// not filter by time, because a job may have queued long before the runner
// registered. A scan over budget, or one that did not see as many entries as
// GitHub counted, is incomplete and carries no candidates. Runs that already
// finished are not searched, so their jobs are not bound by a scan.
func (a *Adapter) FindAssignments(ctx context.Context, id proof.Identity, runnerID int64, _ time.Time) (protocol.AssignmentScan, error) {
	var none protocol.AssignmentScan
	at := a.now().UTC()
	if runnerID <= 0 {
		return none, errUnavailable
	}
	token, err := a.token(ctx, id, readJobs)
	if err != nil {
		return none, err
	}
	incomplete := protocol.AssignmentScan{ObservedAt: at}
	pages, examined := 0, 0
	base := "/repos/" + id.FullName + "/actions/runs"
	var runs []int64
	seen := map[int64]bool{}
	for _, status := range activeRuns {
		listed, total := map[int64]bool{}, -1
		for page := 1; ; page++ {
			if pages++; pages > scanPages {
				return incomplete, nil
			}
			var out struct {
				Total *int `json:"total_count"`
				Runs  []struct {
					ID int64 `json:"id"`
				} `json:"workflow_runs"`
			}
			query := "?status=" + status + "&per_page=" + strconv.Itoa(pageSize) + "&page=" + strconv.Itoa(page)
			if a.get(ctx, base+query, token, &out, "total_count") != nil || out.Runs == nil || out.Total == nil {
				return none, errUnavailable
			}
			// A count that moves means the list shifted under the scan.
			if total >= 0 && *out.Total != total {
				return incomplete, nil
			}
			total = *out.Total
			for _, run := range out.Runs {
				if run.ID <= 0 {
					return none, errUnavailable
				}
				listed[run.ID] = true
				if !seen[run.ID] {
					seen[run.ID] = true
					runs = append(runs, run.ID)
				}
			}
			if len(out.Runs) < pageSize || len(listed) >= total {
				if len(listed) != total {
					return incomplete, nil
				}
				break
			}
		}
	}
	scan := protocol.AssignmentScan{Complete: true, ObservedAt: at}
	for _, run := range runs {
		listed, total := map[int64]bool{}, -1
		for page := 1; ; page++ {
			if pages++; pages > scanPages {
				return incomplete, nil
			}
			var out struct {
				Total *int              `json:"total_count"`
				Jobs  []json.RawMessage `json:"jobs"`
			}
			path := base + "/" + strconv.FormatInt(run, 10) + "/jobs?filter=all&per_page=" + strconv.Itoa(pageSize) + "&page=" + strconv.Itoa(page)
			if a.get(ctx, path, token, &out, "total_count") != nil || out.Jobs == nil || out.Total == nil {
				return none, errUnavailable
			}
			if total >= 0 && *out.Total != total {
				return incomplete, nil
			}
			total = *out.Total
			if examined += len(out.Jobs); examined > scanJobs {
				return incomplete, nil
			}
			for _, raw := range out.Jobs {
				v, err := decodeJob(raw)
				if err != nil || v.ID <= 0 {
					return none, errUnavailable
				}
				listed[v.ID] = true
				if v.RunnerID != runnerID {
					continue
				}
				observed, err := a.observation(id, v, at)
				if err != nil {
					return none, err
				}
				scan.Candidates = append(scan.Candidates, observed)
			}
			if len(out.Jobs) < pageSize || len(listed) >= total {
				if len(listed) != total {
					return incomplete, nil
				}
				break
			}
		}
	}
	return scan, nil
}

// Mint returns a runner registration token for the receipt's repository. It is
// called once per lease; an error or lost reply is never retried here.
func (a *Adapter) Mint(ctx context.Context, r protocol.Receipt) (protocol.Secret, error) {
	var none protocol.Secret
	if r.AppID != a.appID {
		return none, errUntrusted
	}
	token, err := a.token(ctx, r.Identity, writeAdmin)
	if err != nil {
		return none, err
	}
	raw, err := a.app.Call(ctx, http.MethodPost, "/repos/"+r.Identity.FullName+"/actions/runners/registration-token", token, nil, http.StatusCreated)
	defer clear(raw)
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err != nil || ghapi.DecodeResponse(raw, &out) != nil || out.Token == "" || !out.ExpiresAt.After(a.now()) {
		return none, errUnavailable
	}
	return protocol.Secret{Value: []byte(out.Token), ExpiresAt: out.ExpiresAt}, nil
}

var _ protocol.Settler = (*Adapter)(nil)

type runner struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// runners lists the repository's runners. A listing that was cut short, moved
// under the scan or exceeds the budget is an error, never an empty answer.
func (a *Adapter) runners(ctx context.Context, repo, token string) ([]runner, error) {
	var all []runner
	seen := map[int64]bool{}
	total := -1
	for page := 1; page <= scanPages; page++ {
		var out struct {
			Total   *int     `json:"total_count"`
			Runners []runner `json:"runners"`
		}
		query := "?per_page=" + strconv.Itoa(pageSize) + "&page=" + strconv.Itoa(page)
		if a.get(ctx, "/repos/"+repo+"/actions/runners"+query, token, &out, "total_count") != nil || out.Runners == nil || out.Total == nil {
			return nil, errUnavailable
		}
		if total >= 0 && *out.Total != total || len(out.Runners) > pageSize {
			return nil, errUnavailable
		}
		total = *out.Total
		for _, r := range out.Runners {
			if r.ID <= 0 || r.Name == "" || seen[r.ID] {
				return nil, errUnavailable
			}
			seen[r.ID] = true
		}
		all = append(all, out.Runners...)
		if len(all) == total {
			return all, nil
		}
		if len(out.Runners) < pageSize || len(all) > total {
			return nil, errUnavailable
		}
	}
	return nil, errUnavailable
}

// Remove deletes only the runner whose ID the lease holds. A lease without a
// runner ID never deletes: a matching name alone does not prove ownership.
// Absence is confirmed by a 404 for the ID and by two complete runner lists
// with no match. listed reports whether a DELETE was needed. Any error,
// ambiguity or incomplete answer is an error, never absence.
func (a *Adapter) Remove(ctx context.Context, l protocol.Lease) (listed bool, err error) {
	if l.Manifest == nil || l.Manifest.Request.RunnerName == "" {
		return false, errUnavailable
	}
	id, name, repo := l.Receipt.Identity, l.Manifest.Request.RunnerName, l.Receipt.Identity.FullName
	token, err := a.token(ctx, id, writeAdmin)
	if err != nil {
		return false, err
	}
	// find returns the lease's runner ID, 0 if it is not listed.
	find := func() (int64, error) {
		list, err := a.runners(ctx, repo, token)
		if err != nil {
			return 0, err
		}
		var found int64
		for _, r := range list {
			if r.ID <= 0 {
				return 0, errUnavailable
			}
			if r.ID == l.RunnerID && r.Name != name || r.Name == name && l.RunnerID > 0 && r.ID != l.RunnerID {
				return 0, errUnavailable // The ID and name disagree.
			}
			if r.ID == l.RunnerID || r.Name == name {
				if found != 0 {
					return 0, errUnavailable
				}
				found = r.ID
			}
		}
		return found, nil
	}
	found, err := find()
	if err != nil {
		return false, err
	}
	if found != 0 && l.RunnerID <= 0 {
		return false, errUnavailable
	}
	if found != 0 {
		if _, err = a.app.Call(ctx, http.MethodDelete, runnerPath(repo, found), token, nil, http.StatusNoContent); err != nil {
			return true, errUnavailable
		}
	}
	if l.RunnerID > 0 {
		if _, err = a.app.Call(ctx, http.MethodGet, runnerPath(repo, l.RunnerID), token, nil, http.StatusNotFound); err != nil {
			return found != 0, errUnavailable
		}
	}
	if again, err := find(); err != nil || again != 0 {
		return found != 0, errUnavailable
	}
	return found != 0, nil
}

var _ protocol.BusyChecker = (*Adapter)(nil)

// RunnerBusy says whether the lease's runner is running a job. A runner GitHub
// does not have is not. Anything unclear is an error, never "not busy".
func (a *Adapter) RunnerBusy(ctx context.Context, l protocol.Lease) (bool, error) {
	if l.RunnerID <= 0 {
		return false, errUnavailable
	}
	repo := l.Receipt.Identity.FullName
	token, err := a.token(ctx, l.Receipt.Identity, readAdmin)
	if err != nil {
		return false, err
	}
	var out struct {
		ID   int64 `json:"id"`
		Busy *bool `json:"busy"`
	}
	raw, err := a.app.Call(ctx, http.MethodGet, runnerPath(repo, l.RunnerID), token, nil, http.StatusOK)
	if err == nil {
		if ghapi.DecodeResponse(raw, &out) != nil || out.ID != l.RunnerID || out.Busy == nil {
			return false, errUnavailable
		}
		return *out.Busy, nil
	}
	if _, err = a.app.Call(ctx, http.MethodGet, runnerPath(repo, l.RunnerID), token, nil, http.StatusNotFound); err != nil {
		return false, errUnavailable
	}
	return false, nil
}

func runnerPath(repo string, id int64) string {
	return "/repos/" + repo + "/actions/runners/" + strconv.FormatInt(id, 10)
}
