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
	errUntrusted   = errors.New("repository has no current trust record")

	// Run states that can hold a job already bound to a runner.
	activeRuns = []string{"queued", "in_progress", "waiting", "pending"}

	readScope  = map[string]string{"metadata": "read"}
	readJobs   = map[string]string{"metadata": "read", "actions": "read"}
	writeAdmin = map[string]string{"metadata": "read", "administration": "write"}
)

// Config assembles an Adapter. Transport and Now are optional.
type Config struct {
	Records   Records
	Key       *rsa.PrivateKey
	Transport http.RoundTripper
	Now       func() time.Time
}

// Adapter holds the App key, including its write authority, and must run apart
// from the upstream manager and from the read-only mediator. Every call mints a
// fresh single-repository token; nothing is cached or retried.
type Adapter struct {
	appID   int64
	app     *ghapi.App
	now     func() time.Time
	records map[int64]Record
}

var (
	_ protocol.RepoAuthority = (*Adapter)(nil)
	_ protocol.Issuer        = (*Adapter)(nil)
)

// New validates the records and key.
func New(c Config) (*Adapter, error) {
	r := c.Records
	r.Repositories = slices.Clone(r.Repositories)
	if err := r.validate(); err != nil {
		return nil, err
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	app, err := ghapi.NewApp(r.AppID, c.Key, c.Transport, c.Now)
	if err != nil {
		return nil, err
	}
	a := &Adapter{appID: r.AppID, app: app, now: c.Now, records: map[int64]Record{}}
	for _, v := range r.Repositories {
		a.records[v.RepositoryID] = v
	}
	return a, nil
}

// trusted returns the current record that names exactly this identity.
func (a *Adapter) trusted(id proof.Identity) (Record, error) {
	r, ok := a.records[id.RepoID]
	now := a.now()
	if !ok || r.identity() != id || now.Before(r.ReviewedAt) || !now.Before(r.ExpiresAt) {
		return Record{}, errUntrusted
	}
	return r, nil
}

// token asks GitHub for one recorded repository. Success shows that the
// repository is selected in that installation and still has the recorded name.
func (a *Adapter) token(ctx context.Context, id proof.Identity, permissions map[string]string) (string, error) {
	if _, err := a.trusted(id); err != nil {
		return "", err
	}
	token, err := a.app.InstallationToken(ctx, ghapi.Installation{
		InstallationID: id.InstallationID, OwnerID: id.OrgID,
		Repositories: []ghapi.Repository{{ID: id.RepoID, FullName: id.FullName}},
	}, permissions)
	// GitHub's spelling must equal the recorded identity exactly.
	if err != nil || len(token.Repositories) != 1 || token.Repositories[0].FullName != id.FullName {
		return "", errUnavailable
	}
	return token.Value, nil
}

func (a *Adapter) get(ctx context.Context, path, bearer string, dst any, required ...string) error {
	raw, err := a.app.Call(ctx, http.MethodGet, path, bearer, nil, http.StatusOK)
	if err != nil || ghapi.DecodeResponse(raw, dst, required...) != nil {
		return errUnavailable
	}
	return nil
}

// ObserveScope reads the installation and repository from GitHub. Every
// reported fact comes from those responses, never from the request.
//
// Installing the App is what enrolls a repository, so a repository selected in
// an active installation may use a repository runner.
func (a *Adapter) ObserveScope(ctx context.Context, id proof.Identity) (protocol.ScopeSnapshot, error) {
	var none protocol.ScopeSnapshot
	at := a.now().UTC()
	record, err := a.trusted(id)
	if err != nil {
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
		Selection   string     `json:"repository_selection"`
		SuspendedAt *time.Time `json:"suspended_at"`
	}
	if err = a.get(ctx, "/app/installations/"+strconv.FormatInt(id.InstallationID, 10), jwt, &install, "suspended_at"); err != nil {
		return none, err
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
		Identity: proof.Identity{OrgID: repo.Owner.ID, RepoID: repo.ID, InstallationID: install.ID, FullName: repo.FullName},
		AppID:    install.AppID, AccountID: install.Account.ID, OwnerType: install.Account.Type,
		Visibility: visibility, Selection: install.Selection, Selected: true,
		Suspended: install.SuspendedAt != nil, RepoRunnerAllowed: true,
		TrustDigest: record.Digest(), ObservedAt: at,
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
