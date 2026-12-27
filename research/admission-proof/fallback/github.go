package fallback

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	proof "gharp.local/admissionproof"
	"gharp.local/admissionproof/ghapi"
	"gharp.local/admissionproof/ghrepo"
	"gharp.local/admissionproof/protocol"
)

const (
	pageSize  = 100
	pageLimit = 10
	// Anyone may install the App, so ours can be listed after many others.
	installationPageLimit = 100
	// How long the list of installations and repositories is reused.
	discoveryAge = 15 * time.Minute
)

var (
	errGitHub  = errors.New("GitHub did not give a usable answer")
	errLimited = errors.New("GitHub refused further requests for now")
	readScope  = map[string]string{"metadata": "read", "actions": "read"}
)

type repository struct {
	identity proof.Identity
	canWrite bool // the installation has accepted actions: write
	// granted is what the installation has accepted, by permission name.
	granted map[string]string
}

// may reports whether the installation has accepted the permission at least at
// the level.
func (r repository) may(permission, level string) bool {
	got := r.granted[permission]
	return got == "write" || got == level
}

type run struct {
	ID              int64     `json:"id"`
	Attempt         int64     `json:"run_attempt"`
	Status          string    `json:"status"`
	Conclusion      string    `json:"conclusion"`
	CreatedAt       time.Time `json:"created_at"`
	Path            string    `json:"path"` // of the workflow file
	HeadSHA         string    `json:"head_sha"`
	TriggeringActor struct {
		Login string `json:"login"`
	} `json:"triggering_actor"`
}

type job struct {
	ID         int64     `json:"id"`
	Name       string    `json:"name"`
	Status     string    `json:"status"`
	Conclusion string    `json:"conclusion"`
	RunnerID   int64     `json:"runner_id"`
	Labels     []string  `json:"labels"`
	CreatedAt  time.Time `json:"created_at"`
}

type cached struct {
	etag string
	body []byte
	used bool
}

type readToken struct {
	value   string
	expires time.Time
}

type client struct {
	app       *ghapi.App
	allowlist ghrepo.Allowlist
	now       func() time.Time

	cache      map[string]*cached
	tokens     map[int64]readToken
	scoped     map[string]readToken // one repository, one permission, read
	bot        string
	repos      []repository
	discovered time.Time
}

func limited(resp ghapi.Response) bool {
	return resp.Status == http.StatusTooManyRequests || resp.Status == http.StatusForbidden && strings.Contains(string(resp.Body), "rate limit")
}

// get fetches one document, reusing the last answer when GitHub says it has not
// changed (which does not count against the rate limit).
func (c *client) get(ctx context.Context, path, bearer string, dst any) error {
	status, body, err := c.fetch(ctx, path, bearer)
	if err != nil {
		return err
	}
	if status != http.StatusOK || json.Unmarshal(body, dst) != nil {
		return errGitHub
	}
	return nil
}

// fetch is get without the demand that the document exists: a 304 reads as 200.
func (c *client) fetch(ctx context.Context, path, bearer string) (int, []byte, error) {
	old := c.cache[path]
	etag := ""
	if old != nil {
		etag = old.etag
	}
	resp, err := c.app.Read(ctx, path, bearer, etag)
	if err != nil {
		return 0, nil, errGitHub
	}
	switch {
	case resp.Status == http.StatusNotModified && old != nil:
		old.used = true
		resp.Status, resp.Body = http.StatusOK, old.body
	case resp.Status == http.StatusOK:
		if resp.ETag != "" {
			c.cache[path] = &cached{resp.ETag, resp.Body, true}
		}
	case limited(resp):
		return 0, nil, errLimited
	}
	return resp.Status, resp.Body, nil
}

// trim drops answers that the last cycle did not ask for.
func (c *client) trim() {
	for path, entry := range c.cache {
		if !entry.used {
			delete(c.cache, path)
		}
		entry.used = false
	}
}

func (c *client) token(ctx context.Context, installation int64) (string, error) {
	if t, ok := c.tokens[installation]; ok && t.expires.Sub(c.now()) > 5*time.Minute {
		return t.value, nil
	}
	t, err := c.app.ReadToken(ctx, installation, readScope)
	if err != nil {
		return "", errGitHub
	}
	c.tokens[installation] = readToken{t.Value, t.ExpiresAt}
	return t.Value, nil
}

// botLogin is the actor GitHub records for this App's own re-runs.
func (c *client) botLogin(ctx context.Context) (string, error) {
	if c.bot != "" {
		return c.bot, nil
	}
	jwt, err := c.app.JWT()
	if err != nil {
		return "", errGitHub
	}
	var app struct {
		Slug string `json:"slug"`
	}
	if err = c.get(ctx, "/app", jwt, &app); err != nil || app.Slug == "" {
		return "", errGitHub
	}
	c.bot = app.Slug + "[bot]"
	return c.bot, nil
}

// repositories lists what both the allowlist and the admission rule cover: a
// private repository of an organization or user. An installation that cannot be read
// keeps its last known repositories and is reported as an error beside the
// list; a nil list means nothing could be listed at all.
func (c *client) repositories(ctx context.Context) ([]repository, error) {
	if !c.discovered.IsZero() && c.now().Sub(c.discovered) < discoveryAge {
		return c.repos, nil
	}
	policy := c.allowlist.Policy()
	out := []repository{}
	var partial []error
	for page := 1; ; page++ {
		// A cut-off list could hide an allowlisted installation, and its
		// unfinished moves would be abandoned.
		if page > installationPageLimit {
			return nil, errGitHub
		}
		jwt, err := c.app.JWT()
		if err != nil {
			return nil, errGitHub
		}
		var installations []struct {
			ID      int64 `json:"id"`
			AppID   int64 `json:"app_id"`
			Account struct {
				Login string `json:"login"`
				ID    int64  `json:"id"`
				Type  string `json:"type"`
			} `json:"account"`
			SuspendedAt *time.Time        `json:"suspended_at"`
			Permissions map[string]string `json:"permissions"`
		}
		if err = c.get(ctx, "/app/installations?per_page=100&page="+strconv.Itoa(page), jwt, &installations); err != nil {
			return nil, err
		}
		for _, in := range installations {
			if in.AppID != c.allowlist.AppID || in.SuspendedAt != nil || !c.allowlist.AllowsOwner(in.Account.Login, in.Account.ID, in.Account.Type) {
				continue
			}
			found, err := c.installationRepositories(ctx, in.ID, in.Account.ID, in.Account.Type, in.Permissions, policy)
			if errors.Is(err, errLimited) {
				return nil, err
			}
			if err != nil {
				partial = append(partial, fmt.Errorf("installation of %s: %w", in.Account.Login, err))
				found = nil
				for _, old := range c.repos {
					if old.identity.InstallationID == in.ID {
						found = append(found, old)
					}
				}
			}
			out = append(out, found...)
		}
		if len(installations) < pageSize {
			break
		}
	}
	c.repos = out
	if len(partial) == 0 {
		c.discovered = c.now()
	}
	return out, errors.Join(partial...)
}

func (c *client) installationRepositories(ctx context.Context, installation, account int64, accountType string, granted map[string]string, policy protocol.RepoPolicy) ([]repository, error) {
	token, err := c.token(ctx, installation)
	if err != nil {
		return nil, err
	}
	var out []repository
	for page := 1; page <= pageLimit; page++ {
		var list struct {
			Repositories []struct {
				ID         int64  `json:"id"`
				FullName   string `json:"full_name"`
				Private    bool   `json:"private"`
				Visibility string `json:"visibility"`
				Owner      struct {
					ID   int64  `json:"id"`
					Type string `json:"type"`
				} `json:"owner"`
			} `json:"repositories"`
		}
		if err = c.get(ctx, "/installation/repositories?per_page=100&page="+strconv.Itoa(page), token, &list); err != nil {
			return nil, err
		}
		for _, r := range list.Repositories {
			id := proof.Identity{OrgID: r.Owner.ID, RepoID: r.ID, InstallationID: installation, FullName: r.FullName, Personal: accountType == "User"}
			if r.Private && r.Visibility == "private" && r.Owner.ID == account && r.Owner.Type == accountType && policy.Allows(id) {
				out = append(out, repository{id, granted["actions"] == "write", granted})
			}
		}
		if len(list.Repositories) < pageSize {
			break
		}
	}
	return out, nil
}

func runPath(repo repository, runID int64) string {
	return "/repos/" + repo.identity.FullName + "/actions/runs/" + strconv.FormatInt(runID, 10)
}

func (c *client) runs(ctx context.Context, repo repository, status string) ([]run, error) {
	token, err := c.token(ctx, repo.identity.InstallationID)
	if err != nil {
		return nil, err
	}
	var out []run
	for page := 1; page <= pageLimit; page++ {
		var list struct {
			Runs []run `json:"workflow_runs"`
		}
		path := "/repos/" + repo.identity.FullName + "/actions/runs?status=" + status + "&per_page=100&page=" + strconv.Itoa(page)
		if err = c.get(ctx, path, token, &list); err != nil {
			return nil, err
		}
		out = append(out, list.Runs...)
		if len(list.Runs) < pageSize {
			break
		}
	}
	return out, nil
}

func (c *client) run(ctx context.Context, repo repository, runID int64) (run, error) {
	token, err := c.token(ctx, repo.identity.InstallationID)
	if err != nil {
		return run{}, err
	}
	var out run
	if err = c.get(ctx, runPath(repo, runID), token, &out); err != nil {
		return run{}, err
	}
	if out.ID != runID || out.Attempt <= 0 || out.Status == "" {
		return run{}, errGitHub
	}
	return out, nil
}

// jobs returns every job of one attempt, or an error: a partial list could hide
// a running job.
func (c *client) jobs(ctx context.Context, repo repository, runID, attempt int64) ([]job, error) {
	token, err := c.token(ctx, repo.identity.InstallationID)
	if err != nil {
		return nil, err
	}
	var out []job
	for page := 1; page <= pageLimit; page++ {
		var list struct {
			Total *int  `json:"total_count"`
			Jobs  []job `json:"jobs"`
		}
		path := runPath(repo, runID) + "/attempts/" + strconv.FormatInt(attempt, 10) + "/jobs?per_page=100&page=" + strconv.Itoa(page)
		if err = c.get(ctx, path, token, &list); err != nil {
			return nil, err
		}
		if list.Total == nil {
			return nil, errGitHub
		}
		out = append(out, list.Jobs...)
		if len(out) >= *list.Total {
			return out, nil
		}
		if len(list.Jobs) == 0 {
			break
		}
	}
	return nil, errGitHub
}

func (c *client) installation(repo repository) ghapi.Installation {
	return ghapi.Installation{InstallationID: repo.identity.InstallationID, OwnerID: repo.identity.OrgID,
		Repositories: []ghapi.Repository{{ID: repo.identity.RepoID, FullName: repo.identity.FullName}}}
}
