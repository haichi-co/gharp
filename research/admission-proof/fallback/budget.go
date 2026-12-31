package fallback

// The budget feature ([budget] enabled): read how much of each account's
// included Actions amount is used, set GHARP_ROUTE in the served repositories
// and pick each run's wait. Every permission it needs is asked for in a token of
// its own, so a missing one stops only what it serves.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gharp.local/admissionproof/budget"
	"gharp.local/admissionproof/ghapi"
)

const (
	usageAge = time.Hour

	noUsagePermission     = "the installation has not granted organization Administration: read, so its usage is not read"
	noVariablesPermission = "the installation has not granted Variables: read and write, so GHARP_ROUTE is not set"
	noContentsPermission  = "the installation has not granted Contents: read, so GHARP_TIMEOUT is not read"
)

var errNoToken = errors.New("no usable token file for the personal account")

// account is one owner of served repositories.
type account struct {
	key, login string
	personal   bool
	repos      []repository
}

func accounts(repos []repository) []*account {
	byKey := map[string]*account{}
	for _, repo := range repos {
		login, _, _ := strings.Cut(repo.identity.FullName, "/")
		key := strings.ToLower(login)
		if byKey[key] == nil {
			byKey[key] = &account{key: key, login: login, personal: repo.identity.Personal}
		}
		byKey[key].repos = append(byKey[key].repos, repo)
	}
	out := make([]*account, 0, len(byKey))
	for _, key := range slices.Sorted(maps.Keys(byKey)) {
		out = append(out, byKey[key])
	}
	return out
}

// personalToken reads the token each time it is needed; "" if there is none.
func personalToken(file string) string {
	if file == "" {
		return ""
	}
	raw, err := ghapi.ReadSecret(file, "")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// visibility answers budget.Visibility with the installation's read token.
type visibility struct {
	app   *ghapi.App
	token string
}

var repoFullName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$`)

func (v visibility) Public(ctx context.Context, fullName string) (bool, error) {
	_, name, _ := strings.Cut(fullName, "/")
	if !repoFullName.MatchString(fullName) || name == "." || name == ".." {
		return false, budget.ErrNotFound
	}
	resp, err := v.app.Read(ctx, "/repos/"+fullName, v.token, "")
	if err != nil {
		return false, err
	}
	switch resp.Status {
	case http.StatusOK:
		var repo struct {
			Private bool `json:"private"`
		}
		if ghapi.DecodeResponse(resp.Body, &repo, "private") != nil {
			return false, errGitHub
		}
		return !repo.Private, nil
	// A renamed repository is answered with 301: counted, like a deleted one.
	case http.StatusNotFound, http.StatusMovedPermanently:
		return false, budget.ErrNotFound
	}
	return false, &ghapi.StatusError{Status: resp.Status}
}

// usage reads one account's usage of the month that now is in.
func (c *client) usage(ctx context.Context, config budget.Config, a *account, tokenFile string, now time.Time) (budget.Reading, error) {
	var none budget.Reading
	installation := a.repos[0].identity.InstallationID
	var bearer string
	if a.personal {
		if bearer = personalToken(tokenFile); bearer == "" {
			return none, errNoToken
		}
	} else {
		if !a.repos[0].may("organization_administration", "read") {
			return none, errors.New(noUsagePermission)
		}
		token, err := c.app.ReadToken(ctx, installation, map[string]string{"metadata": "read", "organization_administration": "read"})
		if err != nil {
			return none, fmt.Errorf("no token for the usage report: %w", err)
		}
		bearer = token.Value
	}
	read, err := c.token(ctx, installation)
	if err != nil {
		return none, err
	}
	return budget.Fetch(ctx, c.app, config, budget.Account{Login: a.login, Personal: a.personal}, bearer, visibility{c.app, read}, now)
}

// scopedToken is a read token for one repository and one permission.
func (c *client) scopedToken(ctx context.Context, repo repository, permission string) (string, error) {
	key := permission + " " + strconv.FormatInt(repo.identity.RepoID, 10)
	if t, ok := c.scoped[key]; ok && t.expires.Sub(c.now()) > 5*time.Minute {
		return t.value, nil
	}
	t, err := c.app.InstallationToken(ctx, c.installation(repo), map[string]string{"metadata": "read", permission: "read"})
	if err != nil {
		return "", errGitHub
	}
	c.scoped[key] = readToken{t.Value, t.ExpiresAt}
	return t.Value, nil
}

// route reads GHARP_ROUTE; exists is false when the repository has none.
func (c *client) route(ctx context.Context, repo repository) (value string, exists bool, err error) {
	token, err := c.scopedToken(ctx, repo, "actions_variables")
	if err != nil {
		return "", false, err
	}
	status, body, err := c.fetch(ctx, "/repos/"+repo.identity.FullName+"/actions/variables/"+ghapi.RouteVariable, token)
	if err != nil {
		return "", false, err
	}
	if status == http.StatusNotFound {
		return "", false, nil
	}
	var variable struct {
		Value *string `json:"value"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &variable) != nil || variable.Value == nil {
		return "", false, errGitHub
	}
	return *variable.Value, true, nil
}

func routeFor(state budget.State) string {
	if state == budget.Under {
		return "hosted"
	}
	return "self"
}

func shown(value string, exists bool) string {
	if !exists {
		return "unset"
	}
	return strconv.Quote(value)
}

func (c *Controller) state(repo repository) budget.State {
	owner, _, _ := strings.Cut(strings.ToLower(repo.identity.FullName), "/")
	if state, ok := c.states[owner]; ok {
		return state
	}
	return budget.Near
}

// budgetCycle reads the usage that is due and reconciles GHARP_ROUTE.
func (c *Controller) budgetCycle(ctx context.Context, repos []repository) error {
	if c.config == nil || !c.config.Budget.Enabled {
		c.states, c.hosted = nil, nil
		return c.store.clearBudgetNotices()
	}
	states := map[string]budget.State{}
	c.states, c.hosted = states, map[string]bool{}
	var failed []error
	for _, a := range accounts(repos) {
		record, err := c.store.budgetRecord(a.key)
		if err != nil {
			// An unreadable record is as good as none.
			failed = append(failed, err)
			record = budget.Record{}
		}
		var reading *budget.Reading
		now := c.now()
		last, tried := c.reads[a.key]
		if !tried || budget.Month(last) != budget.Month(now) || now.Sub(last) >= usageAge {
			c.reads[a.key] = now
			name := "account " + a.key
			if got, err := c.gh.usage(ctx, c.config.Budget, a, c.tokenFile, now); err != nil {
				failed = append(failed, c.denied(name, "usage not read: "+err.Error()))
			} else {
				reading = &got
				failed = append(failed, c.store.clearNotice(name, ""))
			}
		}
		next, act := budget.Advance(record, reading, c.now())
		if reading != nil && (record.State != next.State || record.Month != next.Month) {
			c.log.Info("budget state", "account", a.login, "state", act, "used_usd", next.Used, "included_usd", next.Included)
		}
		failed = append(failed, c.store.saveBudgetRecord(a.key, next))
		states[a.key] = act
		for _, repo := range a.repos {
			if err := c.reconcile(ctx, repo, routeFor(act)); err != nil {
				failed = append(failed, fmt.Errorf("%s GHARP_ROUTE: %w", repo.identity.FullName, err))
			}
		}
	}
	return errors.Join(failed...)
}

// reconcile writes GHARP_ROUTE only when it differs from want.
func (c *Controller) reconcile(ctx context.Context, repo repository, want string) error {
	name := repo.identity.FullName
	notice := name + " " + ghapi.RouteVariable
	if !repo.may("actions_variables", "read") {
		return c.denied(notice, noVariablesPermission)
	}
	current, exists, err := c.gh.route(ctx, repo)
	if err != nil {
		return err
	}
	if err = c.store.saveRoute(name, current, want, c.now()); err != nil {
		return err
	}
	if exists && current == want {
		c.hosted[name] = want == "hosted"
		return c.store.clearNotice(notice, "")
	}
	if c.config.DryRun {
		if c.say("route " + name + " " + want) {
			c.log.Info("dry run: would set GHARP_ROUTE", "repo", name, "from", shown(current, exists), "to", want)
		}
		return nil
	}
	if !repo.may("actions_variables", "write") {
		return c.denied(notice, noVariablesPermission)
	}
	if until, ok := c.refused[notice]; ok && c.now().Before(until) {
		return nil
	}
	resp, err := c.gh.app.SetRoute(ctx, c.gh.installation(repo), want, exists)
	switch {
	case errors.Is(err, ghapi.ErrRouteTargetUnverified):
		return c.denied(notice, "repository identity or private visibility not verified; GHARP_ROUTE unchanged")
	case err != nil && !errors.Is(err, ghapi.ErrNotSent):
		return errGitHub // the next cycle reads what became of it
	case err == nil && (resp.Status == http.StatusCreated || resp.Status == http.StatusNoContent):
		c.log.Info("budget: GHARP_ROUTE set", "repo", name, "from", shown(current, exists), "to", want)
		delete(c.refused, notice)
		c.hosted[name] = want == "hosted"
		if err = c.store.saveRoute(name, want, want, c.now()); err != nil {
			return err
		}
		return c.store.clearNotice(notice, "")
	case err == nil && limited(resp):
		return errLimited
	case err != nil || resp.Status == http.StatusForbidden || resp.Status == http.StatusNotFound:
		c.refused[notice] = c.now().Add(refusedPause)
		return c.denied(notice, "GitHub refused to set GHARP_ROUTE (check the App's Variables: read and write permission)")
	}
	return fmt.Errorf("answered with %d", resp.Status)
}

// budgetWait is how long a run's job may wait while the account is under or
// near: the workflow's own GHARP_TIMEOUT, else the configured wait. It is
// nothing only when the account is under and the repository's GHARP_ROUTE is
// known to send new runs to GitHub; without that, the default runs-on line puts
// every job on gharp, and moving each at once would cancel every run.
func (c *Controller) budgetWait(ctx context.Context, repo repository, r run, state budget.State) time.Duration {
	if own := c.workflowTimeout(ctx, repo, r); own.set {
		return time.Duration(own.minutes) * time.Minute
	}
	if state == budget.Under && c.hosted[repo.identity.FullName] {
		return 0
	}
	return c.config.Budget.Wait
}

// BudgetReport writes what the state file knows; it asks GitHub nothing.
func BudgetReport(w io.Writer, s *Store, now time.Time) error {
	rows, err := s.db.Query(`SELECT account, record FROM budget ORDER BY account`)
	if err != nil {
		return err
	}
	defer rows.Close()
	printed := 0
	for rows.Next() {
		var login, text string
		var record budget.Record
		if err = rows.Scan(&login, &text); err != nil {
			return err
		}
		if err = json.Unmarshal([]byte(text), &record); err != nil {
			return err
		}
		next, act := budget.Advance(record, nil, now)
		printed++
		if next.ReadAt.IsZero() {
			fmt.Fprintf(w, "%s  state %s  never read this month\n", login, act)
			continue
		}
		fmt.Fprintf(w, "%s  state %s  used $%.2f of $%.2f (%.0f%%)  read %s\n",
			login, act, next.Used, next.Included, 100*next.Used/next.Included, next.ReadAt.Format(time.RFC3339))
	}
	if err = rows.Err(); err != nil {
		return err
	}
	rows.Close()
	routes, err := s.db.Query(`SELECT repo, current, wanted, seen FROM routes ORDER BY repo`)
	if err != nil {
		return err
	}
	defer routes.Close()
	for routes.Next() {
		var repo, current, wanted string
		var seen int64
		if err = routes.Scan(&repo, &current, &wanted, &seen); err != nil {
			return err
		}
		printed++
		fmt.Fprintf(w, "%s  GHARP_ROUTE %s  wanted %q  seen %s\n", repo, shown(current, current != ""), wanted, time.Unix(seen, 0).UTC().Format(time.RFC3339))
	}
	if printed == 0 {
		fmt.Fprintln(w, "nothing recorded")
	}
	return routes.Err()
}

// served loads the config and lists what a one-off command works on.
func served(ctx context.Context, o Options) (*client, Config, []repository, error) {
	var config Config
	data, err := os.ReadFile(o.ConfigPath)
	if err != nil {
		return nil, config, nil, err
	}
	if config, err = Parse(data); err != nil {
		return nil, config, nil, fmt.Errorf("%s: %w", o.ConfigPath, err)
	}
	gh, err := newClient(o)
	if err != nil {
		return nil, config, nil, err
	}
	// A partial list would pass for "no differences", so it is an error.
	repos, err := gh.repositories(ctx)
	if err != nil {
		return nil, config, nil, err
	}
	return gh, config, repos, nil
}

// BudgetPlan reads usage and variables live and writes only the differences, one
// line each, whether or not the feature is enabled. It changes nothing.
func BudgetPlan(ctx context.Context, o Options, w io.Writer) error {
	gh, config, repos, err := served(ctx, o)
	if err != nil {
		return err
	}
	problems := 0
	problem := func(name string, err error) {
		problems++
		fmt.Fprintf(w, "PROBLEM %s: %v\n", name, err)
	}
	for _, a := range accounts(repos) {
		var reading *budget.Reading
		if got, err := gh.usage(ctx, config.Budget, a, o.BudgetTokenFile, gh.now()); err != nil {
			problem("account "+a.login, err)
		} else {
			reading = &got
		}
		_, act := budget.Advance(budget.Record{}, reading, gh.now())
		for _, repo := range a.repos {
			name := repo.identity.FullName
			if !repo.may("actions_variables", "read") {
				problem(name, errors.New(noVariablesPermission))
				continue
			}
			current, exists, err := gh.route(ctx, repo)
			if err != nil {
				problem(name, err)
				continue
			}
			if want := routeFor(act); !exists || current != want {
				fmt.Fprintf(w, "%s: GHARP_ROUTE %s -> %q (%s is %s)\n", name, shown(current, exists), want, a.login, act)
			}
		}
	}
	if problems > 0 {
		return fmt.Errorf("the plan is incomplete: %d problem(s)", problems)
	}
	return nil
}

// BudgetUndo deletes GHARP_ROUTE in every served repository. It is refused
// while the feature is enabled, as the timer would set it again.
func BudgetUndo(ctx context.Context, o Options, w io.Writer) error {
	gh, config, repos, err := served(ctx, o)
	if err != nil {
		return err
	}
	if config.Budget.Enabled {
		return errors.New("set budget.enabled = false first: the timer would set GHARP_ROUTE again")
	}
	failed := 0
	for _, repo := range repos {
		name := repo.identity.FullName
		resp, err := ghapi.Response{}, errors.New(noVariablesPermission)
		if repo.may("actions_variables", "write") {
			resp, err = gh.app.DeleteRoute(ctx, gh.installation(repo))
		}
		switch {
		case err == nil && resp.Status == http.StatusNoContent:
			fmt.Fprintf(w, "%s: GHARP_ROUTE deleted\n", name)
		case err == nil && resp.Status == http.StatusNotFound:
		default:
			if err == nil {
				err = fmt.Errorf("answered with %d", resp.Status)
			}
			failed++
			fmt.Fprintf(w, "PROBLEM %s: %v\n", name, err)
		}
	}
	if failed > 0 {
		return fmt.Errorf("GHARP_ROUTE may remain in %d repositories", failed)
	}
	return nil
}

// timeout is what one workflow file says about GHARP_TIMEOUT.
type timeout struct {
	minutes int
	set     bool
}

var (
	workflowPath = regexp.MustCompile(`^\.github/workflows/[^/]+\.ya?ml$`)
	commitSHA    = regexp.MustCompile(`^[0-9a-f]{40,64}$`)
)

// workflowTimeout reads the workflow file of a run at its commit. Anything that
// goes wrong means "not set", said in one log line; only an answer about the
// file itself is kept.
func (c *Controller) workflowTimeout(ctx context.Context, repo repository, r run) timeout {
	name := repo.identity.FullName
	notice := name + " GHARP_TIMEOUT"
	if !repo.may("contents", "read") {
		if err := c.denied(notice, noContentsPermission); err != nil {
			c.log.Warn("budget: could not record a problem", "error", err)
		}
		return timeout{}
	}
	if err := c.store.clearNotice(notice, noContentsPermission); err != nil {
		c.log.Warn("budget: could not clear a problem", "error", err)
	}
	// A path may carry "@ref".
	path, _, _ := strings.Cut(r.Path, "@")
	key := strconv.FormatInt(repo.identity.RepoID, 10) + " " + r.HeadSHA + " " + path
	if known, ok := c.timeouts[key]; ok {
		return known
	}
	ignored := func(why string) {
		if c.say("timeout " + key + why) {
			c.log.Log(ctx, slog.LevelWarn, "budget: GHARP_TIMEOUT not used, the default applies", "repo", name, "file", path, "why", why)
		}
	}
	if !workflowPath.MatchString(path) || !commitSHA.MatchString(r.HeadSHA) {
		ignored("the run does not name a workflow file of this repository")
		return timeout{}
	}
	token, err := c.gh.scopedToken(ctx, repo, "contents")
	if err != nil {
		ignored("no token to read the file")
		return timeout{}
	}
	file := path[strings.LastIndex(path, "/")+1:]
	resp, err := c.gh.app.Read(ctx, "/repos/"+name+"/contents/.github/workflows/"+url.PathEscape(file)+"?ref="+r.HeadSHA, token, "")
	if err != nil || resp.Status != http.StatusOK && resp.Status != http.StatusNotFound {
		ignored("the file could not be read")
		return timeout{}
	}
	var found timeout
	var content struct {
		Encoding string `json:"encoding"`
		Content  string `json:"content"`
	}
	var text []byte
	switch {
	case resp.Status == http.StatusNotFound:
		ignored("the file is not there at the run's commit")
	case json.Unmarshal(resp.Body, &content) != nil || content.Encoding != "base64":
		ignored("the file could not be read")
	default:
		if text, err = base64.StdEncoding.DecodeString(content.Content); err != nil {
			ignored("the file could not be read")
		} else if found.minutes, found.set, err = parseTimeout(text); err != nil {
			ignored(err.Error())
		}
	}
	if len(c.timeouts) > 4096 {
		clear(c.timeouts)
	}
	c.timeouts[key] = found
	return found
}
