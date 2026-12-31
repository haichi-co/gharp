package fallback

import (
	"bytes"
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"gharp.local/admissionproof/budget"
	"gharp.local/admissionproof/ghapi"
	"gharp.local/admissionproof/ghrepo"
	"gharp.local/admissionproof/protocol"
)

const (
	// Interval is the pause between two looks at GitHub.
	Interval = 2 * time.Minute
	// A step with no progress for this many cycles is reported, and retried only
	// every maxTries cycles from then on: an hour at Interval. Cycles are
	// counted, not time, so that time in which gharp was not running does not
	// count.
	maxTries = 30
	// After about three days of that, the move is given up. GitHub itself ends a
	// queued job after one.
	giveUpTries = 73 * maxTries
	// A cancel that shows no effect on any job after this many cycles, on a run
	// that may no longer be cancelled, is taken never to have arrived.
	unsentTries = 3
	// A run is moved at most this often.
	maxMoves = 3
	// How long a repository is left alone after GitHub refused a write.
	refusedPause = time.Hour
)

// Run states in which a job can be waiting or held back.
var liveRuns = []string{"queued", "in_progress", "waiting", "pending"}

// Options assembles a Controller. Transport, Now, Logger and Interval are
// optional.
type Options struct {
	Allowlist  ghrepo.Allowlist
	Key        *rsa.PrivateKey
	ConfigPath string
	StatePath  string
	Transport  http.RoundTripper
	Now        func() time.Time
	Logger     *slog.Logger
	Interval   time.Duration
	// BudgetTokenFile holds the personal account's token for its usage report.
	// Without one that account is never read.
	BudgetTokenFile string
}

// Controller is the timer. Cycle and Run must not be called concurrently.
type Controller struct {
	store    *Store
	gh       *client
	path     string
	now      func() time.Time
	log      *slog.Logger
	interval time.Duration

	config      *Config // the last file that parsed; nil until one has
	configSeen  []byte
	configErr   string
	refused     map[string]time.Time
	targetPause map[int64]time.Time // a separate pause after a metadata refusal
	said        map[string]bool

	tokenFile string
	reads     map[string]time.Time    // the last usage read tried, by account
	states    map[string]budget.State // to act on, by account; nil when off
	timeouts  map[string]timeout      // by repository, commit and file
	hosted    map[string]bool         // repositories whose GHARP_ROUTE is known to be "hosted"
}

// New opens the state file and loads the last settings that were valid.
func New(o Options) (*Controller, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Interval <= 0 {
		o.Interval = Interval
	}
	gh, err := newClient(o)
	if err != nil {
		return nil, err
	}
	store, err := OpenStore(o.StatePath)
	if err != nil {
		return nil, err
	}
	c := &Controller{store: store, path: o.ConfigPath, now: o.Now, log: o.Logger, interval: o.Interval,
		refused: map[string]time.Time{}, targetPause: map[int64]time.Time{}, said: map[string]bool{},
		tokenFile: o.BudgetTokenFile, reads: map[string]time.Time{}, timeouts: map[string]timeout{},
		gh: gh}
	last, err := store.lastConfig()
	if err != nil {
		store.Close()
		return nil, err
	}
	if last != nil {
		if parsed, err := Parse(last); err == nil {
			c.config = &parsed
		}
	}
	return c, nil
}

func newClient(o Options) (*client, error) {
	app, err := ghapi.NewApp(o.Allowlist.AppID, o.Key, o.Transport, o.Now)
	if err != nil {
		return nil, err
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &client{app: app, allowlist: o.Allowlist, now: now, cache: map[string]*cached{}, tokens: map[int64]readToken{}, scoped: map[string]readToken{}}, nil
}

func (c *Controller) Close() error { return c.store.Close() }

// Run looks at GitHub every interval until ctx ends.
func (c *Controller) Run(ctx context.Context) {
	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()
	for {
		if err := c.Cycle(ctx); err != nil && ctx.Err() == nil {
			c.log.Warn("fallback cycle incomplete", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// reload takes a changed file, or keeps what it has and says why.
func (c *Controller) reload() {
	data, err := os.ReadFile(c.path)
	if err == nil && c.configSeen != nil && bytes.Equal(data, c.configSeen) {
		return
	}
	var parsed Config
	if err == nil {
		c.configSeen = data
		parsed, err = Parse(data)
	} else {
		c.configSeen = nil
	}
	if err != nil {
		c.configErr = err.Error()
		if !c.say("config " + c.configErr + string(data)) {
			return
		}
		if c.config == nil {
			c.log.Error("fallback config is unusable and none was ever valid: nothing is moved or cancelled", "file", c.path, "error", err)
		} else {
			c.log.Error("fallback config is unusable: the last valid settings stay", "file", c.path, "error", err)
		}
		return
	}
	c.config, c.configErr = &parsed, ""
	if err = c.store.saveConfig(data); err != nil {
		c.log.Warn("fallback could not keep a copy of the config", "error", err)
	}
	c.log.Info("fallback config loaded", "file", c.path, "dry_run", parsed.DryRun)
	for _, warning := range Warnings(parsed, c.gh.allowlist) {
		c.log.Warn("fallback config: " + warning)
	}
}

// Warnings names overrides that the allowlist makes pointless.
func Warnings(c Config, allowlist ghrepo.Allowlist) []string {
	var out []string
	for _, name := range c.Repos() {
		if !allowlist.AllowsName(name) {
			out = append(out, fmt.Sprintf("repos.%q is not on the allowlist, so it has no effect", name))
		}
	}
	for _, name := range c.Orgs() {
		if !allowlist.NamesOwner(name) {
			out = append(out, fmt.Sprintf("orgs.%q is not on the allowlist, so it has no effect", name))
		}
	}
	return out
}

// say reports whether key is new since the process started.
func (c *Controller) say(key string) bool {
	if c.said[key] {
		return false
	}
	if len(c.said) > 4096 {
		clear(c.said)
	}
	c.said[key] = true
	return true
}

func (c *Controller) once(level slog.Level, message string, repo repository, r run, args ...any) {
	if c.say(fmt.Sprint(message, repo.identity.RepoID, r.ID, r.Attempt, args)) {
		c.log.Log(context.Background(), level, message, append([]any{"repo", repo.identity.FullName, "run", r.ID, "attempt", r.Attempt}, args...)...)
	}
}

// Cycle continues every unfinished move, then looks for new overdue jobs.
func (c *Controller) Cycle(ctx context.Context) error {
	c.reload()
	now := c.now()
	for id, until := range c.targetPause {
		if !now.Before(until) {
			delete(c.targetPause, id)
		}
	}
	repos, unread := c.gh.repositories(ctx)
	if repos == nil {
		return unread
	}
	bot, err := c.gh.botLogin(ctx)
	if err != nil {
		return err
	}
	byID := map[int64]repository{}
	for _, repo := range repos {
		byID[repo.identity.RepoID] = repo
	}
	records, err := c.store.Records()
	if err != nil {
		return err
	}
	problems := []error{unread}
	// Its own failures are recorded and logged; they stop nothing below.
	problems = append(problems, c.budgetCycle(ctx, repos))
	for _, record := range records {
		if !record.State.active() {
			continue
		}
		repo, ok := byID[record.RepoID]
		if !ok {
			if unread != nil {
				continue
			}
			// Never act outside the allowlist or after an uninstall.
			note := fmt.Sprintf("the repository is no longer served (previous state: %s)", record.State)
			if record.Note != "" {
				note += "; " + record.Note
			}
			problems = append(problems, c.finish(record, StateAbandoned, note))
			continue
		}
		if err = c.advance(ctx, repo, record); errors.Is(err, errLimited) {
			return err
		} else if err != nil {
			problems = append(problems, fmt.Errorf("%s run %d: %w", repo.identity.FullName, record.RunID, err))
		}
	}
	if c.config == nil {
		return errors.Join(problems...)
	}
	for _, repo := range repos {
		if err = c.scan(ctx, repo, bot); errors.Is(err, errLimited) {
			return err
		} else if err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", repo.identity.FullName, err))
		}
	}
	c.gh.trim()
	problems = append(problems, c.store.prune(c.now()))
	return errors.Join(problems...)
}

func held(status string) bool { return status == "waiting" || status == "pending" }

// eligible says why a run must be left alone, or "" when every unfinished job
// is one of gharp's and queued. Jobs not created yet do not count.
func eligible(jobs []job) (queued []job, why string) {
	for _, j := range jobs {
		switch {
		case j.Status == "completed":
		case j.Status == "in_progress" || j.RunnerID != 0:
			return nil, "a job is running"
		case held(j.Status):
			return nil, "a job waits for an approval or a concurrency group"
		case j.Status != "queued":
			return nil, "a job has the unknown status " + j.Status
		case !protocol.AcceptsJobLabels(j.Labels):
			return nil, "a queued job is not gharp's"
		default:
			queued = append(queued, j)
		}
	}
	return queued, ""
}

// overdue says whether any of the queued jobs has waited at least wait.
func (c *Controller) overdue(queued []job, wait time.Duration) (bool, error) {
	now, late := c.now(), false
	for _, j := range queued {
		since, err := c.store.queuedSince(j.ID, j.CreatedAt, now)
		if err != nil {
			return false, err
		}
		if !j.CreatedAt.IsZero() && now.Sub(since) >= wait {
			late = true
		}
	}
	return late, nil
}

func (c *Controller) scan(ctx context.Context, repo repository, bot string) error {
	rule := c.config.For(repo.identity.FullName)
	seen := map[int64]bool{}
	var failed []error
	for _, status := range liveRuns {
		runs, err := c.gh.runs(ctx, repo, status)
		if err != nil {
			return err
		}
		for _, r := range runs {
			if seen[r.ID] || r.ID <= 0 || r.Attempt <= 0 {
				continue
			}
			seen[r.ID] = true
			if err = c.consider(ctx, repo, rule, r, bot); errors.Is(err, errLimited) {
				return err
			} else if err != nil {
				failed = append(failed, fmt.Errorf("run %d: %w", r.ID, err))
			}
		}
	}
	return errors.Join(failed...)
}

// consider decides about one live run and starts the move if it is due.
func (c *Controller) consider(ctx context.Context, repo repository, rule Rule, r run, bot string) error {
	jobs, err := c.gh.jobs(ctx, repo, r.ID, r.Attempt)
	if err != nil {
		return err
	}
	now := c.now()
	for _, j := range jobs {
		if held(j.Status) {
			if err = c.store.hold(j.ID, now); err != nil {
				return err
			}
		}
	}
	queued, why := eligible(jobs)
	waiting := queued
	if why != "" {
		for _, j := range jobs {
			if j.Status == "queued" && protocol.AcceptsJobLabels(j.Labels) {
				waiting = append(waiting, j)
			}
		}
	}
	wait, never := rule.Wait, rule.Action == ActionKeep
	if c.config.Budget.Enabled {
		state := c.state(repo)
		never = never || state == budget.Over
		if !never && len(waiting) > 0 {
			wait = c.budgetWait(ctx, repo, r, state)
		}
	}
	late, err := c.overdue(waiting, wait)
	if err != nil || !late || never {
		return err
	}
	seen, moves, err := c.store.history(repo.identity.RepoID, r.ID, r.Attempt)
	if err != nil || seen {
		return err
	}
	switch {
	case strings.EqualFold(r.TriggeringActor.Login, bot):
		// The loop guard, which holds even with an empty state file.
		c.once(slog.LevelWarn, "overdue again after gharp's own re-run; left alone (does runs-on have the fallback expression?)", repo, r)
		return nil
	case why != "":
		c.once(slog.LevelInfo, "overdue but not touched: "+why, repo, r)
		return nil
	}
	record := Record{RepoID: repo.identity.RepoID, RunID: r.ID, Attempt: r.Attempt, Repo: repo.identity.FullName,
		State: StateCancelling, Action: rule.Action, Updated: now}
	for _, j := range queued {
		record.Jobs = append(record.Jobs, j.Name)
	}
	if rule.Action == ActionGitHub && moves >= maxMoves {
		c.once(slog.LevelWarn, fmt.Sprintf("run was already moved %d times; left alone", maxMoves), repo, r)
		record.State, record.Note = StateCapped, fmt.Sprintf("already moved %d times", maxMoves)
		return c.store.put(record)
	}
	if c.config.DryRun {
		c.once(slog.LevelInfo, "dry run: would act on an overdue run", repo, r, "action", rule.Action, "jobs", strings.Join(record.Jobs, ", "))
		return nil
	}
	if c.targetPaused(repo.identity.RepoID) {
		return nil
	}
	if ready, err := c.writable(repo); err != nil || !ready {
		return err
	}
	// Look again right before cancelling: a runner may just have taken a job.
	fresh, err := c.gh.run(ctx, repo, r.ID)
	if err != nil {
		return err
	}
	if fresh.Attempt != r.Attempt || fresh.Status == "completed" {
		return nil
	}
	latest, err := c.gh.jobs(ctx, repo, r.ID, r.Attempt)
	if err != nil {
		return err
	}
	if _, why = eligible(latest); why != "" {
		c.once(slog.LevelInfo, "overdue but not touched: "+why, repo, r)
		return nil
	}
	if err = c.store.put(record); err != nil {
		return err
	}
	return c.cancel(ctx, repo, record, true)
}

const notGranted = "the installation has not granted Actions: write, so runs are not moved or cancelled"

// writable reports a missing permission once per repository and sends nothing
// while it is missing.
func (c *Controller) writable(repo repository) (bool, error) {
	name := repo.identity.FullName
	if !repo.canWrite {
		return false, c.denied(name, notGranted)
	}
	if err := c.store.clearNotice(name, notGranted); err != nil {
		return false, err
	}
	if until, ok := c.refused[name]; ok && c.now().Before(until) {
		return false, nil
	}
	return true, nil
}

func (c *Controller) denied(repo, message string) error {
	first, err := c.store.notify(repo, message, c.now())
	if first {
		c.log.Error("fallback: "+message, "repo", repo)
	}
	return err
}

func (c *Controller) move(record Record, state State, note string) error {
	record.State, record.Note, record.Tries, record.Updated = state, note, 0, c.now()
	return c.store.put(record)
}

func (c *Controller) finish(record Record, state State, note string) error {
	level := slog.LevelWarn
	if state == StateMoved || state == StateCancelled {
		level = slog.LevelInfo
	}
	c.log.Log(context.Background(), level, "fallback finished", "repo", record.Repo, "run", record.RunID, "attempt", record.Attempt, "result", state, "note", note)
	return c.move(record, state, note)
}

// stall counts a cycle without progress on an unfinished move.
func (c *Controller) stall(record Record, note string) error {
	record.Tries++
	full := strings.TrimPrefix(record.Note+"; "+note, "; ")
	switch {
	case record.Tries >= giveUpTries:
		return c.finish(record, StateAbandoned, full+" for days")
	case record.Tries == maxTries:
		c.log.Error("fallback: an unfinished move needs a look: "+note, "repo", record.Repo, "run", record.RunID, "state", record.State)
	}
	return c.store.put(record)
}

func (c *Controller) targetPaused(repoID int64) bool {
	return c.now().Before(c.targetPause[repoID])
}

// targetRefused handles a metadata failure before the mutation was sent. A
// previous attempt may still have taken effect, so keep the recovery record
// and continue observing it without counting this as an unsuccessful send.
func (c *Controller) targetRefused(record Record, err error, first bool) error {
	var storeErr error
	if first {
		storeErr = c.store.delete(record)
	}
	if errors.Is(err, ghapi.ErrActionTargetLimited) {
		return errors.Join(errLimited, storeErr)
	}
	c.targetPause[record.RepoID] = c.now().Add(discoveryAge)
	return errors.Join(c.denied(record.Repo, err.Error()), storeErr)
}

// An observed earlier effect can complete recovery without another accepted
// API response. Clear only the action-target notice, not the write pause or
// other repo notices, and only if no other action is still pending.
func (c *Controller) clearObservedActionRefusal(record Record) error {
	return errors.Join(
		c.store.clearNoticeAfterAction(record, ghapi.ErrActionTargetUnverified.Error()),
		c.store.clearNoticeAfterAction(record, ghapi.ErrActionTargetNonPrivate.Error()))
}

// backingOff says whether a stalled move skips its write this cycle.
func backingOff(record Record) bool { return record.Tries >= maxTries && record.Tries%maxTries != 0 }

// cancel sends the request announced by a cancelling record. first is true when
// no earlier request can have been sent: then anything but an acceptance or a
// lost answer means nothing was cancelled, and the record must not survive to
// claim a later cancellation by someone else.
func (c *Controller) cancel(ctx context.Context, repo repository, record Record, first bool) error {
	if !first && c.targetPaused(record.RepoID) {
		return nil
	}
	if !first && backingOff(record) {
		return c.stall(record, "the cancel is not accepted")
	}
	resp, err := c.gh.app.CancelRun(ctx, c.gh.installation(repo), record.RunID)
	switch {
	case errors.Is(err, ghapi.ErrActionTargetUnverified):
		return c.targetRefused(record, err, first)
	case errors.Is(err, ghapi.ErrNotSent) && first:
		return errors.Join(errGitHub, c.store.delete(record))
	case err != nil:
		// The answer was lost: the run may be cancelling.
		return c.stall(record, "the cancel got no answer")
	case resp.Status == http.StatusAccepted:
		delete(c.refused, record.Repo)
		if err = c.store.clearNotice(record.Repo, ""); err != nil {
			return err
		}
		c.log.Info("fallback cancelled an overdue run", "repo", record.Repo, "run", record.RunID, "attempt", record.Attempt, "action", record.Action)
		return c.move(record, StateCancelSent, "")
	case limited(resp):
		if first {
			return errors.Join(errLimited, c.store.delete(record))
		}
		return errLimited
	case resp.Status == http.StatusForbidden || resp.Status == http.StatusNotFound:
		c.refused[record.Repo] = c.now().Add(refusedPause)
		if first {
			if err = c.store.delete(record); err != nil {
				return err
			}
		}
		return c.denied(record.Repo, "GitHub refused to cancel a run (check the App's Actions: write permission)")
	case resp.Status == http.StatusConflict && first:
		return c.finish(record, StateAbandoned, "the run finished or was cancelled by someone else first")
	case first:
		return errors.Join(fmt.Errorf("the cancel was answered with %d", resp.Status), c.store.delete(record))
	default:
		return c.stall(record, fmt.Sprintf("the cancel was answered with %d", resp.Status))
	}
}

// advance takes one step of an unfinished move.
func (c *Controller) advance(ctx context.Context, repo repository, record Record) error {
	r, err := c.gh.run(ctx, repo, record.RunID)
	if errors.Is(err, errLimited) {
		return err
	}
	if err != nil {
		return errors.Join(err, c.stall(record, "the run could not be read"))
	}
	if r.Attempt > record.Attempt {
		// A new attempt is ours only if a re-run was announced and GitHub names
		// the App as its actor.
		bot, err := c.gh.botLogin(ctx)
		if err != nil {
			return err
		}
		ours := record.State == StateVerifying || record.State == StateRerunning && strings.EqualFold(r.TriggeringActor.Login, bot)
		if !ours {
			return c.finish(record, StateAbandoned, "someone else re-ran it first")
		}
		return c.verify(ctx, repo, record, r)
	}
	if record.State == StateVerifying {
		return c.stall(record, "no new attempt appeared")
	}
	jobs, err := c.gh.jobs(ctx, repo, record.RunID, record.Attempt)
	if errors.Is(err, errLimited) {
		return err
	}
	if err != nil {
		return errors.Join(err, c.stall(record, "the jobs could not be read"))
	}
	done := r.Status == "completed" && !slices.ContainsFunc(jobs, func(j job) bool { return j.Status != "completed" })
	cancelled := r.Conclusion == "cancelled" || slices.ContainsFunc(jobs, func(j job) bool { return j.Conclusion == "cancelled" })
	switch record.State {
	case StateCancelling:
		if done {
			if !cancelled {
				return c.finish(record, StateAbandoned, "the run finished on its own")
			}
			return c.cancelled(ctx, repo, record, jobs)
		}
		if c.config == nil || c.config.DryRun {
			return nil
		}
		if _, why := eligible(jobs); why == "" && c.config.For(record.Repo).Action != ActionKeep && !c.overBudget(repo) {
			return c.cancel(ctx, repo, record, false)
		}
		if cancelled {
			return c.stall(record, "the run did not finish cancelling")
		}
		// No job shows a cancel: it never arrived. Forget it and look at the
		// run again in later cycles.
		if record.Tries++; record.Tries >= unsentTries {
			return c.store.delete(record)
		}
		return c.store.put(record)
	case StateCancelSent:
		// A job with if: always() can hold a cancelled run open until a runner
		// takes it or GitHub ends it.
		if !done {
			return c.stall(record, "cancelled, but a job of the run has not finished")
		}
		if !cancelled {
			return c.finish(record, StateAbandoned, "the run finished on its own")
		}
		return c.cancelled(ctx, repo, record, jobs)
	case StateRerunning:
		return c.rerun(ctx, repo, record, jobs)
	}
	return nil
}

// heldBack notes a cancelled run whose re-run waits for included usage.
const heldBack = "cancelled, but the included Actions amount is used up: re-run it by hand to use gharp, or it is re-run on GitHub's runners once usage allows"

// overBudget says whether the budget forbids spending on GitHub's runners.
func (c *Controller) overBudget(repo repository) bool {
	return c.config != nil && c.config.Budget.Enabled && c.state(repo) == budget.Over
}

// cancelled follows a completed cancellation with the re-run, if one is wanted.
func (c *Controller) cancelled(ctx context.Context, repo repository, record Record, jobs []job) error {
	// A cancelled job that had a runner was started between the last look and
	// the cancel.
	var interrupted []string
	for _, j := range jobs {
		if j.Conclusion == "cancelled" && j.RunnerID != 0 {
			interrupted = append(interrupted, j.Name)
		}
	}
	if len(interrupted) > 0 {
		record.Note = "a started job was interrupted: " + strings.Join(interrupted, ", ")
		c.log.Warn("fallback: "+record.Note, "repo", record.Repo, "run", record.RunID)
	}
	if record.Action == ActionCancel {
		if err := c.finish(record, StateCancelled, record.Note); err != nil {
			return err
		}
		if record.State == StateCancelling {
			return c.clearObservedActionRefusal(record)
		}
		return nil
	}
	record.State, record.Tries, record.Updated = StateRerunning, 0, c.now()
	if err := c.store.put(record); err != nil {
		return err
	}
	return c.rerun(ctx, repo, record, jobs)
}

// rerun sends the re-run. With a succeeded job only the others are re-run, so
// that a finished deploy or publish does not happen twice.
//
// While the included amount is used up it is held back: the App's re-run goes to
// GitHub's runners and would spend past it. That is no stall, so it neither
// counts as a try nor gives up.
func (c *Controller) rerun(ctx context.Context, repo repository, record Record, jobs []job) error {
	if c.overBudget(repo) {
		if !strings.Contains(record.Note, heldBack) {
			record.Note = strings.TrimPrefix(record.Note+"; "+heldBack, "; ")
			c.log.Warn("fallback: "+heldBack, "repo", record.Repo, "run", record.RunID)
		}
		return c.store.put(record)
	}
	if c.targetPaused(record.RepoID) {
		return nil
	}
	record.Note = strings.TrimSuffix(strings.TrimSuffix(record.Note, heldBack), "; ")
	if ready, err := c.writable(repo); err != nil {
		return err
	} else if !ready {
		return c.stall(record, "cancelled, but the re-run is not permitted")
	}
	if backingOff(record) {
		return c.stall(record, "cancelled, but the re-run is not accepted")
	}
	failedOnly := slices.ContainsFunc(jobs, func(j job) bool { return j.Conclusion == "success" })
	resp, err := c.gh.app.RerunRun(ctx, c.gh.installation(repo), record.RunID, failedOnly)
	switch {
	case errors.Is(err, ghapi.ErrActionTargetUnverified):
		return c.targetRefused(record, err, false)
	case err != nil:
		return c.stall(record, "cancelled, but the re-run could not be sent")
	case resp.Status == http.StatusCreated:
		record.Rerun = true
		// Record the accepted attempt even if clearing a notice fails.
		return errors.Join(c.move(record, StateVerifying, record.Note),
			c.store.clearNotice(record.Repo, ghapi.ErrActionTargetUnverified.Error()),
			c.store.clearNotice(record.Repo, ghapi.ErrActionTargetNonPrivate.Error()))
	case limited(resp):
		return errLimited
	default:
		return c.stall(record, fmt.Sprintf("cancelled, but the re-run was answered with %d", resp.Status))
	}
}

// verify confirms that every job that was waiting has a new job elsewhere.
func (c *Controller) verify(ctx context.Context, repo repository, record Record, r run) error {
	// The new attempt exists, so the re-run arrived even if the answer was lost.
	if !record.Rerun {
		record.Rerun, record.State = true, StateVerifying
		if err := c.store.put(record); err != nil {
			return err
		}
		if err := c.clearObservedActionRefusal(record); err != nil {
			return err
		}
	}
	jobs, err := c.gh.jobs(ctx, repo, record.RunID, record.Attempt+1)
	if errors.Is(err, errLimited) {
		return err
	}
	if err != nil {
		return errors.Join(err, c.stall(record, "the new jobs could not be read"))
	}
	var missing []string
	for _, name := range record.Jobs {
		var named []job
		for _, j := range jobs {
			if j.Name == name {
				named = append(named, j)
			}
		}
		// Of several jobs with one name, a success carried over from the last
		// attempt says nothing about the one that was waiting.
		if len(named) > 1 {
			named = slices.DeleteFunc(named, func(j job) bool { return j.Conclusion == "success" })
		}
		if len(named) == 0 || slices.ContainsFunc(named, func(j job) bool { return held(j.Status) }) {
			missing = append(missing, name)
		}
		for _, j := range named {
			switch {
			case held(j.Status):
			case j.Conclusion == "cancelled" && j.RunnerID == 0:
				return c.finish(record, StateIncomplete, strings.TrimPrefix(record.Note+"; came back cancelled: "+name, "; "))
			case protocol.AcceptsJobLabels(j.Labels) && j.Conclusion != "skipped":
				return c.finish(record, StateReturned, strings.TrimPrefix(record.Note+"; queued on self-hosted labels again, check runs-on: "+name, "; "))
			}
		}
	}
	attemptOver := r.Attempt > record.Attempt+1 || r.Status == "completed"
	switch {
	case len(missing) == 0:
		return c.finish(record, StateMoved, record.Note)
	case attemptOver:
		return c.finish(record, StateIncomplete, strings.TrimPrefix(record.Note+"; no new job for: "+strings.Join(missing, ", "), "; "))
	}
	// Jobs behind needs appear only when their turn comes; a day is enough.
	if c.now().Sub(record.Updated) > 24*time.Hour {
		return c.finish(record, StateIncomplete, strings.TrimPrefix(record.Note+"; no new job yet for: "+strings.Join(missing, ", "), "; "))
	}
	return nil
}

// Report writes the handled runs and standing problems.
func Report(w io.Writer, s *Store) error {
	records, err := s.Records()
	if err != nil {
		return err
	}
	notices, err := s.Notices()
	if err != nil {
		return err
	}
	for _, r := range records {
		if r.State.active() && r.Tries >= maxTries {
			fmt.Fprint(w, "PROBLEM stalled: ")
		} else if r.State == StateRerunning && strings.Contains(r.Note, heldBack) {
			fmt.Fprint(w, "PROBLEM held: ")
		}
		fmt.Fprintf(w, "%s  %s run %d attempt %d  %s  %s\n", r.Updated.Format(time.RFC3339), r.Repo, r.RunID, r.Attempt, r.State, r.Note)
	}
	for _, n := range notices {
		fmt.Fprintln(w, "PROBLEM", n)
	}
	if len(records)+len(notices) == 0 {
		fmt.Fprintln(w, "nothing to report")
	}
	return nil
}
