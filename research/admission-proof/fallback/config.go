// Package fallback moves a workflow run to GitHub's runners (or cancels it)
// when one of gharp's jobs has waited too long for the self-hosted runner.
package fallback

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"gharp.local/admissionproof/budget"
)

// Action is what happens to a run whose job waited too long.
type Action string

const (
	ActionGitHub Action = "github" // cancel and re-run on GitHub's runners
	ActionCancel Action = "cancel" // cancel only
	ActionKeep   Action = "keep"   // keep waiting

	// DefaultWait and DefaultAction apply where the file says nothing.
	DefaultWait   = time.Hour
	DefaultAction = ActionGitHub

	// GitHub itself fails a self-hosted job that is still queued after a day.
	minWait = time.Minute
	maxWait = 23 * time.Hour

	// Far above any plan's included amount; a larger one is a typing mistake.
	maxIncludedUSD = 1_000_000
)

var (
	orgKey  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`)
	repoKey = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$`)
)

// rule is one table of the file; a zero field is inherited.
type rule struct {
	wait   time.Duration
	action Action
}

// Config is a parsed file. Organization and repository keys are lower case.
type Config struct {
	DryRun bool
	Budget budget.Config
	def    rule
	orgs   map[string]rule
	repos  map[string]rule
}

// Rule is the setting that applies to one repository, with where each part
// came from.
type Rule struct {
	Wait                 time.Duration
	Action               Action
	WaitFrom, ActionFrom string
}

// Parse reads a config file strictly: unknown keys, unknown actions and names
// listed twice (in any letter case) are errors that name the key.
func Parse(data []byte) (Config, error) {
	var doc map[string]any
	if _, err := toml.Decode(string(data), &doc); err != nil {
		var syntax toml.ParseError
		if errors.As(err, &syntax) {
			return Config{}, fmt.Errorf("line %d: %s", syntax.Position.Line, syntax.Message)
		}
		return Config{}, err
	}
	c := Config{Budget: budget.Defaults(), orgs: map[string]rule{}, repos: map[string]rule{}}
	// A file with no settings at all is more likely a truncated write than a
	// wish for the defaults.
	if len(doc) == 0 {
		return Config{}, errors.New("the file sets nothing")
	}
	for _, key := range slices.Sorted(maps.Keys(doc)) {
		var err error
		switch key {
		case "dry_run":
			value, ok := doc[key].(bool)
			if !ok {
				err = errors.New("dry_run must be true or false")
			}
			c.DryRun = value
		case "default":
			c.def, err = parseRule("default", doc[key])
		case "orgs":
			err = parseTables("orgs", doc[key], orgKey, c.orgs)
		case "repos":
			err = parseTables("repos", doc[key], repoKey, c.repos)
		case "budget":
			err = parseBudget(doc[key], &c.Budget)
		default:
			err = fmt.Errorf("unknown key %q (known: dry_run, default, orgs, repos, budget)", key)
		}
		if err != nil {
			return Config{}, err
		}
	}
	return c, nil
}

func parseTables(section string, value any, name *regexp.Regexp, into map[string]rule) error {
	tables, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("%s must be tables such as [%s.\"name\"]", section, section)
	}
	for _, key := range slices.Sorted(maps.Keys(tables)) {
		where := fmt.Sprintf("%s.%q", section, key)
		if !name.MatchString(key) {
			return fmt.Errorf("%s is not a valid name", where)
		}
		lower := strings.ToLower(key)
		if _, seen := into[lower]; seen {
			return fmt.Errorf("%s is listed twice (names ignore letter case)", where)
		}
		parsed, err := parseRule(where, tables[key])
		if err != nil {
			return err
		}
		into[lower] = parsed
	}
	return nil
}

func parseRule(where string, value any) (rule, error) {
	var r rule
	table, ok := value.(map[string]any)
	if !ok {
		return r, fmt.Errorf("%s must be a table", where)
	}
	for _, key := range slices.Sorted(maps.Keys(table)) {
		text, _ := table[key].(string)
		switch key {
		case "wait":
			d, err := parseWait(where, table[key])
			if err != nil {
				return r, err
			}
			r.wait = d
		case "action":
			switch Action(text) {
			case ActionGitHub, ActionCancel, ActionKeep:
				r.action = Action(text)
			default:
				return r, fmt.Errorf("%s.action must be \"github\", \"cancel\" or \"keep\", not %q", where, fmt.Sprint(table[key]))
			}
		default:
			return r, fmt.Errorf("unknown key %q in %s (known: wait, action)", key, where)
		}
	}
	return r, nil
}

func parseBudget(value any, into *budget.Config) error {
	table, ok := value.(map[string]any)
	if !ok {
		return errors.New("budget must be a table")
	}
	for _, key := range slices.Sorted(maps.Keys(table)) {
		var err error
		switch key {
		case "enabled":
			if into.Enabled, ok = table[key].(bool); !ok {
				err = errors.New("budget.enabled must be true or false")
			}
		case "threshold":
			percent, isInt := table[key].(int64)
			if !isInt || percent < 1 || percent > 99 {
				err = errors.New("budget.threshold must be a whole percentage from 1 to 99")
			}
			into.Threshold = int(percent)
		case "wait":
			into.Wait, err = parseWait("budget", table[key])
		case "included_usd":
			into.IncludedUSD, err = parseUSD("budget", table[key])
		case "accounts":
			err = parseAccounts(table[key], into.Accounts)
		default:
			err = fmt.Errorf("unknown key %q in budget (known: enabled, threshold, wait, included_usd, accounts)", key)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func parseAccounts(value any, into map[string]float64) error {
	tables, ok := value.(map[string]any)
	if !ok {
		return errors.New("budget.accounts must be tables such as [budget.accounts.\"name\"]")
	}
	seen := map[string]bool{}
	for _, key := range slices.Sorted(maps.Keys(tables)) {
		where := fmt.Sprintf("budget.accounts.%q", key)
		if !orgKey.MatchString(key) {
			return fmt.Errorf("%s is not a valid name", where)
		}
		lower := strings.ToLower(key)
		if seen[lower] {
			return fmt.Errorf("%s is listed twice (names ignore letter case)", where)
		}
		seen[lower] = true
		table, ok := tables[key].(map[string]any)
		if !ok {
			return fmt.Errorf("%s must be a table", where)
		}
		for _, field := range slices.Sorted(maps.Keys(table)) {
			if field != "included_usd" {
				return fmt.Errorf("unknown key %q in %s (known: included_usd)", field, where)
			}
			usd, err := parseUSD(where, table[field])
			if err != nil {
				return err
			}
			into[lower] = usd
		}
	}
	return nil
}

func parseUSD(where string, value any) (float64, error) {
	usd, ok := value.(float64)
	if whole, isInt := value.(int64); isInt {
		usd, ok = float64(whole), true
	}
	// Written so that nan fails too.
	if !ok || !(usd >= 0.01 && usd <= maxIncludedUSD) {
		return 0, fmt.Errorf("%s.included_usd must be an amount in dollars from 0.01 to %d, such as 12", where, maxIncludedUSD)
	}
	return usd, nil
}

func parseWait(where string, value any) (time.Duration, error) {
	text, isText := value.(string)
	d, err := time.ParseDuration(text)
	if !isText || err != nil || d < minWait || d > maxWait {
		return 0, fmt.Errorf("%s.wait must be a duration from %s to %s, such as \"45m\" or \"2h\"", where, short(minWait), short(maxWait))
	}
	return d, nil
}

// For returns the rule for "owner/name": repository, then organization, then
// default, separately for wait and action.
func (c Config) For(fullName string) Rule {
	out := Rule{DefaultWait, DefaultAction, "built-in", "built-in"}
	lower := strings.ToLower(fullName)
	owner, _, _ := strings.Cut(lower, "/")
	apply := func(r rule, from string) {
		if r.wait != 0 {
			out.Wait, out.WaitFrom = r.wait, from
		}
		if r.action != "" {
			out.Action, out.ActionFrom = r.action, from
		}
	}
	apply(c.def, "default")
	apply(c.orgs[owner], fmt.Sprintf("orgs.%q", owner))
	apply(c.repos[lower], fmt.Sprintf("repos.%q", lower))
	return out
}

// Orgs and Repos list the names the file overrides.
func (c Config) Orgs() []string  { return slices.Sorted(maps.Keys(c.orgs)) }
func (c Config) Repos() []string { return slices.Sorted(maps.Keys(c.repos)) }

func short(d time.Duration) string {
	s := d.String()
	s = strings.TrimSuffix(s, "0s")
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}
