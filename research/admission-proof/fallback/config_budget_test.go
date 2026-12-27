package fallback

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"gharp.local/admissionproof/budget"
)

func TestBudgetSection(t *testing.T) {
	for text, want := range map[string]budget.Config{
		"dry_run = true": budget.Defaults(),
		"[budget]":       budget.Defaults(),
		"[budget]\nenabled=true\nthreshold=50\nwait=\"20m\"\nincluded_usd=18\n[budget.accounts.Example-Org]\nincluded_usd=2.5\n[budget.accounts.example-user]": {
			Enabled: true, Threshold: 50, Wait: 20 * time.Minute, IncludedUSD: 18, Accounts: map[string]float64{"example-org": 2.5},
		},
	} {
		c, err := Parse([]byte(text))
		if err != nil || !reflect.DeepEqual(c.Budget, want) {
			t.Errorf("%q: %+v %v, want %+v", text, c.Budget, err, want)
		}
	}
}

func TestBadBudgetSaysWhy(t *testing.T) {
	for text, want := range map[string]string{
		"budget = 1":                               "budget must be a table",
		"[Budget]":                                 `unknown key "Budget"`,
		"[budget]\nEnabled = true":                 `unknown key "Enabled" in budget`,
		"[budget]\nenabled = \"yes\"":              "budget.enabled",
		"[budget]\nthreshold = 0":                  "budget.threshold",
		"[budget]\nthreshold = 100":                "budget.threshold",
		"[budget]\nthreshold = 75.5":               "budget.threshold",
		"[budget]\nwait = \"30s\"":                 "budget.wait",
		"[budget]\nwait = \"24h\"":                 "budget.wait",
		"[budget]\nwait = 10":                      "budget.wait",
		"[budget]\nincluded_usd = 0":               "budget.included_usd",
		"[budget]\nincluded_usd = -1":              "budget.included_usd",
		"[budget]\nincluded_usd = nan":             "budget.included_usd",
		"[budget]\nincluded_usd = inf":             "budget.included_usd",
		"[budget]\nincluded_usd = \"12\"":          "budget.included_usd",
		"[budget]\naccounts = 1":                   "budget.accounts must be tables",
		"[budget.accounts]\nacme = 1":              `budget.accounts."acme" must be a table`,
		"[budget.accounts.\"a/b\"]":                "not a valid name",
		"[budget.accounts.a]\n[budget.accounts.A]": "listed twice",
		"[budget.accounts.a]\nwait = \"5m\"":       `unknown key "wait" in budget.accounts."a"`,
		"[budget.accounts.a]\nincluded_usd = 0":    `budget.accounts."a".included_usd`,
	} {
		if _, err := Parse([]byte(text)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
}
