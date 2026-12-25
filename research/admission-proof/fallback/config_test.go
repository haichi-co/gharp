package fallback

import (
	"strings"
	"testing"
	"time"

	"gharp.local/admissionproof/ghrepo"
)

func TestMostSpecificSettingWinsPerField(t *testing.T) {
	c, err := Parse([]byte("[default]\nwait=\"2h\"\n[orgs.Acme]\naction=\"cancel\"\n[repos.\"acme/Night\"]\nwait=\"5m\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	for repo, want := range map[string]Rule{
		"ACME/night": {5 * time.Minute, ActionCancel, `repos."acme/night"`, `orgs."acme"`},
		"acme/other": {2 * time.Hour, ActionCancel, "default", `orgs."acme"`},
		"beta/x":     {2 * time.Hour, ActionGitHub, "default", "built-in"},
	} {
		if got := c.For(repo); got != want {
			t.Errorf("%s: %+v, want %+v", repo, got, want)
		}
	}
}

func TestBadFilesSayWhy(t *testing.T) {
	for text, want := range map[string]string{
		"":                                  "sets nothing",
		"[default]\nwait = ":                "line 2",
		"dryrun = true":                     `unknown key "dryrun"`,
		"[default]\nWait = \"5m\"":          `unknown key "Wait"`,
		"[default]\naction = \"githb\"":     `not "githb"`,
		"[default]\nwait = 60":              "must be a duration",
		"[default]\nwait = \"25h\"":         "must be a duration",
		"[repos.app]\nwait = \"5m\"":        "not a valid name",
		"[orgs.a]\n[orgs.A]":                "listed twice",
		"[repos.\"a/b\"]\ntimeout = \"5m\"": `unknown key "timeout"`,
	} {
		if _, err := Parse([]byte(text)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
}

func TestWarnsAboutNamesOutsideTheAllowlist(t *testing.T) {
	c, err := Parse([]byte("[orgs.acme]\n[orgs.beta]\n[repos.\"acme/x\"]\n[repos.\"gamma/y\"]"))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(Warnings(c, ghrepo.Allowlist{AppID: 1, Orgs: []ghrepo.Org{{Name: "Acme", ID: 9}}}), "\n")
	if !strings.Contains(got, "gamma/y") || !strings.Contains(got, `orgs."beta"`) || strings.Contains(got, "acme") {
		t.Error(got)
	}
}
