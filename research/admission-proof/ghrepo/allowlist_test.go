package ghrepo_test

import (
	"strings"
	"testing"

	"gharp.local/admissionproof/ghrepo"
)

func TestParseAllowlist(t *testing.T) {
	good := `{"appId":1,"orgs":[{"name":"haichi-co","id":123}],"repos":[{"fullName":"owner/repo","id":456},{"fullName":"owner/other"}]}`
	a, err := ghrepo.ParseAllowlist(strings.NewReader(good))
	if err != nil || len(a.Policy().Orgs) != 1 || len(a.Policy().Repos) != 2 || a.Policy().Orgs[0].ID != 123 {
		t.Fatal(a, err)
	}
	if _, err = ghrepo.ParseAllowlist(strings.NewReader(`{"appId":1,"orgs":[],"repos":[]}`)); err != nil {
		t.Error("empty allowlist refused")
	}
	for name, in := range map[string]string{
		"no app":         `{"orgs":[]}`,
		"unknown field":  `{"appId":1,"reviewedBy":"x"}`,
		"duplicate key":  `{"appId":1,"appId":2}`,
		"duplicate org":  `{"appId":1,"orgs":[{"name":"a"},{"name":"A"}]}`,
		"duplicate repo": `{"appId":1,"repos":[{"fullName":"a/b"},{"fullName":"A/B"}]}`,
		"bad org":        `{"appId":1,"orgs":[{"name":"a/b"}]}`,
		"bad repo":       `{"appId":1,"repos":[{"fullName":"repo"}]}`,
		"dot repo":       `{"appId":1,"repos":[{"fullName":"a/.."}]}`,
		"negative id":    `{"appId":1,"orgs":[{"name":"a","id":-1}]}`,
		"trailing":       good + `{}`,
	} {
		if _, err := ghrepo.ParseAllowlist(strings.NewReader(in)); err == nil {
			t.Error(name, "accepted")
		}
	}
}
