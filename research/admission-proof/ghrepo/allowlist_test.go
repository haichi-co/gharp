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
		"org id zero":    `{"appId":1,"orgs":[{"name":"a","id":0}]}`,
		"org id null":    `{"appId":1,"orgs":[{"name":"a","id":null}]}`,
		"repo id zero":   `{"appId":1,"repos":[{"fullName":"a/b","id":0}]}`,
		"repo id null":   `{"appId":1,"repos":[{"fullName":"a/b","id":null}]}`,
		"repo id neg":    `{"appId":1,"repos":[{"fullName":"a/b","id":-5}]}`,
		"id string":      `{"appId":1,"orgs":[{"name":"a","id":"7"}]}`,
		"id fraction":    `{"appId":1,"orgs":[{"name":"a","id":1.5}]}`,
		"unicode alias":  `{"appId":1,"orgſ":[]}`,
	} {
		if _, err := ghrepo.ParseAllowlist(strings.NewReader(in)); err == nil {
			t.Error(name, "accepted")
		}
	}
}

func TestAllowsOwnerAndName(t *testing.T) {
	a, err := ghrepo.ParseAllowlist(strings.NewReader(`{"appId":1,"orgs":[{"name":"Acme","id":101},{"name":"loose"}],"repos":[{"fullName":"Solo/One","id":5},{"fullName":"ACME/explicit","id":6}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		login string
		id    int64
		want  bool
	}{
		{"acme", 101, true}, {"ACME", 101, true}, {"acme", 102, false}, {"acme", 0, false},
		{"loose", 1, true}, {"loose", 0, true}, {"solo", 77, true}, {"SOLO", 0, true}, {"evil", 101, false}, {"", 0, false},
	} {
		if a.AllowsOwner(c.login, c.id, "Organization") != c.want {
			t.Error("owner", c.login, c.id)
		}
	}
	for name, want := range map[string]bool{
		"acme/anything": true, "ACME/x": true, "loose/y": true, "solo/one": true, "SOLO/ONE": true,
		"solo/two": false, "evil/one": false, "acme": false, "": false,
	} {
		if a.AllowsName(name) != want {
			t.Error("name", name)
		}
	}
	empty, _ := ghrepo.ParseAllowlist(strings.NewReader(`{"appId":1}`))
	if empty.AllowsOwner("acme", 1, "Organization") || empty.AllowsName("acme/one") {
		t.Error("empty allowlist admits")
	}
}
