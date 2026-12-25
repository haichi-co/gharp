package ghrepo_test

import (
	"strings"
	"testing"

	"gharp.local/admissionproof/ghrepo"
)

func TestPersonalAllowlistEntries(t *testing.T) {
	a, err := ghrepo.ParseAllowlist(strings.NewReader(`{"appId":1,"orgs":[{"name":"Acme","id":101}],
		"users":[{"name":"Person","id":7}],
		"repos":[{"fullName":"solo/one","ownerType":"User","ownerId":8},{"fullName":"firm/one","ownerType":"Organization"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	p := a.Policy()
	if len(p.Users) != 1 || p.Users[0].ID != 7 || p.Repos[0].OwnerID != 8 || p.Repos[1].OwnerID != 0 {
		t.Fatalf("%+v", p)
	}
	for _, c := range []struct {
		login, kind string
		id          int64
		want        bool
	}{
		{"person", "User", 7, true}, {"person", "User", 9, false}, {"person", "Organization", 7, false},
		{"acme", "Organization", 101, true}, {"acme", "User", 101, false},
		{"solo", "User", 8, true}, {"solo", "User", 9, false}, {"solo", "Organization", 8, false},
		{"firm", "Organization", 3, true}, {"firm", "User", 3, false},
		{"person", "", 7, false}, {"person", "Bot", 7, false},
	} {
		if a.AllowsOwner(c.login, c.id, c.kind) != c.want {
			t.Error(c.login, c.kind, c.id)
		}
	}
	if !a.AllowsName("PERSON/anything") || !a.AllowsName("solo/one") || a.AllowsName("solo/two") {
		t.Error("names")
	}
	for _, login := range []string{"ACME", "person", "solo", "firm"} {
		if !a.NamesOwner(login) {
			t.Error("not named", login)
		}
	}
	if a.NamesOwner("evil") {
		t.Error("evil named")
	}
	for name, in := range map[string]string{
		"user without ID":           `{"appId":1,"users":[{"name":"a"}]}`,
		"user ID zero":              `{"appId":1,"users":[{"name":"a","id":0}]}`,
		"bad user":                  `{"appId":1,"users":[{"name":"a/b","id":1}]}`,
		"both kinds":                `{"appId":1,"orgs":[{"name":"a"}],"users":[{"name":"A","id":1}]}`,
		"org and its user repo":     `{"appId":1,"orgs":[{"name":"a"}],"repos":[{"fullName":"A/b","ownerType":"User","ownerId":1}]}`,
		"user and its plain repo":   `{"appId":1,"users":[{"name":"a","id":1}],"repos":[{"fullName":"a/b"}]}`,
		"one owner, two kinds":      `{"appId":1,"repos":[{"fullName":"a/b"},{"fullName":"a/c","ownerType":"User","ownerId":1}]}`,
		"user repo without owner":   `{"appId":1,"repos":[{"fullName":"a/b","ownerType":"User"}]}`,
		"owner ID without type":     `{"appId":1,"repos":[{"fullName":"a/b","ownerId":1}]}`,
		"organization with ownerId": `{"appId":1,"repos":[{"fullName":"a/b","ownerType":"Organization","ownerId":1}]}`,
		"lower-case type":           `{"appId":1,"repos":[{"fullName":"a/b","ownerType":"user","ownerId":1}]}`,
		"owner ID zero":             `{"appId":1,"repos":[{"fullName":"a/b","ownerType":"User","ownerId":0}]}`,
	} {
		if _, err := ghrepo.ParseAllowlist(strings.NewReader(in)); err == nil {
			t.Error(name, "accepted")
		}
	}
}
