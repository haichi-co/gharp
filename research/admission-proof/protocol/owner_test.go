package protocol

import (
	"encoding/json"
	"strings"
	"testing"

	proof "gharp.local/admissionproof"
)

// No entry crosses from one kind of account to the other.
func TestPolicyAllowsByOwnerType(t *testing.T) {
	org := proof.Identity{OrgID: 10, RepoID: 20, InstallationID: 30, FullName: "Name/Repo"}
	user := org
	user.Personal = true
	plain := Allowed{Name: "name/repo"}
	owned := Allowed{Name: "name/repo", OwnerID: 10}
	account := []Allowed{{Name: "name", ID: 10}}
	for name, c := range map[string]struct {
		p         RepoPolicy
		org, user bool
	}{
		"organization":     {RepoPolicy{Orgs: account}, true, false},
		"user":             {RepoPolicy{Users: account}, false, true},
		"wrong user ID":    {RepoPolicy{Users: []Allowed{{Name: "name", ID: 11}}}, false, false},
		"unpinned user":    {RepoPolicy{Users: []Allowed{{Name: "name"}}}, false, false},
		"plain repository": {RepoPolicy{Repos: []Allowed{plain}}, true, false},
		"user repository":  {RepoPolicy{Repos: []Allowed{owned}}, false, true},
		"wrong owner ID":   {RepoPolicy{Repos: []Allowed{{Name: "name/repo", OwnerID: 11}}}, false, false},
		"wrong repo ID":    {RepoPolicy{Repos: []Allowed{{Name: "name/repo", ID: 21, OwnerID: 10}}}, false, false},
	} {
		if got := c.p.Allows(org); got != c.org {
			t.Errorf("%s: organization %v", name, got)
		}
		if got := c.p.Allows(user); got != c.user {
			t.Errorf("%s: user %v", name, got)
		}
	}
	for name, p := range map[string]RepoPolicy{
		"user without ID":     {Users: []Allowed{{Name: "a"}}},
		"both kinds":          {Orgs: []Allowed{{Name: "a"}}, Users: []Allowed{{Name: "A", ID: 1}}},
		"account with owner":  {Orgs: []Allowed{{Name: "a", OwnerID: 1}}},
		"negative owner ID":   {Repos: []Allowed{{Name: "a/b", OwnerID: -1}}},
		"duplicate user name": {Users: []Allowed{{Name: "a", ID: 1}, {Name: "a", ID: 2}}},
	} {
		if validPolicy(p) {
			t.Error(name, "accepted")
		}
	}
}

// Organization records and policies are written exactly as before, so an
// existing journal needs no migration and the previous build can still read one
// that never admitted a user.
func TestOrganizationJournalFormIsUnchanged(t *testing.T) {
	for _, v := range []any{
		proof.Identity{OrgID: 10, RepoID: 20, InstallationID: 30, FullName: "a/b"},
		RepoPolicy{Orgs: canonical([]Allowed{{Name: "a", ID: 1}}), Repos: canonical([]Allowed{{Name: "a/b"}}), Users: canonical(nil)},
	} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		for _, added := range []string{"Personal", "Users", "OwnerID"} {
			if strings.Contains(string(raw), added) {
				t.Error(added, "written for an organization:", string(raw))
			}
		}
	}
}
