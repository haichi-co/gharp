package protocol

import (
	"testing"

	proof "gharp.local/admissionproof"
)

func TestPolicyAllows(t *testing.T) {
	id := proof.Identity{OrgID: 10, RepoID: 20, InstallationID: 30, FullName: "Haichi-Co/Repo"}
	for name, c := range map[string]struct {
		p    RepoPolicy
		want bool
	}{
		"empty":               {RepoPolicy{}, false},
		"org":                 {RepoPolicy{Orgs: []Allowed{{Name: "haichi-co", ID: 0}}}, true},
		"org with id":         {RepoPolicy{Orgs: []Allowed{{Name: "HAICHI-CO", ID: 10}}}, true},
		"org wrong id":        {RepoPolicy{Orgs: []Allowed{{Name: "haichi-co", ID: 11}}}, false},
		"other org":           {RepoPolicy{Orgs: []Allowed{{Name: "haichi", ID: 0}}}, false},
		"repo":                {RepoPolicy{Repos: []Allowed{{Name: "haichi-co/repo", ID: 0}}}, true},
		"repo with id":        {RepoPolicy{Repos: []Allowed{{Name: "haichi-co/repo", ID: 20}}}, true},
		"repo wrong id":       {RepoPolicy{Repos: []Allowed{{Name: "haichi-co/repo", ID: 21}}}, false},
		"renamed repo":        {RepoPolicy{Repos: []Allowed{{Name: "haichi-co/old", ID: 20}}}, false},
		"sibling repo":        {RepoPolicy{Repos: []Allowed{{Name: "haichi-co/other", ID: 0}}}, false},
		"mixed, org mismatch": {RepoPolicy{Orgs: []Allowed{{Name: "x", ID: 0}}, Repos: []Allowed{{Name: "haichi-co/repo", ID: 0}}}, true},
	} {
		if got := c.p.Allows(id); got != c.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

func TestValidPolicy(t *testing.T) {
	for name, c := range map[string]struct {
		p    RepoPolicy
		want bool
	}{
		"empty":            {RepoPolicy{}, true},
		"both":             {RepoPolicy{Orgs: []Allowed{{Name: "a", ID: 1}}, Repos: []Allowed{{Name: "a/b", ID: 0}}}, true},
		"duplicate org":    {RepoPolicy{Orgs: []Allowed{{Name: "a", ID: 0}, {Name: "A", ID: 1}}}, false},
		"duplicate repo":   {RepoPolicy{Repos: []Allowed{{Name: "a/b", ID: 0}, {Name: "A/B", ID: 0}}}, false},
		"org with slash":   {RepoPolicy{Orgs: []Allowed{{Name: "a/b", ID: 0}}}, false},
		"repo without org": {RepoPolicy{Repos: []Allowed{{Name: "b", ID: 0}}}, false},
		"negative id":      {RepoPolicy{Orgs: []Allowed{{Name: "a", ID: -1}}}, false},
		"dot repo":         {RepoPolicy{Repos: []Allowed{{Name: "a/..", ID: 0}}}, false},
	} {
		if got := validPolicy(c.p); got != c.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}
