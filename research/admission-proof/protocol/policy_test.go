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
		"org":                 {RepoPolicy{Orgs: []Allowed{{"haichi-co", 0}}}, true},
		"org with id":         {RepoPolicy{Orgs: []Allowed{{"HAICHI-CO", 10}}}, true},
		"org wrong id":        {RepoPolicy{Orgs: []Allowed{{"haichi-co", 11}}}, false},
		"other org":           {RepoPolicy{Orgs: []Allowed{{"haichi", 0}}}, false},
		"repo":                {RepoPolicy{Repos: []Allowed{{"haichi-co/repo", 0}}}, true},
		"repo with id":        {RepoPolicy{Repos: []Allowed{{"haichi-co/repo", 20}}}, true},
		"repo wrong id":       {RepoPolicy{Repos: []Allowed{{"haichi-co/repo", 21}}}, false},
		"renamed repo":        {RepoPolicy{Repos: []Allowed{{"haichi-co/old", 20}}}, false},
		"sibling repo":        {RepoPolicy{Repos: []Allowed{{"haichi-co/other", 0}}}, false},
		"mixed, org mismatch": {RepoPolicy{Orgs: []Allowed{{"x", 0}}, Repos: []Allowed{{"haichi-co/repo", 0}}}, true},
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
		"both":             {RepoPolicy{Orgs: []Allowed{{"a", 1}}, Repos: []Allowed{{"a/b", 0}}}, true},
		"duplicate org":    {RepoPolicy{Orgs: []Allowed{{"a", 0}, {"A", 1}}}, false},
		"duplicate repo":   {RepoPolicy{Repos: []Allowed{{"a/b", 0}, {"A/B", 0}}}, false},
		"org with slash":   {RepoPolicy{Orgs: []Allowed{{"a/b", 0}}}, false},
		"repo without org": {RepoPolicy{Repos: []Allowed{{"b", 0}}}, false},
		"negative id":      {RepoPolicy{Orgs: []Allowed{{"a", -1}}}, false},
		"dot repo":         {RepoPolicy{Repos: []Allowed{{"a/..", 0}}}, false},
	} {
		if got := validPolicy(c.p); got != c.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}
