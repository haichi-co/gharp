package fallback

import (
	"testing"
	"time"

	"gharp.local/admissionproof/ghrepo"
)

func acme(users []ghrepo.User, orgs []ghrepo.Org, repos ...ghrepo.Repo) ghrepo.Allowlist {
	return ghrepo.Allowlist{AppID: 1, Users: users, Orgs: orgs, Repos: repos}
}

// The timer moves an overdue job of a personal repository as it does an
// organization's, and no entry reaches across the two kinds of account.
func TestOwnerTypes(t *testing.T) {
	user := []ghrepo.User{{Name: "Acme", ID: 9}}
	org := []ghrepo.Org{{Name: "acme", ID: 9}}
	for name, c := range map[string]struct {
		owner, repoOwner string
		allowlist        ghrepo.Allowlist
		moved            bool
	}{
		"user entry":       {owner: "User", allowlist: acme(user, nil), moved: true},
		"user repository":  {owner: "User", allowlist: acme(nil, nil, ghrepo.Repo{FullName: "acme/app", OwnerType: "User", OwnerID: 9}), moved: true},
		"org entry":        {owner: "Organization", allowlist: acme(nil, org), moved: true},
		"org for a user":   {owner: "User", allowlist: acme(nil, org)},
		"plain repository": {owner: "User", allowlist: acme(nil, nil, ghrepo.Repo{FullName: "acme/app"})},
		"user for an org":  {owner: "Organization", allowlist: acme(user, nil)},
		"user repository for an org": {owner: "Organization",
			allowlist: acme(nil, nil, ghrepo.Repo{FullName: "acme/app", OwnerType: "User", OwnerID: 9})},
		"wrong user ID":  {owner: "User", allowlist: acme([]ghrepo.User{{Name: "acme", ID: 8}}, nil)},
		"wrong owner ID": {owner: "User", allowlist: acme(nil, nil, ghrepo.Repo{FullName: "acme/app", OwnerType: "User", OwnerID: 8})},
		"repository of another type than its installation": {owner: "User", repoOwner: "Organization",
			allowlist: acme(user, org)},
	} {
		t.Run(name, func(t *testing.T) {
			h := newOwnerHarness(t, move, c.owner, c.allowlist)
			h.repoOwner = c.repoOwner
			h.add(1, &job{Name: "build"})
			h.cycle(0)
			h.cycle(time.Hour)
			h.settle()
			if c.moved {
				h.expect("cancel 1, rerun 1", "1/1 moved")
			} else {
				h.expect("", "")
			}
		})
	}
}

// Making the repository public ends the timer's reach at the next discovery.
func TestPersonalRepositoryMadePublicIsLeftAlone(t *testing.T) {
	h := newOwnerHarness(t, move, "User", acme([]ghrepo.User{{Name: "acme", ID: 9}}, nil))
	h.cycle(0)
	h.repos[0].private, h.repos[2].private = false, false
	h.cycle(discoveryAge)
	h.add(1, &job{Name: "build"})
	h.cycle(0)
	h.cycle(time.Hour)
	h.settle()
	h.expect("", "")
}
