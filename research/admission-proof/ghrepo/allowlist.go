// Package ghrepo is the reference GitHub adapter for the admission broker (#45).
package ghrepo

import (
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"errors"

	"gharp.local/admissionproof/ghapi"
	"gharp.local/admissionproof/protocol"
)

var (
	errAllowlist = errors.New("invalid allowlist")
	orgName      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`)
	repoName     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// Org, User and Repo are allowlist entries. A nonzero ID must equal GitHub's own
// numeric ID, which survives a rename; names match without regard to case.
type Org struct {
	Name string `json:"name"`
	ID   ID     `json:"id,omitempty"`
}

// User is a personal account. Its ID is required.
type User struct {
	Name string `json:"name"`
	ID   ID     `json:"id"`
}

// Repo is one repository. An organization's needs no more than its name. A
// user's must say OwnerType "User" and give that account's OwnerID.
type Repo struct {
	FullName  string `json:"fullName"`
	ID        ID     `json:"id,omitempty"`
	OwnerType string `json:"ownerType,omitempty"`
	OwnerID   ID     `json:"ownerId,omitempty"`
}

// personal reports a well-formed user repository entry.
func (r Repo) personal() bool { return r.OwnerType == "User" && r.OwnerID > 0 }

// ID is an optional numeric pin. Omitted means name-only (zero); a present
// value must be a positive integer, so 0, null and negatives are refused.
type ID int64

func (i *ID) UnmarshalJSON(b []byte) error {
	n, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil || n <= 0 {
		return errAllowlist
	}
	*i = ID(n)
	return nil
}

// Allowlist is the non-secret file or environment value that is the only
// authority on what is served. An organization or user admits all of its own
// repositories, and no entry crosses from one kind of account to the other.
type Allowlist struct {
	AppID int64  `json:"appId"`
	Orgs  []Org  `json:"orgs"`
	Users []User `json:"users,omitempty"`
	Repos []Repo `json:"repos"`
}

// ParseAllowlist decodes strictly; unknown fields and duplicates are rejected.
func ParseAllowlist(in io.Reader) (Allowlist, error) {
	var a Allowlist
	if ghapi.DecodeStrict(in, &a) != nil || a.validate() != nil {
		return Allowlist{}, errAllowlist
	}
	return a, nil
}

func (a Allowlist) validate() error {
	if a.AppID <= 0 {
		return errAllowlist
	}
	seen := map[string]bool{}
	add := func(key string, id ID, ok bool) bool {
		key = strings.ToLower(key)
		bad := !ok || id < 0 || seen[key]
		seen[key] = true
		return !bad
	}
	// One login is one kind of account, so no two entries may say otherwise.
	kinds := map[string]bool{}
	consistent := func(login string, user bool) bool {
		login = strings.ToLower(login)
		was, known := kinds[login]
		kinds[login] = user
		return !known || was == user
	}
	for _, o := range a.Orgs {
		if !consistent(o.Name, false) || !add(o.Name, o.ID, orgName.MatchString(o.Name)) {
			return errAllowlist
		}
	}
	for _, u := range a.Users {
		if !consistent(u.Name, true) || !add(u.Name, u.ID, u.ID > 0 && orgName.MatchString(u.Name)) {
			return errAllowlist
		}
	}
	for _, r := range a.Repos {
		owner, name, _ := strings.Cut(r.FullName, "/")
		kind := r.personal() || (r.OwnerType == "" || r.OwnerType == "Organization") && r.OwnerID == 0
		if !consistent(owner, r.personal()) || !add(r.FullName, r.ID, kind && orgName.MatchString(owner) && repoName.MatchString(name) && name != "." && name != "..") {
			return errAllowlist
		}
	}
	return nil
}

// Policy derives the gateway policy. An empty allowlist admits nothing.
func (a Allowlist) Policy() protocol.RepoPolicy {
	var p protocol.RepoPolicy
	for _, o := range a.Orgs {
		p.Orgs = append(p.Orgs, protocol.Allowed{Name: o.Name, ID: int64(o.ID)})
	}
	for _, u := range a.Users {
		p.Users = append(p.Users, protocol.Allowed{Name: u.Name, ID: int64(u.ID)})
	}
	for _, r := range a.Repos {
		p.Repos = append(p.Repos, protocol.Allowed{Name: r.FullName, ID: int64(r.ID), OwnerID: int64(r.OwnerID)})
	}
	return p
}

// AllowsOwner reports whether an installation's account is admitted. It must
// have an entry of its own type with that name (a pinned ID must equal id) or,
// if no such entry matches, a repository entry of that type with that owner.
// Repository ID pins are not checked here.
func (a Allowlist) AllowsOwner(login string, id int64, accountType string) bool {
	switch accountType {
	case "Organization":
		for _, o := range a.Orgs {
			if strings.EqualFold(o.Name, login) {
				return o.ID == 0 || int64(o.ID) == id
			}
		}
	case "User":
		for _, u := range a.Users {
			if strings.EqualFold(u.Name, login) {
				return int64(u.ID) == id
			}
		}
	default:
		return false
	}
	for _, r := range a.Repos {
		owner, _, _ := strings.Cut(r.FullName, "/")
		if !strings.EqualFold(owner, login) {
			continue
		}
		if accountType == "User" && r.personal() && int64(r.OwnerID) == id ||
			accountType == "Organization" && !r.personal() {
			return true
		}
	}
	return false
}

// NamesOwner reports whether any entry mentions this account, by name only.
func (a Allowlist) NamesOwner(login string) bool {
	owned := func(name string) bool { return strings.EqualFold(name, login) }
	return slices.ContainsFunc(a.Orgs, func(o Org) bool { return owned(o.Name) }) ||
		slices.ContainsFunc(a.Users, func(u User) bool { return owned(u.Name) }) ||
		slices.ContainsFunc(a.Repos, func(r Repo) bool {
			owner, _, _ := strings.Cut(r.FullName, "/")
			return owned(owner)
		})
}

// AllowsName reports whether a repository is named, or its owner is an
// organization or user entry. Names only: types and ID pins are enforced by the
// broker.
func (a Allowlist) AllowsName(fullName string) bool {
	owner, _, ok := strings.Cut(fullName, "/")
	if ok && (slices.ContainsFunc(a.Orgs, func(o Org) bool { return strings.EqualFold(o.Name, owner) }) ||
		slices.ContainsFunc(a.Users, func(u User) bool { return strings.EqualFold(u.Name, owner) })) {
		return true
	}
	return slices.ContainsFunc(a.Repos, func(r Repo) bool { return strings.EqualFold(r.FullName, fullName) })
}
