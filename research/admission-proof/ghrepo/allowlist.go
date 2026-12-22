// Package ghrepo is the reference GitHub adapter for the admission broker (#45).
package ghrepo

import (
	"io"
	"regexp"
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

// Org and Repo are allowlist entries. A nonzero ID must equal GitHub's own
// numeric ID, which survives a rename; names match without regard to case.
type Org struct {
	Name string `json:"name"`
	ID   ID     `json:"id,omitempty"`
}
type Repo struct {
	FullName string `json:"fullName"`
	ID       ID     `json:"id,omitempty"`
}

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
// authority on what is served. An organization admits all of its repositories.
type Allowlist struct {
	AppID int64  `json:"appId"`
	Orgs  []Org  `json:"orgs"`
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
	for _, o := range a.Orgs {
		if !add(o.Name, o.ID, orgName.MatchString(o.Name)) {
			return errAllowlist
		}
	}
	for _, r := range a.Repos {
		owner, name, _ := strings.Cut(r.FullName, "/")
		if !add(r.FullName, r.ID, orgName.MatchString(owner) && repoName.MatchString(name) && name != "." && name != "..") {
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
	for _, r := range a.Repos {
		p.Repos = append(p.Repos, protocol.Allowed{Name: r.FullName, ID: int64(r.ID)})
	}
	return p
}

// AllowsOwner reports whether an installation's account is admitted: an
// organization entry with that name (its ID, if pinned, must equal id) or, if
// no organization entry matches, a repository entry with that owner.
// Repository ID pins are not checked here.
func (a Allowlist) AllowsOwner(login string, id int64) bool {
	for _, o := range a.Orgs {
		if strings.EqualFold(o.Name, login) {
			return o.ID == 0 || int64(o.ID) == id
		}
	}
	for _, r := range a.Repos {
		if owner, _, _ := strings.Cut(r.FullName, "/"); strings.EqualFold(owner, login) {
			return true
		}
	}
	return false
}

// AllowsName reports whether a repository is named, or its owner is an
// organization entry. Names only: ID pins are enforced by the broker.
func (a Allowlist) AllowsName(fullName string) bool {
	owner, _, ok := strings.Cut(fullName, "/")
	for _, o := range a.Orgs {
		if ok && strings.EqualFold(o.Name, owner) {
			return true
		}
	}
	for _, r := range a.Repos {
		if strings.EqualFold(r.FullName, fullName) {
			return true
		}
	}
	return false
}
