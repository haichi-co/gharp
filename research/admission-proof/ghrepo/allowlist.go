// Package ghrepo is the reference GitHub adapter for the admission broker (#45).
package ghrepo

import (
	"io"
	"regexp"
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
	ID   int64  `json:"id,omitempty"`
}
type Repo struct {
	FullName string `json:"fullName"`
	ID       int64  `json:"id,omitempty"`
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
	add := func(key string, id int64, ok bool) bool {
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
		p.Orgs = append(p.Orgs, protocol.Allowed{Name: o.Name, ID: o.ID})
	}
	for _, r := range a.Repos {
		p.Repos = append(p.Repos, protocol.Allowed{Name: r.FullName, ID: r.ID})
	}
	return p
}
