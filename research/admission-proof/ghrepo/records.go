// Package ghrepo is the reference GitHub adapter for the admission broker (#45).
package ghrepo

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"

	proof "gharp.local/admissionproof"
	"gharp.local/admissionproof/ghapi"
	"gharp.local/admissionproof/protocol"
)

var (
	errRecords = errors.New("invalid trust records")
	fullName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$`)
)

// Record is one operator's manual statement that a repository may be served.
// Nothing here inspects the repository: a later workflow or settings change is
// not detected, so the expiry is what forces another review.
type Record struct {
	InstallationID int64     `json:"installationId"`
	OwnerID        int64     `json:"ownerId"`
	RepositoryID   int64     `json:"repositoryId"`
	FullName       string    `json:"fullName"`
	ReviewedBy     string    `json:"reviewedBy"`
	ReviewedAt     time.Time `json:"reviewedAt"`
	ExpiresAt      time.Time `json:"expiresAt"`
}

// Records is the reviewed, non-secret file of manual trust records.
type Records struct {
	// Version orders policy installs. The gateway only accepts a higher one.
	Version      uint64   `json:"version"`
	AppID        int64    `json:"appId"`
	Repositories []Record `json:"repositories"`
}

func (r Record) identity() proof.Identity {
	return proof.Identity{OrgID: r.OwnerID, RepoID: r.RepositoryID, InstallationID: r.InstallationID, FullName: r.FullName}
}

// Digest identifies this exact review. Changing any field changes it.
func (r Record) Digest() string {
	r.ReviewedAt, r.ExpiresAt = r.ReviewedAt.UTC(), r.ExpiresAt.UTC()
	b, _ := json.Marshal(r) // Strings, integers and validated times.
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ParseRecords decodes strictly; unknown fields and duplicates are rejected.
func ParseRecords(in io.Reader) (Records, error) {
	var r Records
	if ghapi.DecodeStrict(in, &r) != nil {
		return Records{}, errRecords
	}
	if err := r.validate(); err != nil {
		return Records{}, err
	}
	return r, nil
}

func (r Records) validate() error {
	if r.Version == 0 || r.AppID <= 0 {
		return errRecords
	}
	ids, names := map[int64]bool{}, map[string]bool{}
	for _, v := range r.Repositories {
		name := strings.ToLower(v.FullName)
		_, repo, _ := strings.Cut(v.FullName, "/")
		if v.InstallationID <= 0 || v.OwnerID <= 0 || v.RepositoryID <= 0 || !fullName.MatchString(v.FullName) ||
			repo == "." || repo == ".." || strings.TrimSpace(v.ReviewedBy) == "" || v.ReviewedAt.IsZero() ||
			!v.ExpiresAt.After(v.ReviewedAt) || v.ReviewedAt.Year() > 9999 || v.ExpiresAt.Year() > 9999 ||
			ids[v.RepositoryID] || names[name] {
			return errRecords
		}
		ids[v.RepositoryID], names[name] = true, true
	}
	return nil
}

// Policy derives the gateway policy from the records, so the two cannot
// disagree unless one is replaced without the other. No records admits nothing.
// Each entry expires with its record, so the policy as a whole does not: an
// empty or fully expired list is a valid policy that denies everything.
func (r Records) Policy() protocol.RepoPolicy {
	p := protocol.RepoPolicy{Version: r.Version, ExpiresAt: time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)}
	for _, v := range r.Repositories {
		p.Entries = append(p.Entries, protocol.RepoTrust{Identity: v.identity(), Digest: v.Digest(), ExpiresAt: v.ExpiresAt.UTC(), ReviewedAt: v.ReviewedAt.UTC()})
	}
	return p
}
