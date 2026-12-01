// Package protocol is a local reference protocol, not a deployed supervisor.
// SQLite and agent bookkeeping are real; external runtime effects need a backend.
package protocol

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	proof "gharp.local/admissionproof"
	_ "modernc.org/sqlite"
)

var (
	ErrStore       = errors.New("journal unavailable or invalid")
	ErrFenced      = errors.New("supervisor epoch fenced")
	ErrBusy        = errors.New("durable global lease occupied")
	ErrReplay      = errors.New("receipt already consumed")
	ErrPhase       = errors.New("invalid protocol transition")
	ErrQuarantined = errors.New("effect outcome requires reconciliation")
)

type Phase string

const (
	Reserved       Phase = "reserved"
	Minting        Phase = "minting"
	TokenReady     Phase = "token-ready"
	Bootstrapping  Phase = "bootstrapping"
	Registered     Phase = "registered"
	StartRequested Phase = "start-requested"
	Running        Phase = "running"
	Quarantined    Phase = "quarantined"
)

type Owner struct {
	StoreID string
	Epoch   uint64
}
type Key struct {
	StoreID            string
	Epoch              uint64
	LeaseID, RequestID string
}
type Receipt struct {
	JobID, AppID                         int64
	Identity                             proof.Identity
	PolicyRevision                       uint64
	AdmissionDigest, LabelsDigest, Image string
}
type record struct {
	Receipt                   Receipt
	State, LeaseID, RequestID string
	Manifest                  *LaunchManifest `json:",omitempty"`
	BoundAtUnix               int64           `json:",omitempty"`
}
type Lease struct {
	Key              Key
	Receipt          Receipt
	Phase            Phase
	TokenExpiresUnix int64
	RunnerID         int64
	Manifest         *LaunchManifest `json:",omitempty"`
}
type state struct {
	Epoch, AckEpoch uint64
	NoUntrackedWork bool
	Receipts        map[int64]record
	Held            *Lease
	Gateway         *gatewayState `json:",omitempty"`
	Agent           *agentState   `json:",omitempty"`
}
type FenceProof struct {
	Owner                              Owner
	OldRequestsFenced, NoUntrackedWork bool
}
type ExitProof struct {
	Owner                                                                                   Owner
	LeaseID, RequestID                                                                      string
	StartsSettled, RuntimeExited, BootstrapExited, RegistrationAbsent, NoFutureRegistration bool
}
type BootstrapProof struct {
	Key                                                          Key
	RunnerID                                                     int64
	ProcessExited, InputClosed, TokenRemoved, ListenerNotStarted bool
}

var identifier = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var image = regexp.MustCompile(`^[a-z0-9./:_-]+@sha256:[0-9a-f]{64}$`)
var fullName = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

func validReceipt(r Receipt) bool {
	parts := strings.Split(r.Identity.FullName, "/")
	return r.JobID > 0 && r.AppID > 0 && r.Identity.OrgID > 0 && r.Identity.RepoID > 0 && r.Identity.InstallationID > 0 && fullName.MatchString(r.Identity.FullName) && parts[0] != "." && parts[0] != ".." && parts[1] != "." && parts[1] != ".." && r.PolicyRevision > 0 && digest.MatchString(r.AdmissionDigest) && digest.MatchString(r.LabelsDigest) && image.MatchString(r.Image)
}
func validPhase(p Phase) bool {
	return p == Reserved || p == Minting || p == TokenReady || p == Bootstrapping || p == Registered || p == StartRequested || p == Running || p == Quarantined
}

func validate(st *state) bool {
	if !validAgentState(st) {
		return false
	}
	if !validGatewayState(st.Gateway) {
		return false
	}
	if st.Receipts == nil || st.Epoch > math.MaxInt64 || st.AckEpoch > st.Epoch {
		return false
	}
	if st.Gateway != nil {
		for _, d := range st.Gateway.Deliveries {
			if d.Epoch > st.Epoch {
				return false
			}
			if d.JobID > 0 {
				if _, ok := st.Receipts[d.JobID]; !ok {
					return false
				}
			}
		}
	}
	leases, requests := map[string]bool{}, map[string]bool{}
	for id, r := range st.Receipts {
		if r.Manifest != nil && (!validLaunchManifest(r.Receipt, *r.Manifest) || r.BoundAtUnix <= 0) {
			return false
		}
		if r.Manifest == nil && r.BoundAtUnix != 0 {
			return false
		}
		if id != r.Receipt.JobID || !validReceipt(r.Receipt) || (r.State != "admitted" && r.State != "spent" && r.State != "terminal" && r.State != "revoked") {
			return false
		}
		if r.LeaseID != "" {
			if !identifier.MatchString(r.LeaseID) || !identifier.MatchString(r.RequestID) || leases[r.LeaseID] || requests[r.RequestID] || r.State == "admitted" {
				return false
			}
			leases[r.LeaseID] = true
			requests[r.RequestID] = true
		} else if r.RequestID != "" || r.State == "spent" {
			return false
		}
	}
	if l := st.Held; l != nil {
		if l.Manifest != nil && !validLaunchManifest(l.Receipt, *l.Manifest) {
			return false
		}
		r, ok := st.Receipts[l.Receipt.JobID]
		if r.Manifest != nil && (l.Manifest == nil || *r.Manifest != *l.Manifest) {
			return false
		}
		if !ok || l.Receipt != r.Receipt || l.Key.Epoch == 0 || l.Key.Epoch > st.Epoch || !validPhase(l.Phase) || l.Key.LeaseID != r.LeaseID || l.Key.RequestID != r.RequestID || r.State == "admitted" || r.State == "terminal" {
			return false
		}
		if (l.Phase == Registered || l.Phase == StartRequested || l.Phase == Running) && l.RunnerID <= 0 {
			return false
		}
	}
	return true
}

type Store struct {
	db *sql.DB
	id string
}

func connect(path, id string) (*Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, ErrStore
	}
	uriPath := filepath.ToSlash(abs)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	u := url.URL{Scheme: "file", Path: uriPath}
	q := url.Values{"mode": {"rw"}, "_pragma": {"busy_timeout(5000)", "foreign_keys(1)", "synchronous(3)"}}
	u.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, ErrStore
	}
	db.SetMaxOpenConns(1)
	return &Store{db: db, id: id}, nil
}

// Provision is intentionally separate from Open and refuses any existing path.
// Failure leaves evidence in place; it never deletes/recreates an unknown store.
func Provision(ctx context.Context, path, id string) (*Store, error) {
	if !identifier.MatchString(id) {
		return nil, ErrStore
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, ErrStore
	}
	if err = f.Close(); err != nil {
		return nil, ErrStore
	}
	s, err := connect(path, id)
	if err != nil {
		return nil, err
	}
	initial, _ := json.Marshal(state{Receipts: map[int64]record{}})
	_, err = s.db.ExecContext(ctx, `CREATE TABLE journal (singleton INTEGER PRIMARY KEY CHECK(singleton=1), store_id TEXT NOT NULL, schema_version INTEGER NOT NULL CHECK(schema_version=1), state BLOB NOT NULL)`)
	if err == nil {
		_, err = s.db.ExecContext(ctx, `INSERT INTO journal VALUES(1,?,1,?)`, id, initial)
	}
	if err != nil {
		s.Close()
		return nil, ErrStore
	}
	if err = s.check(ctx); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func Open(ctx context.Context, path, expectedID string) (*Store, error) {
	info, err := os.Lstat(path)
	if err != nil || !identifier.MatchString(expectedID) || !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, ErrStore
	}
	s, err := connect(path, expectedID)
	if err != nil {
		return nil, err
	}
	if err = s.check(ctx); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) check(ctx context.Context) error {
	var mode, integrity string
	var sync int
	if s.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode) != nil || mode != "delete" || s.db.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&sync) != nil || sync != 3 || s.db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&integrity) != nil || integrity != "ok" {
		return ErrStore
	}
	return s.change(ctx, nil, func(*state) error { return nil })
}

func (s *Store) change(ctx context.Context, owner *Owner, fn func(*state) error) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return ErrStore
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return ErrStore
	}
	defer func() { _, _ = conn.ExecContext(context.Background(), "ROLLBACK") }()
	var raw []byte
	if conn.QueryRowContext(ctx, "SELECT state FROM journal WHERE singleton=1 AND store_id=? AND schema_version=1", s.id).Scan(&raw) != nil || len(raw) > 8<<20 {
		return ErrStore
	}
	var st state
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&st) != nil || decoder.Decode(new(any)) != io.EOF || !validate(&st) || st.Held != nil && st.Held.Key.StoreID != s.id {
		return ErrStore
	}
	if owner != nil && (owner.StoreID != s.id || owner.Epoch == 0 || owner.Epoch != st.Epoch) {
		return ErrFenced
	}
	if err = fn(&st); err != nil {
		return err
	}
	if !validate(&st) {
		return ErrStore
	}
	raw, err = json.Marshal(st)
	if err != nil || len(raw) > 8<<20 {
		return ErrStore
	}
	if _, err = conn.ExecContext(ctx, "UPDATE journal SET state=? WHERE singleton=1", raw); err != nil {
		return ErrStore
	}
	if _, err = conn.ExecContext(ctx, "COMMIT"); err != nil {
		return ErrStore
	}
	return nil
}

func (s *Store) Acquire(ctx context.Context) (Owner, error) {
	var owner Owner
	err := s.change(ctx, nil, func(st *state) error {
		if st.Epoch == math.MaxInt64 {
			return ErrStore
		}
		st.Epoch++
		st.AckEpoch = 0
		st.NoUntrackedWork = false
		owner = Owner{s.id, st.Epoch}
		return nil
	})
	return owner, err
}

func (s *Store) AckFence(ctx context.Context, owner Owner, p FenceProof) error {
	return s.change(ctx, &owner, func(st *state) error {
		if p.Owner != owner || !p.OldRequestsFenced {
			return ErrQuarantined
		}
		st.AckEpoch = owner.Epoch
		st.NoUntrackedWork = p.NoUntrackedWork
		return nil
	})
}

func (s *Store) Admit(ctx context.Context, owner Owner, r Receipt) error {
	if !validReceipt(r) {
		return ErrStore
	}
	return s.change(ctx, &owner, func(st *state) error {
		if old, ok := st.Receipts[r.JobID]; ok {
			if old.Receipt != r || old.State != "admitted" {
				return ErrReplay
			}
			return nil
		}
		st.Receipts[r.JobID] = record{Receipt: r, State: "admitted"}
		return nil
	})
}

func (s *Store) Receipt(ctx context.Context, jobID int64) (Receipt, error) {
	var r Receipt
	err := s.change(ctx, nil, func(st *state) error {
		v, ok := st.Receipts[jobID]
		if !ok {
			return ErrReplay
		}
		r = v.Receipt
		return nil
	})
	return r, err
}

func (s *Store) Current(ctx context.Context) (*Lease, error) {
	var l *Lease
	err := s.change(ctx, nil, func(st *state) error {
		if st.Held != nil {
			copy := *st.Held
			l = &copy
		}
		return nil
	})
	return l, err
}

func (s *Store) Reserve(ctx context.Context, owner Owner, jobID int64, leaseID, requestID string) (Lease, error) {
	return s.reserve(ctx, owner, jobID, leaseID, requestID, nil)
}
func (s *Store) reserve(ctx context.Context, owner Owner, jobID int64, leaseID, requestID string, manifest *LaunchManifest, boundAt ...time.Time) (Lease, error) {
	var l Lease
	if !identifier.MatchString(leaseID) || !identifier.MatchString(requestID) {
		return l, ErrStore
	}
	err := s.change(ctx, &owner, func(st *state) error {
		if st.AckEpoch != owner.Epoch || !st.NoUntrackedWork {
			return ErrQuarantined
		}
		r, ok := st.Receipts[jobID]
		if !ok || r.State != "admitted" {
			return ErrReplay
		}
		if manifest != nil && !validLaunchManifest(r.Receipt, *manifest) {
			return ErrQuarantined
		}
		if st.Held != nil {
			return ErrBusy
		}
		for _, v := range st.Receipts {
			if v.LeaseID == leaseID || v.RequestID == requestID {
				return ErrReplay
			}
		}
		l = Lease{Key: Key{s.id, owner.Epoch, leaseID, requestID}, Receipt: r.Receipt, Phase: Reserved}
		if manifest != nil {
			copy := *manifest
			l.Manifest = &copy
			r.Manifest = &copy
			now := time.Now()
			if len(boundAt) > 0 {
				now = boundAt[0]
			}
			r.BoundAtUnix = now.Unix()
		}
		st.Held = &l
		r.State = "spent"
		r.LeaseID = leaseID
		r.RequestID = requestID
		st.Receipts[jobID] = r
		return nil
	})
	return l, err
}

func held(st *state, key Key) (*Lease, error) {
	if st.Held == nil || st.Held.Key != key {
		return nil, ErrPhase
	}
	return st.Held, nil
}

func (s *Store) Advance(ctx context.Context, owner Owner, key Key, from, to Phase, expiresUnix int64) error {
	return s.change(ctx, &owner, func(st *state) error {
		l, err := held(st, key)
		if err != nil {
			return err
		}
		if key.Epoch != owner.Epoch {
			return ErrFenced
		}
		legal := from == Reserved && to == Minting || from == Minting && to == TokenReady || from == TokenReady && to == Bootstrapping || from == Registered && to == StartRequested || from == StartRequested && to == Running
		if l.Phase != from || !legal {
			return ErrPhase
		}
		if to == TokenReady {
			if expiresUnix <= 0 {
				return ErrPhase
			}
			l.TokenExpiresUnix = expiresUnix
		}
		l.Phase = to
		return nil
	})
}

func (s *Store) Registered(ctx context.Context, owner Owner, key Key, p BootstrapProof) error {
	return s.change(ctx, &owner, func(st *state) error {
		l, err := held(st, key)
		if err != nil {
			return err
		}
		if key.Epoch != owner.Epoch {
			return ErrFenced
		}
		if l.Phase != Bootstrapping || p.Key != key || p.RunnerID <= 0 || !p.ProcessExited || !p.InputClosed || !p.TokenRemoved || !p.ListenerNotStarted {
			return ErrQuarantined
		}
		l.RunnerID = p.RunnerID
		l.Phase = Registered
		return nil
	})
}

func (s *Store) Quarantine(ctx context.Context, owner Owner, key Key) error {
	return s.change(ctx, &owner, func(st *state) error {
		l, err := held(st, key)
		if err != nil {
			return err
		}
		l.Phase = Quarantined
		return nil
	})
}

func (s *Store) Revoke(ctx context.Context, owner Owner, jobID int64) error {
	return s.change(ctx, &owner, func(st *state) error {
		r, ok := st.Receipts[jobID]
		if !ok {
			return ErrReplay
		}
		if r.State != "terminal" {
			r.State = "revoked"
			st.Receipts[jobID] = r
		}
		if st.Held != nil && st.Held.Receipt.JobID == jobID {
			st.Held.Phase = Quarantined
		}
		return nil
	})
}

// Retire requires stronger evidence than an empty listing, elapsed TTL or an ack
// to stop. ExitProof must come from an authenticated, transaction-fencing agent.
func (s *Store) Retire(ctx context.Context, owner Owner, p ExitProof) error {
	return s.change(ctx, &owner, func(st *state) error {
		l := st.Held
		if l == nil || p.Owner != owner || st.AckEpoch != owner.Epoch || p.LeaseID != l.Key.LeaseID || p.RequestID != l.Key.RequestID || !p.StartsSettled || !p.RuntimeExited || !p.BootstrapExited || !p.RegistrationAbsent || !p.NoFutureRegistration {
			return ErrQuarantined
		}
		r := st.Receipts[l.Receipt.JobID]
		r.State = "terminal"
		st.Receipts[r.Receipt.JobID] = r
		st.Held = nil
		return nil
	})
}
