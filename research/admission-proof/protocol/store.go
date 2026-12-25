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
	"sync"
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
	// ErrRefused is a backend's proof that the daemon answered a launch call
	// with an error and that nothing ran. Only the durable agent reads it.
	ErrRefused = errors.New("start refused, nothing ran")
	// ErrScopeLost is a clear answer that the App no longer has access to the
	// repository. Every other failure to read it is only unknown.
	ErrScopeLost = errors.New("repository access is gone")
	// ErrRetired refuses a runner name the manager was already told is gone.
	ErrRetired = errors.New("runner name is retired")
	// ErrRetiredFull refuses new reservations and retirements rather than
	// forget a retired name.
	ErrRetiredFull = errors.New("retired runner name list is full")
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
	Receipt                           Receipt
	State, LeaseID, RequestID         string
	Manifest                          *LaunchManifest `json:",omitempty"`
	BoundAtUnix                       int64           `json:",omitempty"`
	Key                               Key
	RunnerID, ActualJobID, ConsumedBy int64
	StartedAt, ScopeAt, LifecycleAt   time.Time
	Exit                              *ExitProof `json:",omitempty"`
	Lifecycle, Drain                  string
	// Earlier holds the job's launches that did not run it, after which it was
	// made eligible again. See rearm.go.
	Earlier []spentLaunch `json:",omitempty"`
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
	Version         int `json:",omitempty"`
	Assignments     map[int64]assignment
	Epoch, AckEpoch uint64
	NoUntrackedWork bool
	Receipts        map[int64]record
	Held            *Lease
	Gateway         *gatewayState `json:",omitempty"`
	Agent           *agentState   `json:",omitempty"`
	// Retired maps a runner name that never held a lease, and was answered
	// "gone", to its job. See retire.go.
	Retired map[string]int64 `json:",omitempty"`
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
	return r.JobID > 0 && r.AppID > 0 && r.Identity.OrgID > 0 && r.Identity.RepoID > 0 && r.Identity.InstallationID > 0 && len(r.Identity.FullName) <= 255 && len(r.Image) <= 255 && fullName.MatchString(r.Identity.FullName) && parts[0] != "." && parts[0] != ".." && parts[1] != "." && parts[1] != ".." && r.PolicyRevision > 0 && digest.MatchString(r.AdmissionDigest) && digest.MatchString(r.LabelsDigest) && image.MatchString(r.Image)
}
func validPhase(p Phase) bool {
	return p == Reserved || p == Minting || p == TokenReady || p == Bootstrapping || p == Registered || p == StartRequested || p == Running || p == Quarantined
}

func validate(st *state) bool {
	if !validAgentState(st) || !validateAssignments(st) {
		return false
	}
	if !validGatewayState(st.Gateway) || !validRetired(st) {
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
			switch d.Kind {
			case "in_progress", "completed", "queued":
				r, known := st.Receipts[d.JobID]
				if d.Status == "observed" {
					if known || d.Kind == "queued" || d.JobID <= 0 || st.Assignments[d.JobID].JobID != d.JobID {
						return false
					}
				} else if !known || d.Kind == "queued" && d.Digest != r.Receipt.AdmissionDigest {
					return false
				}
			case "installation", "installation_repositories":
				if d.JobID != 0 || d.Status == "observed" {
					return false
				}
			default:
				return false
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
		if id != r.Receipt.JobID || !validReceipt(r.Receipt) || (r.State != "admitted" && r.State != "spent" && r.State != "terminal" && r.State != "revoked" && r.State != "consumed") {
			return false
		}
		if !validDrain(r.Drain) || (r.ActualJobID != 0 && st.Assignments[r.ActualJobID].LaunchJobID != id) ||
			(r.State == "consumed" && (r.ConsumedBy <= 0 || st.Assignments[id].LaunchJobID != r.ConsumedBy)) ||
			(r.State != "consumed" && r.ConsumedBy != 0) || r.RunnerID < 0 ||
			(!r.StartedAt.IsZero() && (!timestamp(r.StartedAt) || r.RunnerID <= 0)) ||
			(!r.ScopeAt.IsZero() && (!timestamp(r.ScopeAt) || r.Manifest == nil)) ||
			(r.Lifecycle != "" && r.Lifecycle != "queued" && r.Lifecycle != "assigned-elsewhere" && r.Lifecycle != "completed" && r.Lifecycle != "revoked") ||
			(r.Lifecycle == "" && !r.LifecycleAt.IsZero()) || (r.Lifecycle != "" && !timestamp(r.LifecycleAt)) {
			return false
		}
		if !validEarlier(st, id, r, leases, requests) {
			return false
		}
		if r.LeaseID != "" {
			if !validKey(r.Key) || r.Key.LeaseID != r.LeaseID || r.Key.RequestID != r.RequestID || r.Key.Epoch > st.Epoch ||
				(r.State != "terminal" && (st.Held == nil || st.Held.Key != r.Key)) ||
				(r.State == "terminal" && (r.Drain == "" || r.Exit == nil ||
					!validExit(*r.Exit, r.Exit.Owner, r.Key) || r.Exit.Owner.StoreID != r.Key.StoreID ||
					r.Exit.Owner.Epoch < r.Key.Epoch || r.Exit.Owner.Epoch > st.Epoch)) ||
				(r.State != "terminal" && r.Exit != nil) {
				return false
			}
			if !identifier.MatchString(r.LeaseID) || !identifier.MatchString(r.RequestID) || leases[r.LeaseID] || requests[r.RequestID] || r.State == "admitted" {
				return false
			}
			leases[r.LeaseID] = true
			requests[r.RequestID] = true
		} else if r.RequestID != "" || r.State == "spent" || r.State == "terminal" || r.Key != (Key{}) ||
			r.Manifest != nil || r.RunnerID != 0 || !r.StartedAt.IsZero() || r.ActualJobID != 0 || r.Drain != "" || r.Exit != nil {
			return false
		}
	}
	if l := st.Held; l != nil {
		if l.Manifest != nil && !validLaunchManifest(l.Receipt, *l.Manifest) {
			return false
		}
		r, ok := st.Receipts[l.Receipt.JobID]
		if (r.Manifest == nil) != (l.Manifest == nil) || r.Manifest != nil && *r.Manifest != *l.Manifest {
			return false
		}
		if (l.Phase == Quarantined) != (r.Drain != "") || r.RunnerID != l.RunnerID ||
			!ok || r.Key != l.Key || l.Receipt != r.Receipt || l.Key.Epoch == 0 || l.Key.Epoch > st.Epoch || !validPhase(l.Phase) || l.Key.LeaseID != r.LeaseID || l.Key.RequestID != r.RequestID || r.State == "admitted" || r.State == "terminal" {
			return false
		}
		if st.Gateway != nil && (l.Phase == StartRequested || l.Phase == Running) && r.StartedAt.IsZero() {
			return false
		}
		if (l.Phase == Registered || l.Phase == StartRequested || l.Phase == Running) && l.RunnerID <= 0 {
			return false
		}
	}
	return true
}

type Store struct {
	db        *sql.DB
	id        string
	schema    int
	done      chan struct{}
	closeOnce sync.Once
	// mu and writes let Close wait for transactions already running, so no
	// write touches the files after Close returns.
	mu     sync.Mutex
	closed bool
	writes sync.WaitGroup
	// now ages the history. It is nil until a gateway attaches, and nothing is
	// pruned before that. See retention.go.
	now func() time.Time
}

// clock reads now, or zero before a gateway attaches.
func (s *Store) clock() time.Time {
	s.mu.Lock()
	now := s.now
	s.mu.Unlock()
	if now == nil {
		return time.Time{}
	}
	return now()
}

func (s *Store) setClock(now func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = now
}

func connect(path, id string, schema int) (*Store, error) {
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
	return &Store{db: db, id: id, schema: schema, done: make(chan struct{})}, nil
}

// Provision is intentionally separate from Open and refuses any existing path.
// Failure leaves evidence in place; it never deletes/recreates an unknown store.
func Provision(ctx context.Context, path, id string) (*Store, error) {
	return provisionStore(ctx, path, id, 2)
}

func provisionStore(ctx context.Context, path, id string, schema int) (*Store, error) {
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
	s, err := connect(path, id, schema)
	if err != nil {
		return nil, err
	}
	initial, _ := s.encode(&state{Version: 2, Receipts: map[int64]record{}, Assignments: map[int64]assignment{}})
	_, err = s.db.ExecContext(ctx, `CREATE TABLE journal (singleton INTEGER PRIMARY KEY CHECK(singleton=1), store_id TEXT NOT NULL, schema_version INTEGER NOT NULL CHECK(schema_version IN (1,2)), state BLOB NOT NULL)`)
	if err == nil {
		_, err = s.db.ExecContext(ctx, `INSERT INTO journal VALUES(1,?,?,?)`, id, schema, initial)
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
	return openStore(ctx, path, expectedID, 2)
}

func openStore(ctx context.Context, path, expectedID string, schema int) (*Store, error) {
	info, err := os.Lstat(path)
	if err != nil || !identifier.MatchString(expectedID) || !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, ErrStore
	}
	s, err := connect(path, expectedID, schema)
	if err != nil {
		return nil, err
	}
	if err = s.check(ctx); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}
func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		close(s.done)
	})
	s.writes.Wait()
	return s.db.Close()
}

// The agent ledger retains its independent v1 schema and wire representation.
// The broker journal never accepts it (or any legacy broker journal).
func (s *Store) encode(st *state) ([]byte, error) {
	if s.schema == 1 {
		return json.Marshal(struct {
			Epoch, AckEpoch uint64
			NoUntrackedWork bool
			Receipts        map[int64]record
			Held            *Lease
			Agent           *agentState `json:",omitempty"`
		}{Receipts: st.Receipts, Agent: st.Agent})
	}
	return json.Marshal(st)
}

func (s *Store) valid(st *state) bool {
	if !validate(st) || s.schema == 2 && st.Agent != nil {
		return false
	}
	if s.schema == 1 && (st.Epoch != 0 || st.AckEpoch != 0 || st.NoUntrackedWork ||
		st.Held != nil || st.Gateway != nil || len(st.Retired) != 0 || len(st.Receipts) != 0 || len(st.Assignments) != 0) {
		return false
	}
	for _, r := range st.Receipts {
		if r.Key != (Key{}) && r.Key.StoreID != s.id {
			return false
		}
		for _, e := range r.Earlier {
			if e.Key.StoreID != s.id {
				return false
			}
		}
	}
	return true
}

func (s *Store) check(ctx context.Context) error {
	var mode, integrity string
	var sync int
	if s.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode) != nil || mode != "delete" || s.db.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&sync) != nil || sync != 3 || s.db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&integrity) != nil || integrity != "ok" {
		return ErrStore
	}
	return s.change(ctx, nil, func(*state) error { return nil })
}

func (s *Store) change(ctx context.Context, owner *Owner, fn func(*state) error) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrStore
	}
	s.writes.Add(1)
	now := s.now
	s.mu.Unlock()
	defer s.writes.Done()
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
	if conn.QueryRowContext(ctx, "SELECT state FROM journal WHERE singleton=1 AND store_id=? AND schema_version=? AND length(state)<=?", s.id, s.schema, 8<<20).Scan(&raw) != nil || len(raw) > 8<<20 {
		return ErrStore
	}
	var st state
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if uniqueJSON(json.NewDecoder(bytes.NewReader(raw))) != nil || decoder.Decode(&st) != nil || decoder.Decode(new(any)) != io.EOF {
		return ErrStore
	}
	if s.schema == 1 {
		if st.Version != 0 || st.Assignments != nil {
			return ErrStore
		}
		st.Version, st.Assignments = 2, map[int64]assignment{}
	}
	if !s.valid(&st) {
		return ErrStore
	}
	if owner != nil && (owner.StoreID != s.id || owner.Epoch == 0 || owner.Epoch != st.Epoch) {
		return ErrFenced
	}
	if err = fn(&st); err != nil {
		return err
	}
	// Then drop what has aged out, so a journal near its size limit shrinks.
	if now != nil {
		pruneHistory(&st, now())
	}
	// Whatever this transaction did, drop the names it made impossible to launch.
	pruneRetired(&st)
	if !s.valid(&st) {
		return ErrStore
	}
	raw, err = s.encode(&st)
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
		// A lease that may be running a job is left for the successor to take
		// over or drain, once it has asked the agent (see takeOver).
		if st.Held != nil && st.Held.Phase != StartRequested && st.Held.Phase != Running {
			requestDrain(st, "recovery")
		}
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
		if st.Assignments[r.JobID].JobID != 0 {
			return ErrReplay
		}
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
	now := time.Now()
	if len(boundAt) > 0 {
		now = boundAt[0]
	}
	return s.reserveChecked(ctx, owner, jobID, leaseID, requestID, manifest, now, nil)
}

func (s *Store) reserveChecked(ctx context.Context, owner Owner, jobID int64, leaseID, requestID string, manifest *LaunchManifest, now time.Time, check func(*state) error) (Lease, error) {
	var l Lease
	if !identifier.MatchString(leaseID) || !identifier.MatchString(requestID) {
		return l, ErrStore
	}
	err := s.change(ctx, &owner, func(st *state) error {
		if st.AckEpoch != owner.Epoch || !st.NoUntrackedWork {
			return ErrQuarantined
		}
		if check != nil {
			if err := check(st); err != nil {
				return err
			}
		}
		r, ok := st.Receipts[jobID]
		if !ok || r.State != "admitted" || st.Assignments[jobID].JobID != 0 {
			return ErrReplay
		}
		if manifest != nil && !validLaunchManifest(r.Receipt, *manifest) {
			return ErrQuarantined
		}
		// The same transaction that would reserve decides this, so a name is
		// either retired or leased, never both.
		pruneRetired(st)
		if manifest != nil {
			if _, retired := st.Retired[manifest.Request.RunnerName]; retired {
				return ErrRetired
			}
		}
		if len(st.Retired) >= maxRetired {
			return ErrRetiredFull
		}
		if st.Held != nil {
			return ErrBusy
		}
		for _, v := range st.Receipts {
			if v.LeaseID == leaseID || v.RequestID == requestID || v.usedEarlier(leaseID, requestID) {
				return ErrReplay
			}
		}
		if manifest != nil && r.hadRunner(manifest.Request.RunnerName) {
			return ErrRetired
		}
		l = Lease{Key: Key{s.id, owner.Epoch, leaseID, requestID}, Receipt: r.Receipt, Phase: Reserved}
		if manifest != nil {
			copy := *manifest
			l.Manifest = &copy
			r.Manifest = &copy
			r.BoundAtUnix = now.Unix()
		}
		st.Held = &l
		r.State = "spent"
		r.Key = l.Key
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
	return s.advanceChecked(ctx, owner, key, from, to, expiresUnix, time.Now, nil)
}

func (s *Store) advanceChecked(ctx context.Context, owner Owner, key Key, from, to Phase, expiresUnix int64, now func() time.Time, check func(*state) error) error {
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
		if check != nil {
			if err := check(st); err != nil {
				return err
			}
		}
		if to == StartRequested {
			r := st.Receipts[l.Receipt.JobID]
			r.StartedAt = now().UTC()
			st.Receipts[l.Receipt.JobID] = r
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
		r := st.Receipts[l.Receipt.JobID]
		r.RunnerID = p.RunnerID
		st.Receipts[l.Receipt.JobID] = r
		l.RunnerID = p.RunnerID
		l.Phase = Registered
		return nil
	})
}

func (s *Store) Quarantine(ctx context.Context, owner Owner, key Key) error {
	return s.quarantine(ctx, owner, key, "explicit")
}

func (s *Store) quarantine(ctx context.Context, owner Owner, key Key, reason string) error {
	return s.change(ctx, &owner, func(st *state) error {
		if _, err := held(st, key); err != nil {
			return err
		}
		requestDrain(st, reason)
		return nil
	})
}

func (s *Store) Revoke(ctx context.Context, owner Owner, jobID int64) error {
	return s.change(ctx, &owner, func(st *state) error {
		if _, ok := st.Receipts[jobID]; !ok {
			return ErrReplay
		}
		revokeRecord(st, jobID, time.Now(), "scope")
		return nil
	})
}

// Retire requires stronger evidence than an empty listing, elapsed TTL or an ack
// to stop. ExitProof must come from an authenticated, transaction-fencing agent.
func (s *Store) Retire(ctx context.Context, owner Owner, p ExitProof) error {
	_, err := s.retire(ctx, owner, p)
	return err
}

// retire releases the lease and, in the same transaction, makes its job eligible
// again if the launch did not run it. note says what happened, for the log.
func (s *Store) retire(ctx context.Context, owner Owner, p ExitProof) (note string, err error) {
	err = s.change(ctx, &owner, func(st *state) error {
		l := st.Held
		if l == nil || l.Phase != Quarantined || p.Owner != owner || st.AckEpoch != owner.Epoch || p.LeaseID != l.Key.LeaseID || p.RequestID != l.Key.RequestID || !p.StartsSettled || !p.RuntimeExited || !p.BootstrapExited || !p.RegistrationAbsent || !p.NoFutureRegistration {
			return ErrQuarantined
		}
		r := st.Receipts[l.Receipt.JobID]
		r.State, r.Exit = "terminal", &p
		note = rearm(st, &r)
		// The record ages from the end of its launch, however long that took,
		// so the manager can still be told its runner is gone.
		if at := s.clock(); !at.IsZero() && r.State == "terminal" && r.Lifecycle != "" {
			r.LifecycleAt = at.UTC()
		}
		st.Receipts[r.Receipt.JobID] = r
		st.Held = nil
		return nil
	})
	if err != nil {
		return "", err
	}
	return note, nil
}
