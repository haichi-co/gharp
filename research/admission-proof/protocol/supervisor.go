package protocol

import (
	"context"
	"io"
	"time"
)

type Secret struct {
	Value     []byte
	ExpiresAt time.Time
}
type Issuer interface {
	Mint(context.Context, Receipt) (Secret, error)
}
type Authority interface {
	Check(context.Context, Receipt) error
}

// Agent is the sole runtime/bootstrap authority. Durable bookkeeping and TLS are
// reference implementations; external runtime/bootstrap effects need a backend.
// Implementations must reject old epochs and permanently fence
// a cleaned key, join pending starts and settle remote registration before proof.
type Agent interface {
	Fence(context.Context, Owner, *Lease) (FenceProof, error)
	Configure(context.Context, Lease, io.Reader) (BootstrapProof, error)
	Start(context.Context, Key) error
	Cleanup(context.Context, Owner, Lease) (ExitProof, error)
}

type Supervisor struct {
	Store     *Store
	Authority Authority
	Issuer    Issuer
	Agent     Agent
	Now       func() time.Time
	Timeout   time.Duration
}

func NewSupervisor(store *Store, authority Authority, issuer Issuer, agent Agent, now func() time.Time, timeout time.Duration) (*Supervisor, error) {
	if store == nil || authority == nil || issuer == nil || agent == nil || now == nil || timeout <= 0 {
		return nil, ErrStore
	}
	return &Supervisor{Store: store, Authority: authority, Issuer: issuer, Agent: agent, Now: now, Timeout: timeout}, nil
}

func (s *Supervisor) Recover(ctx context.Context) (Owner, error) {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	owner, err := s.Store.Acquire(ctx)
	if err != nil {
		return owner, err
	}
	l, err := s.Store.Current(ctx)
	if err != nil {
		return owner, err
	}
	p, err := s.Agent.Fence(ctx, owner, l)
	if err != nil {
		return owner, ErrQuarantined
	}
	if err = s.Store.AckFence(ctx, owner, p); err != nil {
		return owner, err
	}
	if l != nil {
		if err = s.Drain(ctx, owner); err != nil {
			return owner, err
		}
	}
	if !p.NoUntrackedWork {
		return owner, ErrQuarantined
	}
	return owner, nil
}

func wipe(value []byte) {
	for i := range value {
		value[i] = 0
	}
}

// configure uses a synchronous private stream: token is not an argument, env
// variable, journal value or temporary file. Real process/runner translation is
// still an agent responsibility. Tests exercise an actual child stdin pipe.
func (s *Supervisor) configure(ctx context.Context, lease Lease, token []byte) (BootstrapProof, error) {
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	go func() { _, err := writer.Write(token); _ = writer.CloseWithError(err); done <- err }()
	p, err := s.Agent.Configure(ctx, lease, reader)
	_ = reader.Close()
	writeErr := <-done
	if err != nil || writeErr != nil {
		return BootstrapProof{}, ErrQuarantined
	}
	return p, nil
}

func (s *Supervisor) fail(ctx context.Context, owner Owner, key Key, err error) error {
	// An expired request context must not turn a failed write into a release.
	// If quarantine cannot commit, the prior durable phase still holds the slot.
	_ = s.Store.Quarantine(ctx, owner, key)
	if err == ErrFenced {
		return err
	}
	return ErrQuarantined
}

func (s *Supervisor) Launch(ctx context.Context, owner Owner, jobID int64, leaseID, requestID string) error {
	return s.launch(ctx, owner, jobID, leaseID, requestID, nil)
}
func (s *Supervisor) launch(ctx context.Context, owner Owner, jobID int64, leaseID, requestID string, manifest *LaunchManifest) error {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	r, err := s.Store.Receipt(ctx, jobID)
	if err != nil {
		return err
	}
	if s.Authority.Check(ctx, r) != nil {
		return ErrQuarantined
	}
	l, err := s.Store.reserve(ctx, owner, jobID, leaseID, requestID, manifest, s.Now())
	if err != nil {
		return err
	}
	key := l.Key
	if s.Authority.Check(ctx, r) != nil {
		return s.fail(ctx, owner, key, ErrQuarantined)
	}
	if err = s.Store.Advance(ctx, owner, key, Reserved, Minting, 0); err != nil {
		return err
	}
	secret, err := s.Issuer.Mint(ctx, r)
	defer wipe(secret.Value)
	if err != nil || len(secret.Value) == 0 || len(secret.Value) > 4096 || !secret.ExpiresAt.After(s.Now()) || secret.ExpiresAt.After(s.Now().Add(time.Hour)) {
		return s.fail(ctx, owner, key, ErrQuarantined)
	}
	if err = s.Store.Advance(ctx, owner, key, Minting, TokenReady, secret.ExpiresAt.Unix()); err != nil {
		return err
	}
	if s.Authority.Check(ctx, r) != nil || !secret.ExpiresAt.After(s.Now()) {
		return s.fail(ctx, owner, key, ErrQuarantined)
	}
	if err = s.Store.Advance(ctx, owner, key, TokenReady, Bootstrapping, 0); err != nil {
		return err
	}
	committed, err := s.Store.Current(ctx)
	if err != nil || committed == nil || committed.Key != key || committed.Phase != Bootstrapping {
		return s.fail(ctx, owner, key, ErrQuarantined)
	}
	p, err := s.configure(ctx, *committed, secret.Value)
	wipe(secret.Value)
	if err != nil {
		return s.fail(ctx, owner, key, err)
	}
	if err = s.Store.Registered(ctx, owner, key, p); err != nil {
		return s.fail(ctx, owner, key, err)
	}
	if s.Authority.Check(ctx, r) != nil || !secret.ExpiresAt.After(s.Now()) {
		return s.fail(ctx, owner, key, ErrQuarantined)
	}
	if err = s.Store.Advance(ctx, owner, key, Registered, StartRequested, 0); err != nil {
		return err
	}
	if s.Agent.Start(ctx, key) != nil {
		return s.fail(ctx, owner, key, ErrQuarantined)
	}
	if err = s.Store.Advance(ctx, owner, key, StartRequested, Running, 0); err != nil {
		return err
	}
	if s.Authority.Check(ctx, r) != nil {
		return s.fail(ctx, owner, key, ErrQuarantined)
	}
	return nil
}

// Drain is explicit completion/revocation/recovery, not a healthy-job poll. It
// never retries token mint or bootstrap from an uncertain durable phase.
func (s *Supervisor) Drain(ctx context.Context, owner Owner) error {
	return s.drain(ctx, owner, nil)
}
func (s *Supervisor) DrainKey(ctx context.Context, owner Owner, key Key) error {
	return s.drain(ctx, owner, &key)
}
func (s *Supervisor) drain(ctx context.Context, owner Owner, expected *Key) error {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	l, err := s.Store.Current(ctx)
	if err != nil {
		return err
	}
	if l == nil {
		if expected != nil {
			return ErrPhase
		}
		return nil
	}
	if expected != nil && l.Key != *expected {
		return ErrPhase
	}
	if err = s.Store.Quarantine(ctx, owner, l.Key); err != nil {
		return err
	}
	p, err := s.Agent.Cleanup(ctx, owner, *l)
	if err != nil {
		return ErrQuarantined
	}
	return s.Store.Retire(ctx, owner, p)
}
