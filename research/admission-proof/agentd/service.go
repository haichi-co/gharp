package agentd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"gharp.local/admissionproof/ghapi"
	"gharp.local/admissionproof/protocol"
)

// effectTimeout bounds each protocol call's context. The broker's client gives
// up after 30 seconds, so the agent normally answers first. It is not a hard
// guarantee: after cancellation the Docker child may take up to 5 more seconds
// to be reaped and the journal write has its own timeout, so a slow call can
// outlast the broker's patience. The broker then treats it as quarantined.
const effectTimeout = 25 * time.Second

// Options are the injection points of tests and of a future settlement source.
type Options struct {
	Log io.Writer
	// Docker replaces the CLI; production leaves it nil.
	Docker dockerRunner
}

// Provision creates the agent journal for the pinned policy, then closes it. It
// never resets or migrates an existing journal.
func Provision(ctx context.Context, c Config, o Options) error {
	a, err := protocol.ProvisionAgent(ctx, c.Store.Path, c.Store.ID, c.Policy(), newBackendFor(c, o), time.Now, effectTimeout)
	if err != nil {
		return err
	}
	return a.Close()
}

func newBackendFor(c Config, o Options) *Backend {
	log := slog.New(slog.NewTextHandler(orDiscard(o.Log), nil))
	if o.Docker != nil {
		return newBackend(c, o.Docker, log)
	}
	return NewBackend(c, log)
}

func orDiscard(w io.Writer) io.Writer {
	if w == nil {
		return io.Discard
	}
	return w
}

// Service is the running agent endpoint.
type Service struct {
	// Failed delivers a serve error other than an orderly shutdown.
	Failed chan error
	server *http.Server
	agent  *protocol.DurableAgent
	lock   io.Closer
	done   chan struct{}
}

// Start opens the journal, binds the loopback listener and serves. Binding and
// the lifetime locks come first, so a second instance fails without touching
// the daemon.
func Start(ctx context.Context, c Config, o Options) (*Service, error) {
	tc, err := c.TLS.transport(effectTimeout)
	if err != nil {
		return nil, errConfig
	}
	lock, err := protocol.LockService(c.Store.Path)
	if err != nil {
		return nil, err
	}
	backend := newBackendFor(c, o)
	// Refuse to start against anything but the dedicated daemon.
	vctx, cancel := context.WithTimeout(ctx, effectTimeout)
	defer cancel()
	if err = backend.Verify(vctx); err != nil {
		_ = lock.Close()
		return nil, err
	}
	agent, err := protocol.OpenAgent(ctx, c.Store.Path, c.Store.ID, c.Policy(), backend, time.Now, effectTimeout)
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	s := &Service{Failed: make(chan error, 1), agent: agent, lock: lock, done: make(chan struct{})}
	s.server, err = protocol.NewAgentServer(tc, agent)
	if err != nil {
		s.release()
		return nil, err
	}
	l, err := ghapi.Listen(c.Listen)
	if err != nil {
		s.release()
		return nil, err
	}
	go func() {
		defer close(s.done)
		if err := s.server.ServeTLS(l, "", ""); !errors.Is(err, http.ErrServerClosed) {
			s.Failed <- err
		}
	}()
	return s, nil
}

// Close stops serving, waits for calls to join, then releases the journal and
// locks. It does not clean up a running lease: the next owner fences and drains.
func (s *Service) Close(ctx context.Context) error {
	err := s.server.Shutdown(ctx)
	if err != nil {
		_ = s.server.Close()
	}
	<-s.done
	s.release()
	return err
}

func (s *Service) release() {
	_ = s.agent.Close()
	_ = s.lock.Close()
}

// transport loads the server side and refuses a certificate outside its validity.
func (t TLS) transport(timeout time.Duration) (protocol.TransportConfig, error) {
	var none protocol.TransportConfig
	key, err := ghapi.ReadSecret(t.Key, "")
	if err != nil {
		return none, errConfig
	}
	defer clear(key)
	cert, err := os.ReadFile(filepath.Clean(t.Cert))
	if err != nil {
		return none, errConfig
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return none, errConfig
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if now := time.Now(); err != nil || now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return none, errConfig
	}
	restricted := len(leaf.ExtKeyUsage)+len(leaf.UnknownExtKeyUsage) > 0
	if restricted && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return none, errConfig
	}
	// The agent's own identity must not be accepted as the supervisor.
	if leaf.VerifyHostname(t.PeerName) == nil {
		return none, errConfig
	}
	pair.Leaf = leaf
	ca, err := os.ReadFile(filepath.Clean(t.CA))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return none, errConfig
	}
	return protocol.TransportConfig{Certificate: pair, Roots: roots, PeerName: t.PeerName, Timeout: timeout}, nil
}
