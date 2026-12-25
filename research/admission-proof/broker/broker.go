package broker

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	proof "gharp.local/admissionproof"
	"gharp.local/admissionproof/ghapi"
	"gharp.local/admissionproof/ghrepo"
	"gharp.local/admissionproof/protocol"
)

// The gateway pins these timings in the store, so they are not configurable.
var timing = protocol.Timing{OperationTimeout: 5 * time.Second, PollInterval: 10 * time.Second,
	AssignmentWait: time.Minute, MaxRuntime: time.Hour}

const (
	observationAge = 30 * time.Second
	effectTimeout  = 30 * time.Second
	// Longer than the effect it reports, so the reply is not cut off.
	serverTimeout  = 45 * time.Second
	forwardTimeout = 10 * time.Second
	// A runner must stay absent this long before the broker rules out a
	// registration that was in flight when its container was killed.
	settleGrace = 2 * time.Minute
)

// Options holds what only code, never the configuration file, may replace.
type Options struct {
	// GitHub carries the adapter's requests to api.github.com. Nil is direct.
	GitHub http.RoundTripper
	// Log receives HTTP server errors. Nil discards them.
	Log io.Writer
	// SettleGrace replaces the two-minute grace in tests. Zero keeps it.
	SettleGrace time.Duration
	// PollInterval replaces the 10-second poll in tests. Zero keeps it.
	PollInterval time.Duration
}

// Provision creates the store named by the configuration. It refuses any
// existing path and reads no secret.
func Provision(ctx context.Context, c Config) error {
	if err := c.validate(); err != nil {
		return err
	}
	store, err := protocol.Provision(ctx, c.Store.Path, c.Store.ID)
	if err != nil {
		return errors.New("store provisioning failed")
	}
	return store.Close()
}

// Broker is a serving assembly.
type Broker struct {
	// Webhook, Command and Reconciler are the bound addresses.
	Webhook, Command, Reconciler net.Addr
	// Slot is nil unless the configuration names a slot listener.
	Slot net.Addr
	// Failed reports a listener that stopped on its own.
	Failed  <-chan error
	servers []*http.Server // In shutdown order: ingress first.
	agent   *protocol.RemoteAgent
	store   *protocol.Store
	lock    io.Closer
	serving sync.WaitGroup
}

// Start loads every input, recovers the existing store and serves. Any failure
// leaves nothing serving. It never provisions.
func Start(ctx context.Context, c Config, o Options) (_ *Broker, err error) {
	fail := func(stage string) (*Broker, error) { return nil, errors.New("broker startup failed: " + stage) }
	if c.validate() != nil {
		return fail("configuration")
	}
	allowlist, err := loadAllowlist(c.Allowlist)
	if err != nil {
		return fail("allowlist")
	}
	keyEnv, secretEnv := "", ""
	if c.AppKeyFile == "" {
		keyEnv = ghapi.DefaultKeyEnv
	}
	if c.WebhookSecretFile == "" {
		secretEnv = WebhookSecretEnv
	}
	key, err := ghapi.LoadKey(c.AppKeyFile, keyEnv)
	if err != nil {
		return fail("App key")
	}
	secret, err := ghapi.ReadSecret(c.WebhookSecretFile, secretEnv)
	if err != nil {
		return fail("webhook secret")
	}
	defer clear(secret) // The gateway keeps its own copy.
	webhookSecret := bytes.TrimRight(secret, "\r\n")
	if len(webhookSecret) == 0 {
		return fail("webhook secret")
	}
	command, err := c.Command.TLS.transport(serverTimeout, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return fail("command certificates")
	}
	reconciler, err := c.Reconciler.TLS.transport(serverTimeout, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return fail("reconciler certificates")
	}
	supervisorTLS, err := c.Agent.TLS.transport(effectTimeout, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return fail("agent certificates")
	}
	// The manager's identity must not also be able to drive the agent.
	for _, peer := range []string{command.PeerName, reconciler.PeerName} {
		if supervisorTLS.Certificate.Leaf.VerifyHostname(peer) == nil {
			return fail("agent certificate names the manager")
		}
	}
	adapter, err := ghrepo.New(ghrepo.Config{Allowlist: allowlist, Key: key, Transport: o.GitHub})
	if err != nil {
		return fail("GitHub adapter")
	}

	b := &Broker{}
	var listeners []net.Listener
	defer func() {
		if err != nil {
			for _, l := range listeners {
				_ = l.Close()
			}
			b.release()
		}
	}()
	abort := func(stage string) (*Broker, error) {
		_, err = fail(stage)
		return nil, err
	}
	if b.agent, err = protocol.NewRemoteAgent(c.Agent.URL, supervisorTLS); err != nil {
		return abort("agent endpoint")
	}
	if b.store, err = protocol.Open(ctx, c.Store.Path, c.Store.ID); err != nil {
		return abort("store")
	}
	// Recovery takes a new epoch and drains, so only one instance may reach it,
	// whatever its listeners or configuration say.
	if b.lock, err = protocol.LockService(c.Store.Path); err != nil {
		return abort("another instance holds the store")
	}
	// Nothing is accepted until Serve.
	addresses := []string{c.Webhook.Listen, c.Command.Listen, c.Reconciler.Listen}
	if c.Slot.Listen != "" {
		addresses = append(addresses, c.Slot.Listen)
	}
	for _, address := range addresses {
		l, listenErr := ghapi.Listen(address)
		if listenErr != nil {
			err = listenErr
			return abort("listener")
		}
		listeners = append(listeners, l)
	}
	config := proof.Config{AppID: allowlist.AppID, Namespace: c.Namespace, Image: c.Image, Labels: c.Labels,
		WebhookSecret: webhookSecret, MaxSnapshotAge: observationAge}
	grace := o.SettleGrace
	if grace <= 0 {
		grace = settleGrace
	}
	timing := timing // The copy, so tests cannot change the package's.
	if o.PollInterval > 0 {
		timing.PollInterval = o.PollInterval
	}
	logs := o.Log
	if logs == nil {
		logs = io.Discard
	}
	errorLog := log.New(logs, "gharp-broker: ", log.LstdFlags)
	gate, supervisor, owner, err := protocol.RecoverGatewayWith(ctx, b.store, config, adapter, timing, adapter, b.agent, time.Now, effectTimeout,
		protocol.Settlement{Settler: adapter, Grace: grace, Log: errorLog.Printf})
	if err != nil {
		return abort("recovery")
	}
	// Installing the same allowlist again changes nothing. A changed one takes
	// effect now and revokes receipts it no longer allows.
	if err = gate.ReplacePolicy(ctx, allowlist.Policy()); err != nil {
		return abort("allowlist policy")
	}
	supervisor.Log = errorLog.Printf
	gate.Log = errorLog.Printf
	launcher, err := protocol.NewCommandAdapter(supervisor, c.Namespace)
	if err != nil {
		return abort("command adapter")
	}
	projection, err := protocol.NewReconcilerAdapter(supervisor, owner, c.Namespace)
	if err != nil {
		return abort("reconciler adapter")
	}
	commandServer, err := protocol.NewCommandServer(command, launcher, owner)
	if err != nil {
		return abort("command server")
	}
	reconcilerServer, err := protocol.NewReconcilerServer(reconciler, projection)
	if err != nil {
		return abort("reconciler server")
	}
	manager, err := url.Parse(c.Webhook.Manager)
	if err != nil {
		return abort("manager URL")
	}
	ingress := &http.Server{Handler: gate.Handler(forwarder(manager, errorLog)), ReadHeaderTimeout: forwardTimeout,
		ReadTimeout: forwardTimeout, WriteTimeout: serverTimeout, IdleTimeout: forwardTimeout, MaxHeaderBytes: 16 << 10}
	b.servers = []*http.Server{ingress, commandServer, reconcilerServer}
	if c.Slot.Listen != "" {
		b.servers = append(b.servers, &http.Server{Handler: slotHandler(b.store), ReadHeaderTimeout: forwardTimeout,
			ReadTimeout: forwardTimeout, WriteTimeout: forwardTimeout, IdleTimeout: forwardTimeout, MaxHeaderBytes: 4 << 10})
		b.Slot = listeners[3].Addr()
	}
	failed := make(chan error, len(b.servers))
	b.Failed = failed
	b.Webhook, b.Command, b.Reconciler = listeners[0].Addr(), listeners[1].Addr(), listeners[2].Addr()
	for i, server := range b.servers {
		server.ErrorLog = errorLog
		l := listeners[i]
		if server.TLSConfig != nil {
			l = tls.NewListener(l, server.TLSConfig)
		}
		b.serving.Add(1)
		go func() {
			defer b.serving.Done()
			if err := server.Serve(l); !errors.Is(err, http.ErrServerClosed) {
				failed <- err
			}
		}()
	}
	return b, nil
}

// slotHandler says only whether the one runner slot is taken. A journal it
// cannot read is an error, which the mediator treats as held.
func slotHandler(store *protocol.Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/slot" {
			http.NotFound(w, r)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		lease, err := store.Current(ctx)
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		answer := "free"
		if lease != nil {
			answer = "held"
		}
		_, _ = io.WriteString(w, answer)
	})
}

// forwarder sends the admitted request, body unchanged, to the manager once. It
// uses no proxy and follows no redirect.
func forwarder(manager *url.URL, errorLog *log.Logger) http.Handler {
	proxy := &httputil.ReverseProxy{
		Rewrite:  func(r *httputil.ProxyRequest) { r.SetURL(manager) },
		ErrorLog: errorLog,
		Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true,
			ResponseHeaderTimeout: forwardTimeout},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), forwardTimeout)
		defer cancel()
		proxy.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Close stops ingress, then the manager endpoints, waiting for requests until
// ctx ends. A held lease stays in the store for the next start to take over or drain.
func (b *Broker) Close(ctx context.Context) error {
	var first error
	for _, server := range b.servers {
		if err := server.Shutdown(ctx); err != nil {
			_ = server.Close()
			first = errors.Join(first, err)
		}
	}
	// Shutdown can run before Serve has registered its listener. Serve closes
	// the listener before it returns.
	b.serving.Wait()
	b.release()
	return first
}

func (b *Broker) release() {
	if b.agent != nil {
		b.agent.Close()
	}
	if b.store != nil {
		_ = b.store.Close()
	}
	if b.lock != nil { // Last, after the store is closed.
		_ = b.lock.Close()
	}
}

// loadAllowlist reads the file, or AllowlistEnv when no file is named. Changing
// it takes effect at the next start.
func loadAllowlist(path string) (ghrepo.Allowlist, error) {
	if path == "" {
		return ghrepo.ParseAllowlist(strings.NewReader(os.Getenv(AllowlistEnv)))
	}
	file, err := os.Open(filepath.Clean(path))
	if err != nil {
		return ghrepo.Allowlist{}, err
	}
	defer file.Close()
	return ghrepo.ParseAllowlist(file)
}
