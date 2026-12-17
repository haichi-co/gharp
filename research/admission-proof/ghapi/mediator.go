package ghapi

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	requestLimit = 1 << 10
	mintedLimit  = 1024
)

var (
	// The only permissions the mediator requests or accepts.
	readPermissions = map[string]string{"metadata": "read", "actions": "read", "administration": "read"}

	tokenRoute        = regexp.MustCompile(`^/app/installations/([1-9][0-9]{0,18})/access_tokens$`)
	runnersRoute      = regexp.MustCompile(`^/repos/([^/]+)/([^/]+)/actions/runners$`)
	jobRoute          = regexp.MustCompile(`^/repos/([^/]+)/([^/]+)/actions/jobs/([1-9][0-9]{0,18})$`)
	registrationRoute = regexp.MustCompile(`^/repos/([^/]+)/([^/]+)/actions/runners/registration-token$`)
	pageNumber        = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)

	// Upstream reads the first two to tell a rate limit from a revoked install.
	passedHeaders = []string{"Content-Type", "Retry-After", "X-RateLimit-Remaining", "X-RateLimit-Reset"}
)

// Config assembles a Mediator. Transport, Now and Logger are optional.
type Config struct {
	Policy    Policy
	Key       *rsa.PrivateKey
	Transport http.RoundTripper
	Now       func() time.Time
	Logger    *slog.Logger
}

// Mediator serves the manager. Minted tokens are held in memory only, as
// digests; a restart forgets them and the manager must wait for its own cache
// to expire before it can read again.
type Mediator struct {
	app           *App
	installations map[int64]Installation
	repositories  map[string]int64 // lower-case full name -> installation ID
	now           func() time.Time
	log           *slog.Logger

	mu     sync.Mutex
	minted map[[sha256.Size]byte]grant
}

type grant struct {
	installation int64
	expires      time.Time
}

// New validates the configuration and returns a fail-closed handler.
func New(c Config) (*Mediator, error) {
	p := c.Policy
	p.Installations = slices.Clone(p.Installations)
	if err := p.validate(); err != nil {
		return nil, err
	}
	if c.Key == nil {
		return nil, errKey
	}
	app, err := NewApp(p.AppID, c.Key, c.Transport, c.Now)
	if err != nil {
		return nil, err
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.DiscardHandler)
	}
	m := &Mediator{
		app: app, now: app.now, log: c.Logger,
		installations: map[int64]Installation{}, repositories: map[string]int64{},
		minted: map[[sha256.Size]byte]grant{},
	}
	for _, in := range p.Installations {
		in.Repositories = slices.Clone(in.Repositories)
		m.installations[in.InstallationID] = in
		for _, repo := range in.Repositories {
			m.repositories[strings.ToLower(repo.FullName)] = in.InstallationID
		}
	}
	return m, nil
}

// Server wraps the mediator with bounded timeouts and header size.
func (m *Mediator) Server() *http.Server {
	return &http.Server{Handler: m, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 8 << 10}
}

func (m *Mediator) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// No accepted route needs percent-encoding, so any escape is refused.
	path := r.URL.Path
	if r.URL.RawPath != "" || strings.Contains(r.URL.EscapedPath(), "%") || !boundedBody(r) {
		m.deny(w, "unknown", "")
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.RawQuery == "" && !r.URL.ForceQuery:
		if match := tokenRoute.FindStringSubmatch(path); match != nil {
			m.mint(w, r, match[1])
			return
		}
		if match := registrationRoute.FindStringSubmatch(path); match != nil {
			m.placeholder(w, match[1], match[2])
			return
		}
	case r.Method == http.MethodGet:
		if match := runnersRoute.FindStringSubmatch(path); match != nil && pagination(r) {
			m.read(w, r, "runners", match[1], match[2])
			return
		}
		if match := jobRoute.FindStringSubmatch(path); match != nil && r.URL.RawQuery == "" && !r.URL.ForceQuery {
			m.read(w, r, "job", match[1], match[2])
			return
		}
	}
	m.deny(w, "unknown", "")
}

func boundedBody(r *http.Request) bool {
	b, err := io.ReadAll(io.LimitReader(r.Body, requestLimit+1))
	return err == nil && len(b) <= requestLimit
}

func pagination(r *http.Request) bool {
	if r.URL.RawQuery == "" {
		return !r.URL.ForceQuery
	}
	seen := map[string]bool{}
	for _, pair := range strings.Split(r.URL.RawQuery, "&") {
		key, value, ok := strings.Cut(pair, "=")
		if !ok || seen[key] || key != "page" && key != "per_page" || !pageNumber.MatchString(value) {
			return false
		}
		if n, _ := strconv.Atoi(value); key == "per_page" && n > 100 {
			return false
		}
		seen[key] = true
	}
	return true
}

func (m *Mediator) mint(w http.ResponseWriter, r *http.Request, rawID string) {
	id, err := strconv.ParseInt(rawID, 10, 64)
	in, ok := m.installations[id]
	if err != nil || !ok {
		m.deny(w, "access_token", "")
		return
	}
	// Whatever the manager sent is ignored: the assertion, scope and
	// permissions of the upstream request are the mediator's own.
	token, err := m.app.InstallationToken(r.Context(), in, readPermissions)
	if err == nil {
		err = m.remember(token.Value, grant{in.InstallationID, token.ExpiresAt})
	}
	if err != nil {
		m.record("access_token", "rejected", in.Owner, http.StatusBadGateway)
		message(w, http.StatusBadGateway, "gharp mediator could not obtain a read-only token")
		return
	}
	m.record("access_token", "allowed", in.Owner, http.StatusCreated)
	reply(w, http.StatusCreated, map[string]any{"token": token.Value, "expires_at": token.ExpiresAt.UTC().Format(time.RFC3339)})
}

func (m *Mediator) remember(token string, g grant) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for digest, old := range m.minted {
		if !old.expires.After(now) {
			delete(m.minted, digest)
		}
	}
	if len(m.minted) >= mintedLimit {
		return errors.New("too many live tokens")
	}
	m.minted[sha256.Sum256([]byte(token))] = g
	return nil
}

func (m *Mediator) live(token string, installation int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.minted[sha256.Sum256([]byte(token))]
	return ok && g.installation == installation && g.expires.After(m.now())
}

func (m *Mediator) read(w http.ResponseWriter, r *http.Request, route, owner, name string) {
	full := owner + "/" + name
	installation, ok := m.repositories[strings.ToLower(full)]
	if !ownerName.MatchString(owner) || !validRepo(name) || !ok {
		m.deny(w, route, "")
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(r.Header.Values("Authorization")) != 1 || !m.live(token, installation) {
		// Not 401 or 403: upstream reads those on a job as "App uninstalled"
		// and marks the job cancelled, for example after a mediator restart.
		m.record(route, "unknown_token", full, http.StatusServiceUnavailable)
		message(w, http.StatusServiceUnavailable, "denied by gharp mediator: token is not live")
		return
	}
	target := apiBase + r.URL.Path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
	if err != nil {
		m.unavailable(w, route, full)
		return
	}
	req.Header.Set("Authorization", "Bearer "+token)
	for _, header := range []string{"Accept", "X-GitHub-Api-Version", "User-Agent"} {
		if value := r.Header.Get(header); value != "" {
			req.Header.Set(header, value)
		}
	}
	resp, err := m.app.client.Do(req)
	if err != nil {
		m.unavailable(w, route, full)
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, responseLimit+1))
	if err != nil || len(body) > responseLimit {
		m.unavailable(w, route, full)
		return
	}
	for _, header := range passedHeaders {
		if value := resp.Header.Get(header); value != "" {
			w.Header().Set(header, value)
		}
	}
	m.record(route, "allowed", full, resp.StatusCode)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
}

// placeholder never reaches GitHub. The broker mints real registrations.
func (m *Mediator) placeholder(w http.ResponseWriter, owner, name string) {
	full := owner + "/" + name
	if _, ok := m.repositories[strings.ToLower(full)]; !ownerName.MatchString(owner) || !validRepo(name) || !ok {
		m.deny(w, "registration_token", "")
		return
	}
	var b [16]byte
	_, _ = rand.Read(b[:])
	m.record("registration_token", "placeholder", full, http.StatusCreated)
	reply(w, http.StatusCreated, map[string]any{"token": "gharp-placeholder-" + hex.EncodeToString(b[:]), "expires_at": m.now().Add(time.Hour).UTC().Format(time.RFC3339)})
}

// deny logs only fixed route classes: an unmatched request is untrusted text.
func (m *Mediator) deny(w http.ResponseWriter, route, repo string) {
	m.record(route, "denied", repo, http.StatusForbidden)
	message(w, http.StatusForbidden, "denied by gharp mediator")
}

func (m *Mediator) unavailable(w http.ResponseWriter, route, repo string) {
	m.record(route, "upstream_failed", repo, http.StatusBadGateway)
	message(w, http.StatusBadGateway, "gharp mediator could not reach GitHub")
}

func (m *Mediator) record(route, decision, repo string, status int) {
	m.log.Info("mediator request", "route", route, "decision", decision, "repo", repo, "status", status)
}

func message(w http.ResponseWriter, status int, text string) {
	reply(w, status, map[string]string{"message": text})
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
