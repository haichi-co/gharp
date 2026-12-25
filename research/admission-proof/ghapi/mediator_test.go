package ghapi

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var testKey = func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
}()

// Stand-ins for the allowlist: acme (org ID 101) admits all its repositories,
// and other/repo is a single named repository.
func testOwner(login string, id int64, accountType string) bool {
	return accountType == "Organization" && (strings.EqualFold(login, "acme") && id == 101 || strings.EqualFold(login, "other"))
}

func testRepo(full string) bool {
	return strings.HasPrefix(strings.ToLower(full), "acme/") || strings.EqualFold(full, "other/repo")
}

type upstream struct {
	mu       sync.Mutex
	requests []string
	clock    time.Time
	// mutate changes the token response before it is sent.
	mutate func(map[string]any)
	// installation changes the installation answer before it is sent.
	installation func(map[string]any)
	// failInstallation makes the installation lookup fail with 500.
	failInstallation bool
}

func (u *upstream) now() time.Time {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.clock
}

func (u *upstream) advance(d time.Duration) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.clock = u.clock.Add(d)
}

func (u *upstream) calls() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.requests)
}

func verifyJWT(t *testing.T, authorization string, now time.Time) {
	t.Helper()
	parts := strings.Split(strings.TrimPrefix(authorization, "Bearer "), ".")
	if len(parts) != 3 {
		t.Error("not a JWT")
		return
	}
	enc := base64.RawURLEncoding
	signature, _ := enc.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(&testKey.PublicKey, crypto.SHA256, digest[:], signature) != nil {
		t.Error("JWT not signed by the mediator key")
	}
	raw, _ := enc.DecodeString(parts[1])
	var claims struct {
		Iat, Exp int64
		Iss      string
	}
	if json.Unmarshal(raw, &claims) != nil || claims.Iss != "7" || claims.Iat != now.Add(-time.Minute).Unix() || claims.Exp != now.Add(9*time.Minute).Unix() {
		t.Error("unexpected JWT claims", string(raw))
	}
}

func setup(t *testing.T) (*Mediator, *upstream, *strings.Builder) {
	t.Helper()
	u := &upstream{clock: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		defer u.mu.Unlock()
		u.requests = append(u.requests, r.Method+" "+r.URL.RequestURI())
		if id, ok := strings.CutPrefix(r.URL.Path, "/app/installations/"); ok && !strings.Contains(id, "/") {
			verifyJWT(t, r.Header.Get("Authorization"), u.clock)
			login, owner := "acme", 101
			if id == "22" {
				login, owner = "other", 202
			}
			out := map[string]any{"id": json.Number(id), "app_id": 7, "suspended_at": nil, "account": map[string]any{"login": login, "id": owner, "type": "Organization"}}
			if u.installation != nil {
				u.installation(out)
			}
			if u.failInstallation {
				w.WriteHeader(500)
				return
			}
			reply(w, http.StatusOK, out)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/access_tokens") {
			verifyJWT(t, r.Header.Get("Authorization"), u.clock)
			if got := string(body); got != `{"permissions":{"actions":"read","administration":"read","metadata":"read"}}` {
				t.Error("unexpected token request", got)
			}
			out := map[string]any{
				"token": "read-token", "expires_at": u.clock.Add(time.Hour).Format(time.RFC3339),
				"permissions": maps.Clone(readPermissions), "repository_selection": "all",
			}
			if u.mutate != nil {
				u.mutate(out)
			}
			reply(w, http.StatusCreated, out)
			return
		}
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-Not-Passed", "1")
		reply(w, http.StatusForbidden, map[string]string{"message": "rate limited"})
	}))
	t.Cleanup(server.Close)
	logs := &strings.Builder{}
	m, err := New(Config{AppID: 7, Owner: testOwner, Repo: testRepo, Key: testKey, Transport: toFake(t, server), Now: u.now, Logger: slog.New(slog.NewTextHandler(logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return m, u, logs
}

// toFake stands in for api.github.com and fails on any other destination.
func toFake(t *testing.T, server *httptest.Server) http.RoundTripper {
	t.Helper()
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "api.github.com" {
			t.Error("unexpected destination", r.URL)
		}
		r = r.Clone(r.Context())
		r.URL.Host, r.Host = target.Host, ""
		return server.Client().Transport.RoundTrip(r)
	})
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func do(m *Mediator, method, target, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)
	return w
}

func TestMintAndRead(t *testing.T) {
	m, u, logs := setup(t)
	w := do(m, "POST", "/app/installations/11/access_tokens", "manager-jwt-secret", "")
	if w.Code != 201 || !strings.Contains(w.Body.String(), `"token":"read-token"`) {
		t.Fatal(w.Code, w.Body)
	}
	w = do(m, "GET", "/repos/ACME/One/actions/runners?per_page=100&page=2", "read-token", "")
	if w.Code != 403 || w.Header().Get("X-RateLimit-Remaining") != "0" || w.Header().Get("X-Not-Passed") != "" {
		t.Fatal("upstream status and rate-limit headers not passed", w.Code, w.Header())
	}
	do(m, "GET", "/repos/acme/two/actions/jobs/5", "read-token", "")
	want := []string{"GET /app/installations/11", "POST /app/installations/11/access_tokens", "GET /repos/ACME/One/actions/runners?per_page=100&page=2", "GET /repos/acme/two/actions/jobs/5"}
	if !slices.Equal(u.calls(), want) {
		t.Fatal(u.calls())
	}
	for _, secret := range []string{"read-token", "manager-jwt-secret", "eyJ"} {
		if strings.Contains(logs.String(), secret) {
			t.Fatal("secret logged", secret)
		}
	}
}

func TestDeniedWithoutForwarding(t *testing.T) {
	m, u, logs := setup(t)
	if w := do(m, "POST", "/app/installations/11/access_tokens", "", ""); w.Code != 201 {
		t.Fatal(w.Code)
	}
	before := len(u.calls())
	for name, c := range map[string]struct {
		method, target, token, body string
		status                      int
	}{
		"delete runner":         {"DELETE", "/repos/acme/one/actions/runners/9", "read-token", "", 403},
		"manifest conversion":   {"POST", "/app-manifests/abc/conversions", "", "", 403},
		"unknown route":         {"GET", "/repos/acme/one", "read-token", "", 403},
		"root":                  {"GET", "/", "", "", 403},
		"other method":          {"PUT", "/repos/acme/one/actions/runners", "read-token", "", 403},
		"head":                  {"HEAD", "/repos/acme/one/actions/runners", "read-token", "", 403},
		"installation overflow": {"POST", "/app/installations/99999999999999999999/access_tokens", "", "", 403},
		"mint with query":       {"POST", "/app/installations/11/access_tokens?x=1", "", "", 403},
		"large body":            {"POST", "/app/installations/11/access_tokens", "", strings.Repeat("a", requestLimit+1), 403},
		"repo not listed":       {"GET", "/repos/evil/three/actions/runners", "read-token", "", 403},
		"job repo not listed":   {"GET", "/repos/evil/one/actions/jobs/1", "read-token", "", 403},
		"dot segment":           {"GET", "/repos/acme/../actions/runners", "read-token", "", 403},
		"encoded slash":         {"GET", "/repos/acme%2Fone/x/actions/runners", "read-token", "", 403},
		"encoded letter":        {"GET", "/repos/acme/%6Fne/actions/runners", "read-token", "", 403},
		"trailing slash":        {"GET", "/repos/acme/one/actions/runners/", "read-token", "", 403},
		"extra query":           {"GET", "/repos/acme/one/actions/runners?page=1&x=1", "read-token", "", 403},
		"repeated query":        {"GET", "/repos/acme/one/actions/runners?page=1&page=2", "read-token", "", 403},
		"oversized page":        {"GET", "/repos/acme/one/actions/runners?per_page=101", "read-token", "", 403},
		"job query":             {"GET", "/repos/acme/one/actions/jobs/1?x=1", "read-token", "", 403},
		"registration unlisted": {"POST", "/repos/evil/three/actions/runners/registration-token", "read-token", "", 403},
		"no token":              {"GET", "/repos/acme/one/actions/runners", "", "", 503},
		"unknown token":         {"GET", "/repos/acme/one/actions/jobs/1", "forged", "", 503},
		"other installation":    {"GET", "/repos/other/repo/actions/runners", "read-token", "", 503},
	} {
		if w := do(m, c.method, c.target, c.token, c.body); w.Code != c.status {
			t.Error(name, w.Code, w.Body)
		}
	}
	u.advance(time.Hour)
	if w := do(m, "GET", "/repos/acme/one/actions/runners", "read-token", ""); w.Code != 503 {
		t.Error("expired token", w.Code)
	}
	if len(u.calls()) != before {
		t.Fatal("denied request forwarded", u.calls()[before:])
	}
	if strings.Contains(logs.String(), "evil") || strings.Contains(logs.String(), "forged") {
		t.Fatal("untrusted text logged")
	}
}

func TestPlaceholderRegistration(t *testing.T) {
	m, u, _ := setup(t)
	w := do(m, "POST", "/repos/acme/one/actions/runners/registration-token", "anything", "")
	var out struct {
		Token     string
		ExpiresAt time.Time `json:"expires_at"`
	}
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !strings.HasPrefix(out.Token, "gharp-placeholder-") || !out.ExpiresAt.After(m.now()) {
		t.Fatal(w.Code, w.Body)
	}
	if len(u.calls()) != 0 {
		t.Fatal("registration reached GitHub")
	}
}

func TestBroaderTokenDiscarded(t *testing.T) {
	perms := func(name, level string) func(map[string]any) {
		return func(out map[string]any) { out["permissions"].(map[string]string)[name] = level }
	}
	set := func(key string, value any) func(map[string]any) {
		return func(out map[string]any) { out[key] = value }
	}
	for name, mutate := range map[string]func(map[string]any){
		"write permission": perms("administration", "write"),
		"extra permission": perms("contents", "read"),
		"empty extra":      perms("contents", ""),
		"null extra": func(out map[string]any) {
			out["permissions"] = map[string]any{"metadata": "read", "actions": "read", "administration": "read", "contents": nil}
		},
		"missing permission": func(out map[string]any) { delete(out["permissions"].(map[string]string), "actions") },
		"no permissions":     func(out map[string]any) { delete(out, "permissions") },
		"empty token":        set("token", ""),
		"long lifetime":      set("expires_at", "2030-01-01T00:00:00Z"),
		"expired":            set("expires_at", "2000-01-01T00:00:00Z"),
	} {
		t.Run(name, func(t *testing.T) {
			m, u, _ := setup(t)
			u.mutate = mutate
			w := do(m, "POST", "/app/installations/11/access_tokens", "", "")
			if w.Code != 502 || strings.Contains(w.Body.String(), "read-token") {
				t.Fatal(w.Code, w.Body)
			}
			if w = do(m, "GET", "/repos/acme/one/actions/runners", "read-token", ""); w.Code != 503 || len(u.calls()) != 2 {
				t.Fatal("discarded token usable", w.Code)
			}
		})
	}
}

func TestConfigFailsClosed(t *testing.T) {
	good := Config{AppID: 7, Owner: testOwner, Repo: testRepo, Key: testKey}
	if _, err := New(good); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Config){
		"no key":    func(c *Config) { c.Key = nil },
		"no app":    func(c *Config) { c.AppID = 0 },
		"negative":  func(c *Config) { c.AppID = -1 },
		"nil owner": func(c *Config) { c.Owner = nil },
		"nil repo":  func(c *Config) { c.Repo = nil },
	} {
		c := good
		mutate(&c)
		if _, err := New(c); err == nil {
			t.Error(name, "accepted")
		}
	}
}

func TestTokenRequestScope(t *testing.T) {
	// setup's fake fails the test unless the body is exactly the three read
	// permissions with no repository_ids; check the substance here too.
	m, u, _ := setup(t)
	if w := do(m, "POST", "/app/installations/11/access_tokens", "", ""); w.Code != 201 {
		t.Fatal(w.Code, w.Body)
	}
	// An organization admits a repository the mediator was never told about.
	if w := do(m, "GET", "/repos/acme/never-named/actions/runners", "read-token", ""); w.Code != 403 || !strings.Contains(strings.Join(u.calls(), "\n"), "never-named") {
		t.Fatal(w.Code)
	}
}

func TestDeniedInstallationsMakeNoTokenRequest(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any){
		"unlisted owner": func(o map[string]any) {
			o["account"] = map[string]any{"login": "evil", "id": 5, "type": "Organization"}
		},
		"wrong org ID": func(o map[string]any) {
			o["account"] = map[string]any{"login": "acme", "id": 999, "type": "Organization"}
		},
		"a user under an organization's entry": func(o map[string]any) {
			o["account"] = map[string]any{"login": "acme", "id": 101, "type": "User"}
		},
		"no account type": func(o map[string]any) { o["account"] = map[string]any{"login": "acme", "id": 101} },
		"suspended":       func(o map[string]any) { o["suspended_at"] = "2026-12-01T00:00:00Z" },
		"wrong app":       func(o map[string]any) { o["app_id"] = 8 },
		"different id":    func(o map[string]any) { o["id"] = 12 },
	} {
		t.Run(name, func(t *testing.T) {
			m, u, _ := setup(t)
			u.installation = mutate
			if w := do(m, "POST", "/app/installations/11/access_tokens", "", ""); w.Code != 403 || strings.Contains(w.Body.String(), "read-token") {
				t.Fatal(w.Code, w.Body)
			}
			if !slices.Equal(u.calls(), []string{"GET /app/installations/11"}) {
				t.Fatal(u.calls())
			}
		})
	}
}

func TestIncompleteInstallationAnswerIsBadGateway(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any){
		"no suspended_at": func(o map[string]any) { delete(o, "suspended_at") },
		"no app_id":       func(o map[string]any) { delete(o, "app_id") },
		"no account":      func(o map[string]any) { delete(o, "account") },
		"no login":        func(o map[string]any) { o["account"] = map[string]any{"id": 101} },
		"no account ID":   func(o map[string]any) { o["account"] = map[string]any{"login": "acme"} },
		"zero account ID": func(o map[string]any) {
			o["account"] = map[string]any{"login": "acme", "id": 0, "type": "Organization"}
		},
		"bad login": func(o map[string]any) {
			o["account"] = map[string]any{"login": "acme/other", "id": 101, "type": "Organization"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			m, u, _ := setup(t)
			u.installation = mutate
			if w := do(m, "POST", "/app/installations/11/access_tokens", "", ""); w.Code != 502 || len(u.calls()) != 1 {
				t.Fatal(w.Code, u.calls())
			}
		})
	}
	m, u, _ := setup(t)
	u.failInstallation = true
	if w := do(m, "POST", "/app/installations/11/access_tokens", "", ""); w.Code != 502 || len(u.calls()) != 1 {
		t.Fatal("failed lookup", w.Code, u.calls())
	}
}

func TestUnlistedRepositoryAndForeignTokenMakeNoCall(t *testing.T) {
	m, u, _ := setup(t)
	do(m, "POST", "/app/installations/11/access_tokens", "", "")
	before := len(u.calls())
	// other/repo is listed, but the token belongs to acme.
	for _, target := range []string{"/repos/other/repo/actions/runners", "/repos/other/repo/actions/jobs/1", "/repos/evil/x/actions/runners"} {
		if w := do(m, "GET", target, "read-token", ""); w.Code != 403 && w.Code != 503 {
			t.Error(target, w.Code)
		}
	}
	if len(u.calls()) != before {
		t.Fatal("forwarded", u.calls()[before:])
	}
}

func TestReadTokenRefusesNonReadBeforeCalling(t *testing.T) {
	m, u, _ := setup(t)
	for _, p := range []map[string]string{nil, {"actions": "write"}, {"metadata": "read", "administration": "admin"}, {"actions": ""}} {
		if _, err := m.app.ReadToken(t.Context(), 11, p); err == nil {
			t.Error("accepted", p)
		}
	}
	if len(u.calls()) != 0 {
		t.Fatal(u.calls())
	}
}

func TestGrantLoginIsCaseInsensitive(t *testing.T) {
	m, u, _ := setup(t)
	u.installation = func(o map[string]any) {
		o["account"] = map[string]any{"login": "ACME", "id": 101, "type": "Organization"}
	}
	do(m, "POST", "/app/installations/11/access_tokens", "", "")
	before := len(u.calls())
	do(m, "GET", "/repos/acme/one/actions/runners", "read-token", "")
	do(m, "GET", "/repos/Acme/one/actions/runners", "read-token", "")
	if len(u.calls()) != before+2 {
		t.Fatal("token not served for a repository of its owner", u.calls())
	}
}

func TestEmptyAllowlistServesNothing(t *testing.T) {
	m, u, _ := setup(t)
	m.owner, m.repo = func(string, int64, string) bool { return false }, func(string) bool { return false }
	for _, c := range [][2]string{{"POST", "/app/installations/11/access_tokens"}, {"GET", "/repos/acme/one/actions/runners"}, {"POST", "/repos/acme/one/actions/runners/registration-token"}} {
		if w := do(m, c[0], c[1], "read-token", ""); w.Code != 403 {
			t.Error(c, w.Code)
		}
	}
	if slices.Contains(u.calls(), "POST /app/installations/11/access_tokens") {
		t.Fatal("token requested")
	}
}

func TestKeyFailsClosed(t *testing.T) {
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(testKey)})
	der, err := x509.MarshalPKCS8PrivateKey(testKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, data []byte, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if os.WriteFile(path, data, mode) != nil || os.Chmod(path, mode) != nil {
			t.Fatal("write", name)
		}
		return path
	}
	for name, data := range map[string][]byte{"pkcs1": pkcs1, "pkcs8": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})} {
		if _, err := LoadKey(write(name, data, 0o600), ""); err != nil {
			t.Error(name, err)
		}
	}
	t.Setenv("GHARP_TEST_KEY", string(pkcs1))
	if _, err := LoadKey("", "GHARP_TEST_KEY"); err != nil {
		t.Error(err)
	}
	if _, ok := os.LookupEnv("GHARP_TEST_KEY"); ok {
		t.Error("key left in environment")
	}
	for name, c := range map[string]struct{ file, env string }{
		"no source":    {},
		"two sources":  {write("both", pkcs1, 0o600), "GHARP_TEST_KEY"},
		"missing file": {file: filepath.Join(dir, "absent")},
		"directory":    {file: dir},
		"unset env":    {env: "GHARP_TEST_KEY"},
		"garbage":      {file: write("garbage", []byte("not a key"), 0o600)},
		"two blocks":   {file: write("double", append(slices.Clone(pkcs1), pkcs1...), 0o600)},
		"wrong type":   {file: write("public", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600)},
	} {
		if _, err := LoadKey(c.file, c.env); err == nil {
			t.Error(name, "accepted")
		}
	}
	for _, c := range []struct {
		mode fs.FileMode
		goos string
		ok   bool
	}{
		{0o600, "linux", true}, {0o400, "linux", true}, {fs.ModeNamedPipe | 0o600, "linux", true},
		{0o640, "linux", false}, {0o604, "linux", false}, {0o620, "linux", false},
		{fs.ModeDir | 0o700, "linux", false}, {fs.ModeDevice | 0o600, "linux", false},
		{0o666, "windows", true},
	} {
		if keyFileAllowed(c.mode, c.goos, false) != c.ok {
			t.Error("mode", c.mode, c.goos)
		}
	}
}

func TestKeyFileAllowedSystemdCredential(t *testing.T) {
	for mode, ok := range map[fs.FileMode]bool{0o400: true, 0o440: true, 0o640: false, 0o444: false, 0o460: false, fs.ModeSymlink | 0o440: false} {
		if keyFileAllowed(mode, "linux", true) != ok {
			t.Error("mode", mode)
		}
	}
}

func TestListenerLoopbackOnly(t *testing.T) {
	for _, address := range []string{"0.0.0.0:0", ":0", "[::]:0", "localhost:0", "192.0.2.1:0", "127.0.0.1", "unix:relative.sock", ""} {
		if l, err := Listen(address); err == nil {
			l.Close()
			t.Error("accepted", address)
		}
	}
	l, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
}

func TestDecodeStrictRejectsNonASCIIKeys(t *testing.T) {
	var v struct {
		Orgs []int `json:"orgs"`
	}
	if err := DecodeStrict(strings.NewReader(`{"orgs":[]}`), &v); err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{`{"orgſ":[]}`, `{"orgſ":[]}`, `{"orgs":[],"orgſ":[]}`} {
		if DecodeStrict(strings.NewReader(in), &v) == nil {
			t.Error("accepted", in)
		}
	}
}
