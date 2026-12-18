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

func testPolicy() Policy {
	return Policy{AppID: 7, Installations: []Installation{
		{InstallationID: 11, OwnerID: 101, Owner: "acme", Repositories: []Repository{{ID: 1001, FullName: "acme/one"}, {ID: 1002, FullName: "acme/two"}}},
		{InstallationID: 22, OwnerID: 202, Owner: "other", Repositories: []Repository{{ID: 2001, FullName: "other/repo"}}},
	}}
}

type upstream struct {
	mu       sync.Mutex
	requests []string
	clock    time.Time
	// mutate changes the token response before it is sent.
	mutate func(map[string]any)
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
		if strings.HasSuffix(r.URL.Path, "/access_tokens") {
			verifyJWT(t, r.Header.Get("Authorization"), u.clock)
			if got := string(body); got != `{"permissions":{"actions":"read","administration":"read","metadata":"read"},"repository_ids":[1001,1002]}` {
				t.Error("unexpected token request", got)
			}
			out := map[string]any{
				"token": "read-token", "expires_at": u.clock.Add(time.Hour).Format(time.RFC3339),
				"permissions": maps.Clone(readPermissions), "repository_selection": "selected",
				"repositories": []any{
					map[string]any{"id": 1001, "full_name": "acme/one", "owner": map[string]any{"id": 101}},
					map[string]any{"id": 1002, "full_name": "Acme/Two", "owner": map[string]any{"id": 101}},
				},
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
	m, err := New(Config{Policy: testPolicy(), Key: testKey, Transport: toFake(t, server), Now: u.now, Logger: slog.New(slog.NewTextHandler(logs, nil))})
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
	want := []string{"POST /app/installations/11/access_tokens", "GET /repos/ACME/One/actions/runners?per_page=100&page=2", "GET /repos/acme/two/actions/jobs/5"}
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
		"delete runner":           {"DELETE", "/repos/acme/one/actions/runners/9", "read-token", "", 403},
		"manifest conversion":     {"POST", "/app-manifests/abc/conversions", "", "", 403},
		"unknown route":           {"GET", "/repos/acme/one", "read-token", "", 403},
		"root":                    {"GET", "/", "", "", 403},
		"other method":            {"PUT", "/repos/acme/one/actions/runners", "read-token", "", 403},
		"head":                    {"HEAD", "/repos/acme/one/actions/runners", "read-token", "", 403},
		"installation not listed": {"POST", "/app/installations/33/access_tokens", "", "", 403},
		"installation overflow":   {"POST", "/app/installations/99999999999999999999/access_tokens", "", "", 403},
		"mint with query":         {"POST", "/app/installations/11/access_tokens?x=1", "", "", 403},
		"large body":              {"POST", "/app/installations/11/access_tokens", "", strings.Repeat("a", requestLimit+1), 403},
		"repo not listed":         {"GET", "/repos/acme/three/actions/runners", "read-token", "", 403},
		"job repo not listed":     {"GET", "/repos/evil/one/actions/jobs/1", "read-token", "", 403},
		"dot segment":             {"GET", "/repos/acme/../actions/runners", "read-token", "", 403},
		"encoded slash":           {"GET", "/repos/acme%2Fone/x/actions/runners", "read-token", "", 403},
		"encoded letter":          {"GET", "/repos/acme/%6Fne/actions/runners", "read-token", "", 403},
		"trailing slash":          {"GET", "/repos/acme/one/actions/runners/", "read-token", "", 403},
		"extra query":             {"GET", "/repos/acme/one/actions/runners?page=1&x=1", "read-token", "", 403},
		"repeated query":          {"GET", "/repos/acme/one/actions/runners?page=1&page=2", "read-token", "", 403},
		"oversized page":          {"GET", "/repos/acme/one/actions/runners?per_page=101", "read-token", "", 403},
		"job query":               {"GET", "/repos/acme/one/actions/jobs/1?x=1", "read-token", "", 403},
		"registration unlisted":   {"POST", "/repos/acme/three/actions/runners/registration-token", "read-token", "", 403},
		"no token":                {"GET", "/repos/acme/one/actions/runners", "", "", 503},
		"unknown token":           {"GET", "/repos/acme/one/actions/jobs/1", "forged", "", 503},
		"other installation":      {"GET", "/repos/other/repo/actions/runners", "read-token", "", 503},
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
	repo := func(id int, name string, owner int) any {
		return map[string]any{"id": id, "full_name": name, "owner": map[string]any{"id": owner}}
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
		"all repositories":   set("repository_selection", "all"),
		"no repository list": func(out map[string]any) { delete(out, "repositories") },
		"extra repository":   set("repositories", []any{repo(1001, "acme/one", 101), repo(1002, "acme/two", 101), repo(3, "acme/x", 101)}),
		"foreign repository": set("repositories", []any{repo(1001, "acme/one", 101), repo(3, "acme/two", 101)}),
		"repeated repo":      set("repositories", []any{repo(1001, "acme/one", 101), repo(1001, "acme/one", 101)}),
		"renamed repository": set("repositories", []any{repo(1001, "acme/one", 101), repo(1002, "acme/renamed", 101)}),
		"transferred owner":  set("repositories", []any{repo(1001, "acme/one", 101), repo(1002, "acme/two", 999)}),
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
			if w = do(m, "GET", "/repos/acme/one/actions/runners", "read-token", ""); w.Code != 503 || len(u.calls()) != 1 {
				t.Fatal("discarded token usable", w.Code)
			}
		})
	}
}

func TestPolicyFailsClosed(t *testing.T) {
	good := `{"appId":7,"installations":[{"installationId":11,"ownerId":101,"owner":"acme","repositories":[{"id":1,"fullName":"acme/one"}]}]}`
	p, err := ParsePolicy(strings.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	second := `,{"installationId":22,"ownerId":202,"owner":"b","repositories":[{"id":2,"fullName":"b/two"}]}]}`
	two := strings.TrimSuffix(good, "]}") + second
	if _, err = ParsePolicy(strings.NewReader(two)); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		"empty":                ``,
		"null":                 `null`,
		"no installations":     `{"appId":7,"installations":[]}`,
		"no app":               strings.Replace(good, `"appId":7`, `"appId":0`, 1),
		"unknown field":        strings.Replace(good, `"appId":7`, `"appId":7,"token":"x"`, 1),
		"duplicate key":        strings.Replace(good, `"appId":7`, `"appId":7,"AppID":8`, 1),
		"trailing data":        good + `{}`,
		"trailing brace":       good + `}`,
		"configured upstream":  strings.Replace(good, `"appId":7`, `"appId":7,"upstreamApiBase":"https://example.test"`, 1),
		"foreign owner":        strings.Replace(good, `"acme/one"`, `"other/one"`, 1),
		"dot repository":       strings.Replace(good, `"acme/one"`, `"acme/.."`, 1),
		"nested name":          strings.Replace(good, `"acme/one"`, `"acme/one/two"`, 1),
		"no repositories":      strings.Replace(good, `[{"id":1,"fullName":"acme/one"}]`, `[]`, 1),
		"duplicate install":    strings.Replace(two, `"installationId":22`, `"installationId":11`, 1),
		"duplicate owner id":   strings.Replace(two, `"ownerId":202`, `"ownerId":101`, 1),
		"duplicate repo id":    strings.Replace(two, `"id":2,`, `"id":1,`, 1),
		"duplicate owner name": strings.ReplaceAll(two, `"owner":"b","repositories":[{"id":2,"fullName":"b/two"}]`, `"owner":"ACME","repositories":[{"id":2,"fullName":"acme/two"}]`),
		"oversized":            good + strings.Repeat(" ", inputLimit),
	}
	for name, raw := range bad {
		if _, err := ParsePolicy(strings.NewReader(raw)); err == nil {
			t.Error(name, "accepted")
		}
	}
	if _, err = New(Config{Policy: p}); err == nil {
		t.Error("missing key accepted")
	}
	if _, err = New(Config{Key: testKey}); err == nil {
		t.Error("empty policy accepted")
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
		if keyFileAllowed(c.mode, c.goos) != c.ok {
			t.Error("mode", c.mode, c.goos)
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
