package ghapi

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	responseLimit = 4 << 20
	// GitHub installation tokens live one hour; allow for clock skew.
	tokenLifetimeLimit = 65 * time.Minute
)

// ErrRefused means GitHub did not return exactly what was asked for. It carries
// no response text.
var ErrRefused = errors.New("GitHub request refused")

// StatusError is a refusal in which GitHub answered with another status. It
// matches ErrRefused and carries no response text.
type StatusError struct{ Status int }

func (e *StatusError) Error() string {
	return ErrRefused.Error() + ": status " + strconv.Itoa(e.Status)
}
func (e *StatusError) Is(target error) bool { return target == ErrRefused }

// ErrMismatch is a token that GitHub issued for another repository name or
// owner than the one asked for.
var ErrMismatch = fmt.Errorf("%w: a different repository", ErrRefused)

// App is the holder of one GitHub App private key. It talks only to
// api.github.com, follows no redirects and inherits no proxy.
type App struct {
	id     int64
	key    *rsa.PrivateKey
	client *http.Client
	now    func() time.Time
}

// NewApp builds an App. Transport and now are optional.
func NewApp(id int64, key *rsa.PrivateKey, transport http.RoundTripper, now func() time.Time) (*App, error) {
	if id <= 0 || key == nil {
		return nil, errKey
	}
	if transport == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.Proxy = nil
		transport = t
	}
	if now == nil {
		now = time.Now
	}
	client := &http.Client{
		Transport: transport, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &App{id, key, client, now}, nil
}

// JWT signs a short-lived App assertion.
func (a *App) JWT() (string, error) {
	now := a.now()
	claims, err := json.Marshal(map[string]any{
		"iat": now.Add(-time.Minute).Unix(),
		"exp": now.Add(9 * time.Minute).Unix(),
		"iss": strconv.FormatInt(a.id, 10),
	})
	if err != nil {
		return "", ErrRefused
	}
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signing))
	signature, err := rsa.SignPKCS1v15(rand.Reader, a.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", ErrRefused
	}
	return signing + "." + enc.EncodeToString(signature), nil
}

// DecodeResponse decodes a GitHub answer. Duplicate keys are rejected, and each
// required key must be present (null is allowed), so that an omitted fact is
// not read as its zero value.
func DecodeResponse(raw []byte, dst any, required ...string) error {
	var fields map[string]json.RawMessage
	if uniqueKeys(json.NewDecoder(bytes.NewReader(raw))) != nil || json.Unmarshal(raw, &fields) != nil {
		return ErrRefused
	}
	for _, key := range required {
		if _, ok := fields[key]; !ok {
			return ErrRefused
		}
	}
	if json.Unmarshal(raw, dst) != nil {
		return ErrRefused
	}
	return nil
}

// Call makes one request to api.github.com and does not retry it itself. The
// response body is returned only for the expected status and within the size cap.
func (a *App) Call(ctx context.Context, method, pathAndQuery, bearer string, body []byte, status int) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, apiBase+pathAndQuery, bytes.NewReader(body))
	// The path cannot move the bearer to another host or port.
	if err != nil || !strings.HasPrefix(pathAndQuery, "/") || req.URL.Host != strings.TrimPrefix(apiBase, "https://") || req.URL.User != nil {
		return nil, ErrRefused
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "gharp")
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, ErrRefused
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, responseLimit+1))
	if err == nil && resp.StatusCode != status {
		return nil, &StatusError{resp.StatusCode}
	}
	if err != nil || len(raw) > responseLimit {
		return nil, ErrRefused
	}
	return raw, nil
}

// Token is an installation token whose scope GitHub has confirmed.
type Token struct {
	Value     string
	ExpiresAt time.Time
	// Repositories are the confirmed repositories with GitHub's own names.
	Repositories []Repository
}

// tokenAnswer decodes and checks the parts of a token response that every
// kind of token shares: a plausible expiry and exactly the permissions asked
// for (GitHub adds metadata by itself).
func (a *App) tokenAnswer(raw []byte, permissions map[string]string) (tokenResponse, error) {
	var out tokenResponse
	if uniqueKeys(json.NewDecoder(bytes.NewReader(raw))) != nil || json.Unmarshal(raw, &out) != nil {
		return out, ErrRefused
	}
	now := a.now()
	if out.Token == "" || !out.ExpiresAt.After(now) || out.ExpiresAt.After(now.Add(tokenLifetimeLimit)) || len(out.Permissions) == 0 {
		return out, ErrRefused
	}
	for name, level := range out.Permissions {
		// Presence matters: an unknown name with "" or null must not match.
		if asked, ok := permissions[name]; !ok || level != asked {
			return out, ErrRefused
		}
	}
	for name := range permissions {
		if _, ok := out.Permissions[name]; !ok && name != "metadata" {
			return out, ErrRefused
		}
	}
	return out, nil
}

type tokenResponse struct {
	Token               string            `json:"token"`
	ExpiresAt           time.Time         `json:"expires_at"`
	Permissions         map[string]string `json:"permissions"`
	RepositorySelection string            `json:"repository_selection"`
	Repositories        []struct {
		ID       int64  `json:"id"`
		FullName string `json:"full_name"`
		Owner    struct {
			ID int64 `json:"id"`
		} `json:"owner"`
	} `json:"repositories"`
}

func installationPath(id int64) string { return "/app/installations/" + strconv.FormatInt(id, 10) }

// InstallationToken mints a token for exactly the given repositories of one
// account at exactly the given permission levels. A response that is broader,
// names a different repository or owner, or lacks a requested permission is
// discarded.
func (a *App) InstallationToken(ctx context.Context, in Installation, permissions map[string]string) (Token, error) {
	jwt, err := a.JWT()
	if err != nil || len(in.Repositories) == 0 {
		return Token{}, ErrRefused
	}
	ids := make([]int64, len(in.Repositories))
	want := map[int64]string{}
	for i, repo := range in.Repositories {
		ids[i], want[repo.ID] = repo.ID, repo.FullName
	}
	body, err := json.Marshal(map[string]any{"repository_ids": ids, "permissions": permissions})
	if err != nil {
		return Token{}, ErrRefused
	}
	raw, err := a.Call(ctx, http.MethodPost, installationPath(in.InstallationID)+"/access_tokens", jwt, body, http.StatusCreated)
	if err != nil {
		return Token{}, err
	}
	out, err := a.tokenAnswer(raw, permissions)
	if err != nil || out.RepositorySelection != "selected" || len(out.Repositories) != len(in.Repositories) {
		return Token{}, ErrRefused
	}
	token := Token{Value: out.Token, ExpiresAt: out.ExpiresAt}
	for _, repo := range out.Repositories {
		name, ok := want[repo.ID]
		if !ok || !strings.EqualFold(name, repo.FullName) || repo.Owner.ID != in.OwnerID {
			return Token{}, ErrMismatch
		}
		delete(want, repo.ID)
		token.Repositories = append(token.Repositories, Repository{ID: repo.ID, FullName: repo.FullName})
	}
	return token, nil
}

// ReadToken mints a read-only token that covers every repository of the
// installation: no repository list is sent and none is checked. Any level
// other than read is refused before GitHub is called.
func (a *App) ReadToken(ctx context.Context, installationID int64, permissions map[string]string) (Token, error) {
	if len(permissions) == 0 {
		return Token{}, ErrRefused
	}
	for _, level := range permissions {
		if level != "read" {
			return Token{}, ErrRefused
		}
	}
	jwt, err := a.JWT()
	if err != nil {
		return Token{}, ErrRefused
	}
	body, err := json.Marshal(map[string]any{"permissions": permissions})
	if err != nil {
		return Token{}, ErrRefused
	}
	raw, err := a.Call(ctx, http.MethodPost, installationPath(installationID)+"/access_tokens", jwt, body, http.StatusCreated)
	if err != nil {
		return Token{}, err
	}
	out, err := a.tokenAnswer(raw, permissions)
	if err != nil {
		return Token{}, err
	}
	return Token{Value: out.Token, ExpiresAt: out.ExpiresAt}, nil
}

// InstallationInfo is what GitHub says about one installation of this App.
type InstallationInfo struct {
	ID          int64      `json:"id"`
	AppID       int64      `json:"app_id"`
	SuspendedAt *time.Time `json:"suspended_at"`
	Account     struct {
		Login string `json:"login"`
		ID    int64  `json:"id"`
		Type  string `json:"type"`
	} `json:"account"`
}

// Installation reads one installation with the App JWT. An omitted fact is
// refused rather than read as its zero value.
func (a *App) Installation(ctx context.Context, id int64) (InstallationInfo, error) {
	var info InstallationInfo
	jwt, err := a.JWT()
	if err != nil {
		return info, ErrRefused
	}
	raw, err := a.Call(ctx, http.MethodGet, installationPath(id), jwt, nil, http.StatusOK)
	if err != nil {
		return info, err
	}
	if DecodeResponse(raw, &info, "id", "app_id", "suspended_at", "account") != nil || !ownerName.MatchString(info.Account.Login) || info.Account.ID <= 0 {
		return InstallationInfo{}, ErrRefused
	}
	return info, nil
}
