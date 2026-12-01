package protocol

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	proof "gharp.local/admissionproof"
)

type commandRequest struct {
	Version            int
	Request            proof.LaunchRequest
	LeaseID, RequestID string
}
type commandResponse struct {
	Version int
	Code    string
}

// NewCommandServer exposes launch only. Use a manager-only certificate identity
// and listener, separate from the supervisor-only Agent endpoint.
func NewCommandServer(c TransportConfig, a *CommandAdapter, owner Owner) (*http.Server, error) {
	if !c.valid() || a == nil || a.supervisor == nil || a.supervisor.Store == nil || !validOwner(owner) {
		return nil, ErrStore
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !authorizedPeer(c, r) {
			http.Error(w, "denied", 403)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/launch/v1" || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "invalid", 400)
			return
		}
		var q commandRequest
		if strictFrame(r.Body, &q) != nil || q.Version != 1 || !identifier.MatchString(q.LeaseID) || !identifier.MatchString(q.RequestID) {
			http.Error(w, "invalid", 400)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), c.Timeout)
		defer cancel()
		code := "ok"
		if a.Launch(ctx, owner, q.Request, q.LeaseID, q.RequestID) != nil {
			code = "denied"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(commandResponse{1, code})
	})
	return boundedServer(c, serverTLS(c), handler), nil
}

type RemoteCommand struct{ rpc *RemoteAgent }

func NewRemoteCommand(endpoint string, c TransportConfig) (*RemoteCommand, error) {
	// Reuse the pinned TLS/no-proxy/no-replay HTTP construction without exposing
	// Agent methods on RemoteCommand. The role has a separate fixed route.
	rpc, err := NewRemoteAgent(endpoint, c)
	if err != nil {
		return nil, err
	}
	rpc.endpoint = endpoint + "/launch/v1"
	return &RemoteCommand{rpc}, nil
}
func (c *RemoteCommand) Close() { c.rpc.Close() }
func (c *RemoteCommand) Launch(ctx context.Context, q proof.LaunchRequest, leaseID, requestID string) error {
	if !identifier.MatchString(leaseID) || !identifier.MatchString(requestID) {
		return ErrQuarantined
	}
	b, err := json.Marshal(commandRequest{1, q, leaseID, requestID})
	defer wipe(b)
	if err != nil || len(b) > frameLimit {
		return ErrQuarantined
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.rpc.endpoint, io.NopCloser(bytes.NewReader(b)))
	if err != nil {
		return ErrQuarantined
	}
	req.ContentLength = int64(len(b))
	req.Header.Set("Content-Type", "application/json")
	response, err := c.rpc.client.Do(req)
	if err != nil {
		return ErrQuarantined
	}
	defer response.Body.Close()
	var out commandResponse
	if response.StatusCode != 200 || response.Header.Get("Content-Type") != "application/json" || strictFrame(response.Body, &out) != nil || out.Version != 1 || out.Code != "ok" {
		return ErrQuarantined
	}
	return nil
}

// RunLaunchCommand accepts exactly five nonsecret manager fields, never a token.
// The executable prints only a fixed failure message; error details stay local.
func RunLaunchCommand(ctx context.Context, args []string, getenv func(string) string) error {
	if len(args) != 5 || getenv == nil {
		return ErrQuarantined
	}
	for _, arg := range args {
		if len(arg) == 0 || len(arg) > 4096 || strings.ContainsAny(arg, "\x00\r\n") {
			return ErrQuarantined
		}
	}
	endpoint, cfg, err := loadTransportEnv(getenv, "GHARP_COMMAND_")
	if err != nil {
		return ErrQuarantined
	}
	c, err := NewRemoteCommand(endpoint, cfg)
	if err != nil {
		return ErrQuarantined
	}
	defer c.Close()
	var random [32]byte
	if _, err = rand.Read(random[:]); err != nil {
		return ErrQuarantined
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	return c.Launch(ctx, proof.LaunchRequest{RepoURL: args[0], RunnerName: args[1], ContainerName: args[2], Labels: args[3], Image: args[4]}, hex.EncodeToString(random[:16]), hex.EncodeToString(random[16:]))
}

func loadTransportEnv(getenv func(string) string, prefix string) (string, TransportConfig, error) {
	if getenv == nil {
		return "", TransportConfig{}, ErrQuarantined
	}
	timeout := 30 * time.Second
	if raw := getenv(prefix + "TIMEOUT"); raw != "" {
		var err error
		timeout, err = time.ParseDuration(raw)
		if err != nil || timeout <= 0 || timeout > 2*time.Minute {
			return "", TransportConfig{}, ErrQuarantined
		}
	}
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(getenv(prefix + "CA"))
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return "", TransportConfig{}, ErrQuarantined
	}
	cert, err := tls.LoadX509KeyPair(getenv(prefix+"CERT"), getenv(prefix+"KEY"))
	if err != nil {
		return "", TransportConfig{}, ErrQuarantined
	}
	return getenv(prefix + "ENDPOINT"), TransportConfig{cert, roots, getenv(prefix + "SERVER_NAME"), timeout}, nil
}
