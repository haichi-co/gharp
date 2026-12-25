package protocol

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const frameLimit = 32 << 10

// TransportConfig uses an explicit private trust pool and exact DNS SANs.
// Certificate issuance, key custody and backend fencing remain external duties.
type TransportConfig struct {
	Certificate tls.Certificate
	Roots       *x509.CertPool
	PeerName    string
	Timeout     time.Duration
}

func (c TransportConfig) valid() bool {
	return len(c.Certificate.Certificate) > 0 && c.Certificate.PrivateKey != nil && c.Roots != nil && len(c.Roots.Subjects()) > 0 && c.PeerName != "" && c.Timeout > 0
}

type agentRequest struct {
	Version int
	Method  string
	Owner   Owner
	Key     Key
	Lease   *Lease
	Token   []byte
}
type agentResponse struct {
	Version   int
	Code      string
	Fence     FenceProof
	Bootstrap BootstrapProof
	Exit      ExitProof
	// Only the "running" method sets it, which an older broker never calls.
	Running bool `json:",omitempty"`
}

func strictFrame(r io.Reader, dst any) error {
	b, err := io.ReadAll(io.LimitReader(r, frameLimit+1))
	defer wipe(b)
	if err != nil || len(b) > frameLimit {
		return ErrQuarantined
	}
	if uniqueJSON(json.NewDecoder(bytes.NewReader(b))) != nil {
		return ErrQuarantined
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return ErrQuarantined
	}
	return nil
}

// Reject duplicate keys, including case aliases accepted by encoding/json.
func uniqueJSON(d *json.Decoder) error {
	t, err := d.Token()
	if err != nil {
		return ErrQuarantined
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			key, e := d.Token()
			if e != nil {
				return ErrQuarantined
			}
			s, ok := key.(string)
			s = strings.ToLower(s)
			if !ok || seen[s] {
				return ErrQuarantined
			}
			seen[s] = true
			if uniqueJSON(d) != nil {
				return ErrQuarantined
			}
		}
	case '[':
		for d.More() {
			if uniqueJSON(d) != nil {
				return ErrQuarantined
			}
		}
	default:
		return ErrQuarantined
	}
	_, err = d.Token()
	return err
}

func validOwner(o Owner) bool { return identifier.MatchString(o.StoreID) && o.Epoch > 0 }
func validKey(k Key) bool {
	return validOwner(Owner{k.StoreID, k.Epoch}) && identifier.MatchString(k.LeaseID) && identifier.MatchString(k.RequestID)
}
func validAgentRequest(q agentRequest) bool {
	if q.Version != 2 {
		return false
	}
	switch q.Method {
	case "fence":
		return validOwner(q.Owner) && q.Key == (Key{}) && len(q.Token) == 0 && (q.Lease == nil || validKey(q.Lease.Key) && q.Lease.Key.StoreID == q.Owner.StoreID && q.Lease.Key.Epoch <= q.Owner.Epoch)
	case "configure":
		return q.Key == (Key{}) && q.Owner == (Owner{}) && q.Lease != nil && validConfigureLease(*q.Lease) && len(q.Token) > 0 && len(q.Token) <= 4096
	case "start":
		return validKey(q.Key) && q.Owner == (Owner{}) && q.Lease == nil && len(q.Token) == 0
	case "cleanup", "running":
		return validOwner(q.Owner) && q.Key == (Key{}) && len(q.Token) == 0 && q.Lease != nil && validKey(q.Lease.Key) && q.Lease.Key.StoreID == q.Owner.StoreID && q.Lease.Key.Epoch <= q.Owner.Epoch
	}
	return false
}

// NewAgentServer returns a TLS-only endpoint. The handler also authenticates the
// verified peer, so mounting it on a plaintext server cannot bypass TLS checks.
func NewAgentServer(c TransportConfig, backend Agent) (*http.Server, error) {
	if !c.valid() || backend == nil {
		return nil, ErrStore
	}
	tc := serverTLS(c)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !authorizedPeer(c, r) {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/agent/v2" || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "invalid", http.StatusBadRequest)
			return
		}
		serveAgent(c, backend, w, r)
	})
	return boundedServer(c, tc, h), nil
}

func authorizedPeer(c TransportConfig, r *http.Request) bool {
	return r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0 && r.TLS.PeerCertificates[0].VerifyHostname(c.PeerName) == nil
}
func boundedServer(c TransportConfig, tc *tls.Config, h http.Handler) *http.Server {
	guarded := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recover() != nil {
				http.Error(w, "quarantined", http.StatusServiceUnavailable)
			}
		}()
		h.ServeHTTP(w, r)
	})
	return &http.Server{Handler: guarded, TLSConfig: tc, ReadHeaderTimeout: c.Timeout, ReadTimeout: c.Timeout, WriteTimeout: c.Timeout, IdleTimeout: c.Timeout, MaxHeaderBytes: 4096}
}
func serverTLS(c TransportConfig) *tls.Config {
	roots := c.Roots.Clone()
	tc := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{c.Certificate}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert}
	tc.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 || cs.PeerCertificates[0].VerifyHostname(c.PeerName) != nil {
			return ErrQuarantined
		}
		return nil
	}
	return tc
}
func serveAgent(c TransportConfig, backend Agent, w http.ResponseWriter, r *http.Request) {
	var q agentRequest
	if strictFrame(r.Body, &q) != nil {
		wipe(q.Token)
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	}
	defer wipe(q.Token)
	if !validAgentRequest(q) {
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), c.Timeout)
	defer cancel()
	out := agentResponse{Version: 2, Code: "ok"}
	var err error
	switch q.Method {
	case "fence":
		out.Fence, err = backend.Fence(ctx, q.Owner, q.Lease)
	case "configure":
		out.Bootstrap, err = backend.Configure(ctx, *q.Lease, bytes.NewReader(q.Token))
	case "start":
		err = backend.Start(ctx, q.Key)
	case "cleanup":
		out.Exit, err = backend.Cleanup(ctx, q.Owner, *q.Lease)
	case "running":
		if p, ok := backend.(Prober); ok {
			out.Running, err = p.Running(ctx, q.Owner, *q.Lease)
		} else {
			err = ErrQuarantined
		}
	}
	if err != nil {
		out = agentResponse{Version: 2, Code: "quarantined"}
		if errors.Is(err, ErrFenced) {
			out.Code = "fenced"
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

type RemoteAgent struct {
	endpoint  string
	client    *http.Client
	transport *http.Transport
}

var (
	_ Agent  = (*RemoteAgent)(nil)
	_ Prober = (*RemoteAgent)(nil)
)

func NewRemoteAgent(endpoint string, c TransportConfig) (*RemoteAgent, error) {
	u, err := url.Parse(endpoint)
	if err != nil || !c.valid() || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		return nil, ErrStore
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, RootCAs: c.Roots.Clone(), Certificates: []tls.Certificate{c.Certificate}, ServerName: c.PeerName}, TLSHandshakeTimeout: c.Timeout, ResponseHeaderTimeout: c.Timeout, DisableKeepAlives: true, MaxResponseHeaderBytes: 4096}
	return &RemoteAgent{endpoint: endpoint + "/agent/v2", transport: tr, client: &http.Client{Transport: tr, Timeout: c.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (a *RemoteAgent) Close() { a.transport.CloseIdleConnections() }
func (a *RemoteAgent) call(ctx context.Context, q agentRequest) (agentResponse, error) {
	var out agentResponse
	q.Version = 2
	if !validAgentRequest(q) {
		return out, ErrQuarantined
	}
	b, err := json.Marshal(q)
	if err != nil {
		return out, ErrQuarantined
	}
	defer wipe(b)
	// Deliberately omit GetBody: no redirect replay or automatic effect retries.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint, io.NopCloser(bytes.NewReader(b)))
	if err != nil {
		return out, ErrQuarantined
	}
	req.ContentLength = int64(len(b))
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return out, ErrQuarantined
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" || strictFrame(resp.Body, &out) != nil || out.Version != 2 {
		return agentResponse{}, ErrQuarantined
	}
	switch out.Code {
	case "ok":
		return out, nil
	case "fenced":
		return agentResponse{}, ErrFenced
	default:
		return agentResponse{}, ErrQuarantined
	}
}
func (a *RemoteAgent) Fence(ctx context.Context, o Owner, l *Lease) (FenceProof, error) {
	r, e := a.call(ctx, agentRequest{Method: "fence", Owner: o, Lease: l})
	return r.Fence, e
}
func (a *RemoteAgent) Configure(ctx context.Context, lease Lease, input io.Reader) (BootstrapProof, error) {
	if !validConfigureLease(lease) {
		return BootstrapProof{}, ErrQuarantined
	}
	token, e := io.ReadAll(io.LimitReader(input, 4097))
	defer wipe(token)
	if e != nil || len(token) == 0 || len(token) > 4096 {
		return BootstrapProof{}, ErrQuarantined
	}
	r, e := a.call(ctx, agentRequest{Method: "configure", Lease: &lease, Token: token})
	return r.Bootstrap, e
}
func (a *RemoteAgent) Start(ctx context.Context, k Key) error {
	_, e := a.call(ctx, agentRequest{Method: "start", Key: k})
	return e
}
func (a *RemoteAgent) Cleanup(ctx context.Context, o Owner, l Lease) (ExitProof, error) {
	r, e := a.call(ctx, agentRequest{Method: "cleanup", Owner: o, Lease: &l})
	return r.Exit, e
}

// Running fails, so unknown, against an agent too old to have the method.
func (a *RemoteAgent) Running(ctx context.Context, o Owner, l Lease) (bool, error) {
	r, e := a.call(ctx, agentRequest{Method: "running", Owner: o, Lease: &l})
	return r.Running, e
}
