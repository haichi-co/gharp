// Package broker assembles the reference admission broker (#48): the durable
// gateway and supervisor, the GitHub adapter and the loopback endpoints.
package broker

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"

	"gharp.local/admissionproof/ghapi"
	"gharp.local/admissionproof/protocol"
)

// AllowlistEnv is read when the configuration names no allowlist file.
const AllowlistEnv = "GHARP_ALLOWLIST"

// WebhookSecretEnv is read when the configuration names no secret file.
const WebhookSecretEnv = "GHARP_WEBHOOK_SECRET"

// Config is the non-secret JSON file. Secrets are only named by file path, or
// taken from the environment when the path is empty.
type Config struct {
	Store struct {
		Path string `json:"path"`
		ID   string `json:"id"`
	} `json:"store"`
	// Allowlist names the non-secret allowlist file. Empty means the value of
	// AllowlistEnv, so a secret manager can supply it.
	Allowlist         string   `json:"allowlist"`
	AppKeyFile        string   `json:"appKeyFile"`
	WebhookSecretFile string   `json:"webhookSecretFile"`
	Namespace         string   `json:"namespace"`
	Image             string   `json:"image"`
	Labels            []string `json:"labels"`
	Webhook           struct {
		Listen string `json:"listen"`
		// Manager is the base URL of the upstream manager on loopback.
		Manager string `json:"manager"`
	} `json:"webhook"`
	Command    Endpoint `json:"command"`
	Reconciler Endpoint `json:"reconciler"`
	// Slot, when set, serves GET /slot on a loopback address: "held" or "free",
	// and nothing else. The mediator asks it before the manager dispatches.
	Slot struct {
		Listen string `json:"listen"`
	} `json:"slot"`
	Agent struct {
		URL string `json:"url"`
		TLS TLS    `json:"tls"`
	} `json:"agent"`
}

// Endpoint is one manager-only TLS listener.
type Endpoint struct {
	Listen string `json:"listen"`
	TLS    TLS    `json:"tls"`
}

// TLS names one side's certificate, key, private trust pin and expected peer.
type TLS struct {
	Cert     string `json:"cert"`
	Key      string `json:"key"`
	CA       string `json:"ca"`
	PeerName string `json:"peerName"`
}

var errConfig = errors.New("invalid broker configuration")

// LoadConfig decodes strictly: unknown and duplicate keys are refused.
func LoadConfig(path string) (Config, error) {
	var c Config
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return c, errConfig
	}
	defer f.Close()
	if ghapi.DecodeStrict(f, &c) != nil {
		return Config{}, errConfig
	}
	return c, c.validate()
}

func (c Config) validate() error {
	for _, v := range []string{c.Store.Path, c.Store.ID, c.Namespace, c.Image,
		c.Webhook.Listen, c.Command.Listen, c.Reconciler.Listen, c.Agent.URL} {
		if v == "" {
			return errConfig
		}
	}
	for _, t := range []TLS{c.Command.TLS, c.Reconciler.TLS, c.Agent.TLS} {
		if t.Cert == "" || t.Key == "" || t.CA == "" || t.PeerName == "" {
			return errConfig
		}
	}
	// The forwarded signed bytes never leave this host.
	u, err := url.Parse(c.Webhook.Manager)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Port() == "" {
		return errConfig
	}
	if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() || len(c.Labels) == 0 {
		return errConfig
	}
	return nil
}

// transport loads one TLS side and refuses a certificate outside its validity.
func (t TLS) transport(timeout time.Duration, usage x509.ExtKeyUsage) (protocol.TransportConfig, error) {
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
	// A certificate restricted to the other role would only fail at handshake.
	restricted := len(leaf.ExtKeyUsage)+len(leaf.UnknownExtKeyUsage) > 0
	if restricted && !slices.Contains(leaf.ExtKeyUsage, usage) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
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
