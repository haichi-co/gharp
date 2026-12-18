// Package agentd is the runtime agent: it serves the agent protocol and
// implements its backend on the Docker CLI against a dedicated rootless daemon.
package agentd

import (
	"errors"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gharp.local/admissionproof/ghapi"
	"gharp.local/admissionproof/protocol"
)

// Config is the non-secret JSON file. TLS keys are named by file path only.
// No registration token, GitHub credential or Docker credential belongs here.
type Config struct {
	Store struct {
		Path string `json:"path"`
		ID   string `json:"id"`
	} `json:"store"`
	// BrokerStoreID, Namespace, Image and Labels are the pinned runtime policy;
	// a different policy cannot open an existing journal.
	BrokerStoreID string   `json:"brokerStoreId"`
	Namespace     string   `json:"namespace"`
	Image         string   `json:"image"`
	Labels        []string `json:"labels"`
	// DataRoot is the dedicated daemon's data root (#11); there is no default,
	// and the agent refuses to run against a daemon reporting another one.
	DataRoot string `json:"dataRoot"`
	// Listen is a loopback host:port. The supervisor reaches it over mutual TLS.
	Listen string `json:"listen"`
	TLS    TLS    `json:"tls"`
	Docker Docker `json:"docker"`
	Runner Runner `json:"runner"`
}

// TLS names the agent's server certificate, key, the private trust pin and the
// DNS name the supervisor's client certificate must carry.
type TLS struct {
	Cert     string `json:"cert"`
	Key      string `json:"key"`
	CA       string `json:"ca"`
	PeerName string `json:"peerName"`
}

// Docker locates the CLI and the dedicated rootless daemon.
type Docker struct {
	// Path is the absolute path of the docker CLI.
	Path string `json:"path"`
	// UID is the dedicated runtime user; Host must be exactly
	// unix:///run/user/<uid>/docker.sock.
	UID  int    `json:"uid"`
	Host string `json:"host"`
	// NetworkDriver is the expected driver of the pre-created network.
	NetworkDriver string `json:"networkDriver"`
	// Network is the pre-created dedicated job network. The agent never
	// creates networks and refuses host, bridge, none and container networks.
	Network string `json:"network"`
	// ConfigDir is an optional absolute DOCKER_CONFIG directory.
	ConfigDir string `json:"configDir"`
}

// Runner describes the in-image contract. The pinned image must provide
// Entrypoint with the modes described in PROTOCOL.md.
type Runner struct {
	Entrypoint string  `json:"entrypoint"`
	StateDir   string  `json:"stateDir"`
	Tmpfs      []Tmpfs `json:"tmpfs"`
}

// Tmpfs is one bounded memory-backed mount. Size counts against the
// container's memory limit.
type Tmpfs struct {
	Path string `json:"path"`
	Size string `json:"size"`
	Exec bool   `json:"exec"`
}

// Fixed by issue #55 and the #5/#11 evidence; deliberately not configurable.
const diagPath = "/actions-runner/_diag"

const (
	runnerUser   = "1001:1001"
	runnerUID    = "1001"
	runnerCPUs   = "1"
	runnerMemory = "3g"
	runnerPIDs   = "512"
)

var errConfig = errors.New("invalid agent configuration")

var (
	imagePin    = regexp.MustCompile(`^([a-z0-9][a-z0-9.-]*(:[0-9]+)?/)?[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}$`)
	dnsName     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
	objectName  = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,100}$`)
	inPath      = regexp.MustCompile(`^/[A-Za-z0-9_./-]{0,200}$`)
	tmpfsSize   = regexp.MustCompile(`^[1-9][0-9]{0,5}[mg]$`)
	labelFormat = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)
)

// DefaultTmpfs are the bounded mounts that keep the root filesystem read-only.
// Only _diag (32 MiB) is a measured #11 result; the others are starting points
// to be confirmed in the host run.
func DefaultTmpfs() []Tmpfs {
	return []Tmpfs{
		{Path: diagPath, Size: "32m"},
		{Path: "/tmp", Size: "256m", Exec: true},
		{Path: "/actions-runner/_work", Size: "1g", Exec: true},
	}
}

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
	c.applyDefaults()
	return c, c.validate()
}

func (c *Config) applyDefaults() {
	if c.Runner.Entrypoint == "" {
		c.Runner.Entrypoint = "/gharp/entrypoint"
	}
	if c.Runner.StateDir == "" {
		c.Runner.StateDir = "/runner-state"
	}
	if c.Docker.NetworkDriver == "" {
		c.Docker.NetworkDriver = "bridge"
	}
	// No operator list can drop the _diag mount: without it the runner fails.
	if c.Runner.Tmpfs == nil {
		c.Runner.Tmpfs = DefaultTmpfs()
	} else if !slices.ContainsFunc(c.Runner.Tmpfs, func(t Tmpfs) bool { return t.Path == diagPath }) {
		c.Runner.Tmpfs = append(c.Runner.Tmpfs, DefaultTmpfs()[0])
	}
}

// validate is also the gate for the pinned policy: the image must be a digest.
func (c Config) validate() error {
	for _, v := range []string{c.Store.Path, c.Store.ID, c.BrokerStoreID, c.Namespace, c.Image, c.DataRoot, c.Listen, c.Docker.Path, c.Docker.Host, c.Docker.Network, c.TLS.Cert, c.TLS.Key, c.TLS.CA, c.TLS.PeerName} {
		if v == "" || strings.ContainsAny(v, "\x00\r\n") {
			return errConfig
		}
	}
	if !imagePin.MatchString(c.Image) || len(c.Image) > 255 || len(c.Labels) == 0 || !dnsName.MatchString(c.TLS.PeerName) {
		return errConfig
	}
	for _, l := range c.Labels {
		if !labelFormat.MatchString(l) {
			return errConfig
		}
	}
	if _, err := protocol.LabelDigest(c.Labels); err != nil {
		return errConfig
	}
	// The policy checks (store IDs, namespace shape) are repeated by the journal.
	if !strings.HasSuffix(c.Namespace, "-") || c.Namespace != strings.ToLower(c.Namespace) || !objectName.MatchString(c.Namespace) {
		return errConfig
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
		return errConfig
	}
	if !filepath.IsAbs(c.Docker.Path) || (c.Docker.ConfigDir != "" && !filepath.IsAbs(c.Docker.ConfigDir)) {
		return errConfig
	}
	// Exactly the dedicated rootless socket of the configured runtime user.
	if c.Docker.UID <= 0 || c.Docker.Host != "unix:///run/user/"+strconv.Itoa(c.Docker.UID)+"/docker.sock" {
		return errConfig
	}
	if !canonical(c.DataRoot) || c.Docker.NetworkDriver != "bridge" {
		return errConfig
	}
	switch c.Docker.Network {
	case "host", "bridge", "none", "default":
		return errConfig
	}
	if !objectName.MatchString(c.Docker.Network) {
		return errConfig
	}
	if !canonical(c.Runner.Entrypoint) || !canonical(c.Runner.StateDir) || !inPath.MatchString(c.Runner.Entrypoint) || !inPath.MatchString(c.Runner.StateDir) || len(c.Runner.Tmpfs) > 8 {
		return errConfig
	}
	seen := []string{c.Runner.StateDir}
	for _, t := range c.Runner.Tmpfs {
		if !inPath.MatchString(t.Path) || !canonical(t.Path) || t.Path == "/" || !tmpfsSize.MatchString(t.Size) {
			return errConfig
		}
		// _diag is a measured result (#11): any other size, or exec, is a mistake.
		if t.Path == diagPath && (t.Size != "32m" || t.Exec) {
			return errConfig
		}
		if slices.ContainsFunc(seen, func(o string) bool { return overlaps(o, t.Path) }) || within(c.Runner.Entrypoint, t.Path) {
			return errConfig
		}
		seen = append(seen, t.Path)
	}
	return nil
}

// within reports whether a equals b or lies below it, by whole path segments.
func within(a, b string) bool {
	return a == b || b == "/" || strings.HasPrefix(a, b+"/")
}

func overlaps(a, b string) bool { return within(a, b) || within(b, a) }

// canonical accepts only an absolute path that cleaning would not change.
func canonical(p string) bool {
	return strings.HasPrefix(p, "/") && path.Clean(p) == p && !strings.ContainsAny(p, " \t\r\n")
}

// Policy is the pinned journal policy.
func (c Config) Policy() protocol.RuntimePolicy {
	return protocol.RuntimePolicy{BrokerStoreID: c.BrokerStoreID, Namespace: c.Namespace, Image: c.Image, Labels: c.Labels}
}
