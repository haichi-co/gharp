// Package ghapi is a reference GitHub API mediator (Decision #41, option A).
// It alone holds the App private key and exposes only the read-only calls the
// unmodified upstream manager needs, so the manager cannot delete registrations.
package ghapi

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

const (
	// The only host that ever receives the App JWT. It is deliberately not
	// configurable: a changed policy file must not be able to redirect it.
	apiBase = "https://api.github.com"
	// DefaultKeyEnv is the environment variable read when no key file is given.
	DefaultKeyEnv = "GHARP_APP_PRIVATE_KEY"
	inputLimit    = 64 << 10
	// GitHub caps repository_ids on one installation token at 500.
	repositoryLimit = 500
)

var (
	ownerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`)
	repoName  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

	errPolicy = errors.New("invalid mediator policy")
	errKey    = errors.New("invalid mediator key source")
	errListen = errors.New("listener must be loopback TCP or an absolute Unix socket path")
)

// Policy is the reviewed, non-secret allowlist, keyed by numeric GitHub IDs.
type Policy struct {
	AppID         int64          `json:"appId"`
	Installations []Installation `json:"installations"`
}

type Installation struct {
	InstallationID int64        `json:"installationId"`
	OwnerID        int64        `json:"ownerId"`
	Owner          string       `json:"owner"`
	Repositories   []Repository `json:"repositories"`
}

type Repository struct {
	ID       int64  `json:"id"`
	FullName string `json:"fullName"`
}

// DecodeStrict reads one bounded JSON document. Unknown fields, duplicate keys
// (including case aliases) and trailing data are rejected.
func DecodeStrict(r io.Reader, dst any) error {
	b, err := io.ReadAll(io.LimitReader(r, inputLimit+1))
	if err != nil || len(b) > inputLimit || uniqueKeys(json.NewDecoder(bytes.NewReader(b))) != nil {
		return errPolicy
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil {
		return errPolicy
	}
	if _, err = d.Token(); err != io.EOF {
		return errPolicy
	}
	return nil
}

// ParsePolicy decodes strictly and rejects duplicate or malformed entries.
func ParsePolicy(r io.Reader) (Policy, error) {
	var p Policy
	if err := DecodeStrict(r, &p); err != nil {
		return Policy{}, err
	}
	if err := p.validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

func (p *Policy) validate() error {
	if p.AppID <= 0 || len(p.Installations) == 0 {
		return errPolicy
	}
	installations, owners, ids, names := map[int64]bool{}, map[string]bool{}, map[int64]bool{}, map[string]bool{}
	ownerIDs := map[int64]bool{}
	for _, in := range p.Installations {
		owner := strings.ToLower(in.Owner)
		if in.InstallationID <= 0 || in.OwnerID <= 0 || !ownerName.MatchString(in.Owner) ||
			len(in.Repositories) == 0 || len(in.Repositories) > repositoryLimit ||
			installations[in.InstallationID] || ownerIDs[in.OwnerID] || owners[owner] {
			return errPolicy
		}
		installations[in.InstallationID], ownerIDs[in.OwnerID], owners[owner] = true, true, true
		for _, repo := range in.Repositories {
			full := strings.ToLower(repo.FullName)
			o, name, ok := strings.Cut(repo.FullName, "/")
			if repo.ID <= 0 || !ok || !strings.EqualFold(o, in.Owner) || !validRepo(name) || ids[repo.ID] || names[full] {
				return errPolicy
			}
			ids[repo.ID], names[full] = true, true
		}
	}
	return nil
}

func validRepo(name string) bool {
	return name != "." && name != ".." && repoName.MatchString(name)
}

// uniqueKeys rejects duplicate object keys, including case aliases that
// encoding/json would silently merge.
func uniqueKeys(d *json.Decoder) error {
	t, err := d.Token()
	if err != nil {
		return errPolicy
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	for d.More() {
		if delim == '{' {
			key, err := d.Token()
			s, ok := key.(string)
			// Go's decoder folds some non-ASCII letters onto ASCII ones, which
			// the lower-casing here would miss.
			if err != nil || !ok || seen[strings.ToLower(s)] || strings.ContainsFunc(s, func(r rune) bool { return r > 127 }) {
				return errPolicy
			}
			seen[strings.ToLower(s)] = true
		}
		if uniqueKeys(d) != nil {
			return errPolicy
		}
	}
	_, err = d.Token()
	return err
}

// LoadKey reads the App private key with ReadSecret. Errors never include key
// material.
func LoadKey(file, env string) (*rsa.PrivateKey, error) {
	raw, err := ReadSecret(file, env)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	return parseKey(raw)
}

// ReadSecret reads one bounded secret from a file that only its owner can read,
// or from the named environment variable when file is empty. The variable is
// removed from this process's environment after it is read.
func ReadSecret(file, env string) ([]byte, error) {
	if (file == "") == (env == "") {
		return nil, errKey
	}
	var raw []byte
	if file != "" {
		f, err := os.Open(filepath.Clean(file))
		if err != nil {
			return nil, errKey
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !keyFileAllowed(info.Mode(), runtime.GOOS) {
			return nil, errKey
		}
		if raw, err = io.ReadAll(io.LimitReader(f, inputLimit+1)); err != nil {
			return nil, errKey
		}
	} else {
		raw = []byte(os.Getenv(env))
		if os.Unsetenv(env) != nil {
			return nil, errKey
		}
	}
	if len(raw) == 0 || len(raw) > inputLimit {
		clear(raw)
		return nil, errKey
	}
	return raw, nil
}

// keyFileAllowed accepts a regular file or a named pipe (secret managers mount
// both). Unix permission bits must grant nothing to group or others; Windows
// mode bits do not describe access, so ACLs remain an operator responsibility.
func keyFileAllowed(mode fs.FileMode, goos string) bool {
	if mode&(fs.ModeType&^fs.ModeNamedPipe) != 0 {
		return false
	}
	return goos == "windows" || mode.Perm()&0o077 == 0
}

func parseKey(raw []byte) (*rsa.PrivateKey, error) {
	block, rest := pem.Decode(raw)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errKey
	}
	defer clear(block.Bytes)
	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, errKey
		}
		key = k
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		rsaKey, ok := k.(*rsa.PrivateKey)
		if err != nil || !ok {
			return nil, errKey
		}
		key = rsaKey
	default:
		return nil, errKey
	}
	if key.N.BitLen() < 2048 || key.Validate() != nil {
		return nil, errKey
	}
	return key, nil
}

// Listen binds "127.0.0.1:port", "[::1]:port" or "unix:/absolute/path".
// An existing socket path is never removed.
func Listen(address string) (net.Listener, error) {
	if path, ok := strings.CutPrefix(address, "unix:"); ok {
		if !filepath.IsAbs(path) {
			return nil, errListen
		}
		l, err := net.Listen("unix", path)
		if err != nil {
			return nil, err
		}
		if err = os.Chmod(path, 0o600); err != nil {
			l.Close()
			return nil, err
		}
		return l, nil
	}
	host, _, err := net.SplitHostPort(address)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !ip.IsLoopback() {
		return nil, errListen
	}
	return net.Listen("tcp", address)
}
