// Package admissionproof is a research model, not a deployable admission service.
// Its journal is memory-only and its authority/runtime contracts need real adapters.
package admissionproof

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrDenied      = errors.New("admission denied")
	ErrUnavailable = errors.New("verification unavailable")
	ErrBusy        = errors.New("physical runtime lease retained")
)

// Identity is one repository as GitHub numbers it. OrgID is the ID of its
// owner, which is an organization unless Personal is set.
type Identity struct {
	OrgID, RepoID, InstallationID int64
	FullName                      string
	// Personal marks a repository owned by a user account. It is left out of
	// journals otherwise, so organization records read as they always have.
	Personal bool `json:",omitempty"`
}

// AccountType is what GitHub must report as the owner's type.
func (id Identity) AccountType() string {
	if id.Personal {
		return "User"
	}
	return "Organization"
}

// SameRepository compares the numbers and name and ignores the owner's type.
func (id Identity) SameRepository(other Identity) bool {
	id.Personal, other.Personal = false, false
	return id == other
}

type Snapshot struct {
	Identity
	AppID                                       int64
	AccountID                                   int64
	OwnerType, Visibility, Selection, JobStatus string
	Private, Selected, Suspended                bool
	JobID, JobRunnerID                          int64
	Labels                                      []string
	ObservedAt                                  time.Time
}

// Observe must independently resolve current repository, installation and job state,
// including JobRunnerID from the fresh API response, not the requested lease.
// In this research unit only fixture implementations exist.
type Authority interface {
	Observe(context.Context, string, int64) (Snapshot, error)
}

type Phase string

const (
	Unknown  Phase = "unknown"
	Starting Phase = "starting"
	Running  Phase = "running"
	Exited   Phase = "exited"
)

type LaunchRequest struct {
	RepoURL, RunnerName, ContainerName, Labels, Image string
}

// Exited must certify the start transaction is finished and cannot create later.
// An empty point-in-time inventory is explicitly NOT that certification.
type Runtime interface {
	Inventory(context.Context) (map[string]Phase, error)
	Start(context.Context, LaunchRequest) error
	Inspect(context.Context, string) (Phase, error)
	Stop(context.Context, string) error
}

type Config struct {
	AppID                        int64
	Namespace, Image, PilotLabel string
	Labels                       []string
	WebhookSecret                []byte
	MaxSnapshotAge               time.Duration
}

type Policy struct {
	Version   uint64
	ExpiresAt time.Time
	Entries   []Identity
}

type receipt struct {
	Identity
	JobID                                          int64
	Labels, Digest                                 string
	Used, Terminal, Revoked, Forwarding, Forwarded bool
}
type delivery struct {
	Digest string
	Done   bool
}
type lease struct {
	JobID   int64
	Request LaunchRequest
}

// MemoryJournal survives replacement Controller objects in tests, not process loss.
// No disk persistence, cross-process exclusion or journal corruption recovery is implemented.
type MemoryJournal struct {
	mu          sync.Mutex
	initialized bool
	version     uint64
	policy      *Policy
	receipts    map[int64]*receipt
	deliveries  map[string]*delivery
	held        *lease
}

func NewMemoryJournal() *MemoryJournal {
	return &MemoryJournal{receipts: map[int64]*receipt{}, deliveries: map[string]*delivery{}}
}

type Controller struct {
	cfg       Config
	labels    string
	authority Authority
	runtime   Runtime
	journal   *MemoryJournal
	now       func() time.Time
}

var labelPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
var imagePattern = regexp.MustCompile(`^[a-z0-9./:_-]+@sha256:[0-9a-f]{64}$`)
var nameSuffix = regexp.MustCompile(`^[0-9a-f]{8}$`)
var decimalID = regexp.MustCompile(`^[1-9][0-9]*$`)
var repoPart = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func New(cfg Config, authority Authority, runtime Runtime, journal *MemoryJournal, now func() time.Time) (*Controller, error) {
	labels, err := canonicalLabels(cfg.Labels)
	if err != nil || cfg.AppID <= 0 || len(cfg.WebhookSecret) == 0 || cfg.MaxSnapshotAge <= 0 || authority == nil || runtime == nil || journal == nil || now == nil || !imagePattern.MatchString(cfg.Image) || !labelPattern.MatchString(cfg.Namespace) || !strings.HasSuffix(cfg.Namespace, "-") {
		return nil, ErrDenied
	}
	if journal.receipts == nil || journal.deliveries == nil {
		return nil, ErrDenied
	}
	pilot := strings.ToLower(cfg.PilotLabel)
	if !labelPattern.MatchString(pilot) || pilot == "self-hosted" || pilot == "linux" || pilot == "trusted" || !slices.Contains(strings.Split(labels, ","), pilot) {
		return nil, ErrDenied
	}
	cfg.WebhookSecret = slices.Clone(cfg.WebhookSecret)
	cfg.Labels = slices.Clone(cfg.Labels)
	cfg.PilotLabel = pilot
	return &Controller{cfg: cfg, labels: labels, authority: authority, runtime: runtime, journal: journal, now: now}, nil
}

func canonicalLabels(labels []string) (string, error) {
	if len(labels) == 0 {
		return "", ErrDenied
	}
	result := make([]string, 0, len(labels))
	seen := map[string]bool{}
	for _, label := range labels {
		label = strings.ToLower(label)
		if !labelPattern.MatchString(label) || seen[label] {
			return "", ErrDenied
		}
		seen[label] = true
		result = append(result, label)
	}
	slices.Sort(result)
	return strings.Join(result, ","), nil
}

func validIdentity(id Identity) bool {
	return id.OrgID > 0 && id.RepoID > 0 && id.InstallationID > 0 && repoName("https://github.com/"+id.FullName) == id.FullName && id.FullName != ""
}

func repoName(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host != "github.com" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || strings.Contains(raw, "?") || strings.Contains(raw, "#") {
		return ""
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) != 2 {
		return ""
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || !repoPart.MatchString(part) {
			return ""
		}
	}
	return strings.Join(parts, "/")
}

// ReplacePolicy is an explicit, strictly increasing revision in the model.
// Invalid/stale revisions poison admission rather than preserving a permissive old policy.
func (c *Controller) ReplacePolicy(policy Policy) error {
	j := c.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	valid := policy.Version > j.version && policy.ExpiresAt.After(c.now())
	if policy.Version > j.version {
		j.version = policy.Version
	}
	seenNames := map[string]bool{}
	seenIDs := map[int64]bool{}
	for _, id := range policy.Entries {
		if !validIdentity(id) || seenNames[id.FullName] || seenIDs[id.RepoID] {
			valid = false
		}
		seenNames[id.FullName] = true
		seenIDs[id.RepoID] = true
	}
	if !valid {
		j.policy = nil
		for _, r := range j.receipts {
			r.Revoked = true
		}
		return ErrDenied
	}
	policy.Entries = slices.Clone(policy.Entries)
	j.policy = &policy
	for _, r := range j.receipts {
		if !slices.Contains(policy.Entries, r.Identity) {
			r.Revoked = true
		}
	}
	return nil
}

func (c *Controller) allowedLocked(id Identity) bool {
	j := c.journal
	return j.initialized && j.policy != nil && c.now().Before(j.policy.ExpiresAt) && slices.Contains(j.policy.Entries, id)
}

func (c *Controller) verifyLocked(ctx context.Context, id Identity, jobID int64, labels string) error {
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	if !c.journal.initialized {
		return ErrUnavailable
	}
	if !c.allowedLocked(id) {
		return ErrDenied
	}
	s, err := c.authority.Observe(ctx, id.FullName, jobID)
	if err != nil {
		return ErrUnavailable
	}
	age := c.now().Sub(s.ObservedAt)
	if age < 0 || age >= c.cfg.MaxSnapshotAge || s.ObservedAt.IsZero() {
		return ErrUnavailable
	}
	if s.Identity != id || s.AppID != c.cfg.AppID || s.AccountID != id.OrgID || s.OwnerType != "Organization" || !s.Private || s.Visibility != "private" || s.Selection != "selected" || !s.Selected || s.Suspended {
		return ErrDenied
	}
	if jobID > 0 {
		currentLabels, e := canonicalLabels(s.Labels)
		if e != nil || s.JobID != jobID || s.JobStatus != "queued" || currentLabels != labels {
			return ErrDenied
		}
	}
	return nil
}

// Recover does not erase existing leases/tombstones. Production needs a durable
// journal and an external supervisor implementing these same stronger contracts.
func (c *Controller) Recover(ctx context.Context) error {
	j := c.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	return c.reconcileLocked(ctx)
}

func (c *Controller) Reconcile(ctx context.Context) error { return c.Recover(ctx) }

func (c *Controller) reconcileLocked(ctx context.Context) error {
	j := c.journal
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	if j.held != nil {
		r := j.receipts[j.held.JobID]
		if r == nil {
			j.initialized = false
			return ErrUnavailable
		}
		if c.verifyLocked(ctx, r.Identity, 0, "") != nil {
			r.Revoked = true
		}
		if r.Revoked {
			if err := c.runtime.Stop(ctx, j.held.Request.ContainerName); err != nil {
				return ErrUnavailable
			}
		}
		phase, err := c.runtime.Inspect(ctx, j.held.Request.ContainerName)
		if err != nil || phase == Unknown {
			return ErrUnavailable
		}
		if phase != Exited {
			return ErrBusy
		}
	}
	live, err := c.runtime.Inventory(ctx)
	if err != nil {
		return ErrUnavailable
	}
	if len(live) != 0 {
		return ErrBusy
	}
	j.held = nil
	j.initialized = true
	return nil
}

// JobIDFromName is pinned to v1.3.3's normal namespace+jobID+8-hex seam.
// The rare timestamp suffix used on upstream entropy failure is denied.
func JobIDFromName(namespace, name string) (int64, error) {
	if !strings.HasPrefix(name, namespace) {
		return 0, ErrDenied
	}
	parts := strings.Split(strings.TrimPrefix(name, namespace), "-")
	if len(parts) != 2 || !nameSuffix.MatchString(parts[1]) || !decimalID.MatchString(parts[0]) {
		return 0, ErrDenied
	}
	id, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || id <= 0 {
		return 0, ErrDenied
	}
	return id, nil
}

// Launch accepts only fields available at the real RUNNER_COMMAND seam. The
// manager-issued registration token is deliberately absent from this model API.
func (c *Controller) Launch(ctx context.Context, request LaunchRequest) error {
	j := c.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	id, err := JobIDFromName(c.cfg.Namespace, request.RunnerName)
	if err != nil || request.RunnerName != request.ContainerName || request.Image != c.cfg.Image {
		return ErrDenied
	}
	r := j.receipts[id]
	labels, labelErr := canonicalLabels(strings.Split(request.Labels, ","))
	if r == nil || labelErr != nil || labels != r.Labels || repoName(request.RepoURL) != r.FullName || r.Terminal || r.Revoked {
		return ErrDenied
	}
	if err = c.verifyLocked(ctx, r.Identity, id, labels); err != nil {
		return err
	}
	if r.Used {
		return ErrDenied
	}
	if !j.initialized {
		return ErrUnavailable
	}
	if j.held != nil {
		return ErrBusy
	}
	if live, e := c.runtime.Inventory(ctx); e != nil {
		return ErrUnavailable
	} else if len(live) != 0 {
		return ErrBusy
	}
	// This reservation must be persisted BEFORE the runtime request in production.
	j.held = &lease{JobID: id, Request: request}
	r.Used = true
	if c.runtime.Start(ctx, request) != nil {
		return ErrUnavailable
	}
	// Detect state changes during start, without claiming external API/start atomicity.
	if err = c.verifyLocked(ctx, r.Identity, id, labels); err != nil {
		r.Revoked = true
		_ = c.runtime.Stop(ctx, request.ContainerName)
		return err
	}
	return nil
}
