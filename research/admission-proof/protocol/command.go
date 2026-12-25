package protocol

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	proof "gharp.local/admissionproof"
)

// LabelDigest is the shared wire contract for receipt writers and commands.
// Canonicalization matches the original model: lowercase, sorted, no duplicates.
func LabelDigest(labels []string) (string, error) {
	if len(labels) == 0 {
		return "", ErrQuarantined
	}
	normalized := make([]string, 0, len(labels))
	seen := map[string]bool{}
	for _, label := range labels {
		label = strings.ToLower(label)
		if len(label) == 0 || len(label) > 128 || seen[label] {
			return "", ErrQuarantined
		}
		for i, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || i > 0 && (c == '_' || c == '-')) {
				return "", ErrQuarantined
			}
		}
		seen[label] = true
		normalized = append(normalized, label)
	}
	slices.Sort(normalized)
	sum := sha256.Sum256([]byte(strings.Join(normalized, ",")))
	return hex.EncodeToString(sum[:]), nil
}

// runnerLabels is what every runner registers with: the whole accepted
// vocabulary, so GitHub can match every job AcceptsJobLabels admits.
var runnerLabels = []string{"self-hosted", "linux", "ubuntu", "gharp", "trusted"}

// RunnerLabels returns a copy of the labels every runner registers with.
func RunnerLabels() []string { return slices.Clone(runnerLabels) }

// IsRunnerLabels reports whether labels are exactly RunnerLabels, in any order
// and letter case.
func IsRunnerLabels(labels []string) bool {
	got, err := LabelDigest(labels)
	want, wantErr := LabelDigest(runnerLabels)
	return err == nil && wantErr == nil && got == want
}

// AcceptsJobLabels is the admission rule for a job's runs-on labels: linux or
// ubuntu, plus self-hosted or gharp, in any letter case. trusted is accepted and
// never required. Any other label, or a repeated one, refuses the job.
func AcceptsJobLabels(labels []string) bool {
	var system, pool bool
	seen := map[string]bool{}
	for _, label := range labels {
		// ASCII only: Unicode case mapping would let look-alikes through.
		if strings.IndexFunc(label, func(r rune) bool { return r > 0x7f }) >= 0 {
			return false
		}
		label = strings.ToLower(label)
		if seen[label] || !slices.Contains(runnerLabels, label) {
			return false
		}
		seen[label] = true
		system = system || label == "linux" || label == "ubuntu"
		pool = pool || label == "self-hosted" || label == "gharp"
	}
	return system && pool
}

// CommandAdapter is a trusted local binding, not a network launch endpoint.
// Namespace is immutable per adapter and must match the pinned manager instance.
type CommandAdapter struct {
	supervisor *Supervisor
	namespace  string
}

type LaunchManifest struct {
	Namespace string
	Request   proof.LaunchRequest
}

func validLaunchManifest(r Receipt, m LaunchManifest) bool {
	if !strings.HasSuffix(m.Namespace, "-") || len(m.Namespace) > 128 || m.Namespace != strings.ToLower(m.Namespace) {
		return false
	}
	if _, err := LabelDigest([]string{m.Namespace}); err != nil {
		return false
	}
	q := m.Request
	job, err := proof.JobIDFromName(m.Namespace, q.RunnerName)
	if err != nil || job != r.JobID || q.RunnerName != q.ContainerName || q.RepoURL != "https://github.com/"+r.Identity.FullName || q.Image != r.Image {
		return false
	}
	labels, err := LabelDigest(strings.Split(q.Labels, ","))
	return err == nil && labels == r.LabelsDigest
}

func validConfigureLease(l Lease) bool {
	return validKey(l.Key) && validReceipt(l.Receipt) && l.Manifest != nil && validLaunchManifest(l.Receipt, *l.Manifest) && l.Phase == Bootstrapping && l.TokenExpiresUnix > 0 && l.RunnerID == 0
}

func NewCommandAdapter(s *Supervisor, namespace string) (*CommandAdapter, error) {
	if s == nil || s.Store == nil || !strings.HasSuffix(namespace, "-") || len(namespace) > 128 {
		return nil, ErrStore
	}
	if _, err := LabelDigest([]string{namespace}); err != nil || namespace != strings.ToLower(namespace) {
		return nil, ErrStore
	}
	return &CommandAdapter{s, namespace}, nil
}
func (a *CommandAdapter) Launch(ctx context.Context, o Owner, q proof.LaunchRequest, leaseID, requestID string) error {
	job, err := proof.JobIDFromName(a.namespace, q.RunnerName)
	if err != nil || q.RunnerName != q.ContainerName {
		// The name is not ours, so it is not repeated in the log.
		a.supervisor.logf("launch refused: reason=runner name is not in gharp's format")
		return ErrQuarantined
	}
	// From here until return, the reconciler answers "present" for this name.
	defer a.supervisor.flight.add(q.RunnerName)()
	why, err := a.launch(ctx, o, job, q, leaseID, requestID)
	if err != nil {
		a.supervisor.logf("launch refused or failed: job=%d runner=%s reason=%s", job, q.RunnerName, cmp.Or(why, err.Error()))
	}
	return err
}

func (a *CommandAdapter) launch(ctx context.Context, o Owner, job int64, q proof.LaunchRequest, leaseID, requestID string) (why string, _ error) {
	// Refuse a retired name before asking GitHub anything, so the launcher is
	// still watching and the manager drops its row at once.
	retired, err := a.supervisor.Store.retired(ctx, q.RunnerName)
	if err != nil {
		return "", err
	}
	if retired {
		return "", ErrRetired
	}
	receipt, state, lifecycle, err := a.supervisor.Store.admission(ctx, job)
	if err != nil {
		return "the broker has not admitted this job", err
	}
	// A receipt never returns to "admitted", so no GitHub read is needed, and the
	// refusal arrives while the launcher is still watching.
	if state != "admitted" {
		return fmt.Sprintf("job cannot launch again: receipt is %s, job is %s", state, cmp.Or(lifecycle, "queued")), ErrReplay
	}
	labels, err := LabelDigest(strings.Split(q.Labels, ","))
	if err != nil || labels != receipt.LabelsDigest || q.Image != receipt.Image || q.RepoURL != "https://github.com/"+receipt.Identity.FullName {
		return "repository, labels or image differ from the admitted job", ErrQuarantined
	}
	return "", a.supervisor.launch(ctx, o, job, leaseID, requestID, &LaunchManifest{a.namespace, q})
}
