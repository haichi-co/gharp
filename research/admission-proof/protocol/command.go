package protocol

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

// CommandAdapter is a trusted local binding, not a network launch endpoint.
// Namespace is immutable per adapter and must match the pinned manager instance.
type CommandAdapter struct {
	supervisor *Supervisor
	namespace  string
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
		return ErrQuarantined
	}
	receipt, err := a.supervisor.Store.Receipt(ctx, job)
	if err != nil {
		return err
	}
	labels, err := LabelDigest(strings.Split(q.Labels, ","))
	if err != nil || labels != receipt.LabelsDigest || q.Image != receipt.Image || q.RepoURL != "https://github.com/"+receipt.Identity.FullName {
		return ErrQuarantined
	}
	return a.supervisor.Launch(ctx, o, job, leaseID, requestID)
}
