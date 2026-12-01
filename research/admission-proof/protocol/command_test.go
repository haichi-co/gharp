package protocol

import (
	"context"
	"strings"
	"testing"

	proof "gharp.local/admissionproof"
)

func commandFixture(t *testing.T) (*protocolFixture, *CommandAdapter, proof.LaunchRequest) {
	t.Helper()
	f := newProtocolFixture(t)
	// Provision a fresh job with the explicit shared label-digest contract.
	r := testReceipt(4)
	var err error
	r.LabelsDigest, err = LabelDigest([]string{"self-hosted", "linux", "pilot"})
	if err != nil {
		t.Fatal(err)
	}
	if err = f.store.Admit(context.Background(), f.owner, r); err != nil {
		t.Fatal(err)
	}
	a, err := NewCommandAdapter(f.supervisor, "fixture-")
	if err != nil {
		t.Fatal(err)
	}
	q := proof.LaunchRequest{RepoURL: "https://github.com/" + r.Identity.FullName, RunnerName: "fixture-4-1234abcd", ContainerName: "fixture-4-1234abcd", Labels: "self-hosted,linux,pilot", Image: r.Image}
	return f, a, q
}
func TestCommandBindsEveryLaunchField(t *testing.T) {
	mutations := map[string]func(*proof.LaunchRequest){
		"repo":            func(q *proof.LaunchRequest) { q.RepoURL = "https://github.com/other/repo" },
		"url-query":       func(q *proof.LaunchRequest) { q.RepoURL += "?token=bad" },
		"url-user":        func(q *proof.LaunchRequest) { q.RepoURL = strings.Replace(q.RepoURL, "https://", "https://user@", 1) },
		"container":       func(q *proof.LaunchRequest) { q.ContainerName += "-other" },
		"namespace":       func(q *proof.LaunchRequest) { q.RunnerName = "other-4-1234abcd"; q.ContainerName = q.RunnerName },
		"entropy-failure": func(q *proof.LaunchRequest) { q.RunnerName = "fixture-4-1733050000000"; q.ContainerName = q.RunnerName },
		"job":             func(q *proof.LaunchRequest) { q.RunnerName = "fixture-5-1234abcd"; q.ContainerName = q.RunnerName },
		"image":           func(q *proof.LaunchRequest) { q.Image = "untrusted:latest" },
		"labels":          func(q *proof.LaunchRequest) { q.Labels = "self-hosted,linux" },
		"duplicate":       func(q *proof.LaunchRequest) { q.Labels += ",PILOT" },
	}
	for name, change := range mutations {
		t.Run(name, func(t *testing.T) {
			f, a, q := commandFixture(t)
			change(&q)
			if a.Launch(context.Background(), f.owner, q, "cmd-lease", "cmd-request") == nil {
				t.Fatal("bad command accepted")
			}
			l, e := f.store.Current(context.Background())
			if e != nil || l != nil || f.mints != 0 {
				t.Fatal("bad command caused effect")
			}
		})
	}
}
func TestCommandDurableReplayAndAuthority(t *testing.T) {
	t.Run("reopen", func(t *testing.T) {
		f, a, q := commandFixture(t)
		q.Labels = "PILOT,linux,SELF-HOSTED"
		ctx := context.Background()
		if e := a.Launch(ctx, f.owner, q, "cmd-lease", "cmd-request"); e != nil {
			t.Fatal(e)
		}
		if e := f.supervisor.Drain(ctx, f.owner); e != nil {
			t.Fatal(e)
		}
		s, e := Open(ctx, f.path, storeID)
		if e != nil {
			t.Fatal(e)
		}
		defer s.Close()
		f.supervisor.Store = s
		if a.Launch(ctx, f.owner, q, "cmd-replay", "cmd-replay") != ErrReplay || f.mints != 1 {
			t.Fatal("spent receipt replayed after reopen")
		}
	})
	t.Run("authority-denied", func(t *testing.T) {
		f, a, q := commandFixture(t)
		f.denyCheck = 1
		if a.Launch(context.Background(), f.owner, q, "denied", "denied") == nil || f.mints != 0 {
			t.Fatal("authority denial bypassed")
		}
	})
	t.Run("held-slot", func(t *testing.T) {
		f, a, q := commandFixture(t)
		reserve(t, f.store, f.owner)
		if a.Launch(context.Background(), f.owner, q, "busy", "busy") != ErrBusy || f.mints != 0 {
			t.Fatal("held lease bypassed")
		}
	})
}
func TestCommandLabelContract(t *testing.T) {
	for _, labels := range [][]string{nil, {""}, {"bad label"}, {"-leading"}, {"a", "A"}, {strings.Repeat("a", 129)}} {
		if _, e := LabelDigest(labels); e == nil {
			t.Fatal("invalid labels accepted")
		}
	}
	f, _, _ := commandFixture(t)
	for _, namespace := range []string{"", "missing-dash", "Upper-", "-"} {
		if _, e := NewCommandAdapter(f.supervisor, namespace); e == nil {
			t.Fatal("invalid namespace accepted")
		}
	}
}
