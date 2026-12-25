package protocol

import (
	"strings"
	"testing"
)

func TestAcceptsJobLabels(t *testing.T) {
	for _, accepted := range []string{
		"linux,self-hosted", "ubuntu,self-hosted", "linux,gharp", "ubuntu,gharp",
		"Linux,Self-Hosted", "UBUNTU,GHARP", "self-hosted,Linux,trusted", "gharp,ubuntu,Trusted",
		"self-hosted,linux,ubuntu,gharp,trusted",
	} {
		if !AcceptsJobLabels(strings.Split(accepted, ",")) {
			t.Errorf("%q was refused", accepted)
		}
	}
	for _, refused := range []string{
		"", "linux", "ubuntu", "self-hosted", "gharp", "trusted", "linux,ubuntu", "self-hosted,gharp",
		"self-hosted,trusted", "linux,trusted", "ubuntu-latest", "ubuntu-latest,self-hosted",
		"self-hosted,linux,host", "self-hosted,linux,x64", "self-hosted,linux,gharp-pilot-test",
		"self-hosted,linux,linux", "self-hosted,linux,Linux", " linux,self-hosted", "linux,self-hosted,",
		"self-hosted,l\u0130nux", "self-hosted,linux\u0000",
	} {
		if AcceptsJobLabels(strings.Split(refused, ",")) {
			t.Errorf("%q was accepted", refused)
		}
	}
	// A runner carries every label an accepted job may name.
	if !IsRunnerLabels([]string{"Trusted", "gharp", "ubuntu", "linux", "self-hosted"}) || !AcceptsJobLabels(RunnerLabels()) {
		t.Error("the runner labels do not cover the accepted vocabulary")
	}
}
