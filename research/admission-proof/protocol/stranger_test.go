package protocol

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// The App is public: anyone can install it, and their deliveries carry a valid
// signature. Nothing of theirs may be forwarded, journaled or asked of GitHub.
func TestStrangerDeliveriesLeaveNoTrace(t *testing.T) {
	job := func(action string) string {
		return `{"action":"` + action + `","repository":{"id":901,"full_name":"stranger/repo","private":true,"visibility":"private","owner":{"id":900,"type":"Organization"}},"installation":{"id":902},"workflow_job":{"id":903,"run_id":1,"run_attempt":1,"runner_id":7,"runner_name":"x","labels":["self-hosted","linux"]}}`
	}
	install := func(action, extra string) string {
		return `{"action":"` + action + `","installation":{"id":902,"account":{"login":"stranger","id":900,"type":"Organization"}}` + extra + `}`
	}
	events := []struct{ kind, body string }{
		{"workflow_job", job("queued")},
		{"workflow_job", job("in_progress")},
		{"workflow_job", job("completed")},
		{"installation", install("created", "")},
		{"installation", install("deleted", "")},
		{"installation_repositories", install("removed", `,"repositories_removed":[{"id":901}]`)},
		{"ping", `{"zen":"x"}`},
		{"push", job("queued")},
	}
	f := newGatewayFixture(t)
	f.authority.onObserve = func() { t.Error("GitHub was asked") }
	for i, e := range events {
		if code := f.send(f.gateway, []byte(e.body), e.kind, strings.Repeat("s", i+1), noForward(t)); code != http.StatusOK {
			t.Fatal(e.kind, code)
		}
	}
	err := f.store.change(context.Background(), nil, func(st *state) error {
		g := st.Gateway
		if len(g.Ingress) != 0 || len(g.Deliveries) != 0 || g.Removals != 0 || len(st.Receipts) != 0 || len(st.Assignments) != 0 {
			t.Errorf("journaled: ingress=%d deliveries=%d removals=%d receipts=%d assignments=%d", len(g.Ingress), len(g.Deliveries), g.Removals, len(st.Receipts), len(st.Assignments))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A flood of them leaves the journal byte for byte as it was, and an
// allowlisted job is admitted afterwards.
func TestForeignFloodDoesNotGrowTheJournal(t *testing.T) {
	f := newGatewayFixture(t)
	lines := 0
	f.gateway.Log = func(string, ...any) { lines++ }
	size := func() (n int) {
		if err := f.store.db.QueryRow("SELECT length(state) FROM journal").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := size()
	for i := range 500 {
		body := fmt.Sprintf(`{"action":"deleted","installation":{"id":%d,"account":{"login":"stranger","id":900}}}`, 1000+i)
		if code := f.send(f.gateway, []byte(body), "installation", fmt.Sprint("flood-", i), noForward(t)); code != http.StatusOK {
			t.Fatal(code)
		}
	}
	if after := size(); after != before {
		t.Fatalf("journal grew from %d to %d", before, after)
	}
	if lines != 1 {
		t.Fatal("log lines", lines)
	}
	if f.send(f.gateway, f.body, "workflow_job", "ours", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })) != 200 {
		t.Fatal("refused")
	}
	if _, err := f.store.Receipt(context.Background(), 4); err != nil {
		t.Fatal(err)
	}
}

// Runner IDs are numbered per repository, so the same number elsewhere says
// nothing about the held lease, even in an allowlisted repository.
func TestSameRunnerIDElsewhereKeepsTheLease(t *testing.T) {
	other := []byte(`{"action":"completed","repository":{"id":901,"full_name":"haichi-co/other","private":true,"visibility":"private","owner":{"id":10,"type":"Organization"}},"installation":{"id":30},"workflow_job":{"id":903,"run_id":1,"run_attempt":1,"runner_id":7,"runner_name":"x","labels":["self-hosted","linux"]}}`)
	stranger := bytes.ReplaceAll(bytes.ReplaceAll(other, []byte("haichi-co/other"), []byte("stranger/repo")), []byte(`"id":30}`), []byte(`"id":902}`))
	for name, c := range map[string]struct {
		body   []byte
		policy []Allowed
	}{
		"stranger":                 {stranger, nil},
		"other allowed repository": {other, []Allowed{{Name: "haichi-co", ID: 0}}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGatewayFixture(t)
			ctx := context.Background()
			if c.policy != nil {
				if err := f.gateway.ReplacePolicy(ctx, RepoPolicy{Orgs: c.policy}); err != nil {
					t.Fatal(err)
				}
			}
			if f.send(f.gateway, f.body, "workflow_job", "queued", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })) != 200 {
				t.Fatal("queue failed")
			}
			if _, err := f.store.Reserve(ctx, f.owner, 4, "lease", "request"); err != nil {
				t.Fatal(err)
			}
			// The held lease has a registered runner with ID 7.
			if err := f.store.change(ctx, nil, func(st *state) error {
				st.Held.RunnerID = 7
				r := st.Receipts[4]
				r.RunnerID = 7
				st.Receipts[4] = r
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if code := f.send(f.gateway, c.body, "workflow_job", "elsewhere", noForward(t)); code != 200 {
				t.Fatal(code)
			}
			held, err := f.store.Current(ctx)
			if err != nil || held == nil || held.Phase == Quarantined {
				t.Fatalf("lease drained: %+v %v", held, err)
			}
		})
	}
}
