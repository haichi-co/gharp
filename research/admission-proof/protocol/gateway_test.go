package protocol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	proof "gharp.local/admissionproof"
)

type gatewayAuthority struct {
	mu        sync.Mutex
	snapshot  proof.Snapshot
	err       error
	onObserve func()
}

func (a *gatewayAuthority) Observe(context.Context, string, int64) (proof.Snapshot, error) {
	a.mu.Lock()
	s, e, fn := a.snapshot, a.err, a.onObserve
	a.mu.Unlock()
	if fn != nil {
		fn()
	}
	return s, e
}

var fixtureTiming = Timing{5 * time.Second, 10 * time.Second, time.Minute, time.Hour}
var fixtureTrust = strings.Repeat("b", 64)

func (a *gatewayAuthority) ObserveScope(ctx context.Context, id proof.Identity) (ScopeSnapshot, error) {
	v, err := a.Observe(ctx, "", 0)
	return ScopeSnapshot{Identity: v.Identity, AppID: v.AppID, AccountID: v.AccountID,
		OwnerType: v.OwnerType, Visibility: v.Visibility, Selected: v.Selected,
		Suspended: v.Suspended, ObservedAt: v.ObservedAt}, err
}
func (a *gatewayAuthority) ObserveJob(ctx context.Context, id proof.Identity, jobID int64) (JobObservation, error) {
	v, err := a.Observe(ctx, "", jobID)
	return JobObservation{Identity: v.Identity, AppID: v.AppID, JobID: v.JobID, RunnerID: v.JobRunnerID,
		Status: v.JobStatus, Labels: v.Labels, ObservedAt: v.ObservedAt}, err
}
func (a *gatewayAuthority) FindAssignments(context.Context, proof.Identity, int64, time.Time) (AssignmentScan, error) {
	return AssignmentScan{}, nil
}

func (a *gatewayAuthority) fail() {
	a.mu.Lock()
	a.err = errors.New("offline authority")
	a.mu.Unlock()
}

type gatewayFixture struct {
	t         *testing.T
	store     *Store
	path      string
	owner     Owner
	gateway   *DurableGateway
	cfg       proof.Config
	authority *gatewayAuthority
	now       time.Time
	id        proof.Identity
	body      []byte
}

func newGatewayFixture(t *testing.T) *gatewayFixture { return timedGateway(t, fixtureTiming) }
func timedGateway(t *testing.T, timing Timing) *gatewayFixture {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "gateway.db")
	s, err := Provision(ctx, path, storeID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	o, err := s.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.AckFence(ctx, o, FenceProof{o, true, true}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)
	id := testReceipt(4).Identity
	id.FullName = "haichi-co/repo"
	cfg := proof.Config{AppID: 55, Namespace: "fixture-", Image: testReceipt(4).Image, Labels: RunnerLabels(), WebhookSecret: []byte("synthetic-webhook-secret"), MaxSnapshotAge: 30 * time.Second}
	authority := &gatewayAuthority{snapshot: proof.Snapshot{Identity: id, AppID: 55, AccountID: id.OrgID, OwnerType: "Organization", Visibility: "private", Selection: "selected", JobStatus: "queued", Private: true, Selected: true, JobID: 4, Labels: cfg.Labels, ObservedAt: now}}
	f := &gatewayFixture{t: t, store: s, path: path, owner: o, cfg: cfg, authority: authority, now: now, id: id}
	f.gateway, err = NewDurableGateway(ctx, s, o, cfg, authority, timing, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	if err = f.gateway.ReplacePolicy(ctx, RepoPolicy{Repos: []Allowed{{Name: id.FullName, ID: id.RepoID}}}); err != nil {
		t.Fatal(err)
	}
	f.body = []byte(`{"action":"queued","repository":{"id":20,"full_name":"haichi-co/repo","private":true,"visibility":"private","owner":{"id":10,"type":"Organization"}},"installation":{"id":30},"workflow_job":{"id":4,"labels":["self-hosted","linux","trusted"]}}`)
	return f
}
func (f *gatewayFixture) send(g *DurableGateway, body []byte, kind, delivery string, next http.Handler) int {
	f.t.Helper()
	r := httptest.NewRequest("POST", "/github/webhook", bytes.NewReader(body))
	r.Header.Set("X-Hub-Signature-256", proof.Sign(f.cfg.WebhookSecret, body))
	r.Header.Set("X-GitHub-Event", kind)
	r.Header.Set("X-GitHub-Delivery", delivery)
	w := httptest.NewRecorder()
	g.Handler(next).ServeHTTP(w, r)
	return w.Code
}
func (f *gatewayFixture) reopen() (*Store, *DurableGateway) {
	f.t.Helper()
	s, e := Open(context.Background(), f.path, storeID)
	if e != nil {
		f.t.Fatal(e)
	}
	f.t.Cleanup(func() { _ = s.Close() })
	g, e := NewDurableGateway(context.Background(), s, f.owner, f.cfg, f.authority, fixtureTiming, func() time.Time { return f.now })
	if e != nil {
		f.t.Fatal(e)
	}
	return s, g
}
func noForward(t *testing.T) http.Handler {
	return http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("unexpected downstream effect") })
}

func TestDurableGatewayCommitBeforeForwardAndReopen(t *testing.T) {
	f := newGatewayFixture(t)
	ctx := context.Background()
	calls := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		body, _ := io.ReadAll(r.Body)
		if !bytes.Equal(body, f.body) || r.Header.Get("X-Hub-Signature-256") != proof.Sign(f.cfg.WebhookSecret, f.body) {
			t.Fatal("signed bytes changed")
		}
		s, _ := f.reopen()
		receipt, e := s.Receipt(ctx, 4)
		if e != nil || receipt.Identity != f.id {
			t.Fatal("receipt absent before effect")
		}
		if e = s.change(ctx, nil, func(st *state) error {
			if st.Gateway.Deliveries["delivery"].Status != "pending" {
				t.Fatal("intent absent before effect")
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
		w.WriteHeader(202)
	})
	if code := f.send(f.gateway, f.body, "workflow_job", "delivery", next); code != 202 {
		t.Fatal(code)
	}
	_, g := f.reopen()
	if code := f.send(g, f.body, "workflow_job", "delivery", noForward(t)); code != 200 || calls != 1 {
		t.Fatal("duplicate forwarded")
	}
	changed := bytes.Replace(f.body, []byte(`"queued"`), []byte(`"completed"`), 1)
	if code := f.send(g, changed, "workflow_job", "delivery", noForward(t)); code != 409 {
		t.Fatal("delivery collision not denied")
	}
}
func TestDurableGatewayObservedFailureRetryAndUnknownPending(t *testing.T) {
	t.Run("observed-failure", func(t *testing.T) {
		f := newGatewayFixture(t)
		if f.send(f.gateway, f.body, "workflow_job", "retry", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(502) })) != 502 {
			t.Fatal("failure hidden")
		}
		_, g := f.reopen()
		if f.send(g, f.body, "workflow_job", "retry", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })) != 204 {
			t.Fatal("observed failure could not retry")
		}
	})
	t.Run("unknown-pending", func(t *testing.T) {
		f := newGatewayFixture(t)
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("expected downstream interruption")
				}
			}()
			f.send(f.gateway, f.body, "workflow_job", "pending", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("synthetic interruption after committed intent") }))
		}()
		_, g := f.reopen()
		if f.send(g, f.body, "workflow_job", "pending", noForward(t)) != 503 || f.send(g, f.body, "workflow_job", "other-delivery", noForward(t)) != 503 {
			t.Fatal("uncertain delivery replayed")
		}
	})
}
func TestDurableGatewayLifecycleOutageRetainsLease(t *testing.T) {
	for _, kind := range []string{"completed", "removed", "deleted", "suspend"} {
		t.Run(kind, func(t *testing.T) {
			f := newGatewayFixture(t)
			ctx := context.Background()
			if f.send(f.gateway, f.body, "workflow_job", "queued", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })) != 200 {
				t.Fatal("queue failed")
			}
			l, e := f.store.Reserve(ctx, f.owner, 4, "lease", "request")
			if e != nil {
				t.Fatal(e)
			}
			f.authority.fail()
			s, g := f.reopen()
			body := bytes.Replace(f.body, []byte(`"queued"`), []byte(`"completed"`), 1)
			event := "workflow_job"
			if kind != "completed" {
				event = "installation"
				body = []byte(`{"action":"` + kind + `","installation":{"id":30}}`)
				if kind == "removed" {
					event = "installation_repositories"
					body = []byte(`{"action":"removed","installation":{"id":30},"repositories_removed":[{"id":20}]}`)
				}
			}
			if f.send(g, body, event, "cleanup", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })) != 200 {
				t.Fatal("cleanup outage failed")
			}
			held, e := s.Current(ctx)
			if e != nil || held == nil || held.Key != l.Key || held.Phase != Quarantined {
				t.Fatal("cleanup released physical lease")
			}
			if _, e = s.Reserve(ctx, f.owner, 4, "replay", "replay"); e != ErrReplay {
				t.Fatal("revoked replay allowed")
			}
		})
	}
}
func TestDurableGatewayPolicyPoisonAndPinsSurviveReopen(t *testing.T) {
	f := newGatewayFixture(t)
	ctx := context.Background()
	entry := Allowed{Name: f.id.FullName, ID: f.id.RepoID}
	bad := RepoPolicy{Repos: []Allowed{entry, {Name: strings.ToUpper(entry.Name), ID: 0}}}
	if f.gateway.ReplacePolicy(ctx, bad) != ErrQuarantined {
		t.Fatal("duplicate entry accepted")
	}
	_, g := f.reopen()
	if f.send(g, f.body, "workflow_job", "denied", noForward(t)) != 200 {
		t.Fatal("poison not retained")
	}
	if e := g.ReplacePolicy(ctx, RepoPolicy{Repos: []Allowed{entry}}); e != nil {
		t.Fatal(e)
	}
	if f.send(g, f.body, "workflow_job", "allowed", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })) != 200 {
		t.Fatal("valid policy failed")
	}
	cfg := f.cfg
	cfg.Image = "other@sha256:" + strings.Repeat("d", 64)
	if _, e := NewDurableGateway(ctx, f.store, f.owner, cfg, f.authority, fixtureTiming, func() time.Time { return f.now }); e != ErrStore {
		t.Fatal("config pin changed")
	}
}
func TestDurableGatewayRejectsSignedPolicyAndAuthorityNegatives(t *testing.T) {
	for _, mode := range []string{"public", "wrong-labels", "unapproved", "stale", "authority-error", "selection", "identity", "duplicate-json"} {
		t.Run(mode, func(t *testing.T) {
			f := newGatewayFixture(t)
			body := bytes.Clone(f.body)
			switch mode {
			case "public":
				body = bytes.Replace(body, []byte(`"private":true`), []byte(`"private":false`), 1)
			case "wrong-labels":
				body = bytes.Replace(body, []byte(`"trusted"`), []byte(`"other"`), 1)
			case "unapproved":
				_ = f.gateway.ReplacePolicy(context.Background(), RepoPolicy{})
			case "stale":
				f.authority.snapshot.ObservedAt = f.now.Add(-time.Hour)
			case "authority-error":
				f.authority.fail()
			case "selection":
				f.authority.snapshot.Selected = false
			case "identity":
				f.authority.snapshot.RepoID++
			case "duplicate-json":
				body = append(bytes.TrimSuffix(body, []byte("}")), []byte(`,"action":"queued"}`)...)
			}
			code := f.send(f.gateway, body, "workflow_job", "denied", noForward(t))
			if code != 200 && code != 400 && code != 503 {
				t.Fatal(code)
			}
			if _, e := f.store.Receipt(context.Background(), 4); e != ErrReplay {
				t.Fatal("negative created receipt")
			}
		})
	}
}
func TestDurableGatewaySupervisorCommandIntegration(t *testing.T) {
	f := newGatewayFixture(t)
	ctx := context.Background()
	remote, _, _, _, _ := transportFixture(t)
	mints := 0
	sup, e := NewSupervisor(f.store, f.gateway, issuerFunc(func(context.Context, Receipt) (Secret, error) {
		mints++
		return Secret{[]byte(tokenCanary), f.now.Add(time.Hour)}, nil
	}), remote, func() time.Time { return f.now }, 5*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	adapter, e := NewCommandAdapter(sup, f.cfg.Namespace)
	if e != nil {
		t.Fatal(e)
	}
	command := proof.LaunchRequest{RepoURL: "https://github.com/" + f.id.FullName, RunnerName: "fixture-4-1234abcd", ContainerName: "fixture-4-1234abcd", Labels: strings.Join(RunnerLabels(), ","), Image: f.cfg.Image}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if e := adapter.Launch(r.Context(), f.owner, command, "integrated", "integrated"); e != nil {
			t.Fatal(e)
		}
		w.WriteHeader(202)
	})
	if code := f.send(f.gateway, f.body, "workflow_job", "integrated", next); code != 202 || mints != 1 {
		t.Fatal("integrated launch failed")
	}
	if e = sup.Drain(ctx, f.owner); e != nil {
		t.Fatal(e)
	}
	_, g := f.reopen()
	if f.send(g, f.body, "workflow_job", "new-delivery", noForward(t)) != 200 {
		t.Fatal("spent replay response")
	}
	if adapter.Launch(ctx, f.owner, command, "replay", "replay") == nil || mints != 1 {
		t.Fatal("command replay minted")
	}
}
func TestDurableGatewayConcurrentDuplicate(t *testing.T) {
	f := newGatewayFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan int, 1)
	go func() {
		done <- f.send(f.gateway, f.body, "workflow_job", "concurrent", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { close(entered); <-release; w.WriteHeader(200) }))
	}()
	<-entered
	_, other := f.reopen()
	if f.send(other, f.body, "workflow_job", "concurrent", noForward(t)) != 503 {
		t.Fatal("concurrent duplicate not held")
	}
	close(release)
	if <-done != 200 {
		t.Fatal("original forwarding failed")
	}
}
func TestDurableGatewayInvalidSignatureAndHeaders(t *testing.T) {
	f := newGatewayFixture(t)
	for _, mode := range []string{"signature", "duplicate-signature", "route", "query", "encoding", "delivery"} {
		t.Run(mode, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/github/webhook", bytes.NewReader(f.body))
			r.Header.Set("X-Hub-Signature-256", proof.Sign(f.cfg.WebhookSecret, f.body))
			r.Header.Set("X-GitHub-Event", "workflow_job")
			r.Header.Set("X-GitHub-Delivery", "x")
			switch mode {
			case "signature":
				r.Header.Set("X-Hub-Signature-256", "bad")
			case "duplicate-signature":
				r.Header.Add("X-Hub-Signature-256", "bad")
			case "route":
				r.URL.Path = "/other"
			case "query":
				r.URL.RawQuery = "x=1"
			case "encoding":
				r.Header.Set("Content-Encoding", "gzip")
			case "delivery":
				r.Header.Del("X-GitHub-Delivery")
			}
			w := httptest.NewRecorder()
			f.gateway.Handler(noForward(t)).ServeHTTP(w, r)
			if w.Code < 400 {
				t.Fatal("invalid ingress accepted")
			}
		})
	}
}
func TestDurableGatewaySchemaRejectsCorruptExtension(t *testing.T) {
	f := newGatewayFixture(t)
	raw, _ := json.Marshal(state{Version: 2, Assignments: map[int64]assignment{}, Receipts: map[int64]record{}, Gateway: &gatewayState{ConfigDigest: "invalid"}})
	if _, e := f.store.db.Exec("UPDATE journal SET state=?", raw); e != nil {
		t.Fatal(e)
	}
	if _, e := Open(context.Background(), f.path, storeID); e != ErrStore {
		t.Fatal("invalid gateway extension accepted")
	}
}

func gatewayCrashProcess(t *testing.T, s *Store, o Owner) {
	t.Helper()
	// Construct the same pinned fixture configuration, but use the parent's store.
	f := newGatewayFixture(t)
	g, err := NewDurableGateway(context.Background(), s, o, f.cfg, f.authority, fixtureTiming, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	f.send(g, f.body, "workflow_job", "killed", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		fmt.Println("ready")
		for {
			time.Sleep(time.Second)
		}
	}))
}
func TestDurableGatewayKilledForwardingKeepsPendingAndPolicy(t *testing.T) {
	f := newGatewayFixture(t)
	cmd, _, _ := helper(t, "gateway-pending", f.path)
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("child not killed")
	}
	s, g := f.reopen()
	r, err := s.Receipt(context.Background(), 4)
	if err != nil || r.PolicyRevision != 1 {
		t.Fatal("admission/policy lost")
	}
	if f.send(g, f.body, "workflow_job", "killed", noForward(t)) != 503 ||
		f.send(g, f.body, "workflow_job", "new-after-kill", noForward(t)) != 503 {
		t.Fatal("killed forwarding replayed")
	}
}

func TestDurableGatewayTakeoverFencesOldCompletion(t *testing.T) {
	f := newGatewayFixture(t)
	ctx := context.Background()
	o, err := f.store.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Both an old owner's admission and late forwarding acknowledgement are fenced.
	if f.send(f.gateway, f.body, "workflow_job", "old", noForward(t)) != 503 {
		t.Fatal("old admission not fenced")
	}
	if f.gateway.finish(ctx, "old", strings.Repeat("a", 64), true) != ErrFenced {
		t.Fatal("old ack not fenced")
	}
	g, err := NewDurableGateway(ctx, f.store, o, f.cfg, f.authority, fixtureTiming, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	if f.send(g, f.body, "workflow_job", "new", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })) != 200 {
		t.Fatal("successor lost policy")
	}
}

func TestDurableGatewayPolicyChangeDuringObservation(t *testing.T) {
	f := newGatewayFixture(t)
	ctx := context.Background()
	f.authority.onObserve = sync.OnceFunc(func() {
		if err := f.gateway.ReplacePolicy(ctx, RepoPolicy{}); err != nil {
			t.Fatal(err)
		}
	})
	if f.send(f.gateway, f.body, "workflow_job", "removed-during-observe", noForward(t)) != 200 {
		t.Fatal("unexpected response")
	}
	if _, err := f.store.Receipt(ctx, 4); err != ErrReplay {
		t.Fatal("stale observation created receipt")
	}
}

// A removal that commits between an admission's observation and its commit
// stops that admission; a fresh later delivery is admitted again.
func TestDurableGatewayRemovalDuringObservationStopsAdmission(t *testing.T) {
	for _, event := range []struct{ kind, body string }{
		{"installation_repositories", `{"action":"removed","installation":{"id":30,"account":{"login":"haichi-co","id":10}},"repositories_removed":[{"id":20}]}`},
		{"installation", `{"action":"suspend","installation":{"id":30,"account":{"login":"haichi-co","id":10}}}`},
		{"installation", `{"action":"deleted","installation":{"id":30,"account":{"login":"haichi-co","id":10}}}`},
	} {
		t.Run(event.kind+event.body[:20], func(t *testing.T) {
			f := newGatewayFixture(t)
			ctx := context.Background()
			f.authority.onObserve = sync.OnceFunc(func() {
				if f.send(f.gateway, []byte(event.body), event.kind, "removal", noForward(t)) != 200 {
					t.Error("removal not processed")
				}
			})
			if f.send(f.gateway, f.body, "workflow_job", "racing", noForward(t)) != 200 {
				t.Fatal("unexpected response")
			}
			if _, err := f.store.Receipt(ctx, 4); err != ErrReplay {
				t.Fatal("admission committed after a removal")
			}
			// Positive control: GitHub still reaches it, so a fresh delivery is admitted.
			if f.send(f.gateway, f.body, "workflow_job", "fresh", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })) != 200 {
				t.Fatal("fresh delivery refused")
			}
			if _, err := f.store.Receipt(ctx, 4); err != nil {
				t.Fatal("fresh delivery created no receipt", err)
			}
		})
	}
}

// A removal of an unlisted installation leaves an outstanding receipt valid.
func TestUnlistedRemovalKeepsUnrelatedReceipt(t *testing.T) {
	f := newGatewayFixture(t)
	ctx := context.Background()
	if f.send(f.gateway, f.body, "workflow_job", "queued", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })) != 200 {
		t.Fatal("positive control failed")
	}
	r, err := f.store.Receipt(ctx, 4)
	if err != nil || f.gateway.Check(ctx, r) != nil {
		t.Fatal(err)
	}
	for i, body := range []string{`{"action":"deleted","installation":{"id":99}}`, `{"action":"removed","installation":{"id":99},"repositories_removed":[{"id":77}]}`} {
		kind := []string{"installation", "installation_repositories"}[i]
		f.send(f.gateway, []byte(body), kind, "outsider"+kind, noForward(t))
		if f.gateway.Check(ctx, r) != nil {
			t.Fatal("unlisted removal invalidated an unrelated receipt", kind)
		}
	}
}

func TestEquivalentPolicyKeepsRevision(t *testing.T) {
	f := newGatewayFixture(t)
	ctx := context.Background()
	two := RepoPolicy{Orgs: []Allowed{{Name: "a-org", ID: 0}, {Name: "b-org", ID: 5}}, Repos: []Allowed{{Name: f.id.FullName, ID: f.id.RepoID}, {Name: "haichi-co/z", ID: 0}}}
	if err := f.gateway.ReplacePolicy(ctx, two); err != nil {
		t.Fatal(err)
	}
	if f.send(f.gateway, f.body, "workflow_job", "queued", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })) != 200 {
		t.Fatal("positive control failed")
	}
	r, err := f.store.Receipt(ctx, 4)
	if err != nil {
		t.Fatal(err)
	}
	same := RepoPolicy{Orgs: []Allowed{{Name: "B-ORG", ID: 5}, {Name: "a-org", ID: 0}}, Repos: []Allowed{{Name: "haichi-co/z", ID: 0}, {Name: strings.ToUpper(f.id.FullName), ID: f.id.RepoID}}}
	if err = f.gateway.ReplacePolicy(ctx, same); err != nil || f.gateway.Check(ctx, r) != nil {
		t.Fatal("reordered or re-cased policy invalidated the receipt", err)
	}
	other := RepoPolicy{Repos: []Allowed{{Name: f.id.FullName, ID: f.id.RepoID}, {Name: "haichi-co/b", ID: 0}}}
	if err = f.gateway.ReplacePolicy(ctx, other); err != nil || f.gateway.Check(ctx, r) == nil {
		t.Fatal("changed policy kept the receipt", err)
	}
}

func TestDurableGatewayInvalidAndNarrowedPolicyAreDurable(t *testing.T) {
	for _, mode := range []string{"duplicate-entry", "entry-removed", "id-mismatch"} {
		t.Run(mode, func(t *testing.T) {
			f := newGatewayFixture(t)
			ctx := context.Background()
			if f.send(f.gateway, f.body, "workflow_job", "queued", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })) != 200 {
				t.Fatal("positive control failed")
			}
			entry := Allowed{Name: f.id.FullName, ID: f.id.RepoID}
			p := RepoPolicy{Repos: []Allowed{entry, entry}}
			want := ErrQuarantined
			switch mode {
			case "entry-removed":
				p, want = RepoPolicy{Orgs: []Allowed{{Name: "other-org", ID: 0}}}, nil
			case "id-mismatch":
				p, want = RepoPolicy{Orgs: []Allowed{{Name: "haichi-co", ID: f.id.OrgID + 1}}}, nil
			}
			if f.gateway.ReplacePolicy(ctx, p) != want {
				t.Fatal("policy result")
			}
			s, g := f.reopen()
			r, err := s.Receipt(ctx, 4)
			if err != nil {
				t.Fatal(err)
			}
			if g.Check(ctx, r) == nil {
				t.Fatal("admission authorized after policy change")
			}
			if f.send(g, f.body, "workflow_job", "replay", noForward(t)) != 200 {
				t.Fatal("denial response")
			}
		})
	}
}

func TestDurableGatewayMixedRemovalCannotGrant(t *testing.T) {
	f := newGatewayFixture(t)
	ctx := context.Background()
	f.send(f.gateway, f.body, "workflow_job", "queued", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	body := []byte(`{"action":"added","installation":{"id":30},"repositories_removed":[{"id":20}],"repositories_added":[{"id":99,"full_name":"fixture-org/unlisted"}]}`)
	if f.send(f.gateway, body, "installation_repositories", "mixed", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })) != 200 {
		t.Fatal("mixed cleanup lost")
	}
	r, err := f.store.Receipt(ctx, 4)
	if err != nil {
		t.Fatal(err)
	}
	if f.gateway.Check(ctx, r) == nil {
		t.Fatal("mixed removal left admission valid")
	}
}

func TestDurableGatewayRecoveredAssemblyUsesSuccessorEpoch(t *testing.T) {
	f := newGatewayFixture(t)
	ctx := context.Background()
	agent, _, _, _, _ := transportFixture(t)
	mints := 0
	issuer := issuerFunc(func(context.Context, Receipt) (Secret, error) {
		mints++
		return Secret{[]byte(tokenCanary), f.now.Add(time.Hour)}, nil
	})
	gate, sup, owner, err := RecoverGateway(ctx, f.store, f.cfg, f.authority, fixtureTiming, issuer, agent, func() time.Time { return f.now }, 5*time.Second)
	if err != nil || owner.Epoch != f.owner.Epoch+1 {
		t.Fatalf("recovery assembly: %v", err)
	}
	if f.send(f.gateway, f.body, "workflow_job", "stale-owner", noForward(t)) != 503 {
		t.Fatal("old owner authorized")
	}
	command, err := NewCommandAdapter(sup, f.cfg.Namespace)
	if err != nil {
		t.Fatal(err)
	}
	q := proof.LaunchRequest{RepoURL: "https://github.com/" + f.id.FullName, RunnerName: "fixture-4-1234abcd", ContainerName: "fixture-4-1234abcd", Labels: strings.Join(RunnerLabels(), ","), Image: f.cfg.Image}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := command.Launch(r.Context(), owner, q, "recovered-lease", "recovered-request"); err != nil {
			t.Fatal(err)
		}
		w.WriteHeader(202)
	})
	if f.send(gate, f.body, "workflow_job", "successor", next) != 202 || mints != 1 {
		t.Fatal("restored policy not usable by successor")
	}
}

func TestDurableGatewayRecoveryFailureExposesNoAdmission(t *testing.T) {
	f := newGatewayFixture(t)
	ctx := context.Background()
	agent, backend, _, _, _ := transportFixture(t)
	backend.err = ErrQuarantined
	issuer := issuerFunc(func(context.Context, Receipt) (Secret, error) {
		t.Fatal("recovery minted token")
		return Secret{}, ErrQuarantined
	})
	gate, sup, _, err := RecoverGateway(ctx, f.store, f.cfg, f.authority, fixtureTiming, issuer, agent, func() time.Time { return f.now }, 5*time.Second)
	if err == nil || gate != nil || sup != nil {
		t.Fatal("failed recovery exposed admission")
	}
	if f.send(f.gateway, f.body, "workflow_job", "old-after-failure", noForward(t)) != 503 {
		t.Fatal("old admission survived takeover failure")
	}
}
