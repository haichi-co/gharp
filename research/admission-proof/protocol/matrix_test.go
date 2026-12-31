package protocol

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func (f *v2Fixture) healthy(l *Lease, id, forwards int64) {
	f.t.Helper()
	held, err := f.store.Current(context.Background())
	r, a := f.read()
	if err != nil || held == nil || held.Phase != Running || held.Key != l.Key || r.Receipt != l.Receipt || r.Drain != "" || a.JobID != id || id != 0 && (a.Key != l.Key || a.Phase != "in_progress") {
		f.t.Fatal("healthy lease changed", err, r.Drain)
	}
	f.effects(forwards, 1, 1, 0)
}

func TestV2ForeignAndConflicting(t *testing.T) {
	for _, mode := range []string{"org", "repo", "installation", "app", "unrelated", "name", "second", "runner", "run", "attempt", "identity"} {
		t.Run(mode, func(t *testing.T) {
			f := newV2Fixture(t)
			l, _ := f.launch()
			f.bind(l, 4)
			_, before := f.read()
			scope := f.id
			switch mode {
			case "org":
				scope.OrgID++
			case "repo":
				scope.RepoID++
			case "installation":
				scope.InstallationID++
			case "unrelated":
				f.status(f.event(5, otherRunner, "completed", "other"), 200)
				f.healthy(l, 4, 1)
				return
			case "second":
				f.status(f.event(5, assignedRunner, "completed", "second"), 200)
			case "runner":
				f.status(f.event(4, otherRunner, "in_progress", "changed"), 200)
			default:
				v := f.job(4, assignedRunner, "in_progress")
				switch mode {
				case "app":
					v.AppID++
				case "name":
					v.RunnerName = "other"
				case "run":
					v.RunID++
				case "attempt":
					v.RunAttempt++
				case "identity":
					v.Identity.RepoID++
				}
				f.a.jobs[4] = v
				f.status(f.event(4, assignedRunner, "in_progress", "contradiction"), 200)
			}
			if scope != f.id {
				f.status(f.eventScope(scope, 5, assignedRunner, "completed", "foreign"), 200)
			}
			_, after := f.read()
			if before != after {
				t.Fatal("contradiction replaced assignment")
			}
			// The same runner ID under another identity is another runner.
			if scope != f.id {
				f.healthy(l, 4, 1)
				return
			}
			f.drain(l, "conflict", 1, 1, 1)
		})
	}
}

func TestV2MatrixReplay(t *testing.T) {
	f := newV2Fixture(t)
	l, _ := f.launch()
	f.bind(l, 5)
	f.job(6, assignedRunner, "in_progress")
	f.status(f.event(6, assignedRunner, "in_progress", "same-run"), 200)
	f.drain(l, "conflict", 1, 1, 1)
	f.job(5, 0, "queued")
	f.status(f.event(5, 0, "queued", "retry"), 200)
	f.status(f.event(5, assignedRunner, "in_progress", "late"), 200)
	if _, err := f.store.Reserve(context.Background(), f.owner, 5, "new", "new"); err != ErrReplay {
		t.Fatal(err)
	}
	_, a := f.read()
	if a.JobID != 5 || a.Key != l.Key {
		t.Fatal("replaced retired binding")
	}
	f.effects(1, 1, 1, 2)
}

func TestV2DuplicateReordered(t *testing.T) {
	f := newV2Fixture(t)
	l, _ := f.launch()
	f.bind(l, 4)
	f.status(f.event(4, assignedRunner, "completed", "end"), 202)
	f.status(f.event(4, assignedRunner, "completed", "end"), 200)
	f.status(f.event(4, assignedRunner, "completed", "alias"), 200)
	f.status(f.event(4, assignedRunner, "in_progress", "alias"), 409)
	f.status(f.event(4, assignedRunner, "in_progress", "late"), 200)
	f.status(f.event(4, 0, "queued", "late-queue"), 200)
	f.drain(l, "completed", 2, 1, 1)
	r, a := f.read()
	if r.Lifecycle != "completed" || a.Phase != "completed" {
		t.Fatal("terminal downgrade")
	}
}

func TestV2ParallelDemand(t *testing.T) {
	f := newV2Fixture(t)
	f.job(5, 0, "queued")
	statuses := make(chan int, 2)
	for _, id := range []int64{4, 5} {
		go func() { statuses <- f.event(id, 0, "queued", fmt.Sprint(id)) }()
	}
	f.status(<-statuses, 202)
	f.status(<-statuses, 202)
	results := make(chan error, 2)
	ctx := context.Background()
	for _, id := range []int64{4, 5} {
		go func() { results <- f.command.Launch(ctx, f.owner, f.request(id), fmt.Sprint(id), fmt.Sprint(id)) }()
	}
	a, b := <-results, <-results
	if a != nil {
		a, b = b, a
	}
	if a != nil || b != ErrBusy {
		t.Fatal(a, b)
	}
	l, err := f.store.Current(ctx)
	if err != nil || l == nil {
		t.Fatal(err)
	}
	other := 9 - l.Receipt.JobID
	v := f.job(other, assignedRunner, "in_progress")
	v.RunnerName = l.Manifest.Request.RunnerName
	f.a.jobs[other] = v
	f.status(f.event(other, assignedRunner, "in_progress", "alternate"), 202)
	if err = f.store.change(ctx, &f.owner, func(st *state) error {
		if st.Receipts[other].ConsumedBy != l.Receipt.JobID || st.Assignments[other].Key != l.Key || st.Held.Phase != Running {
			return ErrStore
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.read()
	f.effects(3, 1, 1, 0)
}

func TestV2UnrelatedCompletion(t *testing.T) {
	f := newV2Fixture(t)
	l, _ := f.launch()
	f.bind(l, 4)
	f.status(f.event(5, otherRunner, "completed", "unknown"), 200)
	f.job(6, 0, "queued")
	f.status(f.event(6, 0, "queued", "known"), 202)
	f.status(f.event(6, otherRunner, "completed", "other"), 202)
	if err := f.store.change(context.Background(), &f.owner, func(st *state) error {
		if st.Receipts[6].Lifecycle != "completed" || st.Receipts[5].State != "" {
			return ErrStore
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.healthy(l, 4, 3)
}

func TestV2LogicalProjection(t *testing.T) {
	f := newV2Fixture(t)
	l, _ := f.launch()
	f.bind(l, 5)
	f.status(f.event(4, otherRunner, "completed", "logical"), 202)
	ctx := context.Background()
	a, err := NewReconcilerAdapter(f.supervisor, f.owner, f.cfg.Namespace)
	if err != nil {
		t.Fatal(err)
	}
	name := l.Manifest.Request.RunnerName
	list, err := a.List(ctx, f.cfg.Namespace)
	if err != nil || len(list) != 1 || list[0].Name != name {
		t.Fatal("lost claim", err)
	}
	if ok, err := a.Inspect(ctx, name); !ok || err != nil {
		t.Fatal(err)
	}
	if _, err = a.List(ctx, "wrong-"); err == nil || a.Remove(ctx, name) == nil || a.Remove(ctx, name+"x") == nil {
		t.Fatal("unapproved removal")
	}
	f.healthy(l, 5, 2)
	f.status(f.event(5, assignedRunner, "completed", "actual"), 200)
	waitV2(t, func() bool { return f.backend.cleanups.Load() == 1 })
	f.settled.Store(true)
	if a.Remove(ctx, name) != nil || a.Remove(ctx, name) != nil {
		t.Fatal("exact removal failed")
	}
	if ok, err := a.Inspect(ctx, name); ok || err != nil {
		t.Fatal("retained claim", err)
	}
	f.effects(2, 1, 1, 2)
}

func TestV2SecretAndScopeManifest(t *testing.T) {
	for _, mode := range []string{"url", "image", "labels", "identity", "bootstrap"} {
		t.Run(mode, func(t *testing.T) {
			f := newV2Fixture(t)
			f.status(f.event(4, 0, "queued", "queue"), 202)
			q := f.request(4)
			switch mode {
			case "url":
				q.RepoURL += "-other"
			case "image":
				q.Image = "floating:latest"
			case "labels":
				q.Labels = "self-hosted"
			case "identity":
				f.a.scope.Identity.OrgID++
			case "bootstrap":
				f.backend.configure = func(_ context.Context, l Lease, r io.Reader) (BootstrapProof, error) {
					if _, err := io.Copy(io.Discard, r); err != nil {
						return BootstrapProof{}, err
					}
					l.Key.RequestID = "other"
					return BootstrapProof{l.Key, assignedRunner, true, true, true, true}, nil
				}
			}
			ctx := context.Background()
			err := f.command.Launch(ctx, f.owner, q, "lease", "request")
			if err == nil || strings.Contains(err.Error(), tokenCanary) {
				t.Fatal("unsafe manifest or diagnostic")
			}
			l, err := f.store.Current(ctx)
			if err != nil {
				t.Fatal(err)
			}
			f.read()
			if mode == "bootstrap" {
				if l == nil {
					t.Fatal("missing lease")
				}
				f.drain(l, "effect", 1, 1, 0)
			} else {
				if l != nil {
					t.Fatal("unexpected reservation")
				}
				f.effects(1, 0, 0, 0)
			}
		})
	}
}

func TestV2RevocationAfterReady(t *testing.T) {
	for _, mode := range []string{"mismatch", "unavailable", "policy", "takeover"} {
		t.Run(mode, func(t *testing.T) {
			f := newV2Fixture(t)
			l, _ := f.launch()
			f.job(5, assignedRunner, "in_progress")
			ctx := context.Background()
			reason := "scope"
			switch mode {
			case "mismatch":
				f.a.scope.Identity.RepoID++
			case "unavailable":
				f.a.scopeErr = errors.New(tokenCanary)
				reason = ""
			case "policy":
				f.a.beforeJob = func() {
					if err := f.gateway.ReplacePolicy(ctx, RepoPolicy{}); err != nil {
						t.Fatal(err)
					}
				}
			case "takeover":
				f.a.beforeJob = func() {
					var err error
					f.owner, err = f.supervisor.Recover(ctx)
					if err != ErrQuarantined {
						t.Fatal(err)
					}
				}
				reason = "recovery"
			}
			if err := f.supervisor.Reconcile(ctx, f.owner, l.Key, 5); err == nil {
				t.Fatal("stale observation accepted")
			}
			if _, a := f.read(); a.JobID != 0 {
				t.Fatal("bound after revocation")
			}
			if reason == "" {
				f.keeps(l)
				return
			}
			f.drain(l, reason, 1, 1, 1)
		})
	}
}

func TestV2QueueRacesBinding(t *testing.T) {
	f := newV2Fixture(t)
	l, _ := f.launch()
	f.job(5, 0, "queued")
	f.a.beforeJob = func() {
		f.a.beforeJob = nil
		f.bind(l, 5)
	}
	f.status(f.event(5, 0, "queued", "racing"), 200)
	if _, err := f.store.Receipt(context.Background(), 5); err != ErrReplay {
		t.Fatal("mintable stale row", err)
	}
	f.healthy(l, 5, 1)
}

func TestV2TrustDrift(t *testing.T) {
	for mode, drift := range map[string]func(*ScopeSnapshot){
		"public":       func(v *ScopeSnapshot) { v.Visibility = "public" },
		"internal":     func(v *ScopeSnapshot) { v.Visibility = "internal" },
		"user":         func(v *ScopeSnapshot) { v.OwnerType = "User" },
		"removed":      func(v *ScopeSnapshot) { v.Selected = false },
		"suspended":    func(v *ScopeSnapshot) { v.Suspended = true },
		"account":      func(v *ScopeSnapshot) { v.AccountID++ },
		"app":          func(v *ScopeSnapshot) { v.AppID++ },
		"org":          func(v *ScopeSnapshot) { v.Identity.OrgID++ },
		"repo":         func(v *ScopeSnapshot) { v.Identity.RepoID++ },
		"rename":       func(v *ScopeSnapshot) { v.Identity.FullName += "-other" },
		"installation": func(v *ScopeSnapshot) { v.Identity.InstallationID++ },
	} {
		for _, phase := range []Phase{"none", Reserved, Minting, TokenReady, Bootstrapping, Registered, Running} {
			t.Run(mode+"/"+string(phase), func(t *testing.T) {
				f := newV2Fixture(t)
				ctx := context.Background()
				var l *Lease
				var launched int64
				if phase == Running {
					l, _ = f.launch()
					f.bind(l, 5)
					launched = 1
				} else if phase != "none" {
					held, _ := f.prestart(phase)
					l = &held
				}
				f.a.mu.Lock()
				drift(&f.a.scope)
				f.a.mu.Unlock()
				switch phase {
				case "none":
					f.status(f.event(4, 0, "queued", "deny"), 200)
					if _, err := f.store.Receipt(ctx, 4); err != ErrReplay {
						t.Fatal("admitted drift")
					}
					f.read()
					f.effects(0, 0, 0, 0)
					return
				case Running:
					if err := f.supervisor.Reconcile(ctx, f.owner, l.Key, 0); err == nil {
						t.Fatal("scope still trusted")
					}
				default:
					if f.gateway.CheckDemand(ctx, l.Receipt) == nil {
						t.Fatal("prestart grant")
					}
				}
				f.drain(l, "scope", 1, launched, launched)
			})
		}
	}
}

func TestV2AmbiguousAuthority(t *testing.T) {
	for _, mode := range []string{"stale", "future", "missing", "403", "404", "429", "5xx", "aged-at-commit", "reversed"} {
		for _, stage := range []string{"prestart", "scope", "actual"} {
			t.Run(mode+"/"+stage, func(t *testing.T) {
				f := newV2Fixture(t)
				ctx := context.Background()
				var l *Lease
				if stage == "prestart" {
					f.status(f.event(4, 0, "queued", "queue"), 202)
				} else {
					l, _ = f.launch()
					f.bind(l, 5)
				}
				if mode == "reversed" {
					f.advance(-time.Second)
				}
				f.a.mu.Lock()
				v := f.a.jobs[5]
				at, failure := &f.a.scope.ObservedAt, &f.a.scopeErr
				if stage == "actual" {
					at, failure = &v.ObservedAt, &f.a.jobErr
				}
				switch mode {
				case "stale":
					*at = f.now().Add(-30 * time.Second)
				case "future":
					*at = f.now().Add(time.Second)
				case "missing":
					*at = time.Time{}
				case "aged-at-commit":
					f.a.beforeJob = func() { f.advance(30 * time.Second) }
				case "reversed":
				default:
					*failure = errors.New(mode)
				}
				f.a.jobs[5] = v
				f.a.mu.Unlock()
				if stage == "prestart" {
					if f.command.Launch(ctx, f.owner, f.request(4), "lease", "request") == nil {
						t.Fatal("ambiguous admission")
					}
					f.read()
					f.effects(1, 0, 0, 0)
					return
				}
				if f.supervisor.Reconcile(ctx, f.owner, l.Key, 0) == nil {
					t.Fatal("ambiguous refresh")
				}
				if mode == "reversed" {
					f.drain(l, "authority", 1, 1, 1)
					return
				}
				// A read that proves nothing leaves the running lease alone.
				f.keeps(l)
			})
		}
	}
}

func TestV2CapacityCompatibility(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"v1", "v2-as-v1", "corrupt", "unknown", "duplicate", "oversize", "orphan"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.db")
			version, read := 2, 2
			if mode == "v1" {
				version = 1
			}
			if mode == "v2-as-v1" {
				read = 1
			}
			s, err := provisionStore(ctx, path, storeID, version)
			if err != nil {
				t.Fatal(err)
			}
			var raw []byte
			if err = s.db.QueryRow("SELECT state FROM journal").Scan(&raw); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "corrupt":
				raw = []byte("{")
			case "unknown":
				raw = append([]byte(`{"extra":0,`), raw[1:]...)
			case "duplicate":
				raw = append([]byte(`{"Version":2,`), raw[1:]...)
			case "oversize":
				raw = append(raw, strings.Repeat(" ", 8<<20)...)
			case "orphan":
				raw = []byte(strings.Replace(string(raw), `"Assignments":{}`, `"Assignments":{"5":{}}`, 1))
			}
			if _, err = s.db.Exec("UPDATE journal SET state=?", raw); err != nil {
				t.Fatal(err)
			}
			s.Close()
			if reopened, err := openStore(ctx, path, storeID, read); err == nil {
				reopened.Close()
				t.Fatal("invalid journal accepted")
			}
			if _, err = Provision(ctx, path, storeID); err == nil {
				t.Fatal("overwrote journal")
			}
		})
	}
	f := newV2Fixture(t)
	l, _ := f.launch()
	v := f.job(5, assignedRunner, "in_progress")
	candidates := make([]JobObservation, 1001)
	candidates[0] = v
	f.scan(candidates...)
	if err := f.supervisor.Reconcile(ctx, f.owner, l.Key, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.store.change(ctx, &f.owner, func(st *state) error {
		for i := range 65000 {
			st.Gateway.Ingress[fmt.Sprintf("%0100d", i)] = fixtureTrust
		}
		return nil
	}); err != ErrStore {
		t.Fatal("oversized commit accepted", err)
	}
	f.healthy(l, 0, 1)
}

func TestV2CleanupCoalesces(t *testing.T) {
	f := newV2Fixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	f.backend.cleanup = func(_ context.Context, o Owner, l Lease) (ExitProof, error) {
		if f.backend.cleanups.Load() == 1 {
			close(entered)
			<-release
			return ExitProof{}, ErrQuarantined
		}
		return certificate(o, l), nil
	}
	l, _ := f.launch()
	ctx := context.Background()
	result := make(chan error, 1)
	go func() { result <- f.supervisor.DrainKey(ctx, f.owner, l.Key) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no cleanup")
	}
	err := f.supervisor.DrainKey(ctx, f.owner, l.Key)
	close(release)
	if err != ErrQuarantined || <-result != ErrQuarantined {
		t.Fatal("overlapping cleanup")
	}
	f.drain(l, "explicit", 1, 1, 1)
}

func TestV2WorkerDeadlines(t *testing.T) {
	for _, mode := range []string{"poll", "assignment", "runtime", "clock"} {
		t.Run(mode, func(t *testing.T) {
			timing := fixtureTiming
			timing.PollInterval = 500 * time.Millisecond
			if mode == "assignment" || mode == "runtime" {
				timing.AssignmentWait = 300 * time.Millisecond
				timing.MaxRuntime = 600 * time.Millisecond
				timing.PollInterval = 2 * time.Second
			}
			f := timedFixture(t, timing)
			l, _ := f.launch()
			reason := "assignment-timeout"
			switch mode {
			case "poll":
				f.scan(f.job(5, assignedRunner, "in_progress"))
				// Duplicate delivery traffic must not postpone independent discovery.
				waitV2(t, func() bool {
					f.status(f.event(4, 0, "queued", "queue-4"), 200)
					_, a := f.read()
					return a.JobID == 5
				})
				f.job(5, assignedRunner, "completed")
				reason = "completed"
			case "runtime":
				f.bind(l, 5)
				reason = "runtime-timeout"
			case "clock":
				f.advance(-time.Second)
				f.gateway.notify()
				reason = "authority"
			}
			f.drain(l, reason, 1, 1, 1)
		})
	}
}

// A failed refresh must neither drain a bound job early nor disable the
// independent runtime deadline or a later definitive loss of scope (#110).
func TestV2OutageKeepsDeadlineAndScopeRevocation(t *testing.T) {
	for _, mode := range []string{"runtime", "policy", "installation"} {
		t.Run(mode, func(t *testing.T) {
			f := newV2Fixture(t)
			l, _ := f.launch()
			f.bind(l, 5)
			ctx := context.Background()
			f.a.mu.Lock()
			f.a.scopeErr, f.a.jobErr = errors.New("fixture 502"), errors.New("fixture 502")
			f.a.mu.Unlock()

			// Several failed reads, including halfway through the maximum
			// runtime, must leave the exact running assignment intact.
			for i := 0; i < 3; i++ {
				if i == 1 {
					f.advance(fixtureTiming.MaxRuntime / 2)
				}
				if err := f.supervisor.Reconcile(ctx, f.owner, l.Key, 0); err != ErrStore {
					t.Fatalf("ambiguous outage read: %v", err)
				}
				f.healthy(l, 5, 1)
			}

			reason := "scope"
			switch mode {
			case "runtime":
				// Keep GitHub failing. Wake the real deadline watcher at
				// the absolute limit, not a successful authority read.
				f.advance(fixtureTiming.MaxRuntime / 2)
				f.gateway.notify()
				reason = "runtime-timeout"
			case "policy":
				if err := f.gateway.ReplacePolicy(ctx, RepoPolicy{}); err != nil {
					t.Fatal(err)
				}
			case "installation":
				// A later clear loss is not another ambiguous outage.
				f.a.mu.Lock()
				f.a.scopeErr = ErrScopeLost
				f.a.mu.Unlock()
				if err := f.supervisor.Reconcile(ctx, f.owner, l.Key, 0); err != ErrQuarantined {
					t.Fatalf("definitive scope loss: %v", err)
				}
			}
			f.drain(l, reason, 1, 1, 1)
		})
	}
}

func TestV2ForwardAlreadyInFlight(t *testing.T) {
	f := newV2Fixture(t)
	l, _ := f.launch()
	f.job(5, 0, "queued")
	body := []byte(strings.Replace(string(f.body), `"id":4`, `"id":5`, 1))
	code := f.send(f.gateway, body, "workflow_job", "in-flight", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.bind(l, 5)
		f.forwards.Add(1)
		w.WriteHeader(202)
	}))
	f.status(code, 202)
	f.job(5, 0, "queued")
	if err := f.command.Launch(context.Background(), f.owner, f.request(5), "other", "other"); err == nil {
		t.Fatal("stale manager row gained authority")
	}
	f.status(f.event(5, 0, "queued", "late"), 200)
	f.healthy(l, 5, 2)
}
