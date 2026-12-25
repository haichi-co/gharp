// Package fixture supplies synthetic authority/runtime doubles. None is a real
// GitHub, Docker, persistent-journal or host-supervisor adapter.
package fixture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	proof "gharp.local/admissionproof"
)

type Authority struct {
	mu           sync.Mutex
	states       map[int64]proof.Snapshot
	repositories map[string]proof.Snapshot
	err          error
	Calls        int
}

func (a *Authority) Observe(ctx context.Context, name string, jobID int64) (proof.Snapshot, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.Calls++
	if ctx.Err() != nil {
		return proof.Snapshot{}, ctx.Err()
	}
	if a.err != nil {
		return proof.Snapshot{}, a.err
	}
	s, ok := a.states[jobID]
	if jobID == 0 {
		s, ok = a.repositories[name]
	}
	if !ok {
		return proof.Snapshot{}, errors.New("fixture 404")
	}
	s.Labels = append([]string(nil), s.Labels...)
	return s, nil
}
func (a *Authority) Set(id int64, s proof.Snapshot) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s.Labels = append([]string(nil), s.Labels...)
	a.states[id] = s
	for name, previous := range a.repositories {
		if previous.RepoID == s.RepoID && name != s.FullName {
			delete(a.repositories, name)
		}
	}
	a.repositories[s.FullName] = s
}
func (a *Authority) Get(id int64) proof.Snapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.states[id]
	s.Labels = append([]string(nil), s.Labels...)
	return s
}
func (a *Authority) Fail(err error) { a.mu.Lock(); defer a.mu.Unlock(); a.err = err }

type Runtime struct {
	mu                                          sync.Mutex
	states                                      map[string]proof.Phase
	starts, stops                               []proof.LaunchRequest
	startErr, inventoryErr, inspectErr, stopErr error
	hideInventory, delayStop                    bool
	onStart                                     func()
	MaxLive                                     int
}

func NewRuntime() *Runtime { return &Runtime{states: map[string]proof.Phase{}} }
func (r *Runtime) Inventory(ctx context.Context) (map[string]proof.Phase, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if r.inventoryErr != nil {
		return nil, r.inventoryErr
	}
	live := map[string]proof.Phase{}
	if !r.hideInventory {
		for id, s := range r.states {
			if s != proof.Exited {
				live[id] = s
			}
		}
	}
	return live, nil
}
func (r *Runtime) Start(ctx context.Context, q proof.LaunchRequest) error {
	r.mu.Lock()
	if ctx.Err() != nil {
		r.mu.Unlock()
		return ctx.Err()
	}
	r.starts = append(r.starts, q)
	r.states[q.ContainerName] = proof.Starting
	n := 0
	for _, s := range r.states {
		if s != proof.Exited {
			n++
		}
	}
	if n > r.MaxLive {
		r.MaxLive = n
	}
	hook, err := r.onStart, r.startErr
	r.mu.Unlock()
	if hook != nil {
		hook()
	}
	return err
}
func (r *Runtime) Inspect(ctx context.Context, id string) (proof.Phase, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() != nil {
		return proof.Unknown, ctx.Err()
	}
	if r.inspectErr != nil {
		return proof.Unknown, r.inspectErr
	}
	s, ok := r.states[id]
	if !ok {
		return proof.Unknown, nil
	}
	return s, nil
}
func (r *Runtime) Stop(ctx context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if r.stopErr != nil {
		return r.stopErr
	}
	r.stops = append(r.stops, proof.LaunchRequest{ContainerName: id})
	if !r.delayStop {
		r.states[id] = proof.Exited
	}
	return nil
}
func (r *Runtime) Set(id string, s proof.Phase) { r.mu.Lock(); defer r.mu.Unlock(); r.states[id] = s }
func (r *Runtime) StartFailure(err error)       { r.mu.Lock(); defer r.mu.Unlock(); r.startErr = err }
func (r *Runtime) InventoryFailure(err error)   { r.mu.Lock(); defer r.mu.Unlock(); r.inventoryErr = err }
func (r *Runtime) InspectFailure(err error)     { r.mu.Lock(); defer r.mu.Unlock(); r.inspectErr = err }
func (r *Runtime) StopFailure(err error)        { r.mu.Lock(); defer r.mu.Unlock(); r.stopErr = err }
func (r *Runtime) HideInventory(hide bool)      { r.mu.Lock(); defer r.mu.Unlock(); r.hideInventory = hide }
func (r *Runtime) DelayStop(delay bool)         { r.mu.Lock(); defer r.mu.Unlock(); r.delayStop = delay }
func (r *Runtime) OnStart(fn func())            { r.mu.Lock(); defer r.mu.Unlock(); r.onStart = fn }
func (r *Runtime) Starts() int                  { r.mu.Lock(); defer r.mu.Unlock(); return len(r.starts) }
func (r *Runtime) Stops() int                   { r.mu.Lock(); defer r.mu.Unlock(); return len(r.stops) }

type Harness struct {
	Controller *proof.Controller
	Journal    *proof.MemoryJournal
	Authority  *Authority
	Runtime    *Runtime
	Config     proof.Config
	Policy     proof.Policy
	Now        time.Time
}

func New(t testing.TB) *Harness {
	t.Helper()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cfg := proof.Config{AppID: 55, Namespace: "fixture-pool-", Image: "fixture.invalid/runner@sha256:" + strings.Repeat("a", 64), PilotLabel: "gharp", Labels: []string{"self-hosted", "Linux", "ubuntu", "gharp", "trusted"}, WebhookSecret: []byte("synthetic-fixture-only-not-a-real-secret"), MaxSnapshotAge: 5 * time.Second}
	id := proof.Identity{OrgID: 10, RepoID: 20, InstallationID: 30, FullName: "fixture-org/repo"}
	a := &Authority{states: map[int64]proof.Snapshot{}, repositories: map[string]proof.Snapshot{}}
	h := &Harness{Journal: proof.NewMemoryJournal(), Authority: a, Runtime: NewRuntime(), Config: cfg, Policy: proof.Policy{Version: 1, ExpiresAt: now.Add(time.Hour), Entries: []proof.Identity{id}}, Now: now}
	h.SetJob(1, id)
	controller, err := proof.New(cfg, a, h.Runtime, h.Journal, func() time.Time { return h.Now })
	if err != nil {
		t.Fatal(err)
	}
	h.Controller = controller
	if err = controller.ReplacePolicy(h.Policy); err != nil {
		t.Fatal(err)
	}
	if err = controller.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	return h
}
func (h *Harness) SetJob(jobID int64, id proof.Identity) {
	s := proof.Snapshot{Identity: id, AppID: h.Config.AppID, AccountID: id.OrgID, OwnerType: "Organization", Visibility: "private", Selection: "selected", JobStatus: "queued", Private: true, Selected: true, JobID: jobID, Labels: append([]string(nil), h.Config.Labels...), ObservedAt: h.Now}
	h.Authority.Set(jobID, s)
	copy := s
	copy.JobID = 0
	h.Authority.Set(0, copy)
}
func (h *Harness) Body(jobID int64, action string) []byte {
	s := h.Authority.Get(jobID)
	return JSON(map[string]any{"action": action, "repository": map[string]any{"id": s.RepoID, "full_name": s.FullName, "private": s.Private, "visibility": s.Visibility, "owner": map[string]any{"id": s.OrgID, "type": s.OwnerType}}, "installation": map[string]any{"id": s.InstallationID}, "workflow_job": map[string]any{"id": jobID, "labels": s.Labels}})
}
func JSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
func (h *Harness) Post(handler http.Handler, kind, delivery string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/github/webhook", bytes.NewReader(body))
	r.Header.Set("X-GitHub-Event", kind)
	r.Header.Set("X-GitHub-Delivery", delivery)
	r.Header.Set("X-Hub-Signature-256", proof.Sign(h.Config.WebhookSecret, body))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}
func (h *Harness) Admit(t testing.TB, jobID int64) {
	t.Helper()
	calls := 0
	w := h.Post(h.Controller.Gateway(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls++; w.WriteHeader(200) })), "workflow_job", "queued-"+strconvID(jobID), h.Body(jobID, "queued"))
	if w.Code != 200 || calls != 1 {
		t.Fatalf("admit status=%d forwards=%d", w.Code, calls)
	}
}
func strconvID(id int64) string { return strconv.FormatInt(id, 10) }

func (h *Harness) Request(jobID int64) proof.LaunchRequest {
	s := h.Authority.Get(jobID)
	name := h.Config.Namespace + strconvID(jobID) + "-abcdef01"
	return proof.LaunchRequest{RepoURL: "https://github.com/" + s.FullName, RunnerName: name, ContainerName: name, Labels: strings.Join(h.Config.Labels, ","), Image: h.Config.Image}
}
