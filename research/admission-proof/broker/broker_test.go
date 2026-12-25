package broker_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	proof "gharp.local/admissionproof"
	"gharp.local/admissionproof/broker"
	"gharp.local/admissionproof/fixture"
	"gharp.local/admissionproof/ghrepo"
	"gharp.local/admissionproof/protocol"
)

var appKey = func() []byte {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}()

const (
	webhookSecret = "synthetic-webhook-secret"
	namespace     = "fixture-pool-"
	image         = "fixture.invalid/runner@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

var labels = []string{"self-hosted", "Linux", "ubuntu", "gharp", "trusted"}

// main (by name and ID) and control (by name) are allowlisted and admissible.
// The others are known to the fake GitHub, so only the allowlist can deny them.
// wrongID and renamed have entries that GitHub's answer contradicts; badOrg is
// in an allowlisted organization whose entry carries the wrong ID.
var (
	mainRepo  = fixture.Repo{InstallationID: 30, OwnerID: 10, ID: 20, FullName: "haichi-co/repo"}
	control   = fixture.Repo{InstallationID: 30, OwnerID: 10, ID: 21, FullName: "haichi-co/control"}
	wrongID   = fixture.Repo{InstallationID: 30, OwnerID: 10, ID: 25, FullName: "haichi-co/wrongid"}
	renamed   = fixture.Repo{InstallationID: 30, OwnerID: 10, ID: 26, FullName: "haichi-co/renamed-new"}
	unlisted  = fixture.Repo{InstallationID: 30, OwnerID: 10, ID: 24, FullName: "haichi-co/unlisted"}
	otherOrg  = fixture.Repo{InstallationID: 88, OwnerID: 99, ID: 98, FullName: "other-org/repo"}
	newInstal = fixture.Repo{InstallationID: 31, OwnerID: 11, ID: 31, FullName: "attention-spa/repo"}
	badOrg    = fixture.Repo{InstallationID: 32, OwnerID: 12, ID: 40, FullName: "wrong-org/repo"}
	// Two repositories of one user account, on the list only where a test adds it.
	personal = fixture.Repo{InstallationID: 40, OwnerID: 50, ID: 60, FullName: "some-user/repo", Personal: true}
	sibling  = fixture.Repo{InstallationID: 40, OwnerID: 50, ID: 61, FullName: "some-user/other", Personal: true}
)

type env struct {
	t          *testing.T
	dir        string
	ca         fixture.CA
	config     broker.Config
	allowlist  ghrepo.Allowlist
	github     *fixture.GitHub
	agent      *fixture.ReconcileBackend
	broker     *broker.Broker
	managerEnv map[string]string

	mu        sync.Mutex
	forwarded []string // Bodies the manager received.
	// overridden counts denying GitHub answers actually served.
	overridden atomic.Int64
	launches   []error
	// grace is the settlement grace and poll the poll interval the broker starts
	// with. The poll is short so no test waits for the production 10 seconds.
	grace, poll time.Duration
	flaky       *flakyAgent
}

// flakyAgent wraps the fixture backend so a test can make cleanup fail.
type flakyAgent struct {
	*fixture.ReconcileBackend
	failCleanup atomic.Bool
	// What the agent says of a held lease's listener: by default it is gone, so
	// a restart drains. unsure makes it unknown.
	running, unsure atomic.Bool
}

func (a *flakyAgent) Running(context.Context, protocol.Owner, protocol.Lease) (bool, error) {
	if a.unsure.Load() {
		return false, errors.New("cannot tell")
	}
	return a.running.Load(), nil
}

func (a *flakyAgent) Cleanup(ctx context.Context, o protocol.Owner, l protocol.Lease) (protocol.ExitProof, error) {
	if a.failCleanup.Load() {
		return protocol.ExitProof{}, errors.New("cleanup failed")
	}
	return a.ReconcileBackend.Cleanup(ctx, o, l)
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, dir: t.TempDir(), ca: fixture.NewCA(t), agent: &fixture.ReconcileBackend{}, grace: 50 * time.Millisecond, poll: 200 * time.Millisecond}
	e.flaky = &flakyAgent{ReconcileBackend: e.agent}
	e.allowlist = ghrepo.Allowlist{AppID: 55,
		Orgs: []ghrepo.Org{{Name: "wrong-org", ID: 98}},
		Repos: []ghrepo.Repo{{FullName: mainRepo.FullName, ID: ghrepo.ID(mainRepo.ID)}, {FullName: control.FullName},
			{FullName: wrongID.FullName, ID: 999}, {FullName: "haichi-co/renamed-old", ID: ghrepo.ID(renamed.ID)}}}
	e.github = fixture.NewGitHub(t, time.Now)
	e.github.Repos = []fixture.Repo{mainRepo, control, wrongID, renamed, unlisted, otherOrg, newInstal, badOrg, personal, sibling}

	agentServer, err := protocol.NewAgentServer(e.peer("agent.test", "supervisor.test"), e.flaky)
	if err != nil {
		t.Fatal(err)
	}
	agentServer.ErrorLog = log.New(io.Discard, "", 0)
	agentListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- agentServer.Serve(tls.NewListener(agentListener, agentServer.TLSConfig)) }()
	t.Cleanup(func() { _ = agentServer.Close(); <-done })

	manager := httptest.NewServer(http.HandlerFunc(e.manage))
	t.Cleanup(manager.Close)

	c := &e.config
	c.Store.Path, c.Store.ID = filepath.Join(e.dir, "broker.db"), "broker-fixture"
	c.Allowlist = filepath.Join(e.dir, "allowlist.json")
	e.writeAllowlist()
	c.AppKeyFile = e.file("app.pem", appKey)
	c.WebhookSecretFile = e.file("webhook", []byte(webhookSecret+"\n"))
	c.Namespace, c.Image, c.Labels = namespace, image, labels
	c.Webhook.Listen, c.Webhook.Manager = freeAddress(t), manager.URL
	c.Command = broker.Endpoint{Listen: freeAddress(t), TLS: e.tls("command", "broker.test", "manager.test")}
	c.Reconciler = broker.Endpoint{Listen: freeAddress(t), TLS: e.tls("reconciler", "broker.test", "manager.test")}
	c.Agent.URL, c.Agent.TLS = "https://"+agentListener.Addr().String(), e.tls("agent", "supervisor.test", "agent.test")
	cert, key, ca := e.ca.Write(t, e.dir, "manager", e.ca.Leaf(t, "manager.test"))
	e.managerEnv = map[string]string{}
	for prefix, address := range map[string]string{"GHARP_COMMAND_": c.Command.Listen, "GHARP_RECONCILE_": c.Reconciler.Listen} {
		for name, value := range map[string]string{"ENDPOINT": "https://" + address, "CERT": cert, "KEY": key, "CA": ca, "SERVER_NAME": "broker.test", "TIMEOUT": "1m"} {
			e.managerEnv[prefix+name] = value
		}
	}
	if err = broker.Provision(context.Background(), e.config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.stop)
	return e
}

func (e *env) peer(name, peer string) protocol.TransportConfig {
	return protocol.TransportConfig{Certificate: e.ca.Leaf(e.t, name), Roots: e.ca.Pool, PeerName: peer, Timeout: time.Minute}
}

func (e *env) tls(prefix, name, peer string) broker.TLS {
	cert, key, ca := e.ca.Write(e.t, e.dir, prefix, e.ca.Leaf(e.t, name))
	return broker.TLS{Cert: cert, Key: key, CA: ca, PeerName: peer}
}

func (e *env) file(name string, data []byte) string {
	e.t.Helper()
	path := filepath.Join(e.dir, name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		e.t.Fatal(err)
	}
	return path
}

func (e *env) writeAllowlist() { e.file("allowlist.json", fixture.JSON(e.allowlist)) }

// freeAddress picks below both systems' ephemeral ranges, so an outgoing
// connection cannot take the port between this probe and the broker's bind.
func freeAddress(t *testing.T) string {
	t.Helper()
	for range 100 {
		address := "127.0.0.1:" + strconv.Itoa(20000+mrand.IntN(10000))
		if _, used := pickedAddresses.LoadOrStore(address, true); used {
			continue
		}
		if l, err := net.Listen("tcp", address); err == nil {
			l.Close()
			return address
		}
	}
	t.Fatal("no free port")
	return ""
}

var pickedAddresses sync.Map

// start goes through the strict file loader, as the command does.
func (e *env) tryStart() error {
	e.t.Helper()
	c, err := broker.LoadConfig(e.file("config.json", fixture.JSON(e.config)))
	if err != nil {
		return err
	}
	b, err := broker.Start(context.Background(), c, broker.Options{GitHub: e.github, SettleGrace: e.grace, PollInterval: e.poll})
	if err == nil {
		e.broker = b
	}
	return err
}

func (e *env) start() {
	e.t.Helper()
	if err := e.tryStart(); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) stop() {
	if e.broker == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.broker.Close(ctx); err != nil {
		e.t.Error(err)
	}
	e.broker = nil
}

func jobName(job int64) string { return namespace + strconv.FormatInt(job, 10) + "-abcdef01" }

// manage is the fake upstream manager: it runs the real launch command for a
// forwarded queued job.
func (e *env) manage(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var event struct {
		Action     string `json:"action"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
		Job struct {
			ID int64 `json:"id"`
		} `json:"workflow_job"`
	}
	if r.URL.Path != "/github/webhook" || json.Unmarshal(body, &event) != nil {
		e.t.Error("unexpected forward", r.URL.Path)
	}
	var launched error
	if event.Action == "queued" {
		name := jobName(event.Job.ID)
		launched = protocol.RunLaunchCommand(r.Context(), []string{"https://github.com/" + event.Repository.FullName, name, name, strings.Join(labels, ","), image},
			func(key string) string { return e.managerEnv[key] })
	}
	e.mu.Lock()
	e.forwarded = append(e.forwarded, string(body))
	if event.Action == "queued" {
		e.launches = append(e.launches, launched)
	}
	e.mu.Unlock()
	w.WriteHeader(http.StatusAccepted)
}

func (e *env) received() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.forwarded)
}

type object = map[string]any

func event(action string, repo fixture.Repo, job object) object {
	return object{"action": action,
		"repository":   object{"id": repo.ID, "full_name": repo.FullName, "private": true, "visibility": "private", "owner": object{"id": repo.OwnerID, "type": repo.OwnerType()}},
		"installation": object{"id": repo.InstallationID},
		"workflow_job": job}
}

func queued(repo fixture.Repo, job int64) []byte {
	return fixture.JSON(event("queued", repo, object{"id": job, "labels": labels}))
}

// send posts one webhook over real HTTP, signed with secret.
func (e *env) send(kind, delivery, secret string, body []byte) int {
	e.t.Helper()
	r, err := http.NewRequest(http.MethodPost, "http://"+e.broker.Webhook.String()+"/github/webhook", strings.NewReader(string(body)))
	if err != nil {
		e.t.Fatal(err)
	}
	r.Header.Set("X-GitHub-Event", kind)
	r.Header.Set("X-GitHub-Delivery", delivery)
	r.Header.Set("X-Hub-Signature-256", proof.Sign([]byte(secret), body))
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: time.Minute}
	response, err := client.Do(r)
	if err != nil {
		e.t.Fatal(err)
	}
	defer response.Body.Close()
	return response.StatusCode
}

func (e *env) held() *protocol.Lease {
	e.t.Helper()
	s, err := protocol.Open(context.Background(), e.config.Store.Path, e.config.Store.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	defer s.Close()
	l, err := s.Current(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	return l
}

func (e *env) assertNothing() {
	e.t.Helper()
	if n := len(e.received()); n != 0 {
		e.t.Error("forwarded", n)
	}
	if n := e.github.Count("/registration-token"); n != 0 {
		e.t.Error("registration tokens requested", n)
	}
	if n := e.agent.Configures.Load(); n != 0 || e.held() != nil {
		e.t.Error("agent or lease used", n)
	}
}

// assertLaunched requires exactly one forward, token and configure for job.
func (e *env) assertLaunched(repo fixture.Repo, job int64, body []byte) {
	e.t.Helper()
	received := e.received()
	e.mu.Lock()
	launches := slices.Clone(e.launches)
	e.mu.Unlock()
	if len(received) != 1 || received[0] != string(body) || len(launches) != 1 || launches[0] != nil {
		e.t.Fatal("forward or launch", len(received), launches)
	}
	if tokens, configures := e.github.Count("/registration-token"), e.agent.Configures.Load(); tokens != 1 || configures != 1 ||
		e.github.Count("/repos/"+repo.FullName+"/actions/runners/registration-token") != 1 {
		e.t.Fatal("tokens", tokens, "configures", configures)
	}
	l := e.held()
	if l == nil || l.Phase != protocol.Running || l.Receipt.JobID != job || l.Receipt.Identity.RepoID != repo.ID || l.RunnerID != 1234 {
		e.t.Fatalf("lease %+v", l)
	}
}

// override changes successful GitHub answers of one route.
func (e *env) override(route string, status int, fields object) {
	e.github.Lock()
	defer e.github.Unlock()
	e.github.Override = func(r string, out map[string]any) (int, map[string]any) {
		if r != route {
			return 0, nil
		}
		e.overridden.Add(1)
		code := status
		if code == 0 {
			code = http.StatusOK
		}
		for k, v := range fields {
			out[k] = v
		}
		return code, out
	}
}

func (e *env) restoreGitHub() {
	e.github.Lock()
	defer e.github.Unlock()
	e.github.Override = nil
}

// bound reads the durable binding of a job to a runner.
func (e *env) bound(job int64) (runner, launch int64) {
	e.t.Helper()
	db, err := sql.Open("sqlite", e.config.Store.Path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		e.t.Fatal(err)
	}
	defer db.Close()
	var raw []byte
	var state struct {
		Assignments map[int64]struct{ RunnerID, LaunchJobID int64 }
	}
	if err = db.QueryRow("SELECT state FROM journal").Scan(&raw); err != nil || json.Unmarshal(raw, &state) != nil {
		e.t.Fatal(err)
	}
	return state.Assignments[job].RunnerID, state.Assignments[job].LaunchJobID
}

func (e *env) reconcile(args ...string) int {
	return protocol.RunReconcilerCommand(context.Background(), args, func(key string) string { return e.managerEnv[key] }, io.Discard, io.Discard)
}

// finishJob reports job 1 running on the launched runner, then completed, and
// waits for the lease to retire.
func (e *env) finishJob() {
	e.t.Helper()
	e.finishJobIn(mainRepo)
}

func (e *env) finishJobIn(repo fixture.Repo) {
	e.t.Helper()
	name := jobName(1)
	answer := fixture.JobAnswer(1, 500, "in_progress", 1234, name)
	answer["run_url"] = strings.Replace(answer["run_url"].(string), mainRepo.FullName, repo.FullName, 1)
	e.github.Lock()
	e.github.Job = answer
	e.github.Runs["in_progress"], e.github.Jobs[500] = []int64{500}, []any{answer}
	e.github.Unlock()
	job := object{"id": 1, "labels": labels, "run_id": 500, "run_attempt": 1, "runner_id": 1234, "runner_name": name}
	e.setRunners(fixture.Runner{ID: 777, Name: "bystander"}, fixture.Runner{ID: 1234, Name: name}, fixture.Runner{ID: 778, Name: name + "x"})
	if code := e.send("workflow_job", "running", webhookSecret, fixture.JSON(event("in_progress", repo, job))); code != http.StatusAccepted {
		e.t.Fatal("in_progress", code)
	}
	if runner, launch := e.bound(1); runner != 1234 || launch != 1 {
		e.t.Fatal("not bound", runner, launch)
	}
	inspect := []string{"inspect", "--type=container", "--format={{.Id}}", name}
	if code := e.reconcile(inspect...); code != 0 {
		e.t.Fatal("held claim not present", code)
	}
	job["conclusion"] = "success"
	if code := e.send("workflow_job", "completed", webhookSecret, fixture.JSON(event("completed", repo, job))); code != http.StatusAccepted {
		e.t.Fatal("completed", code)
	}
	e.waitRetired()
	if code := e.reconcile(inspect...); code != 1 {
		e.t.Fatal("retired claim not gone", code)
	}
}

func (e *env) setRunners(r ...fixture.Runner) {
	e.github.Lock()
	defer e.github.Unlock()
	e.github.Runners = r
}

// waitRetired waits through the supervisor's own retries, which come every
// poll interval (the test's short one).
func (e *env) waitRetired() {
	e.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); e.held() != nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			e.t.Fatal("lease not retired", e.held())
		}
	}
}

func (e *env) deleted() []int64 {
	e.github.Lock()
	defer e.github.Unlock()
	return slices.Clone(e.github.Deleted)
}

// deletes lists every DELETE the fake GitHub saw.
func (e *env) deletes() []string {
	var out []string
	for _, call := range e.github.Calls() {
		if strings.HasPrefix(call, "DELETE ") {
			out = append(out, call)
		}
	}
	return out
}

// finishFailing runs job 1 to completion while GitHub's runner list
// fails, so the supervisor cannot settle it.
func (e *env) finishFailing() {
	e.t.Helper()
	e.override("runners", http.StatusInternalServerError, object{})
	name := jobName(1)
	answer := fixture.JobAnswer(1, 500, "in_progress", 1234, name)
	e.github.Lock()
	e.github.Job = answer
	e.github.Runs["in_progress"], e.github.Jobs[500] = []int64{500}, []any{answer}
	e.github.Unlock()
	e.setRunners(fixture.Runner{ID: 1234, Name: name})
	job := object{"id": 1, "labels": labels, "run_id": 500, "run_attempt": 1, "runner_id": 1234, "runner_name": name}
	if code := e.send("workflow_job", "running", webhookSecret, fixture.JSON(event("in_progress", mainRepo, job))); code != http.StatusAccepted {
		e.t.Fatal("in_progress", code)
	}
	job["conclusion"] = "success"
	if code := e.send("workflow_job", "completed", webhookSecret, fixture.JSON(event("completed", mainRepo, job))); code != http.StatusAccepted {
		e.t.Fatal("completed", code)
	}
	for deadline := time.Now().Add(10 * time.Second); e.github.Count("/actions/runners") == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			e.t.Fatal("no settlement attempt")
		}
	}
}

func (e *env) assertHeld() {
	e.t.Helper()
	if l := e.held(); l == nil || l.Phase != protocol.Quarantined {
		e.t.Fatalf("lease %+v", l)
	}
}

func TestAllowAdmitsLaunchesOnceAndBinds(t *testing.T) {
	e := newEnv(t)
	e.start()
	body := queued(mainRepo, 1)
	if code := e.send("workflow_job", "d1", webhookSecret, body); code != http.StatusAccepted {
		t.Fatal(code, e.github.Calls())
	}
	e.assertLaunched(mainRepo, 1, body)
	if code := e.send("workflow_job", "d1", webhookSecret, body); code != http.StatusOK || len(e.received()) != 1 {
		t.Fatal("duplicate forwarded", code)
	}
	e.finishJob()
	if tokens := e.github.Count("/registration-token"); tokens != 1 {
		t.Fatal("tokens", tokens)
	}
}

// A finished job's runner is deleted, confirmed gone and, once it has stayed
// gone for the grace, the lease retires and the next job runs. Nothing but the
// lease's own runner is deleted.
func TestFinishedJobSettlesAndNextJobRuns(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.start()
	body := queued(mainRepo, 1)
	if code := e.send("workflow_job", "d1", webhookSecret, body); code != http.StatusAccepted {
		t.Fatal(code, e.github.Calls())
	}
	e.assertLaunched(mainRepo, 1, body)
	e.finishJob()
	if got := e.deleted(); !slices.Equal(got, []int64{1234}) {
		t.Fatal("deleted", got)
	}
	if got := e.deletes(); !slices.Equal(got, []string{"DELETE /repos/haichi-co/repo/actions/runners/1234"}) {
		t.Fatal("deletes", got)
	}
	// The runner was deleted, then confirmed absent by ID.
	calls := e.github.Calls()
	del := slices.Index(calls, "DELETE /repos/haichi-co/repo/actions/runners/1234")
	if del < 0 || !slices.Contains(calls[del:], "GET /repos/haichi-co/repo/actions/runners/1234") {
		t.Fatal("not confirmed after delete", calls)
	}
	// The next job is admitted and launched.
	e.github.Lock()
	e.github.Job = fixture.JobAnswer(1, 500, "queued", 0, "")
	e.github.Runs, e.github.Jobs = map[string][]int64{}, map[int64][]any{}
	e.github.Unlock()
	if code := e.send("workflow_job", "d2", webhookSecret, queued(mainRepo, 2)); code != http.StatusAccepted {
		t.Fatal("second job", code, e.github.Calls())
	}
	if l := e.held(); l == nil || l.Phase != protocol.Running || l.Receipt.JobID != 2 {
		t.Fatalf("lease %+v", l)
	}
	if tokens, configures := e.github.Count("/registration-token"), e.agent.Configures.Load(); tokens != 2 || configures != 2 {
		t.Fatal("tokens", tokens, "configures", configures)
	}
	if got := e.deletes(); len(got) != 1 {
		t.Fatal("deletes", got)
	}
}

// A GitHub error keeps the lease; no mint is retried; it settles once GitHub
// answers.
func TestSettlementErrorKeepsLease(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.start()
	if code := e.send("workflow_job", "d1", webhookSecret, queued(mainRepo, 1)); code != http.StatusAccepted {
		t.Fatal(code)
	}
	e.finishFailing()
	e.assertHeld()
	if got := e.deletes(); len(got) != 0 {
		t.Fatal("deleted on error", got)
	}
	e.restoreGitHub()
	e.waitRetired()
	if tokens := e.github.Count("/registration-token"); tokens != 1 {
		t.Fatal("tokens", tokens)
	}
	if got := e.deleted(); !slices.Equal(got, []int64{1234}) {
		t.Fatal("deleted", got)
	}
}

// runJob launches job 1 and reports it finished while GitHub lists its runner,
// without waiting for the lease to retire.
func (e *env) runJob() (name string) {
	e.t.Helper()
	if code := e.send("workflow_job", "d1", webhookSecret, queued(mainRepo, 1)); code != http.StatusAccepted {
		e.t.Fatal(code)
	}
	name = jobName(1)
	answer := fixture.JobAnswer(1, 500, "in_progress", 1234, name)
	e.github.Lock()
	e.github.Job = answer
	e.github.Runs["in_progress"], e.github.Jobs[500] = []int64{500}, []any{answer}
	e.github.Runners = []fixture.Runner{{ID: 1234, Name: name}}
	e.github.Unlock()
	job := object{"id": 1, "labels": labels, "run_id": 500, "run_attempt": 1, "runner_id": 1234, "runner_name": name}
	if code := e.send("workflow_job", "running", webhookSecret, fixture.JSON(event("in_progress", mainRepo, job))); code != http.StatusAccepted {
		e.t.Fatal("in_progress", code)
	}
	job["conclusion"] = "success"
	if code := e.send("workflow_job", "completed", webhookSecret, fixture.JSON(event("completed", mainRepo, job))); code != http.StatusAccepted {
		e.t.Fatal("completed", code)
	}
	return name
}

func (e *env) waitDeleted(n int) {
	e.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); len(e.deleted()) < n; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			e.t.Fatal("deletes", e.deleted())
		}
	}
}

// A runner that is listed again after it was confirmed absent is deleted again
// and the lease stays held. The grace is an hour, so only the restart of the
// grace, never the clock, can keep it.
func TestReappearingRunnerKeepsLease(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.grace = time.Hour
	e.start()
	name := e.runJob()
	e.waitDeleted(1)
	e.setRunners(fixture.Runner{ID: 1234, Name: name})
	e.waitDeleted(2) // The next attempt finds it again.
	e.assertHeld()
}

// A restart during the grace restarts it: the lease retires only a full grace
// after the new process first sees the runner absent.
func TestRestartRestartsGrace(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.grace = time.Hour
	e.start()
	e.runJob()
	e.waitDeleted(1)
	// Absence is confirmed once a list follows the GET of the deleted ID.
	const get, list = "GET /repos/haichi-co/repo/actions/runners/1234", "GET /repos/haichi-co/repo/actions/runners"
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		calls := e.github.Calls()
		if i := slices.Index(calls, get); i >= 0 && slices.Contains(calls[i:], list) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("absence not confirmed", e.github.Calls())
		}
	}
	time.Sleep(2 * time.Second)
	e.assertHeld()
	e.stop()
	e.grace = 2 * time.Second
	began := time.Now()
	e.start()
	e.waitRetired()
	if elapsed := time.Since(began); elapsed < 2*time.Second {
		t.Fatal("lease retired before a full grace after the restart", elapsed)
	}
}

// A cleanup the agent cannot finish at startup is not a settlement in progress:
// the broker does not start.
func TestStartFailsWhenCleanupFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.start()
	body := queued(mainRepo, 1)
	if code := e.send("workflow_job", "d1", webhookSecret, body); code != http.StatusAccepted {
		t.Fatal(code)
	}
	e.assertLaunched(mainRepo, 1, body)
	e.stop()
	e.flaky.failCleanup.Store(true)
	if err := e.tryStart(); err == nil || !strings.HasSuffix(err.Error(), "recovery") {
		t.Fatal("started or failed elsewhere", err)
	}
	if l := e.held(); l == nil {
		t.Fatal("lease dropped")
	}
}

// A GitHub error at startup, with every local fact proven, only delays the
// settlement: the broker serves, the lease stays quarantined, and it retires
// once GitHub answers.
func TestStartToleratesGitHubErrorWhileSettling(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.start()
	body := queued(mainRepo, 1)
	if code := e.send("workflow_job", "d1", webhookSecret, body); code != http.StatusAccepted {
		t.Fatal(code)
	}
	e.assertLaunched(mainRepo, 1, body)
	e.stop()
	e.override("runners", http.StatusInternalServerError, object{})
	e.start()
	e.assertHeld()
	seen := e.github.Count("/actions/runners")
	for deadline := time.Now().Add(20 * time.Second); e.github.Count("/actions/runners") < seen+2; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no further settlement attempts")
		}
	}
	e.assertHeld()
	e.restoreGitHub()
	e.waitRetired()
}

// restart applies the current allowlist, which is read only at start.
func (e *env) restart() {
	e.t.Helper()
	e.stop()
	e.writeAllowlist()
	e.start()
}

// allow adds one allowlist entry and restarts.
func allowOrg(org ghrepo.Org) func(*env) {
	return func(e *env) { e.allowlist.Orgs = append(e.allowlist.Orgs, org); e.restart() }
}

func allowRepo(repo ghrepo.Repo) func(*env) {
	return func(e *env) { e.allowlist.Repos = append(e.allowlist.Repos, repo); e.restart() }
}

func TestDenyMatrix(t *testing.T) {
	missingLabel := []string{"self-hosted", "trusted"} // no system label
	noLabelBody := fixture.JSON(event("queued", mainRepo, object{"id": 1, "labels": missingLabel}))
	for name, c := range map[string]struct {
		repo    fixture.Repo // Denied repository; main by default.
		body    []byte
		secret  string
		prepare func(*env)
		status  int
		asked   bool // Whether GitHub is consulted before denying.
		// Admitted afterwards: the same job once the GitHub condition is lifted,
		// or a job in the denied repository once lift changes the allowlist.
		sameJob bool
		lift    func(*env)
	}{
		"bad signature":         {secret: "wrong-secret", status: 401, sameJob: true},
		"unlisted organization": {repo: otherOrg, status: 200, lift: allowOrg(ghrepo.Org{Name: "OTHER-org", ID: 99})},
		"unlisted repository":   {repo: unlisted, status: 200, lift: allowRepo(ghrepo.Repo{FullName: "haichi-co/unlisted", ID: 24})},
		"wrong repository ID": {repo: wrongID, status: 200, lift: func(e *env) {
			e.allowlist.Repos[2].ID = ghrepo.ID(wrongID.ID)
			e.restart()
		}},
		"wrong organization ID": {repo: badOrg, status: 200, lift: func(e *env) {
			e.allowlist.Orgs[0].ID = ghrepo.ID(badOrg.OwnerID)
			e.restart()
		}},
		"renamed repository": {repo: renamed, status: 200, lift: func(e *env) {
			e.allowlist.Repos[3].FullName = renamed.FullName
			e.restart()
		}},
		"internal visibility": {prepare: func(e *env) { e.override("repository", 0, object{"visibility": "internal"}) },
			status: 200, asked: true, sameJob: true},
		"public visibility": {prepare: func(e *env) { e.override("repository", 0, object{"private": false, "visibility": "public"}) },
			status: 200, asked: true, sameJob: true},
		"suspended installation": {prepare: func(e *env) { e.override("installation", 0, object{"suspended_at": time.Now()}) },
			status: 200, asked: true, sameJob: true},
		"uninstalled App": {prepare: func(e *env) { e.override("installation", 404, nil) },
			status: 200, asked: true, sameJob: true},
		"removed from installation at GitHub": {prepare: func(e *env) {
			e.github.Lock()
			defer e.github.Unlock()
			e.github.Override = func(route string, out map[string]any) (int, map[string]any) {
				switch route {
				case "token":
					e.overridden.Add(1)
					return 422, map[string]any{}
				case "repo-installation":
					return 404, map[string]any{}
				}
				return 0, nil
			}
		},
			status: 200, asked: true, sameJob: true},
		"missing system label": {body: noLabelBody, status: 200, sameJob: true},
		"system label gone at GitHub": {prepare: func(e *env) { e.override("job", 0, object{"labels": missingLabel}) },
			status: 200, asked: true, sameJob: true},
		"newly installed without entry": {repo: newInstal, prepare: func(e *env) {
			created := object{"action": "created", "installation": object{"id": 31, "account": object{"id": 11, "type": "Organization"}}}
			if code := e.send("installation", "created", webhookSecret, fixture.JSON(created)); code != 200 {
				e.t.Fatal("created", code)
			}
		}, status: 200, lift: allowOrg(ghrepo.Org{Name: "attention-spa", ID: 11})},
		"newly added without entry": {repo: unlisted, prepare: func(e *env) {
			added := object{"action": "added", "installation": object{"id": 30}, "repositories_added": []any{object{"id": unlisted.ID, "full_name": unlisted.FullName}}}
			if code := e.send("installation_repositories", "added", webhookSecret, fixture.JSON(added)); code != 200 {
				e.t.Fatal("added", code)
			}
		}, status: 200, lift: allowRepo(ghrepo.Repo{FullName: "haichi-co/unlisted"})},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.start()
			if c.repo.ID == 0 {
				c.repo = mainRepo
			}
			if c.body == nil {
				c.body = queued(c.repo, 1)
			}
			if c.secret == "" {
				c.secret = webhookSecret
			}
			if c.prepare != nil {
				c.prepare(e)
			}
			if code := e.send("workflow_job", "denied", c.secret, c.body); code != c.status {
				t.Fatal("status", code, e.github.Calls())
			}
			if asked := len(e.github.Calls()) > 0; asked != c.asked {
				t.Error("GitHub calls", e.github.Calls())
			}
			e.assertNothing()
			if c.asked && e.overridden.Load() == 0 {
				t.Error("the denying GitHub answer was never served", e.github.Calls())
			}
			// Positive control: lift only the stated condition.
			e.restoreGitHub()
			repo, job := control, int64(2)
			switch {
			case c.sameJob:
				repo, job = mainRepo, 1
			case c.lift != nil:
				c.lift(e)
				repo = c.repo
			}
			body := queued(repo, job)
			if code := e.send("workflow_job", "control", webhookSecret, body); code != http.StatusAccepted {
				t.Fatal("control", code, e.github.Calls())
			}
			e.assertLaunched(repo, job, body)
		})
	}
}

func TestRestartKeepsReplayHistory(t *testing.T) {
	e := newEnv(t)
	e.start()
	first := queued(mainRepo, 1)
	if code := e.send("workflow_job", "d1", webhookSecret, first); code != http.StatusAccepted {
		t.Fatal(code)
	}
	e.assertLaunched(mainRepo, 1, first)
	e.finishJob()
	e.stop()

	e.start()
	// GitHub claims the job is queued again; only the history can deny it.
	e.github.Lock()
	e.github.Job = fixture.JobAnswer(1, 500, "queued", 0, "")
	e.github.Unlock()
	before := len(e.received())
	for _, delivery := range []string{"d1", "replayed"} {
		if code := e.send("workflow_job", delivery, webhookSecret, first); code != http.StatusOK {
			t.Fatal(delivery, code)
		}
	}
	if len(e.received()) != before || e.github.Count("/registration-token") != 1 {
		t.Fatal("replay admitted")
	}
	if code := e.send("workflow_job", "d2", webhookSecret, queued(mainRepo, 2)); code != http.StatusAccepted || e.github.Count("/registration-token") != 2 {
		t.Fatal("control after restart", code)
	}
}

func TestRestartKeepsUnchangedPolicy(t *testing.T) {
	e := newEnv(t)
	e.start()
	e.stop()
	e.start() // Same allowlist.
	body := queued(mainRepo, 1)
	if code := e.send("workflow_job", "d1", webhookSecret, body); code != http.StatusAccepted {
		t.Fatal(code)
	}
	e.assertLaunched(mainRepo, 1, body)
}

func TestChangedAllowlistTakesEffectAtRestart(t *testing.T) {
	e := newEnv(t)
	e.start()
	e.stop()
	e.allowlist.Repos = e.allowlist.Repos[1:] // main is no longer listed.
	e.restart()
	if code := e.send("workflow_job", "d1", webhookSecret, queued(mainRepo, 1)); code != http.StatusOK {
		t.Fatal(code)
	}
	e.assertNothing()
	body := queued(control, 2)
	if code := e.send("workflow_job", "d2", webhookSecret, body); code != http.StatusAccepted {
		t.Fatal(code)
	}
	e.assertLaunched(control, 2, body)
}

func TestOrganizationEntryAdmitsEveryRepository(t *testing.T) {
	e := newEnv(t)
	e.allowlist.Repos = nil
	e.allowlist.Orgs = []ghrepo.Org{{Name: "haichi-co", ID: 10}}
	e.writeAllowlist()
	e.start()
	body := queued(mainRepo, 1)
	if code := e.send("workflow_job", "d1", webhookSecret, body); code != http.StatusAccepted {
		t.Fatal(code)
	}
	e.assertLaunched(mainRepo, 1, body)
	e.finishJob()
	// A second repository of the organization needs no entry of its own.
	e.github.Lock()
	e.github.Job = fixture.JobAnswer(1, 500, "queued", 0, "")
	e.github.Unlock()
	if code := e.send("workflow_job", "d2", webhookSecret, queued(unlisted, 2)); code != http.StatusAccepted || e.github.Count("/registration-token") != 2 {
		t.Fatal("sibling repository", code)
	}
	// Another organization is still unlisted.
	if code := e.send("workflow_job", "d3", webhookSecret, queued(otherOrg, 3)); code != http.StatusOK || e.github.Count("/registration-token") != 2 {
		t.Fatal("other organization", code)
	}
}

// The installation mode no longer matters: the allowlist decides.
func TestAllRepositoriesInstallationIsAdmitted(t *testing.T) {
	e := newEnv(t)
	e.start()
	e.override("installation", 0, object{"repository_selection": "all"})
	body := queued(mainRepo, 1)
	if code := e.send("workflow_job", "d1", webhookSecret, body); code != http.StatusAccepted {
		t.Fatal(code, e.github.Calls())
	}
	e.assertLaunched(mainRepo, 1, body)
}

// A removal webhook stops the job it names but does not block the repository,
// since every admission asks GitHub again.
func TestRemovalWebhookStopsBoundJobOnly(t *testing.T) {
	e := newEnv(t)
	e.start()
	body := queued(mainRepo, 1)
	if code := e.send("workflow_job", "d1", webhookSecret, body); code != http.StatusAccepted {
		t.Fatal(code)
	}
	e.assertLaunched(mainRepo, 1, body)
	removal := object{"action": "removed", "installation": object{"id": 30}, "repositories_removed": []any{object{"id": mainRepo.ID}}}
	e.send("installation_repositories", "removal", webhookSecret, fixture.JSON(removal))
	for deadline := time.Now().Add(10 * time.Second); e.held() != nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("removal did not stop the job", e.held())
		}
	}
	// GitHub still serves the repository, so a new job is admitted.
	if code := e.send("workflow_job", "d2", webhookSecret, queued(mainRepo, 2)); code != http.StatusAccepted || e.github.Count("/registration-token") != 2 {
		t.Fatal("repository blocked after removal", code)
	}
}

func TestEmptyAllowlistServesAndAdmitsNothing(t *testing.T) {
	e := newEnv(t)
	e.allowlist.Orgs, e.allowlist.Repos = nil, nil
	e.writeAllowlist()
	e.start()
	if code := e.send("workflow_job", "d1", webhookSecret, queued(mainRepo, 1)); code != http.StatusOK {
		t.Fatal(code)
	}
	if len(e.received()) != 0 || e.github.Count("/registration-token") != 0 {
		t.Fatal("admitted with an empty allowlist")
	}
}

func (e *env) assertClosed() {
	e.t.Helper()
	for _, address := range []string{e.config.Webhook.Listen, e.config.Command.Listen, e.config.Reconciler.Listen} {
		host, _, err := net.SplitHostPort(address)
		if err != nil || host != "127.0.0.1" {
			continue // Deliberately invalid in this case.
		}
		if c, err := net.DialTimeout("tcp", address, time.Second); err == nil {
			c.Close()
			e.t.Error("listening", address)
		}
	}
}

func TestStartupFailsClosed(t *testing.T) {
	e := newEnv(t)
	good := e.config
	allowlist := e.allowlist
	// Each case must fail at its own stage, not because of an earlier case.
	for _, c := range []struct {
		name, stage string
		change      func()
	}{
		{"missing store", "store", func() { e.config.Store.Path = filepath.Join(e.dir, "absent.db") }},
		{"wrong store id", "store", func() { e.config.Store.ID = "another" }},
		{"corrupt store", "store", func() { e.config.Store.Path = e.file("corrupt.db", []byte("not a database")) }},
		{"no allowlist", "allowlist", func() { e.config.Allowlist = filepath.Join(e.dir, "absent.json") }},
		{"invalid allowlist", "allowlist", func() { e.allowlist.AppID = 0; e.writeAllowlist() }},
		{"zero org id", "allowlist", func() {
			e.config.Allowlist = e.file("zero.json", []byte(`{"appId":55,"orgs":[{"name":"haichi-co","id":0}]}`))
		}},
		{"null repo id", "allowlist", func() {
			e.config.Allowlist = e.file("null.json", []byte(`{"appId":55,"repos":[{"fullName":"haichi-co/repo","id":null}]}`))
		}},
		{"duplicate entry", "allowlist", func() { e.allowlist.Orgs = append(e.allowlist.Orgs, e.allowlist.Orgs...); e.writeAllowlist() }},
		{"invalid key", "App key", func() { e.config.AppKeyFile = e.file("bad.pem", []byte("not a key")) }},
		{"empty secret", "webhook secret", func() { e.config.WebhookSecretFile = e.file("empty", []byte("\n")) }},
		{"missing secret", "webhook secret", func() { e.config.WebhookSecretFile = filepath.Join(e.dir, "absent") }},
		{"missing CA", "command certificates", func() { e.config.Command.TLS.CA = filepath.Join(e.dir, "absent") }},
		{"mismatched key", "reconciler certificates", func() { e.config.Reconciler.TLS.Key = e.tls("second", "broker.test", "manager.test").Key }},
		{"expired certificate", "command certificates", func() {
			e.config.Command.TLS.Cert, e.config.Command.TLS.Key, _ = e.ca.Write(t, e.dir, "old", e.ca.ExpiredLeaf(t, "broker.test"))
		}},
		{"client-only server certificate", "command certificates", func() {
			e.config.Command.TLS.Cert, e.config.Command.TLS.Key, _ = e.ca.Write(t, e.dir, "clientonly", e.ca.ClientOnlyLeaf(t, "broker.test"))
		}},
		{"agent is manager", "names the manager", func() { e.config.Agent.TLS = e.tls("dual", "manager.test", "agent.test") }},
		{"agent plaintext", "agent endpoint", func() { e.config.Agent.URL = "http://127.0.0.1:1" }},
		{"unspecified bind", "listener", func() { e.config.Command.Listen = "0.0.0.0:0" }},
		{"empty bind host", "listener", func() { e.config.Webhook.Listen = ":0" }},
		{"non-loopback bind", "listener", func() { e.config.Reconciler.Listen = "192.0.2.1:8443" }},
		{"agent unreachable", "recovery", func() { e.config.Agent.URL = "https://" + freeAddress(t) }},
		{"labels are not the runner set", "recovery", func() { e.config.Labels = []string{"self-hosted", "linux"} }},
		{"mutable image", "recovery", func() { e.config.Image = "runner:latest" }},
		{"remote manager", "configuration", func() { e.config.Webhook.Manager = "http://192.0.2.1:8080" }},
		{"manager with path", "configuration", func() { e.config.Webhook.Manager += "/elsewhere" }},
	} {
		e.config, e.allowlist = good, allowlist
		e.writeAllowlist()
		c.change()
		if err := e.tryStart(); err == nil {
			t.Error(c.name, "started")
			e.stop()
			continue
		} else if !strings.Contains(err.Error(), c.stage) {
			t.Error(c.name, "failed elsewhere:", err)
		}
		e.assertClosed()
	}
	if _, err := os.Stat(filepath.Join(e.dir, "absent.db")); !os.IsNotExist(err) {
		t.Error("serving provisioned a store")
	}
	if broker.Provision(context.Background(), good) == nil {
		t.Error("provisioned over an existing store")
	}
	// Positive control: the unchanged inputs serve.
	e.config, e.allowlist = good, allowlist
	e.writeAllowlist()
	e.start()
	body := queued(mainRepo, 1)
	if code := e.send("workflow_job", "d1", webhookSecret, body); code != http.StatusAccepted {
		t.Fatal(code)
	}
	e.assertLaunched(mainRepo, 1, body)

	// A second instance with its own listeners and a different pin must stop
	// before recovery, so the first keeps its epoch.
	serving := e.config
	e.config.Webhook.Listen, e.config.Command.Listen, e.config.Reconciler.Listen = freeAddress(t), freeAddress(t), freeAddress(t)
	e.config.Image = "ghcr.io/example/other@sha256:" + strings.Repeat("d", 64)
	first := e.broker
	if err := e.tryStart(); err == nil || !strings.Contains(err.Error(), "another instance") {
		t.Fatal("second instance", err)
	}
	e.broker, e.config = first, serving
	e.finishJob()
}

func TestConfigIsStrict(t *testing.T) {
	e := newEnv(t)
	good := string(fixture.JSON(e.config))
	if _, err := broker.LoadConfig(e.file("config.json", []byte(good))); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"unknown key":   strings.Replace(good, `{`, `{"webhookSecret":"x",`, 1),
		"duplicate key": strings.Replace(good, `{`, `{"namespace":"other-",`, 1),
		"case alias":    strings.Replace(good, `{`, `{"Namespace":"other-",`, 1),
		"trailing data": good + "{}",
		"null":          "null",
	} {
		if _, err := broker.LoadConfig(e.file("config.json", []byte(raw))); err == nil {
			t.Error(name, "accepted")
		}
	}
}

func TestSecretsAndAllowlistFromEnvironment(t *testing.T) {
	e := newEnv(t)
	e.config.AppKeyFile, e.config.WebhookSecretFile, e.config.Allowlist = "", "", ""
	t.Setenv(broker.AllowlistEnv, string(fixture.JSON(e.allowlist)))
	t.Setenv("GHARP_APP_PRIVATE_KEY", string(appKey))
	t.Setenv(broker.WebhookSecretEnv, webhookSecret)
	e.start()
	if os.Getenv("GHARP_APP_PRIVATE_KEY") != "" || os.Getenv(broker.WebhookSecretEnv) != "" {
		t.Fatal("secret left in environment")
	}
	body := queued(mainRepo, 1)
	if code := e.send("workflow_job", "d1", webhookSecret, body); code != http.StatusAccepted {
		t.Fatal(code)
	}
	e.assertLaunched(mainRepo, 1, body)
}

func TestCloseStopsListening(t *testing.T) {
	e := newEnv(t)
	for range 50 { // Closing at once races the serving goroutines.
		e.start()
		e.stop()
		e.assertClosed()
	}
}
