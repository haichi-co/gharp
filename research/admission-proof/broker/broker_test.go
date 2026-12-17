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

var labels = []string{"self-hosted", "Linux", "trusted", "pilot-only"}

// main and control are recorded and admissible. The others are known to the
// fake GitHub, so only the broker's own trust can deny them.
var (
	mainRepo  = fixture.Repo{InstallationID: 30, OwnerID: 10, ID: 20, FullName: "haichi-co/repo"}
	control   = fixture.Repo{InstallationID: 30, OwnerID: 10, ID: 21, FullName: "haichi-co/control"}
	expired   = fixture.Repo{InstallationID: 30, OwnerID: 10, ID: 22, FullName: "haichi-co/expired"}
	future    = fixture.Repo{InstallationID: 30, OwnerID: 10, ID: 23, FullName: "haichi-co/future"}
	unlisted  = fixture.Repo{InstallationID: 30, OwnerID: 10, ID: 24, FullName: "haichi-co/unlisted"}
	otherOrg  = fixture.Repo{InstallationID: 88, OwnerID: 99, ID: 98, FullName: "other-org/repo"}
	newInstal = fixture.Repo{InstallationID: 31, OwnerID: 11, ID: 31, FullName: "attention-spa/repo"}
)

type env struct {
	t          *testing.T
	dir        string
	ca         fixture.CA
	config     broker.Config
	records    ghrepo.Records
	github     *fixture.GitHub
	agent      *fixture.ReconcileBackend
	broker     *broker.Broker
	managerEnv map[string]string

	mu        sync.Mutex
	forwarded []string // Bodies the manager received.
	// overridden counts denying GitHub answers actually served.
	overridden atomic.Int64
	launches   []error
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, dir: t.TempDir(), ca: fixture.NewCA(t), agent: &fixture.ReconcileBackend{}}
	e.agent.AllowCleanup.Store(true)
	now := time.Now().UTC()
	e.records = ghrepo.Records{Version: 1, AppID: 55}
	for _, v := range []struct {
		repo     fixture.Repo
		from, to time.Duration
	}{{mainRepo, -time.Hour, time.Hour}, {control, -time.Hour, time.Hour}, {expired, -2 * time.Hour, -time.Hour}, {future, time.Hour, 2 * time.Hour}} {
		e.records.Repositories = append(e.records.Repositories, ghrepo.Record{InstallationID: v.repo.InstallationID, OwnerID: v.repo.OwnerID,
			RepositoryID: v.repo.ID, FullName: v.repo.FullName, ReviewedBy: "operator", ReviewedAt: now.Add(v.from), ExpiresAt: now.Add(v.to)})
	}
	e.github = fixture.NewGitHub(t, time.Now)
	e.github.Repos = []fixture.Repo{mainRepo, control, expired, future, unlisted, otherOrg, newInstal}

	agentServer, err := protocol.NewAgentServer(e.peer("agent.test", "supervisor.test"), e.agent)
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
	c.Records = filepath.Join(e.dir, "records.json")
	e.writeRecords()
	c.AppKeyFile = e.file("app.pem", appKey)
	c.WebhookSecretFile = e.file("webhook", []byte(webhookSecret+"\n"))
	c.Namespace, c.Image, c.Labels, c.PilotLabel = namespace, image, labels, "pilot-only"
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

func (e *env) writeRecords() { e.file("records.json", fixture.JSON(e.records)) }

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
	b, err := broker.Start(context.Background(), c, broker.Options{GitHub: e.github})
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
		"repository":   object{"id": repo.ID, "full_name": repo.FullName, "private": true, "visibility": "private", "owner": object{"id": repo.OwnerID, "type": "Organization"}},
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
	db, err := sql.Open("sqlite", e.config.Store.Path)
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
	name := jobName(1)
	answer := fixture.JobAnswer(1, 500, "in_progress", 1234, name)
	e.github.Lock()
	e.github.Job = answer
	e.github.Runs["in_progress"], e.github.Jobs[500] = []int64{500}, []any{answer}
	e.github.Unlock()
	job := object{"id": 1, "labels": labels, "run_id": 500, "run_attempt": 1, "runner_id": 1234, "runner_name": name}
	if code := e.send("workflow_job", "running", webhookSecret, fixture.JSON(event("in_progress", mainRepo, job))); code != http.StatusAccepted {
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
	if code := e.send("workflow_job", "completed", webhookSecret, fixture.JSON(event("completed", mainRepo, job))); code != http.StatusAccepted {
		e.t.Fatal("completed", code)
	}
	for deadline := time.Now().Add(10 * time.Second); e.held() != nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			e.t.Fatal("lease not retired", e.held())
		}
	}
	if code := e.reconcile(inspect...); code != 1 {
		e.t.Fatal("retired claim not gone", code)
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

// restart installs the current records under a new version.
func (e *env) restart() {
	e.t.Helper()
	e.stop()
	e.records.Version++
	e.writeRecords()
	e.start()
}

// record adds the missing manual record for one repository.
func record(repo fixture.Repo) func(*env) {
	return func(e *env) {
		now := time.Now().UTC()
		e.records.Repositories = append(e.records.Repositories, ghrepo.Record{InstallationID: repo.InstallationID, OwnerID: repo.OwnerID,
			RepositoryID: repo.ID, FullName: repo.FullName, ReviewedBy: "operator", ReviewedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)})
		e.restart()
	}
}

func TestDenyMatrix(t *testing.T) {
	missingLabel := labels[:3]
	noLabelBody := fixture.JSON(event("queued", mainRepo, object{"id": 1, "labels": missingLabel}))
	for name, c := range map[string]struct {
		repo    fixture.Repo // Denied repository; main by default.
		body    []byte
		secret  string
		prepare func(*env)
		status  int
		asked   bool // Whether GitHub is consulted before denying.
		// Admitted afterwards: the same job once the GitHub condition is lifted,
		// or a second job in the same repository once lift changes its record.
		sameJob bool
		lift    func(*env)
	}{
		"bad signature":         {secret: "wrong-secret", status: 401, sameJob: true},
		"unlisted organization": {repo: otherOrg, status: 200},
		"unlisted repository":   {repo: unlisted, status: 200, lift: record(unlisted)},
		"internal visibility": {prepare: func(e *env) { e.override("repository", 0, object{"visibility": "internal"}) },
			status: 200, asked: true, sameJob: true},
		"public visibility": {prepare: func(e *env) { e.override("repository", 0, object{"private": false, "visibility": "public"}) },
			status: 200, asked: true, sameJob: true},
		"all-repositories installation": {prepare: func(e *env) { e.override("installation", 0, object{"repository_selection": "all"}) },
			status: 200, asked: true, sameJob: true},
		"suspended installation": {prepare: func(e *env) { e.override("installation", 0, object{"suspended_at": time.Now()}) },
			status: 200, asked: true, sameJob: true},
		"uninstalled App": {prepare: func(e *env) { e.override("installation", 404, nil) },
			status: 503, asked: true, sameJob: true},
		"removed from installation at GitHub": {prepare: func(e *env) { e.override("token", 422, nil) },
			status: 503, asked: true, sameJob: true},
		"removed from installation by webhook": {prepare: func(e *env) {
			removal := object{"action": "removed", "installation": object{"id": 30}, "repositories_removed": []any{object{"id": mainRepo.ID}}}
			if code := e.send("installation_repositories", "removal", webhookSecret, fixture.JSON(removal)); code != 200 {
				e.t.Fatal("removal", code)
			}
		}, status: 200, lift: func(e *env) {
			e.restart() // A newer version alone must not lift the revocation.
			if code := e.send("workflow_job", "unrelated", webhookSecret, queued(mainRepo, 3)); code != 200 {
				e.t.Fatal("unrelated version lifted revocation", code)
			}
			e.assertNothing()
			e.records.Repositories[0].ReviewedBy = "second reviewer"
			e.restart() // A changed record with the old review date is not enough.
			if code := e.send("workflow_job", "renamed", webhookSecret, queued(mainRepo, 4)); code != 200 {
				e.t.Fatal("changed reviewer lifted revocation", code)
			}
			e.assertNothing()
			e.records.Repositories[0].ReviewedAt = time.Now().UTC()
			e.restart()
			e.restart() // The lifted revocation stays lifted.
		}},
		"expired record": {repo: expired, status: 200, lift: func(e *env) {
			e.records.Repositories[2].ExpiresAt = time.Now().UTC().Add(time.Hour)
			e.restart()
		}},
		"not yet reviewed record": {repo: future, status: 503, lift: func(e *env) {
			e.records.Repositories[3].ReviewedAt = time.Now().UTC().Add(-time.Minute)
			e.restart()
		}},
		"missing pilot label": {body: noLabelBody, status: 200, sameJob: true},
		"pilot label gone at GitHub": {prepare: func(e *env) { e.override("job", 0, object{"labels": missingLabel}) },
			status: 200, asked: true, sameJob: true},
		"newly installed without record": {repo: newInstal, prepare: func(e *env) {
			created := object{"action": "created", "installation": object{"id": 31, "account": object{"id": 11, "type": "Organization"}}}
			if code := e.send("installation", "created", webhookSecret, fixture.JSON(created)); code != 200 {
				e.t.Fatal("created", code)
			}
		}, status: 200, lift: record(newInstal)},
		"newly added without record": {repo: unlisted, prepare: func(e *env) {
			added := object{"action": "added", "installation": object{"id": 30}, "repositories_added": []any{object{"id": unlisted.ID, "full_name": unlisted.FullName}}}
			if code := e.send("installation_repositories", "added", webhookSecret, fixture.JSON(added)); code != 200 {
				e.t.Fatal("added", code)
			}
		}, status: 200, lift: record(unlisted)},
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

	e.records.Version = 2
	e.writeRecords()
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
	e.start() // Same records, same version.
	body := queued(mainRepo, 1)
	if code := e.send("workflow_job", "d1", webhookSecret, body); code != http.StatusAccepted {
		t.Fatal(code)
	}
	e.assertLaunched(mainRepo, 1, body)
}

func TestChangedRecordsNeedNewVersion(t *testing.T) {
	e := newEnv(t)
	e.start()
	e.stop()
	e.records.Repositories[0].ReviewedBy = "another reviewer"
	e.writeRecords()
	if err := e.tryStart(); err == nil || !strings.Contains(err.Error(), "policy") {
		t.Fatal("changed records served at the same version", err)
	}
	e.assertClosed()
	e.records.Version = 2
	e.writeRecords()
	e.start()
	body := queued(mainRepo, 1)
	if code := e.send("workflow_job", "d1", webhookSecret, body); code != http.StatusAccepted {
		t.Fatal(code)
	}
	e.assertLaunched(mainRepo, 1, body)
}

func TestEmptyRecordsServeAndAdmitNothing(t *testing.T) {
	e := newEnv(t)
	e.records.Repositories = nil
	e.writeRecords()
	e.start()
	if code := e.send("workflow_job", "d1", webhookSecret, queued(mainRepo, 1)); code != http.StatusOK {
		t.Fatal(code)
	}
	if len(e.received()) != 0 || e.github.Count("/registration-token") != 0 {
		t.Fatal("admitted with no records")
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
	records := e.records
	// Each case must fail at its own stage, not because of an earlier case.
	for _, c := range []struct {
		name, stage string
		change      func()
	}{
		{"missing store", "store", func() { e.config.Store.Path = filepath.Join(e.dir, "absent.db") }},
		{"wrong store id", "store", func() { e.config.Store.ID = "another" }},
		{"corrupt store", "store", func() { e.config.Store.Path = e.file("corrupt.db", []byte("not a database")) }},
		{"no records", "trust records", func() { e.config.Records = filepath.Join(e.dir, "absent.json") }},
		{"invalid records", "trust records", func() { e.records.Version = 0; e.writeRecords() }},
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
		{"pilot not in labels", "recovery", func() { e.config.PilotLabel = "absent" }},
		{"mutable image", "recovery", func() { e.config.Image = "runner:latest" }},
		{"remote manager", "configuration", func() { e.config.Webhook.Manager = "http://192.0.2.1:8080" }},
		{"manager with path", "configuration", func() { e.config.Webhook.Manager += "/elsewhere" }},
	} {
		e.config, e.records = good, records
		e.writeRecords()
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
	// Positive control: the unchanged inputs serve. The higher version covers
	// cases above that reached policy installation.
	e.config, e.records = good, records
	e.records.Version = 9
	e.writeRecords()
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

func TestSecretsFromEnvironment(t *testing.T) {
	e := newEnv(t)
	e.config.AppKeyFile, e.config.WebhookSecretFile = "", ""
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
