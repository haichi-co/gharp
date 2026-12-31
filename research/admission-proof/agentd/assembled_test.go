package agentd

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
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
	"testing"
	"time"

	proof "gharp.local/admissionproof"
	"gharp.local/admissionproof/broker"
	"gharp.local/admissionproof/fixture"
	"gharp.local/admissionproof/ghrepo"
	"gharp.local/admissionproof/protocol"
)

// The assembled tests run the real chain: broker service, mutual TLS, the
// agent service (DurableAgent and the real Backend) and the fake Docker, with
// only GitHub faked. The fake Docker reports runner ID 4242 for every job.
const assembledRunner = 4242

// Lazy: the fake docker is this test binary, and must not generate a key at
// every invocation.
var assembledKey = sync.OnceValue(func() []byte {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
})

var assembledRepo = fixture.Repo{InstallationID: 30, OwnerID: 10, ID: 20, FullName: "haichi-co/repo"}

var assembledLabels = protocol.RunnerLabels()

type chain struct {
	t       *testing.T
	h       *harness
	acfg    Config
	bcfg    broker.Config
	github  *fixture.GitHub
	svc     *Service
	broker  *broker.Broker
	env     map[string]string
	grace   time.Duration
	mu      sync.Mutex
	started []error
	docker  dockerRunner
}

func assembledName(job int64) string { return namespace + strconv.FormatInt(job, 10) + "-abcdef01" }

// reserveAssembledAddress holds a low TCP port during fixture construction,
// so another endpoint in this chain cannot pick the same address. Services
// still bind their own listeners; releasing a reservation immediately before
// startup narrows, but cannot eliminate, the external close-to-bind race.
func reserveAssembledAddress(t *testing.T, next func() string) net.Listener {
	t.Helper()
	for range 100 {
		if l, err := net.Listen("tcp", next()); err == nil {
			t.Cleanup(func() { _ = l.Close() })
			return l
		}
	}
	t.Fatal("no free port")
	return nil
}

func assembledAddress(t *testing.T) net.Listener {
	t.Helper()
	return reserveAssembledAddress(t, func() string {
		return "127.0.0.1:" + strconv.Itoa(20000+mrand.IntN(10000))
	})
}

func releaseAssembledAddress(t *testing.T, l net.Listener) {
	t.Helper()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAssembledAddressReservations(t *testing.T) {
	first := reserveAssembledAddress(t, func() string { return "127.0.0.1:0" })
	attempts := 0
	second := reserveAssembledAddress(t, func() string {
		attempts++
		if attempts == 1 {
			return first.Addr().String()
		}
		return "127.0.0.1:0"
	})
	if attempts != 2 || first.Addr().String() == second.Addr().String() {
		t.Fatalf("duplicate address was not rejected: %d attempts, %v and %v", attempts, first.Addr(), second.Addr())
	}
}

func newChain(t *testing.T) *chain {
	t.Helper()
	h := newHarness(t)
	return newChainOn(t, h, h.cli)
}

// newChainOn assembles the chain over the given Docker runner.
func newChainOn(t *testing.T, h *harness, docker dockerRunner) *chain {
	t.Helper()
	dir := t.TempDir()
	ca := fixture.NewCA(t)
	c := &chain{t: t, h: h, github: fixture.NewGitHub(t, time.Now), grace: 50 * time.Millisecond, env: map[string]string{}, docker: docker}
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// One policy for both sides: namespace, image, labels and the broker's
	// store ID. The TLS peer names are crossed: each side expects the other's.
	agentReservation := assembledAddress(t)
	agentAddress := agentReservation.Addr().String()
	a := h.cfg
	a.Store.Path, a.Store.ID = filepath.Join(dir, "agent.db"), "agent-1"
	a.BrokerStoreID, a.Labels, a.Listen = "broker-1", assembledLabels, agentAddress
	a.TLS.Cert, a.TLS.Key, a.TLS.CA = ca.Write(t, dir, "agent", ca.Leaf(t, "agent.test"))
	a.TLS.PeerName = "supervisor.test"
	c.acfg = a

	manager := httptest.NewServer(http.HandlerFunc(c.manage))
	t.Cleanup(manager.Close)
	b := &c.bcfg
	b.Store.Path, b.Store.ID = filepath.Join(dir, "broker.db"), a.BrokerStoreID
	b.Allowlist = write("allowlist.json", fixture.JSON(ghrepo.Allowlist{AppID: 55, Repos: []ghrepo.Repo{{FullName: assembledRepo.FullName, ID: ghrepo.ID(assembledRepo.ID)}}}))
	b.AppKeyFile = write("app.pem", assembledKey())
	b.WebhookSecretFile = write("webhook", []byte("synthetic-webhook-secret\n"))
	b.Namespace, b.Image, b.Labels = a.Namespace, a.Image, a.Labels
	webhookReservation := assembledAddress(t)
	b.Webhook.Listen, b.Webhook.Manager = webhookReservation.Addr().String(), manager.URL
	tls := func(prefix, name, peer string) broker.TLS {
		cert, key, caPath := ca.Write(t, dir, prefix, ca.Leaf(t, name))
		return broker.TLS{Cert: cert, Key: key, CA: caPath, PeerName: peer}
	}
	commandReservation := assembledAddress(t)
	b.Command = broker.Endpoint{Listen: commandReservation.Addr().String(), TLS: tls("command", "broker.test", "manager.test")}
	reconcilerReservation := assembledAddress(t)
	b.Reconciler = broker.Endpoint{Listen: reconcilerReservation.Addr().String(), TLS: tls("reconciler", "broker.test", "manager.test")}
	b.Agent.URL, b.Agent.TLS = "https://"+agentAddress, tls("supervisor", "supervisor.test", "agent.test")
	cert, key, caPath := ca.Write(t, dir, "manager", ca.Leaf(t, "manager.test"))
	for name, value := range map[string]string{"ENDPOINT": "https://" + b.Command.Listen, "CERT": cert, "KEY": key, "CA": caPath, "SERVER_NAME": "broker.test", "TIMEOUT": "1m"} {
		c.env["GHARP_COMMAND_"+name] = value
	}
	if err := broker.Provision(context.Background(), *b); err != nil {
		t.Fatal(err)
	}
	if err := Provision(context.Background(), a, Options{Docker: docker}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.stopBroker)
	t.Cleanup(c.stopAgent)
	releaseAssembledAddress(t, agentReservation)
	c.startAgent()
	for _, l := range []net.Listener{webhookReservation, commandReservation, reconcilerReservation} {
		releaseAssembledAddress(t, l)
	}
	c.startBroker()
	return c
}

func (c *chain) startAgent() {
	c.t.Helper()
	svc, err := Start(context.Background(), c.acfg, Options{Docker: c.docker})
	if err != nil {
		c.t.Fatal(err)
	}
	c.svc = svc
}

func (c *chain) stopAgent() {
	if c.svc == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.svc.Close(ctx); err != nil {
		c.t.Error(err)
	}
	c.svc = nil
}

func (c *chain) startBroker() {
	c.t.Helper()
	b, err := broker.Start(context.Background(), c.bcfg, broker.Options{GitHub: c.github, SettleGrace: c.grace, PollInterval: 100 * time.Millisecond})
	if err != nil {
		c.t.Fatal(err)
	}
	c.broker = b
}

func (c *chain) stopBroker() {
	if c.broker == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.broker.Close(ctx); err != nil {
		c.t.Error(err)
	}
	c.broker = nil
}

// manage is the fake upstream manager: it runs the real launch command for a
// forwarded queued job.
func (c *chain) manage(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var e struct {
		Action string `json:"action"`
		Job    struct {
			ID int64 `json:"id"`
		} `json:"workflow_job"`
	}
	if json.Unmarshal(body, &e) != nil {
		c.t.Error("bad forward")
	}
	if e.Action == "queued" {
		name := assembledName(e.Job.ID)
		err := protocol.RunLaunchCommand(r.Context(), []string{"https://github.com/" + assembledRepo.FullName, name, name, strings.Join(assembledLabels, ","), c.acfg.Image},
			func(key string) string { return c.env[key] })
		c.mu.Lock()
		c.started = append(c.started, err)
		c.mu.Unlock()
	}
	w.WriteHeader(http.StatusAccepted)
}

func (c *chain) send(delivery string, body any) int {
	c.t.Helper()
	raw := fixture.JSON(body)
	r, err := http.NewRequest(http.MethodPost, "http://"+c.broker.Webhook.String()+"/github/webhook", strings.NewReader(string(raw)))
	if err != nil {
		c.t.Fatal(err)
	}
	r.Header.Set("X-GitHub-Event", "workflow_job")
	r.Header.Set("X-GitHub-Delivery", delivery)
	r.Header.Set("X-Hub-Signature-256", proof.Sign([]byte("synthetic-webhook-secret"), raw))
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: time.Minute}
	response, err := client.Do(r)
	if err != nil {
		c.t.Fatal(err)
	}
	defer response.Body.Close()
	return response.StatusCode
}

func assembledEvent(action string, job map[string]any) map[string]any {
	repo := assembledRepo
	return map[string]any{"action": action,
		"repository":   map[string]any{"id": repo.ID, "full_name": repo.FullName, "private": true, "visibility": "private", "owner": map[string]any{"id": repo.OwnerID, "type": "Organization"}},
		"installation": map[string]any{"id": repo.InstallationID},
		"workflow_job": job}
}

// queue admits and launches one job, which must end up running.
func (c *chain) queue(job int64) {
	c.t.Helper()
	c.github.Lock()
	c.github.Job = fixture.JobAnswer(1, 500, "queued", 0, "")
	c.github.Runs, c.github.Jobs = map[string][]int64{}, map[int64][]any{}
	c.github.Unlock()
	delivery := "queued-" + strconv.FormatInt(job, 10)
	if code := c.send(delivery, assembledEvent("queued", map[string]any{"id": job, "labels": assembledLabels})); code != http.StatusAccepted {
		c.t.Fatal("queued", job, code, c.github.Calls())
	}
	if l := c.held(); l == nil || l.Phase != protocol.Running || l.Receipt.JobID != job || l.RunnerID != assembledRunner {
		c.t.Fatalf("job %d not running: %+v", job, l)
	}
}

// complete reports job 1 running on its runner, listed on GitHub, then done.
func (c *chain) complete() {
	c.t.Helper()
	name := assembledName(1)
	answer := fixture.JobAnswer(1, 500, "in_progress", assembledRunner, name)
	c.github.Lock()
	c.github.Job = answer
	c.github.Runs["in_progress"], c.github.Jobs[500] = []int64{500}, []any{answer}
	c.github.Runners = []fixture.Runner{{ID: 777, Name: "bystander"}, {ID: assembledRunner, Name: name}, {ID: 778, Name: name + "x"}}
	c.github.Unlock()
	job := map[string]any{"id": 1, "labels": assembledLabels, "run_id": 500, "run_attempt": 1, "runner_id": assembledRunner, "runner_name": name}
	if code := c.send("running", assembledEvent("in_progress", job)); code != http.StatusAccepted {
		c.t.Fatal("in_progress", code)
	}
	job["conclusion"] = "success"
	if code := c.send("completed", assembledEvent("completed", job)); code != http.StatusAccepted {
		c.t.Fatal("completed", code)
	}
}

// failListing makes GitHub's runner list fail, so nothing can settle.
func (c *chain) failListing(fail bool) {
	c.github.Lock()
	defer c.github.Unlock()
	c.github.Override = nil
	if fail {
		c.github.Override = func(route string, out map[string]any) (int, map[string]any) {
			if route != "runners" {
				return 0, nil
			}
			return http.StatusInternalServerError, map[string]any{}
		}
	}
}

func (c *chain) held() *protocol.Lease {
	c.t.Helper()
	s, err := protocol.Open(context.Background(), c.bcfg.Store.Path, c.bcfg.Store.ID)
	if err != nil {
		c.t.Fatal(err)
	}
	defer s.Close()
	l, err := s.Current(context.Background())
	if err != nil {
		c.t.Fatal(err)
	}
	return l
}

func (c *chain) waitFor(what string, ok func() bool) {
	c.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			c.t.Fatal("timed out waiting for ", what, c.held(), c.github.Calls())
		}
	}
}

func (c *chain) waitRetired() {
	c.t.Helper()
	c.waitFor("retirement", func() bool { return c.held() == nil })
}

// waitCleaned waits until the agent has removed the job's containers and
// volume while GitHub still cannot settle it, and the lease is held.
func (c *chain) waitCleaned() {
	c.t.Helper()
	c.waitFor("local cleanup", func() bool {
		st := c.h.state()
		l := c.held()
		return len(st.Containers) == 0 && len(st.Volumes) == 0 && l != nil && l.Phase == protocol.Quarantined && c.github.Count("/actions/runners") > 0
	})
}

func (c *chain) deletes() []string {
	var out []string
	for _, call := range c.github.Calls() {
		if strings.HasPrefix(call, "DELETE ") {
			out = append(out, call)
		}
	}
	return out
}

// onlyRunnerDeleted requires that the lease's runner was the single DELETE.
func (c *chain) onlyRunnerDeleted() {
	c.t.Helper()
	c.github.Lock()
	deleted := slices.Clone(c.github.Deleted)
	c.github.Unlock()
	want := "DELETE /repos/haichi-co/repo/actions/runners/" + strconv.Itoa(assembledRunner)
	if !slices.Equal(deleted, []int64{assembledRunner}) || !slices.Equal(c.deletes(), []string{want}) {
		c.t.Fatal("deletes", deleted, c.deletes())
	}
}

// requireDaemonEmpty requires that nothing at all is left on the fake daemon.
func (c *chain) requireDaemonEmpty() {
	c.t.Helper()
	if st := c.h.state(); len(st.Containers) != 0 || len(st.Volumes) != 0 {
		c.t.Fatalf("daemon holds job 1 leftovers: %d containers, %d volumes", len(st.Containers), len(st.Volumes))
	}
}

// requireOnlyJob requires every object on the daemon to be the given job's.
func (c *chain) requireOnlyJob(job int64) {
	c.t.Helper()
	st := c.h.state()
	if len(st.Containers) == 0 || len(st.Volumes) == 0 {
		c.t.Fatalf("job %d has no objects: %+v", job, st)
	}
	for _, x := range st.Containers {
		if !strings.HasPrefix(x.Name, assembledName(job)) {
			c.t.Fatal("foreign container ", x.Name)
		}
	}
	for _, v := range st.Volumes {
		if v.Name != assembledName(job) {
			c.t.Fatal("foreign volume ", v.Name)
		}
	}
}

func (c *chain) requireTokens(n int) {
	c.t.Helper()
	if got := c.github.Count("/registration-token"); got != n {
		c.t.Fatal("registration tokens ", got, " want ", n)
	}
}

// settledThenSecondJob ends every scenario: the lease is retired, the daemon
// is empty, the runner was the only deletion and job 2 runs.
func (c *chain) settledThenSecondJob() {
	c.t.Helper()
	c.waitRetired()
	c.requireDaemonEmpty()
	c.onlyRunnerDeleted()
	c.requireTokens(1)
	c.queue(2)
	c.requireOnlyJob(2)
	c.onlyRunnerDeleted()
	c.requireTokens(2)
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, err := range c.started {
		if err != nil {
			c.t.Fatal("launch ", i, err)
		}
	}
}

func TestAssembledTwoJobsInARow(t *testing.T) {
	c := newChain(t)
	c.queue(1)
	c.requireOnlyJob(1)
	c.requireTokens(1)
	c.complete()
	c.settledThenSecondJob()
}

// The broker stops while the lease waits for GitHub: the agent has already
// cleaned locally, and the next process settles the lease.
func TestAssembledBrokerRestartWhileSettling(t *testing.T) {
	c := newChain(t)
	c.queue(1)
	c.failListing(true)
	c.complete()
	c.waitCleaned()
	if got := c.deletes(); len(got) != 0 {
		t.Fatal("deleted while GitHub failed ", got)
	}
	c.stopBroker()
	c.failListing(false)
	c.startBroker()
	c.settledThenSecondJob()
}

// The agent restarts after local cleanup and before settlement. Its journal
// holds the cleaned record, so no further Docker effect happens and the stored
// proof is reused for the broker that fences it next.
func TestAssembledAgentRestartAfterLocalCleanup(t *testing.T) {
	c := newChain(t)
	c.queue(1)
	c.failListing(true)
	c.complete()
	c.waitCleaned()
	c.stopBroker()
	c.stopAgent()
	effects := len(c.h.mutating())
	c.startAgent()
	c.failListing(false)
	c.startBroker()
	c.waitRetired()
	if got := len(c.h.mutating()); got != effects {
		t.Fatal("docker effects after the agent restart ", got-effects)
	}
	c.settledThenSecondJob()
}

// failFirstToken makes GitHub answer 500 to the first registration-token
// request only.
func (c *chain) failFirstToken() {
	c.github.Lock()
	defer c.github.Unlock()
	failed := false
	c.github.Override = func(route string, out map[string]any) (int, map[string]any) {
		if route != "registration" || failed {
			return 0, nil
		}
		failed = true
		return http.StatusInternalServerError, map[string]any{}
	}
}

// queueRefused sends job 1 while the first token request fails: the launch is
// refused, nothing was ever configured, and no runner exists to delete.
func (c *chain) queueRefused(job int64) {
	c.t.Helper()
	c.github.Lock()
	c.github.Job = fixture.JobAnswer(1, 500, "queued", 0, "")
	c.github.Runs, c.github.Jobs = map[string][]int64{}, map[int64][]any{}
	c.github.Unlock()
	if code := c.send("queued-"+strconv.FormatInt(job, 10), assembledEvent("queued", map[string]any{"id": job, "labels": assembledLabels})); code != http.StatusAccepted {
		c.t.Fatal("queued", job, code, c.github.Calls())
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.started) != 1 || c.started[0] == nil {
		c.t.Fatal("launch 1 must fail ", c.started)
	}
}

// slotFreesThenSecondJob: the unconfigured lease settles without any GitHub
// deletion, and job 2 runs with exactly two token requests in total.
func (c *chain) slotFreesThenSecondJob() {
	c.t.Helper()
	c.waitRetired()
	c.requireDaemonEmpty()
	if got := c.deletes(); len(got) != 0 {
		c.t.Fatal("deleted ", got)
	}
	c.requireTokens(1)
	c.queue(2)
	c.requireOnlyJob(2)
	c.requireTokens(2)
	if got := c.deletes(); len(got) != 0 {
		c.t.Fatal("deleted ", got)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.started) != 2 || c.started[0] == nil || c.started[1] != nil {
		c.t.Fatal("launches ", c.started)
	}
}

// A GitHub hiccup on the registration token must not block the slot: the agent
// never configured the lease, so its cleanup is proved locally.
func TestAssembledFailedTokenRequestFreesSlot(t *testing.T) {
	c := newChain(t)
	c.failFirstToken()
	c.queueRefused(1)
	c.slotFreesThenSecondJob()
}

// The same when the broker restarts while the slot is still held.
func TestAssembledFailedTokenRequestFreesSlotAfterBrokerRestart(t *testing.T) {
	c := newChain(t)
	c.stopBroker()
	c.grace = time.Hour
	c.startBroker()
	c.failFirstToken()
	c.queueRefused(1)
	if c.held() == nil {
		t.Fatal("slot freed before the restart")
	}
	c.stopBroker()
	c.grace = 50 * time.Millisecond
	c.startBroker()
	c.slotFreesThenSecondJob()
}

// TestAssembledRebootSettles is a server reboot during a job: the daemon keeps
// the listener's container, stopped. Recovery through the broker, mTLS agent
// service, durable agent journal, Docker backend and fake daemon removes it and
// runs the normal GitHub grace settlement, with no manual step.
func TestAssembledRebootSettles(t *testing.T) {
	c := newChain(t)
	c.queue(1)
	c.requireOnlyJob(1)
	c.github.Lock()
	c.github.Runners = []fixture.Runner{{ID: assembledRunner, Name: assembledName(1)}}
	c.github.Unlock()
	c.failListing(true)

	c.stopBroker()
	c.stopAgent()
	c.requireOnlyJob(1)
	c.exitContainers()
	effects := len(c.h.mutating())

	c.startAgent()
	if got := len(c.h.mutating()); got != effects {
		t.Fatalf("Docker mutation during agent recovery: got %d, want %d", got-effects, 0)
	}
	c.startBroker()

	// Recovery must use the durable running receipt to clean local runtime
	// state. Keep GitHub unavailable until cleanup is visible so the test proves
	// registration absence is still required before the grace settlement.
	c.waitCleaned()
	c.failListing(false)
	c.waitRetired()
	c.requireDaemonEmpty()
	c.onlyRunnerDeleted()
	c.requireTokens(1)

	// A fresh delivery for the already retired job must not mint another
	// token, create a runner, or occupy the released slot.
	c.github.Lock()
	c.github.Job = fixture.JobAnswer(1, 500, "queued", 0, "")
	c.github.Runs, c.github.Jobs = map[string][]int64{}, map[int64][]any{}
	c.github.Unlock()
	c.mu.Lock()
	beforeStarted := len(c.started)
	c.mu.Unlock()
	_ = c.send("queued-1-replay", assembledEvent("queued", map[string]any{"id": 1, "labels": assembledLabels}))
	c.requireTokens(1)
	if c.held() != nil {
		t.Fatal("replayed job reacquired the retired slot", c.held())
	}
	c.mu.Lock()
	replayedStarts := len(c.started)
	c.mu.Unlock()
	if replayedStarts != beforeStarted {
		t.Fatal("replayed job launched again")
	}

	c.queue(2)
	c.requireOnlyJob(2)
	c.requireTokens(2)
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, err := range c.started {
		if err != nil {
			t.Fatal("launch ", i, err)
		}
	}
}
