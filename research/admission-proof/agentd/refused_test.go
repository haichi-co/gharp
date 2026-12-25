package agentd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"gharp.local/admissionproof/broker"
	"gharp.local/admissionproof/fixture"
	"gharp.local/admissionproof/protocol"
)

// steps are every create and start call of one job, and whether Start (rather
// than Configure) reaches them.
var steps = []struct {
	step    string
	atStart bool
}{
	{"volume create", false},
	{"create cfg", false},
	{"start cfg", false},
	{"create run", true},
	{"start run", true},
}

// launch runs the job up to the step under test and returns its error.
func (h *harness) launch(atStart bool) error {
	h.t.Helper()
	if _, err := h.b.Configure(context.Background(), h.lease, strings.NewReader(canary)); err != nil || !atStart {
		return err
	}
	return h.b.Start(context.Background(), h.lease.Key)
}

func (h *harness) requireEmpty() {
	h.t.Helper()
	if st := h.state(); len(st.Containers) != 0 || len(st.Volumes) != 0 {
		h.t.Fatalf("leftovers %+v", st)
	}
}

func TestRefusedLaunchIsSettled(t *testing.T) {
	for _, s := range steps {
		t.Run(s.step, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			var logs bytes.Buffer
			h.b = newBackend(h.cfg, h.cli, slog.New(slog.NewTextHandler(&logs, nil)))
			h.fence()
			h.faults(fakeFaults{Refuse: []string{s.step}})
			if err := h.launch(s.atStart); !errors.Is(err, protocol.ErrRefused) {
				t.Fatal(err)
			}
			if got := logs.String(); !strings.Contains(got, "start refused") || !strings.Contains(got, "request=request-1") || strings.Contains(got, "synthetic-refusal") || strings.Contains(got, canary) {
				t.Fatal("log ", got)
			}
			h.faults(fakeFaults{})
			p, err := h.b.Cleanup(context.Background(), h.owner, h.lease)
			if err != nil || !p.StartsSettled || !p.RuntimeExited || !p.BootstrapExited || p.RegistrationAbsent || p.NoFutureRegistration {
				t.Fatalf("%+v %v", p, err)
			}
			h.requireEmpty()
		})
	}
}

// Every case here is a failed call whose outcome stays unknown.
func TestUnprovenRefusalStaysQuarantined(t *testing.T) {
	cases := map[string]fakeFaults{
		"not the daemon's answer":  {Refuse: []string{"start run"}, RefuseText: "error during connect: connection reset"},
		"answer mid-line":          {Refuse: []string{"start run"}, RefuseText: "warning: Error response from daemon: x"},
		"listener ran":             {EffectThenRefuse: []string{"start run"}},
		"configure ran":            {EffectThenRefuse: []string{"start cfg"}},
		"configure container made": {EffectThenRefuse: []string{"create cfg"}},
		"listener container made":  {EffectThenRefuse: []string{"create run"}},
		"inspect fails":            {Refuse: []string{"start run"}, FailRan: true},
		"another container":        {Refuse: []string{"start run"}, OtherID: true},
		"restart policy":           {Refuse: []string{"start run"}, Restart: "always"},
		"status":                   {Refuse: []string{"start run"}, Ran: map[string]any{"Status": "exited"}},
		"running":                  {Refuse: []string{"start run"}, Ran: map[string]any{"Running": true}},
		"has a process":            {Refuse: []string{"start run"}, Ran: map[string]any{"Pid": 7}},
		"no process field":         {Refuse: []string{"start run"}, Ran: map[string]any{"Pid": nil}},
		"has started":              {Refuse: []string{"start run"}, Ran: map[string]any{"StartedAt": "2026-01-01T00:00:00Z"}},
		"no start field":           {Refuse: []string{"start run"}, Ran: map[string]any{"StartedAt": nil}},
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.fence()
			h.faults(f)
			atStart := strings.HasSuffix(strings.Join(append(f.Refuse, f.EffectThenRefuse...), ""), "run")
			if err := h.launch(atStart); !errors.Is(err, protocol.ErrQuarantined) || errors.Is(err, protocol.ErrRefused) {
				t.Fatal(err)
			}
			h.faults(fakeFaults{})
			p, err := h.b.Cleanup(context.Background(), h.owner, h.lease)
			if err != nil || p.StartsSettled || p.RuntimeExited || p.BootstrapExited {
				t.Fatalf("%+v %v", p, err)
			}
		})
	}
}

// The inventory after a refused creation is the proof: if it cannot be read, or
// holds a stranger, there is none.
func TestRefusedCreationNeedsACleanInventory(t *testing.T) {
	for name, spoil := range map[string]func(*harness){
		"unreadable": func(h *harness) { h.faults(fakeFaults{Refuse: []string{"create cfg"}, FailList: true}) },
		"stranger": func(h *harness) {
			h.seed(func(s *fakeState) { s.Volumes = append(s.Volumes, &fakeVolume{Name: "stranger", Driver: "local"}) })
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.fence()
			h.faults(fakeFaults{Refuse: []string{"create cfg"}})
			h.b = newBackend(h.cfg, hookRunner{h.cli, func(a []string) {
				if a[0] == "create" {
					spoil(h)
				}
			}}, nil)
			h.fence()
			if _, err := h.b.Configure(context.Background(), h.lease, strings.NewReader(canary)); errors.Is(err, protocol.ErrRefused) || !errors.Is(err, protocol.ErrQuarantined) {
				t.Fatal(err)
			}
		})
	}
}

func (h *harness) agent(b protocol.Agent, provision bool) *protocol.DurableAgent {
	h.t.Helper()
	open := protocol.OpenAgent
	if provision {
		open = protocol.ProvisionAgent
	}
	a, err := open(context.Background(), h.cfg.Store.Path, h.cfg.Store.ID, h.cfg.Policy(), b, time.Now, 30*time.Second)
	// A parallel test's child holds the closed journal's lock until it execs.
	for i := 0; i < 100 && errors.Is(err, protocol.ErrBusy); i++ {
		time.Sleep(10 * time.Millisecond)
		a, err = open(context.Background(), h.cfg.Store.Path, h.cfg.Store.ID, h.cfg.Policy(), b, time.Now, 30*time.Second)
	}
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = a.Close() })
	return a
}

// drive runs the job through the durable agent up to the step under test.
func (h *harness) drive(a *protocol.DurableAgent, atStart bool) error {
	h.t.Helper()
	ctx := context.Background()
	if _, err := a.Fence(ctx, h.owner, nil); err != nil {
		h.t.Fatal(err)
	}
	h.lease.TokenExpiresUnix = time.Now().Add(time.Minute).Unix()
	if _, err := a.Configure(ctx, h.lease, strings.NewReader(canary)); err != nil || !atStart {
		return err
	}
	return a.Start(ctx, h.lease.Key)
}

// reopen models a new agent process and a broker that fences it.
func (h *harness) reopen(old *protocol.DurableAgent) *protocol.DurableAgent {
	h.t.Helper()
	if err := old.Close(); err != nil {
		h.t.Fatal(err)
	}
	h.restart()
	a := h.agent(h.b, false)
	h.owner.Epoch++
	if _, err := a.Fence(context.Background(), h.owner, &h.lease); err != nil {
		h.t.Fatal(err)
	}
	return a
}

// requireSettles cleans up, then repeats it across another restart, as a broker
// that lost the answer before retiring the lease would.
func (h *harness) requireSettles(a *protocol.DurableAgent) {
	h.t.Helper()
	for range 2 {
		p, err := a.Cleanup(context.Background(), h.owner, h.lease)
		if err != nil || !p.StartsSettled || !p.RuntimeExited || !p.BootstrapExited || p.RegistrationAbsent || p.NoFutureRegistration || p.Owner != h.owner {
			h.t.Fatalf("%+v %v", p, err)
		}
		h.requireEmpty()
		a = h.reopen(a)
	}
}

func TestRefusedLaunchSurvivesAgentRestart(t *testing.T) {
	for _, s := range steps {
		t.Run(s.step, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			a := h.agent(h.b, true)
			h.faults(fakeFaults{Refuse: []string{s.step}})
			if err := h.drive(a, s.atStart); !errors.Is(err, protocol.ErrQuarantined) {
				t.Fatal(err)
			}
			h.faults(fakeFaults{})
			h.requireSettles(h.reopen(a))
		})
	}
}

// A removal that fails holds the slot, and neither it nor a restart in the
// middle of cleanup loses the proof.
func TestRefusedLaunchFailedRemoval(t *testing.T) {
	for name, c := range map[string]struct {
		step, container string
	}{
		"configure": {"start cfg", cfgSuffix},
		"listener":  {"start run", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			a := h.agent(h.b, true)
			h.faults(fakeFaults{Refuse: []string{c.step}})
			if err := h.drive(a, c.container == ""); err == nil {
				t.Fatal("launched")
			}
			stuck := fakeFaults{Stubborn: []string{h.lease.Manifest.Request.ContainerName + c.container}}
			h.faults(stuck)
			for range 2 {
				if p, err := a.Cleanup(context.Background(), h.owner, h.lease); !errors.Is(err, protocol.ErrQuarantined) || p.StartsSettled {
					t.Fatalf("%+v %v", p, err)
				}
				a = h.reopen(a)
			}
			h.faults(fakeFaults{})
			h.requireSettles(a)
		})
	}
}

// crashing dies after the backend returns, before the agent records anything.
// The journal it leaves is the same as after a death during the Docker call.
type crashing struct{ protocol.Agent }

func (c crashing) Configure(ctx context.Context, l protocol.Lease, r io.Reader) (protocol.BootstrapProof, error) {
	p, err := c.Agent.Configure(ctx, l, r)
	if err != nil {
		panic(err)
	}
	return p, nil
}
func (c crashing) Start(ctx context.Context, k protocol.Key) error {
	if err := c.Agent.Start(ctx, k); err != nil {
		panic(err)
	}
	return nil
}

func TestCrashBeforeRefusalIsRecordedStaysQuarantined(t *testing.T) {
	for _, s := range steps {
		t.Run(s.step, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			a := h.agent(crashing{h.b}, true)
			h.faults(fakeFaults{Refuse: []string{s.step}})
			func() {
				defer func() {
					if err, ok := recover().(error); !ok || !errors.Is(err, protocol.ErrRefused) {
						t.Fatal("did not die on the refusal")
					}
				}()
				_ = h.drive(a, s.atStart)
			}()
			h.faults(fakeFaults{})
			a = h.reopen(a)
			for range 2 {
				if p, err := a.Cleanup(context.Background(), h.owner, h.lease); !errors.Is(err, protocol.ErrQuarantined) || p.StartsSettled {
					t.Fatalf("%+v %v", p, err)
				}
				a = h.reopen(a)
			}
		})
	}
}

// The request can expire while the proof is read, or after the backend answers.
// Neither is a refusal.
func TestExpiredRequestIsNotARefusal(t *testing.T) {
	t.Run("during the proof", func(t *testing.T) {
		h := newHarness(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		h.b = newBackend(h.cfg, afterRunner{h.cli, func(args []string) {
			if slices.Contains(args, neverRanFormat) {
				cancel()
			}
		}}, nil)
		h.fence()
		h.configure()
		h.faults(fakeFaults{Refuse: []string{"start run"}})
		if err := h.b.Start(ctx, h.lease.Key); errors.Is(err, protocol.ErrRefused) || !errors.Is(err, protocol.ErrQuarantined) {
			t.Fatal(err)
		}
	})
	t.Run("after the backend", func(t *testing.T) {
		h := newHarness(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		a := h.agent(expiring{h.b, cancel}, true)
		if _, err := a.Fence(ctx, h.owner, nil); err != nil {
			t.Fatal(err)
		}
		h.lease.TokenExpiresUnix = time.Now().Add(time.Minute).Unix()
		if _, err := a.Configure(ctx, h.lease, strings.NewReader(canary)); err != nil {
			t.Fatal(err)
		}
		h.faults(fakeFaults{Refuse: []string{"start run"}})
		if err := a.Start(ctx, h.lease.Key); err == nil {
			t.Fatal("started")
		}
		h.faults(fakeFaults{})
		a = h.reopen(a)
		if p, err := a.Cleanup(context.Background(), h.owner, h.lease); !errors.Is(err, protocol.ErrQuarantined) || p.StartsSettled {
			t.Fatalf("%+v %v", p, err)
		}
	})
}

type afterRunner struct {
	next  dockerRunner
	after func([]string)
}

func (r afterRunner) Run(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	out, err := r.next.Run(ctx, stdin, args...)
	r.after(args)
	return out, err
}

type expiring struct {
	protocol.Agent
	cancel func()
}

func (e expiring) Start(ctx context.Context, k protocol.Key) error {
	err := e.Agent.Start(ctx, k)
	e.cancel()
	return err
}

// dyingCleanup dies after the backend has removed everything, before the agent
// journals "cleaned".
type dyingCleanup struct{ *Backend }

func (d dyingCleanup) CleanupAfterStart(ctx context.Context, o protocol.Owner, l protocol.Lease) (protocol.ExitProof, error) {
	p, err := d.Backend.CleanupAfterStart(ctx, o, l)
	if err != nil {
		return p, err
	}
	panic("died")
}

func TestCrashAfterRemovalKeepsTheProof(t *testing.T) {
	h := newHarness(t)
	a := h.agent(dyingCleanup{h.b}, true)
	h.faults(fakeFaults{Refuse: []string{"start run"}})
	if err := h.drive(a, true); err == nil {
		t.Fatal("started")
	}
	h.faults(fakeFaults{})
	func() {
		defer func() {
			if recover() != "died" {
				t.Fatal("did not die")
			}
		}()
		_, _ = a.Cleanup(context.Background(), h.owner, h.lease)
	}()
	h.requireEmpty()
	h.requireSettles(h.reopen(a))
}

// refusedChain sends job 1 while the daemon refuses the step. A runner is
// registered, and listed by GitHub, only when the step is the listener's.
func refusedChain(t *testing.T, step string, f fakeFaults) *chain {
	t.Helper()
	c := newChain(t)
	if strings.HasSuffix(step, "run") {
		c.github.Lock()
		c.github.Runners = []fixture.Runner{{ID: assembledRunner, Name: assembledName(1)}}
		c.github.Unlock()
	}
	f.Refuse = []string{step}
	c.h.faults(f)
	c.queueRefused(1)
	return c
}

// freesThenSecondJob needs no manual step: the slot frees by itself and job 2
// runs. Only the refused job's own registration may be deleted.
func (c *chain) freesThenSecondJob(registered bool) {
	c.t.Helper()
	c.waitRetired()
	c.requireDaemonEmpty()
	if registered {
		c.onlyRunnerDeleted()
	} else if got := c.deletes(); len(got) != 0 {
		c.t.Fatal("deleted ", got)
	}
	tokens := c.github.Count("/registration-token")
	c.queue(2)
	c.requireOnlyJob(2)
	c.requireTokens(tokens + 1)
}

func TestAssembledRefusedStartFreesSlot(t *testing.T) {
	for _, s := range steps {
		t.Run(s.step, func(t *testing.T) {
			c := refusedChain(t, s.step, fakeFaults{})
			c.h.faults(fakeFaults{})
			c.freesThenSecondJob(s.atStart)
		})
	}
}

// Both processes restart while a failing removal still holds the slot.
func TestAssembledRefusedStartFreesSlotAfterRestarts(t *testing.T) {
	c := refusedChain(t, "start run", fakeFaults{Stubborn: []string{assembledName(1)}})
	if c.held() == nil {
		t.Fatal("slot freed while the container remains")
	}
	c.stopBroker()
	c.stopAgent()
	c.startAgent()
	// Recovery cannot clean yet, so the broker refuses to start, as today.
	if b, err := broker.Start(context.Background(), c.bcfg, broker.Options{GitHub: c.github, SettleGrace: c.grace, PollInterval: 100 * time.Millisecond}); err == nil {
		_ = b.Close(context.Background())
		t.Fatal("broker started over a container it cannot remove")
	}
	if c.held() == nil {
		t.Fatal("slot freed while the container remains")
	}
	c.h.faults(fakeFaults{})
	c.startBroker()
	c.freesThenSecondJob(true)
}
