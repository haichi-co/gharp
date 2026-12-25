package agentd

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gharp.local/admissionproof/broker"
	"gharp.local/admissionproof/protocol"
)

// exitContainers stops every container on the fake daemon, as a reboot does.
func (c *chain) exitContainers() {
	c.t.Helper()
	st := c.h.state()
	for _, x := range st.Containers {
		x.Status = "exited"
	}
	raw, _ := json.Marshal(st)
	if err := os.WriteFile(filepath.Join(c.h.dir, "state.json"), raw, 0o600); err != nil {
		c.t.Fatal(err)
	}
}

// githubDown makes every GitHub request fail until the returned call.
func (c *chain) githubDown() (up func()) {
	c.github.Lock()
	defer c.github.Unlock()
	c.github.Override = func(string, map[string]any) (int, map[string]any) {
		return http.StatusBadGateway, map[string]any{}
	}
	return func() {
		c.github.Lock()
		defer c.github.Unlock()
		c.github.Override = nil
	}
}

// keeps requires that job 1 still runs, untouched, under the lease it had.
func (c *chain) keeps(before *protocol.Lease, effects int) {
	c.t.Helper()
	c.requireOnlyJob(1)
	if l := c.held(); l == nil || l.Key != before.Key || l.Phase != protocol.Running {
		c.t.Fatalf("lease %+v", l)
	}
	if got := len(c.h.mutating()); got != effects {
		c.t.Fatal("docker effects on a running job ", got-effects)
	}
}

// polls waits until GitHub has been asked for n more installations.
func (c *chain) polls(n int) {
	c.t.Helper()
	const route = "GET /app/installations/30"
	count := func() (total int) {
		for _, call := range c.github.Calls() {
			if call == route {
				total++
			}
		}
		return
	}
	from := count()
	c.waitFor("polls", func() bool { return count() >= from+n })
}

func TestAssembledRestartsKeepTheRunningJob(t *testing.T) {
	for name, restart := range map[string]func(*chain){
		"broker": func(c *chain) { c.stopBroker(); c.startBroker() },
		"agent and broker": func(c *chain) {
			c.stopBroker()
			c.stopAgent()
			c.startAgent()
			c.startBroker()
		},
		"twice": func(c *chain) {
			for range 2 {
				c.stopBroker()
				c.stopAgent()
				c.startAgent()
				c.startBroker()
			}
		},
		"broker while GitHub is down": func(c *chain) {
			up := c.githubDown()
			c.stopBroker()
			c.startBroker()
			c.polls(4)
			up()
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := newChain(t)
			c.queue(1)
			before, effects := c.held(), len(c.h.mutating())
			restart(c)
			c.polls(3)
			c.keeps(before, effects)
			// The new owner still sees the job end and frees the slot.
			c.complete()
			c.settledThenSecondJob()
		})
	}
}

// GitHub unavailable for many polls changes nothing about a running job.
func TestAssembledGitHubOutageKeepsTheRunningJob(t *testing.T) {
	c := newChain(t)
	c.queue(1)
	before, effects := c.held(), len(c.h.mutating())
	up := c.githubDown()
	c.polls(8)
	c.keeps(before, effects)
	up()
	c.complete()
	c.settledThenSecondJob()
}

// While the agent cannot tell whether the listener runs, the broker does not
// start and nothing is touched.
func TestAssembledUnknownRuntimeStartsNothing(t *testing.T) {
	c := newChain(t)
	c.queue(1)
	before, effects := c.held(), len(c.h.mutating())
	c.stopBroker()
	c.h.faults(fakeFaults{FailList: true})
	b, err := broker.Start(context.Background(), c.bcfg, broker.Options{GitHub: c.github, SettleGrace: c.grace, PollInterval: 100 * time.Millisecond})
	if err == nil {
		_ = b.Close(context.Background())
		t.Fatal("started over an unknown runtime")
	}
	c.h.faults(fakeFaults{})
	c.keeps(before, effects)
	c.startBroker()
	c.keeps(before, effects)
	c.complete()
	c.settledThenSecondJob()
}

// After an agent restart the backend has no memory of the launch. A first
// cleanup that fails must still be retried to completion.
func TestAssembledFailedCleanupAfterAgentRestartIsRetried(t *testing.T) {
	c := newChain(t)
	c.queue(1)
	c.stopBroker()
	c.stopAgent()
	c.startAgent()
	c.startBroker()
	c.h.faults(fakeFaults{Stubborn: []string{assembledName(1)}})
	c.complete()
	c.waitFor("failed cleanup", func() bool { l := c.held(); return l != nil && l.Phase == protocol.Quarantined })
	time.Sleep(500 * time.Millisecond)
	if c.held() == nil {
		t.Fatal("retired with the container still there")
	}
	c.h.faults(fakeFaults{})
	c.settledThenSecondJob()
}
