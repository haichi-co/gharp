package protocol

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log"
	"net"
	"strings"
	"testing"
	"time"
)

func TestReconcilerProjectionRequiresFullSettlement(t *testing.T) {
	f, command, q := commandFixture(t)
	ctx := context.Background()
	if err := command.Launch(ctx, f.owner, q, "reconcile", "reconcile"); err != nil {
		t.Fatal(err)
	}
	a, err := NewReconcilerAdapter(f.supervisor, f.owner, "fixture-")
	if err != nil {
		t.Fatal(err)
	}
	if exists, err := a.Inspect(ctx, q.ContainerName); err != nil || !exists {
		t.Fatal("held claim missing")
	}
	claims, err := a.List(ctx, "fixture-")
	if err != nil || len(claims) != 1 || claims[0].Name != q.ContainerName || claims[0].BoundAtUnix != f.now.Unix() {
		t.Fatal("bound-time projection invalid")
	}
	if err := a.Remove(ctx, q.ContainerName); err != ErrQuarantined || f.agent.cleanups != 0 {
		t.Fatal("healthy claim authorized removal", err)
	}
	held, err := f.store.Current(ctx)
	if err != nil || held == nil {
		t.Fatal("healthy claim lost", err)
	}
	if err = f.store.Quarantine(ctx, f.owner, held.Key); err != nil {
		t.Fatal(err)
	}
	f.agent.uncertainCleanup = true
	if err := a.Remove(ctx, q.ContainerName); err == nil {
		t.Fatal("uncertain cleanup reported success")
	}
	if exists, err := a.Inspect(ctx, q.ContainerName); err != nil || !exists {
		t.Fatal("uncertain lease reported gone")
	}
	f.agent.uncertainCleanup = false
	if err := a.Remove(ctx, q.ContainerName); err != nil {
		t.Fatal(err)
	}
	if exists, err := a.Inspect(ctx, q.ContainerName); err != nil || exists {
		t.Fatal("settled claim not gone")
	}
	if claims, err = a.List(ctx, "fixture-"); err != nil || len(claims) != 0 {
		t.Fatal("terminal claim listed")
	}
	before := f.agent.cleanups
	if err := a.Remove(ctx, q.ContainerName); err != nil || f.agent.cleanups != before {
		t.Fatal("terminal remove repeated effect")
	}
	reopened, err := Open(ctx, f.path, storeID)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	sup := *f.supervisor
	sup.Store = reopened
	owner, err := sup.Recover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := NewReconcilerAdapter(&sup, owner, "fixture-")
	if err != nil {
		t.Fatal(err)
	}
	if exists, err := restored.Inspect(ctx, q.ContainerName); err != nil || exists {
		t.Fatal("terminal identity lost after reopen")
	}
	if _, err = a.List(ctx, "fixture-"); err != ErrFenced {
		t.Fatal("old reconciliation owner not fenced")
	}
}
func TestReconcilerUnknownNamespaceAndDrainRace(t *testing.T) {
	f, command, q := commandFixture(t)
	ctx := context.Background()
	if err := command.Launch(ctx, f.owner, q, "first", "first"); err != nil {
		t.Fatal(err)
	}
	a, _ := NewReconcilerAdapter(f.supervisor, f.owner, "fixture-")
	for _, name := range []string{"other-4-1234abcd", "fixture-99-1234abcd", "fixture-4-nothexid", "../../host"} {
		if _, err := a.Inspect(ctx, name); err == nil {
			t.Fatal("unknown object reported known")
		}
		if err := a.Remove(ctx, name); err == nil {
			t.Fatal("unknown object removed")
		}
	}
	if _, err := a.List(ctx, "fixture"); err == nil {
		t.Fatal("prefix expansion accepted")
	}
	old, err := f.store.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.supervisor.Drain(ctx, f.owner); err != nil {
		t.Fatal(err)
	}
	r := testReceipt(5)
	r.LabelsDigest, _ = LabelDigest(strings.Split(q.Labels, ","))
	if err = f.store.Admit(ctx, f.owner, r); err != nil {
		t.Fatal(err)
	}
	q.RunnerName = "fixture-5-1234abcd"
	q.ContainerName = q.RunnerName
	f.value = []byte(tokenCanary)
	if err = command.Launch(ctx, f.owner, q, "second", "second"); err != nil {
		t.Fatal(err)
	}
	before := f.agent.cleanups
	if err = f.supervisor.DrainKey(ctx, f.owner, old.Key); err != ErrPhase || f.agent.cleanups != before {
		t.Fatal("stale remove drained successor")
	}
	held, err := f.store.Current(ctx)
	if err != nil || held == nil || held.Key.RequestID != "second" || held.Phase != Running {
		t.Fatal("successor changed by stale remove")
	}
}
func TestReconcilerUnsupportedCommandsDoNotLoadCredentials(t *testing.T) {
	for _, args := range [][]string{{"run", "--privileged"}, {"system", "prune"}, {"rm", "-f", "name", "extra"}, {"inspect", "--format={{json .}}", "name"}, {"ps"}, {"exec", "name", "sh"}} {
		lookups := 0
		var out, errout bytes.Buffer
		code := RunReconcilerCommand(context.Background(), args, func(string) string { lookups++; return "" }, &out, &errout)
		if code != 2 || lookups != 0 || out.Len() != 0 || strings.Contains(errout.String(), "No such") {
			t.Fatal("unsupported command granted authority")
		}
	}
}

func TestReconcilerEndpointRejectsWrongRoleAndTokenFrames(t *testing.T) {
	x := newCommandTransportFixture(t)
	ctx := context.Background()
	if err := x.remote.Launch(ctx, x.request, "endpoint", "endpoint"); err != nil {
		t.Fatal(err)
	}
	adapter, err := NewReconcilerAdapter(x.supervisor, x.f.owner, "fixture-")
	if err != nil {
		t.Fatal(err)
	}
	sc := TransportConfig{x.ca.leaf(t, "reconcile.test"), x.ca.pool, "manager.test", time.Second}
	server, err := NewReconcilerServer(sc, adapter)
	if err != nil {
		t.Fatal(err)
	}
	server.ErrorLog = log.New(io.Discard, "", 0)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(tls.NewListener(l, server.TLSConfig)) }()
	defer func() { _ = server.Close(); <-done }()
	cc := x.config
	cc.PeerName = "reconcile.test"
	endpoint := "https://" + l.Addr().String()
	remote, err := NewRemoteReconciler(endpoint, cc)
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	body, _ := json.Marshal(reconcileRequest{1, "remove", x.request.ContainerName})
	invalid := strings.TrimSuffix(string(body), "}") + `,"Token":"` + tokenCanary + `"}`
	response, err := remote.rpc.client.Post(endpoint+"/reconcile/v1", "application/json", strings.NewReader(invalid))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if response.StatusCode != 400 || bytes.Contains(out, []byte(tokenCanary)) {
		t.Fatal("token frame accepted or leaked")
	}
	response, err = remote.rpc.client.Post(endpoint+"/agent/v2", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode == 200 {
		t.Fatal("agent route exposed")
	}
	cc.Certificate = x.ca.leaf(t, "supervisor.test")
	wrong, err := NewRemoteReconciler(endpoint, cc)
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Close()
	if _, err = wrong.call(ctx, "remove", x.request.ContainerName); err == nil {
		t.Fatal("wrong-role certificate accepted")
	}
	held, err := x.f.store.Current(ctx)
	if err != nil || held == nil || held.Phase != Running {
		t.Fatal("denied request changed active lease")
	}
}
