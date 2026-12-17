package protocol

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const tokenCanary = "synthetic-registration-canary-never-a-real-GitHub-token"

type authorityFunc func(context.Context, Receipt) error

func (fn authorityFunc) Check(ctx context.Context, r Receipt) error { return fn(ctx, r) }

type issuerFunc func(context.Context, Receipt) (Secret, error)

func (fn issuerFunc) Mint(ctx context.Context, r Receipt) (Secret, error) { return fn(ctx, r) }

type protocolFixture struct {
	t             *testing.T
	store         *Store
	path          string
	owner         Owner
	supervisor    *Supervisor
	agent         *testAgent
	now           time.Time
	value         []byte
	checks, mints int
	denyCheck     int
	onMint        func()
	issuerErr     error
	expiry        time.Time
}
type testAgent struct {
	f                                                                      *protocolFixture
	epoch                                                                  uint64
	configures, starts, cleanups                                           int
	noUntracked                                                            bool
	badBootstrap, uncertainCleanup, configureError, startError, fenceError bool
	onConfigure, onStart                                                   func()
	useProcesses                                                           bool
}

func newProtocolFixture(t *testing.T) *protocolFixture {
	t.Helper()
	s, path, owner := provision(t)
	f := &protocolFixture{t: t, store: s, path: path, owner: owner, now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), value: []byte(tokenCanary)}
	f.expiry = f.now.Add(time.Hour)
	f.agent = &testAgent{f: f, epoch: owner.Epoch, noUntracked: true}
	auth := authorityFunc(func(ctx context.Context, _ Receipt) error {
		f.checks++
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if f.checks == f.denyCheck {
			return errors.New("synthetic authority denial")
		}
		return nil
	})
	issuer := issuerFunc(func(ctx context.Context, _ Receipt) (Secret, error) {
		f.assertPhase(Minting)
		f.mints++
		if f.onMint != nil {
			f.onMint()
		}
		return Secret{f.value, f.expiry}, f.issuerErr
	})
	sup, err := NewSupervisor(s, auth, issuer, f.agent, func() time.Time { return f.now }, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	f.supervisor = sup
	return f
}
func (f *protocolFixture) assertPhase(expected Phase) {
	f.t.Helper()
	// A separate connection must see the intent before an external-effect mock.
	s, err := Open(context.Background(), f.path, storeID)
	if err != nil {
		f.t.Fatal(err)
	}
	defer s.Close()
	l, err := s.Current(context.Background())
	if err != nil || l == nil || l.Phase != expected {
		f.t.Fatalf("effect before durable %s: %+v %v", expected, l, err)
	}
}
func (a *testAgent) Fence(_ context.Context, o Owner, _ *Lease) (FenceProof, error) {
	if a.fenceError {
		return FenceProof{}, errors.New("uncertain fence")
	}
	if o.StoreID != storeID || o.Epoch < a.epoch {
		return FenceProof{}, ErrFenced
	}
	a.epoch = o.Epoch
	return FenceProof{o, true, a.noUntracked}, nil
}
func (a *testAgent) Configure(ctx context.Context, lease Lease, input io.Reader) (BootstrapProof, error) {
	key := lease.Key
	a.f.assertPhase(Bootstrapping)
	if key.Epoch != a.epoch {
		return BootstrapProof{}, ErrFenced
	}
	a.configures++
	if a.configureError {
		return BootstrapProof{}, errors.New("configure refused before reading")
	}
	if a.useProcesses {
		if err := runProbe(ctx, "bootstrap", key, input); err != nil {
			return BootstrapProof{}, err
		}
	} else {
		data, err := io.ReadAll(input)
		if err != nil {
			return BootstrapProof{}, err
		}
		got := sha256.Sum256(data)
		want := sha256.Sum256([]byte(tokenCanary))
		wipe(data)
		if got != want {
			return BootstrapProof{}, errors.New("wrong synthetic input")
		}
	}
	if a.onConfigure != nil {
		a.onConfigure()
	}
	p := BootstrapProof{key, 1234, true, true, true, true}
	if a.badBootstrap {
		p.TokenRemoved = false
	}
	return p, nil
}
func (a *testAgent) Start(ctx context.Context, key Key) error {
	if key.Epoch != a.epoch {
		return ErrFenced
	}
	a.f.assertPhase(StartRequested)
	for _, v := range a.f.value {
		if v != 0 {
			a.f.t.Fatal("listener started with broker token buffer alive")
		}
	}
	a.starts++
	if a.useProcesses {
		if err := runProbe(ctx, "workload", key, nil); err != nil {
			return err
		}
	}
	if a.onStart != nil {
		a.onStart()
	}
	if a.startError {
		return errors.New("uncertain start response")
	}
	return nil
}
func (a *testAgent) Cleanup(_ context.Context, o Owner, l Lease) (ExitProof, error) {
	if o.Epoch != a.epoch {
		return ExitProof{}, ErrFenced
	}
	a.cleanups++
	p := certificate(o, l)
	if a.uncertainCleanup {
		p.NoFutureRegistration = false
	}
	return p, nil
}

func TestRegistrationProtocolCommitsBeforeEveryEffectAndKeepsSecretsTransient(t *testing.T) {
	f := newProtocolFixture(t)
	f.agent.useProcesses = true
	if err := f.supervisor.Launch(context.Background(), f.owner, 1, "lease-one", "request-one"); err != nil {
		t.Fatal(err)
	}
	if f.mints != 1 || f.agent.configures != 1 || f.agent.starts != 1 {
		t.Fatal("positive flow not exercised")
	}
	for _, b := range f.value {
		if b != 0 {
			t.Fatal("owned token bytes not wiped")
		}
	}
	l, err := f.store.Current(context.Background())
	if err != nil || l.Phase != Running || l.RunnerID != 1234 {
		t.Fatal("running registration state missing", err)
	}
	err = filepath.WalkDir(filepath.Dir(f.path), func(path string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if !d.IsDir() {
			b, e := os.ReadFile(path)
			if e != nil {
				return e
			}
			if strings.Contains(string(b), tokenCanary) {
				t.Fatalf("token persisted in %s", d.Name())
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = f.supervisor.Drain(context.Background(), f.owner); err != nil {
		t.Fatal(err)
	}
	if l, err = f.store.Current(context.Background()); err != nil || l != nil {
		t.Fatal("certified cleanup did not retire")
	}
	if err = f.supervisor.Launch(context.Background(), f.owner, 1, "replay", "replay-request"); !errors.Is(err, ErrReplay) {
		t.Fatal("used receipt retried", err)
	}
}

func TestAuthorityFailuresCannotDeliverOrStart(t *testing.T) {
	for _, cut := range []int{1, 2, 3, 4, 5} {
		t.Run(string(rune('0'+cut)), func(t *testing.T) {
			f := newProtocolFixture(t)
			f.denyCheck = cut
			if err := f.supervisor.Launch(context.Background(), f.owner, 1, "lease-one", "request-one"); !errors.Is(err, ErrQuarantined) {
				t.Fatal(err)
			}
			if cut <= 2 && f.mints != 0 {
				t.Fatal("mint before current authority")
			}
			if cut <= 3 && f.agent.configures != 0 {
				t.Fatal("delivery after authority changed")
			}
			if cut <= 4 && f.agent.starts != 0 {
				t.Fatal("start after authority changed")
			}
			if cut == 5 && f.agent.starts != 1 {
				t.Fatal("fixture did not exercise post-start observation gap")
			}
			if cut > 1 {
				l, err := f.store.Current(context.Background())
				if err != nil || l == nil {
					t.Fatal("unknown effect released lease")
				}
			}
		})
	}
}

func TestExpiredOrInvalidTokenNeverReachesBootstrap(t *testing.T) {
	for _, kind := range []string{"expired", "too-long", "empty", "oversized", "mint-error"} {
		t.Run(kind, func(t *testing.T) {
			f := newProtocolFixture(t)
			switch kind {
			case "expired":
				f.expiry = f.now
			case "too-long":
				f.expiry = f.now.Add(time.Hour + time.Second)
			case "empty":
				f.value = nil
			case "oversized":
				f.value = []byte(strings.Repeat("x", 4097))
			case "mint-error":
				f.issuerErr = errors.New("synthetic private issuer error")
			}
			err := f.supervisor.Launch(context.Background(), f.owner, 1, "lease-one", "request-one")
			if !errors.Is(err, ErrQuarantined) || f.agent.configures != 0 || f.agent.starts != 0 {
				t.Fatal("invalid mint escaped quarantine", err)
			}
			if strings.Contains(err.Error(), "private issuer") {
				t.Fatal("raw issuer error leaked")
			}
			for _, v := range f.value {
				if v != 0 {
					t.Fatal("error path retained token")
				}
			}
		})
	}
}

func TestEpochChangesWhileMintOrConfigureIsInFlightFenceLaterEffects(t *testing.T) {
	for _, cut := range []string{"mint", "configure"} {
		t.Run(cut, func(t *testing.T) {
			f := newProtocolFixture(t)
			takeover := func() {
				owner, err := f.store.Acquire(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				l, err := f.store.Current(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				p, err := f.agent.Fence(context.Background(), owner, l)
				if err != nil {
					t.Fatal(err)
				}
				if err = f.store.AckFence(context.Background(), owner, p); err != nil {
					t.Fatal(err)
				}
			}
			if cut == "mint" {
				f.onMint = takeover
			} else {
				f.agent.onConfigure = takeover
			}
			if err := f.supervisor.Launch(context.Background(), f.owner, 1, "lease-one", "request-one"); !errors.Is(err, ErrFenced) {
				t.Fatal("old owner resumed effect sequence", err)
			}
			if f.agent.starts != 0 || cut == "mint" && f.agent.configures != 0 {
				t.Fatal("old epoch caused later external effect")
			}
			for _, v := range f.value {
				if v != 0 {
					t.Fatal("fenced owner retained token")
				}
			}
		})
	}
}

func TestUnknownBootstrapStartAndRegistrationRemainQuarantined(t *testing.T) {
	for _, cut := range []string{"configure", "bad-bootstrap-proof", "start", "registration-unsettled"} {
		t.Run(cut, func(t *testing.T) {
			f := newProtocolFixture(t)
			switch cut {
			case "configure":
				f.agent.configureError = true
			case "bad-bootstrap-proof":
				f.agent.badBootstrap = true
			case "start":
				f.agent.startError = true
			case "registration-unsettled":
				f.agent.uncertainCleanup = true
			}
			err := f.supervisor.Launch(context.Background(), f.owner, 1, "lease-one", "request-one")
			if cut != "registration-unsettled" && !errors.Is(err, ErrQuarantined) {
				t.Fatal("uncertain effect not retained", err)
			}
			if cut == "registration-unsettled" {
				if err != nil {
					t.Fatal(err)
				}
				f.now = f.now.Add(24 * time.Hour)
				if err = f.supervisor.Drain(context.Background(), f.owner); !errors.Is(err, ErrQuarantined) {
					t.Fatal("token expiry/empty runtime treated as registration settlement")
				}
			}
			if l, err := f.store.Current(context.Background()); err != nil || l == nil {
				t.Fatal("uncertain effect cleared durable lease")
			}
			if err = f.supervisor.Launch(context.Background(), f.owner, 1, "retry", "retry-request"); !errors.Is(err, ErrReplay) {
				t.Fatal("uncertain mint/bootstrap was retried", err)
			}
			if f.mints != 1 {
				t.Fatal("token minted repeatedly")
			}
		})
	}
}

func TestRecoveryDrainsOldIntentWithoutRemintingAndRejectsLateOldStart(t *testing.T) {
	f := newProtocolFixture(t)
	if err := f.supervisor.Launch(context.Background(), f.owner, 1, "lease-one", "request-one"); err != nil {
		t.Fatal(err)
	}
	l, _ := f.store.Current(context.Background())
	oldKey := l.Key
	owner, err := f.supervisor.Recover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if owner.Epoch <= f.owner.Epoch || f.mints != 1 || f.agent.cleanups != 1 {
		t.Fatal("recovery reminted or failed to clean")
	}
	if err = f.agent.Start(context.Background(), oldKey); !errors.Is(err, ErrFenced) || f.agent.starts != 1 {
		t.Fatal("late old start escaped agent fence")
	}
	if err = f.store.Admit(context.Background(), owner, testReceipt(1)); !errors.Is(err, ErrReplay) {
		t.Fatal("recovery erased tombstone")
	}
}

func TestUncertainFenceOrOrphanPreventsNewEpochWork(t *testing.T) {
	for _, kind := range []string{"unknown-fence", "untracked-work"} {
		t.Run(kind, func(t *testing.T) {
			f := newProtocolFixture(t)
			if kind == "unknown-fence" {
				f.agent.fenceError = true
			} else {
				f.agent.noUntracked = false
			}
			owner, err := f.supervisor.Recover(context.Background())
			if !errors.Is(err, ErrQuarantined) {
				t.Fatal(err)
			}
			if err = f.supervisor.Launch(context.Background(), owner, 1, "lease-one", "request-one"); !errors.Is(err, ErrQuarantined) || f.mints != 0 {
				t.Fatal("uncertain agent allowed new token/effect", err)
			}
		})
	}
}

func TestCancellationDuringMintKeepsDurableIntentWithoutDelivery(t *testing.T) {
	f := newProtocolFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.supervisor.Issuer = issuerFunc(func(ctx context.Context, _ Receipt) (Secret, error) {
		f.assertPhase(Minting)
		if _, bounded := ctx.Deadline(); !bounded {
			t.Fatal("issuer received unbounded context")
		}
		cancel()
		<-ctx.Done()
		return Secret{}, ctx.Err()
	})
	if err := f.supervisor.Launch(ctx, f.owner, 1, "lease-one", "request-one"); !errors.Is(err, ErrQuarantined) {
		t.Fatal(err)
	}
	l, err := f.store.Current(context.Background())
	if err != nil || l == nil || l.Phase != Quarantined ||
		l.Key != (Key{f.owner.StoreID, f.owner.Epoch, "lease-one", "request-one"}) ||
		f.agent.configures != 0 || f.agent.starts != 0 || f.agent.cleanups != 0 {
		t.Fatal("cancellation lost the uncertain mint or issued another effect", err)
	}
	if err := f.store.change(context.Background(), &f.owner, func(st *state) error {
		if st.Receipts[1].Drain != "effect" {
			return ErrPhase
		}
		return nil
	}); err != nil {
		t.Fatal("missing durable failure reason", err)
	}
}

func TestSupervisorRejectsMissingDependenciesAndTimeout(t *testing.T) {
	f := newProtocolFixture(t)
	if _, err := NewSupervisor(f.store, f.supervisor.Authority, f.supervisor.Issuer, f.agent, f.supervisor.Now, 0); !errors.Is(err, ErrStore) {
		t.Fatal("missing timeout accepted")
	}
	if _, err := NewSupervisor(nil, f.supervisor.Authority, f.supervisor.Issuer, f.agent, f.supervisor.Now, time.Second); !errors.Is(err, ErrStore) {
		t.Fatal("missing store accepted")
	}
}

func childEnv() []string {
	var result []string
	for _, key := range []string{"SystemRoot", "WINDIR", "PATH", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE", "LANG", "LC_ALL"} {
		if value, ok := os.LookupEnv(key); ok {
			result = append(result, key+"="+value)
		}
	}
	return result
}

type probeResult struct {
	Mode                                            string
	InputExpected, EnvironmentClean, ArgumentsClean bool
}

// TestPrivatePipeHelper executes in an actual child. It never outputs the token.
func TestPrivatePipeHelper(t *testing.T) {
	mode := os.Getenv("GHARP_PIPE_PROBE")
	if mode == "" {
		return
	}
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
	if err != nil {
		t.Fatal("read probe")
	}
	got := sha256.Sum256(data)
	want := sha256.Sum256([]byte(tokenCanary))
	wipe(data)
	cleanEnv, cleanArgs := true, true
	for _, v := range os.Environ() {
		if strings.Contains(v, tokenCanary) {
			cleanEnv = false
		}
	}
	for _, v := range os.Args {
		if strings.Contains(v, tokenCanary) {
			cleanArgs = false
		}
	}
	expected := mode == "bootstrap" && got == want || mode == "workload" && got == sha256.Sum256(nil)
	if !expected || !cleanEnv || !cleanArgs {
		t.Fatal("probe boundary failed")
	}
	result := probeResult{mode, expected, cleanEnv, cleanArgs}
	raw, _ := json.Marshal(result)
	// Go's test harness also prints PASS; emit one identifiable JSON line.
	os.Stdout.Write(append(raw, '\n'))
}

func runProbe(ctx context.Context, mode string, key Key, input io.Reader) error {
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPrivatePipeHelper$", "--", key.LeaseID)
	cmd.Env = append(childEnv(), "GHARP_PIPE_PROBE="+mode, "GORACE=atexit_sleep_ms=0")
	cmd.Stdin = input
	raw, err := cmd.CombinedOutput()
	if err != nil {
		return errors.New("private probe failed")
	}
	if strings.Contains(string(raw), tokenCanary) {
		return errors.New("probe exposed token")
	}
	line := strings.SplitN(string(raw), "\n", 2)[0]
	var p probeResult
	if json.Unmarshal([]byte(line), &p) != nil || p.Mode != mode || !p.InputExpected || !p.EnvironmentClean || !p.ArgumentsClean {
		return errors.New("probe proof invalid")
	}
	return nil
}
