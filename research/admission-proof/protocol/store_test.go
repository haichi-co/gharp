package protocol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	proof "gharp.local/admissionproof"
)

const storeID = "fixture-journal"

func testReceipt(id int64) Receipt {
	return Receipt{JobID: id, AppID: 55, Identity: proof.Identity{OrgID: 10, RepoID: 20, InstallationID: 30, FullName: "fixture-org/repo"}, PolicyRevision: 1, AdmissionDigest: strings.Repeat("a", 64), LabelsDigest: strings.Repeat("b", 64), Image: "fixture.invalid/runner@sha256:" + strings.Repeat("c", 64)}
}
func provision(t *testing.T) (*Store, string, Owner) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "journal.db")
	s, err := Provision(context.Background(), path, storeID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	owner, err := s.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err = s.AckFence(context.Background(), owner, FenceProof{owner, true, true}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{1, 2, 3} {
		if err = s.Admit(context.Background(), owner, testReceipt(id)); err != nil {
			t.Fatal(err)
		}
	}
	return s, path, owner
}
func reserve(t *testing.T, s *Store, o Owner) Lease {
	t.Helper()
	l, e := s.Reserve(context.Background(), o, 1, "lease-one", "request-one")
	if e != nil {
		t.Fatal(e)
	}
	return l
}
func certificate(owner Owner, l Lease) ExitProof {
	return ExitProof{owner, l.Key.LeaseID, l.Key.RequestID, true, true, true, true, true}
}

func TestMissingWrongEmptyCorruptOrUnprovisionedStoreFailsClosed(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "missing.db")
	if _, err := Open(ctx, path, storeID); !errors.Is(err, ErrStore) {
		t.Fatal("missing store opened")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("Open created a missing store")
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, path, storeID); !errors.Is(err, ErrStore) {
		t.Fatal("empty store opened")
	}
	if _, err := Provision(ctx, path, storeID); !errors.Is(err, ErrStore) {
		t.Fatal("existing file reprovisioned")
	}
	if err := os.WriteFile(path, []byte("not a database"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, path, storeID); !errors.Is(err, ErrStore) {
		t.Fatal("corrupt store opened")
	}
	s, valid, _ := provision(t)
	if _, err := Open(ctx, valid, "different-store"); !errors.Is(err, ErrStore) {
		t.Fatal("wrong store identity accepted")
	}
	if _, err := s.db.Exec("UPDATE journal SET state=?", []byte(`{"Epoch":1,"AckEpoch":1,"NoUntrackedWork":true,"Receipts":null}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, valid, storeID); !errors.Is(err, ErrStore) {
		t.Fatal("inconsistent journal accepted")
	}
}

func TestReopenPreservesSpentAndTerminalHistory(t *testing.T) {
	s, path, owner := provision(t)
	ctx := context.Background()
	l := reserve(t, s, owner)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, path, storeID)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	got, err := reopened.Current(ctx)
	if err != nil || got == nil || *got != l {
		t.Fatal("committed lease did not survive close/reopen", err)
	}
	newOwner, err := reopened.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = reopened.AckFence(ctx, newOwner, FenceProof{newOwner, true, true}); err != nil {
		t.Fatal(err)
	}
	if err = reopened.Retire(ctx, newOwner, certificate(newOwner, l)); err != nil {
		t.Fatal(err)
	}
	if err = reopened.Close(); err != nil {
		t.Fatal(err)
	}
	last, err := Open(ctx, path, storeID)
	if err != nil {
		t.Fatal(err)
	}
	defer last.Close()
	if err = last.Admit(ctx, newOwner, testReceipt(1)); !errors.Is(err, ErrReplay) {
		t.Fatal("terminal receipt resurrected after reopen", err)
	}
	if _, err = last.Reserve(ctx, newOwner, 1, "lease-replay", "request-replay"); !errors.Is(err, ErrReplay) {
		t.Fatal("used receipt relaunched", err)
	}
	if _, err = last.Reserve(ctx, newOwner, 2, l.Key.LeaseID, "new-request"); !errors.Is(err, ErrReplay) {
		t.Fatal("lease identity reused", err)
	}
}

func TestTakeoverFencesWritersButNeverFreesLease(t *testing.T) {
	s, _, old := provision(t)
	ctx := context.Background()
	l := reserve(t, s, old)
	current, err := s.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Advance(ctx, old, l.Key, Reserved, Minting, 0); !errors.Is(err, ErrFenced) {
		t.Fatal("old writer mutated state", err)
	}
	if _, err = s.Reserve(ctx, current, 2, "new-lease", "new-request"); !errors.Is(err, ErrQuarantined) {
		t.Fatal("unacknowledged epoch admitted start", err)
	}
	if err = s.AckFence(ctx, current, FenceProof{current, false, true}); !errors.Is(err, ErrQuarantined) {
		t.Fatal("unfenced runtime ack accepted")
	}
	if err = s.AckFence(ctx, current, FenceProof{current, true, true}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Reserve(ctx, current, 2, "new-lease", "new-request"); !errors.Is(err, ErrBusy) {
		t.Fatal("takeover released held lease", err)
	}
	if err = s.Advance(ctx, current, l.Key, Reserved, Minting, 0); !errors.Is(err, ErrFenced) {
		t.Fatal("successor resumed old start intent", err)
	}
	if err = s.Quarantine(ctx, current, l.Key); err != nil {
		t.Fatal(err)
	}
}

func TestExitRequiresEverySettlementAndIdentityField(t *testing.T) {
	for _, field := range []string{"starts", "runtime", "bootstrap", "registration", "future-registration", "lease", "request", "epoch"} {
		t.Run(field, func(t *testing.T) {
			s, _, owner := provision(t)
			l := reserve(t, s, owner)
			p := certificate(owner, l)
			switch field {
			case "starts":
				p.StartsSettled = false
			case "runtime":
				p.RuntimeExited = false
			case "bootstrap":
				p.BootstrapExited = false
			case "registration":
				p.RegistrationAbsent = false
			case "future-registration":
				p.NoFutureRegistration = false
			case "lease":
				p.LeaseID = "other"
			case "request":
				p.RequestID = "other"
			case "epoch":
				p.Owner.Epoch++
			}
			if !errors.Is(s.Retire(context.Background(), owner, p), ErrQuarantined) {
				t.Fatal("incomplete/foreign certificate accepted")
			}
			if held, _ := s.Current(context.Background()); held == nil {
				t.Fatal("uncertain cleanup released slot")
			}
		})
	}
}

func TestInvalidTransitionAndUntrackedWorkDoNotStart(t *testing.T) {
	s, _, owner := provision(t)
	ctx := context.Background()
	if err := s.AckFence(ctx, owner, FenceProof{owner, true, false}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reserve(ctx, owner, 1, "lease-one", "request-one"); !errors.Is(err, ErrQuarantined) {
		t.Fatal("untracked work ignored")
	}
	if err := s.AckFence(ctx, owner, FenceProof{owner, true, true}); err != nil {
		t.Fatal(err)
	}
	l := reserve(t, s, owner)
	if !errors.Is(s.Advance(ctx, owner, l.Key, Reserved, Running, 0), ErrPhase) {
		t.Fatal("bootstrap/start protocol skipped")
	}
	if err := s.Revoke(ctx, owner, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.Admit(ctx, owner, testReceipt(1)); !errors.Is(err, ErrReplay) {
		t.Fatal("revoked receipt replaced")
	}
}

// TestJournalProcessHelper is a real separate process, killed by the parent at
// a durable phase or with an uncommitted transaction. No defer runs on Kill.
func TestJournalProcessHelper(t *testing.T) {
	mode := os.Getenv("GHARP_JOURNAL_HELPER")
	if mode == "" {
		return
	}
	s, err := Open(context.Background(), os.Getenv("GHARP_JOURNAL_PATH"), storeID)
	if err != nil {
		t.Fatal(err)
	}
	owner := Owner{storeID, 1}
	ctx := context.Background()
	if strings.HasPrefix(mode, "v2-") {
		crashAssignment(t, s, mode)
		return
	}
	if mode == "gateway-pending" {
		gatewayCrashProcess(t, s, owner)
		return
	}
	if mode == "compete" {
		fmt.Println("ready")
		for {
			if _, err = os.Stat(os.Getenv("GHARP_JOURNAL_GO")); err == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		id, _ := strconv.ParseInt(os.Getenv("GHARP_JOURNAL_JOB"), 10, 64)
		_, err = s.Reserve(ctx, owner, id, "lease-"+strconv.FormatInt(id, 10), "request-"+strconv.FormatInt(id, 10))
		if err == nil {
			fmt.Println("won")
		} else if errors.Is(err, ErrBusy) {
			fmt.Println("busy")
		} else {
			t.Fatal(err)
		}
		s.Close()
		return
	}
	if mode == "uncommitted" || mode == "retire-uncommitted" {
		if mode == "retire-uncommitted" {
			if _, err = s.Reserve(ctx, owner, 1, "lease-crash", "request-crash"); err != nil {
				t.Fatal(err)
			}
		}
		conn, err := s.db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
			t.Fatal(err)
		}
		var raw []byte
		if conn.QueryRowContext(ctx, "SELECT state FROM journal").Scan(&raw) != nil {
			t.Fatal("read transaction")
		}
		var st state
		if json.Unmarshal(raw, &st) != nil {
			t.Fatal("decode")
		}
		if mode == "uncommitted" {
			st.Epoch = 99
		} else {
			r := st.Receipts[1]
			r.State = "terminal"
			st.Receipts[1] = r
			st.Held = nil
		}
		raw, _ = json.Marshal(st)
		if _, err = conn.ExecContext(ctx, "UPDATE journal SET state=?", raw); err != nil {
			t.Fatal(err)
		}
	} else {
		l, e := s.Reserve(ctx, owner, 1, "lease-crash", "request-crash")
		if e != nil {
			t.Fatal(e)
		}
		if mode == "retire-committed" {
			if err = s.Quarantine(ctx, owner, l.Key); err != nil {
				t.Fatal(err)
			}
			if err = s.Retire(ctx, owner, certificate(owner, l)); err != nil {
				t.Fatal(err)
			}
			fmt.Println("ready")
			for {
				time.Sleep(time.Second)
			}
		}
		target := Phase(mode)
		if target != Reserved {
			if e = s.Advance(ctx, owner, l.Key, Reserved, Minting, 0); e != nil {
				t.Fatal(e)
			}
			if target != Minting {
				if e = s.Advance(ctx, owner, l.Key, Minting, TokenReady, 1234567); e != nil {
					t.Fatal(e)
				}
				if target != TokenReady {
					if e = s.Advance(ctx, owner, l.Key, TokenReady, Bootstrapping, 0); e != nil {
						t.Fatal(e)
					}
					if target != Bootstrapping {
						if e = s.Registered(ctx, owner, l.Key, BootstrapProof{l.Key, 1234, true, true, true, true}); e != nil {
							t.Fatal(e)
						}
						if target != Registered {
							if e = s.Advance(ctx, owner, l.Key, Registered, StartRequested, 0); e != nil {
								t.Fatal(e)
							}
							if target == Running {
								if e = s.Advance(ctx, owner, l.Key, StartRequested, Running, 0); e != nil {
									t.Fatal(e)
								}
							}
						}
					}
				}
			}
		}
	}
	fmt.Println("ready")
	for {
		time.Sleep(time.Second)
	}
}

func TestKilledRetirementCommitsReleaseAndTombstoneTogether(t *testing.T) {
	for _, mode := range []string{"retire-uncommitted", "retire-committed"} {
		t.Run(mode, func(t *testing.T) {
			s, path, _ := provision(t)
			_ = s.Close()
			cmd, _, _ := helper(t, mode, path)
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Wait(); err == nil {
				t.Fatal("helper not killed")
			}
			r, err := Open(context.Background(), path, storeID)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			l, err := r.Current(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if (l == nil) != (mode == "retire-committed") {
				t.Fatal("release did not match commit boundary")
			}
			owner, err := r.Acquire(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if err = r.Admit(context.Background(), owner, testReceipt(1)); !errors.Is(err, ErrReplay) {
				t.Fatal("spent/terminal history lost across retirement crash", err)
			}
		})
	}
}

func helper(t *testing.T, mode, path string, extra ...string) (*exec.Cmd, *bufio.Reader, *bytes.Buffer) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestJournalProcessHelper$", "-test.timeout=30s")
	cmd.Env = append(childEnv(), "GHARP_JOURNAL_HELPER="+mode, "GHARP_JOURNAL_PATH="+path, "GORACE=atexit_sleep_ms=0")
	cmd.Env = append(cmd.Env, extra...)
	stderr := &bytes.Buffer{}
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	reader := bufio.NewReader(stdout)
	line, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "ready" {
		t.Fatalf("helper readiness %q err=%v stderr=%s", line, err, stderr.String())
	}
	return cmd, reader, stderr
}

func TestKilledProcessRollsBackUncommittedEpoch(t *testing.T) {
	s, path, _ := provision(t)
	_ = s.Close()
	cmd, _, _ := helper(t, "uncommitted", path)
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("helper was not killed")
	}
	reopened, err := Open(context.Background(), path, storeID)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	owner, err := reopened.Acquire(context.Background())
	if err != nil || owner.Epoch != 2 {
		t.Fatalf("uncommitted epoch survived: %+v %v", owner, err)
	}
}

func TestKilledProcessPreservesEveryCommittedEffectIntent(t *testing.T) {
	for _, phase := range []Phase{Reserved, Minting, TokenReady, Bootstrapping, Registered, StartRequested, Running} {
		t.Run(string(phase), func(t *testing.T) {
			s, path, _ := provision(t)
			_ = s.Close()
			cmd, _, _ := helper(t, string(phase), path)
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Wait(); err == nil {
				t.Fatal("helper was not killed")
			}
			r, err := Open(context.Background(), path, storeID)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			l, err := r.Current(context.Background())
			if err != nil || l == nil || l.Phase != phase {
				t.Fatalf("lost committed intent: %+v %v", l, err)
			}
			o, err := r.Acquire(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if err = r.AckFence(context.Background(), o, FenceProof{o, true, true}); err != nil {
				t.Fatal(err)
			}
			if _, err = r.Reserve(context.Background(), o, 2, "new", "new-request"); !errors.Is(err, ErrBusy) {
				t.Fatal("crash freed physical lease", err)
			}
		})
	}
}

func TestCompetingProcessesCommitExactlyOneLease(t *testing.T) {
	s, path, _ := provision(t)
	_ = s.Close()
	signal := filepath.Join(filepath.Dir(path), "go")
	var commands []*exec.Cmd
	var readers []*bufio.Reader
	for id := 1; id <= 3; id++ {
		cmd, r, _ := helper(t, "compete", path, "GHARP_JOURNAL_JOB="+strconv.Itoa(id), "GHARP_JOURNAL_GO="+signal)
		commands = append(commands, cmd)
		readers = append(readers, r)
	}
	if err := os.WriteFile(signal, []byte("go"), 0600); err != nil {
		t.Fatal(err)
	}
	wins := 0
	for i, cmd := range commands {
		line, err := readers[i].ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(line) == "won" {
			wins++
		} else if strings.TrimSpace(line) != "busy" {
			t.Fatalf("unexpected %q", line)
		}
		if err = cmd.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	if wins != 1 {
		t.Fatalf("committed winners=%d", wins)
	}
	r, err := Open(context.Background(), path, storeID)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	l, err := r.Current(context.Background())
	if err != nil || l == nil {
		t.Fatal("winner missing", err)
	}
}

// Close waits for a transaction already running and refuses new ones, so no
// write reaches the files after Close returns (a background drain can still be
// mid-transaction when the broker shuts down).
func TestCloseWaitsForRunningWrite(t *testing.T) {
	s, _, _ := provision(t)
	started, finished := make(chan struct{}), make(chan struct{})
	go func() {
		_ = s.change(context.Background(), nil, func(*state) error {
			close(started)
			time.Sleep(200 * time.Millisecond)
			return nil
		})
		close(finished)
	}()
	<-started
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-finished:
	default:
		t.Fatal("Close returned while a write was running")
	}
	if err := s.change(context.Background(), nil, func(*state) error { return nil }); err != ErrStore {
		t.Fatal("write after Close", err)
	}
}
