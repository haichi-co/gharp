# Admission and dispatch feasibility proof

The constrained reconciler CLI (#29) projects only known protected claims and settled history through a manager-authenticated broker endpoint. It implements the pinned upstream inspect/list/remove forms with no native Docker fallback; unknown state remains unavailable. The upstream runner now also tests the actual reconciler wrapper against real shim child processes.

The independent agent controller (#27) adds a separate pinned SQLite journal, lifetime Linux/Windows ownership lock, durable manifest/effect tracking and retirement history. Its external runtime/bootstrap backend remains synthetic. See [the protocol contract](protocol/PROTOCOL.md) for restart, fencing and settlement limits.

Later reference increments add mutually authenticated Agent transport (#17), durable command binding (#19), and a separate SQLite-backed verified gateway (#21). See [the protocol contract](protocol/PROTOCOL.md). Gateway policy, delivery intents, receipts and known lifecycle revocations survive reopen; tests connect signed admission through command binding and the supervisor to loopback TLS, plus the real pinned upstream webhook handler. These components remain reference code with synthetic GitHub/runtime backends; deployed services and live verification are still required (registration settlement is now implemented in the broker, tested against a fake GitHub).

This contains the bounded research increments [#13](https://github.com/haichi-co/gharp/issues/13) and [#15](https://github.com/haichi-co/gharp/issues/15), informing the conditional gateway/guard direction in [#4](https://github.com/haichi-co/gharp/issues/4). The original standard-library model uses synthetic doubles and pinned upstream interfaces. The follow-up [supervisor/registration protocol](protocol/PROTOCOL.md) adds an actual temporary SQLite reference journal and process-crash/private-pipe tests. Neither provides a production executable, authenticated GitHub/Docker agent, credentials or deployment configuration.

## Run

With Go 1.26.1 or later, Python 3 and Git:

```sh
go -C research/admission-proof test -count=1 -timeout=90s ./...
go -C research/admission-proof vet ./...
python3 research/admission-proof/upstream/run.py
```

On a supported platform with a CGO compiler, add `-race` to `go test` and pass `--race` to `run.py`. Hosted Linux CI uses Go 1.27.4 and runs both suites with the race detector. A custom Go executable can be selected with `run.py --go /path/to/go`.

Preparation downloads public upstream source and Go dependencies. The fixtures themselves call synthetic/in-process or local test endpoints; they do not call the real GitHub API, Docker, OCI or registered runners. The upstream runner allowlists only system/compiler environment, uses the public Go proxy/checksum service and imports no ambient Git configuration or API/SSH credentials. CI uses hosted runners, read-only repository permissions and checkout without persisted Git credentials.

## Tested boundary

```mermaid
flowchart LR
  Event[Signed fixture webhook] --> Gate[Gateway policy check]
  Gate --> Ledger[Admission receipt]
  Gate --> Upstream[Pinned upstream webhook / queue]
  Upstream --> Scheduler[Pinned scheduler]
  Scheduler --> Guard[Dispatch policy recheck]
  Ledger --> Guard
  Guard --> Lease[Reserved physical lease]
  Lease --> Runtime[Mock runtime]
```

| Component | Executed evidence | Remaining production requirement |
| --- | --- | --- |
| Gateway | Original-byte HMAC-SHA256, 1 MiB body cap, exact webhook route, stable App/org/repo/installation identity, explicit private visibility, selected installation mode, exact pilot labels, fresh queued-job state | Authenticated GitHub transport, pagination/reconciliation, broker credentials, private ingress and lifecycle delivery operations |
| Receipt ledger | Duplicate deliveries/jobs, downstream failure/redelivery, terminal/revoked replay, explicit policy addition and invalid reload | Durable authenticated policy/receipt/tombstone storage, bounded retention, cross-process exclusion and failure recovery |
| Dispatch guard | Current state rechecked on queue/retry, exact runner-name/job seam, image/URL/label mismatch denial, no receipt bypass | Actual guard service/command, runtime access restrictions and secure token handoff |
| Physical lease | Simulated concurrent organizations, orphan/unknown runtime, uncertain starts, completion before exit, shared-model restart, observed revocation and cleanup | Persistent supervisor, real start transaction fencing, runtime exit/absence certification, registration cleanup and bounded reconciliation |
| Upstream seams | Actual v1.3.3 handler, SQLite-backed scheduler, name generation, launcher template rendering and subprocess invocation | Live/runtime integration and revocation tests before a no-fork verdict |

`fixture/` supplies every authority and runtime implementation. The fixture snapshot-age threshold, policy expiry, IDs, namespace, label set, secret and image reference are synthetic test values. They are not approved operational settings or allowlist entries. The standalone model uses exact ASCII label sets and exact full names; broader compatibility needs an explicit implementation contract.

The gateway can forward known signed completion/removal events even while current admission is revoked or the authority is unavailable. Original bytes and HMAC remain intact. Mixed addition/removal events may update upstream's repository cache for an unlisted repository while preserving legitimate cleanup. That cache never grants an external receipt or dispatch authority; a test checks this distinction. Creation/addition is not automatic policy approval.

## Pinned upstream integration

`upstream/run.py` fetches [v1.3.3 source at e6804c5bf36de8eb969019ec5ee478f1fc6d9997](https://github.com/muhac/actions-runner-pool/tree/e6804c5bf36de8eb969019ec5ee478f1fc6d9997) into a newly allocated temporary checkout, verifies the commit, adds only test overlays and temporary module wiring, and runs the handler/scheduler/runner/GitHub-client/store suites. It checks that no tracked production source changed and deletes only its own temporary directory afterward. The upstream project's [Apache-2.0 license](https://github.com/muhac/actions-runner-pool/blob/e6804c5bf36de8eb969019ec5ee478f1fc6d9997/LICENSE) remains in that checkout. Production source is neither vendored nor patched here.

The scheduler overlay invokes the model guard through its launcher interface using real SQLite fixtures. The subprocess overlay separately invokes the actual `RUNNER_COMMAND` implementation. It passes only `RepoURL`, `RunnerName`, `ContainerName`, `Labels` and `Image`; a synthetic registration-token canary must not appear in argv. This verifies the seam, not a deployed external guard or a complete subprocess-to-persistent-supervisor path.

The pinned normal runner name is `namespace + decimal job ID + '-' + eight lowercase hex characters`. Namespace must match the manager's **effective instance-specific prefix**, not an assumed default. The upstream entropy-failure timestamp suffix is deliberately denied in this model. Names and a fresh authority lookup cannot replace a receipt from an independently approved signed admission.

## Counterexamples and limits

Two deliberately passing diagnostic tests record unsafe observations:

1. **Lost memory journal:** after completion and runtime exit, replacing the memory journal loses the terminal/used-job tombstone and permits the old job to start again against the fixture's queued authority response. Reusing the same journal object across replacement controllers is only a simulation of persistence. A production design must not initialize a fresh ledger after losing durable history or let a contradictory queued response erase a terminal receipt.
2. **Two-second launch observation:** upstream returns `nil` after observing a still-running guard for two seconds. A fixture guard then denies the start later, with zero mock runtime starts. Upstream success cannot be treated as proof the guard accepted the start or the runtime exited. A persistent supervisor must own the physical lease independently of this observation and manager lifetime.

Additional boundaries remain unresolved:

- Upstream mints a registration token **before** calling its launch guard, including the revoked/manual-retry cases. Rejected ingress creates no upstream job; a previously admitted or directly retried job can still cause upstream token issuance before the guard denies runtime creation. The model omits that token. A real no-fork design needs an independently verified broker/registration protocol that prevents token exposure in argv, logs and workflow environment. Merely dropping the token from this fixture does not establish a working registration flow.
- The model rechecks state after `Start` and requests targeted cleanup on an observed revocation. External GitHub changes cannot be serialized by a local mutex. Revocation between the final check and workflow binding remains a real race. No wall-clock cleanup/detection bound or zero unauthorized binding guarantee is established here.
- `Runtime.Inspect == Exited` assumes the start transaction has completed or been fenced and cannot create a container later. An empty inventory alone is insufficient; tests retain the lease when a pending/unknown transaction exists even if the inventory appears empty. These stronger semantics need proof from a real runtime adapter.
- Reconciliation is called explicitly by tests. A daemon's cadence, timeout bounds, registration deletion, crash recovery and policy-update ordering are not implemented. A mutex serializes only controllers sharing one memory journal.
- A used receipt denies all same-job relaunches, even if a legitimate worker failed before binding. Safe operator recovery needs a future explicit contract; this prototype prioritizes denial over availability.
- This code neither restarts the OCI pilot nor validates networked egress, runner bootstrap/token cleanup, Node/npm workflow execution, destructive resource tests, telemetry, production rollback or publication readiness.

Passing these tests supplies feasibility evidence for #4. It does not close #4/#5/#6, settle fork necessity, or authorize deployment.

The [durable protocol reference](protocol/PROTOCOL.md) reduces the memory-only evidence gap for normal process restart using a pinned existing SQLite store. It is intentionally separate from this controller: durable IPC integration, a real fenced agent, registration settlement and hardware/rollback guarantees remain unproven.
