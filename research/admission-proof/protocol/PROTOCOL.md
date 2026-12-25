# Durable supervisor and registration protocol

## Repository-scoped execution (#38)

[Decision B](https://github.com/haichi-co/gharp/issues/36) and the [accepted contract](https://github.com/haichi-co/gharp/issues/38) govern this hermetic reference. Live admission is empty. The broker grants one repository-scoped ephemeral launch. GitHub selects the eligible job.

### Why demand and assignment differ

The [#33 diagnostic](https://github.com/haichi-co/gharp/issues/33) at base `088f680ee3fbd6fa97622762e791fee4b001579b` (blob `4c78d67fe8a47719f2bc4f4701d02dbda4cccb36`, `TestAssignmentCompletionDiagnostic`) injected completion for job 5 while the lease named job 4. The old broker kept running on 5's completion and quarantined on 4's. That counterexample supersedes the stage check from #31. It never demonstrated real scheduling. The memory model remains historical. The durable tests now exercise both possible assignments and their independent retirement paths.

| Fact | Evidence | Consequence |
| --- | --- | --- |
| Demand D | Signed queued origin, positive App, organization, installation and repository IDs, canonical name, accepted job labels, the runner label set, pinned image and policy revision | Immutable receipt and token-free launch manifest. The runner name encodes D. Spend once under a unique store, epoch, lease and request key. |
| Runner R | Settled configure proof on that key, before listener start | Only the positive numeric runner ID establishes ownership. Check the name as corroboration. |
| Actual job A | Fresh independent repository job read for R after committed start intent | Bind one numeric job ID permanently to this lease. Preserve confirmed run and attempt, observation times, source, phase, bounded conclusion and revision. |
| Drain | Committed quarantine reason on the launch record | Authorizes a fenced cleanup attempt. Preserve the first reason (a conflict or lost scope replaces an assignment timeout) and the slot across uncertainty. |
| Retirement | Complete current-owner ExitProof for the precise lease and request | Store proof, terminalize D and clear the slot atomically. Preserve every consumed receipt, A index and identifier tombstone. |

Before reservation, broker mint, configure and start, check fresh repository scope and queued, unassigned D. A signed cancellation or other-runner assignment blocks further pre-start effects. After StartRequested it updates D alone. GitHub chooses A: any job of the same repository that no runner has had is bound, whatever the state of its receipt or its labels (#108). A can equal D, consume another admitted receipt without allocating another key, be a job whose own launch is spent, or have no receipt at all. The last creates no manager row. When the lease retires without having run D, because it ran another job or (at most 3 times) because no assignment was learned before the assignment or runtime timeout, D returns to `admitted` in the retirement transaction and the ended launch is kept in `Earlier` (at most 64), which backs its assignment and reserves its names. Every launch still requires a fresh observation that D is queued. An authority that can report whether the runner is busy delays the assignment timeout until it clearly is not; maximum runtime still applies. Different actual labels are possible because matching may use a subset. Conflicting runner, scope, job or confirmed run/attempt evidence quarantines the existing key. A late start acknowledgement cannot restore it.

### Observation, ordering and time

`RepoAuthority.ObserveScope` independently supplies private ownership by an account of the expected type, active selected membership, repository-runner eligibility and the observed digest of the expiring trust envelope. `ObserveJob` supplies job evidence. `FindAssignments` searches across attempts including jobs queued before registration. A real observer must stop at ten pages or 1,000 candidates and report truncation. The reference also rejects oversized candidate sets. An empty or incomplete scan gives no proof of absence. Re-read a positive candidate before binding. Recheck the epoch, lease, phase, binding revision, policy, timestamps and freshness in SQLite after external reads. Discard superseded observations.

A lease worker polls independently of HTTP and checks absolute deadlines. Standard fixture values are 5 s per operation, 10 s between polls, age in [0,30 s), 60 s to learn A and 1 h maximum runtime. Shortened timers exercise expiry without webhook delivery. Clock reversal fails closed. A failed, slow, stale or unclear read while a job may be running changes nothing (#110): the lease stays, is logged and asked about again, up to the maximum runtime. A clear answer still drains: the allowlist, `ErrScopeLost` from the authority (installation gone, suspended, or refusing the repository), another identity, or a conflicting observation. A launch still needs a fresh, clear answer. Overlapping cleanup attempts coalesce. A later tick or explicit retry may settle an incomplete proof. After takeover, fence and drain old work before admission (except a running job the agent confirms, see [Taking over a running job](#taking-over-a-running-job-111)). These are local detection and retry limits. Remote settlement may remain unknown indefinitely.

Signed lifecycle events are hints. Exact signed completion of a bound A can request drain even after expiry or during outage. An unverified owned-runner claim during observation failure returns 503 and keeps the lease without inventing A. Unrelated completion cannot free the slot. Deduplicate delivery ID plus event/body hash and semantic event plus canonical JSON digest. Record verified receiptless observations against the actual index. Only eligible known queues and their matching lifecycle bytes reach the manager. A queue read racing A must recheck the permanent index before committing intent. An already committed forward may finish once, but its stale command cannot mint. Pending ambiguous forwarding remains unavailable across reopen and new delivery IDs.

### Compatibility and deployment gates

Provision fresh temporary broker schema 2 with state version 2 and a configuration digest binding repository-only ephemeral mode. Broker and independent schema 1 agent journals reject one another. Keep the existing agent transport and launch manifest. Never migrate, reset, prune or restore automatically. Legacy migration would require separate authorization preserving all replay history. Strict decoding and the 8 MiB state cap fail closed.

The [upstream webhook](https://github.com/muhac/actions-runner-pool/blob/057b88c2ef098a3912ad2d05eac3543e7a907b9d/internal/httpapi/handlers/webhook.go) projects logical busy/finished state by name. Inspect and List still report the physical claim. Remove requires committed drain intent on the exact current key. The [upstream reconciler](https://github.com/muhac/actions-runner-pool/blob/057b88c2ef098a3912ad2d05eac3543e7a907b9d/internal/reconciler/reconciler.go) can delete GitHub registrations directly, bypassing a Docker shim. The [API mediator](#github-api-mediator-43) removes that authority in this reference. **Deployment remains blocked** until the mediator's pilot gates are met. Upstream pre-mint remains separate from broker mint.

Pilot evidence must establish actual repository-only ephemeral configure, one-job behavior, cross-repository negative routing, independently verified policy and complete registration settlement. Review every eligible ref, workflow, caller, dispatch actor, fork/PR context and pinned dependency. Exclude any repository with an untrusted scheduling path. Labels, protected main and observation after start cannot enforce that boundary. Remaining adapters (#4), isolation (#5) and staging (#6) remain gated. No live job, runner or infrastructure evidence is claimed.

## GitHub API mediator (#43)

[Decision A](https://github.com/haichi-co/gharp/issues/41) fences direct registration deletion by taking the App key away from the manager. `ghapi` and `cmd/gharp-ghapi` hold the real key. The unmodified manager gets `GITHUB_API_BASE` pointing at the mediator and a syntactically valid PEM that is registered nowhere. The sweep cannot be switched off by configuration, so its DELETE is refused instead.

| Manager request | Mediator behavior |
| --- | --- |
| Installation token for an installation | Ignore the manager's JWT. Sign its own and read the installation: it must be this App's, not suspended, and its account must be allowed by an allowlist entry of its own type (an organization or user entry, or the owner of a repository entry of that type; a pinned account ID must match). If not, 403 and no token is requested. If the lookup fails, 502. Otherwise request `metadata`, `actions` and `administration` at `read` with **no** `repository_ids`. Discard a response with other permissions, a write level or an implausible expiry (502). |
| Runner list or job read for an allowlisted repository | Forward only with a live token the mediator minted for that repository's owner. Pass status, body and rate-limit headers through. |
| Registration token for an allowlisted repository | Answer locally with a non-functional placeholder. The broker issues real registrations. |
| Everything else, including runner DELETE and manifest conversion | 403, nothing forwarded. |

```sh
gharp-ghapi -allowlist allowlist.json -listen 127.0.0.1:8081 -key-file /run/credentials/app.pem
# without -key-file the key is read from GHARP_APP_PRIVATE_KEY (or -key-env NAME)
```

The mediator sends the App JWT only to `https://api.github.com`. Neither the allowlist nor a flag can change that host; tests substitute the HTTP transport. Only reviewed changes may write the allowlist, and the mediator's service account should have read-only access to the file.

The mediator reads the broker's own `allowlist.json` (see the [repository adapter](#github-repository-adapter-45)) through `ghrepo.ParseAllowlist`, so adding an organization or repository is one edit for both programs. There is no separate mediator policy and no `-policy` flag.

**Read scope is wider than what is served.** The mediator's read-only token covers every repository of an approved installation, not only the allowlisted ones; requesting the minimum repository set is shelved in [#68](https://github.com/haichi-co/gharp/issues/68). What the mediator serves is still limited: a read or placeholder needs the repository to be allowlisted by name (a repository entry, or an organization or user entry for its owner), and a read also needs the token to belong to that repository's owner. **ID pins on repository entries are enforced by the broker, not the mediator**; the mediator checks names, plus the account's type and pinned ID against the installation's account. A repository entry under a pinned organization cannot bypass that organization's ID pin. An empty allowlist starts and serves nothing.

The key source is one file or one environment variable. On Unix a key file must grant nothing to group or others. Windows mode bits say nothing about ACLs, so protect the file separately. The listener is loopback TCP or a Unix socket. The unmodified manager cannot dial a Unix socket, so that form needs a forwarder.

**A token the mediator does not know gets 503, not 401 or 403.** Upstream reads an unauthorized job lookup as an uninstalled App and marks the job cancelled. Minted tokens are held in memory as digests, so after a restart the manager's cached token is refused until upstream re-mints, up to about 55 minutes later. Reads fail as transient errors meanwhile: the stale-job sweep leaves rows alone, and the scheduler may launch without a job-state check, which the broker performs independently. A repository removed from the allowlist still gets 403.

`upstream/mediator_overlay_test.go.txt` runs the real upstream `github.Client` and reconciler against the mediator and a fake GitHub at both pins. It shows denied deletions never reach GitHub while both sweeps continue.

Residual gates before any pilot:

- Deny the manager's own network access to GitHub at the host. Without that, the fence covers only what the manager sends to the mediator, though its unregistered PEM still grants nothing.
- Confirm live that GitHub enforces `repository_ids` and `permissions` on the minted token.
- Restrict who can reach the listener. By design the mediator does not authenticate the manager, so any local process that reaches it can obtain the read-only token. Job runners must not.
- Show that the manager recovers after a mediator restart once its cached token expires.
- Re-audit the manager's GitHub calls on every pin bump.
- Ghost registrations are no longer cleaned up by the manager. Cleanup rests on the broker's settlement path.

No App, key, live GitHub call, egress rule or service installation is part of this reference.

## GitHub repository adapter (#45)

`ghrepo` implements the gateway's `RepoAuthority` and `Issuer` against GitHub. It holds the App key **with write authority**, so it must run in a process apart from the upstream manager and the read-only mediator. The [broker service](#broker-service-48) assembles it.

Each operation mints a fresh token for one repository and nothing else. The adapter caches nothing and does not retry a failed call; Go's HTTP transport may still resend a GET after a reused connection breaks. A response that omits a required field or repeats a key is refused.

| Operation | Credential and calls | Permissions beyond `metadata: read` |
| --- | --- | --- |
| `ObserveScope` | App JWT reads the installation; a token reads the repository | none |
| `ObserveJob` | reads one job | `actions: read` |
| `FindAssignments` | lists queued, in-progress, waiting and pending runs, then their jobs from all attempts | `actions: read` |
| `Mint` | creates one registration token | `administration: write` |

### Allowlist

The allowlist is the only authority on what is served. Installing the public App on a repository or organization does nothing by itself; a repository is served only when its owner or its full name is listed. It is non-secret strict JSON, so a secret manager such as Doppler can supply it.

```json
{"appId": 1, "orgs": [{"name": "example-org", "id": 123}], "users": [{"name": "example-user", "id": 789}], "repos": [{"fullName": "other-org/example-repo", "id": 456}, {"fullName": "other-user/example-repo", "ownerType": "User", "ownerId": 321}]}
```

An organization or user entry admits every private repository that account owns; a repository entry admits that one. All can be mixed, and entries that give one login both kinds are refused. **The owner's type is checked exactly**: a `users` entry and a repository entry with `"ownerType": "User"` require the account ID and match only a user's repository, everything else matches only an organization's. `proof.Identity.Personal` and the policy's `Users` and `OwnerID` are omitted from the journal for organizations, so existing journals need no migration. `id` is optional (omitted means name-only); when present it must be a positive integer, and `0`, `null` or a negative value is refused. GitHub's numeric ID must then equal it, which survives a rename that a name does not. Names match without regard to case. There is no reviewer, review date, expiry, version or digest. `Allowlist.Policy` derives the gateway policy, and the adapter and the gateway use the same value, so an identity that is not listed makes no GitHub call.

**How to add an organization or repository:** append one entry to `orgs` or `repos` in the file (or in the environment value), then restart the broker. Remove the entry to stop serving it; a restart revokes the receipts the policy no longer allows. Nothing else changes.

The allowlist does not replace the live checks, which run at every admission: the signed webhook, a private repository, an installation that is not suspended, a repository the installation token still reaches under its listed name, and a queued job whose labels are accepted (`linux` or `ubuntu`, plus `self-hosted` or `gharp`, optionally `trusted`, nothing else). The installation's `selected` or `all` repositories mode no longer matters. **A workflow, branch protection or settings change inside a listed repository is not detected.**

### Assignment scan limits

A scan uses at most 10 list requests and examines at most 1000 jobs. Over budget, or when the entries seen differ from GitHub's `total_count`, it reports incomplete with no candidates, so nothing is bound from that scan. Four requests go to the run lists, so a repository with more than about six active runs cannot complete a scan. A run that already finished is not searched, so `Complete` covers active runs only. If a job finished and its webhooks were lost, the scan does not bind it: the gateway treats that the same as an incomplete scan, the assignment wait drains the lease, and release still needs `ExitProof`. Run creation time is not filtered, because a job can queue long before its runner registers.

### Pilot gates

- Confirm live that GitHub enforces the single repository and permissions on each token.
- Confirm that the listed installation, repository, run, job and registration calls work with exactly those permissions.
- Operation tokens expire on GitHub's schedule and are not revoked early. Whether revoking the minting token affects a registration token is unverified.
- Measure the scan budget and rate limits against the pilot repository.

Tests use a fake GitHub and a synthetic key. No App, key or live GitHub call is part of this reference.

## Broker service (#48)

`broker` and `cmd/gharp-broker` assemble the SQLite store, `RecoverGateway` with `ghrepo.Adapter` as repository authority and issuer, a `RemoteAgent` over mutual TLS, the signed webhook ingress and the manager-only command and reconciler servers. It is tested with a fake GitHub, the synthetic runtime backend behind the real agent transport and a fake manager. Nothing live is involved.

```sh
gharp-broker -config broker.json -provision   # once; refuses an existing path
gharp-broker -config broker.json              # serves an existing store only
```

The configuration is strict JSON: unknown keys and duplicate keys, including ones that differ only in case, are refused. It holds no secret. Relative paths resolve from the working directory.

```json
{"store": {"path": "/var/lib/gharp/broker.db", "id": "broker-1"},
 "allowlist": "/etc/gharp/allowlist.json",
 "appKeyFile": "/run/credentials/app.pem",
 "webhookSecretFile": "/run/credentials/webhook",
 "namespace": "example-pool-",
 "image": "registry.example/runner@sha256:<64 hex>",
 "labels": ["self-hosted", "linux", "ubuntu", "gharp", "trusted"],
 "webhook": {"listen": "127.0.0.1:8080", "manager": "http://127.0.0.1:9000"},
 "command": {"listen": "127.0.0.1:8443", "tls": {"cert": "...", "key": "...", "ca": "...", "peerName": "manager.internal"}},
 "reconciler": {"listen": "127.0.0.1:8444", "tls": {"cert": "...", "key": "...", "ca": "...", "peerName": "manager.internal"}},
 "agent": {"url": "https://127.0.0.1:8445", "tls": {"cert": "...", "key": "...", "ca": "...", "peerName": "agent.internal"}}}
```

| Input | Source | Note |
| --- | --- | --- |
| App private key | `appKeyFile`, or `GHARP_APP_PRIVATE_KEY` when empty | Write authority; see the adapter above |
| Webhook secret | `webhookSecretFile`, or `GHARP_WEBHOOK_SECRET` when empty | Trailing newlines are ignored |
| TLS keys | `tls.key` files | `command` and `reconciler` are the broker's server certificates; `agent` is its client (supervisor) certificate, which must not be valid for a manager name |
| Allowlist | `allowlist` file, or `GHARP_ALLOWLIST` when empty | Non-secret; read once at start |

Secret files must grant nothing to group or others on Unix. Environment secrets are unset after reading. Listeners must be loopback TCP or a Unix socket; unspecified and other addresses are refused. The manager URL must be plain HTTP on a loopback IP address. The webhook listener is plain HTTP, so TLS termination and GitHub reachability belong to a separate ingress. Timings are fixed: 5s per observation, 10s poll, 30s freshness, 1m assignment wait, 1h runtime.

Startup loads every input, opens the store, binds the listeners, recovers and installs the policy; any failure exits without accepting a request. Binding comes before recovery so that a second instance fails without fencing the first. Recovery needs the agent reachable, and a held lease it cannot clean up locally keeps the whole service down, lifecycle webhooks included; a lease that only awaits GitHub's confirmation of its registration, or its grace, does not (see Registration settlement). Shutdown stops ingress first, then the manager endpoints. It does not release a held lease; the next start drains it.

**A research store written before the allowlist change fails to open.** The strict reader rejects its old gateway fields, so it must be re-provisioned; installing an allowlist does not restore it, and its spent-job history is not carried over.

**A changed allowlist takes effect at the next start; there is no hot reload.** Installing the same policy again changes nothing. Equivalent lists (reordered or re-cased) change nothing. Any other difference takes a new policy revision and revokes every receipt the new policy no longer allows. An empty allowlist is valid and admits nothing; an invalid one (a duplicate or malformed entry) fails the start.

**A removal or suspension webhook revokes the receipts it names and stops that job, but does not block the repository.** Every admission asks GitHub again, so a repository that is still reachable and listed is admitted for a new job. Processing a signed removal event for an installation the journal holds a receipt for, or whose account the allowlist covers, also advances a separate removal counter that an admission captures when it starts observing; one that observed GitHub before such an event and commits after it is discarded, and the next delivery observes afresh. Existing receipts do not carry the counter and stay valid.

A lifetime lock beside the store path admits one instance for that path; a hard link or copy of the database is a different path and is not covered, as with the agent journal. Manager-facing certificates must permit server authentication and the agent certificate client authentication. Role separation still depends on issuing distinct identities.

A newly installed App or newly added repository that is not listed is denied without a GitHub call.

Live-only and unverified: GitHub's actual webhook payloads, permissions and token limits; delivery through a real ingress; the pinned upstream manager calling the command and reconciler clients against this process; a real runtime and bootstrap agent; GitHub's actual runner listing, deletion and 404 answers; service installation, file ACLs and host egress rules.

### Registration settlement (#59)

A runtime agent holds no GitHub credential, so it reports local cleanup facts only and never claims `RegistrationAbsent` or `NoFutureRegistration`. The broker, which holds the credential, settles the lease itself so that a finished job frees the slot for the next one. The chain is tested end to end (`agentd/assembled_test.go`): broker service, mutual TLS, `DurableAgent` with the real `Backend`, a fake Docker and a fake GitHub. It covers two jobs in a row, a broker restart while settlement is pending, an agent restart after local cleanup, and a restart of both services while the listener is still running. After each retirement the daemon holds no container or volume of the previous job.

**Agent states.** When the backend proves local cleanup only (`StartsSettled`, `RuntimeExited`, `BootstrapExited`, both registration facts false), `DurableAgent.Cleanup` records the lease as `cleaned`, not `retired`. A cleaned record stays the active lease and repeats the same stored proof for every later cleanup request, even after an agent restart; it never repeats a Docker effect. It becomes `released` (inactive history, its request ID stays refused for good) when the current fenced owner asks for a different lease or none, in Fence or Configure. The broker has one lease slot and cannot reserve another lease until the old one is retired in its own store, so a successor request proves that retirement. A failed or incomplete local cleanup is an error and leaves the record `unknown`, never `cleaned`. Old agent journals open unchanged. An older binary refuses a journal that holds `cleaned` or `released`, as it refuses any unknown state.

**Never-configured leases (#71).** `Configure` journals `configuring` before any backend call, so a lease the agent holds no record of, or holds only as `unseen` (recorded by Fence), never caused an effect through this journal. `Cleanup` for such a lease (after the owner check and `releaseCleaned`, with no active record, no reused lease or job ID, `RunnerID == 0` and an epoch not above the owner's) inserts it as the active `unseen` record, still calls the backend to remove leftovers and verify an empty daemon, and on a proof with the right owner, lease and request stores `cleaned` with the three local facts true and both registration facts false. A backend error or timeout leaves it `unseen` (never `unknown`), and an agent restart keeps it `unseen`. A later `Configure` for a request that is `unseen`, `cleaned` or `released` is `ErrReplay`. A record that reached `configuring` never becomes `unseen`.

**Broker.** When the agent's cleanup proof has the three local facts true and either registration fact missing, the supervisor asks a `Settler` (the GitHub adapter; none means the lease stays quarantined). If any other fact is false it does nothing. The adapter, for the lease's repository only:

1. lists the repository's runners (complete pages, at most 1,000 runners; a truncated, shifted or failed listing is an error) and finds the lease's runner by the runner ID from its bootstrap proof. Only that ID establishes ownership. An ID listed under another name, a name listed under another ID, or two matches is ambiguous and is an error;
2. deletes that runner if it is listed (`administration: write`, one repository ID, a fresh installation token per call). This is the only runner deletion in the system, it is the lease's own runner, and nothing else is deleted. A lease without a runner ID never deletes: a name match alone is never deleted and the lease stays quarantined. The manager's runner deletion stays refused by the mediator;
3. confirms it is gone: the runner ID answers 404 and a second full listing has no runner with that ID or exact name.

The supervisor asserts both facts only when the runner has been absent continuously for a grace period, **2 minutes**, a constant; only tests shorten it (`Options.SettleGrace`). The first confirmed-absent time is kept in memory per lease and counted across the supervisor's own drain attempts, which repeat on every poll while the lease is quarantined. A GitHub error, an ambiguous answer, or a runner found listed again (it is deleted again) keeps the lease quarantined and starts the grace over. So does a failed or incomplete local cleanup: the grace needs continuous absence with a container already gone. A restart also starts it over; a lease held across a restart keeps being drained in the new process. The completed proof then goes to `Store.Retire` like any other. A repository removed from the allowlist cannot be settled, because no token is minted for it, and its lease stays quarantined.

Startup tolerates only a pending confirmation. If the agent is reachable and its local proof is complete, a lease that merely waits for GitHub (an error, or the grace) does not stop the broker; any other failure, such as a cleanup error or an incomplete local proof, fails the start.

Residual risk, stated plainly. The registration token handed to the runner is not revoked early; GitHub keeps it valid for up to an hour and offers no revocation call. The grace does not prove that no registration can still complete. It bounds the one case the broker can reason about: a registration in flight when the container was killed, which would appear in the runner list shortly after. Absence for two minutes plus a dead container is an operational judgment, not a certificate. A runtime that survives the agent's cleanup, or a token leaked from the runner, could register after the grace within the token's hour. That gap is accepted for the pilot because the token is single-purpose, one repository, delivered over standard input only, and the container is destroyed before settlement. It is not eliminated.

## Authenticated reference transport (#17)

`NewAgentServer` and `NewRemoteAgent` now implement the Agent calls over TLS 1.3 with mutual certificate verification against explicitly supplied private trust pools. Each side requires the configured peer DNS SAN; tests use synthetic certificates and loopback. This supplements the original in-process reference above. It is not a production daemon, credential provisioning system, Unix peer-UID implementation or a fenced runtime backend.

The current agent route is POST `/agent/v2`, application/json. Version 2 messages carry exactly one fence/configure/start/cleanup operation. Admission/launch submission is not exposed. Frames are capped at 32 KiB, token bytes at 4096; unknown fields, duplicate/case-alias keys, trailing JSON, invalid version/identity shape and irrelevant operation fields are denied. Server read/write/header/idle and client handshake/response/overall timeouts are explicit. Context cancellation is cooperative inside the backend; a timeout cannot establish that an external effect did not happen.

Configure carries token bytes in the authenticated encrypted request body. Buffers owned by this adapter are cleared on return; JSON/TLS/runtime copies are not proven erased. Disable request-body capture in any later deployment. Responses contain fixed codes and typed proofs, never arbitrary backend errors or echoed token bytes. No proxy is configured, redirects are refused, keepalive reuse is disabled and requests have no replay body. Calls are never automatically retried; an uncertain result must retain the supervisor lease.

Transport tests exercise actual TLS connections, all four operations, missing/untrusted/wrong-SAN peers, bad frames/routes, bounded input, redacted errors and cancellation after backend entry. The independent durable agent epoch/effect ledger, constrained reconciler shim and durable gateway/command wiring remain required. TLS authentication alone cannot certify fencing, exit or remote registration settlement.

## Durable command binding (#19)

`CommandAdapter` now binds the token-free manager launch fields to an existing SQLite receipt before calling `Supervisor.Launch`. It requires the pinned namespace's normal decimal-job/eight-lowercase-hex runner name, exact runner/container equality, exact `https://github.com/<receipt full name>` URL, immutable image and the receipt label digest. `LabelDigest` defines that digest as SHA-256 of lowercase, lexically sorted, comma-joined labels, rejecting duplicates, empty/invalid labels and labels longer than 128 bytes. Future receipt writers must use this shared contract.

Tests deny each field mismatch before lease consumption or mint, permit canonical label order/case differences, and verify authority denial, held-slot exclusion and spent replay after opening another SQLite connection. This is a trusted local adapter, not an installed RUNNER_COMMAND executable or authenticated launch endpoint. The original memory controller and pinned upstream overlays remain unchanged; a durable verified gateway writer, real command process transport and constrained reconciler integration are still required.

## Durable verified gateway (#21)

`DurableGateway` provides a separate reference webhook handler that writes policy, deliveries and receipts to the existing SQLite journal. The original memory model and its diagnostic counterexample remain available. Attach the gateway explicitly with a pinned existing store/owner and nonsecret App/namespace/image/runner-label/freshness configuration. It starts with no policy. Policy replacement is explicit and strictly increasing; invalid or stale replacements commit a poisoned policy state, revoke known receipts and retain the high-water revision. Reopen restores the stored policy without a permissive reload. An empty policy admits nothing.

The signed route/header/body checks precede admission. Queued work requires current private/selected stable repository, organization, installation, App and job identity, accepted job labels, a fresh queued observation and durable policy membership. Policy and receipt state are checked again after the external observation. The handler atomically commits the canonical receipt and pending delivery intent before forwarding the original signed bytes. It stores only digests and typed metadata. Config mismatch, old owner, corrupt state or storage failure fails closed.

The App can be installed by anyone, so a valid signature does not make a delivery ours. A `workflow_job` must name a repository the allowlist covers or one the journal already holds (a receipt, an assignment or the held lease); an `installation` or `installation_repositories` event must name an installation that has a receipt or an account the allowlist covers. Anything else, including every other event type, is answered 200 with nothing written, forwarded or asked of GitHub, and counted in a log line at most once a minute. A runner ID refers to the held lease only when the event's installation and repository identity are the lease's own.

Delivery IDs of the remaining deliveries are durably bound to event/body digests. Observed success suppresses duplicate forwarding across reopen. An observed non-success can be retried while the same receipt remains admitted. A process kill, panic, canceled acknowledgement or owner change can leave pending intent; it returns 503 and is never automatically replayed under the same or another delivery ID. No timeout or policy reload clears it. Operator-reviewed delivery reconciliation is not implemented. This deliberately sacrifices automatic recovery of ambiguous forwarding. Policy revision changes can also prevent an old failed admission from retrying; they never replace spent/revoked history.

Signed known completion/removal uses persisted stable identities without live API availability or active policy. Mixed installation-repository messages containing removals revoke the matching known receipts; additions in those bytes cannot create an admission receipt. Scope removal quarantines a held lease. Demand completion follows the stage and assignment rules above. Unknown lifecycle events and installation discovery/additions are not forwarded by this reference. Completion forwarding or revocation is not physical retirement: only the supervisor's full matching settlement certificate releases the slot.

The gateway implements the supervisor's `Authority` interface, checking current policy, gateway-origin receipt, persisted nonterminal state and fresh external authority before and after the API read. Integration tests connect signed gateway input through the durable command adapter and supervisor to the mutually authenticated loopback Agent transport. The pinned real upstream handler is also exercised for allowed/denied admission, unchanged bytes, reopen replay suppression and cleanup during an outage. A killed subprocess verifies that committed pending delivery and policy/receipt metadata survive normal OS process termination.

Use `RecoverGateway` to assemble a successor: an admission-denying supervisor first takes the new epoch, fences the agent, then takes over a listener the agent confirms or drains anything else; only successful recovery returns the restored gateway and launch-capable supervisor bound to that new owner. This avoids reusing a gateway's stale owner after `Supervisor.Recover`. Failure returns no gateway/supervisor for serving. An integration test executes recovery, rejects the old owner, restores policy and launches through the new owner.

The journal gains an optional typed Gateway field. Only a valid v2 broker journal can attach a gateway; old strict decoders reject stores containing the extension. There is no automatic production migration, downgrade, retention pruning or missing-store provisioning. The existing 8 MiB state cap still fails closed, including delivery history. Power-loss, valid-backup rollback and storage-hardware assumptions remain outside process-crash evidence.

This does not install an HTTP service, upstream command executable or constrained reconciler shim. Production GitHub/runtime/bootstrap adapters, independent durable agent fencing, registration settlement, authenticated launch submission, bounded downstream proxying, explicit ambiguous-delivery recovery and operational rollout remain required. Upstream still pre-mints its unused token before the guard; external authorization changes are not atomic with forwarding or GitHub binding.

## Authenticated manager command process (#23)

`NewCommandServer` adds a separate POST `/launch/v1` role, pinned to a manager-only certificate DNS SAN, a recovered owner and the durable `CommandAdapter`. It accepts a strict versioned token-free launch request and unique lease/request IDs. Agent methods, token/unknown fields, duplicate keys, invalid versions and other routes are rejected. The TLS verification and bounded server/client infrastructure are shared with the agent transport; the endpoint does not expose agent operations or receipt admission. Provision different manager/supervisor identities and listeners before any later deployment. Mounting the handler on plaintext does not bypass its peer check.

The reference executable is built with `go build ./cmd/gharp-launch` from this module. It accepts exactly these five positional arguments: repository URL, runner name, container name, comma-separated labels, pinned image. There is no token argument. Configure `GHARP_COMMAND_ENDPOINT`, `GHARP_COMMAND_CERT`, `GHARP_COMMAND_KEY`, `GHARP_COMMAND_CA` and `GHARP_COMMAND_SERVER_NAME` explicitly. The CA file is a private trust pin, not the system root pool. Optional `GHARP_COMMAND_TIMEOUT` defaults to 30s and must be positive and at most 2m. Certificate/key files and endpoint installation are not provisioned here.

The client generates independent random 128-bit lease/request IDs and makes one attempt with no proxy, redirect or body retry. Invalid argument counts fail before credential-file access or networking. Success is silent; failure emits only `launch denied` and exits 1. It never echoes argv, backend errors or key material. Failure/timeout does not authorize retrying an uncertain effect or clearing a lease. Upstream's two-second command observation window remains independent of this longer-lived supervisor protocol.

Tests run the command entry function in actual child processes using synthetic PEM files and a minimal environment, through the authenticated manager endpoint, SQLite receipt, supervisor and separate authenticated agent test endpoint. They check valid launch, replay, extra token rejection, wrong-role same-CA certificates, agent/token frames, cancellation after mint entry, plaintext denial and stale server ownership. The executable itself is compiled natively and for Linux ARM64; ARM64 ELF header validation establishes compilation only, not host execution, bootstrap or installation. Hosted CI repeats race checks and the ARM64 build. No real credentials, OCI access, production command template or service was installed.

## Bound agent configure manifest (#25)

The agent reference wire contract is now explicitly v2 at `/agent/v2`. Configure carries the full committed bootstrapping lease, including its validated namespace and exact token-free manager launch fields. V1 routes/frames, missing manifests and inconsistent job/name/container/repository/image/label metadata are rejected before consuming token input or calling the backend. There is no automatic downgrade. The manager command endpoint remains `/launch/v1`; its external request contract is unchanged.

`CommandAdapter` validates and atomically reserves a `LaunchManifest` with the receipt and global lease. The journal validates it on every read/write; the supervisor reloads the committed bootstrapping lease before configure. That exact metadata accompanies token delivery and remains present through running/quarantine/recovery until physical retirement. The agent can configure the bound repository/image/names without access to the broker database. A real agent must additionally pin its runtime policy, record the manifest under the exact key in its independent durable ledger, reject conflicting reuse, fence epochs and use the same binding for start/cleanup. An authenticated broker remains trusted to attest the receipt; structural consistency is not an independent GitHub signature.

The old direct `Supervisor.Launch` remains a local unbound diagnostic API. It does not carry a manifest and cannot complete remote configure; if invoked with a remote agent it can mint once before configure denies and retains a quarantined lease. Use the bound command path for the intended service assembly. Existing unbound local model tests are not evidence of a usable remote bootstrap path. Old strict journal readers reject the optional Manifest field when present; no production migration/downgrade is performed.

Tests verify the full committed manifest arrives unchanged over authenticated TLS, survives SQLite reopen and revocation, and cannot be changed by mutating a returned value. Both client and authenticated server deny metadata tampering; client denial occurs before reading the private token stream. Legacy v1 frames and unbound remote attempts are denied, while the existing gateway/command/child-process integration remains functional with v2 agent messages. This still does not implement a real runtime/bootstrap agent or registration settlement.

## Independent durable agent controller (#27)

`ProvisionAgent` explicitly creates a separate pinned SQLite reference journal; `OpenAgent` accepts only an existing agent-role store and never attaches to a plain broker store or provisions a missing journal. Store identity must differ from the broker identity. `RuntimePolicy` independently pins the broker store ID, namespace, immutable image and canonical label digest. Policy changes require an explicit reviewed migration preserving history; a different policy cannot silently open the file.

The agent stores its own epoch high-water mark, fence readiness, one active key, exact lease/manifest, typed bootstrap/exit certificates and permanent retired job/lease/request history. The broker journal is not shared. The optional typed Agent extension is rejected by old strict readers. Both reference journals retain the 8 MiB state cap and fail closed at capacity, without pruning or automatic reset.

Linux flock and Windows LockFileEx hold a separate `.lock` file for the service lifetime. Other targets fail closed. Parent-directory aliases are canonicalized, and a symlink/nonregular lock file is rejected. Lock files are never automatically unlinked; an open attempt can leave a lock file beside a missing journal without initializing the journal. Use one protected canonical local journal/lock path per runtime, with trusted parent directories and no hardlink aliases. The lock coordinates cooperating services using that path; it is not a global Docker daemon lock or protection against privileged path replacement. Runtime/socket access must be exclusive before deployment. Windows tests verify actual mandatory-lock exclusion; they do not establish production ACLs.

Every backend effect runs under the lifetime owner and an in-process serial gate. Fence first commits the higher epoch and disables readiness, even if subsequent lease validation or backend fencing fails. Configure commits the exact bound lease and configuring intent before consuming the private stream through the backend. Start is allowed once from a verified configured state and commits starting first. Cleanup accepts only the known binding/current owner and commits cleaning first. No token, raw payload or backend error field is stored. The authenticated server contains backend panics with a fixed response; the already committed intent remains held rather than being released or replayed.

Reopen disables readiness and preserves a committed `running` record for cleanup. It marks unresolved configure, start, and cleanup records `unknown`, and keeps `refused` ones (see Refused launch). A reopened record cannot resume configure or start. A fresh fence certificate is still required; an omitted broker lease cannot hide an agent-held key. Old epochs, conflicting/reused keys/jobs, wrong runtime policy, expired token metadata and second active keys fail before backend effects. Fence/Close cannot overtake an in-process effect; Close retains the OS lock until calls join. Backend context cancellation remains cooperative. A local process/lock exit cannot certify that previously accepted Docker/GitHub requests have settled.

Only a full matching backend certificate establishes settled starts, bootstrap/runtime exit, registration absence and no future registration. It atomically records retired history and clears the active key. A proof with only the local facts is recorded as `cleaned` and keeps the key active (see Registration settlement). Timeout, token expiry, an empty listing, crash or malformed proof never releases it. A known bootstrap runner ID survives broker acknowledgement loss and is supplied to cleanup; inconsistent supplied IDs are denied. A previously settled retired key can return its certificate for a successor epoch without repeating cleanup, while configure/start reuse remains denied. Unknown outcomes can remain quarantined indefinitely until actual external settlement is established.

Tests inspect intent through separate SQLite connections before each backend effect, enforce cross-process ownership, kill real processes during fence/configure/start/cleanup, reopen and verify no replay, reject every incomplete exit-proof component, preserve retired history, exercise blocked Close/Fence, and scan durable files for a synthetic token canary. Integration connects recovered gateway, durable command/supervisor, mutual TLS and this independent controller with a synthetic runtime backend. Process termination is not power-loss, valid-backup rollback, dishonest-storage or real external fencing evidence.

This implements independent agent bookkeeping, not the Docker/GitHub/bootstrap backend or an installed service. Live acceptance remains required; the Docker backend is described under Runtime agent (#55) and registration settlement under Registration settlement (#59). No OCI access, real credentials, registration, service installation or production change occurs in this increment.

## Constrained reconciler CLI (#29)

The pinned [upstream Docker wrapper](https://github.com/muhac/actions-runner-pool/blob/e6804c5bf36de8eb969019ec5ee478f1fc6d9997/internal/reconciler/docker.go) uses three forms: `inspect --type=container --format={{.Id}} NAME`, `ps -a --filter name=PREFIX --format {{.Names}}|{{.CreatedAt}}`, and `rm -f NAME`. `cmd/gharp-docker` accepts only these forms. It never shells out, opens a runtime socket or falls back to native Docker; run/exec/prune/alternate templates/global Docker options are denied before credential-file access or networking. No host PATH or command was installed here.

`NewReconcilerServer` exposes a separate manager-authenticated `/reconcile/v1` role with strict bounded frames, fixed errors and no token/agent operations. Configure `GHARP_RECONCILE_ENDPOINT`, `CERT`, `KEY`, `CA`, `SERVER_NAME` and optional `TIMEOUT` using the full `GHARP_RECONCILE_` prefix. Trust/timeout/no-proxy/no-retry handling is shared with the command client. The shim is a protected logical-claim projection, not general Docker inventory: a known held lease reports present until full settlement. Only a known terminal binding can return exit 1 with `No such object`. Unknown names, namespaces, stale owners, missing metadata, storage errors or uncertain cleanup return exit 2 with `unavailable`, which upstream propagates conservatively. They never become a missing-container or empty-inventory success.

The broker now retains each bound manifest and bind timestamp in receipt history after physical retirement. The list prefix must exactly match the configured instance namespace; at most one protected claim is emitted. Its timestamp is the broker bind time, formatted for upstream grace handling, not a claim about physical Docker creation. Historical records missing metadata are not silently filled; unsupported projection fails closed. New strict metadata must match its receipt and held manifest. Old readers reject the optional fields when present; no automatic migration or pruning occurs.

Remove is restricted to the exact recorded name. A terminal record is idempotent; a held record requires pre-existing durable drain intent and a matching current key before cleanup. A stale request cannot drain a successor. Success still requires the full agent settlement certificate and durable broker retirement; an empty runtime listing or logical manager row is insufficient.

New overlays execute the actual pinned `ExecDocker` against a copied test executable acting as the shim child, with synthetic PEM files and a loopback broker endpoint. They exercise inspect/list/remove, timestamp parsing, unknown scope, unsupported native commands, uncertain settlement and terminal idempotency without native Docker. Linux CI runs the entire reconciler package with race detection; Windows runs the added cross-platform proof because upstream's older Docker tests use POSIX shell fixtures. The existing five upstream package suites remain in the runner. Both CLI clients are cross-compiled for Linux ARM64; compilation is not native host execution.

This shim does not intercept upstream GitHub-side ghost deletion, optional maintenance commands or direct workdir cleanup. Those paths require separate configuration/authority review before deployment. Real runtime/bootstrap/registration effects remain a backend requirement; no OCI access, real credentials, service installation, actual registration or production change occurs here.

## Roles and authority

| Role | Authority | Forbidden shortcut |
| --- | --- | --- |
| Admission gateway | Verify original signed webhook and current approved App/org/repo/installation/job policy; submit a canonical admission receipt | A discovered installation, repository cache entry or manager retry cannot create authority |
| Unmodified manager and command wrapper | Recover job ID from the pinned instance-specific name; submit repo/name/label/image launch intent | No direct runtime socket or registration-token argument to the guard |
| Supervisor / registration broker | Own journal, monotonic epoch, global lease and current authority checks; obtain a repo-bound registration token | No fresh journal on restart, mint retry from an uncertain intent, token persistence or automatic lease release |
| Runtime/bootstrap agent | Sole access to the isolated runtime; fence old epochs and lease keys, run configure-only bootstrap, start listener and certify cleanup | A process lock, empty list, stop acknowledgement or elapsed timer is not an exit/settlement certificate |
| Configure-only child | Consume one private token stream, configure exactly the bound ephemeral identity and exit | No job/listener execution while token-bearing bootstrap is alive |
| Listener/workload | Start after durable registration and final authority validation with clean input/environment | No App/broker credentials, token-bearing bootstrap environment or runtime-control socket |

These are protocol roles. Exact UIDs, paths, instance namespace, admission IDs and credentials remain private configuration. A production Unix-socket implementation must pin socket ownership and authenticate peer UIDs (for example with Linux peer credentials), separate receipt submission from launch/agent capabilities, and reject oversized or version-mismatched frames. The Go method interfaces in this reference are trusted in-process calls, not authenticated messages. Their structs are not bearer capabilities or signatures.

The upstream manager still requests a registration token before invoking `RUNNER_COMMAND` and needs an App credential to start. Give it only the unregistered PEM and point it at the [API mediator](#github-api-mediator-43), which holds the App key on the manager's behalf and answers that request with a placeholder. The [repository adapter](#github-repository-adapter-45) is the other holder of the key, in its own process. Never give the manager the real key. This protocol **does not use that token**. A no-fork adapter must omit it from the command template and use the independently authorized broker path. The runtime socket must be exclusive to the agent; the upstream reconciler's Docker CLI operations also need a constrained shim through that authority. The reference exercises synthetic adapters only.

## Journal and ownership

Explicit provisioning creates a new file exclusively with a pinned store identity. `Open` only accepts an existing regular, nonempty SQLite file with matching identity/schema, valid state and successful integrity/settings checks. A missing, empty, wrong or recognizably corrupt store fails closed. It never falls back to provisioning. Partial provisioning is left for inspection rather than deleted automatically.

The local reference uses `modernc.org/sqlite v1.60.1`, matching the baseline overlay pin, with `journal_mode=DELETE`, `synchronous=EXTRA`, a bounded busy timeout and `BEGIN IMMEDIATE` transactions. Critical pragmas are read back. SQLite documents [EXTRA's additional directory sync for DELETE journals](https://www.sqlite.org/pragma.html#pragma_synchronous) and the [locking/storage assumptions behind atomic commit](https://www.sqlite.org/atomiccommit.html). There are no cross-database transactions or network filesystems in the tests.

A single transactional state record contains:

- Store/schema identity and monotonically increasing owner epoch.
- The agent-acknowledged epoch and whether it certified no untracked work.
- Canonical receipt identity, App/job IDs, policy revision, admission/label digests and pinned image.
- Durable admitted/spent/consumed/revoked/terminal state and never-reused lease/request identifiers.
- At most one held global lease, effect phase, bootstrap runner ID and token expiry metadata.

There is **no token, private key, arbitrary backend error or raw webhook body field**. The snapshot is capped at 8 MiB and fails closed at capacity. This is a small reference schema, not a production retention/performance design. Tombstones are never automatically pruned. An indexed/archive-backed production layout needs its own review and replay invariant.

Every mutation checks the current store/owner epoch inside the transaction. Taking ownership increments the epoch and clears the previous fence acknowledgement; it does not clear a lease or receipt history. A new owner cannot resume the old owner's mint/bootstrap/start intent. It must fence the agent and drain that exact old lease before accepting another start, with one exception (#111, see [Taking over a running job](#taking-over-a-running-job-111)).

The agent must independently retain its epoch high-water mark and pending-effect identities across its own failures. A journal epoch alone cannot stop an already-issued external call. A stale message arriving after a takeover or cleaned-key fence must be rejected before external effects. Losing/rolling back a valid database or the agent's independent history is outside the tested crash guarantee and requires an explicit recovery procedure; `quick_check` and a store ID do not detect a valid old backup. Do not copy/restore/reinitialize either authority automatically.

## Durable effect sequence

```mermaid
stateDiagram-v2
  [*] --> reserved: consume receipt + acquire slot
  reserved --> minting: commit before token API
  minting --> token_ready: record expiry only
  token_ready --> bootstrapping: commit before private delivery
  bootstrapping --> registered: bootstrap completion proof
  registered --> start_requested: commit before listener start
  start_requested --> running: start acknowledged
  running --> quarantined: completion / revocation / recovery
  minting --> quarantined: unknown or denied outcome
  bootstrapping --> quarantined: unknown or denied outcome
  start_requested --> quarantined: unknown or denied outcome
  quarantined --> [*]: complete current-epoch settlement proof + terminal tombstone
```

Any unresolved phase may be quarantined, including reserved/token-ready/registered. A crash preserves the last committed intent. The next owner never decides an effect did not happen merely because its acknowledgement was not committed.

1. Validate current authority for a canonical persisted receipt. Reserve the global slot and consume the receipt atomically. Duplicate/reused job, lease or request IDs fail closed.
2. Revalidate authority. Commit `minting` before calling the issuer. Mint at most once for this lease; error, lost response or crash does not authorize an automatic remint.
3. Keep returned bytes in broker-owned memory, validate nonempty bounded length (reference cap 4096 bytes) and unexpired server expiry, then commit `token-ready` with expiry metadata only. GitHub documents a [one-hour repository registration token](https://docs.github.com/en/rest/actions/self-hosted-runners#create-a-registration-token-for-a-repository); this protocol assumes neither single-use semantics nor an individual token-revocation API.
4. Revalidate authority and expiry. Commit `bootstrapping` before private delivery. Send bytes only over an inherited/private stream bound to the exact store/epoch/lease/request and repo identity. Close the stream and join its writer; reject a partial/unconsumed transfer.
5. Require a configure-only bootstrap proof matching the key and runner ID: process exited, input closed, token removed, listener not started. Wipe broker-owned bytes before the listener step, including failure/fenced paths. This is best-effort owned-buffer clearing, not proof of cryptographic heap erasure or every OS/runtime copy.
6. Commit `registered`, revalidate authority/expiry, then commit `start-requested` before asking the fenced agent to start the listener. An ambiguous start keeps the lease. Recheck authority after acknowledgement and quarantine observed changes; this is detection, not atomicity with GitHub job binding.

The pinned [runner v2.338.2 CommandSettings source](https://github.com/actions/runner/blob/d1eb12d4b115c301201de27d667284e1a80f2ab5/src/Runner.Listener/CommandSettings.cs) reads `ACTIONS_RUNNER_INPUT_TOKEN`, registers secret masking and removes the environment variable while processing inputs. This suggests an adapter from a private FD to a **short-lived configure-only process**. It does not prove the image's full bootstrap, absence from every log, or erasure of Linux's initial `/proc` environment. Do not rely on `unset` alone: reap bootstrap before an untrusted workload can execute, then launch a separate listener process with an allowlisted environment and closed token FD.

The real pipe test here runs synthetic helper binaries, not the selected runner image or C# configuration. It checks correct private input consumption, process exit before listener start, no token in argv/environment/output, clean workload input, owned-buffer clearing and absence from journal files. Actual runner registration, temporary Docker exec metadata, runner credential files and diagnostic logs still need image/agent integration tests. Tokens must never enter persistent container `Config.Env` or a job environment.

## Recovery, revocation and release

| Observation | Required action | Never infer |
| --- | --- | --- |
| Owner crash with committed intent | Successor fences old agent requests; retain and quarantine the exact lease | That an unacknowledged mint/configure/start did not occur |
| Uncommitted journal transaction at crash | SQLite rolls it back; retain previously committed state | A partially written in-memory change grants authority |
| Unknown fence or untracked work | Deny new effects; reconcile only scoped known identities | That a successful database takeover means the runtime is fenced |
| Token expired, current inventory empty | Keep the lease until every settlement condition is certified | No late start or registration is possible |
| Configure/start/cleanup timeout | Remain quarantined, with the prior intent if a quarantine write cannot commit | That closing a client connection cancelled the remote operation |
| Complete matching settlement certificate | Atomically mark the receipt terminal and clear the held slot | That clearing a slot permits old-job replay or identifier reuse |

A release certificate must match the **current owner epoch**, exact lease and request. It must certify settled/fenced start transactions, actual runtime exit, bootstrap exit, registration absence and no future registration from an old request. These are stronger properties than list/inspect results. The reference checks every field. In the assembled chain the agent certifies only the local facts, and the broker adds the two registration facts after its settlement (see Registration settlement); the grace is an operational judgment, not proof that no registration can complete, and only a live run can show GitHub's real behaviour.

Unknown registration can remain quarantined indefinitely. GitHub can delete a known runner registration, but token expiry or absence in a current API list does not certify that a previously in-flight registration can never complete later. The agent must not claim it. The broker's settlement (above) does assert it after a fixed two-minute absence, by owner decision (#59); that is a heuristic with a documented residual risk, not a GitHub guarantee.

Define revocation times separately:

- **Requested/observed:** a signed lifecycle signal, operator policy update or failed current-authority check has been accepted. Persist revocation/quarantine and stop granting new effects.
- **Effective:** the agent has fenced old requests, stopped/joined relevant work, settled registration and returned complete matching evidence; terminal retirement is committed. Old keys remain unusable afterward.

External visibility/installation changes can happen between the final check and binding. A local mutex, SQLite transaction or epoch cannot make them atomic with GitHub. Any claimed observation-to-effective bound requires tested polling/freshness, cooperative call deadlines, local stop/fence deadlines and remote cleanup guarantees. The reference supplies a mandatory caller-configured operation timeout, but adapters must honor cancellation; Go cannot forcibly terminate an arbitrary in-process callback. A missed deadline retains quarantine and must not be reported as effective revocation. No production bound or zero unauthorized binding guarantee is established here.

## Executed tests and limits

```sh
go -C research/admission-proof test -count=1 -timeout=90s -run '^TestV2' ./protocol
go -C research/admission-proof test -race -count=1 -timeout=90s ./...
go -C research/admission-proof mod verify
go -C research/admission-proof vet ./...
for client in gharp-launch gharp-docker gharp-ghapi gharp-broker; do
 GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go -C research/admission-proof build -o "/tmp/$client-linux-arm64" ./cmd/$client
 file "/tmp/$client-linux-arm64"
done
python3 research/admission-proof/upstream/run.py --race
python3 - <<'PY'
import runpy,sys
run=runpy.run_path("research/admission-proof/upstream/run.py")["main"]
run.__globals__["PIN"]="057b88c2ef098a3912ad2d05eac3543e7a907b9d"
sys.argv=["run.py","--race"]
run()
PY
```

Go 1.27.4 on Linux exercised 29 focused v2 groups including every named matrix group in #38. `TestV2AssignmentCommitCrash` and `TestV2CleanupCrashAndProof` interrupt SQLite on both sides of binding, terminal binding with drain, and explicit cleanup intent. `TestV2WorkerDeadlines`, `TestV2CleanupCoalesces`, `TestV2QueueRacesBinding` and `TestV2ForwardAlreadyInFlight` distinguish timer, overlap and forwarding order. The cancellation fixture checks the detached quarantine write and retained key. The policy mutation fixture changes the revision once across split reads.

The checked-in harness pins `e6804c5bf36de8eb969019ec5ee478f1fc6d9997`. The accepted manager pin above changes module inputs (SQLite 1.60.1 to 1.62.0), workflows, documentation and other non-Go files. No production Go source differs. Run both against the same overlays. Cloud verification used a local mirror of the exact public commits for the isolated fetch. The harness verifies HEAD and rejects production source changes. The linked #38 PR records the tested head, command outcomes and hosted run so the evidence can identify the commit containing this document.

The suite kills real separate processes before commit and after each committed effect phase, reopens actual SQLite state, competes three processes for one lease, checks stale owners, and checks atomic slot retirement plus terminal history. It runs a synthetic token through an actual child stdin pipe and starts a distinct clean workload helper only afterward. It also executes authority changes during mint/configure/start, bad bootstrap proof, expiry, cancellation and uncertain cleanup scenarios.

Process kills do not simulate kernel/power failure, dishonest storage flushes, corrupt sector writes, privileged rollback or agent/Docker/GitHub failure. Windows runs local reference tests; Windows ACL and power-loss durability are not established. Hosted Linux CI runs the same tests with the race detector. No OCI access or real credentials/registration occurs.

The original admission controller remains a memory model with its deliberate lost-journal counterexample. The separate durable gateway, command path, agent ledger and constrained reconciler are reference implementations. A real fenced runtime/bootstrap agent and GitHub adapters remain to be integrated and verified. Existing #4/#5/#6, empty live admission and pilot/deployment/publication gates remain unchanged.

## Runtime agent (#55)

`agentd` and `cmd/gharp-agent` are the real `Agent` backend on the Docker CLI, wrapped by `DurableAgent` (journal, epoch ledger, lifetime lock, one active lease) and served by `NewAgentServer` over mutual TLS. Tests use a fake `docker` executable that logs argv, environment and stdin; no real Docker, host or GitHub is involved.

```sh
gharp-agent -config agent.json -provision   # once; creates the agent journal
gharp-agent -config agent.json              # serves an existing journal only
```

The configuration is strict JSON (unknown and duplicate keys refused) and holds no secret and no token. TLS keys are files readable by their owner only.

```json
{"store": {"path": "/var/lib/gharp-agent/agent.db", "id": "agent-1"},
 "brokerStoreId": "broker-1", "namespace": "example-pool-",
 "image": "registry.example/runner@sha256:<64 hex>", "labels": ["self-hosted", "linux", "ubuntu", "gharp", "trusted"],
 "dataRoot": "/srv/gharp-pilot/docker",
 "listen": "127.0.0.1:8445",
 "tls": {"cert": "...", "key": "...", "ca": "...", "peerName": "supervisor.internal"},
 "docker": {"path": "/usr/bin/docker", "uid": 995, "host": "unix:///run/user/995/docker.sock", "network": "gharp-jobs", "networkDriver": "bridge"},
 "runner": {"entrypoint": "/gharp/entrypoint", "stateDir": "/runner-state", "tmpfs": [{"path": "/tmp", "size": "256m", "exec": true}]}}
```

`brokerStoreId`, `namespace`, `image` and `labels` are the pinned runtime policy, identical to the broker's. `tls.peerName` is the DNS name the supervisor's client certificate must carry; the agent's own certificate must not carry it. The image must be a digest; a tag is refused, as are a non-loopback `listen` and the networks `host`, `bridge`, `none` and `container:*`. `docker.host` must be exactly `unix:///run/user/<uid>/docker.sock` for the configured `uid`: no dot segments, no other socket. `dataRoot` has no default and must be canonical. `networkDriver` defaults to `bridge` and accepts only `bridge`; the network itself is created beforehand. `runner` is optional: omitted `tmpfs` means the defaults (`_diag` 32m, `/tmp` 256m exec); an operator list is used as given plus the `_diag` mount, which cannot be dropped and, if listed, must be exactly `32m` and not `exec`. A tmpfs path that equals, contains or lies inside the state directory or another tmpfs path (whole path segments), or that equals or contains the entrypoint, is refused. Only `_diag` (32 MiB) is a measured #11 result; the other sizes are starting points. tmpfs counts against the 3 GiB container memory limit, so the work directory, tool cache and listener `HOME` are not tmpfs: the image keeps them in the lease's volume at `stateDir`, whose only size limit is the dedicated daemon's filesystem. `Cleanup` removes it with the lease.

### What the backend does

The CLI is run from an absolute path with an argv slice, never a shell. Its environment is rebuilt from `DOCKER_HOST`, optional `DOCKER_CONFIG` and `PATH`-like locators; credentials and proxies from the agent's own environment never reach it. Command output is never logged or placed in an error, and output longer than 64 KiB is a failure, never a shorter listing. Every value that reaches argv (names, repository URL, labels, ids, image) is validated against the pinned policy first, and none can begin with `-`.

- **Daemon check.** Before any effect, on every call and at service start, `docker info` must report a rootless daemon whose data root equals `dataRoot`, and the dedicated network must exist with the expected driver. The daemon's ID is stored beside the journal (`<store.path>.daemon`) on first use and compared afterwards; the network's ID (64 hex, driver `bridge`) is pinned the same way in `<store.path>.network`, so a recreated network refuses. A mismatch or an unreadable answer refuses.
- **Ownership by label.** Every container and volume carries `gharp.lease=<leaseID>` and `gharp.owner=gharp-agent`. The agent acts on an object only after inspecting those labels (containers by ID). A volume counts only if it is a plain `local` volume with no options. A name match proves nothing.
- **Inventory.** Fence, Configure, Start and Cleanup list every container and volume, then inspect all of them. Truncated, malformed, duplicate or inconsistent listings fail as a whole, including output that cannot be scanned and inspect rows that do not match the listed IDs one to one. Fence reports `NoUntrackedWork` only if every object is this lease's own. Configure requires an empty daemon before its first creation (so a same-named stranger is never reused; Docker returns an existing volume without error, so the volume is read back after creation). Start requires nothing but this lease's objects.
- **Configure** creates the volume and a configure-only container `<name>-cfg`, then runs `docker start --attach --interactive` with the token on stdin only. The token is copied once into a private buffer, wiped on return, and accepted only as a single line of at most 4096 bytes. The container prints one `GHARP_RUNNER_ID=<n>` line and exits; the agent checks the exit code, removes it by ID, and returns the runner id. The registration lives only in the lease's volume.
- **Start** requires exactly one volume, this lease's own, named `<name>` (Docker would silently recreate a missing one), then creates the listener container `<name>` from it and starts it.
- **Cleanup** stops and removes only this lease's own containers (by ID) and volume, then requires a complete, empty inventory. A stranger, an anonymous volume left by an image, or another lease's object is never deleted and keeps the lease. It is idempotent.
- One lease at a time: a second Configure while a lease is held returns busy before any Docker call. A cleaned request id is refused for good (the journal also keeps this across restarts).

Container flags (both containers): `--pull never --restart no --user 1001:1001 --read-only --cap-drop ALL --security-opt no-new-privileges=true --cpus 1 --memory 3g --memory-swap 3g --pids-limit 512 --network <dedicated>`, the two ownership labels, the lease's named volume at `stateDir`, the bounded tmpfs mounts, and `--entrypoint` set explicitly. The volume is created with `--driver local` and no options. There is no socket mount, bind mount, host network, device, published port, capability, environment variable or privileged mode. The configure container has `--log-driver none`; the listener uses a 10 MiB `local` log.

### Image contract

The pinned image must provide `entrypoint` with two modes: `configure --state-dir D --url URL --name NAME --labels L` reads the token as one line from stdin, registers an ephemeral runner, keeps its state in `D`, prints `GHARP_RUNNER_ID=<n>`, exits 0 and does not start the listener; `listen --state-dir D` runs the listener from that state. `D` must be writable by uid 1001. The wrapper passes the token to the pinned runner's `config.sh` in `ACTIONS_RUNNER_INPUT_TOKEN` for that command only, keeps the token out of argv, and discards configuration output. The `ProcessExited`, `TokenRemoved` and `ListenerNotStarted` fields rely on this contract: the agent verifies the exit code and the single id line, not what happens inside.

### Registration is never claimed by the agent

The agent holds no GitHub credential, so it never sets `RegistrationAbsent` or `NoFutureRegistration`: Cleanup reports only local facts, so the durable agent records the lease as `cleaned`, never `retired`, and the broker's settlement retires it. Settling the registration belongs to the broker (#59). A fresh, complete empty inventory is required for the local exit proof. The backend also needs evidence that the lease's Docker launch calls settled, either from the process that issued them or from a committed `running` record read on agent restart, or from a proven refusal (below).

### Refused launch (#95)

A failed `volume create`, `create` or `start` is uncertain unless all of this holds. The CLI exited by itself, was not cancelled, and printed a line beginning `Error response from daemon: `. That text only opens the check; it is never logged, and unrecognised text means uncertain. Then, for a creation, a complete inventory taken after the error holds no container and only this lease's volume. For a start, an inspect by container ID shows status `created`, a zero start time, PID 0 and restart policy `no`.

The backend then returns `ErrRefused` and `DurableAgent` records `refused`. The record stays active across restarts and failed cleanups. Its `Cleanup` still removes the lease's objects and requires a complete empty inventory before recording `cleaned` with the three local facts, so nothing is freed while a container or volume remains. The broker and the wire format are unchanged: the broker quarantines the failed launch, cleans up, settles the registration and retires the lease, and the receipt stays spent. The manager's row ends when its sweep finds the lease gone.

The writes only move from agent to broker to manager, and each can be repeated. A death before `refused` is written reopens as `unknown`; a lost write leaves the slot held, never freed early. An older binary refuses a journal that holds `refused`, as it refuses any unknown state.

### Taking over a running job (#111)

`Acquire` leaves a lease in `start-requested` or `running` as it is. After the fence, the new owner asks the agent about that exact lease (`running`, a separate method of `/agent/v2`). The agent answers yes only when its journal records the start as committed and the daemon shows the lease's one listener container running; a container that is gone or stopped is a clear no. Then the new owner either keeps the lease as `running`, with the original key and start time, so that the maximum runtime is unchanged, and watches it itself, or drains it as `recovery`. If the agent cannot tell, including an agent without the method, the broker does not start and nothing changes. A timeout for want of a job that was not yet carried out is withdrawn the same way.

The old owner stays fenced by the epoch on every journal write and every agent call. A lease key older than the owner's epoch is valid only for such a lease; it grants no configure or start. The journal format is unchanged.

### Failure before any Docker change (#98)

Until the volume creation, `Configure` only reads: the token line, `info`, `network inspect` and the listings. A failure there, including a daemon that is unreadable, not the pinned one or not empty, returns `ErrUntouched`, and `DurableAgent` records `refused` as above, even if the request has expired, since no call is outstanding. No new journal state is needed. `Cleanup` still requires the pinned daemon and a complete empty inventory, so the lease is held until the fault is gone and then released. A failure of the volume creation or anything after it is not covered, and neither is an agent death before the record is written.

### Launching a job again (#108)

The broker may launch a job again when its runner was given another job. The agent accepts the job ID once more, under a new lease and request ID, only when every earlier record of that job is settled (`retired`, `cleaned` or `released`: nothing of it runs or can still appear). Request and lease IDs stay spent for ever, so a stale request is still refused. The agent cannot know which job a runner ran; that judgement is the broker's, which re-arms only a job GitHub still shows waiting. A journal with two records of one job cannot be opened by an older agent.

### Restart recovery (#69)

The agent commits `running` only after a successful configure and start for the same key. The Docker backend waits for the launch commands and inspects the listener in `running` or `exited` state before Start returns success. On reopen the agent can use that receipt only to confirm or clean the same lease after a fresh owner fence. It commits `cleaning` before calling the backend. The backend revalidates the pinned daemon and network, removes only the lease's inspected objects, and checks for a complete empty inventory before returning the three local exit facts. The broker then handles registration settlement and the absence grace.

A lease without a committed `running` receipt or a prior local exit proof remains subject to ordinary cleanup rules. An interrupted or failed recovery cleanup loses its restart eligibility and stays quarantined. Journals that already recorded `unknown` lack a running receipt. This recovery uses the existing journal format and requires no Docker restart detection or journal reset.

### Verified only on the host

Not established by the fake: the rootless daemon's actual behaviour for these flags and the effective limits; the exact `docker info`/`inspect` format output of the installed Docker; the image contract and the volume ownership; the exit code semantics of `docker start --attach` on a real daemon; tmpfs sizes under real jobs; whether a real configure fits in a call (the context is cancelled after 25 s and the Docker child may take up to 5 s more, against the broker client's 30 s; a late answer is treated as quarantine); egress restrictions on the job network. `agentd/smoke.sh` checks the hardening flags against the dedicated daemon. It prints its plan and does nothing without `--execute`, suffixes its object names and `gharp.smoke` label value per run, exits 130/143 on INT/TERM after one cleanup, requires the volume to read back as driver `local`, acquires and holds `<--agent-store>.lock` exclusively throughout execution and final inventory verification (refuses if unavailable or without `flock`), requires the exact rootless socket for `--uid`, the `--data-root` and an empty daemon, never pulls an image, deletes only what it verifiably created, and never handles a token.
