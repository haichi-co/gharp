# gharp deployment runbook (#56)

One-sitting install of the admission broker, runtime agent, GitHub API mediator and the pinned upstream manager on the Ubuntu 24.04 ARM64 host, plus the one-minute change for adding or removing an organization, a [personal account](#personal-accounts) or a repository.

**Status: written and checked offline only. No host, GitHub App, secret or Doppler entry was touched.** [What was and was not verified](#what-was-not-verified) and [Open questions](#open-questions) come last; open questions 1 and 2 stop a live run until answered.

Depends on #54 (allowlist), #55 (agent), #59 (settlement), #60 (mediator reads the allowlist), #62 (agent hardening) and #71 (failed registration frees the slot) being merged. The binaries build from `research/admission-proof`.

## Layout, and why `deploy/` is at the root

Issue #56 names `deploy/` and `docs/runbook.md`, and neither `AGENTS.md` nor `README.md` sets another convention, so both live at the repository root. `research/admission-proof` stays the Go module the binaries are built from.

```text
deploy/systemd/      gharp-agent, gharp-ghapi, gharp-broker, gharp-manager units
                     (broker BindsTo agent; agent Upholds broker, see the coupling note below)
deploy/sysusers.d/   the three service users (the agent uses the existing pilot account)
deploy/tmpfiles.d/   directories and modes
deploy/etc/          *.example templates, placeholders only
deploy/bin/          gen-tls.sh, gen-unregistered-pem.sh, fetch-secrets.sh, extract-manager.sh, seed-manager.py
```

| Service | Runs as | Listens (loopback) | Limits (control plane only, unmeasured) |
| --- | --- | --- | --- |
| `gharp-agent` | the pilot account (uid 995), rootless socket only | 8445 mutual TLS | 256M, 25% CPU, 128 tasks |
| `gharp-ghapi` | `gharp-ghapi` | 8081 | 128M, 10% CPU, 64 tasks |
| `gharp-broker` | `gharp-broker` | 8080 webhook, 8443 command, 8444 reconciler | 256M, 25% CPU, 128 tasks |
| `gharp-manager` | `gharp-manager` | 9000 (binds all interfaces; the unit's IP filter makes it loopback-only) | 256M, 25% CPU, 128 tasks |

The 1.25 CPU / 4 GiB / 768-task slice from #5/#11 belongs to the pilot account's cgroup and bounds the job containers; the units above add about 0.9 GiB outside it. **Broker and agent are coupled (#67).** `gharp-broker.service` has `BindsTo=` and `After=gharp-agent.service`. The broker keeps using the session it opened with one agent process, and a restarted agent refuses that session, so the lease would stay stuck until someone restarted the broker. `BindsTo=` with `After=` stops the broker when the agent is inactive; the agent's `Upholds=gharp-broker.service` starts the broker whenever the agent is active and the broker is inactive or failed. Consequences: stopping the agent stops the broker; the agent's recovery starts the broker again; restarting the broker alone does not touch the agent. To keep the broker stopped, stop the agent as well (or stop both in one transaction). This has not been run on a host (see [what was not verified](#what-was-not-verified)).

`gharp-agent` and `gharp-manager` have `IPAddressDeny=any` with loopback allowed, which also keeps the manager away from GitHub at the host (the mediator's open gate). Job containers are not covered by that filter.

## Prerequisites

- Merged `main` containing #54, #55, #59, #60, #62 and #71; Go 1.26.1 or newer on a build machine.
- Host: Ubuntu 24.04 ARM64, the #11 prerequisites in place (pilot account, Docker 29.10.1 rootless runtime, 15 GiB storage image, cgroup slice), systemd 255, `openssl` 3, `python3`, `doppler` CLI, `jq` optional.
- The runner image reference `name@sha256:<64 hex>`, built from `deploy/runner-image` and published to a registry ([Runner image](#runner-image), open question 1).
- Owner: GitHub org admin on each organization, Doppler access to `haichi-co` / `prd`, a hostname for the webhook.
- Protected, never touched by this kit: the two existing OCI runner services and the separate edge-wsl2 runner.

## Configuration map

Doppler project `haichi-co`, config `prd`. The first three secrets below exist in `prd` (and `dev`) since 2026-12-24, with notes; `GHARP_APP` holds the App's non-secret metadata and private-key fingerprints. Never print a value; scripts redirect into files.

| Item | Secret | Doppler name | Where it lives on the host | Used by |
| --- | --- | --- | --- | --- |
| App private key (real, write authority) | yes | `GHARP_APP_PRIVATE_KEY` | `/etc/gharp/secrets/app.pem`, root 0600; each unit gets a 0400 copy via `LoadCredential` | broker, mediator |
| Webhook secret | yes | `GHARP_WEBHOOK_SECRET` | `/etc/gharp/secrets/webhook-secret` | broker, and the manager's stored copy (`seed-manager.py`) |
| Manager admin token | yes | `GHARP_MANAGER_ADMIN_TOKEN` | `/etc/gharp/secrets/manager-secret.env` (`ADMIN_TOKEN=`) | manager |
| Personal usage token, optional ([budget](#budget-github-first-gharp-from-75)) | yes | `GHARP_BUDGET_TOKEN` | `/etc/gharp/secrets/budget-token`, root 0600; the mediator gets a copy via `LoadCredential` | mediator |
| TLS keys for the three roles | yes | none; regenerated by `gen-tls.sh` | `/etc/gharp/tls/keys/*.key`, root 0700 dir | all four |
| Unregistered manager PEM | no (registered nowhere) | none | `/etc/gharp/secrets/manager-unregistered.pem` | manager |
| **Allowlist (the one file that grants access)** | no | `GHARP_ALLOWLIST` (copy) | `/etc/gharp/allowlist.json` | broker and mediator |
| Broker settings | no | none | `/etc/gharp/broker.json` | broker |
| Agent settings | no | none | `/etc/gharp/agent.json` | agent |
| Manager settings | no | none | `/etc/gharp/manager.env` | manager |
| App ID, org, user and repo IDs | no | none | inside the allowlist (installation IDs are only given to `seed-manager.py`) | broker, mediator |

Settings that must agree across files, or the broker, agent and manager refuse each other: `image` (broker, agent, `RUNNER_IMAGE`), `labels` (broker, agent, `RUNNER_LABELS` and the fixed list in `RUNNER_COMMAND`; see [Job labels](#job-labels)), `namespace` = `RUNNER_NAME_PREFIX` + `GHARP_INSTANCE_ID` + `-` (`gharp-pilot-`), broker `store.id` = agent `brokerStoreId`, and the agent's `dataRoot` = the pilot daemon's data root (also the smoke script's `--data-root`) with `docker.uid` = the uid in `docker.host` and in the agent unit's socket path. `deploytest` checks the file-to-file agreements on the templates.

The manager's environment is inherited by the `RUNNER_COMMAND` child, so the `GHARP_COMMAND_*` and `GHARP_RECONCILE_*` variables in `manager.env` reach `gharp-launch` and the `gharp-docker` shim. With `GITHUB_API_BASE` set, no manager API call reaches `api.github.com`; `GITHUB_WEB_BASE` stays `https://github.com` and only builds the repository URL.

`RUNNER_COMMAND` must contain all five upstream placeholders (`ContainerName`, `RegistrationToken`, `RunnerName`, `RepoURL`, `Labels`) as a substring, yet `gharp-launch` takes exactly five arguments and no token. Each array element is rendered separately by `text/template`, with no shell, so the token placeholder is hidden in a template comment inside the first element (`{{.RepoURL}}{{/* {{.RegistrationToken}} */}}`): it renders to the repository URL alone, the token never appears, and `gharp-launch` gets five arguments.

Fixed in the manager unit and env: `GITHUB_API_BASE=http://127.0.0.1:8081` (the mediator), `RUNNER_COMMAND` pointing at `gharp-launch`, `MAX_CONCURRENT_RUNNERS=1`, the runner labels, the pinned image.

## Install order

Commands run on the host as a sudo-capable operator from a checkout of this repository, unless marked **workstation**.

### 1. Build (workstation)

```sh
cd research/admission-proof
mkdir -p ../../dist
for c in gharp-broker gharp-agent gharp-ghapi gharp-launch gharp-docker; do
  GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o ../../dist/$c ./cmd/$c
done
```

Copy `dist/` and `deploy/` to the host. `dist/` is not committed.

#### Runner image

`deploy/runner-image` is the upstream `myoung34/github-runner` ARM64 image, pinned by digest (runner 2.338.2), plus the `/gharp/entrypoint` wrapper of the [image contract](../research/admission-proof/protocol/PROTOCOL.md#image-contract). It also keeps everything large on disk, in the lease's volume: the work directory (`/runner-state/_work`, with checkouts, `node_modules` and build output), the tool cache (`AGENT_TOOLSDIRECTORY`) and the listener's `HOME` with package-manager caches (see [Job disk space](#job-disk-space)). `/tmp` stays a 256 MiB tmpfs. The agent and the image change together: an agent without the `_work` tmpfs cannot run jobs on an older image. Publish the new image, repin its digest and install the matching agent in one step; changing the digest needs new journals, as in [Upgrading](#job-labels). CI (`runner-image.yml`) builds and checks it on every change and pushes nothing. To build it by hand (an amd64 machine needs QEMU for arm64):

```sh
docker buildx build --platform linux/arm64 --load -t gharp-runner:local deploy/runner-image
```

A pilot needs the image **published to a registry**. The agent pins `name@sha256:<64 hex>` and never pulls, and a `docker load`ed image has no repository digest, so loading it on the host is not enough. After publishing, pull that exact reference as the pilot account on the pilot daemon. Publish with the **Publish pilot runner image** workflow on `main`. It fails unless the `haichi-co/gharp-runner` package is confirmed private both before and after the push (the repository is public, the image must not be). Then copy the digest-pinned reference from the run summary. Use this same reference for promotion after pilot verification.

**Published** (run 51290603636 from `main` `67a02ae`, 2026-12-23): `ghcr.io/haichi-co/gharp-runner@sha256:cd963d2f2f418a0e7197e363702647bdf47662b4c6c627b00aab28fa2b242bd3`. The templates carry it. **It predates issue #99: do not run it with the current agent**, which no longer mounts a `_work` tmpfs, so its jobs cannot write their work directory. Publish a new image and repin it first. An anonymous pull is refused. The digest names a manifest list with the ARM64 image and its build-provenance attestation; the ARM64 daemon picks its platform. On the host, as the pilot account against the pilot socket only, sign in with the token the host already holds and pull that exact reference:

```sh
DOCKER_HOST=unix:///run/user/995/docker.sock docker login ghcr.io -u <GITHUB_USER> --password-stdin <<<"$GHCR_TOKEN"
DOCKER_HOST=unix:///run/user/995/docker.sock docker pull ghcr.io/haichi-co/gharp-runner@sha256:cd963d2f2f418a0e7197e363702647bdf47662b4c6c627b00aab28fa2b242bd3
```

### 2. Owner-only: create the GitHub App and its secrets

Do this before the configuration files, because the App ID goes into them.

**Created on 2026-12-24.** These values are not secret:

| Field | Value |
| --- | --- |
| Name | `gharp-haichi` |
| Owner | `haichi-co` |
| App ID | `6377841` (goes into `allowlist.json` and `seed-manager.py --app-id`) |
| Client ID | `Iv23liffYpam5E3gCS1z` (not used by gharp; the App authenticates by App ID and private key) |
| Settings | https://github.com/organizations/haichi-co/settings/apps/gharp-haichi |

GitHub refuses to create an App with an active webhook and no URL. Because ingress was not set up yet, the App was created with the webhook **inactive**. Once `<PUBLIC_HOST>` exists, do step 2 and step 4 in the App's settings: activate the webhook, set the URL and secret, and subscribe to **Workflow job**. Until then, GitHub sends no jobs to gharp. Installations (step 7; IDs are not secret):

| Account | Installation ID | Repositories | Installed |
| --- | --- | --- | --- |
| `haichi-co` | `196972994` | all | 2026-12-24 |

Add a row for each organization installed later (see [Add](#add-an-organization-or-repository)). Installing on another account first needs the App made public (App settings, Advanced); the allowlist still decides which repositories get runners.

1. In the haichi-co organization: Settings, Developer settings, GitHub Apps, New GitHub App.
2. Webhook: active, URL `https://<PUBLIC_HOST>/github/webhook` (see [ingress](#webhook-ingress)), secret from `openssl rand -hex 32`. The value appears once, in your own terminal; paste it into the App form and into Doppler (`GHARP_WEBHOOK_SECRET`) and nowhere else.
3. Repository permissions, exactly these:

   | Permission | Level | Needed by |
   | --- | --- | --- |
   | Metadata | Read-only | mediator and broker (always on) |
   | Actions | Read and write (Read-only is enough without the [fallback](#fallback-jobs-that-wait-too-long) or in dry run) | mediator (runner and job reads), broker (job and assignment scans), fallback (cancel and re-run) |
   | Administration | Read and write | broker (registration tokens); the mediator requests `read` only |

   No organization or account permissions. The optional [budget](#budget-github-first-gharp-from-75) feature needs more.
4. Subscribe to **Workflow job**. `installation` and `installation_repositories` are delivered to every App; tick them if the form offers them.
5. Create the App, note the **App ID** (not a secret), generate a private key, put the downloaded `.pem` into Doppler as `GHARP_APP_PRIVATE_KEY`, and delete the local file.
6. Put an admin token in Doppler as `GHARP_MANAGER_ADMIN_TOKEN` (`openssl rand -hex 32`).
7. Install the App on each organization or [personal account](#personal-accounts) (Install App, **Only select repositories**; the installation URL contains the numeric installation ID, `https://github.com/organizations/<ORG>/settings/installations/<ID>`). Installing alone grants nothing: the allowlist decides (#4). An all-repositories install is also admitted (owner decision: the allowlist is the only authority); selected repositories is still the tidier choice.

### 3. Host base

```sh
PILOT=$(getent passwd 995 | cut -d: -f1); echo "pilot account: $PILOT"
sudo install -m 0644 deploy/sysusers.d/gharp.conf /etc/sysusers.d/gharp.conf && sudo systemd-sysusers /etc/sysusers.d/gharp.conf
sed "s/gharp-pilot/$PILOT/g" deploy/tmpfiles.d/gharp.conf | sudo tee /etc/tmpfiles.d/gharp.conf >/dev/null
sudo systemd-tmpfiles --create /etc/tmpfiles.d/gharp.conf
sudo install -m 0755 -o root -g root dist/gharp-* /opt/gharp/bin/
sudo install -m 0755 -o root -g root deploy/bin/seed-manager.py /opt/gharp/bin/
sudo ln -sf /opt/gharp/bin/gharp-docker /opt/gharp/shim/docker
```

### 4. Secrets and certificates

```sh
read -rs DOPPLER_TOKEN; export DOPPLER_TOKEN
sudo --preserve-env=DOPPLER_TOKEN deploy/bin/fetch-secrets.sh
unset DOPPLER_TOKEN
sudo deploy/bin/gen-tls.sh                # three roles, three CAs, six certificates
sudo deploy/bin/gen-unregistered-pem.sh
sudo ls -l /etc/gharp/secrets /etc/gharp/tls/keys   # modes only; expect root, 0600/0700
```

The Doppler token is a service token for `haichi-co` / `prd`; use a read-only one and revoke it afterwards. `gen-tls.sh` refuses a non-empty directory and checks before finishing that each leaf verifies only under its own role's CA and that the agent-role client certificate does not name the manager, which is the rule the broker enforces at start. Move `/etc/gharp/tls/ca-keys` off the host afterwards; nothing reads it.

### 5. Configuration

```sh
sudo install -m 0644 deploy/etc/allowlist.json.example       /etc/gharp/allowlist.json
sudo install -m 0644 deploy/etc/fallback.toml.example        /etc/gharp/fallback.toml
sudo install -m 0644 deploy/etc/broker.json.example          /etc/gharp/broker.json
sudo install -m 0644 deploy/etc/agent.json.example           /etc/gharp/agent.json
sudo install -m 0644 deploy/etc/manager.env.example          /etc/gharp/manager.env
sudoedit /etc/gharp/allowlist.json /etc/gharp/broker.json /etc/gharp/agent.json /etc/gharp/manager.env
grep -n '<[A-Z_0-9]*>' /etc/gharp/*.json /etc/gharp/manager.env   # must print nothing
```

Fill in: the runner image digest (all three places), `<PUBLIC_HOST>`, `/opt/gharp-pilot/29.10.1/bin/docker`, `/srv/gharp-pilot/data` (the pilot daemon's data root from the #11 host manifest; the agent refuses a daemon that reports another one), the App ID, and the first org or repository as described in [Add](#add-an-organization-or-repository). The templates ship with `0` IDs and an `example-org`, so an unedited allowlist is refused by both programs and admits nothing. Every other path, port and certificate name already matches the output of `gen-tls.sh`.

### 6. Pilot runtime, job network, journals

Install and start the job runtime as in [Job runtime](#job-runtime-decision-83), then:

```sh
ls -l /run/user/995/docker.sock       # must exist
research/admission-proof/agentd/smoke.sh --image ghcr.io/haichi-co/gharp-runner@sha256:cd963d2f2f418a0e7197e363702647bdf47662b4c6c627b00aab28fa2b242bd3 --uid 995 \
  --data-root /srv/gharp-pilot/data --agent-store /var/lib/gharp-agent/agent.db \
  --docker /opt/gharp-pilot/29.10.1/bin/docker      # dry run: prints the plan, changes nothing
```

The dedicated job network named in `agent.json` is created once, as the pilot account against that socket only ([Job runtime](#job-runtime-decision-83)). It must not be `host`, `bridge`, `none` or `default`. Do not run a real job before the egress check there passes.

The hardening smoke is a separate owner-approved step: the same command with `--execute`, as the pilot account (not root), with the agent stopped (it refuses while the agent holds `/var/lib/gharp-agent/agent.db.lock`), the image already present on the pilot daemon (it never pulls) and the daemon empty. It must end with `SMOKE PASSED`. Do it before the first real job: it refuses a daemon that already holds any container or volume.

The job network can only be recreated safely in one situation, because the agent pins the daemon's and the network's IDs beside its journal (`/var/lib/gharp-agent/agent.db.daemon` and `agent.db.network`, #62) and refuses a recreated network. See [Recreating the job network](#recreating-the-job-network).

Extract the manager from its pinned digest (as the pilot account, before the agent has run):

```sh
sudo -u "$PILOT" deploy/bin/extract-manager.sh --docker /opt/gharp-pilot/29.10.1/bin/docker --out /tmp/gharp-manager
sudo install -m 0755 -o root -g root /tmp/gharp-manager /opt/gharp/bin/gharp-manager && rm /tmp/gharp-manager
```

Provision the two journals once (each refuses an existing path):

```sh
sudo -u gharp-broker /opt/gharp/bin/gharp-broker -config /etc/gharp/broker.json -provision
sudo -u "$PILOT"     /opt/gharp/bin/gharp-agent  -config /etc/gharp/agent.json  -provision
```

### 7. Install the units, then seed the manager

```sh
sed "s/gharp-pilot/$PILOT/g" deploy/systemd/gharp-agent.service | sudo tee /etc/systemd/system/gharp-agent.service >/dev/null
sudo install -m 0644 deploy/systemd/gharp-ghapi.service deploy/systemd/gharp-broker.service deploy/systemd/gharp-manager.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemd-analyze verify /etc/systemd/system/gharp-{agent,ghapi,broker,manager}.service
```

The manager keeps its App record in its own SQLite store; no flag or variable sets it. Start it once so it creates its schema, stop it, seed, start:

```sh
sudo systemctl start gharp-manager; sleep 5; sudo systemctl stop gharp-manager
sudo systemd-run --unit=gharp-seed-manager --wait --collect --pipe \
  --uid=gharp-manager --gid=gharp-manager --property=UMask=0077 \
  --property=LoadCredential=webhook-secret:/etc/gharp/secrets/webhook-secret \
  --property=LoadCredential=manager-unregistered.pem:/etc/gharp/secrets/manager-unregistered.pem \
  /opt/gharp/bin/seed-manager.py --db /var/lib/gharp-manager/gharp.db \
  --base-url https://<PUBLIC_HOST> --app-id <APP_ID> \
  --webhook-secret-file /run/credentials/gharp-seed-manager.service/webhook-secret \
  --pem-file /run/credentials/gharp-seed-manager.service/manager-unregistered.pem \
  --installation <INSTALLATION_ID>:<ORG_ID>:<ORG>      # repeat per account; append :User for a personal one
```

The transient service runs as `gharp-manager` and receives only the two specified credentials; the root-only source files and directory retain their modes. Do not copy the real App key to the manager or relax secret permissions. The installation ID is the number in the URL after installing the App (`https://github.com/organizations/<ORG>/settings/installations/<ID>`); the account ID is `gh api orgs/<ORG> -q .id`. `--base-url` must equal `BASE_URL` exactly. The script (python3 standard library only) writes `app_config` and `installations`, nothing else, is safe to re-run, never prints a secret, and refuses to run while `gharp-manager` is active unless `--force`. The manager fills `installation_repos` itself from queued webhooks; the `installations` row must exist before the first job. The manager's webhook secret must be the real one (it re-verifies the forwarded signature; an empty secret never verifies); the PEM is the unregistered one.

Do not `systemctl enable` these four services yet; [Job runtime](#job-runtime-decision-83) autostarts the runtime only. Once the agent is started, it upholds the broker (`Upholds=`), even before enabling either unit.

## Start order, health checks, how to tell it works

```sh
sudo systemctl start gharp-agent gharp-ghapi
sudo systemctl start gharp-broker      # also started by the agent's Upholds=
sudo systemctl start gharp-manager
# then the ingress (last, so no webhook arrives before the stack is up)
systemctl is-active gharp-agent gharp-ghapi gharp-broker gharp-manager
sudo ss -ltnp | grep -E '127\.0\.0\.1:(8080|8081|8443|8444|8445|8446)|:9000'
curl -fsS http://127.0.0.1:9000/healthz && echo
sudo journalctl -u gharp-broker -u gharp-agent -u gharp-ghapi -u gharp-manager --since "10 min ago" --no-pager | tail -50
```

Expect four `active`, listeners only on `127.0.0.1` (the manager's `:9000` is reachable only from loopback because of the unit's IP filter), `/healthz` answering, and no `startup failed` line. The broker's start failures name a stage (`allowlist`, `agent certificates`, `recovery`, ...) and never a value. The broker logs each [refused or retired launch](#queued-jobs-and-the-one-slot); it does not log an admission, so judge those by GitHub and the runner list.

**It works when:** a workflow in an allowlisted private repository with `runs-on: [gharp, linux]` starts a runner named `gharp-pilot-...`, runs, and the job finishes; the same workflow in a repository that is not listed stays queued and creates nothing (`docker ps -a` on the pilot socket stays empty); and the two protected runner services are still `active` with unchanged start times.

After a job, the lease slot is not free at once: the broker deletes the lease's own runner if GitHub still lists it, then needs it absent for a continuous 2-minute grace before it retires the lease. A GitHub error or a runner found listed again restarts that grace. A second job therefore starts at the earliest about 2 minutes after the first one's container is gone, with no broker restart. A failed registration-token request frees the slot by itself (#71).

## Current status

```sh
ssh <operator>@<host> gharp-status
```

Prints once: the state (`IDLE`, `STARTING`, `RUNNING`, `SETTLING`, `BUSY` or `UNKNOWN`), the running job with its link and time, and the gharp jobs waiting in the repositories the manager knows. It writes no file; redirect the output to keep it. It reads the slot, the job containers, the manager's database (read-only) and GitHub with the operator's `gh` sign-in, and needs passwordless `sudo` to the `gharp-manager` and `gharp-pilot` accounts. A repository that sign-in cannot see is named, and only the manager's records are used for it. Exit status 1 means something could not be read.

Install or update: `sudo install -m 0755 -o root -g root deploy/bin/gharp-status /usr/local/bin/gharp-status`. To remove it, delete that file.

## Queued jobs and the one slot

The manager frees its slot as soon as a job completes; the broker holds its lease until settlement ends, at least 2 minutes later. Two things keep waiting jobs safe in that gap (issue #106).

**The manager does not dispatch while the slot is held.** The mediator (`-slot-url`) asks the broker (`slot.listen`, loopback `:8446`, answering only `held` or `free`) before it answers a registration-token request. While held, or if the broker does not answer, the manager gets 503, creates no runner, leaves the job `pending` and tries again each minute. There is no retry limit. So the next job starts within about a minute of the slot freeing. The manager logs `dispatch: RegistrationToken failed` and the mediator `decision=slot_held`; both are expected. No other route asks.

`curl -fsS http://127.0.0.1:8446/slot && echo` shows what the mediator sees. If jobs stay `pending` while it says `free`, check the mediator's log. If it says `held` for longer than a job runs, see [Recovery](#recovery-a-lease-stuck-after-a-restart-during-a-job).

**A runner that never started is dropped, and its name is retired.** A launch can still be refused after the manager has stopped watching it (after 2 seconds). The manager then holds a row for a runner that does not exist. The broker answers `gone` for a name that never held a lease, and in the same journal transaction records the name so that no later launch can use it. The manager drops the row at its next reconcile (each minute). It dispatches the job again, under a new name, after 5 minutes. A reconcile that lands before `gharp-launch` has reached the broker refuses that healthy launch in the same way, but the refusal is seen at once and the job starts at the next replay, within about a minute.

The broker logs, without secrets:

```text
gharp-broker: ... launch refused or failed: job=<id> runner=<name> reason=<reason>
gharp-broker: ... runner name retired: job=<id> runner=<name> reason=no lease was ever reserved for it
```

A name is kept only while its job could still launch. It is dropped once the job can no longer launch (its launch ended without making it eligible again, it ran, or it is cancelled or revoked), never by age. The list holds 1024 names. If it is full, new launches are refused (`retired runner name list is full`) rather than a name forgotten; cancelling the waiting runs on GitHub frees their entries.

**Upgrading.** Replace `gharp-broker`, `gharp-ghapi`, `gharp-launch` and `gharp-docker`, add `"slot": { "listen": "127.0.0.1:8446" }` to `broker.json`, and install the new `gharp-ghapi.service`. Restart the broker before the mediator: a mediator that cannot reach the slot endpoint refuses every dispatch. The journals are kept. A row already stuck from before the upgrade clears at the manager's next reconcile.

## When GitHub gives a runner to another job

A runner is started for one queued job, but GitHub may give it any waiting job of the repository whose labels it carries (issue #108). gharp follows GitHub:

- **The job on the runner is left to finish.** The broker binds it to the lease, whatever happened to that job's own launch and even if gharp would not have admitted its labels. The allowlisted repository is the trust boundary: the registration is repository-level, so GitHub cannot give the runner another repository's job. One runner still runs at most one job, and gharp binds a job to one runner only.
- **The job the runner was started for is made eligible again** once the lease is released (at least the 2-minute settlement grace after the other job). The manager dispatches it again under a new runner name, at the latest about 5 minutes later. Nobody has to re-run it. A cancelled job is not made eligible.
- **Every launch still asks GitHub first.** A job that is not queued and without a runner is refused, so a job that already ran, finished or was cancelled never runs again, even if all its webhooks were lost.

The broker logs `job eligible again: job=<id> reason=its runner ran job <other>`.

**No assignment learned.** If the webhooks were lost and the job scan found nothing (it completes only up to about 6 active runs in a repository), the lease ends by the 1-minute assignment timeout, or at maximum runtime if the runner was never seen idle. Its job is made eligible again up to 3 times (`reason=no assignment was learned for its runner`). After that the broker logs `job not made eligible again: job=<id> reason=...`, and the job waits for the [60-minute fallback](#fallback-jobs-that-wait-too-long), if it is on and applies to that repository, or for a manual re-run. A launch that failed for another reason (uncertain Docker effect, [refused start](#a-refused-start)) is not made eligible again, as before.

**A busy runner is not timed out.** Past the assignment wait the broker asks GitHub whether the lease's runner is busy, every 10 s, and asks again directly before each attempt to remove it, until one succeeds. Only a clear "not busy" (or the runner being gone) allows the timeout; an error or an unclear answer keeps the lease. The 1-hour maximum runtime remains the limit. **Remaining window:** GitHub can give the runner a job between the "not busy" answer and the container's removal, normally a few seconds. That job is cut off and GitHub ends it as failed; re-run it.

## Restarts and GitHub outages while a job runs

**A GitHub read that proves nothing does not stop a job** (issue #110). A failed, slow, stale or unclear read keeps the lease; the broker asks again at the next poll and logs the first failure and every sixth after it:

```text
gharp-broker: ... lease kept: request=<id> no clear answer from GitHub (<n> reads in a row); next time limit in <duration>
gharp-broker: ... lease read again: request=<id> after <n> failed reads
```

The 1-hour maximum runtime still ends the job, also during an outage. A clear answer still stops it: the repository is not on the allowlist, the installation is uninstalled or suspended, GitHub no longer issues a token for the repository and says the App is not installed on it (removed from the installation, deleted or transferred), or the repository was renamed, the repository is no longer private, or the job read contradicts the lease. A new launch needs a fresh, clear answer as before. A deleted App or a bad App key answers 401, which is not a clear answer about one repository: uninstall the App or remove the allowlist entry to stop a running job.

**A broker, agent or mediator restart does not stop a job** (issue #111). The new broker fences the agent and asks it whether that lease's container still runs. If it does, the broker takes the lease over, with the time already used, and logs:

```text
gharp-broker: ... lease taken over: job=<id> request=<id> its runner is still running
```

If the container is stopped or gone, the lease is drained and settled as usual. If the agent cannot tell, the broker does not start (`broker startup failed: recovery`) and systemd retries every 10 s. It logs `lease kept: job=<id> the agent does not answer for the runtime` (job daemon or agent not answering, or an unexpected object on the daemon) or `... the agent cannot tell whether its runner runs`. The job keeps running meanwhile, but until the broker is up nothing enforces its maximum runtime (only GitHub's own job timeout does) and webhooks are refused.

**A server reboot ends the job.** Once the pilot runtime, agent and broker are up again, the stopped container is removed and the slot frees after the usual 2-minute grace, with no manual step. This needs the four gharp services to start at boot, which the install steps leave off: until `sudo systemctl enable gharp-agent gharp-ghapi gharp-broker gharp-manager` has run (after the reboot test), start them by hand with the commands of [Start order](#start-order-health-checks-how-to-tell-it-works). A reboot while the job is still being launched or cleaned up can leave the lease [stuck](#recovery-a-lease-stuck-after-a-restart-during-a-job).

**Upgrading** (from a build before issues #110 and #111). Do it while no job runs. If the installed agent predates issue #99, or the pinned image does, first follow the [image and agent step](#runner-image): publish and repin the image, install the matching agent and replace the journals. Replace `gharp-agent`, `gharp-broker` and `gharp-ghapi`, install the new `gharp-agent.service` (with the `sed` command of [step 7](#7-install-the-units-then-seed-the-manager)) and `gharp-broker.service`, then `sudo systemctl daemon-reload && sudo systemctl restart gharp-agent gharp-ghapi` (the agent's `Upholds=` starts the broker again). Replace the agent and broker together: with an older agent the new broker cannot take over a lease and does not start while one may be running. The journals are read as they are and their format is unchanged.

## Job labels

A job is served when its `runs-on` names `linux` or `ubuntu`, plus `self-hosted` or `gharp`, in any letter case. `trusted` is accepted and never required. Any other label refuses the job, including `ubuntu-latest`, `x64` and `host`.

**If the repository or its organization has another native self-hosted Linux runner, `runs-on` must include `gharp`**, as in `[self-hosted, linux, gharp]`. That runner also matches `[self-hosted, linux]` and would take the job.

Every runner registers with all five: `self-hosted`, `linux`, `ubuntu`, `gharp`, `trusted`. GitHub, not gharp, then picks which queued job a runner takes, and it can give it any job whose labels are a subset of the five, including one gharp would not have started a runner for (`runs-on: [linux]` alone, say) in the same repository. See [When GitHub gives a runner to another job](#when-github-gives-a-runner-to-another-job).

The list is fixed in code. `broker.json`, `agent.json`, `RUNNER_LABELS` and the literal in `RUNNER_COMMAND` must all carry exactly it.

**Upgrading from the pilot-label configuration.** Both journals pin the old labels and refuse to open with the new ones. First stop the webhook ingress or disable the App's webhook, so that no job arrives while the stack is down. Wait until no job is running or queued for gharp, the last lease has settled (at least the 2-minute grace after its job; its repository lists no `gharp-pilot-*` runner), and the job daemon is empty (`docker ps -a -q` and `docker volume ls -q` print nothing on the pilot socket). Then stop the four services, remove `pilotLabel` from `broker.json`, set the labels in both JSON files and `manager.env` (copy `RUNNER_COMMAND` from the template), install the new binaries and follow [Replacing the journals](#replacing-the-journals). Start the services as in [Start order](#start-order-health-checks-how-to-tell-it-works), re-enable the webhook or ingress, and change any `runs-on` that names `gharp-pilot-test`: those jobs are now refused.

## Fallback: jobs that wait too long

`gharp-ghapi` also runs a timer. Every 2 minutes it looks for queued gharp jobs in allowlisted private repositories of organizations and personal accounts; a job that has waited longer than the configured time gets its run cancelled and, by default, re-run on GitHub's runners. It works from GitHub's own lists, so jobs queued while the server was down are handled once it is back. GitHub itself fails a self-hosted job after 24 hours, so a longer outage is beyond it.

### Paste this into the workflow

**A workflow without this line is cancelled, re-run, queued on your runner again, and then left alone.** It gains nothing and loses its place in the queue. Set `action = "keep"` for every repository until all its workflows have the line. Use it as the `runs-on` of every job that may move:

```yaml
runs-on: ${{ github.run_attempt != 1 && github.triggering_actor == 'gharp-haichi[bot]' && 'ubuntu-latest' || fromJSON('["self-hosted","linux","gharp"]') }}
```

`ubuntu-latest` is x64 and your runner is ARM64; name a GitHub ARM64 label instead if the job needs ARM64 and your plan offers one. A manual re-run goes back to your runner, and can be moved again, at most three moves per run.

### Settings

`/etc/gharp/fallback.toml` ([example](../deploy/etc/fallback.toml.example)) sets `wait` and `action` as a default, per organization and per repository (an `[orgs."<name>"]` section also covers a personal account of that name); the most specific value wins, field by field. Edits apply at the next look, with no restart. A bad file is logged and the last valid settings stay, also across restarts. The file never grants access: that is the allowlist.

| `action` | When a job has waited too long |
| --- | --- |
| `github` (default) | cancel the run and re-run it on GitHub's runners |
| `cancel` | cancel the run |
| `keep` | keep waiting |

**Set `keep` for deploy and publish workflows that must never be interrupted.** A job can start in the moment between the last look and the cancel; it is then cancelled, and the run's record says `a started job was interrupted`.

```sh
sudo install -m 0644 deploy/etc/fallback.toml.example /etc/gharp/fallback.toml   # ships with dry_run = true
/opt/gharp/bin/gharp-ghapi fallback check                        # valid? which rules?
/opt/gharp/bin/gharp-ghapi fallback check -repo owner/name       # the rule for one repository
sudo -u gharp-ghapi /opt/gharp/bin/gharp-ghapi fallback status   # moved runs and problems
journalctl -u gharp-ghapi | grep -E 'fallback|dry run|overdue'
```

### Turning it on

1. Install the config, the binary and the unit, then `sudo systemctl daemon-reload && sudo systemctl restart gharp-ghapi`. In dry run it needs only the read permissions and logs what it would do.
2. Add the `runs-on` line to the workflows.
3. In the App's settings change **Actions** from Read-only to **Read and write**, then accept the new permission on every installation (organization Settings, GitHub Apps, Review request). Until then each repository is reported once and left alone; acceptance is noticed within 15 minutes.
4. Set `dry_run = false`.

### What it does and does not do

- A run is cancelled only when every unfinished job in it is gharp's and queued. A running job, an approval gate, a concurrency wait, or a queued job for another runner postpones it.
- If no job had succeeded, the whole run is re-run. Otherwise only the jobs that did not succeed are, so a finished deploy does not happen twice; a job that comes back cancelled then is reported as `incomplete`.
- A job with `if: always()` still runs after a cancel. On your own runner it holds the run open until the runner takes it or GitHub ends it (up to a day), and only then is the run re-run; give such jobs the `runs-on` line too.
- After an hour without progress a move is logged as an error, shown by `fallback status` as `PROBLEM stalled`, retried hourly, and given up after about three days.
- With a `concurrency` group, re-running an older run after a newer one has started can cancel the newer one (`cancel-in-progress`) or deploy the old commit after the new one. Use `keep` for such workflows.
- A re-run by the App is never touched again. A workflow without the line above ends as `returned_to_self_hosted`.
- Turning `dry_run` on stops new cancels; a move already cancelled is still finished.
- The wait counts from when GitHub created the job, or from when gharp first saw it queued if it saw it held by an approval or a concurrency group before. A hold that began and ended while gharp was not running is counted.

`run` states: `cancelling`, `cancel_sent`, `rerunning`, `verifying` while under way; then `moved`, `cancelled`, `returned_to_self_hosted`, `incomplete`, `abandoned` (with the reason) or `capped`.

## Budget: GitHub first, gharp from 75%

With `[budget] enabled = true` the same timer reads, at most hourly (and at once after a restart or a new UTC month), how much of each account's monthly included Actions amount its private repositories have used, and sets the repository variable `GHARP_ROUTE` in every served repository:

| Usage | State | `GHARP_ROUTE` | A job waiting for gharp |
| --- | --- | --- | --- |
| under the threshold (75%) | `under` | `hosted` | moves at the next look (after `budget.wait` while `GHARP_ROUTE` is not known to be `hosted`) |
| from the threshold | `near` | `self` | moves after `budget.wait` (10 minutes) |
| the included amount or more | `over` | `self` | never moves |

A workflow can set its own wait, in minutes from `0` to `1380`, as a literal number in its **workflow-level** `env`. It applies in `under` and `near`, never in `over`. Any other form is ignored, with one log line.

```yaml
env:
  GHARP_TIMEOUT: "20"
```

`action = "keep"` still wins, and a running job is never cancelled. The `wait` values of `[default]`, `[orgs]` and `[repos]` are not used while the feature is enabled. A run that was cancelled just before its account reached `over` is not re-run on GitHub's runners: `fallback status` shows it as `PROBLEM held`. Re-run it by hand to use gharp, or it is re-run when usage allows, at the latest after the monthly reset.

The used amount is the gross amount of Actions minutes outside public repositories plus Copilot cloud sandbox compute and memory, which [share the included amount](https://docs.github.com/en/billing/concepts/product-billing/github-actions). Larger runners used in public repositories are billed but not counted here.

A failed usage read keeps the last state; after 24 hours without one, or if this month was never read, the account is treated as `near`.

Immediately before writing/deleting `GHARP_ROUTE` or cancelling/re-running a workflow, gharp reads current repository metadata with the newly minted, separately scoped write token. It skips the mutation if identity or explicit private visibility cannot be confirmed, and reports the reason without treating a metadata denial as an Actions write denial. A metadata refusal for a run mutation pauses further run writes for the repository for 15 minutes; rate limits stop the current cycle. A first unsent cancellation leaves no move record; recovery retains the earlier attempt and continues observing it, because a previous request may have taken effect. Complete discovery still abandons a move when the repository is no longer served. GitHub has no atomic visibility-and-write operation: a concurrent visibility change can still race the mutation. The run check does not remove the separate job-start race.

### The `runs-on` line

**Before enabling, every gharp job in every served repository must have this line (or the one under [Paste this into the workflow](#paste-this-into-the-workflow)), or the repository must have `action = "keep"`.** A wait of 0 moves jobs at once: a job without the line is cancelled, queued on gharp again and left there, and with `action = "cancel"` it is just cancelled.

```yaml
runs-on: ${{ (vars.GHARP_ROUTE == 'hosted' || github.run_attempt != 1 && github.triggering_actor == 'gharp-haichi[bot]') && 'ubuntu-latest' || fromJSON('["self-hosted","linux","gharp"]') }}
```

This line goes to GitHub while the account is under the threshold, so `GHARP_TIMEOUT` has no effect there: the job never reaches gharp. A workflow that should try gharp first at any level uses `GHARP_TIMEOUT` with the line without the `GHARP_ROUTE` clause. A job that should always run on GitHub says `runs-on: ubuntu-latest`. Public repositories do the same: they are not served, and use no included amount. A new value of the variable applies to runs created afterwards and to re-runs.

### Jobs that collect data

GitHub's terms bar its hosted runners from work unrelated to producing, testing, deploying or publishing the repository's own software. A job that mainly collects data from outside services must run on gharp and never move: `runs-on: [self-hosted, linux, gharp]`, plus for its repository

```toml
[repos."owner/name"]
action = "keep"
```

`keep` covers the whole repository. Such a job waits while gharp is busy or down, and GitHub fails it after 24 hours.

### Permissions

Each is requested in a token of its own: one that has not been accepted stops only its feature, is reported once by `fallback status`, and leaves admission and the fallback working.

| Permission | Level | For | Without it |
| --- | --- | --- | --- |
| Organization: Administration | Read-only | an organization's usage report | the organization is treated as `near` |
| Repository: Variables | Read and write | `GHARP_ROUTE` | the variable stays as it is |
| Repository: Contents | Read-only | `GHARP_TIMEOUT` (this lets the App key read the code of installed repositories) | the default waits apply |

A personal account's usage cannot be read by the App. Its owner creates a fine-grained token with the account permission **Plan: Read-only** and nothing else, stores it in Doppler as `GHARP_BUDGET_TOKEN` and runs `fetch-secrets.sh` (or writes `/etc/gharp/secrets/budget-token`, root 0600), then restarts `gharp-ghapi`. Renew it before it expires. One token serves one personal account. Without it that account is treated as `near`.

The included amount is `budget.included_usd` (default 12 dollars a month, the Free plans; Pro and Team have 18), per account under `[budget.accounts."name"]`.

### Turning it on

1. Install the new binary and unit, `sudo systemctl daemon-reload && sudo systemctl restart gharp-ghapi`. Only then add `[budget]` with `enabled = false`: an older binary rejects the section.
2. Add the permissions in the App's settings and accept them on every installation (noticed within 15 minutes). Create the personal token.
3. Add the `runs-on` line, or `keep`, in every served repository.
4. Review `sudo /opt/gharp/bin/gharp-ghapi budget plan`. It reads live, writes nothing and prints only differences and problems.
5. Set `enabled = true`. With `dry_run = true` the timer logs what it would set and writes no variable.

```sh
sudo /opt/gharp/bin/gharp-ghapi budget plan                              # differences; nothing when all is set
sudo -u gharp-ghapi /opt/gharp/bin/gharp-ghapi budget status            # state, used and included, read time, variables
journalctl -u gharp-ghapi | grep -E 'budget|GHARP_'
```

A variable changed by hand is set again within 2 minutes.

### Undo

Set `enabled = false`, wait for the next look (2 minutes), then delete the variable in every served repository:

```sh
sudo /opt/gharp/bin/gharp-ghapi budget undo
```

It is refused while the feature is enabled, and acts even with `dry_run = true`. Unset means gharp. A repository that has left the allowlist or the installation is not visited: delete its variable by hand.

## Add an organization or repository

The allowlist is the only authority. Installing the App does nothing by itself.

```sh
gh api orgs/<ORG> -q .id               # numeric organization ID
gh api repos/<OWNER>/<REPO> -q .id     # numeric repository ID
sudoedit /etc/gharp/allowlist.json     # add {"name":"<ORG>","id":<ORG_ID>} to "orgs" or {"fullName":"<OWNER>/<REPO>","id":<REPO_ID>} to "repos"
python3 -m json.tool /etc/gharp/allowlist.json >/dev/null && echo json ok
```

Include the numeric ID: a name alone is accepted, but the ID survives a rename and a recreated name does not inherit access. Names match case-insensitively; an organization entry admits all its repositories; a duplicate or malformed entry stops the broker from starting (it names the stage `allowlist` and serves nothing). The mediator reads the same file (#60): the whole change is this one edit plus a restart of **both** `gharp-broker` and `gharp-ghapi`.

```sh
sudo systemctl restart gharp-broker gharp-ghapi
systemctl is-active gharp-broker gharp-ghapi
```

Keep the Doppler copy current (non-secret): `doppler secrets set GHARP_ALLOWLIST "$(cat /etc/gharp/allowlist.json)" --project haichi-co --config prd`.

Expect: the broker restart returns within about a minute (shutdown drains; a held lease is left for the next start, which [takes over a running job](#restarts-and-github-outages-while-a-job-runs)); no hot reload, in either program; installing the same list changes nothing; a changed list takes effect at once and revokes receipts the new list no longer allows. Install the App on the new organization (step 2.7), then register it with the manager: stop `gharp-manager`, rerun the `seed-manager.py` command from step 7 with one more `--installation <ID>:<ORG_ID>:<ORG>` (repeat the existing ones, keeping `:User` on personal accounts, which an omitted suffix would overwrite; the script is idempotent), start it. Then run a test job with `runs-on: [gharp, linux]`. The mediator restart makes the manager's cached token refused for up to about 55 minutes: reads fail as transient errors meanwhile, and the broker checks independently.

### Personal accounts

A repository owned by a user account is served only through an entry that says so. An organization entry, or a repository entry without `ownerType`, never matches it, and the entries below never match an organization.

```sh
gh api users/<LOGIN> -q '.type, .id'   # must print User, then the account ID
```

Add one of these to `allowlist.json`:

```json
"users": [{ "name": "<LOGIN>", "id": <USER_ID> }]
"repos": [{ "fullName": "<LOGIN>/<REPO>", "id": <REPO_ID>, "ownerType": "User", "ownerId": <USER_ID> }]
```

The first admits every private repository the installation covers, the second one repository. The account ID is required in both. The rest is as for an organization, with these differences:

- **Who can run code on the server.** Every collaborator on a personal repository has write access, so every collaborator on a listed one can.
- Install the App from the account itself; the installation ID is the number in `https://github.com/settings/installations/<ID>`.
- Seed the manager with `--installation <ID>:<USER_ID>:<LOGIN>:User`.
- A repository transferred away, made public or removed from the installation, or an account converted to an organization, stops being served.
- The workflows need the same `runs-on` line, and the App the same permissions, accepted on that account.

**Upgrading and rolling back.** Existing allowlists and journals are read unchanged. Upgrade the broker, mediator and agent binaries and `seed-manager.py` together, then add the entry. An earlier broker or mediator refuses a file with `users` or `ownerType`, so remove those first. Once a user's job has been admitted, both the broker journal and the agent journal record it and earlier binaries refuse them. The agent journal is never pruned, so this does not wear off: to roll back after that, [replace all the journals](#replacing-the-journals) together.

## Remove an organization or repository

Delete the entry from `allowlist.json`, validate with `python3 -m json.tool`, restart `gharp-broker` and `gharp-ghapi`, update the Doppler copy. Receipts the new list does not allow are revoked at that start. For a personal account, remove its `users` entry or repository entries the same way. For a hard stop also uninstall the App from that account (Settings, GitHub Apps, Configure, Uninstall). GitHub is asked live at every admission, so a repository removed from the installation stops working immediately even before the restart.

## Webhook ingress

GitHub must be able to reach exactly one thing: `POST https://<PUBLIC_HOST>/github/webhook`. Everything else stays on loopback: the broker's listener is plain HTTP on `127.0.0.1:8080`, so something must terminate TLS in front of it. The simplest is a **Cloudflare Tunnel**: outbound-only (no inbound port, no certificate on the host), and it can be limited to that one path.

```sh
cloudflared tunnel create gharp-pilot
cloudflared tunnel route dns gharp-pilot <PUBLIC_HOST>
# /etc/gharp/cloudflared.yml (dedicated config; root-only credentials)
#   tunnel: <TUNNEL_ID>
#   credentials-file: /etc/gharp/secrets/<TUNNEL_ID>.json
#   ingress:
#     - hostname: <PUBLIC_HOST>
#       path: ^/github/webhook$
#       service: http://127.0.0.1:8080
#     - service: http_status:404
# Install the generated tunnel credentials root-only at the path above.
sudo cloudflared tunnel --config /etc/gharp/cloudflared.yml run gharp-pilot
```

The example runs only the dedicated pilot tunnel in the foreground. Configure its persistent service separately if needed; do not install, stop, or overwrite a shared Cloudflare service or route. Tailscale Funnel to `127.0.0.1:8080` is the alternative. `cloudflared` is not part of this kit's units and was not checked on the host. Set `BASE_URL` in `manager.env` to `https://<PUBLIC_HOST>` (upstream requires it and treats it as sticky). Outbound needs: `api.github.com` (broker, mediator), `ghcr.io` (image pulls by the pilot daemon). Job egress: [Job runtime](#job-runtime-decision-83).

## Job runtime (Decision #83)

**Applied on the host on 2026-12-24** with the owner's go-ahead, following the steps below. `check-egress.sh --execute` passed all 14 probes: GitHub, npm and GHCR connect; metadata, 10.0.0.1, 100.100.100.100, 192.168.1.1, port 22 and ports 5432 and 5984 on all three host addresses time out or are refused. Only `user@995.service` was added to the running services; both protected runner services kept their start times; the host's own iptables rules were unchanged and the only new nft table is `gharp_egress`. The private runner image was pulled under its pinned reference and the registry login removed afterwards. `docker network create` first refused with `bridge-nf-call-iptables: no such file or directory`: there is no `br_netfilter` in the rootless namespace, so the user unit sets `DOCKER_IGNORE_BR_NETFILTER_ERROR=1` (inter-container filtering only; one job container at a time). The runtime is the #11 rootless daemon with a bridge network, and a host firewall table that limits everything uid 995 sends (jobs and image pulls) to DNS at `127.0.0.53` and public TCP 80 and 443. The host's own addresses, private ranges, Tailscale and cloud metadata are dropped.

### Install

```sh
sudo nft -c -f deploy/runtime/gharp-egress.nft      # syntax check, loads nothing
sudo install -D -m 0644 deploy/runtime/gharp-egress.nft /etc/gharp/runtime/gharp-egress.nft
sudo install -m 0644 deploy/runtime/gharp-egress.service 'deploy/runtime/srv-gharp\x2dpilot.mount' /etc/systemd/system/
sudo install -D -m 0644 deploy/runtime/user-995.conf /etc/systemd/system/user@995.service.d/user-995.conf
sudo systemctl daemon-reload
sudo systemctl enable --now gharp-egress.service 'srv-gharp\x2dpilot.mount'

# The user unit lives inside the mounted image. Keep the #11 one for rollback.
U=/srv/gharp-pilot/home/.config/systemd/user
sudo -u gharp-pilot cp -n $U/gharp-pilot-docker.service $U/gharp-pilot-docker.service.orig
sudo -u gharp-pilot tee $U/gharp-pilot-docker.service < deploy/runtime/gharp-pilot-docker.service >/dev/null
sudo loginctl enable-linger gharp-pilot             # starts user@995, now and at boot
sudo -u gharp-pilot XDG_RUNTIME_DIR=/run/user/995 systemctl --user daemon-reload
sudo -u gharp-pilot XDG_RUNTIME_DIR=/run/user/995 systemctl --user enable --now gharp-pilot-docker.service
```

### Start and stop

At boot this happens by itself. By hand, the order is egress rules, mount, `user@995`, user unit:

```sh
sudo systemctl start gharp-egress.service 'srv-gharp\x2dpilot.mount' user@995.service
sudo -u gharp-pilot XDG_RUNTIME_DIR=/run/user/995 systemctl --user start gharp-pilot-docker.service
```

To stop, stop the agent first (it also runs as uid 995), then go in reverse:

```sh
sudo systemctl stop gharp-agent
sudo -u gharp-pilot XDG_RUNTIME_DIR=/run/user/995 systemctl --user stop gharp-pilot-docker.service
sudo systemctl stop user@995.service
sudo systemctl stop 'srv-gharp\x2dpilot.mount'
sudo systemctl stop gharp-egress.service
```

`gharp-egress.service` stays `active` even if something else removes its table, for example a `flush ruleset` from reloading another firewall service. After any firewall change run `sudo nft list table inet gharp_egress`; if it is gone, `sudo systemctl restart gharp-egress.service` (this also stops `user@995`, so stop the agent first and start the runtime again after).

### Pull the runner image

As the operator, with the host's GitHub token, signing out again afterwards so no credential stays in the pilot account:

```sh
D="sudo -u gharp-pilot /opt/gharp-pilot/29.10.1/bin/docker --host unix:///run/user/995/docker.sock"
gh auth token | $D login ghcr.io -u <GITHUB_USER> --password-stdin
$D pull ghcr.io/haichi-co/gharp-runner@sha256:cd963d2f2f418a0e7197e363702647bdf47662b4c6c627b00aab28fa2b242bd3; $D logout ghcr.io
```

### Create the job network (once)

```sh
sudo -u gharp-pilot /opt/gharp-pilot/29.10.1/bin/docker --host unix:///run/user/995/docker.sock \
  network create --driver bridge gharp-jobs         # no IPv6
```

The agent pins this network's ID on first use; see [Recreating the job network](#recreating-the-job-network) before removing it.

### Check

The probe image must already be on the pilot daemon and contain `curl`; the runner image does. Pass every address of the host as `--host-ip`:

```sh
HOST_IPS=$(ip -o addr show scope global | awk '{split($4,a,"/"); printf "--host-ip %s ", a[1]}')
deploy/bin/check-egress.sh --image ghcr.io/haichi-co/gharp-runner@sha256:cd963d2f2f418a0e7197e363702647bdf47662b4c6c627b00aab28fa2b242bd3 $HOST_IPS              # dry run
deploy/bin/check-egress.sh --image ghcr.io/haichi-co/gharp-runner@sha256:cd963d2f2f418a0e7197e363702647bdf47662b4c6c627b00aab28fa2b242bd3 $HOST_IPS --execute
```

Every line must be `PASS`. A blocked address with nothing listening on it passes with or without the rules, so the check shows reachability, not that each rule is the reason.

### Rollback

Stop the agent, then:

```sh
sudo -u gharp-pilot XDG_RUNTIME_DIR=/run/user/995 systemctl --user disable --now gharp-pilot-docker.service
U=/srv/gharp-pilot/home/.config/systemd/user
sudo -u gharp-pilot cp $U/gharp-pilot-docker.service.orig $U/gharp-pilot-docker.service
sudo loginctl disable-linger gharp-pilot
sudo systemctl stop user@995.service
sudo systemctl disable --now 'srv-gharp\x2dpilot.mount'   # unmounts
sudo systemctl disable --now gharp-egress.service         # deletes the table
sudo rm /etc/systemd/system/user@995.service.d/user-995.conf
sudo systemctl daemon-reload
sudo nft list table inet gharp_egress                     # must fail: no such table
```

## Recreating the job network

The agent records the dedicated network's ID in `/var/lib/gharp-agent/agent.db.network` (and the daemon's in `agent.db.daemon`) on first use and refuses a network that was deleted and recreated under the same name (#62). To recreate it on purpose, the recorded network ID must be removed, and that is safe only when nothing can still be using the old network:

1. The agent is stopped (the broker follows it, `BindsTo=`): `sudo systemctl stop gharp-agent`.
2. The daemon is empty: on the pilot socket, `docker ps -a -q` and `docker volume ls -q` print nothing.
3. No lease is held, or the only held lease is one the agent logged as [`configure failed; no docker change was made`](#a-refused-start): nothing of it was ever created. If the broker or agent journal may hold any other, use [Recovery](#recovery-a-lease-stuck-after-a-restart-during-a-job) instead.

Then, as the pilot account against the pilot socket only, remove and recreate the network, move the pin aside (do not delete it: `sudo mv /var/lib/gharp-agent/agent.db.network /var/lib/gharp-agent/agent.db.network.old`), and start the agent; it records the new network's ID on its first call. Leave `agent.db.daemon` alone: the daemon did not change, and that check should keep holding.

## Recovery: a lease stuck after a restart during a job

A lease whose launch was [refused, or failed before any Docker change](#a-refused-start), is recovered the same way: the agent keeps its proof across restarts and failed cleanups. An agent that dies before it records the refusal leaves the lease uncertain.

When the agent reopens a lease with a committed `running` record, it has evidence that Docker completed the launch calls and that the agent inspected the listener before recording success. On startup the broker fences the old owner and [takes over the lease](#restarts-and-github-outages-while-a-job-runs) if its container still runs; otherwise it drains it. A drain removes only containers and volumes bearing that lease's ownership labels, then requires a fresh, complete inventory of the dedicated pilot daemon to be empty.

The broker releases the slot after GitHub confirms the lease's runner is absent for the usual 2-minute grace period. A GitHub error extends the wait. Check that the repository is still allowlisted, because the broker cannot settle a lease for a removed repository.

The systemd units couple the services. The broker unit stops when the agent goes inactive, and the agent unit brings the broker back when active. Inspect the services and the dedicated daemon if recovery stalls:

```sh
systemctl status gharp-agent gharp-broker --no-pager
sudo -u "$PILOT" docker --host unix:///run/user/995/docker.sock ps -a --format '{{.Names}} {{.Labels}}'
sudo -u "$PILOT" docker --host unix:///run/user/995/docker.sock volume ls
```

If the lease reopened from `configuring`, `configured`, `starting`, `cleaning`, or `unknown`, the Docker backend cannot prove that the old effects have settled. The lease stays quarantined and the broker cannot complete startup. The same applies if recovery cleanup fails before recording a local proof. An empty inventory or an absent GitHub runner alone cannot rule out a late Docker effect.

If recovery stays blocked, stop the pilot stack and its dedicated ingress as described in Rollback. Preserve both journals and any remaining daemon objects for the owner to investigate. The journals retain the lease, delivery, and request history that prevents replays.

## A refused start

If the daemon refuses to create or start the job's volume or container, and the agent can prove that nothing ran, the lease is released without manual steps (issue #95). The agent logs it:

```text
level=WARN msg="start refused by the daemon; nothing ran" request=<request id> step=<volume create | create | start>
```

The daemon's message is not logged. The refused job is not retried on gharp: it stays queued on GitHub until something cancels or re-runs it. The slot frees after the usual cleanup and the 2-minute settlement grace, which applies even when no runner ever registered.

The same line repeating means every job will be refused the same way. Find the cause on the pilot daemon (`journalctl --user -u gharp-pilot-docker` as the pilot account) and stop the stack until it is fixed.

The agent also releases a lease whose start failed before it changed anything on the job daemon (issue #98):

```text
level=WARN msg="configure failed; no docker change was made" request=<request id> step=<token | "daemon check" | inventory | "daemon not empty">
```

The slot stays held until the daemon answers as the pinned one and is empty, then frees as above. `daemon check` and `inventory` mean the pilot daemon is down, unreadable or replaced, or the `gharp-jobs` network is missing or recreated. Repair the daemon, or for the network follow [Recreating the job network](#recreating-the-job-network), which this kind of held lease does not block. A different daemon is not accepted: restore the pinned one. `daemon not empty` means something else put a container or volume on the pilot daemon: list them (see [Recovery](#recovery-a-lease-stuck-after-a-restart-during-a-job)) and have the owner remove what gharp did not create. As with a refusal, the job stays queued on GitHub. A unit installed before issues #110 and #111 has a start limit and may have used it up while the fault lasted: after the repair, `sudo systemctl reset-failed gharp-agent gharp-broker` and start them.

A failed Docker change with neither line stays quarantined: a timeout, a lost connection, a container that ran, or a proof the agent could not complete.

## Job disk space

A job writes to its own volume on the pilot filesystem, the 15 GiB image mounted at `/srv/gharp-pilot`, which also holds the runner image, the daemon's state and logs. That filesystem's free space is the job's hard disk and file-count limit, so a job cannot fill the server's disk. There is no smaller per-job quota; with one slot, one job can use all the free space. The volume is removed with the lease and the next job starts with an empty one. Memory stays limited to 3 GiB.

A job that fills the filesystem fails with `No space left on device`. Check `df -h /srv/gharp-pilot` and `df -i /srv/gharp-pilot` after a large job. `/tmp` is still a 256 MiB tmpfs.

- **The daemon stays up:** removing the job's volume worked on a full filesystem in a test with a root daemon. With the rootless daemon it is unverified.
- **The daemon restarts while the filesystem is full** (reboot or crash during such a job): it cannot start (reproduced with a root daemon), so nothing can be verified or removed. Free space first without deleting anything by hand: with the stack and runtime stopped and the image unmounted, the owner can grow the image (`truncate -s` to a larger size, `e2fsck -f`, `resize2fs`) or release reserved blocks (`tune2fs -m`). Neither step has been tried on the host.
- **Cleanup of a very large volume** took about 14 s of the agent's 25 s call budget in a test with 800,000 files. A first cleanup after an agent restart that exceeds it leaves the lease quarantined, as in [Recovery](#recovery-a-lease-stuck-after-a-restart-during-a-job).

## Coexistence with the existing OCI runners

gharp has no private test label any more: a workflow that already says `[self-hosted, linux]` in an allowlisted repository is served (see [Job labels](#job-labels)). Where the repository or its organization has another native self-hosted Linux runner, that is not enough: use `[self-hosted, linux, gharp]`, or the other runner takes the job. Before allowlisting a repository, check which workflows and runners in it use those labels: `gh api repos/<OWNER>/<REPO>/actions/runners -q '.runners[] | {name, labels: [.labels[].name]}'`. A workflow that must stay on another self-hosted runner needs a label gharp refuses, such as `host`, on that runner and in its `runs-on`. The kit installs only `gharp-*` units, `/opt/gharp`, `/etc/gharp` and `/var/lib/gharp-*`. It never restarts, stops or edits the two protected OCI runner services or edge-wsl2; keep `systemctl is-active` on those two (names from the host inventory) in your checks. Retiring the old runner is a later step outside this runbook.

## Journal history

The broker journal is capped at 8 MiB and refuses every change beyond that. A finished job's receipt, assignment and deliveries are dropped 7 days after the last recorded change to it, or after its launch ended (issue #115). GitHub redelivers webhooks for 3 days, queues a self-hosted job for at most 24 hours and runs it for at most 5 days, so a later replay finds no queued job and starts nothing. Kept longer: the held lease, admitted jobs, deliveries still pending or waiting for a retry, the jobs linked to any of these, and installation removals.

The journal therefore holds about a week of jobs: in a test, about 5,400 finished jobs without a launch record fill it, and launched jobs take more room each. The agent journal is not pruned.

**A delivery left pending or waiting for a retry is never dropped**, and neither is its job. This part of the journal is not bounded.

**The manager must reconcile within 7 days of a job ending.** A runner row it still holds for a pruned job is answered `unavailable`, not `gone`, and stays, holding the only slot (as after [replacing only one journal](#replacing-the-journals)). That takes `gharp-manager` stopped, or the host down, for 7 days.

The journal format is unchanged. An older broker opens a pruned journal and prunes nothing.

## Replacing the journals

Move the broker journal, the agent journal and the manager's database aside **together**, never the journals alone. A new broker journal does not know the manager's rows: it answers `unavailable` for them, the row stays `starting` for ever and holds the only slot, although `/slot` says `free`.

Do it while no job runs or waits and the job daemon is empty (`docker ps -a -q` and `docker volume ls -q` print nothing on the pilot socket). Stop the webhook ingress first. Replay history and the manager's job rows start empty, so queued jobs must be re-run.

```sh
sudo systemctl stop gharp-manager gharp-ghapi gharp-broker gharp-agent
old=old-$(date -u +%Y%m%dT%H%M%SZ)
for f in /var/lib/gharp-broker/broker.db /var/lib/gharp-agent/agent.db /var/lib/gharp-manager/gharp.db; do
  for s in '' -journal -wal -shm; do
    if sudo test -e "$f$s"; then sudo mv "$f$s" "$f.$old$s"; fi
  done
done
sudo -u gharp-broker /opt/gharp/bin/gharp-broker -config /etc/gharp/broker.json -provision
sudo -u "$PILOT"     /opt/gharp/bin/gharp-agent  -config /etc/gharp/agent.json  -provision
```

Keep `agent.db.daemon` and `agent.db.network` in place. Check the two paths against `broker.json` and `agent.json`. Then seed the manager again with the commands of [step 7](#7-install-the-units-then-seed-the-manager) (start it once, stop it, run `seed-manager.py`), start the services as in [Start order](#start-order-health-checks-how-to-tell-it-works) and re-enable the ingress.

## Rollback

Nothing about the existing runners changes, so rollback is only stopping this stack.

**Before installing a binary from before [personal accounts](#personal-accounts)**, once a user's job has been admitted: the broker and agent journals both record it and older binaries refuse them. Remove the `users` and `ownerType` entries and [replace all the journals](#replacing-the-journals).

**Before installing an older agent** (from before issue #99): install the image it was deployed with at the same time. The older agent runs the newer image, but the digest is pinned in both journals, so changing it back needs new journals (see [Upgrading](#job-labels)).

**Before installing an older broker** (from before issue #108): once any job has been made eligible again, the broker journal holds records an older broker cannot read. It exits with `broker failed: broker startup failed: store` and changes nothing. They are never dropped. Either reinstall the current broker, or follow [Replacing the journals](#replacing-the-journals). Upgrading needs no step: existing journals are read as they are. Jobs whose launch was already spent before the upgrade are not revived; re-run or cancel them.

**Before installing an older broker or agent** (from before issues #110 and #111): make sure no job runs, and replace both together. No journal change needs undoing, but an older broker stops a running job when it starts, and a newer broker does not start over a lease whose job may be running with an older agent. Restore the previous unit files if you want the old start limit.

**Before installing an older agent** (from before this relaunch fix): once any job has been launched a second time, the agent journal holds two records for it, which an older agent cannot read (`agent failed: journal unavailable or invalid`). Either reinstall the current agent, or follow [Replacing the journals](#replacing-the-journals).

**Before installing an older agent binary**, make sure no lease is held. An agent from before issue #95 cannot read a journal that holds a refused lease: it stops with `agent failed: journal unavailable or invalid`. Stop new deliveries first (below) but keep the current services running until the pilot daemon is empty and at least 2 more minutes have passed without a GitHub error, then stop them and replace the binaries. No command lists a held lease. If the older agent still stops with that error, reinstall the current binaries, start them, let them finish and try again. Do not edit, restore or reinitialize the journal.

**Before installing an older broker or mediator** (from before issue #106): remove `slot` from `broker.json` and restore the older `gharp-ghapi.service`; an older binary does not start with either. The broker journal can also hold retired runner names, which an older broker cannot read: it exits with `broker failed: broker startup failed: store` and changes nothing. The list empties once every job that has an entry has launched or been cancelled, but no command shows it. If the older broker stops with that error, either reinstall the current binaries, let waiting jobs finish or cancel them, and try again; or follow [Replacing the journals](#replacing-the-journals). Never edit the journal.

```sh
# First disable this App's webhook or stop only its dedicated ingress.
# Let a running job finish (watch it in GitHub), then stop both coupled units:
sudo systemctl stop gharp-manager gharp-ghapi gharp-broker gharp-agent
sudo systemctl disable gharp-broker gharp-manager gharp-ghapi gharp-agent   # only if they were ever enabled
```

Then stop the pilot runtime as in the #11 manifest and unmount `/srv/gharp-pilot`. Queued jobs that only gharp can serve stay queued; the original runners keep serving what matches their labels. A runner registration left on GitHub (repository Settings, Actions, Runners) can be removed by hand. Removing the allowlist entries or uninstalling the App closes the routes without touching the host.

## Known limits

- **After a job the slot stays held for at least the 2-minute settlement grace** (#59, approved for the restricted pilot only; not production); a GitHub error extends it. Absence for two minutes plus a dead container is an operational judgment, not proof that no registration can complete; the residual risk is in `protocol/PROTOCOL.md`, Registration settlement. A repository removed from the allowlist, or an uninstalled App, cannot be settled and its lease stays quarantined until access is restored.
- Allowlist changes take effect only at a restart of `gharp-broker` and `gharp-ghapi`; a mediator restart leaves the manager's reads failing for up to about 55 minutes.
- While the broker is down, nothing enforces a running job's maximum runtime, and webhooks are not received.
- Stopping the agent stops the broker (`BindsTo=`); agent recovery upholds the broker (`Upholds=`, #67). Stop both to keep the broker down.
- Resource limits on the four services, the tmpfs sizes (`/tmp` 256m; only `_diag` 32m was measured) and the 25-second agent call budget are starting points.
- The mediator does not authenticate the manager; only loopback reachability protects it. Job containers must not reach it (job network rules, #5).
- Ghost registrations are no longer cleaned up by the manager; cleanup rests on the broker's settlement (#59).
- A broker or agent restart takes over a running job; a host reboot ends it. A lease with a proven [refused start, or a failure before any Docker change](#a-refused-start), releases by itself. Leases with uncertain Docker effects stay quarantined. See [Recovery](#recovery-a-lease-stuck-after-a-restart-during-a-job).

## Open questions

1. **Host pull access for the runner image.** Resolved 2026-12-24: pulled on the pilot daemon under its pinned reference, registry login removed afterwards (see [Job runtime](#job-runtime-decision-83)).
2. **Job network egress.** Decided (Decision #83, option A): see [Job runtime](#job-runtime-decision-83). Applied on the host on 2026-12-24; all 14 egress probes passed.

   Read from the host on 2026-12-24 (read-only): pilot account `gharp-pilot` (uid and gid 995, shell `nologin`, home `/srv/gharp-pilot/home`); Docker 29.10.1 static binaries in `/opt/gharp-pilot/29.10.1/bin` (CLI `docker`, `dockerd-rootless.sh`, `rootlesskit`); data root `/srv/gharp-pilot/data`; socket `/run/user/995/docker.sock`. `/srv/gharp-pilot` is the mount point of the 15 GiB image `/var/lib/gharp-pilot/storage.ext4`, currently unmounted, so the home and its user unit `gharp-pilot-docker.service` and `daemon.json` are only visible once it is mounted. No lingering, no autostart. Slice `user-995.slice`: 1.25 CPU, 4 GiB, no swap, 768 tasks. The host's `gh` is signed in as agent-hachi with a token that includes `write:packages`, enough to pull the private runner image. `cloudflared` is not installed; `tailscale`, `nft`, `doppler`, `jq`, `flock` and `python3` are. The commands to mount the image and start and stop the runtime are in [Job runtime](#job-runtime-decision-83).
3. **Doppler secret names**: resolved 2026-12-24. `GHARP_APP_PRIVATE_KEY`, `GHARP_WEBHOOK_SECRET` and `GHARP_MANAGER_ADMIN_TOKEN` exist in `haichi-co` / `prd` and `dev`, plus `GHARP_APP` (non-secret metadata).
4. **Label case.** Resolved: jobs may write labels in any case; the configuration lists them in lowercase.

Settled since the first draft: the token placeholder (hidden in a template comment), seeding the manager (`seed-manager.py`), environment inheritance, all-repositories installs (admitted), the mediator reading the allowlist (#60), registration settlement (#59), and the freed slot after a failed registration-token request (#71).

## What was not verified

No host, Doppler, GitHub App or network was touched, so none of the following ran: installing or starting any unit; the `LoadCredential` paths and sandbox directives on Ubuntu 24.04; `IPAddressDeny` behavior; the pilot socket and agent hardening on the real daemon, including `smoke.sh --execute` (only its dry run was run); the extract script; `fetch-secrets.sh` against Doppler; `seed-manager.py` against a real manager schema (it was run only against a stand-in with the documented table and column names); cloudflared; the manager starting with this environment; a webhook, a job, or any GitHub permission set.

**The `BindsTo=`/`Upholds=` coupling of broker and agent (#67) is untested on a running host.** Whether systemd really restarts the broker when it restarts the agent after a crash, and what the broker does when its agent restarts during a drain, are unobserved. Neither has a start limit: a service that keeps failing is retried every 10 s.

The assembled tests restart both services with a running job (taken over) and with a stopped one (drained), using fake Docker and GitHub. No restart, reboot or GitHub outage has been tried against real Docker or GitHub. Restart recovery and network recreation have yet to be verified on a live host.

Checked offline, on the Linux sandbox: `systemd-analyze verify` on the four units reports only that the binaries under `/opt/gharp/bin` do not exist there; with stand-in executables in a scratch root it prints nothing and exits 0 (a syntax and dependency check, not a sandbox-behavior check). `deploytest` loads each `deploy/etc/*.json.example` through the real `broker.LoadConfig`, `agentd.LoadConfig` and `ghrepo.ParseAllowlist` after replacing placeholders with dummy values, shows the unedited allowlist refused, and checks the cross-file values listed above and in the unit files. The scripts pass `bash -n` or `sh -n` matching their shebangs, and `seed-manager.py` passes Python syntax checks; their executable modes are checked by `deploytest`; `shellcheck` is not available here. `gen-tls.sh` was run end to end earlier with OpenSSL 3.5.6 and passed its own role-separation checks (Ubuntu ships OpenSSL 3.0, not run). The smoke script's dry run prints its plan with the options used in this runbook. Flag, field and variable names come from the code, `PROTOCOL.md` and upstream v1.3.3's `internal/config/config.go`.
