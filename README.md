# gharp

Deployment repository for shared, on-demand GitHub Actions runner infrastructure, built around [upstream muhac/actions-runner-pool](https://github.com/muhac/actions-runner-pool).

This is an independent project, not affiliated with upstream gharp. It uses upstream's published, unmodified manager image (Apache-2.0) as a dependency and contains no upstream source code.

## Target

- One manager on the existing OCI ARM64 VPS (2 OCPU, 12 GB RAM).
- One GitHub App owned by haichi-co, installed in explicitly authorized organizations and [personal accounts](docs/runbook.md#personal-accounts).
- Initial organizations: haichi-co, attention-spa and dhdarchive.
- One ephemeral job runner at a time globally; zero idle job runners.
- Job labels: `linux` or `ubuntu`, plus `self-hosted` or `gharp`, in any case; `trusted` optional; anything else is refused ([runbook](docs/runbook.md#job-labels)).
- A job that waits too long (60 minutes by default) is moved to GitHub's runners, adjustable per organization and repository ([runbook](docs/runbook.md#fallback-jobs-that-wait-too-long)).
- Keep credentials out of Git; use Doppler.
- Prefer pinned [upstream](https://github.com/muhac/actions-runner-pool) images and deployment configuration over maintaining a fork.

## Deployment gates

Before production deployment, verify organization admission, webhook authentication, private-repository enforcement, runner isolation from host services, CPU/memory limits, ARM64 compatibility, image and dependency caching, and cross-organization job routing.

Deploy with one allowlisted test repository first. Keep the existing OCI runner available until validation passes, then drain and retire it. Leave the separate edge-wsl2 runner untouched.

## Status

Prerequisite host setup and offline ARM64 validation are complete; see [the verified increment](https://github.com/haichi-co/gharp/issues/11). The pinned manager passed its internal health check and graceful shutdown, and the runner listener and bundled Node 24 executed in a dedicated rootless runtime. The smoke containers were removed, the runtime stopped, and its storage unmounted after verification.

Production deployment and runner migration remain gated on admission/dispatch enforcement, networked isolation, Node/npm workflow compatibility, telemetry and rollback evidence. Follow [the isolation Decision](https://github.com/haichi-co/gharp/issues/5) and [the staging plan](https://github.com/haichi-co/gharp/issues/6) for the remaining work.

The [admission and dispatch research model](research/admission-proof/README.md) provides reproducible policy, replay, lease and pinned-upstream interface tests. Its journal and runtime are simulated; production crash safety, token handoff and revocation bounds remain unproven.

The [supervisor and registration protocol reference](research/admission-proof/protocol/PROTOCOL.md) adds SQLite transaction/process-crash and private-token-pipe tests. Authenticated integration with the gateway, runtime and real runner registration remains a deployment prerequisite.

The stack is deployable from files: [`deploy/`](deploy/) holds the systemd units, users, directories and configuration templates, and the [deployment runbook](docs/runbook.md) covers installation, adding or removing an organization or repository (one allowlist edit and a restart of the broker and the mediator), recovery of a stuck lease and rollback. It was checked offline only; no host, GitHub App or secret was touched, and the runner image and pilot runtime details remain open questions there.

## License

[MIT](LICENSE), copyright Dominik Bošnjak. [Upstream gharp](https://github.com/muhac/actions-runner-pool) is licensed separately under Apache-2.0.
