# gharp

Private deployment repository for shared, on-demand GitHub Actions runner infrastructure, based on [upstream gharp](https://github.com/muhac/actions-runner-pool).

## Target

- One manager on the existing OCI ARM64 VPS (2 OCPU, 12 GB RAM).
- One GitHub App owned by haichi-co, installed in explicitly authorized organizations.
- Initial organizations: haichi-co, attention-spa and dhdarchive.
- One ephemeral job runner at a time globally; zero idle job runners.
- Preserve the existing workflow labels: `self-hosted`, `Linux`, `trusted`.
- Keep credentials out of Git; use Doppler.
- Prefer pinned upstream images and deployment configuration over maintaining a fork.

## Deployment gates

Before production deployment, verify organization admission, webhook authentication, private-repository enforcement, runner isolation from host services, CPU/memory limits, ARM64 compatibility, image and dependency caching, and cross-organization job routing.

Deploy with a temporary test label first. Keep the existing OCI runner available until validation passes, then drain and retire it. Leave the separate edge-wsl2 runner untouched.

## Status

Planning only. No production deployment or runner migration has been performed.
