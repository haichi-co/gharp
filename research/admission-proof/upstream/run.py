"""Run research overlays against an exact, unmodified upstream production tree.

Preparation fetches public source/dependencies. Test execution uses fixture/local APIs.
No OCI, Docker, real GitHub API calls, credentials or registered runners are used.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

PIN = "e6804c5bf36de8eb969019ec5ee478f1fc6d9997"
MODULE = Path(__file__).resolve().parents[1]
OVERLAYS = {
    "handlers_overlay_test.go.txt": "internal/httpapi/handlers/gharp_proof_test.go",
    "scheduler_overlay_test.go.txt": "internal/scheduler/gharp_proof_test.go",
    "launcher_overlay_test.go.txt": "internal/runner/gharp_proof_test.go",
    "reconciler_overlay_test.go.txt": "internal/reconciler/gharp_proof_test.go",
    "mediator_overlay_test.go.txt": "internal/reconciler/gharp_mediator_test.go",
    # The whole chain with the real manager: queued jobs on one slot (#106).
    "slot_overlay_test.go.txt": "internal/gharpslot/slot_test.go",
    # GitHub gives a runner to another waiting job (#108).
    "crossed_overlay_test.go.txt": "internal/gharpslot/crossed_test.go",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", default="go", help="Go executable, 1.26.1 or newer")
    parser.add_argument("--race", action="store_true", help="Requires a supported CGO toolchain")
    args = parser.parse_args()
    # Allowlist tooling environment rather than guessing every possible secret
    # variable name. In particular, do not inherit Doppler/App/API/SSH credentials,
    # authenticated proxies, Git configuration or persisted private Go settings.
    tooling = {
        "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP",
        "TMPDIR", "HOME", "HOMEDRIVE", "HOMEPATH", "USERPROFILE", "APPDATA",
        "LOCALAPPDATA", "USER", "USERNAME", "LOGNAME", "LANG", "LC_ALL", "TZ",
        "GOROOT", "GOPATH", "GOCACHE", "GOMODCACHE", "GOTMPDIR", "CGO_ENABLED",
        "CC", "CXX", "SSL_CERT_FILE", "SSL_CERT_DIR", "GIT_SSL_CAINFO",
        "PYTHONIOENCODING",
    }
    env = {key: value for key, value in os.environ.items() if key.upper() in tooling}
    env["GOENV"] = "off"
    env["GOTOOLCHAIN"] = "local"
    env["GOPROXY"] = "https://proxy.golang.org,direct"
    env["GOSUMDB"] = "sum.golang.org"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"

    def run(command, cwd, capture=False):
        print("+", " ".join(map(str, command)), flush=True)
        return subprocess.run(command, cwd=cwd, env=env, text=True, check=True, stdout=subprocess.PIPE if capture else None).stdout

    with tempfile.TemporaryDirectory(prefix="gharp-admission-proof-") as temporary:
        checkout = Path(temporary).resolve()
        # Verify the only recursively cleaned directory is our newly allocated temp.
        assert checkout.parent == Path(tempfile.gettempdir()).resolve()
        assert checkout.name.startswith("gharp-admission-proof-")
        run(["git", "init", "-q"], checkout)
        run(["git", "-c", "credential.helper=", "fetch", "--quiet", "--depth=1", "https://github.com/muhac/actions-runner-pool.git", PIN], checkout)
        run(["git", "checkout", "--quiet", "--detach", "FETCH_HEAD"], checkout)
        assert run(["git", "rev-parse", "HEAD"], checkout, capture=True).strip() == PIN
        # Only test overlays and temporary module wiring change. No production
        # .go file from upstream is patched or redistributed by this repository.
        for source, target in OVERLAYS.items():
            destination = checkout / target
            assert not destination.exists()
            destination.parent.mkdir(exist_ok=True)
            shutil.copyfile(Path(__file__).parent / source, destination)
        run([args.go, "mod", "edit", "-require=gharp.local/admissionproof@v0.0.0", f"-replace=gharp.local/admissionproof={MODULE}"], checkout)
        command = [args.go, "test", "-count=1", "-timeout=90s"]
        if args.race:
            command.append("-race")
        command += ["./internal/httpapi/handlers", "./internal/scheduler", "./internal/runner", "./internal/github", "./internal/store"]
        run(command, checkout)
        reconcile_command = [args.go, "test", "-count=1", "-timeout=90s"]
        if args.race:
            reconcile_command.append("-race")
        # Upstream's preexisting Docker tests use POSIX shell fixtures. Windows
        # executes our cross-platform real ExecDocker/shim and mediator proofs; Linux
        # runs all.
        if os.name == "nt":
            reconcile_command += ["-run", "^TestProof(Constrained|Mediator)"]
        reconcile_command.append("./internal/reconciler")
        run(reconcile_command, checkout)
        # Real launch and settlement waits, so it needs longer than the rest.
        # Windows has no POSIX shell for the measurement wrapper or shim names.
        if os.name != "nt":
            slot_command = [args.go, "test", "-count=1", "-timeout=600s"]
            if args.race:
                slot_command.append("-race")
            run(slot_command + ["./internal/gharpslot"], checkout)
        changed = run(["git", "diff", "--name-only"], checkout, capture=True).splitlines()
        assert set(changed) <= {"go.mod", "go.sum"}, changed
        print(json.dumps({"upstream_commit": PIN, "production_source_changed": False, "race": args.race, "overlay_files": list(OVERLAYS.values())}))


if __name__ == "__main__":
    main()
