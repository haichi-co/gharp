#!/usr/bin/env python3
"""Seed the upstream manager's SQLite store with the App record and installations.

The manager has no env var or flag for its App; it reads app_config and
installations from its store. This writes exactly those rows (INSERT OR REPLACE,
so re-running is safe) and creates nothing else: the tables must already exist,
so start the manager once to create its schema, stop it, then run this.
Secrets are read from files and never printed.

  seed-manager.py --db /var/lib/gharp-manager/gharp.db --base-url https://HOST \
      --app-id 123 --webhook-secret-file /run/credentials/gharp-seed-manager.service/webhook-secret \
      --pem-file /run/credentials/gharp-seed-manager.service/manager-unregistered.pem \
      --installation INSTALLATION_ID:ACCOUNT_ID:LOGIN[:User] [--installation ...] [--force]

An installation on a personal account ends in :User; the default is Organization.

Run as the manager's user via the transient service in the runbook, which
passes only the two needed credentials without changing root-only permissions.
installation_repos is not touched: the manager fills it from queued webhooks.
"""
import argparse
import re
import sqlite3
import subprocess
import sys

UNIT = "gharp-manager.service"


def read_file(path):
    with open(path, "rb") as f:
        data = f.read()
    if not data.strip():
        sys.exit("empty file: " + path)
    return data


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", required=True)
    p.add_argument("--base-url", required=True, help="exactly the manager's BASE_URL")
    p.add_argument("--app-id", required=True, type=int)
    p.add_argument("--webhook-secret-file", required=True)
    p.add_argument("--pem-file", required=True, help="the unregistered PEM, never the real App key")
    p.add_argument("--installation", action="append", default=[], metavar="ID:ACCOUNT_ID:LOGIN[:User]")
    p.add_argument("--force", action="store_true", help="run even if the manager unit is active")
    a = p.parse_args()

    if a.app_id <= 0 or not a.base_url.startswith("https://") or a.base_url.endswith("/"):
        sys.exit("--app-id must be positive and --base-url must be https://HOST with no trailing slash")
    installs = []
    for spec in a.installation:
        m = re.fullmatch(r"([0-9]+):([0-9]+):([A-Za-z0-9][A-Za-z0-9-]{0,38})(?::(User|Organization))?", spec)
        if not m or int(m[1]) <= 0 or int(m[2]) <= 0:
            sys.exit("bad --installation (want ID:ACCOUNT_ID:LOGIN[:User]): " + spec)
        installs.append((int(m[1]), int(m[2]), m[3], m[4] or "Organization"))
    if not installs:
        sys.exit("at least one --installation is required")

    if not a.force:
        active = subprocess.run(["systemctl", "is-active", "--quiet", UNIT]).returncode == 0
        if active:
            sys.exit(UNIT + " is active; stop it first (or --force)")

    secret = read_file(a.webhook_secret_file).rstrip(b"\r\n").decode()
    pem = read_file(a.pem_file)
    if b"BEGIN RSA PRIVATE KEY" not in pem:
        sys.exit("--pem-file must be a PKCS#1 'RSA PRIVATE KEY' PEM")

    db = sqlite3.connect("file:" + a.db + "?mode=rw", uri=True)
    have = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not {"app_config", "installations"} <= have:
        sys.exit("manager schema not found; start the manager once, stop it, then run this")
    with db:
        db.execute(
            "INSERT OR REPLACE INTO app_config (id, app_id, slug, webhook_secret, pem, client_id, client_secret, base_url)"
            " VALUES (1, ?, ?, ?, ?, ?, '', ?)",
            (a.app_id, "gharp-pilot", secret, pem, "unused", a.base_url),
        )
        for iid, account_id, login, kind in installs:
            db.execute(
                "INSERT OR REPLACE INTO installations (id, account_id, account_login, account_type)"
                " VALUES (?, ?, ?, ?)",
                (iid, account_id, login, kind),
            )
    db.close()
    print("seeded app_config and %d installation(s) in %s" % (len(installs), a.db))


if __name__ == "__main__":
    main()
