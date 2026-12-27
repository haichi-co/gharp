#!/usr/bin/env bash
# Write the three secrets, and the optional budget token, from Doppler (project
# haichi-co, config prd) to root-only files under /etc/gharp/secrets. Values are
# never printed. Needs the Doppler CLI and DOPPLER_TOKEN in the environment.
#
#   read -rs DOPPLER_TOKEN; export DOPPLER_TOKEN
#   sudo --preserve-env=DOPPLER_TOKEN deploy/bin/fetch-secrets.sh
#
# Doppler names below are proposed, not yet created; adjust the table in
# docs/runbook.md and this script together.
set -euo pipefail
umask 077
DIR=${GHARP_SECRETS_DIR:-/etc/gharp/secrets}
PROJECT=haichi-co
CONFIG=prd
[ -n "${DOPPLER_TOKEN:-}" ] || { echo "DOPPLER_TOKEN is not set" >&2; exit 2; }
command -v doppler >/dev/null || { echo "doppler CLI not found" >&2; exit 2; }
[ -d "$DIR" ] || { echo "$DIR missing; create it with systemd-tmpfiles first" >&2; exit 2; }

get() { # DOPPLER_NAME destination
	local tmp
	tmp=$(mktemp "$DIR/.fetch.XXXXXX")
	if ! doppler secrets get "$1" --plain --project "$PROJECT" --config "$CONFIG" >"$tmp" 2>/dev/null || [ ! -s "$tmp" ]; then
		rm -f "$tmp"
		echo "FAILED: $1 is missing or empty in $PROJECT/$CONFIG" >&2
		return 1
	fi
	chmod 0600 "$tmp"
	mv "$tmp" "$2"
	echo "wrote $2"
}

get GHARP_APP_PRIVATE_KEY "$DIR/app.pem"
get GHARP_WEBHOOK_SECRET  "$DIR/webhook-secret"

# Optional: the personal account's Plan: read token for [budget]. When Doppler
# has none, an existing file is left as it is.
if [ -n "$(doppler secrets get GHARP_BUDGET_TOKEN --plain --project "$PROJECT" --config "$CONFIG" 2>/dev/null)" ]; then
	get GHARP_BUDGET_TOKEN "$DIR/budget-token"
else
	echo "skipped: GHARP_BUDGET_TOKEN (optional) is missing or empty in $PROJECT/$CONFIG"
fi

# manager-secret.env: ADMIN_TOKEN=<value>
tmp=$(mktemp "$DIR/.fetch.XXXXXX")
trap 'rm -f "$tmp"' EXIT
printf 'ADMIN_TOKEN=' >"$tmp"
if ! doppler secrets get GHARP_MANAGER_ADMIN_TOKEN --plain --project "$PROJECT" --config "$CONFIG" >>"$tmp" 2>/dev/null \
	|| [ "$(wc -c <"$tmp")" -le 12 ]; then
	echo "FAILED: GHARP_MANAGER_ADMIN_TOKEN is missing or empty in $PROJECT/$CONFIG" >&2
	exit 1
fi
chmod 0600 "$tmp"
mv "$tmp" "$DIR/manager-secret.env"
trap - EXIT
echo "wrote $DIR/manager-secret.env"
echo "Unset DOPPLER_TOKEN and revoke it when done."
