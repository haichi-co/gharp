#!/usr/bin/env bash
# Write a syntactically valid RSA key that is registered with nobody, for the
# upstream manager's App-key slot (the manager must never hold the real key).
# PKCS#1 PEM, because upstream's credential-rotation endpoint parses PKCS#1.
#
#   gen-unregistered-pem.sh [FILE]     default /etc/gharp/secrets/manager-unregistered.pem
set -euo pipefail
umask 077
FILE=${1:-/etc/gharp/secrets/manager-unregistered.pem}
[ ! -e "$FILE" ] || { echo "REFUSED: $FILE exists" >&2; exit 1; }
openssl genrsa -traditional -out "$FILE" 2048 2>/dev/null
chmod 0600 "$FILE"
grep -q 'BEGIN RSA PRIVATE KEY' "$FILE" || { echo "unexpected key format" >&2; exit 1; }
echo "wrote $FILE (registered nowhere; not a secret worth guarding, but keep 0600)"
