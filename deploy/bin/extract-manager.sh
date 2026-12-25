#!/usr/bin/env bash
# Extract the manager binary from the pinned upstream image, using the
# dedicated rootless daemon only (never a host Docker). Run as the pilot
# account, with the runtime up, BEFORE the agent's first start or while no
# lease is held: the agent treats any container on that daemon as untracked
# work. The image is pulled, a container is created and copied from, then both
# are removed, with the anonymous volume the image declares (#92).
#
#   extract-manager.sh --docker /path/to/docker --out /tmp/gharp-manager
#                      [--socket /run/user/995/docker.sock]
set -euo pipefail
IMAGE='ghcr.io/muhac/gharp@sha256:753dab3c8a03c446fedfd0693150c70565b594479387d67edbfd5d0fcc73623e'
DOCKER=; OUT=; SOCKET=/run/user/995/docker.sock
while [ $# -gt 0 ]; do
	case $1 in
	--docker) DOCKER=${2:?}; shift 2 ;;
	--out) OUT=${2:?}; shift 2 ;;
	--socket) SOCKET=${2:?}; shift 2 ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
[ -n "$DOCKER" ] && [ -n "$OUT" ] || { echo "--docker and --out are required" >&2; exit 2; }
[ "$(id -u)" != 0 ] || { echo "REFUSED: run as the pilot account, not root" >&2; exit 2; }
case $SOCKET in /run/user/[0-9]*/docker.sock) ;; *) echo "REFUSED: not a rootless user socket" >&2; exit 2 ;; esac
[ -S "$SOCKET" ] || { echo "no socket at $SOCKET; is the pilot runtime up?" >&2; exit 2; }
[ ! -e "$OUT" ] || { echo "REFUSED: $OUT exists" >&2; exit 1; }
unset DOCKER_CONTEXT DOCKER_CONFIG DOCKER_TLS_VERIFY DOCKER_CERT_PATH
export DOCKER_HOST="unix://$SOCKET"
d() { "$DOCKER" "$@"; }
d info --format '{{.SecurityOptions}}' | grep -q rootless || { echo "daemon does not report rootless" >&2; exit 1; }

d pull --platform linux/arm64 "$IMAGE" >/dev/null
cid=$(d create --platform linux/arm64 "$IMAGE")
trap 'd rm -f -v "$cid" >/dev/null 2>&1 || true; d rmi "$IMAGE" >/dev/null 2>&1 || true' EXIT
d cp "$cid:/usr/local/bin/gharp" "$OUT"
chmod 0755 "$OUT"
echo "extracted to $OUT"
sha256sum "$OUT"
echo "Record this sha256 in the runbook change log; install with:"
echo "  sudo install -m 0755 -o root -g root $OUT /opt/gharp/bin/gharp-manager"
