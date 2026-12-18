#!/bin/sh
# Owner-approved host smoke for the runtime agent's container hardening (#55).
#
# It touches ONLY the dedicated rootless Docker daemon named by --docker-host:
# one internal network, one volume and one container, all named gharp-smoke-*,
# all removed on exit. It never uses the host Docker, never pulls, never starts
# a runner, never contacts GitHub and never handles a registration token.
# Without --execute it only prints what it would do.
#
#   smoke.sh --image REGISTRY/NAME@sha256:<64 hex> \
#            --docker-host unix:///run/user/<uid>/docker.sock \
#            [--docker /path/to/docker] [--execute]
set -eu

DOCKER=docker
IMAGE=
HOST=
EXECUTE=no
while [ $# -gt 0 ]; do
	case $1 in
	--image) IMAGE=${2:-}; shift 2 ;;
	--docker-host) HOST=${2:-}; shift 2 ;;
	--docker) DOCKER=${2:-}; shift 2 ;;
	--execute) EXECUTE=yes; shift ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done

fail() { echo "REFUSED: $*" >&2; exit 2; }

case $IMAGE in
*@sha256:????????????????????????????????????????????????????????????????) ;;
*) fail "--image must be a pinned digest, never a tag" ;;
esac
case $IMAGE in *[!a-z0-9./:@_-]*) fail "--image has unexpected characters" ;; esac
case $HOST in
unix:///run/user/[0-9]*/docker.sock) ;;
*) fail "--docker-host must be the dedicated rootless socket unix:///run/user/<uid>/docker.sock" ;;
esac
case $HOST in *[!a-zA-Z0-9:/._-]*) fail "--docker-host has unexpected characters" ;; esac

NET=gharp-smoke-net
VOL=gharp-smoke-state
CTR=gharp-smoke-probe

# The same flags as agentd/backend.go (checked by a Go test).
HARDEN="--user 1001:1001 --read-only --cap-drop ALL --security-opt no-new-privileges=true --cpus 1 --memory 3g --memory-swap 3g --pids-limit 512"
TMPFS_DIAG="/actions-runner/_diag:rw,nosuid,nodev,noexec,size=32m,uid=1001,gid=1001,mode=0700"
TMPFS_TMP="/tmp:rw,nosuid,nodev,exec,size=256m,uid=1001,gid=1001,mode=0700"
TMPFS_WORK="/actions-runner/_work:rw,nosuid,nodev,exec,size=1g,uid=1001,gid=1001,mode=0700"

cat <<PLAN
Plan (daemon: $HOST)
  1. refuse unless: not root, socket exists, daemon reports rootless, daemon has NO containers or volumes
  2. image must already be present locally (no pull): $IMAGE
  3. docker network create --internal $NET            (no egress)
  4. docker volume create $VOL
  5. docker run --name $CTR --pull never --network $NET $HARDEN
       --tmpfs $TMPFS_DIAG --tmpfs $TMPFS_TMP --tmpfs $TMPFS_WORK
       --mount type=volume,source=$VOL,target=/runner-state
       --entrypoint /bin/sh IMAGE -c <read-only probe: uid, rootfs, caps, cgroup limits, tmpfs size, docker.sock absence>
  6. docker inspect the container and compare HostConfig with the expected values
  7. remove container, volume and network; verify the daemon is empty again
Not done: registration, token handling, GitHub, image pull, any other daemon.
PLAN

if [ "$EXECUTE" != yes ]; then
	echo "Dry run only. Re-run with --execute to proceed."
	exit 0
fi

[ "$(id -u)" != 0 ] || fail "must not run as root"
unset DOCKER_CONTEXT DOCKER_CERT_PATH DOCKER_TLS_VERIFY DOCKER_API_VERSION DOCKER_CONFIG
DOCKER_HOST=$HOST
export DOCKER_HOST
[ -S "${HOST#unix://}" ] || fail "no socket at ${HOST#unix://}; is the dedicated rootless daemon running?"
d() { "$DOCKER" "$@"; }

d info --format '{{.SecurityOptions}}' | grep -q rootless || fail "daemon does not report rootless"
[ -z "$(d ps -a -q)" ] || fail "daemon already has containers; it must be the dedicated, empty one"
[ -z "$(d volume ls -q)" ] || fail "daemon already has volumes; it must be the dedicated, empty one"
d image inspect "$IMAGE" >/dev/null 2>&1 || fail "image not present locally (this script never pulls)"

cleanup() {
	d rm --force --volumes "$CTR" >/dev/null 2>&1 || true
	d volume rm --force "$VOL" >/dev/null 2>&1 || true
	d network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

d network create --internal --label gharp.smoke=1 "$NET" >/dev/null
d volume create --label gharp.smoke=1 "$VOL" >/dev/null

PROBE='
echo uid=$(id -u)
if touch /gharp-probe 2>/dev/null; then echo rootfs=writable; else echo rootfs=readonly; fi
if touch /tmp/p 2>/dev/null; then echo tmp=writable; else echo tmp=denied; fi
if touch /runner-state/p 2>/dev/null; then echo statedir=writable; else echo statedir=denied; fi
echo capeff=$(grep CapEff /proc/self/status | cut -f2)
echo nonewprivs=$(grep NoNewPrivs /proc/self/status | cut -f2)
if [ -e /var/run/docker.sock ] || [ -e /run/docker.sock ]; then echo docker_sock=present; else echo docker_sock=absent; fi
echo memory_max=$(cat /sys/fs/cgroup/memory.max 2>/dev/null)
echo swap_max=$(cat /sys/fs/cgroup/memory.swap.max 2>/dev/null)
echo pids_max=$(cat /sys/fs/cgroup/pids.max 2>/dev/null)
echo cpu_max=$(cat /sys/fs/cgroup/cpu.max 2>/dev/null)
set -- $(df -k /actions-runner/_diag | tail -n 1); echo diag_kib=$2
'
# shellcheck disable=SC2086
OUT=$(d run --name "$CTR" --pull never --network "$NET" $HARDEN \
	--label gharp.smoke=1 \
	--tmpfs "$TMPFS_DIAG" --tmpfs "$TMPFS_TMP" --tmpfs "$TMPFS_WORK" \
	--mount "type=volume,source=$VOL,target=/runner-state" \
	--entrypoint /bin/sh "$IMAGE" -c "$PROBE") || fail "probe container failed"

bad=0
check() { # name actual expected
	if [ "$2" = "$3" ]; then echo "PASS $1=$2"; else echo "FAIL $1: got '$2' want '$3'"; bad=1; fi
}
val() { printf '%s\n' "$OUT" | sed -n "s/^$1=//p" | head -n 1; }
check uid "$(val uid)" 1001
check rootfs "$(val rootfs)" readonly
check tmp "$(val tmp)" writable
check capeff "$(val capeff)" 0000000000000000
check nonewprivs "$(val nonewprivs)" 1
check docker_sock "$(val docker_sock)" absent
check memory_max "$(val memory_max)" 3221225472
check swap_max "$(val swap_max)" 0
check pids_max "$(val pids_max)" 512
check cpu_max "$(val cpu_max)" "100000 100000"
check diag_kib "$(val diag_kib)" 32768
# The volume owner is an image contract, not a hardening property: report it.
echo "INFO statedir=$(val statedir) (the entrypoint needs a writable state dir for uid 1001)"

insp() { d inspect --format "$1" "$CTR"; }
check HostConfig.Privileged "$(insp '{{.HostConfig.Privileged}}')" false
check HostConfig.ReadonlyRootfs "$(insp '{{.HostConfig.ReadonlyRootfs}}')" true
check HostConfig.NetworkMode "$(insp '{{.HostConfig.NetworkMode}}')" "$NET"
check HostConfig.Binds "$(insp '{{.HostConfig.Binds}}')" "[]"
check HostConfig.CapDrop "$(insp '{{.HostConfig.CapDrop}}')" "[ALL]"
check HostConfig.CapAdd "$(insp '{{.HostConfig.CapAdd}}')" "[]"
check HostConfig.SecurityOpt "$(insp '{{.HostConfig.SecurityOpt}}')" "[no-new-privileges=true]"
check HostConfig.PidsLimit "$(insp '{{.HostConfig.PidsLimit}}')" 512
check HostConfig.Memory "$(insp '{{.HostConfig.Memory}}')" 3221225472
check HostConfig.MemorySwap "$(insp '{{.HostConfig.MemorySwap}}')" 3221225472
check HostConfig.NanoCpus "$(insp '{{.HostConfig.NanoCpus}}')" 1000000000
check Config.User "$(insp '{{.Config.User}}')" 1001:1001
check Devices "$(insp '{{.HostConfig.Devices}}')" "[]"
check Mounts "$(insp '{{range .Mounts}}{{.Type}} {{end}}')" "volume "

cleanup
trap - EXIT INT TERM
[ -z "$(d ps -a -q)" ] || { echo "FAIL leftover containers"; bad=1; }
[ -z "$(d volume ls -q)" ] || { echo "FAIL leftover volumes"; bad=1; }
[ -z "$(d network ls -q --filter label=gharp.smoke=1)" ] || { echo "FAIL leftover networks"; bad=1; }

if [ "$bad" = 0 ]; then echo "SMOKE PASSED"; else echo "SMOKE FAILED"; exit 1; fi
