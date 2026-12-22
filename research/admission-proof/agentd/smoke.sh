#!/bin/sh
# Owner-approved host smoke for the runtime agent's container hardening (#55).
#
# It touches ONLY the dedicated rootless Docker daemon of --uid, after proving
# by `docker info` that it is rootless with exactly --data-root and holds no
# container, volume or gharp-smoke network. It creates one internal network, one
# volume and one container named gharp-smoke-*-<run suffix>, never deletes anything it did
# not verifiably create itself, never pulls, never starts a runner, never
# contacts GitHub and never handles a registration token. Anything unknown or
# unreadable refuses. Without --execute it only prints what it would do.
#
#   smoke.sh --image REGISTRY/NAME@sha256:<64 hex> --uid <runtime uid> \
#            --data-root /absolute/dedicated/docker/data/root \
#            --agent-store /path/of/the/agent/store.path \
#            [--docker /path/to/docker] [--execute]
#
# --agent-store is the agent's store.path; the smoke refuses to run while the
# agent holds PATH.lock (or when that lock cannot be acquired). It holds the
# same exclusive lock through final cleanup and inventory verification.
set -eu

DOCKER=docker
IMAGE=
UID_ARG=
DATA_ROOT=
AGENT_STORE=
EXECUTE=no
while [ $# -gt 0 ]; do
	case $1 in
	--image) IMAGE=${2:-}; shift 2 ;;
	--uid) UID_ARG=${2:-}; shift 2 ;;
	--data-root) DATA_ROOT=${2:-}; shift 2 ;;
	--agent-store) AGENT_STORE=${2:-}; shift 2 ;;
	--docker) DOCKER=${2:-}; shift 2 ;;
	--execute) EXECUTE=yes; shift ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done

fail() { echo "REFUSED: $*" >&2; exit 2; }
matches() { printf '%s\n' "$1" | grep -Eq "$2"; }

matches "$IMAGE" '^[a-z0-9][a-z0-9./_-]*(:[0-9]+/[a-z0-9._/-]+)?@sha256:[0-9a-f]{64}$' ||
	fail "--image must be name@sha256:<64 lowercase hex>, never a tag"
matches "$UID_ARG" '^[1-9][0-9]{0,9}$' || fail "--uid must be the dedicated runtime user's numeric id"
matches "$DATA_ROOT" '^/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$' || fail "--data-root must be an absolute canonical path"
case $DATA_ROOT in */./* | */../* | */. | */..) fail "--data-root must not contain dot segments" ;; esac
matches "$AGENT_STORE" '^/[A-Za-z0-9_./-]+$' || fail "--agent-store must be the agent's absolute store.path"
HOST=unix:///run/user/$UID_ARG/docker.sock

# A per-run suffix: names and the label value of this run cannot match another run's.
RUN=$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n') || fail "cannot read random bytes"
matches "$RUN" '^[0-9a-f]{12}$' || fail "unexpected run suffix"
NET=gharp-smoke-net-$RUN
VOL=gharp-smoke-state-$RUN
CTR=gharp-smoke-probe-$RUN

# The same flags as agentd/backend.go (checked by a Go test).
HARDEN="--user 1001:1001 --read-only --cap-drop ALL --security-opt no-new-privileges=true --cpus 1 --memory 3g --memory-swap 3g --pids-limit 512"
TMPFS_DIAG="/actions-runner/_diag:rw,nosuid,nodev,noexec,size=32m,uid=1001,gid=1001,mode=0700"
TMPFS_TMP="/tmp:rw,nosuid,nodev,exec,size=256m,uid=1001,gid=1001,mode=0700"
TMPFS_WORK="/actions-runner/_work:rw,nosuid,nodev,exec,size=1g,uid=1001,gid=1001,mode=0700"

cat <<PLAN
Plan (daemon: $HOST, data root: $DATA_ROOT)
  1. refuse unless: not root, socket exists, 'docker info' succeeds and reports rootless with exactly this data root,
     this smoke holds $AGENT_STORE.lock exclusively, and every inventory command succeeds and shows NO containers, NO volumes and no gharp-smoke-* network
  2. image must already be present locally (no pull): $IMAGE
  3. docker network create --internal $NET   (no egress); verify its label (gharp.smoke=$RUN) and keep its ID
  4. docker volume create $VOL               ; verify its label
  5. docker create --name $CTR --pull never --network $NET $HARDEN
       --tmpfs $TMPFS_DIAG --tmpfs $TMPFS_TMP --tmpfs $TMPFS_WORK
       --mount type=volume,source=$VOL,target=/runner-state
       --entrypoint /bin/sh IMAGE -c <read-only probe>; verify its label; start it and read the probe
  6. docker inspect the container and compare HostConfig with the expected values
  7. remove exactly the container ID, volume and network ID created above; verify the daemon is empty again
Not done: registration, token handling, GitHub, image pull, any other daemon, any pre-existing object.
PLAN

if [ "$EXECUTE" != yes ]; then
	echo "Dry run only. Re-run with --execute to proceed."
	exit 0
fi

# Before the lock: a root-owned lock file would lock the agent out.
[ "$(id -u)" != 0 ] || fail "must not run as root"
# Hold the same lifetime lock as the agent, even before first provisioning.
# A probe followed by release would allow the agent to start during the smoke.
command -v flock >/dev/null 2>&1 || fail "flock is missing; cannot acquire the agent lock"
umask 077
exec 9>>"$AGENT_STORE.lock"
flock -n 9 || fail "the agent holds $AGENT_STORE.lock or the lock is unavailable"
unset DOCKER_CONTEXT DOCKER_CERT_PATH DOCKER_TLS_VERIFY DOCKER_API_VERSION DOCKER_CONFIG
DOCKER_HOST=$HOST
export DOCKER_HOST
[ -S "/run/user/$UID_ARG/docker.sock" ] || fail "no socket at /run/user/$UID_ARG/docker.sock; is the dedicated rootless daemon running?"
d() { "$DOCKER" "$@"; }

# Every inventory is read into a variable first, so a failing command refuses
# instead of looking empty.
INFO=$(d info --format '{{.ID}}|{{.DockerRootDir}}|{{json .SecurityOptions}}') || fail "docker info failed"
matches "$INFO" '^[A-Za-z0-9:_-]{8,128}\|[^|]*\|.*"name=rootless".*$' || fail "daemon does not report rootless"
ROOT=$(printf '%s\n' "$INFO" | cut -d'|' -f2)
[ "$ROOT" = "$DATA_ROOT" ] || fail "daemon data root is '$ROOT', expected '$DATA_ROOT'"
CONTAINERS=$(d ps -a -q --no-trunc) || fail "cannot list containers"
[ -z "$CONTAINERS" ] || fail "daemon already has containers; it must be the dedicated, empty one"
VOLUMES=$(d volume ls -q) || fail "cannot list volumes"
[ -z "$VOLUMES" ] || fail "daemon already has volumes; it must be the dedicated, empty one"
NETWORKS=$(d network ls --format '{{.Name}}') || fail "cannot list networks"
if printf '%s\n' "$NETWORKS" | grep -q '^gharp-smoke-'; then fail "a gharp-smoke network already exists"; fi
d image inspect "$IMAGE" >/dev/null 2>&1 || fail "image not present locally (this script never pulls)"

# Each variable is set only after the resource is verifiably ours (created by
# this run and carrying the smoke label); cleanup removes only those IDs.
NETID= VOLOK= CID=
# It clears what it removed, so a signal during cleanup cannot repeat it.
cleanup() {
	[ -z "$CID" ] || { c=$CID; CID=; d rm --force --volumes "$c" >/dev/null 2>&1 || true; }
	[ -z "$VOLOK" ] || { VOLOK=; d volume rm --force "$VOL" >/dev/null 2>&1 || true; }
	[ -z "$NETID" ] || { n=$NETID; NETID=; d network rm "$n" >/dev/null 2>&1 || true; }
}
# A signal exits, and the EXIT trap then cleans up exactly once.
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

NETID_NEW=$(d network create --internal --label gharp.smoke=$RUN "$NET") || fail "network create failed"
matches "$NETID_NEW" '^[0-9a-f]{64}$' || fail "unexpected network id"
[ "$(d network inspect --format '{{index .Labels "gharp.smoke"}}' "$NETID_NEW")" = "$RUN" ] || fail "created network lacks our label"
NETID=$NETID_NEW

d volume create --label gharp.smoke=$RUN "$VOL" >/dev/null || fail "volume create failed"
[ "$(d volume inspect --format '{{index .Labels "gharp.smoke"}}' "$VOL")" = "$RUN" ] || fail "created volume lacks our label"
[ "$(d volume inspect --format '{{.Driver}}' "$VOL")" = local ] || fail "created volume is not a local volume"
VOLOK=1
[ "$(d volume inspect --format '{{.Driver}}' "$VOL")" = local ] || fail "created volume is not a local volume"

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
CID_NEW=$(d create --name "$CTR" --pull never --network "$NET" $HARDEN \
	--label gharp.smoke=$RUN \
	--tmpfs "$TMPFS_DIAG" --tmpfs "$TMPFS_TMP" --tmpfs "$TMPFS_WORK" \
	--mount "type=volume,source=$VOL,target=/runner-state" \
	--entrypoint /bin/sh "$IMAGE" -c "$PROBE") || fail "container create failed"
matches "$CID_NEW" '^[0-9a-f]{64}$' || fail "unexpected container id"
[ "$(d container inspect --format '{{index .Config.Labels "gharp.smoke"}}' "$CID_NEW")" = "$RUN" ] || fail "created container lacks our label"
CID=$CID_NEW

OUT=$(d start --attach "$CID") || fail "probe container failed"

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

insp() { d container inspect --format "$1" "$CID"; }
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
CONTAINERS=$(d ps -a -q --no-trunc) || { echo "FAIL cannot list containers"; exit 1; }
VOLUMES=$(d volume ls -q) || { echo "FAIL cannot list volumes"; exit 1; }
NETWORKS=$(d network ls --format '{{.Name}}') || { echo "FAIL cannot list networks"; exit 1; }
[ -z "$CONTAINERS" ] || { echo "FAIL leftover containers"; bad=1; }
[ -z "$VOLUMES" ] || { echo "FAIL leftover volumes"; bad=1; }
if printf '%s\n' "$NETWORKS" | grep -Fxq "$NET"; then echo "FAIL leftover network"; bad=1; fi

if [ "$bad" = 0 ]; then echo "SMOKE PASSED"; else echo "SMOKE FAILED"; exit 1; fi
