#!/bin/sh
# Host check of the job runtime's egress rules (#85, Decision #83).
#
# Run it as the sudo-capable operator: it needs `sudo -n` to read the nft table
# and to act as gharp-pilot on that account's rootless daemon. Each probe is one
# short container on the gharp-jobs network; it never pulls. A blocked target
# passes only if curl could not open the TCP connection, so a probe that could
# not run at all is a FAIL. Without --execute it only prints the probes.
#
#   check-egress.sh --image REF --host-ip ADDR [--host-ip ADDR ...] \
#                   [--docker /path/to/docker] [--execute]
#
# Pass every address of the host itself as --host-ip.
set -eu

DOCKER=/opt/gharp-pilot/29.10.1/bin/docker
IMAGE=
HOST_IPS=
EXECUTE=no
fail() { echo "REFUSED: $*" >&2; exit 2; }
while [ $# -gt 0 ]; do
	case $1 in
	--image) IMAGE=${2:-}; shift 2 ;;
	--host-ip)
		printf '%s\n' "${2:-}" | grep -Eq '^[0-9A-Fa-f:.]+$' || fail "--host-ip must be an IP address"
		HOST_IPS="$HOST_IPS $2"; shift 2 ;;
	--docker) DOCKER=${2:-}; shift 2 ;;
	--execute) EXECUTE=yes; shift ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
case $IMAGE in '' | -*) fail "--image is required" ;; esac
[ -n "$HOST_IPS" ] || fail "at least one --host-ip is required"

PROBES='allow https://api.github.com
allow https://registry.npmjs.org
allow https://ghcr.io/v2/
deny http://169.254.169.254/
deny https://10.0.0.1/
deny https://100.100.100.100/
deny https://192.168.1.1/
deny http://1.1.1.1:22/'
for ip in $HOST_IPS; do
	case $ip in *:*) ip="[$ip]" ;; esac
	PROBES="$PROBES
deny http://$ip:5432/
deny http://$ip:5984/"
done

echo "Probes from network gharp-jobs, image $IMAGE (allow: must connect; deny: must not):"
printf '%s\n' "$PROBES"
if [ "$EXECUTE" != yes ]; then
	echo "Dry run only. Re-run with --execute to proceed."
	exit 0
fi

# gharp-pilot may not be able to enter the operator's directory.
cd /
sudo -n nft list table inet gharp_egress >/dev/null 2>&1 ||
	fail "cannot confirm table inet gharp_egress is loaded (sudo -n nft list)"
d() { sudo -n -H -u gharp-pilot env DOCKER_HOST=unix:///run/user/995/docker.sock "$DOCKER" "$@"; }
d image inspect "$IMAGE" >/dev/null 2>&1 || fail "image not present on the pilot daemon (this script never pulls)"

bad=0
while read -r want url; do
	rc=0
	# time_connect stays zero unless the TCP connection opened.
	connect=$(d run --rm --pull never --network gharp-jobs --entrypoint /bin/sh "$IMAGE" \
		-c 'curl -sS --max-time 5 -o /dev/null -w "%{time_connect}" "$1"' probe "$url" </dev/null) || rc=$?
	ok=no
	case $want:$rc in
	allow:0) ok=yes ;;
	deny:7 | deny:28)
		case $connect in *[1-9]*) ;; 0*) ok=yes ;; esac ;;
	esac
	if [ "$ok" = yes ]; then
		echo "PASS $want $url (curl exit $rc)"
	else
		echo "FAIL $want $url (curl exit $rc, connect time ${connect:-none})"
		bad=1
	fi
done <<PROBE_LIST
$PROBES
PROBE_LIST
exit $bad
