#!/usr/bin/env bash
# Generate the three mutual-TLS roles for gharp, one private CA per role:
#   command     manager (gharp-launch)   <-> broker command listener
#   reconciler  manager (gharp-docker)   <-> broker reconciler listener
#   agent       broker (supervisor)      <-> runtime agent
# Separate CAs mean a certificate from one role cannot authenticate in another.
# The broker also refuses an agent-role client certificate that names a manager;
# the checks at the end repeat that rule before anything is installed.
#
#   gen-tls.sh [--out DIR] [--days N] [--ca-days N]
#
# Needs OpenSSL 3. Refuses to touch a non-empty DIR. Run as root; nothing here
# is printed except file names and certificate names. Leaf keys are EC P-256
# (the services accept any key tls.X509KeyPair loads; TLS is 1.3 only).
set -euo pipefail
umask 077

OUT=/etc/gharp/tls
DAYS=365
CA_DAYS=3650
while [ $# -gt 0 ]; do
	case $1 in
	--out) OUT=${2:?}; shift 2 ;;
	--days) DAYS=${2:?}; shift 2 ;;
	--ca-days) CA_DAYS=${2:?}; shift 2 ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
case $DAYS$CA_DAYS in *[!0-9]*) echo "--days and --ca-days must be numbers" >&2; exit 2 ;; esac
command -v openssl >/dev/null || { echo "openssl not found" >&2; exit 2; }

# DNS names. They are identities, not hosts: connections go to 127.0.0.1.
BROKER_COMMAND=broker-command.gharp.internal
MANAGER_COMMAND=manager-command.gharp.internal
BROKER_RECONCILER=broker-reconciler.gharp.internal
MANAGER_RECONCILER=manager-reconciler.gharp.internal
SUPERVISOR=supervisor.gharp.internal
AGENT=agent.gharp.internal

mkdir -p "$OUT/keys" "$OUT/ca-keys"
if [ -n "$(find "$OUT" -type f -print -quit)" ]; then
	echo "REFUSED: $OUT already holds files; move them aside to rotate" >&2
	exit 1
fi
chmod 0755 "$OUT"
chmod 0700 "$OUT/keys" "$OUT/ca-keys"

genkey() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }

make_ca() { # role
	genkey "$OUT/ca-keys/$1.key"
	openssl req -x509 -new -key "$OUT/ca-keys/$1.key" -subj "/CN=gharp-$1-ca" -days "$CA_DAYS" \
		-addext "basicConstraints=critical,CA:true,pathlen:0" \
		-addext "keyUsage=critical,keyCertSign,cRLSign" \
		-addext "subjectKeyIdentifier=hash" -out "$OUT/ca-$1.crt"
}

make_leaf() { # role file name eku(serverAuth|clientAuth)
	local role=$1 file=$2 name=$3 eku=$4 work
	work=$(mktemp -d "$OUT/.work.XXXXXX")
	genkey "$OUT/keys/$file.key"
	openssl req -new -key "$OUT/keys/$file.key" -subj "/CN=$name" -out "$work/req.csr"
	printf '%s\n' "subjectAltName=DNS:$name" "extendedKeyUsage=$eku" "keyUsage=critical,digitalSignature" \
		"basicConstraints=critical,CA:false" "subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid" >"$work/ext"
	openssl x509 -req -in "$work/req.csr" -CA "$OUT/ca-$role.crt" -CAkey "$OUT/ca-keys/$role.key" \
		-CAcreateserial -CAserial "$work/serial" -days "$DAYS" -extfile "$work/ext" -out "$OUT/$file.crt" 2>/dev/null
	rm -rf "$work"
	chmod 0600 "$OUT/keys/$file.key"
	chmod 0644 "$OUT/$file.crt"
}

for role in command reconciler agent; do make_ca "$role"; chmod 0644 "$OUT/ca-$role.crt"; done

make_leaf command    broker-command    "$BROKER_COMMAND"    serverAuth
make_leaf command    manager-command   "$MANAGER_COMMAND"   clientAuth
make_leaf reconciler broker-reconciler "$BROKER_RECONCILER" serverAuth
make_leaf reconciler manager-reconciler "$MANAGER_RECONCILER" clientAuth
make_leaf agent      broker-supervisor "$SUPERVISOR"        clientAuth
make_leaf agent      agent-server      "$AGENT"             serverAuth

# --- checks ---------------------------------------------------------------
fail() { echo "CHECK FAILED: $*" >&2; exit 1; }
san() { openssl x509 -in "$OUT/$1.crt" -noout -ext subjectAltName | tr -d ' ' | grep -o 'DNS:[^,]*' | tr '\n' ' '; }

openssl verify -CAfile "$OUT/ca-command.crt"    -purpose sslserver "$OUT/broker-command.crt"     >/dev/null || fail broker-command
openssl verify -CAfile "$OUT/ca-command.crt"    -purpose sslclient "$OUT/manager-command.crt"    >/dev/null || fail manager-command
openssl verify -CAfile "$OUT/ca-reconciler.crt" -purpose sslserver "$OUT/broker-reconciler.crt"  >/dev/null || fail broker-reconciler
openssl verify -CAfile "$OUT/ca-reconciler.crt" -purpose sslclient "$OUT/manager-reconciler.crt" >/dev/null || fail manager-reconciler
openssl verify -CAfile "$OUT/ca-agent.crt"      -purpose sslclient "$OUT/broker-supervisor.crt"  >/dev/null || fail broker-supervisor
openssl verify -CAfile "$OUT/ca-agent.crt"      -purpose sslserver "$OUT/agent-server.crt"       >/dev/null || fail agent-server

# Cross-role: no leaf may verify under another role's CA.
if openssl verify -CAfile "$OUT/ca-agent.crt" "$OUT/manager-command.crt" >/dev/null 2>&1; then fail "manager-command verifies under the agent CA"; fi
if openssl verify -CAfile "$OUT/ca-command.crt" "$OUT/manager-reconciler.crt" >/dev/null 2>&1; then fail "manager-reconciler verifies under the command CA"; fi
if openssl verify -CAfile "$OUT/ca-command.crt" "$OUT/broker-supervisor.crt" >/dev/null 2>&1; then fail "supervisor verifies under the command CA"; fi

# The broker's own rule: the agent-role client certificate must not name a manager.
supervisor_names=$(san broker-supervisor)
for manager in "$MANAGER_COMMAND" "$MANAGER_RECONCILER"; do
	case " $supervisor_names" in *" DNS:$manager "*) fail "supervisor certificate names $manager" ;; esac
done

echo "OK: three roles issued under $OUT"
echo
echo "Values for the config files (identities, not secrets):"
echo "  broker.json  command.tls.peerName     = $MANAGER_COMMAND"
echo "  broker.json  reconciler.tls.peerName  = $MANAGER_RECONCILER"
echo "  broker.json  agent.tls.peerName       = $AGENT"
echo "  agent.json   tls.peerName             = $SUPERVISOR"
echo "  manager.env  GHARP_COMMAND_SERVER_NAME    = $BROKER_COMMAND"
echo "  manager.env  GHARP_RECONCILE_SERVER_NAME  = $BROKER_RECONCILER"
echo
echo "Expiry (renew by moving $OUT aside, re-running, and restarting all four services):"
for f in broker-command manager-command broker-reconciler manager-reconciler broker-supervisor agent-server; do
	printf '  %-20s %s\n' "$f" "$(openssl x509 -in "$OUT/$f.crt" -noout -enddate | cut -d= -f2)"
done
echo
echo "Move $OUT/ca-keys somewhere offline once issuing is done; the services never read it."
