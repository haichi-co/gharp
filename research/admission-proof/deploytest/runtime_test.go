package deploytest

import (
	"slices"
	"strings"
	"testing"
)

const mountUnit = `runtime/srv-gharp\x2dpilot.mount`

// lines returns the lines that mean something: trimmed, no blanks or comments.
func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

func TestMountUnitNameMatchesWhere(t *testing.T) {
	var where string
	for _, l := range lines(read(t, mountUnit)) {
		if v, ok := strings.CutPrefix(l, "Where="); ok {
			where = v
		}
	}
	// systemd-escape --path, for the characters a path here can have.
	escaped := strings.ReplaceAll(strings.ReplaceAll(strings.Trim(where, "/"), "-", `\x2d`), "/", "-")
	if want := "runtime/" + escaped + ".mount"; where == "" || want != mountUnit {
		t.Fatalf("Where=%q needs the unit name %q", where, want)
	}
}

// The user unit read from the host on 2026-12-24 (#85).
const hostUserUnit = `[Unit]
Description=Gharp prerequisite-only rootless Docker smoke runtime
ConditionPathIsMountPoint=/srv/gharp-pilot
[Service]
Type=notify
NotifyAccess=all
Environment=HOME=/srv/gharp-pilot/home
Environment=XDG_RUNTIME_DIR=/run/user/995
Environment=TMPDIR=/srv/gharp-pilot/tmp
Environment=PATH=/opt/gharp-pilot/29.10.1/bin:/usr/sbin:/usr/bin:/sbin:/bin
Environment=DOCKERD_ROOTLESS_ROOTLESSKIT_NET=slirp4netns
Environment=DOCKERD_ROOTLESS_ROOTLESSKIT_DISABLE_HOST_LOOPBACK=true
Environment=DOCKERD_ROOTLESS_ROOTLESSKIT_DETACH_NETNS=false
ExecStartPre=/usr/bin/mountpoint -q /srv/gharp-pilot
ExecStart=/opt/gharp-pilot/29.10.1/bin/dockerd-rootless.sh --host=unix:///run/user/995/docker.sock --data-root=/srv/gharp-pilot/data --exec-root=/run/user/995/gharp-exec --pidfile=/run/user/995/gharp-docker.pid --storage-driver=overlay2 --exec-opt=native.cgroupdriver=systemd --bridge=none --iptables=false --ip6tables=false --userland-proxy=false --log-driver=json-file --log-opt=max-size=10m --log-opt=max-file=3 --config-file=/srv/gharp-pilot/home/.config/docker/daemon.json
UMask=0077
Delegate=yes
Restart=no
TimeoutStartSec=90
TimeoutStopSec=45
KillMode=mixed
StandardOutput=append:/srv/gharp-pilot/logs/daemon.log
StandardError=append:/srv/gharp-pilot/logs/daemon.log
`

func TestUserUnitIsTheHostUnitWithTheDecidedChanges(t *testing.T) {
	want := strings.NewReplacer(
		"Description=Gharp prerequisite-only rootless Docker smoke runtime", "Description=gharp rootless job runtime",
		" --iptables=false", "",
		"Restart=no", "Restart=on-failure\nRestartSec=10s",
		// Found on the host (#85): no br_netfilter in the rootless namespace.
		"Environment=DOCKERD_ROOTLESS_ROOTLESSKIT_DETACH_NETNS=false", "Environment=DOCKERD_ROOTLESS_ROOTLESSKIT_DETACH_NETNS=false\nEnvironment=DOCKER_IGNORE_BR_NETFILTER_ERROR=1",
	).Replace(hostUserUnit) + "[Install]\nWantedBy=default.target\n"
	w, got := lines(want), lines(read(t, "runtime/gharp-pilot-docker.service"))
	slices.Sort(w)
	slices.Sort(got)
	if !slices.Equal(w, got) {
		t.Fatalf("user unit lines differ:\ngot  %q\nwant %q", got, w)
	}
}

func TestUserManagerRequiresEgressAndStorage(t *testing.T) {
	const units = `gharp-egress.service srv-gharp\x2dpilot.mount`
	got := lines(read(t, "runtime/user-995.conf"))
	if want := []string{"[Unit]", "Requires=" + units, "After=" + units}; !slices.Equal(got, want) {
		t.Fatalf("drop-in = %q, want %q", got, want)
	}
	if !slices.Contains(lines(read(t, "runtime/gharp-egress.service")), "Before=user@995.service") {
		t.Error("gharp-egress.service must load before the user manager")
	}
	if !slices.Contains(lines(read(t, "systemd/gharp-agent.service")), "After=user@995.service") {
		t.Error("gharp-agent.service must order after user@995.service")
	}
}

// The whole policy is pinned: order decides what the rules mean.
func TestEgressRules(t *testing.T) {
	want := []string{
		"table inet gharp_egress",
		"delete table inet gharp_egress",
		"table inet gharp_egress {",
		"chain output {",
		"type filter hook output priority 0; policy accept;",
		"meta skuid 995 jump uid995",
		"}",
		"chain uid995 {",
		"ct state established,related accept",
		"ip daddr 127.0.0.53 udp dport 53 accept",
		"ip daddr 127.0.0.53 tcp dport 53 accept",
		"fib daddr type local drop",
		"ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 } drop",
		"ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } drop",
		"tcp dport { 80, 443 } accept",
		"drop",
		"}",
		"}",
	}
	if got := lines(read(t, "runtime/gharp-egress.nft")); !slices.Equal(got, want) {
		t.Fatalf("egress rules differ:\ngot  %q\nwant %q", got, want)
	}
}
