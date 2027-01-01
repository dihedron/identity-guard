#!/usr/bin/env bash
# shellcheck disable=SC2016 # the scripts in single quotes run on the guest
# Prepares a guest for the night: measures what other traffic costs without and with the
# policies, installs them, and starts the programs that ask all the time.
#
#   night-setup.sh GUEST
# shellcheck source=test/lab/openstack/lib.sh
. "$(dirname "$0")/lib.sh"
guest=$1
run() { on "$guest" "$@" </dev/null; }
# configuration NAME FILE: installs the guard with it, and keeps what came out as FILE
configuration() {
	"$here/guard.sh" "$guest" "$1" enforce >"$state/logs/$guest-night-$1.log" 2>&1 || { tail -n 20 "$state/logs/$guest-night-$1.log"; exit 1; }
	run cp /etc/identity-guard/config.yaml "/root/$2"
}

run sh -c 'cd /etc/systemd/system && for unit in night-*.service; do systemctl disable --now "$unit" 2>/dev/null; done; if command -v dpkg >/dev/null; then apt-get remove -y -qq identity-guard; else rpm -e identity-guard; fi >/dev/null 2>&1; rm -rf /var/log/night; install -d -m 0755 /var/log/night /var/log/journal' || true
on "$guest" sh -c 'cat >/usr/local/bin/unlisted; chmod 755 /usr/local/bin/unlisted' <"$repo/build/client"
on "$guest" sh -c 'cat >/usr/local/bin/listen.py' <"$here/../listen.py"
on "$guest" sh -c 'cat >/usr/local/bin/night-cost; chmod 755 /usr/local/bin/night-cost' <"$here/night-cost.sh"
on "$guest" sh -c 'cat >/usr/local/bin/night-memory; chmod 755 /usr/local/bin/night-memory' <"$here/night-memory.sh"
run /usr/local/bin/night-cost without-before
configuration night-more more.yaml
configuration night good.yaml
run /usr/local/bin/night-cost with-before

# The address of IPv6 that is protected, and another from which its clients come: the
# answer over UDP would be refused if it went to a protected address.
on "$guest" sh -c 'cat >/usr/local/bin/night-address; chmod 755 /usr/local/bin/night-address' <<'SH'
#!/bin/sh
set -e
for n in 1 2; do ip -6 address replace fd00:6967:79::$n/128 dev lo nodad; done
ip -6 route replace local fd00:6967:79::2 dev lo table local src fd00:6967:79::1
# the route of the kernel would be asked first
ip -6 route del local fd00:6967:79::2 dev lo table local metric 0 || true
SH
# unit NAME COMMAND [USER]: one that begins as soon as the policies have to be in force
unit() {
	on "$guest" sh -c 'cat >"/etc/systemd/system/$1.service"' - "$1" <<UNIT
[Unit]
DefaultDependencies=no
After=network-pre.target local-fs.target systemd-journald.socket
StartLimitIntervalSec=0
[Service]
User=${3:-root}
${4:+ExecStartPre=$4
}ExecStart=$2
StandardOutput=append:/var/log/night/$1.log
Restart=always
RestartSec=1s
[Install]
WantedBy=multi-user.target
UNIT
}
python=$(run sh -c 'command -v python3 || echo /usr/libexec/platform-python')
metadata="tcp,169.254.169.254:80" probe=/opt/metadata-clients/probe unlisted=/usr/local/bin/unlisted
echoes="tcp,127.0.0.2:18080 udp,127.0.0.2:18080 tcp,[fd00:6967:79::2]:18080 udp,[fd00:6967:79::2]:18080"
# the scope is the loopback link, which is there before any other
closed="$metadata tcp,[fe80::a9fe:a9fe%%lo]:80 udp,169.254.169.254:53 datagram,169.254.169.254:80 $echoes datagram,127.0.0.2:18080 datagram,[fd00:6967:79::2]:18080"
unit night-listen "$python -u /usr/local/bin/listen.py here fd00:6967:79::2" root /usr/local/bin/night-address
unit night-memory /usr/local/bin/night-memory
unit night-allowed "$probe -watch allowed $metadata $echoes" spire
unit night-open "$unlisted -watch allowed tcp,127.0.0.3:18080 udp,127.0.0.3:18080" nobody
unit night-denied-root "$unlisted -watch denied $closed"
unit night-denied-nobody "$unlisted -watch denied $closed" nobody
unit night-denied-spire "$unlisted -watch denied $closed" spire
unit night-denied-probe "$probe -watch denied $closed"
run sh -ec 'systemctl daemon-reload; systemctl restart systemd-journald
	for unit in /etc/systemd/system/night-*.service; do systemctl enable --quiet --now "$(basename "$unit")"; done; sync'
