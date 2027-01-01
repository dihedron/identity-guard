#!/usr/bin/env bash
# shellcheck disable=SC2016 # the scripts in single quotes run on the guest
# Section 3 of .specs/acceptance.md, but for images, on a guest that guest.sh made.
#
#   check.sh GUEST
# shellcheck source=test/lab/openstack/lib.sh
. "$(dirname "$0")/lib.sh"
guest=$1
clients=/opt/metadata-clients
service=169.254.169.254:80
run() { on "$guest" "$@" </dev/null; }
say() { echo "$(date +%T) $guest: $*"; }

# code USER PROGRAM ADDRESS [PROTO]: the exit status of the client: 0 connected, 3 refused
code() {
	local code=0
	run runuser -u "$1" -- "$2" -address "$3" -proto "${4:-tcp}" >/dev/null 2>&1 || code=$?
	echo "$code"
}
# want CODE USER PROGRAM ADDRESS [PROTO]
want() {
	local want=$1 got
	shift
	got=$(code "$@")
	[[ "$got" == "$want" ]] || { say "got $got, want $want: $*"; return 1; }
}
# logged PATTERN: a line of the service since it started the last time has it
journal() { run sh -c 'journalctl -u identity-guard -o cat --no-pager _SYSTEMD_INVOCATION_ID="$(systemctl show identity-guard -p InvocationID --value)"'; }
logged() {
	local end=$((SECONDS + 15))
	until journal | grep -E "$1" >/dev/null; do
		((SECONDS < end)) || { say "not in the log: $1"; run journalctl -u identity-guard --no-pager -n 20; return 1; }
		sleep 1
	done
}
# attest: SPIRE Agent forgets who it is, the server as well, and it proves itself again
# with a new token. Ends with 1 if it has no identity after a minute and a half.
attest() {
	local id
	run systemctl stop spire-agent
	run sh -c 'rm -rf /var/lib/spire/agent/*'
	id=$(lxc exec "$spire" -- /opt/spire/bin/spire-server agent list -socketPath /var/lib/spire/server/api.sock </dev/null | sed -n "s/^SPIFFE ID *: *\(.*$server_id.*\)/\1/p")
	[[ -z "$id" ]] || lxc exec "$spire" -- /opt/spire/bin/spire-server agent evict -socketPath /var/lib/spire/server/api.sock -spiffeID "$id" </dev/null >/dev/null
	run systemctl reset-failed spire-agent || true
	run systemctl start --no-block spire-agent
	until_ok 90 run /opt/spire/bin/spire-agent healthcheck -socketPath /run/spire/agent/public/api.sock
}
plugin() { run sed -i "s|plugin_cmd = .*|plugin_cmd = \"$1\"|" /etc/spire/agent.conf; }

server_id=$(cloud 'openstack server show "identity-guard-$1" -f value -c id' "$guest" | tail -n 1)
link=$(run sh -c "ip -4 route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1")
six="[fe80::a9fe:a9fe%$link]:80"
on "$guest" sh -c 'cat >/usr/local/bin/unlisted; chmod 755 /usr/local/bin/unlisted' <"$repo/build/client"
u=/usr/local/bin/unlisted

run sh -c 'if command -v dpkg >/dev/null; then apt-get remove -y -qq identity-guard; else rpm -e identity-guard; fi' >/dev/null 2>&1 || true # of a check before
plugin /usr/bin/openstack-agent-plugin
say "without identity-guard everybody gets through"
want 0 root $u $service
want 0 nobody $u $service
v6=$(code root $u "$six")
say "over IPv6: $([[ "$v6" == 0 ]] && echo "the service answers" || echo "no answer (status $v6)")"
[[ "$(code root $u 169.254.169.254:53 udp)" != 3 ]]

say "observe"
"$here/guard.sh" "$guest" metadata observe >"$state/logs/$guest-observe.log" 2>&1 || { tail -n 20 "$state/logs/$guest-observe.log"; exit 1; }
attest
logged 'msg="would be refused" user=spire .*program=/usr/bin/openstack-agent-plugin|msg="would be refused" user=spire .*program=openstack-agent-plugin'
want 0 root $u $service
if journal | grep 'msg=refused'; then say "refused in the mode observe"; exit 1; fi
say "1 passed: the log names the plugin, and nothing is refused"

"$here/guard.sh" "$guest" metadata enforce >"$state/logs/$guest-enforce.log" 2>&1 || { tail -n 20 "$state/logs/$guest-enforce.log"; exit 1; }
if (attest 2>/dev/null); then say "a plugin without a policy got an identity"; exit 1; fi
plugin $clients/openstack-plugin
attest
attest
say "2 passed: SPIRE Agent has its identity through the plugin with the policy, twice, and not through another copy"

# refused: everybody else, at all ways to the service
refused() {
	local where
	for where in "$service" "$six"; do
		want 3 root $u "$where"
		want 3 nobody $u "$where"
		want 3 spire $u "$where"
		want 3 root $clients/probe "$where"
		want 3 nobody $clients/probe "$where"
	done
	want 0 spire $clients/probe $service
	want "$v6" spire $clients/probe "$six"
	want 3 root $u 169.254.169.254:53 udp
	want 3 spire $clients/probe 169.254.169.254:53 datagram
}
refused
for who in root spire; do logged "msg=refused user=$who uid=[0-9]+ program=($u|unlisted) .*target=169.254.169.254:80 protocol=tcp reason=\"no policy\""; done
logged "msg=refused user=root uid=0 program=($clients/)?probe "
logged "msg=refused user=nobody .*program=($clients/)?probe "
logged 'target=\[fe80::a9fe:a9fe\]:80 protocol=tcp reason="no policy"'
logged 'target=169.254.169.254:53 protocol=udp'
say "3 and 4 passed: everybody else is refused, over IPv4 and IPv6, and is in the log"

for how in soft hard; do
	before=$(run cat /proc/sys/kernel/random/boot_id)
	cloud 'openstack server reboot "--$2" --wait "identity-guard-$1" >/dev/null' "$guest" "$how"
	again() { local now && now=$(run cat /proc/sys/kernel/random/boot_id) && [[ "$now" != "$before" ]]; }
	until_ok 300 again
	run cloud-init status --wait >/dev/null || true
	run sh -c 'cloud-init status | grep -q "status: done"' || { run cloud-init status --long; exit 1; }
	run systemctl -q is-active identity-guard || { say "not active after a $how restart"; exit 1; }
	if run journalctl -b -u identity-guard --no-pager -o cat | grep -E 'refused.*(python|cloud-init)'; then say "cloud-init asked"; exit 1; fi
	until_ok 90 run /opt/spire/bin/spire-agent healthcheck -socketPath /run/spire/agent/public/api.sock
	refused
done
say "6 passed: after a soft and a hard restart"

say "other traffic"
run getent hosts github.com >/dev/null
run sh -c 'curl -sS -o /dev/null -m 20 https://github.com'
run sh -c 'if command -v apt-get >/dev/null; then apt-get update -qq; else dnf makecache -q; fi' >/dev/null 2>&1
synchronized() { [[ "$(run timedatectl show -p NTPSynchronized --value)" == yes ]]; }
until_ok 120 synchronized
say "8 passed: names, HTTPS, the repositories and time"

want 0 nobody $u 1.1.1.1:443
"$here/guard.sh" "$guest" names enforce >"$state/logs/$guest-names.log" 2>&1 || { tail -n 20 "$state/logs/$guest-names.log"; exit 1; }
# a question for the address of example.org, and whether its number comes back
ask='import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5)
s.sendto(b"\x13\x37\x01\0\0\x01\0\0\0\0\0\0\x07example\x03org\0\0\x01\0\x01", ("1.1.1.1", 53))
assert s.recvfrom(512)[0][:2] == b"\x13\x37"'
python=$(run sh -c 'command -v python3 || echo /usr/libexec/platform-python')
for who in root nobody; do
	run runuser -u "$who" -- "$python" -c "$ask"
	want 3 "$who" $u 1.1.1.1:443
	want 3 "$who" $u 1.1.1.1:853
done
refused
say "9 passed: names are open to everyone at an address that is closed otherwise"
"$here/guard.sh" "$guest" metadata enforce >"$state/logs/$guest-enforce2.log" 2>&1

run sh -c 'cat >/root/watch.sh; chmod 755 /root/watch.sh' </dev/null
on "$guest" sh -c 'cat >/root/watch.sh' <<'SH'
# until /root/stop is there: how often the client got something else than a refusal
n=0 other=0
while [ ! -e /root/stop ]; do
	n=$((n + 1))
	/usr/local/bin/unlisted -address 169.254.169.254:80 >/dev/null 2>&1
	[ $? = 3 ] || other=$((other + 1))
done
echo "$n $other"
SH
run sh -c 'rm -f /root/stop; nohup sh /root/watch.sh >/root/watch.log 2>&1 &'
run sh -c 'if command -v dpkg >/dev/null; then dpkg -i "$(ls /var/cache/identity-guard/*.deb)"; else rpm -U --force "$(ls /var/cache/identity-guard/*.rpm)"; fi' >/dev/null 2>&1
sleep 2
run touch /root/stop
sleep 1
read -r asked other <<<"$(run cat /root/watch.log)"
[[ "$asked" -gt 50 && "$other" == 0 ]] || { say "during the upgrade $other of $asked got through"; exit 1; }
refused
run sh -c 'if command -v dpkg >/dev/null; then apt-get remove -y -qq identity-guard; else rpm -e identity-guard; fi' >/dev/null 2>&1
want 0 root $u $service
want 0 nobody $u $service
[[ -z "$(run sh -c 'ls -A /sys/fs/bpf/identity-guard 2>/dev/null')" ]]
say "7 passed: an upgrade during $asked requests, and a removal that leaves nothing"
"$here/guard.sh" "$guest" metadata enforce >"$state/logs/$guest-enforce3.log" 2>&1
refused
say "all passed"
