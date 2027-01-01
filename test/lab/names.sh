#!/usr/bin/env bash
# A DNS server at a protected address, as Google Cloud and Oracle Cloud have it: names
# are for everyone, and the rest of the address is not. Only in a virtual machine of the
# lab: inside.sh runs it.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ "$(id -u)" == 0 ]] || { echo "run as root on a disposable Linux VM"; exit 1; }

dir="$(mktemp -d /opt/identity-guard-names.XXXXXX)"
chmod 0755 "$dir"
pids=()
cleanup() {
	[[ "$?" == 0 ]] || why
	for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
}
# why shows what a lookup depends on, for a test that failed
why() {
	set +e
	echo "--- the test failed"
	ps -o pid,stat,args -p "$(IFS=,; echo "${pids[*]}")"
	ip netns exec service ss -lun
	ip -br address
	ip -6 neighbour
	"$dir/client" -address "[$server]:18080"
	unshare -m bash -c 'mount --bind "$1" /etc/resolv.conf; cat /etc/resolv.conf; time getent -s hosts:dns ahostsv4 one.test; echo "status $?"' - "$dir/resolv.conf"
	journalctl --no-pager -o cat --since -5min | grep -E "avc:|dnsmasq" | tail -n 5
}
trap cleanup EXIT
install -m 0755 build/identity-guard "$dir/guard"
install -m 0755 build/client "$dir/client"
server=fd00:6967::2
# the second name has too many addresses for one datagram, and is asked for again over TCP
many=()
for i in $(seq 60); do many+=("--host-record=many.test,192.0.2.$i"); done
ip netns exec service dnsmasq -k --conf-file=/dev/null --pid-file= --user=root --no-resolv --no-hosts \
	--bind-interfaces --listen-address="$server" --host-record=one.test,192.0.2.7 "${many[@]}" &
pids+=($!)
python3 -u test/lab/listen.py &
pids+=($!)
for _ in $(seq 50); do "$dir/client" -address "[$server]:18080" >/dev/null 2>&1 && break; sleep .1; done

echo "nameserver $server" >"$dir/resolv.conf"
echo 'options timeout:1 attempts:1' >>"$dir/resolv.conf"
chmod 0644 "$dir/resolv.conf"
# lookup USER NAME: how many addresses a program of this user gets when it asks by itself
lookup() {
	unshare -m bash -c 'mount --bind "$1" /etc/resolv.conf; runuser -u "$2" -- getent -s hosts:dns ahostsv4 "$3"' - \
		"$dir/resolv.conf" "$1" "$2" | grep -c STREAM || true
}
# the same with systemd-resolved, which asks for everyone
resolved=0
if systemctl -q is-active systemd-resolved; then
	resolved=1
	resolvectl dns ig0 "$server"
	resolvectl domain ig0 '~test'
fi
ask() { resolvectl flush-caches; runuser -u nobody -- resolvectl query "$1" 2>/dev/null | grep -c '192\.0\.2\.' || true; }

# expect ONE MANY: the number of addresses that everybody gets for each name
expect() {
	local user got
	for user in root nobody; do
		got="$(lookup "$user" one.test) $(lookup "$user" many.test)"
		[[ "$got" == "$1 $2" ]] || { echo "$user gets $got, want $1 $2"; return 1; }
	done
	[[ "$resolved" == 1 ]] || return 0
	got="$(ask one.test) $(ask many.test)"
	[[ "$got" == "$1 $2" ]] || { echo "systemd-resolved gets $got, want $1 $2"; return 1; }
}
start() {
	: >"$dir/$1.log" # or the log of the one before says that it is in force
	"$dir/guard" service start --config "$dir/$1.yaml" >"$dir/$1.log" 2>&1 &
	guard=$!
	pids+=("$guard")
	for _ in $(seq 100); do grep -q 'msg=enforcing ' "$dir/$1.log" && return; sleep .1; done
	cat "$dir/$1.log"
	return 1
}
stop() { kill "$guard"; wait "$guard"; }

cat >"$dir/closed.yaml" <<YAML
destinations:
  metadata: [{proto: tcp, address: "$server", ports: [18080]}]
YAML
cat >"$dir/open.yaml" <<YAML
destinations:
  metadata: [{proto: tcp, address: "$server", ports: [18080]}]
  names:
    - {proto: udp, address: "$server", ports: [53, 123]}
    - {proto: tcp, address: "$server", ports: [53]}
policies:
  - {process: any, user: any, destination: names, action: allow}
YAML

for _ in $(seq 50); do [[ "$(lookup root one.test)" == 1 ]] && break; sleep .1; done
expect 1 60
start closed
expect 0 0
grep -qE 'target=\[fd00:6967::2\]:53 protocol=udp reason="no policy"' "$dir/closed.log"
stop
start open
expect 1 60
for user in root nobody; do
	code=0
	runuser -u "$user" -- "$dir/client" -address "[$server]:18080" 2>/dev/null || code=$?
	[[ "$code" == 3 ]]
done
stop
"$dir/guard" policy show | tee "$dir/shown"
grep -qE '^fd00:6967::2 +udp +53 +any +any +allow$' "$dir/shown"
"$dir/guard" policy remove
[[ "$resolved" == 0 ]] || resolvectl revert ig0
echo "Names test passed (systemd-resolved tested=$resolved)"
