#!/usr/bin/env bash
# What the log says of refusals, and the mode that only observes. Only in a virtual
# machine of the lab: inside.sh runs it.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ "$(id -u)" == 0 ]] || { echo "run as root on a disposable Linux VM"; exit 1; }

dir="$(mktemp -d /opt/identity-guard-visibility.XXXXXX)"
chmod 0755 "$dir"
pids=()
cleanup() { for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done; }
trap cleanup EXIT
install -m 0755 build/identity-guard "$dir/guard"
install -m 0755 build/client "$dir/a"
install -m 0755 "$dir/a" "$dir/unlisted"
build/identity-guard process seal "$dir/a"
sum="$(sha256sum "$dir/a" | cut -d' ' -f1)"
for mode in enforce observe; do
	cat >"$dir/$mode.yaml" <<-YAML
		mode: $mode
		destinations:
		  echo:
		    - {proto: tcp, address: 127.0.0.2, ports: [18080], local: true}
		    - {proto: tcp, address: "fd00:6967::2", ports: [18080]}
		  other: [{proto: tcp, address: 127.0.0.3, ports: [18080], local: true}]
		users: {root: {name: root}, nobody: {name: nobody}}
		processes: {a: {path: $dir/a, sha256: $sum}}
		policies:
		  - {process: a, user: root, destination: echo, action: allow}
		  - {process: a, user: any, destination: other, action: allow}
		  - {process: a, user: nobody, destination: other, action: deny}
	YAML
done
python3 -u test/lab/listen.py &
pids+=($!)
for _ in $(seq 50); do "$dir/a" >/dev/null 2>&1 && break; sleep .1; done

# start MODE WORDS: the guard, until its log has the words
start() {
	: >"$dir/$1.log" # or the log of the one before says that it is in force
	"$dir/guard" service start --config "$dir/$1.yaml" >"$dir/$1.log" 2>&1 &
	guard=$!
	pids+=("$guard")
	for _ in $(seq 100); do grep -q "$2" "$dir/$1.log" && return; sleep .1; done
	cat "$dir/$1.log"
	return 1
}
stop() { kill "$guard"; wait "$guard"; }

# logged FILE PATTERN: a line of the log has it, at most two seconds from now
logged() {
	for _ in $(seq 20); do grep -qE "$2" "$dir/$1.log" && { echo "LOGGED $2"; return; }; sleep .1; done
	echo "not in the log: $2"
	cat "$dir/$1.log"
	return 1
}

# connect WANT COMMAND...: WANT is the exit status of the client, 3 if refused
connect() {
	local want=$1 status=0
	shift
	"$@" >/dev/null 2>&1 || status=$?
	[[ "$status" == "$want" ]] || { echo "exit status $status, want $want: $*"; return 1; }
}
udp='import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).connect(("127.0.0.2", 18080))'
udp6='import socket; socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).sendto(b"x", ("fd00:6967::2", 18080))'
icmp='import socket; socket.socket(socket.AF_INET, socket.SOCK_RAW, 1).sendto(bytes([8, 0, 247, 255, 0, 0, 0, 0]), ("127.0.0.2", 0))'
python="$(readlink -f "$(command -v python3)")"

# all: each way to be refused, which ends with the status $1 ($2 for python)
all() {
	connect 0 "$dir/a"
	connect "$1" runuser -u nobody -- "$dir/a"
	connect "$1" "$dir/unlisted"
	connect 0 "$dir/a" -address 127.0.0.3:18080
	connect "$1" runuser -u nobody -- "$dir/a" -address 127.0.0.3:18080
	connect "$1" "$dir/a" -address 127.0.0.2:18079
	connect "$1" setpriv --ruid "$(id -u nobody)" --euid 0 "$dir/a"
	connect "$1" "$dir/unlisted" -address '[fd00:6967::2]:18080'
	connect "$1" "$dir/a" -address '[fd00:6967::2]:18079'
	connect "$2" python3 -c "$udp"
	connect "$2" python3 -c "$udp6"
	connect "$2" python3 -c "$icmp"
}
# reported FILE MESSAGE: all of them are in the log
reported() {
	logged "$1" "msg=$2 user=nobody uid=[0-9]+ program=$dir/a|msg=$2 user=nobody uid=[0-9]+ program=a pid"
	logged "$1" "msg=$2 user=root uid=0 program=(\"?$dir/)?unlisted .*target=127.0.0.2:18080 protocol=tcp reason=\"no policy\""
	logged "$1" "msg=$2 .*target=127.0.0.2:18079 protocol=tcp reason=port"
	logged "$1" "msg=$2 user=nobody .*target=127.0.0.3:18080 protocol=tcp reason=denied"
	logged "$1" "msg=$2 .*target=\[fd00:6967::2\]:18080 protocol=tcp reason=\"no policy\""
	logged "$1" "msg=$2 .*target=\[fd00:6967::2\]:18079 protocol=tcp reason=port"
	logged "$1" "msg=$2 .*target=\[fd00:6967::2\]:18080 protocol=udp reason=\"no policy\""
	logged "$1" "msg=$2 user=nobody uid=[0-9]+ euid=0 .*reason=\"real and effective user differ\""
	logged "$1" "msg=$2 .*program=($python|$(basename "$python")) .*target=127.0.0.2:18080 protocol=udp reason=\"no policy\""
	logged "$1" "msg=$2 user=root .*target=127.0.0.2:0 protocol=1 reason=protocol"
}

start enforce 'msg=enforcing '
all 3 1
reported enforce refused
stop
logged enforce 'msg=refusals count=[1-9][0-9]* not_reported=0'

start observe 'level=WARN msg="observing: nothing is refused"'
all 0 0
"$dir/a" -handoff "$dir/unlisted" -via rights
reported observe '"would be refused"'
stop
if grep 'msg=refused' "$dir/observe.log"; then exit 1; fi

# a program that lives long enough has its whole path in the log
start enforce 'msg=enforcing '
python3 -c 'import socket, time
socket.socket().connect_ex(("127.0.0.2", 18080)); time.sleep(2)' &
logged enforce "program=$python .*reason=\"no policy\""
wait $!
before="$(grep -c msg=refused "$dir/enforce.log")"
count="$(python3 test/lab/flood.py)"
connect 3 "$dir/unlisted" # another program is not hidden behind it
logged enforce 'program=[^ ]*unlisted'
stop
lines="$(($(grep -c msg=refused "$dir/enforce.log") - before))"
echo "FLOOD $count refusals, $lines lines"
[[ "$count" -gt 10000 && "$lines" -le 30 ]]
logged enforce "since_start=$((count + 2))\$"
"$dir/guard" policy remove
echo "Visibility test passed"
