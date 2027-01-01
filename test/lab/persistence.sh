#!/usr/bin/env bash
# The policies stay in force without the process, and change without a gap: two
# programs ask all the time, one that is allowed and one that is not, and neither may
# ever get another answer. Only in a virtual machine of the lab: inside.sh runs it.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ "$(id -u)" == 0 ]] || { echo "run as root on a disposable Linux VM"; exit 1; }

dir="$(mktemp -d /opt/identity-guard-persistence.XXXXXX)"
chmod 0755 "$dir"
pids=()
cleanup() { for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done; }
trap cleanup EXIT
install -m 0755 build/identity-guard "$dir/guard"
install -m 0755 build/client "$dir/a"
for name in b unlisted; do install -m 0755 "$dir/a" "$dir/$name"; done
for name in a b; do build/identity-guard process seal "$dir/$name"; done
sum="$(sha256sum "$dir/a" | cut -d' ' -f1)"
# config FILE SUM PORTS: the sum is that of b
config() {
	cat >"$dir/$1.yaml" <<-YAML
		destinations: {echo: [{proto: tcp, address: 127.0.0.2, ports: $3, local: true}]}
		users: {root: {name: root}}
		processes:
		  a: {path: $dir/a, sha256: $sum}
		  b: {path: $dir/b, sha256: $2}
		policies:
		  - {process: a, user: root, destination: echo, action: allow}
		  - {process: b, user: root, destination: echo, action: allow}
	YAML
}
config good "$sum" "[18080]"
config other "$sum" any
config wrong "$(printf '%064d' 0)" "[18080]"
echo "destinations: [" >"$dir/broken.yaml"
state=/var/lib/identity-guard/config.yaml

python3 -u test/lab/listen.py &
pids+=($!)
for _ in $(seq 50); do "$dir/a" >/dev/null 2>&1 && break; sleep .1; done

# start FILE: the guard, until its policies are in force
start() {
	: >"$dir/log"
	"$dir/guard" service start --config "$dir/$1.yaml" >"$dir/log" 2>&1 &
	guard=$!
	for _ in $(seq 200); do
		grep -q 'msg=enforcing ' "$dir/log" && return
		kill -0 "$guard" 2>/dev/null || break
		sleep .02
	done
	cat "$dir/log"
	return 1
}
# finish SIGNAL
finish() { kill "-$1" "$guard"; wait "$guard" 2>/dev/null || true; }
status() { local code=0; "$@" >/dev/null 2>&1 || code=$?; echo "$code"; }
sets() { find /sys/fs/bpf/identity-guard -mindepth 1 -maxdepth 1 | wc -l; }
closed() { [[ "$(status "$dir/unlisted")" == 3 ]] || { echo "the address is open"; return 1; }; }

[[ "$("$dir/guard" policy show 2>&1 || true)" == *"no policies are in force"* ]]
start good
"$dir/a" -hammer allowed >"$dir/allowed" 2>&1 &
allowed=$!
"$dir/unlisted" -hammer denied >"$dir/denied" 2>&1 &
denied=$!
pids+=("$allowed" "$denied")
for i in $(seq 50); do
	finish TERM
	start "$([[ $((i % 2)) -eq 0 ]] && echo good || echo other)"
	# what only the new policies allow works as soon as they are in force
	[[ $((i % 2)) -eq 0 ]] || "$dir/a" -address 127.0.0.2:18079 >/dev/null
done
echo "RESTARTS 50, with a change each"
for _ in $(seq 50); do finish KILL; start good; done
echo "KILLS 50"
# during a change
finish TERM
for i in $(seq 40); do
	"$dir/guard" service start --config "$dir/good.yaml" >/dev/null 2>&1 &
	guard=$!
	sleep ".0$((i * 2 + 10))"
	finish KILL
	[[ "$(sets)" -ge 1 ]]
done
start good
[[ "$(sets)" == 1 ]]
echo "KILLS 40, at any moment of the start"
kill "$allowed" "$denied"
wait "$allowed" || { cat "$dir/allowed"; exit 1; }
wait "$denied" || { cat "$dir/denied"; exit 1; }
echo "HAMMER $(cat "$dir/allowed") times allowed, $(cat "$dir/denied") times refused, and nothing else"

# what the kernel has, in the words of the configuration
"$dir/guard" policy show --config "$dir/good.yaml" | tee "$dir/show"
grep -qE "^127.0.0.2 +tcp +18080 +root +$dir/a +allow$" "$dir/show"
grep -q 'Mode: enforce, io_uring: compatible, refusals: ' "$dir/show"
if grep -q 'has changed' "$dir/show"; then exit 1; fi
grep -q 'has changed since' <<<"$("$dir/guard" policy show --config "$dir/other.yaml")"
if "$dir/guard" policy remove 2>"$dir/log2"; then exit 1; fi
grep -q 'stop it first' "$dir/log2"

# a change that is wrong leaves everything as it was
finish TERM
for file in wrong broken; do
	if start "$file" >/dev/null; then echo "$file was accepted"; exit 1; fi
	grep -q 'the policies of before stay in force' "$dir/log"
	closed
	"$dir/b" >/dev/null
done
# the kernel went on counting
start good
grep -qE 'msg="refusals of the policies before" count=[1-9]' "$dir/log"
finish TERM

# nothing is in force, as at boot: what is right counts
"$dir/guard" policy remove
"$dir/unlisted" >/dev/null
cp "$state" "$dir/kept"
cmp "$dir/good.yaml" "$dir/kept"
start wrong
grep -q 'level=ERROR.*sha256 mismatch' "$dir/log"
closed
"$dir/a" >/dev/null
[[ "$(status "$dir/b")" == 3 ]]
cmp "$dir/kept" "$state" # not the last good one
finish TERM
"$dir/guard" policy remove
start broken
grep -q 'the last good one is used' "$dir/log"
closed
"$dir/b" >/dev/null
finish TERM

# a program goes while nobody holds it: no other file gets its policy
inode="$(stat -c %i "$dir/b")"
rm "$dir/b"
again=no
for i in $(seq 300); do
	install -m 0755 "$dir/unlisted" "$dir/new$i"
	if [[ "$(stat -c %i "$dir/new$i")" == "$inode" ]]; then
		again=yes
		[[ "$(status "$dir/new$i")" == 3 ]] || { echo "another file has its policy"; exit 1; }
		break
	fi
done
echo "REPLACED: the inode was used again: $again"
install -m 0755 "$dir/a" "$dir/b"
[[ "$(status "$dir/b")" == 3 ]]
"$dir/a" >/dev/null

# an address of this machine has to be meant
sed 's/, local: true//' "$dir/good.yaml" >"$dir/local.yaml"
if "$dir/guard" config check --config "$dir/local.yaml" 2>"$dir/log2"; then exit 1; fi
grep -q 'add local: true' "$dir/log2"

"$dir/guard" policy remove
"$dir/unlisted" >/dev/null
echo "Persistence test passed"
