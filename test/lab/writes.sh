#!/usr/bin/env bash
# Nobody can write to a program that has policies: with the service, without it, and
# during a change. Only in a virtual machine of the lab: inside.sh runs it.
#
# It runs in /opt, and then once more on XFS, if /opt is not on it.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ "$(id -u)" == 0 ]] || { echo "run as root on a disposable Linux VM"; exit 1; }

parent="${TEST_PARENT:-/opt}"
dir="$(mktemp -d "$parent/identity-guard-writes.XXXXXX")"
chmod 0755 "$dir"
pids=()
cleanup() { for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done; }
trap cleanup EXIT
install -m 0755 build/identity-guard "$dir/guard"
install -m 0755 build/client "$dir/a"
for name in b unlisted; do install -m 0755 "$dir/a" "$dir/$name"; done
sum="$(sha256sum "$dir/a" | cut -d' ' -f1)"
# config FILE MODE SUM: the sum is that of b
config() {
	cat >"$dir/$1.yaml" <<-YAML
		mode: $2
		destinations: {echo: [{proto: tcp, address: 127.0.0.2, ports: [18080], local: true}]}
		users: {root: {name: root}}
		processes:
		  a: {path: $dir/a, sha256: $sum}
		  b: {path: $dir/b, sha256: $3}
		policies:
		  - {process: a, user: root, destination: echo, action: allow}
		  - {process: b, user: root, destination: echo, action: allow}
	YAML
}
config good enforce "$sum"
config observe observe "$sum"
config wrong enforce "$(printf '%064d' 0)"
python3 -u test/lab/listen.py &
pids+=($!)
for _ in $(seq 50); do "$dir/a" >/dev/null 2>&1 && break; sleep .1; done

# start FILE: the guard, until its policies are in force
start() {
	: >"$dir/log"
	"$dir/guard" service start --config "$dir/$1.yaml" >"$dir/log" 2>&1 &
	guard=$!
	for _ in $(seq 200); do
		grep -qE 'msg=enforcing |msg="observing: ' "$dir/log" && return
		kill -0 "$guard" 2>/dev/null || break
		sleep .02
	done
	cat "$dir/log"
	return 1
}
finish() { kill "-$1" "$guard"; wait "$guard" 2>/dev/null || true; }
status() { local code=0; "$@" >/dev/null 2>&1 || code=$?; echo "$code"; }
logged() {
	for _ in $(seq 30); do grep -qE "$1" "$dir/log" && { echo "LOGGED $1"; return; }; sleep .1; done
	echo "not in the log: $1"; cat "$dir/log"; return 1
}
# writes FILE WANT: what each way to write gives, and the file is the same if none works
writes() {
	local got
	got="$(python3 test/lab/write.py "$1" | cut -d' ' -f2 | sort -u)"
	[[ "$got" == "$2" ]] || { python3 test/lab/write.py "$1"; echo "$1: got $got, want $2"; return 1; }
	[[ "$2" == written || "$(sha256sum "$1" | cut -d' ' -f1)" == "$sum" ]] || { echo "$1 has changed"; return 1; }
}
# restore FILE: writes the program into the same file again
restore() { cat "$dir/unlisted" >"$1"; }

python3 test/lab/write.py cost "$dir/a" >"$dir/cost-before"
writes "$dir/a" written # nobody keeps it yet
restore "$dir/a"
start good
writes "$dir/a" EPERM
writes "$dir/b" EPERM
logged "msg=refused user=root uid=0 program=[^ ]*python3?[^ ]* .*target=$dir/a reason=write count="
runuser -u nobody -- python3 - "$dir/a" <test/lab/write.py | grep -v 'EACCES$' && { echo "nobody has another error" >&2; exit 1; }
"$dir/a" >/dev/null
# another path to the same file
mkdir "$dir/other"
mount --bind "$dir" "$dir/other"
writes "$dir/other/a" EPERM
umount "$dir/other"
# all other files are as before
install -m 0755 "$dir/unlisted" "$dir/free"
writes "$dir/free" written
echo "COST in ns, before: $(cat "$dir/cost-before"), after: $(python3 test/lab/write.py cost "$dir/free")"

finish TERM
writes "$dir/a" EPERM
start good
finish KILL
writes "$dir/a" EPERM
echo "WRITES refused while the service runs, and after it was stopped and killed"

# during changes
start good
python3 test/lab/write.py "$dir/a" on >"$dir/on" 2>&1 &
on=$!
pids+=("$on")
for _ in $(seq 20); do finish TERM; start good; done
for _ in $(seq 20); do finish KILL; start good; done
kill "$on"
wait "$on" || { cat "$dir/on"; exit 1; }
[[ "$(sha256sum "$dir/a" | cut -d' ' -f1)" == "$sum" ]]
echo "CHANGES 40, and $(cat "$dir/on") writes, all refused"

# a file can be renamed and replaced: the new one has no policy, and can be written
mv "$dir/a" "$dir/old"
install -m 0755 "$dir/unlisted" "$dir/a"
[[ "$(status "$dir/a")" == 3 && "$(status "$dir/old")" == 0 ]]
writes "$dir/old" EPERM
writes "$dir/a" written
restore "$dir/a"
finish TERM
start good
"$dir/a" >/dev/null
writes "$dir/a" EPERM
writes "$dir/old" written # no policy is for it any more
finish TERM

# somebody has a program open for writing: no change, and no policy for it at boot
"$dir/guard" policy remove
writes "$dir/b" written
restore "$dir/b"
python3 test/lab/write.py "$dir/b" hold >"$dir/held" &
holder=$!
pids+=("$holder")
for _ in $(seq 50); do [[ -s "$dir/held" ]] && break; sleep .1; done
if "$dir/guard" config check --config "$dir/good.yaml" 2>"$dir/check"; then exit 1; fi
grep 'somebody has it open for writing' "$dir/check"
start good
logged 'level=ERROR.*somebody has it open for writing'
[[ "$(status "$dir/a")" == 0 && "$(status "$dir/b")" == 126 && "$(status "$dir/unlisted")" == 3 ]]
finish TERM
if start good >/dev/null; then echo "a change with a program that is open for writing"; exit 1; fi
logged 'somebody has it open for writing.*the policies of before stay in force'
[[ "$(status "$dir/a")" == 0 && "$(status "$dir/b")" == 126 ]]
writes "$dir/a" EPERM
kill "$holder"
wait "$holder" 2>/dev/null || true
start good
"$dir/b" >/dev/null
writes "$dir/b" EPERM
finish TERM

# a program with a wrong sum has no policies, and can be repaired
"$dir/guard" policy remove
start wrong
[[ "$(status "$dir/b")" == 3 ]]
writes "$dir/a" EPERM
writes "$dir/b" written
restore "$dir/b"
finish TERM

# who only observes refuses nothing
"$dir/guard" policy remove
start observe
writes "$dir/a" written
logged "msg=\"would be refused\" .*target=$dir/a reason=write"
restore "$dir/a"
finish TERM
"$dir/guard" policy remove

if [[ -z "${TEST_PARENT:-}" && "$(findmnt -no FSTYPE -T /opt)" != xfs ]]; then
	truncate -s 400M /root/xfs.img
	mkfs.xfs -q /root/xfs.img
	install -d -m 0755 /opt/xfs
	mount -o loop /root/xfs.img /opt/xfs
	chmod 0755 /opt/xfs
	kill "${pids[0]}"
	wait "${pids[0]}" 2>/dev/null || true
	TEST_PARENT=/opt/xfs bash test/lab/writes.sh
fi
echo "Writes test passed on $(findmnt -no FSTYPE -T "$dir")"
