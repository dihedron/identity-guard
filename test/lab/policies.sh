#!/usr/bin/env bash
# Run ONLY on a disposable Linux VM with fs-verity and the BPF LSM active.
# Targets listeners of TCP and UDP on its own addresses (addresses.sh), never a cloud metadata endpoint.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ "$(id -u)" == 0 ]] || { echo "run as root on a disposable Linux VM"; exit 1; }
for cmd in python3 runuser getent; do command -v "$cmd" >/dev/null; done
getent passwd nobody >/dev/null
getent passwd daemon >/dev/null
[[ -x build/identity-guard ]] || { echo "run make first"; exit 1; }

# Override if /opt's filesystem does not support fs-verity.
test_parent="${TEST_PARENT:-/opt}"
dir="$(mktemp -d "$test_parent/identity-guard-test.XXXXXX")"
chmod 0755 "$dir"
guard_pid=""
mock_pid=""
cleanup() {
  [[ -z "$guard_pid" ]] || { kill "$guard_pid" 2>/dev/null || true; wait "$guard_pid" 2>/dev/null || true; }
  [[ -z "$mock_pid" ]] || { kill "$mock_pid" 2>/dev/null || true; wait "$mock_pid" 2>/dev/null || true; }
  rm -rf "$dir"
}
trap cleanup EXIT
install -m 0755 build/identity-guard "$dir/guard"
install -m 0755 build/client "$dir/a"
for name in b c unlisted; do
  install -m 0755 "$dir/a" "$dir/$name"
done
for name in a b c unlisted; do build/identity-guard process seal "$dir/$name"; done

hash="$(sha256sum "$dir/a" | cut -d' ' -f1)"
cat > "$dir/config.yaml" <<YAML
destinations:
  first:
    - {proto: tcp, address: 127.0.0.2, ports: [18080], local: true}
    - {proto: tcp, address: "fd00:6967::2", ports: [18080]}
    - {proto: tcp, address: "fe80::a9fe:a9fe", ports: [18080]}
  second:
    - {proto: tcp, address: 127.0.0.3, ports: [18079, 18080], local: true}
    - {proto: tcp, address: "fd00:6967::3", ports: [18079, 18080]}
  closed: [{proto: tcp, address: 127.0.0.4, ports: any, local: true}]
  shared: [{proto: tcp, address: 127.0.0.5, ports: [18080], local: true}]
  tool: [{proto: tcp, address: 127.0.0.6, ports: any, local: true}]
  home: [{proto: tcp, address: 127.0.0.7, ports: [18079], local: true}]
  # the port that is for a few over TCP is for everyone over UDP
  names:
    - {proto: udp, address: 127.0.0.2, ports: [18080], local: true}
    - {proto: udp, address: "fd00:6967::2", ports: [18080]}
  # and here the other way round
  time:
    - {proto: udp, address: 127.0.0.5, ports: [18080], local: true}
    - {proto: udp, address: "fd00:6967::3", ports: [18080]}
  every-port: [{proto: udp, address: "fe80::a9fe:a9fe", ports: any}]
users:
  root: {uid: 0}
  nobody: {name: nobody}
  daemon: {name: daemon}
processes:
  a: {path: "$dir/a", sha256: "$hash"}
  b: {path: "$dir/b", sha256: "$hash"}
  c: {path: "$dir/c", sha256: "$hash"}
policies:
  - {process: a, user: root, destination: first, action: allow}
  - {process: b, user: root, destination: first, action: allow}
  - {process: b, user: root, destination: second, action: allow}
  - {process: c, user: root, destination: second, action: allow}
  - {process: c, user: nobody, destination: first, action: allow}
  - {process: b, user: daemon, destination: first, action: allow}
  - {process: c, user: daemon, destination: first, action: allow}
  - {process: c, user: daemon, destination: second, action: allow}
  # everyone but one
  - {process: any, user: any, destination: shared, action: allow}
  - {process: any, user: daemon, destination: shared, action: deny}
  # one program for everyone but one
  - {process: a, user: any, destination: tool, action: allow}
  - {process: a, user: nobody, destination: tool, action: deny}
  # one user with whatever
  - {process: any, user: nobody, destination: home, action: allow}
  - {process: any, user: any, destination: names, action: allow}
  - {process: b, user: root, destination: time, action: allow}
  - {process: b, user: nobody, destination: time, action: allow}
  - {process: a, user: root, destination: every-port, action: allow}
YAML
"$dir/guard" config check --config "$dir/config.yaml" | tee "$dir/table"
grep -qE "^second +daemon +$dir/c +allow +tcp +fd00:6967::3 +18079, 18080$" "$dir/table"
grep -qE "^shared +daemon +any +deny +tcp +127.0.0.5 +18080$" "$dir/table"
grep -qE "^names +any +any +allow +udp +127.0.0.2 +18080$" "$dir/table"
grep -qE "^closed +\(everyone\) +closed +tcp +127.0.0.4 +any$" "$dir/table"
python3 test/lab/model.py <"$dir/config.yaml" >"$dir/matrix"
sed "s/$hash/$(printf '%064d' 0)/g" "$dir/config.yaml" > "$dir/bad.yaml"
if "$dir/guard" config check --config "$dir/bad.yaml"; then
  echo "bad SHA-256 accepted"; exit 1
fi

python3 -u test/lab/listen.py &
mock_pid=$!
for _ in $(seq 1 50); do
  kill -0 "$mock_pid"
  if [[ "$("$dir/a" 2>/dev/null || true)" == CONNECTED ]]; then break; fi
  sleep .1
done
# Before the guard an unlisted test client can connect to every listener: a refusal
# later on is not simply because nobody listens there.
while read -r _ _ _ address way; do
  [[ "$("$dir/unlisted" -address "$address" -proto "$way" </dev/null)" == CONNECTED ]]
done < <(grep ' root unlisted ' "$dir/matrix")

start_guard() {
  : > "$dir/guard.log" # or the log of the one before says that it is in force
  "$dir/guard" service start --config "$1" > "$dir/guard.log" 2>&1 &
  guard_pid=$!
  for _ in $(seq 1 100); do
    if ! kill -0 "$guard_pid" 2>/dev/null; then cat "$dir/guard.log"; exit 1; fi
    if grep -q 'msg=enforcing ' "$dir/guard.log"; then break; fi
    sleep .1
  done
  grep -q 'msg=enforcing ' "$dir/guard.log" || { cat "$dir/guard.log"; exit 1; }
}
stop_guard() {
  kill "$guard_pid"
  wait "$guard_pid"
  guard_pid=""
}
allowed() {
  local user="$1" exe="$2"
  shift 2
  [[ "$(runuser -u "$user" -- "$dir/$exe" "$@")" == CONNECTED ]]
  echo "ALLOW $user $exe $*"
}
denied() {
  local user="$1" exe="$2"
  shift 2
  local code=0
  runuser -u "$user" -- "$dir/$exe" "$@" >/dev/null && code=0 || code=$?
  [[ "$code" == 3 ]] || { echo "expected EPERM; exit $code for $user $exe $*"; exit 1; }
  echo "DENY $user $exe $*"
}

start_guard "$dir/config.yaml"
grep -q 'msg="nobody may reach this destination" destination=closed' "$dir/guard.log"
[[ "$(grep -c 'msg="a policy allows more than one process of one user"' "$dir/guard.log")" == 4 ]]
# Every user, with every program, at every address and port, over TCP and UDP.
while read -r verdict user exe address way; do
  "$verdict" "$user" "$exe" -address "$address" -proto "$way" </dev/null
done <"$dir/matrix"
# Two users at once: what one of them may do is not enough, and what is denied to one
# of them is denied.
as() {
  local code=0 ruid=$1 euid=$2
  shift 2
  setpriv --ruid "$(id -u "$ruid")" --euid "$(id -u "$euid")" "$@" >/dev/null || code=$?
  echo "$code"
}
[[ "$(as nobody root "$dir/a" -address 127.0.0.2:18080)" == 3 ]]
[[ "$(as nobody root "$dir/c" -address 127.0.0.2:18080)" == 3 ]]
[[ "$(as nobody root "$dir/unlisted" -address 127.0.0.5:18080)" == 0 ]]
[[ "$(as daemon root "$dir/unlisted" -address 127.0.0.5:18080)" == 3 ]]
[[ "$(as root daemon "$dir/unlisted" -address 127.0.0.5:18080)" == 3 ]]

runuser -u nobody -- "$dir/unlisted" -address 127.0.0.1:18080 -io
runuser -u nobody -- "$dir/unlisted" -address '[::1]:18080' -io
# A different address must remain outside policy, even for FD transfer.
runuser -u nobody -- "$dir/unlisted" -address 127.0.0.1:18080 -handoff "$dir/a" -via rights
for address in 127.0.0.2:18080 '[::ffff:127.0.0.2]:18080' '[fd00:6967::2]:18080' '[fe80::a9fe:a9fe%ig1]:18080'; do
  denied nobody a -address "$address" -fast-open
  # Positive I/O controls and negative same-UID / different-UID handoffs.
  runuser -u nobody -- "$dir/c" -address "$address" -io
  for via in inherit rights; do
    runuser -u daemon -- "$dir/b" -address "$address" -handoff "$dir/c" -via "$via"
    runuser -u nobody -- "$dir/c" -address "$address" -handoff "$dir/unlisted" -via "$via" -expect-deny
    runuser -u nobody -- "$dir/c" -address "$address" -handoff "$dir/a" -via "$via" -expect-deny
    # Same executable but changed UID: root may run a, nobody may not.
    "$dir/a" -address "$address" -handoff "$dir/a" -via "$via" -expect-deny \
      -child-uid "$(id -u nobody)" -child-gid "$(id -g nobody)"
  done
  # Root is not implicitly exempt even when using an inherited socket.
  "$dir/a" -address "$address" -handoff "$dir/unlisted" -via inherit -expect-deny
done
# The same for a connected socket of UDP.
for address in 127.0.0.5:18080 '[::ffff:127.0.0.5]:18080' '[fd00:6967::3]:18080'; do
  runuser -u nobody -- "$dir/b" -address "$address" -proto udp -io
  for via in inherit rights; do
    "$dir/b" -address "$address" -proto udp -handoff "$dir/b" -via "$via"
    "$dir/b" -address "$address" -proto udp -handoff "$dir/unlisted" -via "$via" -expect-deny
  done
done
# A policy for one destination is none for the other, in the same hands.
for address in 127.0.0.3:18080 '[fd00:6967::3]:18080'; do
  for via in inherit rights; do
    runuser -u daemon -- "$dir/c" -address "$address" -handoff "$dir/b" -via "$via" -expect-deny
  done
done
stop_guard

# Any port; the identity policy remains in place.
sed '/^  first:/,/^  second:/s/ports: .18080./ports: any/' "$dir/config.yaml" > "$dir/all-ports.yaml"
start_guard "$dir/all-ports.yaml"
for address in 127.0.0.2:18079 '[fd00:6967::2]:18079'; do
  allowed root a -address "$address"
  denied nobody a -address "$address"
  denied root c -address "$address"
done
stop_guard
denied root unlisted
"$dir/guard" policy remove
[[ "$("$dir/unlisted")" == CONNECTED ]]

# What a connection to another address costs, in turns, so that both see the same
# machine. It only reports: a virtual machine is too noisy to fail for it.
without=() with=() without_udp=() with_udp=()
for _ in 1 2 3 4 5 6 7; do
  without+=("$("$dir/unlisted" -measure)")
  without_udp+=("$("$dir/unlisted" -measure -proto udp)")
  start_guard "$dir/config.yaml"
  with+=("$("$dir/unlisted" -measure)")
  with_udp+=("$("$dir/unlisted" -measure -proto udp)")
  stop_guard
  "$dir/guard" policy remove 2>/dev/null
done
median() { printf '%s\n' "$@" | sort -n | sed -n "$((($# + 1) / 2))p"; }
x="$(median "${without[@]}")" y="$(median "${with[@]}")"
u="$(median "${without_udp[@]}")" v="$(median "${with_udp[@]}")"
echo "Integration test passed; a question over UDP to another address: $u ns, with the policy $v ns; a connection to another address: $x ns, with the policy $y ns ($(((y - x) * 1000 / x)) per mille)"
