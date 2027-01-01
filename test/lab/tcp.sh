#!/usr/bin/env bash
# Run ONLY on a disposable Linux VM with fs-verity and the BPF LSM active.
# Targets TCP listeners on its own addresses (addresses.sh), never a cloud metadata endpoint.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ "$(id -u)" == 0 ]] || { echo "run as root on a disposable Linux VM"; exit 1; }
for cmd in fsverity python3 runuser getent; do command -v "$cmd" >/dev/null; done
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
CGO_ENABLED=0 go build -buildvcs=false -o "$dir/a" ./test/lab/client
chmod 0755 "$dir/a"
for name in b c unlisted; do
  install -m 0755 "$dir/a" "$dir/$name"
done
for name in a b c unlisted; do fsverity enable "$dir/$name"; done

hash="$(sha256sum "$dir/a" | cut -d' ' -f1)"
cat > "$dir/config.yaml" <<YAML
destinations:
  first: {addresses: [127.0.0.2, "fd00:6967::2", "fe80::a9fe:a9fe"], tcp: [18080]}
  second: {addresses: [127.0.0.3, "fd00:6967::3"], tcp: [18079, 18080]}
  closed: {addresses: [127.0.0.4], tcp: any}
executables:
  a: {path: "$dir/a", sha256: "$hash"}
  b: {path: "$dir/b", sha256: "$hash"}
  c: {path: "$dir/c", sha256: "$hash"}
users:
  root: {a: [first], b: [first, second], c: [second]}
  nobody: {c: [first]}
  daemon: {b: [first], c: [first, second]}
YAML
"$dir/guard" config check --config "$dir/config.yaml" | tee "$dir/table"
grep -qE "^daemon +$dir/c +second +127.0.0.3, fd00:6967::3 +18079, 18080$" "$dir/table"
grep -qE "^\(nobody\) +closed +127.0.0.4 +any$" "$dir/table"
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
# An address, the destination that it belongs to, and how the kernel writes it. Those
# without a destination are not protected.
places="127.0.0.2 first
[::ffff:127.0.0.2] first
[fd00:6967::2] first
[fe80::a9fe:a9fe%ig0] first
[fe80::a9fe:a9fe%ig1] first
127.0.0.3 second
[::ffff:127.0.0.3] second
[fd00:6967::3] second
127.0.0.4 closed
127.0.0.1 -
[::1] -"
# Before the guard an unlisted test client can connect to every listener: a refusal
# later on is not simply because nobody listens there.
while read -r address _; do
  for port in 18079 18080; do [[ "$("$dir/unlisted" -address "$address:$port")" == CONNECTED ]]; done
done <<<"$places"

start_guard() {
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

# granted USER EXE: the destinations of the configuration above
granted() {
  case "$1 $2" in
    "root a" | "nobody c" | "daemon b") echo first ;;
    "root b" | "daemon c") echo first second ;;
    "root c") echo second ;;
  esac
}

start_guard "$dir/config.yaml"
grep -q 'msg="nobody has a grant for this destination" destination=closed' "$dir/guard.log"
# Every user, with every program, at every address and port.
for user in root nobody daemon; do
  for exe in a b c unlisted; do
    while read -r address destination; do
      for port in 18079 18080; do
        verdict=denied
        if [[ "$destination" == - ]]; then
          verdict=allowed
        elif grep -qw -- "$destination" <<<"$(granted "$user" "$exe")" && [[ "$destination $port" != "first 18079" ]]; then
          verdict=allowed
        fi
        "$verdict" "$user" "$exe" -address "$address:$port" </dev/null
      done
    done <<<"$places"
  done
done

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
# A grant for one destination is none for the other, in the same hands.
for address in 127.0.0.3:18080 '[fd00:6967::3]:18080'; do
  for via in inherit rights; do
    runuser -u daemon -- "$dir/c" -address "$address" -handoff "$dir/b" -via "$via" -expect-deny
  done
done
stop_guard

# Any port; the identity policy remains in place.
sed '/first:/s/tcp: .18080./tcp: any/' "$dir/config.yaml" > "$dir/all-ports.yaml"
start_guard "$dir/all-ports.yaml"
for address in 127.0.0.2:18079 '[fd00:6967::2]:18079'; do
  allowed root a -address "$address"
  denied nobody a -address "$address"
  denied root c -address "$address"
done
stop_guard
[[ "$("$dir/unlisted")" == CONNECTED ]]

# What a connection to another address costs, in turns, so that both see the same
# machine. It only reports: a virtual machine is too noisy to fail for it.
without=() with=()
for _ in 1 2 3 4 5 6 7; do
  without+=("$("$dir/unlisted" -measure)")
  start_guard "$dir/config.yaml"
  with+=("$("$dir/unlisted" -measure)")
  stop_guard
done
median() { printf '%s\n' "$@" | sort -n | sed -n "$((($# + 1) / 2))p"; }
x="$(median "${without[@]}")" y="$(median "${with[@]}")"
echo "Integration test passed; a connection to another address: $x ns, with the policy $y ns ($(((y - x) * 1000 / x)) per mille)"
