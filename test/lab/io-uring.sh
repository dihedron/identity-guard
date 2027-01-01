#!/usr/bin/env bash
# Only run in a disposable, privileged Linux VM. Uses loopback exclusively.
# Additional test dependency: liburing-dev + C compiler + pkg-config.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ "$(id -u)" == 0 ]] || { echo "run as root on a disposable VM"; exit 1; }
for cmd in cc pkg-config python3 runuser getent timeout; do command -v "$cmd" >/dev/null; done
# Enterprise Linux 8 has none, so the modes for it do not start
if ! grep -qw io_uring_mmap /proc/kallsyms; then
  printf '%s\n' 'mode: enforce' 'io_uring: {mode: audit}' 'destinations: {d: [{proto: tcp, address: 192.0.2.254, ports: any}]}' >/opt/uring.yaml
  if build/identity-guard service start --config /opt/uring.yaml 2>/root/uring.log; then exit 1; fi
  grep 'require io_uring LSM hooks' /root/uring.log
  echo "io_uring test passed: this kernel has none"
  exit 0
fi
# Enterprise Linux 9 and 10 have it switched off
if [[ -e /proc/sys/kernel/io_uring_disabled ]]; then sysctl -q kernel.io_uring_disabled=0; fi
pkg-config --exists liburing
getent passwd nobody >/dev/null
[[ -x build/identity-guard ]] || { echo "run make first"; exit 1; }
dir="$(mktemp -d "${TEST_PARENT:-/opt}/identity-guard-uring.XXXXXX")"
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
# shellcheck disable=SC2046 # several words on purpose
cc -O2 -Wall -Wextra -Werror test/lab/uring-client.c $(pkg-config --cflags --libs liburing) -o "$dir/a"
chmod 0755 "$dir/a"
for name in b unlisted; do install -m 0755 "$dir/a" "$dir/$name"; done
hash="$(sha256sum "$dir/a" | cut -d' ' -f1)"
cat > "$dir/base.yaml" <<YAML
destinations:
  echo:
    - {proto: tcp, address: 127.0.0.2, ports: [18080], local: true}
    - {proto: tcp, address: "fd00:6967::2", ports: [18080]}
    - {proto: udp, address: 127.0.0.2, ports: [18080], local: true}
    - {proto: udp, address: "fd00:6967::2", ports: [18080]}
users: {root: {name: root}, nobody: {name: nobody}}
processes:
  a: {path: "$dir/a", sha256: "$hash", dynamic: true}
  b: {path: "$dir/b", sha256: "$hash", dynamic: true}
policies:
  - {process: a, user: root, destination: echo, action: allow}
  - {process: b, user: root, destination: echo, action: allow}
  - {process: b, user: nobody, destination: echo, action: allow}
YAML
for mode in audit strict; do
  { cat "$dir/base.yaml"; echo "io_uring: {mode: $mode}"; } > "$dir/$mode.yaml"
done

python3 -u test/lab/listen.py &
mock_pid=$!
# A baseline failure is not evidence that the guard works.
timeout 10 "$dir/unlisted" normal
timeout 10 runuser -u nobody -- "$dir/unlisted" normal
timeout 10 "$dir/unlisted" personality
for _ in $(seq 1 50); do
  kill -0 "$mock_pid"
  if timeout 10 "$dir/unlisted" network 127.0.0.2 >/dev/null 2>&1; then break; fi
  sleep .1
done
for address in 127.0.0.2 fd00:6967::2; do
  timeout 10 "$dir/unlisted" network "$address"
  timeout 10 "$dir/unlisted" async-fixed "$address"
  timeout 10 "$dir/unlisted" datagrams "$address"
  timeout 10 "$dir/unlisted" handoff "$address" "$dir/unlisted"
done
have_sqpoll=0
if timeout 10 "$dir/unlisted" sqpoll; then
  have_sqpoll=1
else
  echo "SKIP SQPOLL behavior tests: pre-guard SQPOLL failed on this host"
fi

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
allow() { timeout 10 "$@"; }
deny() {
  local rc=0
  timeout 10 "$@" || rc=$?
  [[ "$rc" == 3 ]] || { echo "Expected EPERM (exit 3), got $rc: $*"; exit 1; }
  echo "DENY $*"
}
network_matrix() {
  local address
  for address in 127.0.0.2 fd00:6967::2; do
    allow "$dir/a" network "$address"
    allow "$dir/a" async-fixed "$address"
    allow runuser -u nobody -- "$dir/b" async-fixed "$address"
    deny runuser -u nobody -- "$dir/a" network "$address"
    deny "$dir/unlisted" async-fixed "$address"
    allow "$dir/a" datagrams "$address"
    deny runuser -u nobody -- "$dir/a" datagrams "$address"
    deny "$dir/unlisted" datagrams "$address"
    allow "$dir/a" handoff "$address" "$dir/b"
    deny "$dir/a" handoff "$address" "$dir/unlisted"
  done
  allow "$dir/unlisted" async-fixed 127.0.0.1
  allow "$dir/unlisted" async-fixed ::1
}

# Omitting io_uring entirely is compatible mode.
start_guard "$dir/base.yaml"
grep -q 'io_uring=compatible' "$dir/guard.log"
allow "$dir/unlisted" normal
allow "$dir/unlisted" personality
if [[ "$have_sqpoll" == 1 ]]; then allow "$dir/unlisted" sqpoll; fi
network_matrix
stop_guard
if grep -q 'io_uring event\|io_uring summary' "$dir/guard.log"; then
  echo "compatible unexpectedly attached optional telemetry"; exit 1
fi

start_guard "$dir/audit.yaml"
allow "$dir/unlisted" normal
allow "$dir/unlisted" personality
if [[ "$have_sqpoll" == 1 ]]; then allow "$dir/unlisted" sqpoll; fi
network_matrix
# Wait for bounded sample logs before stopping.
for _ in $(seq 1 50); do
  if grep -q 'kind=override_creds action=observe' "$dir/guard.log"; then break; fi
  sleep .1
done
grep -q 'kind=override_creds action=observe' "$dir/guard.log"
stop_guard
grep -q 'msg="io_uring summary" mode=audit' "$dir/guard.log"

start_guard "$dir/strict.yaml"
allow "$dir/unlisted" normal
deny "$dir/unlisted" personality
if [[ "$have_sqpoll" == 1 ]]; then deny "$dir/unlisted" sqpoll; fi
network_matrix
for _ in $(seq 1 50); do
  if grep -q 'kind=override_creds action=deny' "$dir/guard.log"; then break; fi
  sleep .1
done
grep -q 'kind=override_creds action=deny' "$dir/guard.log"
stop_guard
grep -q 'msg="io_uring summary" mode=strict' "$dir/guard.log"
# Restrictions go along with the policies, and not with the process.
deny "$dir/unlisted" personality
"$dir/guard" policy remove
allow "$dir/unlisted" personality
echo "io_uring mode tests passed (SQPOLL tested=$have_sqpoll)"
