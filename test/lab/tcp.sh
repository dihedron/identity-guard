#!/usr/bin/env bash
# Run ONLY on a disposable Linux VM with fs-verity and the BPF LSM active.
# Targets loopback TCP listeners, never a cloud metadata endpoint.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ "$(id -u)" == 0 ]] || { echo "run as root on a disposable Linux VM"; exit 1; }
for cmd in fsverity python3 runuser getent; do command -v "$cmd" >/dev/null; done
getent passwd nobody >/dev/null
getent passwd daemon >/dev/null
[[ -x build/identity-guard && -f build/guard.bpf.o ]] || { echo "run make first"; exit 1; }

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
install -m 0644 build/guard.bpf.o "$dir/guard.bpf.o"
CGO_ENABLED=0 go build -buildvcs=false -o "$dir/a" ./test/lab/client
chmod 0755 "$dir/a"
for name in b c unlisted; do
  install -m 0755 "$dir/a" "$dir/$name"
done
for name in a b c unlisted; do fsverity enable "$dir/$name"; done

hash="$(sha256sum "$dir/a" | cut -d' ' -f1)"
cat > "$dir/config.yaml" <<YAML
target: {address: "127.0.0.2", port: 18080}
executables:
  a: {path: "$dir/a", sha256: "$hash"}
  b: {path: "$dir/b", sha256: "$hash"}
  c: {path: "$dir/c", sha256: "$hash"}
users:
  root: [a, b, c]
  nobody: [c]
  daemon: [b, c]
YAML
"$dir/guard" config check --config "$dir/config.yaml"
sed "s/$hash/$(printf '%064d' 0)/g" "$dir/config.yaml" > "$dir/bad.yaml"
if "$dir/guard" config check --config "$dir/bad.yaml"; then
  echo "bad SHA-256 accepted"; exit 1
fi

# All three listeners actually exist: a wrong port must fail with EPERM,
# not simply because nobody listens there.
python3 -u - <<'PY' &
import socketserver, threading
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.sendall(b'g')
            while True:
                data = self.request.recv(4096)
                if not data:
                    return
                self.request.sendall(data)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
servers = []
for addr in [('127.0.0.2', 18080), ('127.0.0.2', 18079), ('127.0.0.1', 18080)]:
    srv = Server(addr, Echo)
    servers.append(srv)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
threading.Event().wait()
PY
mock_pid=$!
for _ in $(seq 1 50); do
  kill -0 "$mock_pid"
  if [[ "$("$dir/a" 2>/dev/null || true)" == CONNECTED ]]; then break; fi
  sleep .1
done
# Before the guard an unlisted test client can connect to every listener.
[[ "$("$dir/unlisted")" == CONNECTED ]]
[[ "$("$dir/unlisted" -address 127.0.0.2:18079)" == CONNECTED ]]
[[ "$("$dir/unlisted" -address 127.0.0.1:18080)" == CONNECTED ]]
mapped_available=0
if [[ "$("$dir/unlisted" -address '[::ffff:127.0.0.2]:18080' 2>/dev/null || true)" == CONNECTED ]]; then
  mapped_available=1
fi

start_guard() {
  "$dir/guard" service start --config "$1" --bpf-object "$dir/guard.bpf.o" > "$dir/guard.log" 2>&1 &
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
allowed root a
allowed root b
allowed root c
allowed nobody c
allowed daemon b
allowed daemon c
denied nobody a
denied nobody b
denied daemon a
denied root unlisted
denied nobody unlisted
denied root a -address 127.0.0.2:18079
allowed nobody unlisted -address 127.0.0.1:18080
denied nobody a -fast-open

# Positive I/O controls and negative same-UID / different-UID handoffs.
runuser -u nobody -- "$dir/c" -io
runuser -u nobody -- "$dir/unlisted" -address 127.0.0.1:18080 -io
runuser -u daemon -- "$dir/b" -handoff "$dir/c" -via inherit
runuser -u daemon -- "$dir/b" -handoff "$dir/c" -via rights
runuser -u nobody -- "$dir/c" -handoff "$dir/unlisted" -via inherit -expect-deny
runuser -u nobody -- "$dir/c" -handoff "$dir/unlisted" -via rights -expect-deny
runuser -u nobody -- "$dir/c" -handoff "$dir/a" -via inherit -expect-deny
runuser -u nobody -- "$dir/c" -handoff "$dir/a" -via rights -expect-deny
# Same executable but changed UID: root may run a, nobody may not.
"$dir/a" -handoff "$dir/a" -via inherit -expect-deny \
  -child-uid "$(id -u nobody)" -child-gid "$(id -g nobody)"
"$dir/a" -handoff "$dir/a" -via rights -expect-deny \
  -child-uid "$(id -u nobody)" -child-gid "$(id -g nobody)"
# Root is not implicitly exempt even when using an inherited socket.
"$dir/a" -handoff "$dir/unlisted" -via inherit -expect-deny
# A different address must remain outside policy, even for FD transfer.
runuser -u nobody -- "$dir/unlisted" -address 127.0.0.1:18080 -handoff "$dir/a" -via rights

if [[ "$mapped_available" == 1 ]]; then
  allowed nobody c -address '[::ffff:127.0.0.2]:18080'
  denied nobody a -address '[::ffff:127.0.0.2]:18080'
  runuser -u nobody -- "$dir/c" -address '[::ffff:127.0.0.2]:18080' -io
  runuser -u nobody -- "$dir/c" -address '[::ffff:127.0.0.2]:18080' \
    -handoff "$dir/a" -via inherit -expect-deny
  runuser -u nobody -- "$dir/c" -address '[::ffff:127.0.0.2]:18080' \
    -handoff "$dir/a" -via rights -expect-deny
else
  echo "SKIP IPv4-mapped IPv6 (not available on host before enforcement)"
fi
stop_guard

# Port 0 is an intentional wildcard; the identity policy remains in place.
sed 's/port: 18080/port: 0/' "$dir/config.yaml" > "$dir/all-ports.yaml"
start_guard "$dir/all-ports.yaml"
allowed root a -address 127.0.0.2:18079
denied nobody a -address 127.0.0.2:18079
stop_guard
[[ "$("$dir/unlisted")" == CONNECTED ]]
echo "Integration test passed"
