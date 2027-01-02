#!/usr/bin/env bash
# Runs the suites for policies and persistence on arm64, on a machine that QEMU emulates
# in a container: slow, and needs nothing but Docker. The image is Debian 13, from
# cloud.debian.org. The log is in build/lab/arm64.log.
set -euo pipefail
cd "$(dirname "$0")/../.."
name="identity-guard-arm64-$$"
base=https://cloud.debian.org/images/cloud/trixie/latest
image=debian-13-genericcloud-arm64.qcow2
work="$PWD/build/arm64"
mkdir -p "$work" build/lab

# the image, if the one from last time is not the latest
curl --proto '=https' -fsSL "$base/SHA512SUMS" | grep " $image\$" >"$work/sum"
(cd "$work" && sha512sum -c --quiet sum 2>/dev/null) || { curl --proto '=https' -fsSL -o "$work/$image" "$base/$image"; (cd "$work" && sha512sum -c --quiet sum); }

# the same scripts as on the other machines, with programs for arm64
mkdir -p "$work/build"
CGO_ENABLED=0 GOARCH=arm64 go build -buildvcs=false -cover -coverpkg=./... -o "$work/build/identity-guard" ./cmd/identity-guard
CGO_ENABLED=0 GOARCH=arm64 go build -buildvcs=false -o "$work/build/client" ./test/lab/client
tar -cf "$work/source.tar" test/lab -C "$work" build/identity-guard build/client
cp test/lab/inside.sh "$work/inside.sh"

docker build -q -t identity-guard-arm64 - <test/lab/arm64.Dockerfile >/dev/null
# shellcheck disable=SC2329 # the trap calls it
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker run -d --name "$name" --tmpfs /machine:size=6g -v "$work":/work:ro -v "$PWD/test/lab/arm64-machine.sh":/start.sh:ro identity-guard-arm64 bash /start.sh >/dev/null
guest() { docker exec -i "$name" ssh -i /machine/key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 root@localhost "$@"; }
for _ in $(seq 60); do guest true </dev/null 2>/dev/null && break; sleep 3; done
guest 'tar -C /root -x' < <(tar -C "$work" -c source.tar inside.sh)
if guest 'SUITES="policies names persistence" SUITE_TIMEOUT=1500 bash /root/inside.sh' </dev/null >build/lab/arm64.log 2>&1; then
	echo "passed: arm64: $(grep -m1 LSMs build/lab/arm64.log)"
else
	echo "FAILED: arm64 (build/lab/arm64.log)"
	tail -n 20 build/lab/arm64.log
	exit 1
fi
