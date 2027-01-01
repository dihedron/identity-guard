#!/usr/bin/env bash
# Runs the policy for real, on virtual machines that it makes and deletes: the
# tests load programs into the kernel, so they never run on your own machine.
#
#   test/lab/lab.sh [IMAGE...]      (default: Debian 13 and Ubuntu 24.04)
#
# Each image gets a machine, and they run side by side, with 2 GiB of memory each.
# An image needs cloud-init, apt and GRUB. The listeners of the tests are on addresses
# of the machine itself: no real metadata service is asked. The logs are in build/lab,
# and so is the coverage of the unit tests and the suites together.
#
# It takes the deb of amd64 from dist: "make lab" makes it first.
#
# LXD_PROJECT, LXD_NETWORK and LXD_POOL say where the machines go (default: those
# of the profile "default"). KEEP=1 leaves the machines there, to look at them.
set -euo pipefail
cd "$(dirname "$0")/../.."

images=("$@")
[[ ${#images[@]} -gt 0 ]] || images=(images:debian/13/cloud ubuntu:24.04)
lxc() { command lxc --project "${LXD_PROJECT:-default}" "$@" </dev/null; }
where=()
[[ -z "${LXD_NETWORK:-}" ]] || where+=(--network "$LXD_NETWORK")
[[ -z "${LXD_POOL:-}" ]] || where+=(--storage "$LXD_POOL")

# up VM: waits for its agent
up() { for _ in $(seq 90); do lxc exec "$1" -- true 2>/dev/null && return; sleep 2; done; return 1; }

# try IMAGE VM: one machine, from its start to the end of the suites
try() {
	lxc launch "$1" "$2" --vm -c limits.cpu=4 -c limits.memory=2GiB "${where[@]}"
	up "$2"
	lxc file push -q "$work/source.tar" "$work/go.tar" test/lab/inside.sh "$2/root/"
	lxc file push -q "${deb[0]}" "$2/root/identity-guard.deb"
	local status=0
	lxc exec "$2" -- bash /root/inside.sh prepare || status=$?
	if [[ "$status" -eq 10 ]]; then
		lxc restart "$2"
		up "$2"
	elif [[ "$status" -ne 0 ]]; then
		return "$status"
	fi
	lxc exec "$2" -- bash /root/inside.sh
	# each step looks at what the restart brought, and prepares the next one
	for step in 0 1 2 3 4 5 6; do
		lxc exec "$2" -- bash /root/source/test/lab/boot.sh "$step"
		[[ "$step" -eq 6 ]] || { lxc restart "$2"; up "$2"; }
	done
	lxc file pull -q "$2/root/coverage.txt" "$work/$2.coverage"
}

vms=() pids=()
# shellcheck disable=SC2329 # the trap calls it
cleanup() {
	[[ -z "${KEEP:-}" ]] || return 0
	for vm in "${vms[@]}"; do lxc delete --force "$vm" >/dev/null 2>&1 || true; done
}
trap cleanup EXIT
deb=(dist/identity-guard_*_linux_amd64.deb)
[[ -f "${deb[0]}" ]] || { echo "no deb in dist: run make snapshot first" >&2; exit 1; }
work=build/lab
mkdir -p "$work"
git ls-files -z --cached --others --exclude-standard | tar --null -T - -cf "$work/source.tar"
tar -C "$(go env GOROOT)" -chf "$work/go.tar" .

for i in "${!images[@]}"; do
	vms+=("identity-guard-$$-$i")
	# a shell of its own, as "set -e" is off in a function that is part of a test
	(trap - EXIT; try "${images[$i]}" "${vms[$i]}") >"$work/$i.log" 2>&1 &
	pids+=($!)
done
failed=0
for i in "${!images[@]}"; do
	if wait "${pids[$i]}"; then
		echo "passed: ${images[$i]}: $(grep -m1 'LSMs' "$work/$i.log")"
	else
		echo "FAILED: ${images[$i]} ($work/$i.log)"
		tail -n 20 "$work/$i.log"
		failed=1
	fi
done
[[ "$failed" -eq 0 ]] || exit 1

# the code that only root can try counts here, and not in CI
go test ./... -coverpkg=./... -coverprofile="$work/unit.coverage" >/dev/null
{
	echo "mode: set"
	for f in "$work/unit.coverage" "${vms[@]/#/$work/}"; do
		[[ -f "$f" ]] || f="$f.coverage"
		tail -n +2 "$f" | grep -v /test/lab/ # no part of the product
	done
} >"$work/coverage.txt"
echo "coverage of the unit tests and the lab: $(go tool cover -func="$work/coverage.txt" | tail -n 1 | tr -s '\t ' ' ') ($work/coverage.txt)"
