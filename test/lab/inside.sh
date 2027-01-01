#!/usr/bin/env bash
# What lab.sh runs as root inside the virtual machine: the tools and the suites.
# "inside.sh prepare" goes first: it adds bpf to the active LSMs where the distribution
# leaves it out, and ends with status 10 if that takes a restart. boot.sh comes last, in
# steps with a restart between them. SUITES says which suites (default: all).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 HOME=/root PATH="$PATH:/usr/sbin"
cloud-init status --wait >/dev/null || true
command -v tar >/dev/null || dnf install -y -q tar >/dev/null # the image of AlmaLinux 9 has none
mkdir -p /root/source
tar -C /root/source -xf /root/source.tar
cd /root/source
# shellcheck source=test/lab/system.sh
. test/lab/system.sh
if [[ "${1:-}" == prepare ]]; then
	lsm="$(cat /sys/kernel/security/lsm)"
	grep -qw bpf <<<"$lsm" && exit 0
	add_parameter "lsm=$lsm,bpf"
	exit 10
fi
tools

# shellcheck source=/dev/null
. /etc/os-release
echo "$PRETTY_NAME, kernel $(uname -rm), LSMs $(cat /sys/kernel/security/lsm)"

# the suites also say which of the code they reach; the package is built as for a release
export GOCOVERDIR=/root/coverage
mkdir -p "$GOCOVERDIR"
bash test/lab/addresses.sh
for suite in ${SUITES:-policies names io-uring visibility persistence writes package updates}; do
	timeout "${SUITE_TIMEOUT:-300}" bash "test/lab/$suite.sh" >"/root/$suite.log" 2>&1 || { tail -n 30 "/root/$suite.log"; echo "$suite: failed"; exit 1; }
	tail -n 1 "/root/$suite.log"
done
no_denials
