#!/usr/bin/env bash
# What lab.sh runs as root inside the virtual machine: the tools, the build and
# both suites. "inside.sh prepare" goes first: it adds bpf to the active LSMs where
# the distribution leaves it out, and ends with status 10 if that takes a restart.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 HOME=/root PATH="$PATH:/usr/sbin:/opt/go/bin"
cloud-init status --wait >/dev/null || true
if [[ "${1:-}" == prepare ]]; then
	lsm="$(cat /sys/kernel/security/lsm)"
	grep -qw bpf <<<"$lsm" && exit 0
	echo "GRUB_CMDLINE_LINUX=\"\$GRUB_CMDLINE_LINUX lsm=$lsm,bpf\"" >/etc/default/grub.d/99-lsm.cfg
	update-grub >/dev/null 2>&1
	exit 10
fi
apt-get update -qq
apt-get install -y -qq make clang libbpf-dev fsverity gcc pkg-config liburing-dev python3 >/dev/null
# Debian has bpftool in a package, and Ubuntu in the tools of its kernel
apt-get install -y -qq bpftool >/dev/null 2>&1 || apt-get install -y -qq linux-tools-generic "linux-tools-$(uname -r)" >/dev/null

# shellcheck source=/dev/null
. /etc/os-release
echo "$PRETTY_NAME, kernel $(uname -r), LSMs $(cat /sys/kernel/security/lsm)"
tune2fs -O verity "$(findmnt -no SOURCE /)" >/dev/null

mkdir -p /opt/go /root/source
tar -C /opt/go -xf /root/go.tar
tar -C /root/source -xf /root/source.tar
cd /root/source
make -s test-bpf
CGO_ENABLED=0 go build -buildvcs=false -trimpath -o build/identity-guard ./cmd/identity-guard
for suite in tcp io-uring; do
	timeout 300 bash "test/lab/$suite.sh" >"/root/$suite.log" 2>&1 || { tail -n 30 "/root/$suite.log"; echo "$suite: failed"; exit 1; }
	tail -n 1 "/root/$suite.log"
done
