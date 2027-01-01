#!/usr/bin/env bash
# The package, from its installation to a refusal in the journal, as the manual says.
# Only in a virtual machine of the lab: inside.sh runs it.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ "$(id -u)" == 0 ]] || { echo "run as root on a disposable Linux VM"; exit 1; }

# shellcheck source=test/lab/system.sh
. test/lab/system.sh

install_package
install -d -m 0755 /opt/metadata-clients
install -m 0755 build/client /root/agent
install -m 0755 /root/agent /opt/metadata-clients/agent
if identity-guard config check 2>/dev/null; then exit 1; fi # there is none yet
identity-guard process seal /opt/metadata-clients/agent | tee /root/line
[[ "$(identity-guard process seal /opt/metadata-clients/agent)" == "$(cat /root/line)" ]] # once more is no error
sum="$(sha256sum /opt/metadata-clients/agent | cut -d' ' -f1)"
[[ "$(cat /root/line)" == "agent: {path: /opt/metadata-clients/agent, sha256: \"$sum\"}" ]]
# config PATH [MORE]: the configuration with this path for the agent
config() {
	cat >/etc/identity-guard/config.yaml <<-YAML
		destinations: {echo: [{proto: tcp, address: 127.0.0.2, ports: [18080], local: true}]}
		users: {root: {name: root}}
		processes: {agent: {path: $1, sha256: $sum${2:-}}}
		policies: [{process: agent, user: root, destination: echo, action: allow}]
	YAML
}

systemd-run --quiet --unit=listen python3 "$PWD/test/lab/listen.py"

# on btrfs the kernel has another device number than stat
if command -v mkfs.btrfs >/dev/null; then
	truncate -s 200M /root/btrfs.img
	mkfs.btrfs -q /root/btrfs.img
	install -d -m 0755 /opt/btrfs
	mount -o loop /root/btrfs.img /opt/btrfs
	chmod 0755 /opt/btrfs
	install -m 0755 /root/agent /opt/btrfs/agent
	if identity-guard process seal /opt/btrfs/agent 2>/root/btrfs.log; then echo "a program on btrfs was sealed"; exit 1; fi
	grep 'more than one device number' /root/btrfs.log
	config /opt/btrfs/agent
	if identity-guard config check 2>/root/btrfs.log; then echo "a program on btrfs was accepted"; exit 1; fi
	grep 'more than one device number' /root/btrfs.log
fi

# file systems that cannot seal a program, and the words for each
# refuses WORDS OPTIONS...: a file system that mkfs.ext4 makes with these options
refuses() {
	local words=$1
	shift
	truncate -s 0 /root/other.img
	truncate -s 64M /root/other.img
	mkfs.ext4 -q -F "$@" /root/other.img
	install -d -m 0755 /opt/other
	mount -o loop /root/other.img /opt/other || { echo "this kernel does not mount it: $*"; return 0; }
	install -m 0755 /root/agent /opt/other/agent
	if identity-guard process seal /opt/other/agent 2>/root/other.log; then echo "sealed with $*"; exit 1; fi
	umount /opt/other
	grep -e "$words" /root/other.log
}
refuses 'tune2fs -O verity' -b 4096 -O ^verity
refuses '-b 4096' -b 1024 -O verity
if [[ "$(findmnt -no FSTYPE /usr)$(findmnt -no FSTYPE /)" == xfs ]]; then
	if identity-guard process seal /usr/bin/true 2>/root/other.log; then exit 1; fi
	grep 'no fs-verity, as XFS' /root/other.log
fi

# a program that loads shared libraries has to be meant
install -m 0755 "$(readlink -f "$(command -v sleep)")" /opt/metadata-clients/shared
identity-guard process seal /opt/metadata-clients/shared 2>/dev/null | tee /root/shared
grep -q 'dynamic: true}$' /root/shared
agent=$sum
sum="$(sha256sum /opt/metadata-clients/shared | cut -d' ' -f1)"
config /opt/metadata-clients/shared
if identity-guard config check 2>/root/other.log; then exit 1; fi
grep 'accept it with dynamic: true' /root/other.log
config /opt/metadata-clients/shared ', dynamic: true'
identity-guard config check
sum=$agent
config /opt/metadata-clients/agent ', dynamic: true'
if identity-guard config check 2>/root/other.log; then exit 1; fi
grep 'take out dynamic: true' /root/other.log

config /opt/metadata-clients/agent
identity-guard config check

# a unit that starts after it finds the policy in force
cat >/etc/systemd/system/later.service <<'UNIT'
[Unit]
Requires=identity-guard.service
After=identity-guard.service
[Service]
Type=oneshot
ExecStart=/bin/sh -c '/root/agent >/root/later.log 2>&1; echo "status $?" >>/root/later.log'
UNIT
systemctl daemon-reload
for _ in 1 2 3; do
	systemctl start later.service || { journalctl -u identity-guard --no-pager | tail -n 20; exit 1; }
	grep -q 'status 3' /root/later.log || { cat /root/later.log; exit 1; }
	systemctl stop identity-guard
done
systemctl enable --now identity-guard
/opt/metadata-clients/agent
python3 -c 'import socket, time
socket.socket().connect_ex(("127.0.0.2", 18080)); time.sleep(2)'
journalctl -u identity-guard --no-pager -o cat | grep "msg=refused user=root uid=0 program=$(readlink -f "$(command -v python3)")"
systemctl show identity-guard -p NRestarts | grep -x NRestarts=0
systemd-analyze security identity-guard --no-pager | tail -n 1

# an upgrade leaves no gap, and a removal leaves nothing
/root/agent -hammer denied >/root/hammer.log 2>&1 &
hammer=$!
for _ in 1 2 3; do install_package; systemctl is-active identity-guard; done
kill "$hammer"
wait "$hammer" || { cat /root/hammer.log; exit 1; }
echo "UPGRADES $(cat /root/hammer.log) refusals, and nothing else"
[[ "$(journalctl -u identity-guard --no-pager -o cat | grep -c 'msg=enforcing')" -ge 7 ]]
# the service has fewer rights than root here, and must see all the same that the old policies go
if journalctl -u identity-guard --no-pager -o cat | grep 'level=ERROR'; then exit 1; fi
remove_package
/root/agent
[[ -z "$(ls /sys/fs/bpf/identity-guard)" ]]
echo "Package test passed"
