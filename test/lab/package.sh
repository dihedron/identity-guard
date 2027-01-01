#!/usr/bin/env bash
# The package, from its installation to a refusal in the journal, as the manual says.
# Only in a virtual machine of the lab: inside.sh runs it.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ "$(id -u)" == 0 ]] || { echo "run as root on a disposable Linux VM"; exit 1; }

# shellcheck source=test/lab/system.sh
. test/lab/system.sh

install_package
install -d -m 0755 /opt/identity-guard
install -m 0755 build/client /root/agent
install -m 0755 /root/agent /opt/identity-guard/agent
if identity-guard config check 2>/dev/null; then exit 1; fi # there is none yet
sum="$(sha256sum /opt/identity-guard/agent | cut -d' ' -f1)"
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

# refuses TYPE: the file system in /root/TYPE.img, which is neither ext4 nor XFS
refuses() {
	install -d -m 0755 "/opt/$1"
	mount "${@:2}" "/opt/$1"
	chmod 0755 "/opt/$1"
	install -m 0755 /root/agent "/opt/$1/agent"
	config "/opt/$1/agent"
	if identity-guard config check 2>/root/other.log; then echo "a program on $1 was accepted"; exit 1; fi
	grep 'neither ext4 nor XFS' /root/other.log
	umount "/opt/$1"
}
refuses tmpfs -t tmpfs none
if command -v mkfs.btrfs >/dev/null; then
	truncate -s 200M /root/btrfs.img
	mkfs.btrfs -q /root/btrfs.img
	refuses btrfs -o loop /root/btrfs.img
fi

# a program that loads shared libraries has to be meant
install -m 0755 "$(readlink -f "$(command -v sleep)")" /opt/identity-guard/shared
agent=$sum
sum="$(sha256sum /opt/identity-guard/shared | cut -d' ' -f1)"
config /opt/identity-guard/shared
if identity-guard config check 2>/root/other.log; then exit 1; fi
grep 'accept it with dynamic: true' /root/other.log
config /opt/identity-guard/shared ', dynamic: true'
identity-guard config check
sum=$agent
config /opt/identity-guard/agent ', dynamic: true'
if identity-guard config check 2>/root/other.log; then exit 1; fi
grep 'take out dynamic: true' /root/other.log

config /opt/identity-guard/agent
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
/opt/identity-guard/agent
python3 -c 'import socket, time
socket.socket().connect_ex(("127.0.0.2", 18080)); time.sleep(2)'
journalctl -u identity-guard --no-pager -o cat | grep "msg=refused user=root uid=0 program=$(readlink -f "$(command -v python3)")"
systemctl show identity-guard -p NRestarts | grep -x NRestarts=0
systemd-analyze security identity-guard --no-pager | tail -n 1

# a program of a package, where its package puts it: the package manager can replace it,
# and nobody can write into it
sed -i "s|^processes: {|&self: {path: /usr/bin/identity-guard, sha256: $(sha256sum /usr/bin/identity-guard | cut -d' ' -f1)}, |; s|^policies: \[|&{process: self, user: root, destination: echo, action: allow}, |" /etc/identity-guard/config.yaml
identity-guard config check
systemctl restart identity-guard
systemctl stop identity-guard # nobody can write to a program that runs, in any case
if (: >>/usr/bin/identity-guard) 2>/root/other.log; then echo "the program of a package was written"; exit 1; fi
grep 'Operation not permitted' /root/other.log
systemctl reset-failed identity-guard # that many starts are none of a real machine
systemctl start identity-guard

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
