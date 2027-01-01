#!/usr/bin/env bash
# The deb, from its installation to a refusal in the journal, as the manual says.
# Only in a virtual machine of the lab: inside.sh runs it.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ "$(id -u)" == 0 ]] || { echo "run as root on a disposable Linux VM"; exit 1; }

dpkg -i /root/identity-guard.deb
install -d -m 0755 /opt/metadata-clients
CGO_ENABLED=0 go build -buildvcs=false -o /root/agent ./test/lab/client
install -m 0755 /root/agent /opt/metadata-clients/agent
fsverity enable /opt/metadata-clients/agent
sum="$(sha256sum /opt/metadata-clients/agent | cut -d' ' -f1)"
# config PATH: the configuration with this path for the agent
config() {
	install -m 0600 /dev/stdin /etc/identity-guard/config.yaml <<-YAML
		destinations: {echo: [{proto: tcp, address: 127.0.0.2, ports: [18080], local: true}]}
		users: {root: {name: root}}
		processes: {agent: {path: $1, sha256: $sum}}
		policies: [{process: agent, user: root, destination: echo, action: allow}]
	YAML
}

systemd-run --quiet --unit=listen python3 "$PWD/test/lab/listen.py"

# on btrfs the kernel has another device number than stat
truncate -s 200M /root/btrfs.img
mkfs.btrfs -q /root/btrfs.img
install -d -m 0755 /opt/btrfs
mount -o loop /root/btrfs.img /opt/btrfs
chmod 0755 /opt/btrfs
install -m 0755 /root/agent /opt/btrfs/agent
fsverity enable /opt/btrfs/agent
config /opt/btrfs/agent
if identity-guard config check 2>/root/btrfs.log; then echo "a program on btrfs was accepted"; exit 1; fi
grep 'more than one device number' /root/btrfs.log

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
for _ in 1 2 3; do dpkg -i /root/identity-guard.deb >/dev/null; systemctl is-active identity-guard; done
kill "$hammer"
wait "$hammer" || { cat /root/hammer.log; exit 1; }
echo "UPGRADES $(cat /root/hammer.log) refusals, and nothing else"
[[ "$(journalctl -u identity-guard --no-pager -o cat | grep -c 'msg=enforcing')" -ge 7 ]]
apt-get remove -y -qq identity-guard >/dev/null
/root/agent
[[ -z "$(ls /sys/fs/bpf/identity-guard)" ]]
echo "Package test passed"
