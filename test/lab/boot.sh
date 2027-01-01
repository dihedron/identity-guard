#!/usr/bin/env bash
# What is in force when the virtual machine starts. lab.sh runs it in steps, with a
# restart between them: each looks at what the restart brought, and prepares the next.
#
# A unit asks as soon as units may bring up the network. Nobody listens, so the
# client ends with 3 if it is refused, and with 4 if not. It asks before the network
# stage of cloud-init ends, after which a new machine starts the guard: later, the guard
# could come into force between its two programs.
set -euo pipefail
export PATH="$PATH:/usr/sbin"
[[ "$(id -u)" == 0 ]] || { echo "run as root on a disposable Linux VM"; exit 1; }
# shellcheck source=test/lab/system.sh
. /root/source/test/lab/system.sh
conf=/etc/identity-guard/config.yaml
clients=/opt/identity-guard

# expect AGENT OTHER: the two at this start
expect() {
	local got
	# --wait would do it, but systemd 239 of Enterprise Linux 8 does not have it
	for _ in $(seq 120); do
		case "$(systemctl is-system-running)" in running | degraded) break ;; esac
		sleep 1
	done
	got="$(cat /root/probe.log)"
	[[ "$got" == "agent $1 other $2" ]] || {
		echo "got \"$got\", want \"agent $1 other $2\""
		journalctl -b -u identity-guard -u identity-guard-first-boot -u probe --no-pager | tail -n 30
		exit 1
	}
	if journalctl -b --no-pager | grep -i 'ordering cycle'; then exit 1; fi
	echo "BOOT $step: $got"
}
step=$1
case "$step" in
0)
	install_package
	install -d -m 0755 "$clients"
	for name in agent other; do install -m 0755 /root/agent "$clients/$name.new"; mv "$clients/$name.new" "$clients/$name"; done
	sha256sum "$clients/agent" >/usr/lib/identity-guard/sums.d/agent # as if it came with a package
	cat >"$conf" <<-YAML
		destinations: {metadata: [{proto: tcp, address: 192.0.2.254, ports: [80]}]}
		users: {root: {name: root}}
		processes: {agent: {path: $clients/agent, sha256: packaged}}
		policies: [{process: agent, user: root, destination: metadata, action: allow}]
	YAML
	chmod 0600 "$conf"
	cat >/root/probe.sh <<-'SH'
		#!/bin/bash
		for name in agent other; do
			code=0
			/opt/identity-guard/$name -address 192.0.2.254:80 || code=$?
			printf '%s %s ' "$name" "$code"
		done | sed 's/ $//' >/root/probe.log
	SH
	cat >/etc/systemd/system/probe.service <<-'UNIT'
		[Unit]
		DefaultDependencies=no
		After=network-pre.target local-fs.target
		Before=network.target systemd-networkd.service NetworkManager.service cloud-init.service cloud-init-network.service
		[Service]
		Type=oneshot
		TimeoutStartSec=30
		ExecStart=/bin/bash /root/probe.sh
		[Install]
		WantedBy=multi-user.target
	UNIT
	systemctl daemon-reload
	systemctl enable identity-guard probe 2>/dev/null
	;;
1)
	expect 4 3
	systemctl is-active identity-guard
	identity-guard policy show
	if cat /root/agent >"$clients/agent"; then echo "the program was written"; exit 1; fi
	cmp /root/agent "$clients/agent"
	# nobody asked for the network before
	ready="$(systemctl show identity-guard -p ActiveEnterTimestampMonotonic --value)"
	for unit in systemd-networkd NetworkManager cloud-init-local; do
		began="$(systemctl show "$unit" -p ExecMainStartTimestampMonotonic --value)"
		[[ "$began" == 0 || "$began" -gt "$ready" ]] || { echo "$unit began before identity-guard was ready"; exit 1; }
	done
	cp "$conf" /root/good.yaml
	sed -i 's/sha256: packaged/sha256: '"$(printf '%064d' 0)"'/' "$conf"
	;;
2) # the sum was wrong
	expect 3 3
	cat /root/agent >"$clients/agent" # it can be repaired
	echo "destinations: [" >"$conf"
	;;
3) # the file could not be read
	expect 4 3
	grep -q 'the last good one is used' <<<"$(journalctl -b -u identity-guard --no-pager)"
	install -m 0600 /root/good.yaml "$conf"
	add_parameter identity_guard=off
	;;
4) # the way out
	expect 4 4
	if systemctl is-active identity-guard; then exit 1; fi
	remove_parameter identity_guard=off
	# a new machine, which has to wait for cloud-init
	systemctl enable identity-guard-first-boot 2>/dev/null
	mv /var/lib/cloud/data/instance-id /root/instance-id
	;;
5)
	expect 4 4
	systemctl is-active identity-guard
	code=0
	"$clients/other" -address 192.0.2.254:80 2>/dev/null || code=$?
	[[ "$code" == 3 && -s /var/lib/cloud/data/instance-id ]]
	;;
6) # the same machine again
	expect 4 3
	no_denials
	remove_package
	code=0
	"$clients/other" -address 192.0.2.254:80 2>/dev/null || code=$?
	[[ "$code" == 4 ]]
	echo "Boot test passed"
	;;
esac
