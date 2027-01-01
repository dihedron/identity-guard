#!/usr/bin/env bash
# Makes the place where the service of the lab has its addresses of IPv6: a network
# namespace, which two cables connect with the virtual machine. So the service is not
# on the machine itself, as in a cloud. The link-local address is at both cables.
set -euo pipefail
if command -v nmcli >/dev/null; then
	# or it waits 45 seconds for DHCP on the cables, and then takes their addresses away
	printf '[keyfile]\nunmanaged-devices=interface-name:ig*\n' >/etc/NetworkManager/conf.d/identity-guard-lab.conf
	nmcli general reload
fi
ip netns add service
for i in 0 1; do
	ip link add "ig$i" type veth peer name "far$i" netns service
	ip link set "ig$i" up
	ip -n service link set "far$i" up
	ip -n service address add fe80::a9fe:a9fe/64 dev "far$i" nodad
done
ip address add fd00:6967::1/64 dev ig0 nodad
for a in 2 3; do ip -n service address add "fd00:6967::$a/64" dev far0 nodad; done
# until the kernel knows that nobody else has the addresses that it made
for _ in $(seq 50); do [[ -n "$(ip -6 address show tentative)" ]] || exit 0; sleep .2; done
echo "the addresses are not ready"
exit 1
