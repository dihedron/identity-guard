#!/usr/bin/env bash
# shellcheck disable=SC2016 # the scripts in single quotes run on the guest
# Installs SPIRE Agent, with the released agent plugin of openstack-spiffe, on a guest.
# It asks the metadata service as the user spire, like any SPIRE Agent on an OpenStack.
#
#   agent.sh GUEST
# shellcheck source=test/lab/openstack/lib.sh
. "$(dirname "$0")/lib.sh"
guest=$1
format=deb
on "$guest" sh -c 'command -v dpkg' </dev/null >/dev/null || format=rpm
# send FILE PATH: to the guest, as root
send() { on "$guest" sh -c 'cat >"$1"' - "$2" <"$1"; }
send "$state/packages/openstack-agent-plugin_${release}_linux_amd64.$format" "/root/plugin.$format"
send "$state/packages/spire-$(cat "$state/spire.version")-linux-amd64-musl.tar.gz" /root/spire.tar.gz
on "$guest" sh -ec 'if [ "$1" = deb ]; then dpkg -i /root/plugin.deb; else rpm -U --replacepkgs /root/plugin.rpm; fi >/dev/null
	id spire >/dev/null 2>&1 || useradd --system --home-dir /var/lib/spire --shell /usr/sbin/nologin spire
	mkdir -p /opt/spire /etc/spire
	command -v tar >/dev/null || dnf install -y -q tar >/dev/null
	tar -xzf /root/spire.tar.gz -C /opt/spire --strip-components=1 --no-same-owner
	if command -v restorecon >/dev/null; then restorecon -R /opt/spire; fi' - "$format" </dev/null
send "$state/bundle.pem" /etc/spire/bundle.pem
on "$guest" sh -c 'cat >/etc/spire/agent.conf
	sum=$(sha256sum /usr/bin/openstack-agent-plugin | cut -d" " -f1)
	sed -i "s/SUM/$sum/" /etc/spire/agent.conf' <<HCL
agent {
  data_dir = "/var/lib/spire/agent"
  log_level = "INFO"
  server_address = "$spire_ip"
  server_port = "8081"
  socket_path = "/run/spire/agent/public/api.sock"
  trust_bundle_path = "/etc/spire/bundle.pem"
  trust_domain = "$trust_domain"
}
plugins {
  NodeAttestor "openstack_iid" {
    plugin_cmd = "/usr/bin/openstack-agent-plugin"
    plugin_checksum = "SUM"
    plugin_data {}
  }
  KeyManager "disk" { plugin_data { directory = "/var/lib/spire/agent" } }
  WorkloadAttestor "unix" { plugin_data {} }
}
HCL
on "$guest" sh -ec 'cat >/etc/systemd/system/spire-agent.service
	systemctl daemon-reload
	systemctl enable --quiet --now spire-agent' <<'UNIT'
[Unit]
After=network-online.target
Wants=network-online.target
[Service]
User=spire
StateDirectory=spire/agent
RuntimeDirectory=spire/agent/public
ExecStart=/opt/spire/bin/spire-agent run -config /etc/spire/agent.conf
Restart=on-failure
RestartSec=5s
[Install]
WantedBy=multi-user.target
UNIT
until_ok 120 on "$guest" /opt/spire/bin/spire-agent healthcheck -socketPath /run/spire/agent/public/api.sock </dev/null
