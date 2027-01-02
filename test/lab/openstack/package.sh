#!/usr/bin/env bash
# shellcheck disable=SC2016 # the scripts in single quotes run on the guest
# The plugin of SPIRE Agent comes from a package that brings its sum, and is updated while
# the agent runs: first by a package that knows identity-guard, then by one that does not.
#
#   package.sh GUEST    a guest that guest.sh made. Nobody else has a policy afterwards
# shellcheck source=test/lab/openstack/lib.sh
. "$(dirname "$0")/lib.sh"
guest=$1
run() { on "$guest" "$@" </dev/null; }
say() { echo "$(date +%T) $guest: $*"; }
on "$guest" sh -c 'cat >/usr/local/bin/unlisted; chmod 755 /usr/local/bin/unlisted' <"$repo/build/client"
on "$guest" sh -c 'cat >/root/probe-package.sh' <"$here/../probe-package.sh"
# tool COMMAND...: a function of probe-package.sh, for the plugin
tool() {
	run bash -ec 'work=/root/plugin client=/root/plugin.program name=openstack-agent-plugin service=spire-agent package=x.deb
		command -v dpkg >/dev/null || package=x.rpm
		. /root/probe-package.sh
		"$@"' - "$@"
}
run sh -ec 'rm -rf /root/plugin; mkdir /root/plugin; cp /usr/bin/openstack-agent-plugin /root/plugin.program
	command -v dpkg >/dev/null || command -v rpmbuild >/dev/null || dnf install -y -q rpm-build >/dev/null 2>&1'
tool build 1 right knows
tool build 2 right knows
tool build 3 right none
# the agent does not pin the program itself, and proves who it is at each start
on "$guest" sh -ec 'sed -i "/plugin_checksum/d; s|plugin_cmd = .*|plugin_cmd = \"/usr/bin/openstack-agent-plugin\"|" /etc/spire/agent.conf
	mkdir -p /etc/systemd/system/spire-agent.service.d; cat >/etc/systemd/system/spire-agent.service.d/package.conf; systemctl daemon-reload' <<'UNIT'
[Service]
ExecStartPre=/usr/bin/find /var/lib/spire/agent -mindepth 1 -delete
UNIT
tool bring 1
"$here/guard.sh" "$guest" packaged enforce >"$state/logs/$guest-packaged.log" 2>&1 || { tail -n 20 "$state/logs/$guest-packaged.log"; exit 1; }

# since SECOND PATTERN UNIT: how many lines of the unit have it
since() { run sh -c 'journalctl -u "$3" -o cat --no-pager --since "@$1" | grep -cE "$2" || true' - "$@"; }
identity() { [[ "$(since "$begin" 'attestation was successful' spire-agent)" -gt 0 ]]; }
in_force() { [[ "$(since "$begin" 'the packages have brought other sums: they are in force' identity-guard)" -gt 0 ]]; }
# proved WHAT: the agent got an identity since begin, and was not refused
proved() {
	until_ok 60 identity
	[[ "$(since "$begin" 'not permitted' spire-agent)" == 0 ]] || { say "$1: the agent was refused"; exit 1; }
	code=0
	run /usr/local/bin/unlisted -address 169.254.169.254:80 >/dev/null 2>&1 || code=$?
	[[ "$code" == 3 ]] || { say "$1: root got $code"; exit 1; }
	say "passed: $1"
}
now() { run date +%s; }
begin=$(now)
run systemctl restart spire-agent
proved "the plugin of the package gets through"
sleep 1
begin=$(now)
tool bring 2
proved "updated by a package that knows identity-guard, while the agent runs"
sleep 1
begin=$(now)
tool bring 3
until_ok 60 in_force
begin=$(now)
run systemctl restart spire-agent
proved "updated by a package that does not, and the agent started again"
