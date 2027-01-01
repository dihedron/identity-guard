# shellcheck shell=bash disable=SC2034 # the scripts that source it use them
# What the scripts of the acceptance share (.specs/acceptance.md). Everything that they
# make is called identity-guard, in the DevStack and beside it; the one thing that they
# change is the configuration of Nova's metadata service, which down.sh puts back.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
state="$repo/build/openstack" # keys, passwords, images and logs: git ignores it
me=identity-guard
spire=$me-spire # the machine with the issuer and SPIRE Server
spire_ip=10.245.0.20
cloud_ip=10.245.0.10
trust_domain=acceptance.test
release=0.1.1 # of openstack-spiffe
mkdir -p "$state/logs"
chmod 700 "$state"

lxc() { command lxc --project devstack "$@"; }
# cloud SCRIPT [ARG...]: on the DevStack, as its own user and the project demo
cloud() {
	local script=$1
	shift
	lxc exec devstack -- sudo -u stack -H bash -lc 'cd; source /opt/stack/devstack/openrc "${OS_WHO:-demo}" demo >/dev/null 2>&1; '"$script" - "$@" </dev/null
}
# admin SCRIPT [ARG...]: the same as the administrator
admin() {
	local script=$1
	shift
	lxc exec devstack -- sudo -u stack -H bash -lc 'cd; source /opt/stack/devstack/openrc admin admin >/dev/null 2>&1; '"$script" - "$@" </dev/null
}
# system SCRIPT [ARG...]: the same with the rights for the whole cloud, which limits need
system() {
	local script=$1
	shift
	lxc exec devstack -- sudo -u stack -H env OS_CLOUD=devstack-system-admin bash -lc "cd; $script" - "$@" </dev/null
}
# password NAME: made at the first use, and kept
password() {
	[[ -s "$state/$1.password" ]] || (umask 077 && openssl rand -hex 24 >"$state/$1.password")
	cat "$state/$1.password"
}
# put MACHINE PATH OWNER MODE: a file from standard input
put() { lxc exec "$1" -- sh -c 'install -o "${2%:*}" -g "${2#*:}" -m "$3" /dev/stdin "$1"' - "$2" "$3" "$4"; }
# address GUEST: its floating IP
address() { cat "$state/$1.address"; }
# on GUEST COMMAND...: over SSH, through the DevStack, as root
on() {
	local guest=$1
	shift
	ssh -q -i "$state/ssh" -o ProxyCommand="lxc --project devstack exec devstack -- nc %h %p" -o UserKnownHostsFile="$state/known_hosts" \
		-o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -o ServerAliveInterval=15 -o BatchMode=yes \
		"$(cat "$state/$guest.user")@$(address "$guest")" sudo "$(printf '%q ' "$@")"
}
# until_ok SECONDS COMMAND...
until_ok() {
	local end=$((SECONDS + $1))
	shift
	until "$@" >/dev/null 2>&1; do
		((SECONDS < end)) || { echo "gave up: $*" >&2; return 1; }
		sleep 3
	done
}
