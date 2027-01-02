#!/usr/bin/env bash
# shellcheck disable=SC2016 # the scripts in single quotes run on the guest
# Gets the logs of the night from the guests and judges them, also while it runs. With
# the word "end" it stops the load first, and measures the cost for other traffic again.
#
#   night-check.sh [end] GUEST...
# shellcheck source=test/lab/openstack/lib.sh
. "$(dirname "$0")/lib.sh"
exec </dev/null
log=$state/night end=
[[ "$1" != end ]] || { end=yes; shift; }
fetch() {
	mkdir -p "$log/$1"
	if [[ -n "$end" ]]; then
		on "$1" sh -ec 'systemctl -q is-active identity-guard
			for unit in ig-probe.service /etc/systemd/system/night-*.service; do systemctl disable --quiet --now "$(basename "$unit")"; done
			/usr/local/bin/night-cost with-after
			if command -v dpkg >/dev/null; then apt-get remove -y -qq identity-guard; else rpm -e identity-guard; fi >/dev/null 2>&1
			/usr/local/bin/night-cost without-after'
	fi
	on "$1" sh -c 'journalctl -u identity-guard -o short-unix --no-pager | grep -E "level=ERROR|panic|Failed|failed" >/var/log/night/errors
		journalctl -u spire-agent -o short-unix --no-pager | grep -E "attestation was successful|not permitted" >/var/log/night/agent; tar -C /var/log/night -cf - .' | tar -C "$log/$1" -xf -
}
for guest in "$@"; do fetch "$guest"; done
python3 "$here/night.py" "$log" "$@"
