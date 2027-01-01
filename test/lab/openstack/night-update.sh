#!/bin/sh
# Installs another version of the package of ig-probe, whose sum identity-guard takes from
# it. With "update" the package knows identity-guard and does the rest itself; with "sums"
# it does not, and the program waits until identity-guard has seen the new sum.
#
#   night-update update|sums
set -e
now=$(tail -c 2 /usr/bin/ig-probe)
bring() {
	if command -v dpkg >/dev/null; then dpkg -i --force-downgrade "/root/probe/$1.pkg"; else rpm -U --force --nosignature "/root/probe/$1.pkg"; fi
}
if [ "$1" = update ]; then
	if [ "$now" = 1 ]; then bring 2; else bring 1; fi
else
	systemctl stop ig-probe
	sleep 1 # so that no report of before counts
	begin=$(date +%s)
	if [ "$now" = 3 ]; then bring 4; else bring 3; fi
	# the service says when the change is complete: until then the hooks of the policies
	# before are there too, and TCP is open some milliseconds before UDP
	tries=0
	until journalctl -u identity-guard -o cat --since "@$begin" --no-pager | grep -q 'the packages have brought other sums: they are in force'; do
		tries=$((tries + 1))
		[ "$tries" -lt 100 ] || { echo "the new sum is not in force"; exit 1; }
		sleep .1
	done
	systemctl start ig-probe
fi
systemctl is-active ig-probe
sync
