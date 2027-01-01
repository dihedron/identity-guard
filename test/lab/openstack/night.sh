#!/usr/bin/env bash
# shellcheck disable=SC2016 # the scripts in single quotes run on the guest
# The night of .specs/acceptance.md: faults at random moments on guests that
# night-setup.sh prepared. It stops at the first wrong answer, and leaves the guests as
# they are then. night.py judges the logs, at any time.
#
#   night.sh SECONDS SEED GUEST...
#
# PACE=6 makes the pauses between the faults six times shorter, for a rehearsal.
# shellcheck source=test/lab/openstack/lib.sh
. "$(dirname "$0")/lib.sh"
exec </dev/null
begin=$EPOCHSECONDS end=$((EPOCHSECONDS + $1)) seed=$2 pace=${PACE:-1}
shift 2
log=$state/night
mkdir -p "$log"
: >"$log/faults"
: >"$log/lock"
if [[ -e "$log/stop" ]]; then mv "$log/stop" "$log/stop.before"; fi
note() { echo "$EPOCHSECONDS $*" >>"$log/faults"; }
stop() { echo "$EPOCHSECONDS $*" | tee -a "$log/stop"; }
going() { [[ ! -e "$log/stop" && $EPOCHSECONDS -lt $end ]]; }
# pause MIN MAX: seconds, but not beyond the end
pause() {
	local until=$((EPOCHSECONDS + $1 + RANDOM % ($2 - $1 + 1)))
	while going && ((EPOCHSECONDS < until)); do sleep 1; done
}
active() { on "$1" systemctl -q is-active identity-guard; }

# fault GUEST KIND
fault() {
	local before
	case $2 in
	kill) on "$1" systemctl kill -s KILL identity-guard ;;
	stop)
		on "$1" systemctl stop identity-guard
		pause 5 40
		on "$1" systemctl start identity-guard
		;;
	more | good) on "$1" sh -ec 'install -m 0600 "/root/$1.yaml" /etc/identity-guard/config.yaml; sync; systemctl restart identity-guard' - "$2" ;;
	broken)
		on "$1" sh -ec 'echo "destinations: [" >/etc/identity-guard/config.yaml; systemctl restart identity-guard'
		sleep $((12 + RANDOM % 30)) # before that systemd takes no start: five in ten seconds are its limit
		on "$1" sh -ec 'install -m 0600 /root/good.yaml /etc/identity-guard/config.yaml; sync; systemctl restart identity-guard'
		;;
	package) on "$1" sh -ec 'if command -v dpkg; then dpkg -i "$(ls /var/cache/identity-guard/*.deb)"; else rpm -U --force "$(ls /var/cache/identity-guard/*.rpm)"; fi >/dev/null 2>&1; sync' ;;
	update | sums) on "$1" /usr/local/bin/night-update "$2" ;;
	soft | hard)
		before=$(on "$1" cat /proc/sys/kernel/random/boot_id)
		# shellcheck disable=SC2329 # until_ok calls it
		again() { local now && now=$(on "$1" cat /proc/sys/kernel/random/boot_id) && [[ "$now" != "$before" ]]; }
		restart() { cloud 'openstack server reboot "--$2" --wait "identity-guard-$1" >/dev/null' "$1" "$2"; }
		restart "$1" "$2"
		if ! until_ok 200 again "$1"; then
			# Nova gives up if its own parts do not answer in time: then the guest still
			# runs as before, and this is no failure of the guest
			if [[ "$(on "$1" cat /proc/sys/kernel/random/boot_id)" == "$before" ]]; then
				echo "$EPOCHSECONDS $1 $2: Nova did not restart it" | tee -a "$log/repeated"
				restart "$1" "$2"
			fi
			until_ok 400 again "$1" || return 1
		fi
		on "$1" cloud-init status --wait >/dev/null || true
		;;
	esac
}
# faults GUEST: one after the other. A restart of a guest and a stop of the metadata
# service exclude each other, or cloud-init takes the guest for another machine.
faults() {
	local guest=$1 kind kinds=(kill stop more good broken package update sums soft hard)
	while pause $((30 / pace)) $((180 / pace)) && going; do
		kind=${kinds[RANDOM % ${#kinds[@]}]}
		exec 9<"$log/lock"
		[[ $kind != soft && $kind != hard ]] || flock -s 9
		note "$guest $kind begin"
		fault "$guest" "$kind" >>"$log/$guest.out" 2>&1 || stop "$guest: the fault $kind failed"
		until_ok 60 active "$guest" || stop "$guest: not active after $kind"
		note "$guest $kind end"
		exec 9<&-
		# the log may have some of an earlier run, too
		if on "$guest" sh -c 'awk -v begin="$1" "\$1 == \"WRONG\" && \$2 >= begin { print; found = 1 } END { exit !found }" /var/log/night/*.log' - "$begin" >>"$log/$guest.wrong"; then stop "$guest: a wrong answer after $kind"; fi
	done
}
# metadata: the service of the DevStack is away for a minute, about twice an hour
metadata() {
	while pause $((900 / pace)) $((2700 / pace)) && going; do
		exec 9<"$log/lock"
		flock 9
		note "all metadata begin"
		lxc exec devstack -- systemctl stop devstack@n-api-meta
		sleep 60
		lxc exec devstack -- systemctl start devstack@n-api-meta
		note "all metadata end"
		exec 9<&-
	done
}
note "all night begin seed=$seed"
number=0
for guest in "$@"; do
	number=$((number + 1))
	(RANDOM=$((seed + number)) && faults "$guest") &
done
(RANDOM=$seed && metadata) &
wait
note "all night end"
if [[ -e "$log/stop" ]]; then echo "stopped: $(cat "$log/stop")"; exit 1; fi
echo "the time is over, without a wrong answer after a fault"
