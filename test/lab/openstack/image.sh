#!/usr/bin/env bash
# shellcheck disable=SC2016 # the scripts in single quotes run on the guest
# Check 5 of .specs/acceptance.md: two new machines from images of a guest that has
# identity-guard. One has a configuration drive, and is closed from the beginning. The
# other has none, and identity-guard waits for cloud-init.
#
#   image.sh GUEST [drive|wait]     a guest that passed check.sh, with a drive of its own, or nobody
#                      gets into it after the first image. It is not of use afterwards
# shellcheck source=test/lab/openstack/lib.sh
. "$(dirname "$0")/lib.sh"
exec </dev/null
guest=$1
read -ra kinds <<<"${2:-drive wait}"
u=/usr/local/bin/unlisted
say() { echo "$(date +%T) $guest: $*"; }
on "$guest" sh -ec 'systemctl disable --quiet spire-agent; systemctl stop spire-agent; rm -rf /var/lib/spire/agent/*'
for kind in "${kinds[@]}"; do
	new=$guest-$kind
	[[ "$kind" == drive ]] || on "$guest" systemctl enable --quiet identity-guard-first-boot
	# a new machine has to get its keys from cloud-init: none is in the image. The last
	# command cuts the connection that runs it
	on "$guest" sh -ec 'cloud-init clean --logs --machine-id; rm -f /etc/ssh/ssh_host_*; find /root /home -name authorized_keys -delete; sync
		nohup sh -c "sleep 1; systemctl poweroff" >/dev/null 2>&1 &' || true
	cloud 'n=identity-guard
		for _ in $(seq 60); do [ "$(openstack server show "$n-$1" -f value -c status)" = SHUTOFF ] && break; sleep 3; done
		openstack server image create --name "$n-$2" --wait "$n-$1" >/dev/null' "$guest" "$new"
	cp "$state/$guest.user" "$state/$new.user"
	"$here/guest.sh" "$new" "$new" "${kind/wait/none}" bare
	status=$(on "$new" sh -c 'cloud-init status --long')
	grep -q "status: done" <<<"$status" || { echo "$status"; exit 1; }
	case "$kind" in
	drive) grep -qi configdrive <<<"$status" ;;
	wait) grep -qi 'openstack' <<<"$status" && ! grep -qi configdrive <<<"$status" ;;
	esac || { echo "$status"; exit 1; }
	on "$new" systemctl -q is-active identity-guard
	# when the policies came into force, and cloud-init began and ended its network stage
	read -r force began ended <<<"$(on "$new" sh -c 'for p in "identity-guard ActiveEnter" "cloud-init-local ExecMainStart" "cloud-init-network ActiveEnter"; do
		v=$(systemctl show "${p% *}" -p "${p#* }TimestampMonotonic" --value); [ "${v:-0}" != 0 ] || v=$(systemctl show cloud-init -p ActiveEnterTimestampMonotonic --value); echo "$v"; done' | tr '\n' ' ')"
	if [[ "$kind" == drive ]]; then [[ "$force" -lt "$began" ]]; else [[ "$force" -gt "$ended" ]]; fi || { say "$kind: in force at $force, cloud-init from $began to $ended"; exit 1; }
	if on "$new" journalctl -u identity-guard --no-pager -o cat | grep -E 'refused.*(python|cloud-init)'; then say "cloud-init was refused"; exit 1; fi
	code=0
	on "$new" $u -address 169.254.169.254:80 >/dev/null 2>&1 || code=$?
	[[ "$code" == 3 ]] || { say "$kind: root got $code"; exit 1; }
	say "5 passed: $kind: $(sed -n 's/^detail: *//p' <<<"$status" | head -n 1)"
	"$here/delete.sh" "$new"
	[[ "$kind" == wait ]] || {
		cloud 'openstack server start "identity-guard-$1"' "$guest"
		# its keys come again from cloud-init, for which it is a new machine as well
		ssh-keygen -q -f "$state/known_hosts" -R "$(address "$guest")" >/dev/null 2>&1
		until_ok 300 on "$guest" true
		on "$guest" cloud-init status --wait >/dev/null || true
	}
done
