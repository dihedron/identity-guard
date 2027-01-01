#!/usr/bin/env bash
# shellcheck disable=SC2016 # the scripts in single quotes run elsewhere
# Makes a guest of the DevStack with SPIRE Agent and the agent plugin, and without
# identity-guard: check.sh sees first that everybody gets through.
#
#   guest.sh NAME IMAGE [drive]    IMAGE is a name from build/openstack/images; with
#                                  drive the guest has a configuration drive
# shellcheck source=test/lab/openstack/lib.sh
. "$(dirname "$0")/lib.sh"
exec </dev/null
name=$1 image=$2 drive=False
[[ "${3:-}" != drive ]] || drive=True
case "$image" in
debian*) user=debian ;;
ubuntu*) user=ubuntu ;;
alma*) user=almalinux ;;
rocky*) user=rocky ;;
*) user=$(cat "$state/$image.user") ;; # one that check.sh made of a guest
esac
echo "$user" >"$state/$name.user"
cloud 'set -e; n=identity-guard name="$1" image="$n-$2"
	openstack image show "$image" >/dev/null 2>&1 || image="$2" # one that the DevStack has
	# with a busy disk the copy of a large image breaks off now and then
	for try in 1 2 3; do
		if openstack server create --image "$image" --flavor ds2G --network $n --key-name $n --security-group $n --config-drive "$3" --wait "$n-$name" >/dev/null; then break; fi
		[ "$try" != 3 ] || exit 1
		openstack server delete --wait "$n-$name"
	done
	address=$(openstack floating ip create public --description "$n-$name" -f value -c floating_ip_address)
	openstack server add floating ip "$n-$name" "$address"
	echo "$address"' "$name" "$image" "$drive" | tail -n 1 >"$state/$name.address"
ssh-keygen -q -f "$state/known_hosts" -R "$(address "$name")" >/dev/null 2>&1 || true
until_ok 300 on "$name" true
on "$name" cloud-init status --wait >/dev/null || true
[[ "${4:-}" != bare ]] || exit 0

"$(dirname "$0")/agent.sh" "$name"
echo "guest $name: $(on "$name" sh -c '. /etc/os-release; echo "$PRETTY_NAME, $(uname -r)"')"
