#!/usr/bin/env bash
# shellcheck disable=SC2016 # the scripts in single quotes run on the DevStack
# Takes away what up.sh and guest.sh made, and puts Nova's configuration back. It touches
# only what is called identity-guard. The snapshot stays: whoever took it deletes it
# when the DevStack was seen to work.
# shellcheck source=test/lab/openstack/lib.sh
. "$(dirname "$0")/lib.sh"
exec </dev/null
for file in "$state"/*.address; do
	[[ ! -e "$file" ]] || "$here/delete.sh" "$(basename "$file" .address)"
done
cloud 'n=identity-guard
	for id in $(openstack image list --shared -f value -c ID -c Name | sed -n "s/ $n-.*//p"); do openstack image delete "$id"; done
	openstack router remove subnet $n $n; openstack router remove subnet $n $n-6
	openstack router delete $n; openstack network delete $n
	openstack security group delete $n; openstack keypair delete $n' || true
lxc exec devstack -- bash -ec 'if [ -e /etc/nova/nova.conf.before-identity-guard ]; then mv /etc/nova/nova.conf.before-identity-guard /etc/nova/nova.conf; systemctl restart devstack@n-api-meta; fi
	rm -f /etc/nova/identity-guard-ca.pem /etc/nova/identity-guard-nova.pem /etc/nova/identity-guard-nova.key /tmp/identity-guard.pub'
system 'openstack limit delete $(openstack limit list --project demo --resource-name image_size_total -f value -c ID)' || true
admin 'openstack user delete identity-guard-vendordata identity-guard-issuer' || true
lxc delete --force "$spire" || true
admin 'echo "left of it:"; for what in server image network router user keypair; do openstack $what list -f value | grep identity-guard; done; true'
