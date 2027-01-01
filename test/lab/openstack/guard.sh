#!/usr/bin/env bash
# Installs identity-guard on a guest with the module of sidera's library, from the
# packages in dist, and brings it to a configuration.
#
#   guard.sh GUEST metadata|names observe|enforce
#
# SIDERA is the sidera to use, LIBRARY the checkout of sidera-module-library.
# shellcheck source=test/lab/openstack/lib.sh
. "$(dirname "$0")/lib.sh"
exec </dev/null
guest=$1 config=$2 mode=$3
library=${LIBRARY:-$repo/../sidera-module-library}
project=$state/project-$guest
mkdir -p "$project/bin"
chmod 700 "$project"
rm -rf "${project:?}/identity-guard" "${project:?}/platform" "${project:?}/dist"
mkdir "$project/dist"
cp -R "$library/identity-guard" "$library/platform" "$project/"
cp "$repo"/dist/identity-guard_*_linux_amd64.{deb,rpm} "$project/dist/"
dpkg-deb --fsys-tarfile "$state/packages/openstack-agent-plugin_${release}_linux_amd64.deb" | tar -xO ./usr/bin/openstack-agent-plugin >"$project/bin/openstack-agent-plugin"
cp "$repo/build/client" "$project/bin/client"
chmod 755 "$project"/bin/*
install -m 600 "$state/ssh" "$project/guest.key"
install -m 600 "$library/lab/.state/devstack/secrets/ssh" "$project/cloud.key"
sed "s/MODE/$mode/" "$here/$config.yaml" >"$project/guard.yaml"
echo '{"version": 1, "plugins": []}' >"$project/sidera.lock"
cloud_key=$(sed -n 's/.*host_key = "\([^"]*\)".*/\1/p' "$library/lab/.state/devstack/fleet.star")
guest_key=$(on "$guest" cat /etc/ssh/ssh_host_ed25519_key.pub)
cat >"$project/fleet.star" <<STAR
group("identity-guard")
host("devstack", address = "$cloud_ip", user = "deploy", host_key = "$cloud_key", ssh_key = secret("file:cloud.key"))
host("$guest", address = "$(address "$guest")", user = "$(cat "$state/$guest.user")", become = "sudo", jump = "devstack", host_key = "$guest_key", ssh_key = secret("file:guest.key"), groups = ["identity-guard"])
STAR
package=$(basename "$project"/dist/*_linux_amd64.deb)
cd "$project"
"${SIDERA:-sidera}" course apply -f fleet.star -p config=guard.yaml -p restart=true \
	-p "package=dist/${package%_amd64.deb}_{arch}.{format}" identity-guard/install.star
