#!/usr/bin/env bash
# shellcheck disable=SC2016 # the scripts in single quotes run on the DevStack
# Prepares the DevStack for the acceptance: the issuer of tokens and SPIRE Server on a
# machine beside it, Nova's metadata service that knows the issuer, and a network, a key
# and the images for the guests. It can run again. down.sh takes all of it away.
# build/openstack/packages and images have the files, as README.md says.
# shellcheck source=test/lab/openstack/lib.sh
. "$(dirname "$0")/lib.sh"
exec </dev/null
grep -q "before-$me" <<<"$(lxc info devstack)" || { echo "take the snapshot before-$me of the DevStack first" >&2; exit 1; }

# a CA for the issuer and for the certificate that Nova shows it
cd "$state" || exit 1
if [[ ! -s ca.pem ]]; then
	umask 077
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=$me lab CA" -keyout ca.key -out ca.pem 2>/dev/null
	for who in "issuer serverAuth" "nova clientAuth"; do
		name=${who% *}
		openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$me $name" -keyout "$name.key" -out "$name.csr" 2>/dev/null
		openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca.key -days 30 -out "$name.pem" 2>/dev/null \
			-extfile <(printf 'extendedKeyUsage=%s\nsubjectAltName=IP:%s\n' "${who#* }" "$spire_ip")
	done
	ssh-keygen -q -t ed25519 -N '' -C "$me lab" -f ssh
	umask 002
fi

echo "users of the cloud"
for user in vendordata:service issuer:admin; do
	admin 'openstack user show "$1" >/dev/null 2>&1 && openstack user set --password "$2" "$1" || openstack user create --project service --password "$2" "$1" >/dev/null
		openstack role add --project service --user "$1" "$3"' "$me-${user%:*}" "$(password "${user%:*}")" "${user#*:}"
done
vendordata_id=$(admin 'openstack user show "$1" -f value -c id' "$me-vendordata")
project_id=$(admin 'openstack project show demo -f value -c id')
lxc exec devstack -- cat /opt/stack/data/ca-bundle.pem </dev/null >cloud-ca.pem

echo "the machine of the issuer and SPIRE Server"
if ! lxc info "$spire" >/dev/null 2>&1 </dev/null; then
	command lxc --project devstack init ubuntu:24.04 "$spire" --vm -s sidera-lab -n devstack0 -c limits.cpu=2 -c limits.memory=2GiB </dev/null
	lxc config device set "$spire" eth0 ipv4.address="$spire_ip" </dev/null
	lxc start "$spire" </dev/null
fi
until_ok 180 lxc exec "$spire" -- true
lxc exec "$spire" -- cloud-init status --wait </dev/null >/dev/null || true
version=$(cat spire.version)
for file in "packages/openstack-spire-issuer_${release}_linux_amd64.deb" "packages/openstack-server-plugin_${release}_linux_amd64.deb" "packages/spire-$version-linux-amd64-musl.tar.gz"; do
	lxc file push -q "$file" "$spire/root/" </dev/null
done
lxc exec "$spire" -- bash -ec 'dpkg -i /root/*.deb >/dev/null
	id spire >/dev/null 2>&1 || useradd --system --home-dir /var/lib/spire --shell /usr/sbin/nologin spire
	mkdir -p /opt/spire /etc/spire; install -d -o spire -g spire /var/lib/spire /var/lib/spire/server
	tar -xzf /root/spire-*.tar.gz -C /opt/spire --strip-components=1' </dev/null
etc=/etc/openstack-spire-issuer service=openstack-spire-issuer
put "$spire" $etc/tls.crt root:$service 0644 <issuer.pem
put "$spire" $etc/tls.key $service:$service 0600 <issuer.key
put "$spire" $etc/ca.pem root:$service 0644 <ca.pem
put "$spire" $etc/cloud-ca.pem root:$service 0644 <cloud-ca.pem
put "$spire" /etc/spire/ca.pem root:root 0644 <ca.pem
put "$spire" $etc/signer.yaml root:$service 0640 <<YAML
listen_addr: "0.0.0.0:8443"
tls_cert_path: "$etc/tls.crt"
tls_key_path: "$etc/tls.key"
replica_id: "$me"
keystone:
  allowed_users: ["$vendordata_id"]
  ca_cert_path: "$etc/cloud-ca.pem"
nova_lookup:
  enabled: true
attest:
  allowed_sources: ["$cloud_ip"]
  client_ca_path: "$etc/ca.pem"
YAML
put "$spire" $etc/signer.env root:$service 0640 <<ENV
OS_AUTH_URL=https://$cloud_ip/identity/v3
OS_USERNAME=$me-issuer
OS_PASSWORD=$(password issuer)
OS_USER_DOMAIN_NAME=Default
OS_PROJECT_NAME=service
OS_PROJECT_DOMAIN_NAME=Default
OS_REGION_NAME=RegionOne
OS_INTERFACE=public
ENV
put "$spire" /etc/spire/server.conf root:spire 0640 <<HCL
server {
  bind_address = "0.0.0.0"
  bind_port = "8081"
  socket_path = "/var/lib/spire/server/api.sock"
  trust_domain = "$trust_domain"
  data_dir = "/var/lib/spire/server"
  log_level = "INFO"
}
plugins {
  DataStore "sql" { plugin_data { database_type = "sqlite3", connection_string = "/var/lib/spire/server/datastore.sqlite3" } }
  KeyManager "disk" { plugin_data { keys_path = "/var/lib/spire/server/keys.json" } }
  NodeAttestor "openstack_iid" {
    plugin_cmd = "/usr/bin/openstack-server-plugin"
    plugin_checksum = "$(lxc exec "$spire" -- sha256sum /usr/bin/openstack-server-plugin </dev/null | cut -d' ' -f1)"
    plugin_data {
      jwks_url = "https://$spire_ip:8443/.well-known/jwks.json"
      jwks_ca_cert_path = "/etc/spire/ca.pem"
      allowed_project_ids = ["$project_id"]
    }
  }
}
HCL
put "$spire" /etc/systemd/system/spire-server.service root:root 0644 <<'UNIT'
[Unit]
After=network-online.target openstack-spire-issuer.service
Wants=network-online.target
[Service]
User=spire
ExecStart=/opt/spire/bin/spire-server run -config /etc/spire/server.conf
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
lxc exec "$spire" -- bash -ec "$service config check --signer $etc/signer.yaml
	systemctl daemon-reload; systemctl enable --quiet $service spire-server; systemctl restart $service spire-server" </dev/null

echo "Nova's metadata service"
lxc exec devstack -- bash -ec '[[ -e /etc/nova/nova.conf.before-identity-guard ]] || cp -p /etc/nova/nova.conf /etc/nova/nova.conf.before-identity-guard' </dev/null
for file in ca.pem nova.pem nova.key; do put devstack "/etc/nova/$me-$file" stack:root 0600 <"$file"; done
admin 'set +eu; source /opt/stack/devstack/inc/ini-config; f=/etc/nova/nova.conf
	iniset $f api vendordata_providers StaticJSON,DynamicJSON
	iniset $f api vendordata_dynamic_targets "openstack_iid@https://$1:8443/attest"
	iniset $f api vendordata_dynamic_ssl_certfile /etc/nova/identity-guard-ca.pem
	iniset $f api vendordata_dynamic_connect_timeout 5
	iniset $f api vendordata_dynamic_read_timeout 5
	for pair in auth_type=password auth_url=https://$2/identity/v3 username=identity-guard-vendordata "password=$3" user_domain_name=Default \
		project_name=service project_domain_name=Default cafile=/opt/stack/data/ca-bundle.pem \
		certfile=/etc/nova/identity-guard-nova.pem keyfile=/etc/nova/identity-guard-nova.key; do
		iniset $f vendordata_dynamic_auth "${pair%%=*}" "${pair#*=}"
	done' "$spire_ip" "$cloud_ip" "$(password vendordata)"
lxc exec devstack -- systemctl restart devstack@n-api-meta </dev/null

echo "network and images"
cloud 'n=identity-guard
	openstack network show $n >/dev/null 2>&1 || {
		openstack network create $n >/dev/null
		openstack subnet create $n --network $n --subnet-range 10.78.0.0/24 --dns-nameserver 1.1.1.1 --dns-nameserver 9.9.9.9 >/dev/null
		openstack subnet create $n-6 --network $n --ip-version 6 --ipv6-ra-mode slaac --ipv6-address-mode slaac --subnet-range fd00:6967:78::/64 >/dev/null
		openstack router create $n >/dev/null
		openstack router set $n --external-gateway public
		openstack router add subnet $n $n; openstack router add subnet $n $n-6
		openstack security group create $n >/dev/null
		openstack security group rule create $n --protocol tcp --dst-port 22 >/dev/null
		openstack security group rule create $n --protocol icmp >/dev/null
	}'
lxc exec devstack -- sudo -u stack tee /tmp/$me.pub <ssh.pub >/dev/null
cloud 'openstack keypair show identity-guard >/dev/null 2>&1 || openstack keypair create --public-key /tmp/identity-guard.pub identity-guard >/dev/null'
# DevStack gives a project 2 GB for all its images
system '[ -n "$(openstack limit list --project demo --resource-name image_size_total -f value -c ID)" ] ||
	openstack limit create --project demo --service glance --region RegionOne --resource-limit 20000 image_size_total >/dev/null'
for image in images/*; do
	name=$me-$(basename "${image%.*}")
	cloud 'openstack image show "$1" >/dev/null 2>&1' "$name" && continue
	lxc file push -q "$image" devstack/opt/stack/identity-guard.image --mode 0644 </dev/null
	cloud 'openstack image create "$1" --disk-format qcow2 --container-format bare --file /opt/stack/identity-guard.image >/dev/null' "$name"
	lxc exec devstack -- rm /opt/stack/identity-guard.image </dev/null
	echo "image $name"
done

echo "waiting for the first key of the issuer, which is published two minutes before its use"
until_ok 240 lxc exec devstack -- curl -sf --cacert /etc/nova/$me-ca.pem "https://$spire_ip:8443/readiness"
until_ok 60 lxc exec "$spire" -- /opt/spire/bin/spire-server healthcheck -socketPath /var/lib/spire/server/api.sock
lxc exec "$spire" -- /opt/spire/bin/spire-server bundle show -socketPath /var/lib/spire/server/api.sock </dev/null >bundle.pem
echo "up"
