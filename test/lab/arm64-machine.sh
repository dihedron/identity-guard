#!/usr/bin/env bash
# Starts the emulated machine of arm64.sh, inside its container.
set -euo pipefail
cd /machine
ssh-keygen -q -t ed25519 -N '' -f key
printf '#cloud-config\ndisable_root: false\nssh_authorized_keys: ["%s"]\n' "$(cat key.pub)" >user-data
echo 'instance-id: identity-guard-arm64' >meta-data
cloud-localds seed.img user-data meta-data
qemu-img create -q -f qcow2 -b /work/debian-13-genericcloud-arm64.qcow2 -F qcow2 disk.qcow2 12G
cp /usr/share/AAVMF/AAVMF_VARS.fd vars.fd
exec qemu-system-aarch64 -M virt -cpu max,pauth-impdef=on -accel tcg,thread=multi -smp 4 -m 2G \
	-nographic -monitor none \
	-drive if=pflash,format=raw,readonly=on,file=/usr/share/AAVMF/AAVMF_CODE.fd \
	-drive if=pflash,format=raw,file=vars.fd \
	-drive if=virtio,file=disk.qcow2 -drive if=virtio,format=raw,file=seed.img \
	-netdev user,id=n,hostfwd=tcp::22-:22 -device virtio-net-pci,netdev=n,romfile=
