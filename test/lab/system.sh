# shellcheck shell=bash
# What differs between the systems of the lab. The other scripts source it.

if command -v apt-get >/dev/null; then
	package=/root/identity-guard.deb
	tools() {
		apt-get update -qq
		apt-get install -y -qq gcc pkg-config liburing-dev python3 python3-yaml btrfs-progs dnsmasq-base >/dev/null
	}
	install_package() { dpkg -i "$package" >/dev/null; }
	remove_package() { apt-get remove -y -qq identity-guard >/dev/null; }
	# each parameter of the kernel is a file of GRUB
	add_parameter() {
		echo "GRUB_CMDLINE_LINUX=\"\$GRUB_CMDLINE_LINUX $1\"" >"/etc/default/grub.d/99-zz-${1%%=*}.cfg"
		update-grub >/dev/null 2>&1
	}
	remove_parameter() {
		rm "/etc/default/grub.d/99-zz-${1%%=*}.cfg"
		update-grub >/dev/null 2>&1
	}
else
	package=/root/identity-guard.rpm
	tools() {
		dnf install -y -q gcc pkgconf-pkg-config python3 python3-pyyaml e2fsprogs iproute dnsmasq >/dev/null
		dnf install -y -q --enablerepo=crb liburing-devel >/dev/null
	}
	install_package() { rpm -U --force "$package"; }
	remove_package() { rpm -e identity-guard; }
	add_parameter() { grubby --update-kernel=ALL --args="$1"; }
	remove_parameter() { grubby --update-kernel=ALL --remove-args="$1"; }
fi

# programs_disk gives /opt fs-verity. Enterprise Linux has XFS, or a GRUB that does not
# read ext4 with fs-verity: there it is a file system in a file, as the manual says.
programs_disk() {
	if command -v apt-get >/dev/null; then
		tune2fs -O verity "$(findmnt -no SOURCE /)" >/dev/null
		return
	fi
	truncate -s 1G /var/lib/programs.img
	mkfs.ext4 -q -b 4096 -O verity /var/lib/programs.img
	echo '/var/lib/programs.img /opt ext4 loop,nodev,nosuid 0 2' >>/etc/fstab
	systemctl daemon-reload
	mount /opt
	if command -v restorecon >/dev/null; then restorecon -R /opt; fi
}

# no_denials fails if SELinux refused something to identity-guard
no_denials() {
	[[ "$(getenforce 2>/dev/null || echo none)" == Enforcing ]] || return 0
	if journalctl --no-pager -o cat | grep -E 'avc: +denied.*identity-guard'; then return 1; fi
	echo "SELinux is enforcing, and refused nothing"
}
