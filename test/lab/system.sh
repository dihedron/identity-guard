# shellcheck shell=bash
# What differs between the systems of the lab. The other scripts source it.

if command -v apt-get >/dev/null; then
	package=/root/identity-guard.deb
	tools() {
		apt-get update -qq
		apt-get install -y -qq gcc pkg-config liburing-dev python3 python3-yaml btrfs-progs xfsprogs dnsmasq-base >/dev/null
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
		dnf install -y -q gcc pkgconf-pkg-config python3 python3-pyyaml xfsprogs iproute dnsmasq rpm-build >/dev/null
		# version 8 has no io_uring
		[[ "$(rpm -E %rhel)" == 8 ]] || dnf install -y -q --enablerepo=crb liburing-devel >/dev/null
	}
	install_package() { rpm -U --force "$package"; }
	remove_package() { rpm -e identity-guard; }
	# The image of version 8 starts from a menu of GRUB with the parameters written out, and
	# not from what grubby changes, as a system from the distribution does.
	menu() {
		local file
		file="$(ls /boot/efi/EFI/*/grub.cfg)"
		[[ "$(rpm -E %rhel)" == 8 ]] && ! grep -q blscfg "$file" || return 0
		sed -i "$1" /etc/default/grub
		grub2-mkconfig -o "$file" >/dev/null 2>&1
	}
	add_parameter() {
		grubby --update-kernel=ALL --args="$1"
		menu "\$ a GRUB_CMDLINE_LINUX=\"\$GRUB_CMDLINE_LINUX $1\""
	}
	remove_parameter() {
		grubby --update-kernel=ALL --remove-args="$1"
		menu "/GRUB_CMDLINE_LINUX $1/d"
	}
fi

# no_denials fails if SELinux refused something to identity-guard
no_denials() {
	[[ "$(getenforce 2>/dev/null || echo none)" == Enforcing ]] || return 0
	if journalctl --no-pager -o cat | grep -E 'avc: +denied.*identity-guard'; then return 1; fi
	echo "SELinux is enforcing, and refused nothing"
}
