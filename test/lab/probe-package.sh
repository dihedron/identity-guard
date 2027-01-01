# shellcheck shell=bash disable=SC2154 # whoever sources it sets them
# Makes and installs packages with a program whose sum identity-guard takes from them.
# Whoever sources it sets work, a folder, and package, a name that ends with the format of
# the system: .deb or .rpm. client is the program, build/client if nothing else is said.

# build VERSION SUM SCRIPT: a package with the program ig-probe. SUM is right or wrong, and
# its scripts are those of a package that knows identity-guard, or none
build() {
	local root="$work/$1" sum
	install -D -m 0755 "${client:-build/client}" "$root/usr/bin/ig-probe"
	echo "$1" >>"$root/usr/bin/ig-probe" # each version is another file
	sum="$(sha256sum "$root/usr/bin/ig-probe" | cut -d' ' -f1)"
	[[ "$2" == right ]] || sum="$(printf '%064d' 0)"
	mkdir -p "$root/usr/lib/identity-guard/sums.d" "$root/usr/lib/systemd/system"
	echo "$sum  /usr/bin/ig-probe" >"$root/usr/lib/identity-guard/sums.d/ig-probe"
	printf '[Service]\nExecStart=/usr/bin/ig-probe -hammer allowed\n' >"$root/usr/lib/systemd/system/ig-probe.service"
	: >"$work/before"
	: >"$work/script"
	if [[ "$3" == knows ]]; then
		echo 'systemctl stop ig-probe 2>/dev/null || true' >"$work/before"
		cat >"$work/script" <<-'SH'
			systemctl daemon-reload
			systemctl try-restart identity-guard 2>/dev/null || true
			systemctl start ig-probe
		SH
	fi
	if [[ "$package" == *.deb ]]; then
		mkdir "$root/DEBIAN"
		printf 'Package: ig-probe\nVersion: %s\nArchitecture: all\nMaintainer: lab\nDescription: lab\n' "$1" >"$root/DEBIAN/control"
		{ echo '#!/bin/sh'; cat "$work/script"; } >"$root/DEBIAN/postinst"
		{ echo '#!/bin/sh'; cat "$work/before"; } >"$root/DEBIAN/preinst"
		chmod 0755 "$root/DEBIAN/postinst" "$root/DEBIAN/preinst"
		dpkg-deb --root-owner-group --build "$root" "$work/$1.pkg" >/dev/null
	else
		cat >"$work/$1.spec" <<-SPEC
			%global debug_package %{nil}
			%global __os_install_post %{nil}
			Name: ig-probe
			Version: $1
			Release: 1
			Summary: lab
			License: lab
			AutoReqProv: no
			%description
			lab
			%install
			cp -a $root/. %{buildroot}/
			%files
			%attr(0755,root,root) /usr/bin/ig-probe
			%attr(0644,root,root) /usr/lib/identity-guard/sums.d/ig-probe
			%attr(0644,root,root) /usr/lib/systemd/system/ig-probe.service
			%pre
			$(cat "$work/before")
			%post
			$(cat "$work/script")
		SPEC
		rpmbuild --quiet -bb --define "_topdir $work/rpm" "$work/$1.spec" >"$work/rpmbuild.log" 2>&1 || { cat "$work/rpmbuild.log"; return 1; }
		mv "$work"/rpm/RPMS/*/ig-probe-"$1"-*.rpm "$work/$1.pkg"
	fi
}
# bring VERSION: installs the package
bring() {
	if [[ "$package" == *.deb ]]; then dpkg -i --force-downgrade "$work/$1.pkg" >/dev/null 2>"$work/err" || { cat "$work/err"; return 1; }
	else rpm -U --force --nosignature "$work/$1.pkg"; fi
}
