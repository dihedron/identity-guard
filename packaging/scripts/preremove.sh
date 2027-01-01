#!/bin/sh
# Before the files go. The argument says whether it is for good: deb gives "remove",
# and rpm the number of versions that stay.
set -e
case "$1" in remove | 0) ;; *) exit 0 ;; esac
[ -d /run/systemd/system ] || exit 0
systemctl disable --now identity-guard-first-boot.service identity-guard.service
/usr/bin/identity-guard policy remove
