#!/usr/bin/env bash
# shellcheck disable=SC2016 # the scripts in single quotes run on the DevStack
# Deletes a guest, its floating IP, and its image if it has one of its own.
#
#   delete.sh GUEST
# shellcheck source=test/lab/openstack/lib.sh
. "$(dirname "$0")/lib.sh"
exec </dev/null
cloud 'n="identity-guard-$1"
	openstack server delete --wait "$n" || true
	[ -z "$2" ] || openstack floating ip delete "$2" || true
	case "$1" in *-drive|*-wait) openstack image delete "$n" || true ;; esac' "$1" "$(cat "$state/$1.address" 2>/dev/null || true)"
rm -f "$state/$1.address" "$state/$1.user"
rm -rf "${state:?}/project-$1"
