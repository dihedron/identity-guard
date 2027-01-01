#!/bin/sh
# After the files are there: a service that runs takes the new version, and the
# policies stay in force meanwhile.
set -e
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload
systemctl try-restart identity-guard.service || echo "identity-guard did not start again: see journalctl -u identity-guard; the policies of before stay in force" >&2
