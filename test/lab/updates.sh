#!/usr/bin/env bash
# A package updates an allowed program and brings its new sum: real packages of deb or
# rpm, made here. Only in a virtual machine of the lab: inside.sh runs it.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ "$(id -u)" == 0 ]] || { echo "run as root on a disposable Linux VM"; exit 1; }
# shellcheck source=test/lab/system.sh
. test/lab/system.sh

work="$(mktemp -d /root/updates.XXXXXX)"
# shellcheck source=test/lab/probe-package.sh
. test/lab/probe-package.sh
status() { local code=0; "$@" >/dev/null 2>&1 || code=$?; echo "$code"; }
probe() { status /usr/bin/ig-probe; }
# soon: the new program gets through, without any command, in some seconds
soon() {
	for i in $(seq 100); do
		[[ "$(probe)" == 0 ]] && { echo "SOON version $1 after $i tries"; return; }
		sleep .1
	done
	journalctl -u identity-guard --no-pager | tail -n 20
	return 1
}

build 1 right knows
build 2 right knows
build 3 right none
build 4 wrong none
build 5 right none
build 6 right none

systemctl reset-failed
install_package
install -D -m 0755 build/client /opt/identity-guard/constant
install -m 0755 build/client /root/agent
cat >/etc/identity-guard/config.yaml <<YAML
destinations: {echo: [{proto: tcp, address: 127.0.0.2, ports: [18080], local: true}]}
users: {root: {name: root}}
processes:
  probe: {path: /usr/bin/ig-probe, sha256: packaged}
  constant: {path: /opt/identity-guard/constant, sha256: $(sha256sum /root/agent | cut -d' ' -f1)}
policies:
  - {process: probe, user: root, destination: echo, action: allow}
  - {process: constant, user: root, destination: echo, action: allow}
YAML
systemctl is-active --quiet listen || systemd-run --quiet --unit=listen python3 "$PWD/test/lab/listen.py"
for _ in $(seq 50); do [[ "$(status /root/agent)" == 0 ]] && break; sleep .1; done
if identity-guard config check 2>"$work/err"; then exit 1; fi
grep 'no file in /usr/lib/identity-guard/sums.d has the sum of /usr/bin/ig-probe' "$work/err"

bring 1
identity-guard config check
systemctl start identity-guard
[[ "$(probe)" == 0 && "$(status /root/agent)" == 3 ]]
systemctl restart ig-probe
/root/agent -hammer denied >"$work/denied" 2>&1 &
denied=$!
/opt/identity-guard/constant -hammer allowed >"$work/allowed" 2>&1 &
allowed=$!

# the package knows identity-guard: its program is never refused
bring 2
[[ "$(probe)" == 0 ]]
sleep 1
systemctl is-active ig-probe
[[ "$(journalctl -u ig-probe --no-pager -o cat | grep -c 'operation not permitted')" == 0 ]]
systemctl stop ig-probe
echo "UPDATED by a package that restarts its service"

# the package knows nothing: identity-guard sees it by itself
bring 3
soon 3
# the policies are in force before the line about them is in the journal
told() { grep -q 'the packages have brought other sums: they are in force' <<<"$(journalctl -u identity-guard --no-pager -o cat)"; }
for _ in $(seq 50); do told && break; sleep .1; done
told
identity-guard policy show | tee "$work/show"
if grep -q 'changed since' "$work/show"; then exit 1; fi

# a wrong sum: the program is refused, and the rest stays as it is
bring 4
sleep 4
[[ "$(probe)" == 3 ]]
grep 'changed since, or the sum that a package brings' <<<"$(identity-guard policy show)"
systemctl is-active identity-guard
bring 5
soon 5

# a configuration that somebody is still writing does not come into force with a sum
cp /etc/identity-guard/config.yaml "$work/config.yaml"
echo "destinations: [" >/etc/identity-guard/config.yaml
bring 6
soon 6
mv "$work/config.yaml" /etc/identity-guard/config.yaml

# the service is stopped meanwhile: nothing starts it, and the next start takes the sum
systemctl stop identity-guard
bring 5
sleep 2
[[ "$(probe)" == 3 ]]
if systemctl is-active identity-guard; then exit 1; fi
systemctl start identity-guard
[[ "$(probe)" == 0 ]]

# the package manager is killed at any moment, and then runs again
for i in 1 2 3 4 5 6 7 8; do
	version=$((5 + i % 2))
	if [[ "$package" == *.deb ]]; then timeout -s KILL ".0$i" dpkg -i --force-downgrade "$work/$version.pkg" >/dev/null 2>&1 || true
	else timeout -s KILL ".0$i" rpm -U --force --nosignature "$work/$version.pkg" >/dev/null 2>&1 || true; fi
	got="$(probe)"
	[[ "$got" =~ ^(0|3|127)$ ]] || { echo "the program ended with $got after the kill"; ls -la /usr/bin/ig-probe*; /usr/bin/ig-probe; exit 1; }
	# a killed rpm 4.14 leaves locks in these files, and every other rpm waits for them
	find /var/lib/rpm -maxdepth 1 -name '__db.*' -delete 2>/dev/null || true
	# a child of dpkg may still run, and rpm names its files after the second of the clock
	for _ in 1 2 3 4 5; do
		sleep 1
		bring "$version" && break
	done
	soon "$version"
	[[ "$(tail -c 2 /usr/bin/ig-probe)" == "$version" ]]
done

kill "$allowed" "$denied"
wait "$allowed" || { cat "$work/allowed"; exit 1; }
wait "$denied" || { cat "$work/denied"; exit 1; }
echo "HAMMER $(cat "$work/allowed") times allowed, $(cat "$work/denied") times refused, and nothing else"
systemctl show identity-guard -p NRestarts | grep -x NRestarts=0
if journalctl -u identity-guard --no-pager -o cat | grep 'level=ERROR'; then exit 1; fi

# without the package the program has no policy, and the others keep theirs
if [[ "$package" == *.deb ]]; then dpkg -P ig-probe >/dev/null; else rpm -e ig-probe; fi
sleep 2
/opt/identity-guard/constant >/dev/null
[[ "$(status /root/agent)" == 3 ]]
remove_package
echo "Updates test passed"
