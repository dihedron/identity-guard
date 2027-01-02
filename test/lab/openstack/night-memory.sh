#!/bin/sh
# Each minute: the time, the memory of the service in KiB, how long it runs in seconds,
# that of its tables in the kernel in bytes, and how many things it keeps there.
while sleep 60; do
	pid=$(systemctl show identity-guard -p MainPID --value)
	[ "$pid" != 0 ] && [ -r "/proc/$pid/status" ] || continue
	resident=$(sed -n 's/^VmRSS:[^0-9]*\([0-9]*\).*/\1/p' "/proc/$pid/status")
	tables=$(cat "/proc/$pid/fdinfo/"* 2>/dev/null | awk '/^memlock:/ { sum += $2 } END { print sum + 0 }')
	echo "$(date +%s) ${resident:-0} $(ps -o etimes= -p "$pid" | tr -d ' ') $tables $(find /sys/fs/bpf/identity-guard -type f | wc -l)"
done
