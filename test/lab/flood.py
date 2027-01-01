"""Asks for the protected address at many ports for three seconds.

Prints how often, and fails if it got through once.
"""
import errno
import socket
import time

count = 0
end = time.monotonic() + 3
while time.monotonic() < end:
    for port in range(1, 65535, 16):
        with socket.socket() as s:
            code = s.connect_ex(("127.0.0.2", port))
        count += 1
        if code != errno.EPERM:
            raise SystemExit(f"port {port}: {errno.errorcode.get(code, code)}")
print(count)
