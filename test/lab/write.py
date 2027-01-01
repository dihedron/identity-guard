"""Tries to write into a file in each ordinary way, and says which worked.

write.py PATH          prints "WAY written" or "WAY ERROR" for each
write.py PATH on       tries until SIGTERM, and fails as soon as one works
write.py PATH hold     opens it for writing, and holds it until SIGTERM
write.py cost PATH     the nanoseconds to open the file for reading and for writing
"""
import errno
import mmap
import os
import signal
import sys
import time


def opened(flags):
    """A way that opens the file and then writes its first byte once more."""

    def way(path):
        f = os.open(path, flags)
        try:
            os.write(f, b"\x7f")
        finally:
            os.close(f)

    return way


def mapped(path):
    """Writes the first byte in memory."""
    f = os.open(path, os.O_RDWR)
    try:
        with mmap.mmap(f, 1) as memory:
            memory[0] = 0x7F
    finally:
        os.close(f)


def truncated(path):
    """Cuts the file to the size that it has: nothing is lost if it works."""
    os.truncate(path, os.stat(path).st_size)


def emptied(path):
    """The only way that destroys the file, so it is the last."""
    os.close(os.open(path, os.O_RDONLY | os.O_TRUNC))


WAYS = {
    "write": opened(os.O_WRONLY),
    "update": opened(os.O_RDWR),
    "append": opened(os.O_WRONLY | os.O_APPEND),
    "memory": mapped,
    "truncate": truncated,
    "empty": emptied,
}


def attempt(way, path):
    try:
        WAYS[way](path)
    except OSError as e:
        return errno.errorcode[e.errno]
    return "written"


def cost(path, flags):
    rounds = 100000
    begin = time.perf_counter()
    for _ in range(rounds):
        os.close(os.open(path, flags))
    return int((time.perf_counter() - begin) / rounds * 1e9)


if sys.argv[1] == "cost":
    print("reading", cost(sys.argv[2], os.O_RDONLY), "writing", cost(sys.argv[2], os.O_WRONLY))
elif len(sys.argv) == 2:
    for name in WAYS:
        print(name, attempt(name, sys.argv[1]))
elif sys.argv[2] == "hold":
    held = os.open(sys.argv[1], os.O_WRONLY)
    print("held", flush=True)
    signal.pause()
else:
    done = []
    signal.signal(signal.SIGTERM, lambda *_: done.append(1))
    count = 0
    while not done:
        for name in WAYS:
            result = attempt(name, sys.argv[1])
            if result != "EPERM":
                sys.exit("%s: %s after %d attempts" % (name, result, count))
            count += 1
    print(count)
