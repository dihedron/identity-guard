"""Echoes over TCP on the addresses of the lab, ports 18079 and 18080, until it is killed.

Those of IPv6, except ::1, are in the network namespace that addresses.sh makes.
"""
import ctypes
import socket
import socketserver
import threading

HERE = [f"127.0.0.{n}" for n in range(1, 8)] + ["::1"]
SERVICE = ["fd00:6967::2", "fd00:6967::3", "fe80::a9fe:a9fe%far0", "fe80::a9fe:a9fe%far1"]


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.sendall(b"g")
            while data := self.request.recv(4096):
                self.request.sendall(data)
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class Server6(Server):
    address_family = socket.AF_INET6


def listen(hosts):
    for host in hosts:
        for port in (18079, 18080):
            where = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0][4]
            server = (Server6 if ":" in host else Server)(where, Echo)
            threading.Thread(target=server.serve_forever, daemon=True).start()


listen(HERE)
with open("/run/netns/service") as namespace:
    # os.setns is new in Python 3.12, and Enterprise Linux 9 has an older one
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.setns(namespace.fileno(), 0) != 0:
        raise OSError(ctypes.get_errno(), "setns")
listen(SERVICE)
threading.Event().wait()
