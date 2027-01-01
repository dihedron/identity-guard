"""Echoes over TCP and UDP on the addresses of the lab, ports 18079 and 18080, until it is killed.

Over TCP it begins with a "g", and over UDP it answers "hello" with it. With the argument "here" it listens only on 127.0.0.0/8 and ::1, and on the addresses after it. Those of IPv6, except ::1, are in the network namespace that addresses.sh makes.
"""
import ctypes
import socket
import socketserver
import sys
import threading

HERE = [f"127.0.0.{n}" for n in range(1, 8)] + ["::1"]
SERVICE = ["fd00:6967::2", "fd00:6967::3", "fe80::a9fe:a9fe%far0", "fe80::a9fe:a9fe%far1"]


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.sendall(b"g")
            for data in iter(lambda: self.request.recv(4096), b""):
                self.request.sendall(data)
        except OSError:
            pass


class Datagram(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(b"g" if data == b"hello" else data, self.client_address)


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class Server6(Server):
    address_family = socket.AF_INET6


class DatagramServer(socketserver.ThreadingUDPServer):
    daemon_threads = True


class DatagramServer6(DatagramServer):
    address_family = socket.AF_INET6


def listen(hosts):
    for host in hosts:
        for port in (18079, 18080):
            where = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0][4]
            six = ":" in host
            for server in ((Server6 if six else Server)(where, Echo),
                           (DatagramServer6 if six else DatagramServer)(where, Datagram)):
                threading.Thread(target=server.serve_forever, daemon=True).start()


listen(HERE)
if sys.argv[1:2] == ["here"]:
    listen(sys.argv[2:])
    threading.Event().wait()
with open("/run/netns/service") as namespace:
    # os.setns is new in Python 3.12, and Enterprise Linux 9 has an older one
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.setns(namespace.fileno(), 0) != 0:
        raise OSError(ctypes.get_errno(), "setns")
listen(SERVICE)
threading.Event().wait()
