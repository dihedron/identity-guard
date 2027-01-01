"""Echoes on 127.0.0.2, ports 18079 and 18080, over TCP, until it is killed."""
import socketserver
import threading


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


for port in (18079, 18080):
    threading.Thread(target=Server(("127.0.0.2", port), Echo).serve_forever, daemon=True).start()
threading.Event().wait()
