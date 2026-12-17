"""Controlled DNS and HTTPS services in the VM's isolated peer namespace."""
import http.server
import pathlib
import socketserver
import ssl
import struct
import threading
import time

ROOT = pathlib.Path("/root/fixture")
TARGETS = ("1.1.1.1", "8.8.8.8", "9.9.9.9", "192.0.2.2", "192.0.2.8")
ADDRESS = "93.184.216.34"


class Resolver(socketserver.StreamRequestHandler):
    def handle(self):
        while True:
            size = self.rfile.read(2)
            if not size:
                return
            query = self.rfile.read(int.from_bytes(size, "big"))
            end = query.index(b"\0", 12) + 1
            qname = query[12:end-1]
            record = query[end:end+2] == b"\x00\x01"
            with (ROOT / "queries").open("a") as log:
                print(self.server.server_address[0], qname.hex() or "00", file=log)
            if qname == b"\x07delayed\x07example":
                # Exceed the default UDP discard interval on patched Unbound releases.
                time.sleep(2.2)
            ttl = 2 if b"stale" in qname else 300
            response = query[:2] + struct.pack("!5H", 0x8180, 1, int(record), 0, 0) + query[12:end+4]
            if record:
                response += struct.pack("!HHHIH", 0xC00C, 1, 1, ttl, 4) + bytes(map(int, ADDRESS.split(".")))
            self.wfile.write(struct.pack("!H", len(response)) + response)


class Destination(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"fixture")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve():
    if not (ROOT / "test-only").exists():
        raise RuntimeError("Missing VM fixture")
    for address in (*TARGETS, ADDRESS):
        web = address == ADDRESS
        server = Server((address, 443 if web else 853), Destination if web else Resolver)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(ROOT / "server.crt", ROOT / "server.key")
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    while True:
        time.sleep(60)


if __name__ == "__main__":
    serve()
