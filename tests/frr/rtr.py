#!/usr/bin/env python3
"""Minimal RPKI-to-Router cache (RFC 6810 / 8210) for tests/frr. Serves a ROA list; send it SIGHUP to reload.

  rtr.py ROAS.json [PORT]      ROAS.json: [["45.222.0.0/16", 24, 65000], ...]
"""
import ipaddress
import json
import signal
import socketserver
import struct
import sys
import threading

SESSION = 7


def pdu(version, kind, field, body=b""):
    return struct.pack("!BBHI", version, kind, field, 8 + len(body)) + body


class Handler(socketserver.BaseRequestHandler):
    def recv(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.request.recv(n - len(buf))
            if not chunk:
                raise ConnectionError
            buf += chunk
        return buf

    def handle(self):
        self.server.clients.add(self.request)
        try:
            while True:
                version, kind, _, length = struct.unpack("!BBHI", self.recv(8))
                body = self.recv(length - 8)
                if version > 1:  # "unsupported protocol version": the client retries with 1
                    self.request.sendall(pdu(1, 10, 4, struct.pack("!II", 0, 0)))
                    return
                if kind == 1 and struct.unpack("!I", body)[0] != self.server.serial:
                    self.request.sendall(pdu(version, 8, 0))  # cache reset: the client asks for everything again
                    continue
                if kind == 1:
                    out = pdu(version, 3, SESSION)
                elif kind == 2:  # reset query: send everything
                    out = pdu(version, 3, SESSION)
                    for prefix, maxlen, asn in self.server.roas:
                        net = ipaddress.ip_network(prefix)
                        body = struct.pack("!BBBB", 1, net.prefixlen, maxlen, 0)
                        body += net.network_address.packed + struct.pack("!I", asn)
                        out += pdu(version, 4 if net.version == 4 else 6, 0, body)
                else:
                    return
                end = struct.pack("!I", self.server.serial)
                if version == 1:
                    end += struct.pack("!III", 900, 90, 172800)
                self.request.sendall(out + pdu(version, 7, SESSION, end))
        except (ConnectionError, OSError):
            pass
        finally:
            self.server.clients.discard(self.request)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    server = Server(("0.0.0.0", int(sys.argv[2]) if len(sys.argv) > 2 else 3323), Handler)
    server.clients, server.serial = set(), 0

    def load(*_):
        with open(sys.argv[1]) as f:
            server.roas = json.load(f)
        server.serial += 1
        for c in list(server.clients):
            c.sendall(pdu(1, 0, SESSION, struct.pack("!I", server.serial)))  # serial notify
    load()
    signal.signal(signal.SIGHUP, load)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    while True:
        signal.pause()
