#!/usr/bin/env python3
"""Minimal RPKI-to-Router cache (RFC 6810 / 8210) for the lab. Serves a fixed ROA list.

  rtr.py ROAS.json [PORT]      ROAS.json: [["45.222.0.0/16", 24, 65000], ...]
"""
import ipaddress
import json
import socketserver
import struct
import sys

SESSION, SERIAL = 7, 1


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
        try:
            while True:
                version, kind, _, length = struct.unpack("!BBHI", self.recv(8))
                self.recv(length - 8)
                if version > 1:  # "unsupported protocol version": the client retries with 1
                    self.request.sendall(pdu(1, 10, 4, struct.pack("!II", 0, 0)))
                    return
                if kind == 1:  # serial query: the data never changes, so nothing new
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
                end = struct.pack("!I", SERIAL)
                if version == 1:
                    end += struct.pack("!III", 900, 90, 172800)
                self.request.sendall(out + pdu(version, 7, SESSION, end))
        except (ConnectionError, OSError):
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    server = Server(("0.0.0.0", int(sys.argv[2]) if len(sys.argv) > 2 else 3323), Handler)
    with open(sys.argv[1]) as f:
        server.roas = json.load(f)
    server.serve_forever()
