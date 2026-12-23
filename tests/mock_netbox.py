#!/usr/bin/env python3
"""Tiny fake NetBox for tests: serves tests/fixtures/netbox.json, paginates, accepts PATCH.

  mock_netbox.py [--port N] [--fixture FILE] [--page 2] [--write-log FILE]
POST and PATCH work for the objects router discovery adopts; every write goes to the write log.
Prints the listening port on the first line. Requires token "testtoken".
"""
import argparse, json, os, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser()
ap.add_argument("--port", type=int, default=0)
ap.add_argument("--fixture", default=os.path.join(HERE, "fixtures", "netbox.json"))
ap.add_argument("--page", type=int, default=2, help="page size, small on purpose to test pagination")
ap.add_argument("--write-log", help="append every POST/PATCH here as a JSON line")
a = ap.parse_args()
with open(a.fixture) as f:
    DATA = json.load(f)
ROUTES = {"/api/dcim/devices/": "devices",
          "/api/plugins/routing/bgp/peer/": "peers",
          "/api/plugins/routing/bgp/scope/": "scopes",
          "/api/plugins/routing/bgp/router/": "routers",
          "/api/plugins/routing/objects/prefix-list/": "prefix_lists",
          "/api/plugins/routing/objects/prefix-list-entry/": "prefix_list_entries",
          "/api/ipam/prefixes/": "tagged_prefixes",
          "/api/ipam/ip-addresses/": "ip_addresses",
          "/api/ipam/asns/": "asns",
          "/api/ipam/rirs/": "rirs"}
# Which object a foreign key points at, so a write answers with nested objects like NetBox does.
FOREIGN = {"peers": {"peer": "ip_addresses", "source": "ip_addresses", "remote_as": "asns", "local_as": "asns"}}


def logged(method, path, body):
    if a.write_log:
        with open(a.write_log, "a") as f:
            f.write(json.dumps({"method": method, "path": path, "body": body}) + "\n")


def stored(key, body):
    """The posted values the way NetBox returns them, or None when a reference does not exist."""
    out = dict(body)
    for field, table in FOREIGN.get(key, {}).items():
        if isinstance(out.get(field), int):
            out[field] = next((r for r in DATA.get(table, []) if r["id"] == out[field]), None)
            if out[field] is None:
                return None
    if key == "peers":
        for field in ("scope",):
            if isinstance(out.get(field), int):
                out[field] = {"id": out[field]}
        if isinstance(out.get("status"), str):
            out["status"] = {"value": out["status"]}
    return out


class H(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

    def authed(self):
        if self.headers.get("Authorization") != "Token testtoken":
            self.send(403, {"detail": "bad token"}); return False
        return True

    def do_GET(self):
        if not self.authed(): return
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        key = ROUTES.get(u.path)
        if not key: return self.send(404, {"detail": "not found"})
        if key == "tagged_prefixes" and q.get("tag") == ["bgp-anycast"]:
            key = "anycast_prefixes"
        rows = DATA.get(key, [])
        if "name" in q: rows = [r for r in rows if r.get("name") in q["name"]]
        if "slug" in q: rows = [r for r in rows if r.get("slug") in q["slug"]]
        if "asn" in q: rows = [r for r in rows if str(r.get("asn")) in q["asn"]]
        if "address" in q: rows = [r for r in rows if r["address"].split("/")[0] == q["address"][0].split("/")[0]]
        off = int(q.get("offset", ["0"])[0]); lim = min(int(q.get("limit", ["50"])[0]), a.page)
        nxt = None
        if off + lim < len(rows):
            qq = {k: v for k, v in q.items() if k != "offset"}; qq["offset"] = [str(off + lim)]
            nxt = "http://127.0.0.1:%d%s?%s" % (self.server.server_port, u.path, urllib.parse.urlencode(qq, doseq=True))
        self.send(200, {"count": len(rows), "next": nxt, "results": rows[off:off + lim]})

    def do_PATCH(self):
        if not self.authed(): return
        n = int(self.headers.get("Content-Length", 0)); body = json.loads(self.rfile.read(n))
        base, _, oid = self.path.rstrip("/").rpartition("/")
        key = ROUTES.get(base + "/")
        logged("PATCH", self.path, body)
        for row in DATA.get(key, []):
            if row["id"] == int(oid):
                row.setdefault("custom_fields", {}).update(body.get("custom_fields", {}))
                new = stored(key, {k: v for k, v in body.items() if k != "custom_fields"})
                if new is None: return self.send(400, {"detail": "no such object"})
                row.update(new); return self.send(200, row)
        self.send(404, {})

    def do_POST(self):
        if not self.authed(): return
        n = int(self.headers.get("Content-Length", 0)); body = json.loads(self.rfile.read(n))
        key = ROUTES.get(self.path)
        if not key: return self.send(404, {"detail": "not found"})
        logged("POST", self.path, body)
        new = stored(key, body)
        if new is None: return self.send(400, {"detail": "no such object"})
        rows = DATA.setdefault(key, [])
        new["id"] = max([r["id"] for r in rows] + [100]) + 1
        rows.append(new); self.send(201, new)


srv = HTTPServer(("127.0.0.1", a.port), H)
print(srv.server_port, flush=True)
srv.serve_forever()
