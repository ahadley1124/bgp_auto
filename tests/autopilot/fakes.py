"""Local stand-ins with TLS: a Proxmox that checks every call against the real API schema, and a small NetBox."""
import base64
import copy
import datetime
import hashlib
import ipaddress
import json
import os
import re
import shutil
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)


def ssh_key(seed, comment="fixture@example.net"):
    """A well-formed ed25519 public key that belongs to nobody."""
    kind, raw = b"ssh-ed25519", hashlib.sha256(seed.encode()).digest()
    blob = struct.pack(">I", len(kind)) + kind + struct.pack(">I", 32) + raw
    return "ssh-ed25519 %s %s" % (base64.b64encode(blob).decode(), comment)


KEY_SITE, KEY_CUSTOMER = ssh_key("site default", "site@example.net"), ssh_key("customer", "customer@example.net")


class Tls(object):
    """A throwaway CA and a certificate for 127.0.0.1."""
    _dir = None

    @classmethod
    def get(cls):
        if cls._dir is None:
            d = cls._dir = tempfile.mkdtemp(prefix="autopilot-tls-")
            import atexit
            atexit.register(shutil.rmtree, d, True)

            def ssl_(*args):
                subprocess.run(["openssl"] + list(args), cwd=d, check=True, capture_output=True)
            for ca in ("ca", "other-ca"):
                ssl_("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", ca + ".key", "-out", ca + ".pem", "-days", "2", "-subj", "/CN=" + ca,
                     "-addext", "keyUsage=critical,keyCertSign,cRLSign")
            ssl_("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=fixture")
            with open(os.path.join(d, "ext"), "w") as f:
                f.write("subjectAltName=IP:127.0.0.1\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
            ssl_("x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.pem", "-days", "2", "-extfile", "ext")
        return cls._dir


class Server(object):
    """Subclasses answer in handle(method, path, query, body, headers) -> (code, object, extra headers)."""

    def start(self):
        outer = self
        self.lock, self.calls = threading.RLock(), []

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def answer(self):
                u = urllib.parse.urlsplit(self.path)
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                with outer.lock:
                    outer.calls.append((self.command, urllib.parse.unquote(u.path)))
                    try:
                        code, obj, extra = outer.handle(self.command, urllib.parse.unquote(u.path), urllib.parse.parse_qs(u.query), raw, self.headers)
                    except Drop:
                        self.close_connection = True
                        return
                data = b"" if obj is None else json.dumps(obj).encode()
                self.send_response(code)
                for k, v in dict({"Content-Type": "application/json", "Content-Length": str(len(data))}, **(extra or {})).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)
            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = answer
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.srv.daemon_threads = True
        d, ctx = Tls.get(), ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(os.path.join(d, "srv.pem"), os.path.join(d, "srv.key"))
        self.srv.socket = ctx.wrap_socket(self.srv.socket, server_side=True)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "https://127.0.0.1:%d" % self.srv.server_port
        self.ca = os.path.join(d, "ca.pem")
        return self

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()

    def writes(self):
        return [c for c in self.calls if c[0] != "GET"]


class Drop(Exception):
    """Close the connection without an answer."""


# ---------------------------------------------------------------- Proxmox

PRIVS_ALL = {"/": ["Sys.Audit", "VM.Audit", "Datastore.Audit", "SDN.Audit", "Pool.Audit", "Sys.Syslog", "Mapping.Audit"],
             "/pool/built": ["VM.Allocate", "VM.Audit", "VM.Clone", "VM.Config.CPU", "VM.Config.Cloudinit", "VM.Config.Disk", "VM.Config.Memory", "VM.Config.HWType",
                             "VM.Config.Network", "VM.Config.Options", "VM.PowerMgmt", "VM.GuestAgent.Audit"],
             "/vms/9000": ["VM.Clone", "VM.Audit"],
             "/storage/local-zfs": ["Datastore.AllocateSpace", "Datastore.Audit"], "/sdn/zones/localnetwork": ["SDN.Use"]}
TOKEN = "builder@pve!fixture=00000000-0000-0000-0000-000000000000"
NEEDS = {"cores": "VM.Config.CPU", "sockets": "VM.Config.CPU", "memory": "VM.Config.Memory", "onboot": "VM.Config.Options", "agent": "VM.Config.Options",
         "tags": "VM.Config.Options", "description": "VM.Config.Options", "ciuser": "VM.Config.Cloudinit", "sshkeys": "VM.Config.Cloudinit",
         "nameserver": "VM.Config.Network", "searchdomain": "VM.Config.Network", "ipconfig": "VM.Config.Network", "net": "VM.Config.Network"}


class FakeProxmox(Server):
    """Behaves like Proxmox VE 9 for the calls the builder makes. Any other call, any unknown parameter, fails."""

    def __init__(self):
        with open(os.path.join(HERE, "pve_api.json")) as f:
            self.api = json.load(f)["calls"]
        self.privs = copy.deepcopy(PRIVS_ALL)
        self.vms = {9000: self.vm("debian-13", template=1, config={
            "boot": "order=scsi0", "scsi0": "local-zfs:base-9000-disk-0,size=3G", "ide2": "local-zfs:vm-9000-cloudinit,media=cdrom",
            "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0", "agent": "enabled=1", "memory": "1024", "cores": 1})}
        self.bridges = {"vmbr0": 1, "vmbr1": 1, "vmbr9": 0}
        self.memory, self.cpus, self.free = 65536, 16, 500
        self.tasks, self.clone_polls, self.clone_result, self.boot_polls, self.agent_answers = {}, 0, "OK", 0, True
        self.fail = {}          # "POST clone" -> (code, text) or "drop" (do it, then lose the answer)

    @staticmethod
    def vm(name, node="pve1", kind="qemu", status="stopped", memory=1024, template=0, config=None, pool=None):
        return {"name": name, "node": node, "type": kind, "status": status, "maxmem": memory * 2 ** 20, "template": template, "config": dict(config or {}), "pool": pool}

    def may(self, vmid, priv):
        paths = ["/", "/vms", "/vms/%s" % vmid]
        if vmid in self.vms and self.vms[vmid]["pool"]:
            paths.append("/pool/" + self.vms[vmid]["pool"])
        return any(priv in self.privs.get(p, []) for p in paths)

    def handle(self, method, path, query, raw, headers):
        def no(code, text):
            return code, {"data": None, "message": text}, None
        if headers.get("Authorization") != "PVEAPIToken=" + TOKEN:
            return no(401, "no ticket")
        if not path.startswith("/api2/json/"):
            return no(501, "no such path")
        path = path[len("/api2/json"):]
        hit = None
        for call in self.api:
            m, tmpl = call.split(" ")
            rx = re.sub(r"\{(\w+)\}", lambda x: "(?P<%s>[^/]+)" % x.group(1), tmpl)
            got = re.fullmatch(rx, path)
            if m == method and got:
                hit = (call, got.groupdict())
        if not hit:
            raise AssertionError("the builder called %s %s, which it must never do" % (method, path))
        call, args = hit
        params = {k: v[0] for k, v in (query if method == "GET" else urllib.parse.parse_qs(raw.decode(), keep_blank_values=True)).items()}
        bad = self.check_params(call, dict(params, **args))
        if bad:
            return no(400, "Parameter verification failed. %s" % bad)
        short = "%s %s" % (method, path.split("/")[-1])
        trouble = self.fail.pop(short, None)
        if trouble and trouble != "drop":
            return no(*trouble)
        code, data = getattr(self, "do_" + re.sub(r"\W+", "_", re.sub(r"\{\w+\}/?", "", call)).strip("_").lower())(args, params)
        if trouble == "drop":
            raise Drop()
        return (code, {"data": data}, None) if code == 200 else no(code, data)

    def check_params(self, call, params):
        spec = self.api[call]["parameters"]
        for k, v in params.items():
            s = spec.get(k) or spec.get(re.sub(r"\d+$", "[n]", k))
            if s is None:
                return "%s: property is not defined in schema" % k
            if s.get("type") == "integer" and not re.fullmatch(r"-?\d+", v) or s.get("type") == "boolean" and v not in ("0", "1"):
                return "%s: type check failed" % k
            if "enum" in s and v not in s["enum"] or "maxLength" in s and len(v) > s["maxLength"]:
                return "%s: not allowed" % k
            if "pattern" in s and not re.fullmatch(s["pattern"], v):
                return "%s: value does not match the regex pattern" % k
            if s.get("format") == "dns-name" and not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*", v):
                return "%s: value does not look like a valid DNS name" % k
            if s.get("format") == "urlencoded" and re.search(r"[^-/a-zA-Z0-9_.!~*'()%]", v):
                return "%s: invalid urlencoded string" % k
        missing = [k for k, s in spec.items() if not s.get("optional") and k not in params and "[n]" not in k]
        return "%s: property is missing and it is not optional" % missing[0] if missing else None

    # ---- tasks
    def task(self, kind, act, polls=0, result="OK"):
        upid = "UPID:pve1:%08X:%08X:6766AAAA:%s::builder@pve!fixture:" % (len(self.tasks) + 1, 1, kind)
        self.tasks[upid] = {"polls": polls, "act": act, "result": result, "done": False}
        if polls == 0:
            self.finish(upid)
        return upid

    def finish(self, upid):
        t = self.tasks[upid]
        if not t["done"]:
            t["done"] = True
            t["act"](t["result"] == "OK")

    def do_get_nodes_tasks_status(self, a, p):
        t = self.tasks.get(a["upid"])
        if not t:
            return 500, "no such task"
        if not t["done"]:
            t["polls"] -= 1
            if t["polls"] > 0:
                return 200, {"status": "running", "upid": a["upid"]}
            self.finish(a["upid"])
        return 200, {"status": "stopped", "exitstatus": t["result"], "upid": a["upid"]}

    # ---- reading
    def do_get_cluster_nextid(self, a, p):
        used = "vmid" in p and int(p["vmid"]) in self.vms
        return (400, "vmid: VM %s already exists" % p["vmid"]) if used else (200, p.get("vmid", "100"))

    def do_get_cluster_resources(self, a, p):
        out = []
        for i, v in sorted(self.vms.items()):
            if self.may(i, "VM.Audit"):
                r = {k: x for k, x in v.items() if k != "config" and x is not None}
                r.update(vmid=i, id="%s/%d" % (v["type"], i))
                if v["config"].get("lock"):
                    r["lock"] = v["config"]["lock"]
                out.append(r)
        return 200, out

    def do_get_access_permissions(self, a, p):
        return 200, {path: {x: 1 for x in privs} for path, privs in self.privs.items()}

    def do_get_nodes_status(self, a, p):
        return 200, {"memory": {"total": self.memory * 2 ** 20, "used": 0, "free": self.memory * 2 ** 20}, "cpuinfo": {"cpus": self.cpus}}

    def do_get_nodes_network(self, a, p):
        return 200, [{"iface": n, "type": "bridge", "active": up} for n, up in self.bridges.items()]

    def do_get_nodes_storage_status(self, a, p):
        if a["storage"] != "local-zfs":
            return 500, "storage '%s' does not exist" % a["storage"]
        return 200, {"avail": self.free * 2 ** 30, "total": 2 ** 40, "active": 1, "enabled": 1, "content": "images,rootdir", "type": "zfspool"}

    def find(self, a):
        v = self.vms.get(int(a["vmid"]))
        return v if v and v["node"] == a["node"] else None

    def do_get_nodes_qemu_config(self, a, p):
        v = self.find(a)
        if not v:
            return 500, "Configuration file 'nodes/pve1/qemu-server/%s.conf' does not exist" % a["vmid"]
        if not self.may(int(a["vmid"]), "VM.Audit"):
            return 403, "Permission check failed"
        return 200, dict(v["config"], name=v["name"], digest=self.digest(v))

    do_get_nodes_lxc_config = do_get_nodes_qemu_config

    @staticmethod
    def digest(v):
        return hashlib.sha1(json.dumps(v["config"], sort_keys=True).encode()).hexdigest()

    def do_get_nodes_qemu_status_current(self, a, p):
        v = self.find(a)
        return (200, {"status": v["status"], "vmid": int(a["vmid"])}) if v else (500, "does not exist")

    def do_get_nodes_qemu_agent_network_get_interfaces(self, a, p):
        v = self.find(a)
        if not self.may(int(a["vmid"]), "VM.GuestAgent.Audit"):
            return 403, "Permission check failed (/vms/%s, VM.GuestAgent.Audit)" % a["vmid"]
        v["polls"] = v.get("polls", self.boot_polls) - 1
        if v["status"] != "running" or not self.agent_answers or v["polls"] >= 0:
            return 500, "QEMU guest agent is not running"
        ips = [x.split("=")[1].split("/")[0] for k, c in v["config"].items() if k.startswith("ipconfig") for x in c.split(",") if x.startswith(("ip=", "ip6="))]
        return 200, {"result": [{"name": "lo", "ip-addresses": [{"ip-address": "127.0.0.1", "prefix": 8}]},
                                {"name": "eth0", "ip-addresses": [{"ip-address": i} for i in ips] + [{"ip-address": "fe80::1%eth0"}]}]}

    # ---- writing
    def do_post_nodes_qemu_clone(self, a, p):
        src, new = int(a["vmid"]), int(p["newid"])
        if not self.may(src, "VM.Clone") or "VM.Allocate" not in self.privs.get("/pool/%s" % p.get("pool"), []):
            return 403, "Permission check failed"
        if "Datastore.AllocateSpace" not in self.privs.get("/storage/%s" % p.get("storage"), []):
            return 403, "Permission check failed (/storage/%s, Datastore.AllocateSpace)" % p.get("storage")
        if new in self.vms:
            return 500, "unable to create VM %d: config file already exists" % new
        tmpl = self.vms[src]
        self.vms[new] = self.vm("VM %d" % new, config={"lock": "clone"}, pool=p.get("pool"))

        def done(ok):
            if not ok:
                del self.vms[new]
                return
            cfg = {k: v.replace("base-%d" % src, "vm-%d" % new).replace("vm-%d-cloudinit" % src, "vm-%d-cloudinit" % new) if isinstance(v, str) else v
                   for k, v in tmpl["config"].items()}
            cfg["description"] = urllib.parse.unquote(p.get("description", "")) + "\n"
            self.vms[new] = self.vm(p.get("name") or "Copy", config=cfg, pool=p.get("pool"), memory=int(cfg.get("memory", 512)))
        return 200, self.task("qmclone:%d" % src, done, self.clone_polls, self.clone_result)

    def do_post_nodes_qemu_config(self, a, p):
        i, v = int(a["vmid"]), self.find(a)
        for k in p:
            base = re.sub(r"\d+$", "", k)
            if k in ("digest", "delete"):
                continue
            if not self.may(i, NEEDS[base]):
                return 403, "Permission check failed (%s)" % NEEDS[base]
        if p.get("digest") and p["digest"] != self.digest(v):
            return 500, "detected modified configuration - file changed by other user? Try again."
        for k in filter(None, (p.pop("delete", None) or "").split(",")):
            v["config"].pop(k)
        p.pop("digest", None)

        def done(ok):
            v["config"].update(p)
            v["maxmem"] = int(p.get("memory", v["maxmem"] // 2 ** 20)) * 2 ** 20
        return 200, self.task("qmconfig:%d" % i, done)

    def do_put_nodes_qemu_resize(self, a, p):
        v = self.find(a)
        now = int(re.search(r"size=(\d+)G", v["config"][p["disk"]]).group(1))
        want = int(re.fullmatch(r"(\d+)G", p["size"]).group(1))
        if want < now:
            return 500, "shrinking disks is not supported"
        v["config"][p["disk"]] = re.sub(r"size=\d+G", "size=%dG" % want, v["config"][p["disk"]])
        return 200, self.task("resize", lambda ok: None)

    def do_post_nodes_qemu_status_start(self, a, p):
        v = self.find(a)
        if v["status"] == "running":
            return 500, "VM %s already running" % a["vmid"]
        return 200, self.task("qmstart", lambda ok: v.update(status="running") if ok else None)

    def do_get_version(self, a, p):
        return 200, {"version": "9.1.1", "release": "9.1"}


# ---------------------------------------------------------------- NetBox

NB_TOKEN = "fixture-netbox-token"


class FakeNetBox(Server):
    """Rows by endpoint path, with paging, the filters the autopilot uses, ETags and a change log. live_netbox.py runs
    the same code against the real thing."""

    def __init__(self, version="4.6.10"):
        self.version, self.rows, self.log, self.schema = version, {}, [], {}
        self.stamp = 0
        self.read_only = False
        self.hook = None        # called as hook(method, path) before each request

    def put(self, path, row):
        rows = self.rows.setdefault(path, [])
        row = dict(row)
        row.setdefault("id", max([r["id"] for r in rows] or [0]) + 1)
        self.stamp += 1
        row.setdefault("display", row.get("name") or row.get("address") or row.get("prefix") or str(row["id"]))
        row["url"] = "%s/api/%s/%d/" % (self.url, path, row["id"])
        row["last_updated"] = (datetime.datetime(2026, 1, 1) + datetime.timedelta(seconds=self.stamp)).isoformat()
        rows[:] = [r for r in rows if r["id"] != row["id"]] + [row]
        rows.sort(key=lambda r: r["id"])
        return row

    def nest(self, path, i):
        r = next(r for r in self.rows[path] if r["id"] == i)
        return {k: r[k] for k in ("id", "url", "display", "name", "slug", "address", "prefix", "asn", "vid", "mac_address") if k in r}

    def handle(self, method, path, query, raw, headers):
        if headers.get("Authorization") != "Token " + NB_TOKEN:
            return 403, {"detail": "Invalid token"}, None
        if self.hook:
            got = self.hook(method, path)
            if got:
                return got
        path = path[len("/api/"):].strip("/")
        if path == "status":
            return 200, {"netbox-version": self.version, "plugins": {}}, None
        base, _, last = path.rpartition("/")
        if last.isdigit() and base in self.rows:
            row = next((r for r in self.rows[base] if r["id"] == int(last)), None)
            if row is None:
                return 404, {"detail": "Not found."}, None
            etag = 'W/"%s"' % row["last_updated"]
            if method == "GET":
                return 200, row, {"ETag": etag}
            if self.read_only:
                return 403, {"detail": "You do not have permission to perform this action."}, None
            if headers.get("If-Match") not in (None, etag):
                return 412, {"detail": "Precondition failed."}, None
            if method == "PATCH":
                new = json.loads(raw)
                cf = dict(row.get("custom_fields") or {}, **new.pop("custom_fields", {}))
                if set(cf) - set(row.get("custom_fields") or {}):
                    return 400, {"custom_fields": "unknown"}, None
                new = {k: {"value": v, "label": v.title()} if k == "status" else v for k, v in new.items()}
                return 200, self.put(base, dict(row, custom_fields=cf, **new)), None
            return 405, None, None
        if path not in self.rows:
            return 404, {"detail": "Not found."}, None
        if method != "GET":
            return 403, {"detail": "no"}, None
        rows = [r for r in self.rows[path] if self.matches(path, r, query)]
        off, lim = int(query.get("offset", ["0"])[0]), int(query.get("limit", ["50"])[0])
        return 200, {"count": len(rows), "next": None, "previous": None, "results": rows[off:off + lim]}, None

    def matches(self, path, r, query):
        def rid(f):
            return str((r.get(f) or {}).get("id"))
        for k, want in query.items():
            if k in ("limit", "offset", "ordering"):
                continue
            if k == "role":
                ok = (r.get("role") or {}).get("slug") in want
            elif k == "tag":
                ok = bool({t["slug"] for t in r.get("tags") or []} & set(want))
            elif k == "name":
                ok = r.get("name") in want
            elif k == "cluster_id":
                vm = r if path.endswith("virtual-machines") else next(v for v in self.rows["virtualization/virtual-machines"] if v["id"] == r["virtual_machine"]["id"])
                ok = str((vm.get("cluster") or {}).get("id")) in want
            elif k == "virtual_machine_id":
                ok = r.get("assigned_object_type") == "virtualization.vminterface" and any(
                    i["id"] == r["assigned_object_id"] and str(i["virtual_machine"]["id"]) in want for i in self.rows["virtualization/interfaces"])
            elif k == "device":
                ok = r.get("assigned_object_type") == "dcim.interface" and any(
                    i["id"] == r["assigned_object_id"] and i["device"]["name"] in want for i in self.rows["dcim/interfaces"])
            elif k == "address":
                ok = r["address"].split("/")[0] in want
            elif k == "contains":
                ok = ipaddress.ip_address(want[0]) in ipaddress.ip_network(r["prefix"])
            else:
                raise AssertionError("unexpected filter %s on %s" % (k, path))
            if not ok:
                return False
        return True


def small_netbox(nb):
    """Columbus with one FRR router, its lists and one session, and an empty cluster."""
    p = nb.put
    r = "plugins/routing/"
    for path in ("dcim/interfaces", "virtualization/clusters", "virtualization/virtual-machines", "virtualization/interfaces", "ipam/ip-addresses",
                 "ipam/prefixes", r + "bgp/peer", r + "bgp/scope", r + "bgp/router", r + "objects/prefix-list", r + "objects/prefix-list-entry", "dcim/devices"):
        nb.rows.setdefault(path, [])
    dev = p("dcim/devices", {"name": "col-1", "role": {"slug": "transit-router"}, "site": {"slug": "columbus"}, "status": {"value": "active"},
                             "primary_ip4": {"address": "192.0.2.10/24"},
                             "custom_fields": {"loopback_ip": "10.255.255.1/32", "bgp_primary": True, "short_name": "col1", "routing_daemon": "frr"}})
    p("dcim/interfaces", {"name": "vmbr0", "device": nb.nest("dcim/devices", 1)})
    ip(nb, "192.0.2.10/24", ("dcim.interface", 1))
    ip(nb, "10.255.255.1/32", ("dcim.interface", 1))
    p("ipam/prefixes", {"prefix": "192.0.2.0/24", "tags": [], "custom_fields": {"vm_gateway": "192.0.2.1"}})
    for i, (name, pfx, fam) in enumerate((("OWN-V4", "198.51.100.0/24", 4), ("OWN-V6", "2001:db8:5000::/36", 6)), 1):
        p(r + "objects/prefix-list", {"name": name, "family": {"value": fam}})
        p(r + "objects/prefix-list-entry", {"prefix_list": nb.nest(r + "objects/prefix-list", i), "sequence": 10, "action": "permit",
                                            "assigned_prefix": {"prefix": pfx}, "ge": None, "le": None})
    p(r + "bgp/router", {"name": "col-1", "assigned_object": {"id": dev["id"], "name": "col-1", "url": dev["url"]}, "asn": {"asn": 17290}})
    p(r + "bgp/scope", {"router": nb.nest(r + "bgp/router", 1), "vrf": None})
    session(nb, "first", "192.0.2.77", 64497)
    p("virtualization/clusters", {"name": "columbus"})
    p("virtualization/clusters", {"name": "elsewhere"})
    return nb


def ip(nb, address, to=None, **kw):
    return nb.put("ipam/ip-addresses", dict({"address": address, "status": {"value": "active"}, "assigned_object_type": to and to[0],
                                             "assigned_object_id": to and to[1]}, **kw))


def session(nb, name, remote, asn, **kw):
    row = ip(nb, remote + ("/24" if "." in remote else "/64"))
    cf = kw.pop("cf", {})
    return nb.put("plugins/routing/bgp/peer", dict({
        "name": name, "scope": {"id": 1}, "peer": {"id": row["id"], "address": row["address"]}, "source": {"id": 1, "address": "192.0.2.10/24"},
        "local_as": {"asn": 17290}, "remote_as": {"id": asn, "asn": asn}, "status": "active", "enabled": True, "password": None, "ttl": None, "bfd": None,
        "custom_fields": dict({"session_class": "customer"}, **cf)}, **kw))


def machine(nb, name="web1", status="staged", address="192.0.2.50/24", cluster=1, keys=None, iface=None, **kw):
    cf = dict({"proxmox_vmid": None, "ssh_public_keys": keys, "vm_template": None}, **kw.pop("cf", {}))
    vm = nb.put("virtualization/virtual-machines", dict({
        "name": name, "status": {"value": status}, "cluster": nb.nest("virtualization/clusters", cluster), "vcpus": 2.0, "memory": 2048, "disk": 20000,
        "custom_fields": cf}, **kw))
    nic = nb.put("virtualization/interfaces", dict({"name": "eth0", "virtual_machine": nb.nest("virtualization/virtual-machines", vm["id"]), "enabled": True,
                                                    "mode": None, "untagged_vlan": None, "tagged_vlans": [], "mac_address": None,
                                                    "custom_fields": {"proxmox_bridge": None}}, **(iface or {})))
    if address:
        ip(nb, address, ("virtualization.vminterface", nic["id"]))
    return vm


# ---------------------------------------------------------------- a site to run the autopilot for


class Clock(object):
    def __init__(self):
        self.t = 1800000000.0

    def __call__(self):
        return self.t


def site(tmp, nb, pve=None, ca=None, **sections):
    """A loaded Config with credentials in files, everything below tmp."""
    from autopilot.config import Config
    creds = os.path.join(tmp, "credentials")
    os.makedirs(creds, exist_ok=True)
    for name, text in (("netbox-timer", NB_TOKEN), ("proxmox", TOKEN)):
        with open(os.open(os.path.join(creds, name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(text + "\n")
    irr = os.path.join(tmp, "irr.json")
    with open(irr, "w") as f:
        json.dump({"AS%d" % a: {"4": [{"prefix": "203.0.113.0/24", "exact": True}], "6": []} for a in range(64496, 64512)}, f)
    data = {"data_dir": os.path.join(tmp, "data"), "credentials_dir": creds, "netbox": {"url": nb.url, "ca_file": ca or nb.ca},
            "site": {"keep": ["columbus"], "node": "col-1", "cluster": "columbus"},
            "sessions": {"mode": "write", "irr_file": irr, "settle_minutes": 5},
            "vms": {"mode": "write", "bridge": "vmbr0", "ssh_keys": [KEY_SITE], "nameservers": ["192.0.2.53"]},
            "proxmox": {"url": pve.url if pve else "https://127.0.0.1:1", "ca_file": nb.ca, "node": "pve1", "pool": "built", "storage": "local-zfs",
                        "allowed_bridges": ["vmbr0", "vmbr1", "vmbr9"]}}
    for k, v in sections.items():
        data[k] = dict(data.get(k) or {}, **v)
    return Config(data, "columbus", os.path.join(tmp, "columbus.toml"))


class FakeRouter(object):
    """Stands in for deploy.Deployer: remembers the config it was given, rendered by the repo's own FRR renderer."""

    def __init__(self, cfg):
        self.cfg, self.running, self.applied, self.broken, self.crash = cfg, None, [], None, None
        self.health = {}

    def render(self, raw, irr, policy):
        from autopilot import model
        m = model.build(raw, policy)
        node = m["nodes"][self.cfg.site["node"]]
        got = model.frr().frr_render(node, irr, {})
        return got, {str(s["remote_address"]) for s in node["sessions"]}, set(got["sessions"])

    def plan(self, raw, irr, policy):
        got, new, known = self.render(raw, irr, policy)
        if got["errors"]:
            return {"state": "failed", "changed": False, "error": "; ".join(got["errors"])}
        text, old = self.running or ("", set())
        a, b = text.splitlines(), got["config"].splitlines()
        gone = sorted(old - new)
        unknown = [g for g in gone if g not in known]
        if unknown:
            return {"state": "refused", "changed": False, "error": "on the router but not in NetBox: %s" % ", ".join(unknown)}
        diff = ["- " + x for x in a if x not in b] + ["+ " + x for x in b if x not in a]
        return {"state": "planned", "changed": bool(diff), "diff": "\n".join(diff), "removes": ["%s AS1" % g for g in gone], "resets": []}

    def apply(self, raw, irr, policy):
        from autopilot.deploy import DeployError
        if self.crash == "before":
            raise KeyboardInterrupt()
        if self.broken:
            raise DeployError(self.broken)
        got, new, _ = self.render(raw, irr, policy)
        self.running = (got["config"], new)
        self.applied.append(sorted(new))
        if self.crash == "after":
            raise KeyboardInterrupt()
        return dict({"state": "applied", "reset": [], "down": [], "received": {}}, **self.health)
