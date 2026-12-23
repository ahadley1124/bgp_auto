"""Network namespaces with real FRR and BIRD, for tests/frr/live_test.py.

One island is a small copy of the network around the primary transit router:

    ext (one BIRD per outside neighbor) ---- dut ---- nl (transit router) ---- ext
                                                           |
                                                           +------ ix (IX router, RR client)

nl and ix always run the BIRD config this repo renders. dut runs either BIRD or FRR, rendered from
the same NetBox data. GRE is replaced by veth pairs with the tunnels' names and addresses.
Nothing here can reach the outside. Only processes started here are stopped, by pid.
"""
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = os.path.dirname(HERE)
ROOT = os.path.dirname(TESTS)
sys.path.insert(0, os.path.join(ROOT, "filter_plugins"))
import bgp_auto as b  # noqa: E402
import bgp_auto_frr as bf  # noqa: E402

# FRR_TEST_ROOT: a file system tree with another FRR in it (a Debian root with Proxmox's packages, say). Its programs
# run chrooted, through small wrappers, on files that have the same path inside and outside.
CHROOT = os.environ.get("FRR_TEST_ROOT", "").rstrip("/")
LIB = "/usr/lib/frr"
VERSION = re.search(r"version (\d+(?:\.\d+)+)", subprocess.run(
    (["chroot", CHROOT] if CHROOT else []) + [LIB + "/bgpd", "--version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    universal_newlines=True).stdout).group(1) if os.path.exists(CHROOT + LIB + "/bgpd") else None
MGMTD = os.path.exists(CHROOT + LIB + "/mgmtd")
IPV6 = os.path.exists("/proc/net/if_inet6")
DUT_LAN = "203.0.113.10"
TOOL = os.path.join(ROOT, "roles", "bgp_router_frr", "files", "bgp-auto-frr")
# Obviously fake, and unusual enough to search for in every output and log.
PASSWORDS = {"vultr": "fixture-pass-Vultr!#1", "lsg": "fixture-pass-lsg"}

IRR = {"AS-EXAMPLE": {"4": [{"prefix": "4.4.0.0/16", "exact": True},
                            {"prefix": "4.8.0.0/14", "exact": False, "greater-equal": 14, "less-equal": 24}],
                      "6": [{"prefix": "2a00:44::/32", "exact": True},
                            {"prefix": "2a00:48::/32", "exact": False, "greater-equal": 36, "less-equal": 48}]}}
ROAS = [["8.8.8.0/24", 24, 15169], ["1.1.1.0/24", 24, 13335], ["2a00:88::/32", 48, 15169], ["2a00:11::/32", 32, 13335]]


def sh(*cmd, **kw):
    check = kw.pop("check", True)
    p = subprocess.run(list(cmd), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, **kw)
    if check and p.returncode:
        raise RuntimeError("%s\n%s" % (" ".join(cmd), p.stdout[-3000:]))
    return p.stdout


def wait_for(fn, timeout=60, every=0.5):
    end = time.time() + timeout
    while True:
        got = fn()
        if got or time.time() > end:
            return got
        time.sleep(every)


def read(path):
    with open(path, errors="replace") as f:
        return f.read()


def write(path, text, mode=0o600):
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


# ---------------------------------------------------------------- NetBox data


def device(i, name, role, lo, short, **cf):
    return {"id": i, "name": name, "role": {"slug": role}, "site": {"slug": "lab"}, "status": {"value": "active"},
            "primary_ip4": {"address": "192.0.2.%d/32" % i},
            "custom_fields": dict({"loopback_ip": lo + "/32", "loopback_ip6": "fd17:290::%d/128" % i, "short_name": short,
                                   "mesh_ip": "100.96.0.%d/32" % i}, **cf)}


# name, device, remote address, remote AS, class, native fields and custom fields
SESSIONS = [
    ("vultr", 1, "169.254.169.254", 64515, "transit", {"ttl": 2, "password": PASSWORDS["vultr"]},
     {"allow_private_as": True, "neighbor_interface": "ext0"}),
    ("lsg", 1, "203.0.113.102", 205941, "transit", {"password": PASSWORDS["lsg"]}, {"export_prepend": 2}),
    ("rs", 1, "203.0.113.103", 24381, "ix-rs", {}, {}),
    ("peer", 1, "203.0.113.104", 13030, "ix-bilateral", {}, {"irr_as_set": "AS-EXAMPLE"}),
    ("cust", 1, "203.0.113.105", 219040, "customer", {}, {"irr_filter": False, "import_prefix_list": "CUST-V4", "max_prefix": 200}),
    ("coll", 1, "203.0.113.106", 6447, "collector", {}, {}),
    ("dflt", 1, "203.0.113.107", 34927, "transit", {}, {
        "accept_default": True, "graceful_shutdown": True, "anycast_prepend": 1, "local_pref": 90,
        "anycast_communities": "64601:3356, 65535:666, 20473:6001:3356"}),
    ("las", 1, "203.0.113.108", 35661, "transit", {"local_as": 40064}, {"export_prepend": 1}),
    ("off", 1, "203.0.113.109", 211358, "transit", {"status": "planned"}, {}),
    ("nlup", 2, "198.51.100.1", 218995, "transit", {}, {}),
]


def session(i, name, dev, remote, asn, cls, native, cf):
    v6 = ":" in remote
    source = ("2001:db8:%d::10" % dev if v6 else DUT_LAN if dev == 1 else "198.51.100.2") + ("/128" if v6 else "/32")
    n = dict(native)
    return {"id": i, "name": name, "scope": {"id": dev}, "peer": {"address": remote + ("/128" if v6 else "/32")},
            "source": {"address": source}, "local_as": {"asn": n.get("local_as", 17290)}, "remote_as": {"asn": asn},
            "peer_group": None, "status": {"value": n.get("status", "active")}, "password": n.get("password"),
            "ttl": n.get("ttl"), "bfd": n.get("bfd"), "custom_fields": dict(cf, session_class=cls)}


def netbox(sessions=SESSIONS, **device_fields):
    """Raw data in the shape scripts/netbox_fetch.py returns."""
    devs = [device(1, "dut", "transit-router", "10.255.255.1", "dut", bgp_primary=True, anycast_originate=True, **device_fields),
            device(2, "nl", "transit-router", "10.255.255.2", "nl"),
            device(3, "ix", "ix-router", "10.255.255.3", "ix", hub="dut", use_mesh=False)]
    lists = {"OWN-V4": [("45.200.0.0/22", None, 24)], "OWN-V6": [("2602:fa86::/36", None, 48)],
             "REASSIGNED-V4": [("45.200.3.0/24", None, None)], "REASSIGNED-V6": [("2602:fa86:ffe::/48", None, None)],
             "CUST-V4": [("5.0.0.0/8", 16, 24)], "CUST-V6": [("2a00:55::/32", 40, 48)]}
    pls, entries = [], []
    for i, (name, rows) in enumerate(lists.items(), 1):
        pls.append({"id": i, "name": name, "family": {"value": 6 if "V6" in name else 4}})
        for j, (p, ge, le) in enumerate(rows):
            entries.append({"id": 10 * i + j, "prefix_list": {"id": i, "name": name}, "sequence": 10 * (j + 1), "action": "permit",
                            "assigned_prefix": {"prefix": p}, "ge": ge, "le": le})
    return {"devices": devs,
            "routers": [{"id": d["id"], "name": d["name"], "device": {"id": d["id"], "name": d["name"]}} for d in devs],
            "scopes": [{"id": d["id"], "router": {"id": d["id"]}, "vrf": None} for d in devs],
            "peers": [session(i, *s) for i, s in enumerate(sessions, 1)],
            "prefix_lists": pls, "prefix_list_entries": entries, "tagged_prefixes": [],
            "anycast_prefixes": [{"prefix": "45.200.2.0/24", "status": {"value": "active"}},
                                 {"prefix": "2602:fa86:ff8::/46", "status": {"value": "active"}}]}


def make_tmp():
    """A work directory with one path for this process and for programs in CHROOT, and wrappers for those in <tmp>/bin."""
    tmp = tempfile.mkdtemp(prefix="bgpfrr-", dir=CHROOT + "/tmp" if CHROOT else None)
    os.chmod(tmp, 0o755)
    if CHROOT:
        link = "/tmp/" + os.path.basename(tmp)
        os.symlink(tmp, link)
        tmp = link
    os.makedirs(tmp + "/bin")
    os.makedirs(tmp + "/scratch")
    if CHROOT:
        for d in ("mgmtd", "zebra", "staticd", "bgpd", "ospfd", "ospf6d", "bfdd"):
            write(tmp + "/bin/" + d, '#!/bin/sh\nexec chroot %s %s/%s "$@"\n' % (CHROOT, LIB, d), 0o755)
        write(tmp + "/bin/vtysh", '#!/bin/sh\nexec chroot %s /usr/bin/vtysh "$@"\n' % CHROOT, 0o755)
        shutil.copy(CHROOT + LIB + "/frr-reload.py", tmp + "/bin/frr-reload.py")
    return tmp


def drop_tmp(tmp):
    real = os.path.realpath(tmp)
    if real != tmp:
        os.unlink(tmp)
    shutil.rmtree(real, ignore_errors=True)


def paths(tmp):
    """(directory of vtysh, directory of the daemons, frr-reload.py)"""
    return (tmp + "/bin", tmp + "/bin", tmp + "/bin/frr-reload.py") if CHROOT else ("/usr/bin", LIB, LIB + "/frr-reload.py")


def build(raw, policy=None):
    m = b.build_model(json.loads(json.dumps(raw)), policy or {})
    if m["errors"]:
        raise RuntimeError(m["errors"])
    return m


def render_bird(node, out):
    import jinja2
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(os.path.join(ROOT, "roles", "bgp_router", "templates")),
                             keep_trailing_newline=True, trim_blocks=True, undefined=jinja2.StrictUndefined)
    env.filters.update({"bgp_prefix_set": b.bird_prefix_set, "bgp_bird_name": b.bird_name})
    irr_text, irr_empty = b.irr_defines(IRR, node["sessions"])
    ctx = dict(node=node, ansible_managed="test", bird_tier1_asns=bf.TIER1_ASNS, gre_ifname_prefix="gre-", mesh_ifname_prefix="grm-",
               irr_text=irr_text, irr_empty=irr_empty,
               bird_uses_bfd=node["policy"]["ibgp_bfd"] or any(s["bfd"] for s in node["sessions"]))
    os.makedirs(os.path.join(out, "generated"), exist_ok=True)
    names = ["00-defs", "10-rpki", "20-filters", "25-prefix-sets", "30-base", "40-ospf", "50-ibgp", "60-originate", "70-ebgp", "80-bfd"]
    for name in names:
        write(os.path.join(out, "generated", name + ".conf"), env.get_template(name + ".conf.j2").render(**ctx))
    write(os.path.join(out, "bird.conf"), env.get_template("bird.conf.j2").render(**ctx))
    return os.path.join(out, "bird.conf")


# ---------------------------------------------------------------- routes the outside announces

NO, OK, NOT_IX, PRIVATE = "nobody", "everybody", "not on an IX", "only where private ASNs are allowed"
# prefix, path behind the neighbor, standard communities, large communities, who accepts it
ROUTES = {
    4: [
        ("4.4.0.0/16", [], [], [], OK),
        ("4.9.0.0/20", [15169], [], [], OK),                              # inside the IRR range
        ("4.9.9.0/25", [15169], [], [], NO),                              # too long
        ("4.10.0.0/16", [3356, 15169], [], [], NOT_IX),                   # tier-1 behind an IX peer: a leak
        ("4.12.0.0/16", [15169], [], [], OK),
        ("5.5.0.0/16", [15169], [], [], OK),                              # in the customer's list
        ("5.5.5.0/24", [15169], [], [], OK),
        ("5.64.0.0/12", [15169], [], [], OK),                             # shorter than the customer's list allows
        ("4.0.0.0/7", [15169], [], [], NO),
        ("12.0.0.0/8", [15169], [], [], OK),
        ("0.0.0.0/0", [], [], [], "default"),
        ("10.1.0.0/16", [], [], [], NO), ("100.64.1.0/24", [], [], [], NO), ("192.0.2.0/24", [], [], [], NO),
        ("172.31.0.0/16", [], [], [], NO), ("172.32.0.0/16", [], [], [], OK), ("169.254.7.0/24", [], [], [], NO),
        ("224.1.0.0/16", [], [], [], NO), ("223.255.0.0/16", [], [], [], OK),
        ("45.200.1.0/24", [], [], [], NO),                                # our space, hijacked
        ("45.200.0.0/22", [], [], [], NO),
        ("45.200.3.0/24", [], [], [], OK),                                # reassigned: someone else's now
        ("45.196.0.0/14", [], [], [], OK),                                # covers us but is not inside our space
        ("8.8.8.0/24", [15169], [], [], OK),                              # RPKI valid
        ("1.1.1.0/24", [15169], [], [], NO),                              # RPKI invalid, wrong origin
        ("23.1.0.0/24", [64500, 15169], [], [], NO), ("23.2.0.0/24", [64511], [], [], NO), ("23.3.0.0/24", [64495], [], [], OK),
        ("23.4.0.0/24", [23456, 15169], [], [], NO), ("23.5.0.0/24", [65535], [], [], NO), ("23.6.0.0/24", [131071], [], [], NO),
        ("23.7.0.0/24", [131072], [], [], OK), ("23.8.0.0/24", [100000, 15169], [], [], NO),
        ("24.1.0.0/24", [64512, 15169], [], [], PRIVATE), ("24.2.0.0/24", [65534], [], [], PRIVATE),
        ("24.3.0.0/24", [4200000000], [], [], PRIVATE), ("24.4.0.0/24", [4294967294], [], [], PRIVATE),
        ("24.5.0.0/24", [4199999999], [], [], OK),
        ("25.1.0.0/24", [15169] * 99, [], [], OK),                        # 100 ASNs with the neighbor's own
        ("25.2.0.0/24", [15169] * 100, [], [], NO),
        ("26.1.0.0/24", [], [(65535, 0)], [], OK),                        # graceful shutdown
        ("26.2.0.0/24", [], [(17290, 666), (17290, 5), (3356, 70)], [], OK),  # only we may set 17290:*
        ("26.3.0.0/24", [], [], [(17290, 1000, 5), (17290, 1100, 1), (174, 1, 1)], OK),
        ("26.4.0.0/24", [], [(65535, 65281)], [], OK),                    # no-export
        ("26.5.0.0/24", [], [(65535, 666)], [], OK),                      # blackhole community on a normal route
        ("26.6.6.6/32", [], [(65535, 666)], [], NO),                      # remote blackhole request: not honoured
    ],
    6: [
        ("2a00:44::/32", [], [], [], OK), ("2a00:48:1000::/36", [15169], [], [], OK), ("2a00:48::/32", [15169], [], [], OK),
        ("2a00:48:1::/49", [15169], [], [], NO), ("2000::/12", [15169], [], [], NO), ("2a00::/16", [15169], [], [], OK),
        ("2a00:55:100::/40", [15169], [], [], OK), ("2a00:4a::/32", [3356, 15169], [], [], NOT_IX),
        ("::/0", [], [], [], "default"), ("2001:db8:1::/48", [], [], [], NO), ("fd00:1::/48", [], [], [], NO),
        ("4000::/16", [], [], [], NO), ("100::/64", [], [], [], NO), ("3fff:100::/32", [], [], [], NO), ("2002:101::/32", [], [], [], NO),
        ("2602:fa86:1::/48", [], [], [], NO), ("2602:fa86:ffe::/48", [], [], [], OK), ("2602:fa86:1000::/36", [], [], [], OK),
        ("2a00:88::/32", [15169], [], [], OK), ("2a00:11::/32", [15169], [], [], NO),
        ("2a00:61::/32", [64500, 15169], [], [], NO), ("2a00:62::/32", [65001], [], [], PRIVATE),
        ("2a00:71::/32", [], [(65535, 0)], [], OK), ("2a00:72::/32", [], [(17290, 666)], [(17290, 1000, 5)], OK),
    ],
}


def same_choice(routes):
    """Between otherwise equal transits the two daemons break the tie differently (BIRD ranks a directly connected
    neighbor over a multihop one). Hide which transit won, keep the rest."""
    return {p: dict(r, path=re.sub(r"^(17290 )?(64515|205941|35661)\b", r"\1transit", r["path"])) for p, r in routes.items()}


def no_extra_no_export(routes):
    """FRR adds no-export to every route it learns with the blackhole community (RFC 7999); BIRD does not."""
    return {p: dict(r, std=[c for c in r["std"] if c != (65535, 65281)] if (65535, 666) in r["std"] else r["std"]) for p, r in routes.items()}


def accepted(s, route, fam):
    """What must happen, worked out from the policy text and not from either renderer."""
    import ipaddress
    prefix, _, _, _, who = route
    net = ipaddress.ip_network(prefix)
    if s[4] == "collector" or who == NO:
        return False
    if who == "default":
        return bool(s[6].get("accept_default"))
    if who == NOT_IX and s[4].startswith("ix"):
        return False
    if who == PRIVATE and not s[6].get("allow_private_as"):
        return False

    def inside(parent, lo, hi):
        return net.subnet_of(ipaddress.ip_network(parent)) and lo <= net.prefixlen <= hi
    if s[4] == "ix-bilateral":
        return (inside("4.4.0.0/16", 16, 16) or inside("4.8.0.0/14", 14, 24)) if fam == 4 else (
            inside("2a00:44::/32", 32, 32) or inside("2a00:48::/32", 36, 48))
    if s[6].get("import_prefix_list"):
        return inside("5.0.0.0/8", 16, 24) if fam == 4 else inside("2a00:55::/32", 40, 48)
    return True


# ---------------------------------------------------------------- namespaces


class Island(object):
    def __init__(self, name, kind, tmp, raw, fam=4):
        self.kind, self.tmp, self.raw, self.fam = kind, os.path.join(tmp, name), raw, fam
        self.prefix = "ft%d%s-" % (os.getpid() % 100000, name)
        self.procs = []
        self.spaces = []
        os.makedirs(self.tmp)
        os.chmod(self.tmp, 0o755)
        self.model = build(raw)
        self.rpki_dir = os.environ.get("FRR_TEST_RPKI_DIR")  # directory with FRR's modules including bgpd_rpki.so
        self.bindir, self.libdir, self.reload_script = paths(tmp)

    # ---- low level
    def ns(self, node, *cmd, **kw):
        return sh("ip", "netns", "exec", self.prefix + node, *cmd, **kw)

    def add(self, node):
        sh("ip", "netns", "add", self.prefix + node)
        self.spaces.append(node)
        self.ns(node, "ip", "link", "set", "lo", "up")
        for k in ("net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0"):
            self.ns(node, "sysctl", "-qw", k)

    def link(self, x, ifx, ax, y, ify, ay):
        sh("ip", "link", "add", "name", ifx, "netns", self.prefix + x, "type", "veth", "peer", "name", ify, "netns", self.prefix + y)
        for n, i, a in ((x, ifx, ax), (y, ify, ay)):
            self.ns(n, "ip", "link", "set", i, "up")
            for one in a:
                self.ns(n, "ip", "addr", "add", one, "dev", i)

    def spawn(self, node, *cmd, **kw):
        with open(os.path.join(self.tmp, node + ".out"), "a") as log:
            p = subprocess.Popen(["ip", "netns", "exec", self.prefix + node] + list(cmd), stdout=log, stderr=log, **kw)
        self.procs.append(p)
        return p

    # ---- build
    def up(self, frr_start="", daemons=("zebra", "staticd", "bgpd", "ospfd", "ospf6d", "bfdd")):
        for n in ("dut", "nl", "ix", "ext"):
            self.add(n)
        lan = sorted(s[2] for s in SESSIONS if s[1] == 1)
        self.link("dut", "ext0", [DUT_LAN + "/24"], "ext", "eth0", [a + ("/32" if a.startswith("169") else "/24") for a in lan])
        self.link("nl", "ext0", ["198.51.100.2/24"], "ext", "eth1", ["198.51.100.1/24"])
        self.ns("dut", "ip", "route", "add", "169.254.169.254/32", "dev", "ext0", "src", DUT_LAN)
        for node in ("dut", "nl", "ix"):
            self.ns(node, "ip", "addr", "add", self.model["nodes"][node]["loopback4"] + "/32", "dev", "lo")
        plans = {n: b.tunnel_plan(self.model, n) for n in ("dut", "nl", "ix")}
        for t in plans["dut"]["tunnels"]:
            other = [o for o in plans[t["peer"]]["tunnels"] if o["peer"] == "dut" and o["kind"] == t["kind"]][0]
            self.link("dut", t["name"], t["addresses"], t["peer"], other["name"], other["addresses"])
        write(os.path.join(self.tmp, "roas.json"), json.dumps(ROAS))
        self.rtr = self.spawn("dut", sys.executable, os.path.join(HERE, "rtr.py"), os.path.join(self.tmp, "roas.json"), "3323")
        self.spawn("nl", sys.executable, os.path.join(HERE, "rtr.py"), os.path.join(self.tmp, "roas.json"), "3323")
        for s in SESSIONS:
            if s[0] != "off":
                self.ext_start(s)
        for n in ("nl", "ix"):
            self.start_bird(n, render_bird(self.model["nodes"][n], self.path(n)))
        if self.kind == "bird":
            self.start_bird("dut", self.bird_dut())
        else:
            self.start_frr(frr_start, daemons)
        return self

    def bird_dut(self):
        return render_bird(self.model["nodes"]["dut"], self.path("dut"))

    def path(self, *p):
        return os.path.join(self.tmp, *p)

    def down(self):
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
        for p in self.procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        for n in self.spaces:
            for pid in sh("ip", "netns", "pids", self.prefix + n, check=False).split():
                if pid.isdigit():
                    try:
                        os.kill(int(pid), signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            sh("ip", "netns", "del", self.prefix + n, check=False)

    # ---- BIRD
    def start_bird(self, node, conf):
        self.spawn(node.split("-")[0], "bird", "-f", "-c", conf, "-s", self.path(node + ".ctl"), "-P", self.path(node + ".pid"))
        if not wait_for(lambda: "Daemon is up" in self.birdc(node, "show", "status"), 15):
            raise RuntimeError("bird on %s did not start: %s" % (node, open(self.path(node.split("-")[0] + ".out")).read()[-2000:]))

    def birdc(self, node, *args):
        return sh("birdc", "-s", self.path(node + ".ctl"), *args, check=False)

    # ---- the outside: one BIRD per neighbor, because BIRD allows one session per remote address
    def ext_config(self, s, routes=None, password=None, extra=()):
        name, dev, addr, asn = s[:4]
        fam, i = self.fam, 1 + [x[0] for x in SESSIONS].index(name)
        rows = routes if routes is not None else ROUTES[fam] + list(extra)
        sets = []
        for prefix, path, std, large, _ in rows:
            acts = ["bgp_path.prepend(%d);" % a for a in reversed(path)]
            acts += ["bgp_community.add((%d,%d));" % c for c in std] + ["bgp_large_community.add((%d,%d,%d));" % c for c in large]
            if acts:
                sets.append("if net = %s then { %s }" % (prefix, " ".join(acts)))
        pw = password or PASSWORDS.get(name)
        return """router id 10.9.0.%d;
log "%s" all;
protocol device {}
protocol static announced { ipv%d { import filter { %s
 accept; }; }; %s }
protocol bgp dut { local %s as %d; neighbor %s as %d; multihop 2; strict bind on; %s
 hold time 15; graceful restart off; connect retry time 3; connect delay time 1; error wait time 1, 3; enforce first as off;
 debug { routes, states };
 ipv%d { %simport all; export where source = RTS_STATIC; }; }
""" % (i, self.path("ext-%s.log" % name), fam, "\n ".join(sets), " ".join("route %s blackhole;" % r[0] for r in rows),
            addr, asn, DUT_LAN if dev == 1 else "198.51.100.2", s[5].get("local_as", 17290),
            'password "%s";' % pw if pw else "", fam, "next hop address 2001:db8::%d; " % i if fam == 6 else "")

    def ext_start(self, s, **kw):
        write(self.path("ext-%s.conf" % s[0]), self.ext_config(s, **kw))
        self.start_bird("ext-" + s[0], self.path("ext-%s.conf" % s[0]))

    def ext_reload(self, name, **kw):
        s = [x for x in SESSIONS if x[0] == name][0]
        write(self.path("ext-%s.conf" % name), self.ext_config(s, **kw))
        out = self.birdc("ext-" + name, "configure")
        if "econfigur" not in out:
            raise RuntimeError(out)

    def ext_log(self, name):
        with open(self.path("ext-%s.log" % name)) as f:
            return f.read()

    # ---- FRR
    def start_frr(self, conf, daemons):
        self.run, self.etc = self.path("run"), self.path("etc")
        for d in (self.run, self.etc):
            os.makedirs(d, exist_ok=True)
            os.chown(d, *self.owner())
        write(os.path.join(self.etc, "vtysh.conf"), "service integrated-vtysh-config\n", 0o644)
        write(os.path.join(self.etc, "frr.conf"), conf or "frr defaults traditional\n", 0o640)
        os.chown(os.path.join(self.etc, "frr.conf"), *self.owner())
        for d in (("mgmtd",) if MGMTD else ()) + tuple(daemons):
            self.start_daemon(d)
        if conf:
            self.vtysh_file(os.path.join(self.etc, "frr.conf"))

    @staticmethod
    def owner():
        m = re.search(r"(?m)^frr:[^:]*:(\d+):(\d+):", read(CHROOT + "/etc/passwd"))
        return int(m.group(1)), int(m.group(2))

    def start_daemon(self, d):
        extra = {"zebra": [], "bgpd": ["-M", "rpki"] if self.rpki_dir is None else ["--moduledir", self.rpki_dir, "-M", "rpki"]}.get(d, [])
        # mgmtd and bfdd have sockets in FRR's own run directory whatever the options say. In a mount namespace that is
        # this island's directory, so several islands (and a real FRR) can live side by side.
        there = os.path.realpath(CHROOT + "/run/frr")
        if not os.path.isdir(there):
            os.makedirs(there)
        self.spawn("dut", "unshare", "--mount", "sh", "-c", 'mount --bind "$1" "$2"; shift 2; exec "$@"', "sh", os.path.realpath(self.run), there,
                   os.path.join(self.libdir, d), "--vty_socket", self.run, "-i", os.path.join(self.run, d + ".pid"),
                   *([] if d == "mgmtd" else ["-z", os.path.join(self.run, "zserv.api")]), "-A", "127.0.0.1",
                   "--log", "file:" + os.path.join(self.run, d + ".log"), "--log-level", "debug", *extra)
        if not wait_for(lambda: os.path.exists(os.path.join(self.run, d + ".vty")), 15):
            raise RuntimeError("%s did not start" % d)

    def vtysh(self, *cmds, **kw):
        args = [self.bindir + "/vtysh", "--vty_socket", self.run, "--config_dir", self.etc]
        for c in cmds:
            args += ["-c", c]
        return sh(*args, **kw)

    def vtysh_file(self, path):
        return sh(self.bindir + "/vtysh", "--vty_socket", self.run, "--config_dir", self.etc, "-f", path)

    def vj(self, cmd):
        try:
            return json.loads(self.vtysh(cmd, check=False) or "{}")
        except ValueError:
            return {}

    def tool_args(self):
        out = ["--vty-socket", self.run, "--confdir", self.etc, "--state-dir", self.path("state"), "--backup-dir", self.path("backup"),
               "--bindir", self.bindir, "--libdir", self.libdir, "--reload-script", self.reload_script, "--frr-root", CHROOT or "/"]
        return out + (["--bgpd-arg=--moduledir=" + self.rpki_dir] if self.rpki_dir else [])

    def env(self):
        return dict(os.environ, TMPDIR=os.path.dirname(self.tmp) + "/scratch")  # visible inside CHROOT as well

    def tool(self, *args):
        """(exit code, JSON result, everything it printed)"""
        p = subprocess.run([sys.executable, TOOL] + list(args) + self.tool_args(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, env=self.env())
        lines = p.stdout.strip().splitlines()
        return p.returncode, json.loads(lines[-1]) if lines else {}, p.stdout + p.stderr

    def render(self, raw=None, **opts):
        r = bf.frr_render(build(raw or self.raw)["nodes"]["dut"], IRR, dict(opts, frr_version=VERSION))
        if r["errors"]:
            raise RuntimeError(r["errors"])
        path = self.path("new.conf")
        write(path, r["config"])
        return path, ["--known=" + a for a in r["sessions"]]

    def counters(self):
        """address -> (connections established, connections dropped, time it came up)"""
        out, now = {}, time.time()
        for af in self.vj("show bgp summary json").values():
            for a, p in (af.get("peers") or {}).items():
                if p.get("state") == "Established":
                    out[a] = (p["connectionsEstablished"], p["connectionsDropped"], now - p["peerUptimeMsec"] / 1000.0)
        return out

    # ---- what a router accepted, in one common form: {session: {prefix: attributes}}
    def bird_routes(self, node, proto, *more):
        out, cur = {}, None
        for line in self.birdc(node, "show", "route", *(("all",) + more + ("protocol", proto))).splitlines():
            m = re.match(r"^([0-9a-f.:]+/\d+)\s", line)
            if m:
                cur = out.setdefault(m.group(1), {"path": "", "lp": None, "std": [], "large": []})
            elif cur is not None:
                t = line.strip()
                if t.startswith("BGP.as_path:"):
                    cur["path"] = t.split(":", 1)[1].strip()[:150]  # BIRD cuts long paths
                elif t.startswith("BGP.local_pref:"):
                    cur["lp"] = int(t.split(":")[1])
                elif t.startswith("BGP.community:"):
                    cur["std"] = sorted(tuple(int(x) for x in c.split(",")) for c in re.findall(r"\((\d+,\d+)\)", t))
                elif t.startswith("BGP.large_community:"):
                    cur["large"] = sorted(tuple(int(x) for x in c.split(",")) for c in re.findall(r"\((\d+, ?\d+, ?\d+)\)", t))
        return out

    def frr_routes(self, addresses):
        """Accepted routes of every neighbor in `addresses` {address: name}."""
        af = "show bgp ipv%d unicast " % self.fam
        table = self.vj(af + "json").get("routes") or {}
        out = {n: {} for n in addresses.values()}
        known = {v: k for k, v in bf.WELL_KNOWN.items()}
        for prefix in table:
            for p in self.vj(af + prefix + " json").get("paths") or []:
                name = addresses.get((p.get("peer") or {}).get("peerId"))
                if name is None:
                    continue
                std = [c for c in ((p.get("community") or {}).get("string") or "").split()]
                std = sorted(known[c] if c in known else tuple(int(x) for x in c.split(":")) for c in std)
                large = sorted(tuple(int(x) for x in c.split(":")) for c in ((p.get("largeCommunity") or {}).get("string") or "").split())
                path = (p.get("aspath") or {}).get("string") or ""
                out[name][prefix] = {"path": "" if path == "Local" else path[:150], "lp": p.get("locPrf", p.get("localpref")), "std": std, "large": large}
        return out
