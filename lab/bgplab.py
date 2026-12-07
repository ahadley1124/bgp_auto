#!/usr/bin/env python3
"""Virtual copy of the BGP network in Linux network namespaces, with failure tests.

  sudo lab/bgplab.py run                 build, deploy, run every scenario, tear down
  sudo lab/bgplab.py up                  build and deploy, leave it running
  sudo lab/bgplab.py test [NAME ...]     run scenarios against a running lab
  sudo lab/bgplab.py birdc NODE CMD...   e.g. birdc vultr-transit show protocols
  sudo lab/bgplab.py exec NODE CMD...    run a command in a node's namespace
  sudo lab/bgplab.py status | down

--netbox FILE uses your own data (scripts/netbox_fetch.py fetch > FILE) instead of lab/netbox.json.

The routers are configured by the real playbooks/deploy.yml (against a fake NetBox) and the tunnels
by the real bgp-auto-tunnels script. Neighbors, the "world" view and the RPKI cache are stand-ins.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "filter_plugins"))
import bgp_auto as b  # noqa: E402

# Not under /run: Debian mounts it noexec and the lab runs small scripts from here.
STATE = os.environ.get("BGPLAB_STATE", "/var/lib/bgplab")
PREFIX = "bl-"
WORLD_AS = 55555
ROA_BAD = "45.222.0.0/24"          # has a ROA for another AS, so any announcement of it is invalid
TRANSIT_ROUTES = {4: ["45.100.0.0/20", "45.101.0.0/20"], 6: ["2a0a:100::/32"]}


class LabError(Exception):
    pass


def sh(*cmd, check=True, **kw):
    p = subprocess.run(list(cmd), capture_output=True, text=True, **kw)
    if check and p.returncode:
        raise LabError("%s\n%s%s" % (" ".join(cmd), p.stdout[-4000:], p.stderr[-2000:]))
    return p


def ns(name, *cmd, **kw):
    return sh("ip", "netns", "exec", PREFIX + name, *cmd, **kw)


def write(path, text, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


def wait_for(what, fn, timeout=90, every=2):
    end = time.time() + timeout
    while True:
        if fn():
            return True
        if time.time() >= end:
            return False
        time.sleep(every)


# ---------------------------------------------------------------- planning


def load_data(path):
    with open(path) as f:
        data = json.load(f)
    # No monitoring VM in the lab, and every mesh node needs a mesh address.
    data["devices"] = [d for d in data["devices"]
                       if (d.get("role") or d.get("device_role") or {}).get("slug") != b.ROLE_MON]
    for i, d in enumerate(data["devices"]):
        cf = d.setdefault("custom_fields", {})
        if not cf.get("mesh_ip"):
            cf["mesh_ip"] = "100.96.200.%d/32" % (i + 1)
    return data


def plan(data):
    model = b.build_model(data, {})
    if model["errors"]:
        raise LabError("NetBox data problems:\n  " + "\n  ".join(model["errors"]))
    routers = [n for n in model["order"] if model["nodes"][n]["is_router"]]
    peers = {}
    for r in routers:
        for s in model["nodes"][r]["sessions"]:
            key = "%s/%d" % (r, s["remote_as"])
            p = peers.setdefault(key, {"router": r, "asn": s["remote_as"], "sessions": [], "class": s["class"]})
            p["sessions"].append(s)
    for i, (_, p) in enumerate(sorted(peers.items()), 1):
        p["name"] = "p%d-as%d" % (i, p["asn"])
        p["index"] = i
        if p["class"] == "transit":
            p["routes"] = TRANSIT_ROUTES
        else:
            p["routes"] = {4: ["45.%d.0.0/24" % (110 + i)], 6: ["2a0a:%x00::/32" % (0x20 + i)]}
    return model, routers, peers


def irr_data(peers):
    out = {}
    for p in peers.values():
        for s in p["sessions"]:
            if not s["irr_as_set"]:
                continue
            fam = s["family"]
            entries = out.setdefault(s["irr_as_set"], {}).setdefault(str(fam), [])
            for r in p["routes"][fam]:
                net = ipaddress.ip_network(r)
                wide = net.supernet(new_prefix=16) if fam == 4 else net
                entries.append({"prefix": str(wide), "exact": False, "greater-equal": wide.prefixlen,
                                "less-equal": 24 if fam == 4 else 48})
    return out


def covering(a, bb):
    """Smallest subnet holding both addresses where neither is the network or broadcast address."""
    x, y = ipaddress.ip_address(a), ipaddress.ip_address(bb)
    for length in range(x.max_prefixlen - 2, 7, -1):
        net = ipaddress.ip_network("%s/%d" % (x, length), strict=False)
        edges = (net.network_address, net.broadcast_address)
        if y in net and x not in edges and y not in edges:
            return length
    return 8


# ---------------------------------------------------------------- the lab


class Lab:
    def __init__(self):
        path = os.path.join(STATE, "lab.json")
        if not os.path.exists(path):
            raise LabError("the lab is not up (run: sudo lab/bgplab.py up)")
        with open(path) as f:
            saved = json.load(f)
        self.data = saved["data"]
        self.model, self.routers, self.peers = plan(self.data)
        self.netbox = None

    # ---- bird helpers
    def sock(self, node):
        return os.path.join(STATE, node, "bird.ctl")

    def conf(self, node):
        sub = "etc-bird" if node in self.routers else ""
        return os.path.join(STATE, node, sub, "bird.conf")

    def birdc(self, node, *args):
        return sh("birdc", "-s", self.sock(node), *args, check=False).stdout

    def start_bird(self, node):
        ns(node, "bird", "-c", self.conf(node), "-s", self.sock(node), "-P", os.path.join(STATE, node, "bird.pid"))

    def protocols(self, node):
        rows = {}
        for line in self.birdc(node, "show", "protocols").splitlines():
            f = line.split(None, 6)
            if len(f) >= 5 and f[1] in ("BGP", "OSPF", "RPKI"):
                rows[f[0]] = (f[1], f[3], f[6].strip() if len(f) > 6 else "")
        return rows

    def up_protocol(self, node, name):
        proto, state, info = self.protocols(node).get(name, ("", "", ""))
        return state == "up" and (proto == "OSPF" or info.startswith("Established"))

    def down_list(self):
        bad = []
        for r in self.routers:
            rows = self.protocols(r)
            if not rows:
                bad.append("%s: no protocols" % r)
            bad += ["%s %s (%s)" % (r, n, i or s) for n, (_, s, i) in rows.items() if not self.up_protocol(r, n)]
        return bad

    def routes(self, node, *args):
        out = self.birdc(node, "show", "route", *args)
        return set(re.findall(r"^([0-9a-f.:]+/\d+)\s", out, re.M))

    def has(self, node, prefix):
        return prefix in self.routes(node, prefix)

    def as_path(self, node, prefix):
        out = self.birdc(node, "show", "route", prefix, "primary", "all")
        m = re.search(r"(?:BGP\.as_path|bgp_path):\s*(.*)", out)
        return [int(x) for x in re.findall(r"\d+", m.group(1))] if m else []

    def own_aggregates(self):
        return [e["prefix"] for fam in ("4", "6") for e in self.model["own"][fam]]

    # ---- transits
    def transit_peers(self, router):
        return [p for p in self.peers.values() if p["router"] == router and p["class"] == "transit"]

    def primary(self):
        return self.model["primary"]

    def backup(self):
        for r in self.routers:
            if r != self.primary() and self.transit_peers(r):
                return r
        return None

    def world_via(self, router):
        """True when every own aggregate that has a path reaches the world through `router`'s transit."""
        asns = {p["asn"] for p in self.transit_peers(router)}
        paths = []
        for agg in self.own_aggregates():
            fam = ipaddress.ip_network(agg).version
            if any(s["family"] == fam for p in self.transit_peers(router) for s in p["sessions"]):
                paths.append(self.as_path("world", agg))
        return bool(paths) and all(p and p[0] in asns for p in paths)

    # ---- neighbor config
    def peer_config(self, p, extra=()):
        """extra: (prefix, [ASNs behind this neighbor]) to announce on top of the normal routes."""
        router = self.model["nodes"][p["router"]]
        lines = ["router id 10.201.0.%d;" % p["index"], "protocol device {}"]
        for fam in (4, 6):
            rows = [(r, [3356] if p["class"] == "transit" else []) for r in p["routes"][fam]]
            rows += [(r, path) for r, path in extra if ipaddress.ip_network(r).version == fam]
            sets = ["if net = %s then { %s }" % (r, " ".join("bgp_path.prepend(%d);" % a for a in reversed(path)))
                    for r, path in rows if path]
            lines.append("protocol static test%d { ipv%d { import filter { %s accept; }; }; %s }" % (
                fam, fam, " ".join(sets), " ".join("route %s blackhole;" % r for r, _ in rows)))
        for i, s in enumerate(p["sessions"]):
            lines.append("""protocol bgp r_%d {
    local %s as %d;
    neighbor %s as %d;
    hold time 15; graceful restart off; connect retry time 5; error wait time 2, 5;
    %s%s
    ipv%d { import keep filtered; import all; export where proto ~ "test*"; };
}""" % (i, s["remote_address"], p["asn"], s["local_address"], router["policy"]["own_asn"],
                "multihop %d;" % s["multihop"] if s["multihop"] else "",
                ' password "%s";' % s["password"] if s["password"] else "", s["family"]))
        if p["class"] == "transit":
            for fam, addr in ((4, "10.200.%d.1" % p["index"]), (6, "fd00:200:%d::1" % p["index"])):
                lines.append("""protocol bgp world%d {
    local %s as %d; neighbor %s as %d; hold time 15; graceful restart off; connect retry time 5;
    ipv%d { import none; export where source = RTS_BGP; };
}""" % (fam, addr, p["asn"], addr[:-1] + "0", WORLD_AS, fam))
        return "\n".join(lines) + "\n"

    def announce(self, p, extra=()):
        write(self.conf(p["name"]), self.peer_config(p, extra))
        out = self.birdc(p["name"], "configure")
        if "Reconfigur" not in out:
            raise LabError("neighbor %s rejected its config: %s" % (p["name"], out))

    # ---- RPKI
    def start_rtr(self):
        for r in self.routers:
            if self.model["nodes"][r]["rpki_validator"]:
                with open(os.path.join(STATE, r, "rtr.log"), "a") as log:
                    proc = subprocess.Popen(
                        ["ip", "netns", "exec", PREFIX + r, sys.executable, os.path.join(HERE, "rtr.py"),
                         os.path.join(STATE, "roas.json"), str(self.model["nodes"][r]["policy"]["rtr_port"])],
                        stdout=log, stderr=log, start_new_session=True)
                write(os.path.join(STATE, r, "rtr.pid"), str(proc.pid))

    def stop_rtr(self):
        for r in self.routers:
            path = os.path.join(STATE, r, "rtr.pid")
            if os.path.exists(path):
                with open(path) as f:
                    try:
                        os.kill(int(f.read()), signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                os.remove(path)

    def kick_rpki(self):
        for r in self.routers:
            for n, (proto, _, _) in self.protocols(r).items():
                if proto == "RPKI" and not self.up_protocol(r, n):
                    self.birdc(r, "restart", n)

    # ---- deploy with the real playbook
    def deploy(self, data=None, wait=90):
        """Run playbooks/deploy.yml (BIRD part) against a fake NetBox serving `data`."""
        write(os.path.join(STATE, "netbox.json"), json.dumps(data or self.data))
        server = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "tests", "mock_netbox.py"), "--fixture",
             os.path.join(STATE, "netbox.json"), "--page", "100"], stdout=subprocess.PIPE, text=True)
        try:
            url = "http://127.0.0.1:%s" % server.stdout.readline().strip()
            t = STATE + "/{{ inventory_hostname }}"
            ev = {"netbox_model_irr_file": os.path.join(STATE, "irr.json"),
                  "netbox_model_work_dir": os.path.join(STATE, "work"),
                  "bgp_connection": "local", "ansible_become": False, "bgp_mesh": False,
                  "bird_install": False, "bgp_manage_rpki": False,
                  "bird_conf_dir": t + "/etc-bird", "bgp_state_dir": t + "/state",
                  "bird_staging_dir": t + "/staging", "bird_backup_dir": t + "/backup",
                  "bgp_auto_dir": t + "/bgp-auto", "bgp_health_bin": t + "/health",
                  "birdc_bin": t + "/birdc", "bird_health_wait": wait}
            env = {k: v for k, v in os.environ.items()
                   if not k.startswith(("NETBOX_", "CLOUDFLARE_", "BGP_AUTO_"))}
            env.update(NETBOX_URL=url, NETBOX_TOKEN="testtoken", ANSIBLE_FORCE_COLOR="0",
                       ANSIBLE_CONFIG=os.path.join(ROOT, "ansible.cfg"),
                       ANSIBLE_LOCAL_TEMP=os.path.join(STATE, "ansible-tmp"),
                       ANSIBLE_REMOTE_TEMP=os.path.join(STATE, "ansible-tmp"),
                       PATH=os.path.join(STATE, "bin") + os.pathsep + os.environ["PATH"])
            log = os.path.join(STATE, "deploy.log")
            env["ANSIBLE_NOCOWS"] = "1"
            with open(log, "w") as out:
                code = subprocess.run(
                    ["ansible-playbook", "-i", "localhost,", os.path.join(ROOT, "playbooks", "deploy.yml"),
                     "--tags", "bird", "-e", json.dumps(ev)], stdout=out, stderr=subprocess.STDOUT,
                    env=env, cwd=ROOT).returncode
            with open(log) as f:
                return code, f.read()
        finally:
            server.terminate()
            server.wait()


# ---------------------------------------------------------------- build


def link(a, ifa, bns, ifb):
    sh("ip", "link", "add", "name", ifa, "netns", PREFIX + a, "type", "veth",
       "peer", "name", ifb, "netns", PREFIX + bns)
    ns(a, "ip", "link", "set", ifa, "up")
    ns(bns, "ip", "link", "set", ifb, "up")


def add_ns(name, forward=False):
    sh("ip", "netns", "add", PREFIX + name)
    ns(name, "ip", "link", "set", "lo", "up")
    settings = ["net.ipv6.conf.default.accept_dad=0", "net.ipv6.conf.all.accept_dad=0"]
    if forward:
        settings += ["net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1",
                     "net.ipv4.conf.all.rp_filter=2", "net.ipv4.conf.default.rp_filter=2"]
    for s in settings:
        ns(name, "sysctl", "-qw", s)


def add_bridge(name):
    add_ns(name)
    ns(name, "ip", "link", "add", "br0", "type", "bridge")
    ns(name, "ip", "link", "set", "br0", "up")


def plug(node, ifname, switch, port):
    link(node, ifname, switch, port)
    ns(switch, "ip", "link", "set", port, "master", "br0")


def addr_add(node, dev, address, length):
    extra = ["nodad"] if ":" in address else []
    ns(node, "ip", "addr", "replace", "%s/%d" % (address, length), "dev", dev, *extra)


def up(netbox_file, force=False):
    if os.geteuid():
        raise LabError("run as root (sudo)")
    missing = [t for t in ("bird", "birdc", "ip", "nft", "ansible-playbook", "sysctl") if not shutil.which(t)]
    if missing:
        raise LabError("missing: %s (run lab/setup.sh)" % ", ".join(missing))
    if os.path.exists("/etc/bgp-auto/tunnels.json") and not force:
        raise LabError("this host looks like a real bgp_auto router; use a throwaway VM (or --force)")
    if os.path.exists(os.path.join(STATE, "lab.json")) or os.path.exists(os.path.join(STATE, "namespaces")):
        raise LabError("a lab already exists; run: sudo lab/bgplab.py down")
    data = load_data(netbox_file)
    model, routers, peers = plan(data)
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    names = ["inet", "mesh", "world"] + routers + ["x-" + r for r in routers] + [p["name"] for p in peers.values()]
    taken = {l.split()[0] for l in sh("ip", "netns", "list").stdout.splitlines() if l}
    if taken & {PREFIX + n for n in names}:
        raise LabError("namespaces with the %s prefix already exist" % PREFIX)
    write(os.path.join(STATE, "namespaces"), "\n".join(PREFIX + n for n in names) + "\n")

    print("building %d routers and %d neighbors" % (len(routers), len(peers)))
    add_bridge("inet")
    add_bridge("mesh")
    for r in routers:
        add_ns(r, forward=True)
        add_bridge("x-" + r)
    # Underlays: the public internet (direct GRE) and the Cloudflare Mesh stand-in.
    for i, r in enumerate(routers):
        node = model["nodes"][r]
        for switch, dev, key in (("inet", "inet0", "gre_endpoint"), ("mesh", "mesh0", "mesh_ip")):
            if switch == "mesh" and not node["use_mesh"]:
                continue
            plug(r, dev, switch, "n%d" % i)
            addr_add(r, dev, node[key], 32)
            for other in routers:
                o = model["nodes"][other]
                if other != r and (switch == "inet" or o["use_mesh"]):
                    ns(r, "ip", "route", "add", o[key] + "/32", "dev", dev, "src", node[key])
    # One external segment per router (transit link or IX LAN), with its neighbors on it.
    ifaces = {}
    for p in sorted(peers.values(), key=lambda x: x["index"]):
        r = p["router"]
        add_ns(p["name"])
        dev = next((s["neighbor_interface"] for s in model["nodes"][r]["sessions"]
                    if s["remote_as"] == p["asn"] and s["neighbor_interface"]), "ext0")
        if (r, dev) not in ifaces:
            plug(r, dev, "x-" + r, "up%d" % len(ifaces))
            ifaces[(r, dev)] = True
        plug(p["name"], "eth0", "x-" + r, "n%d" % p["index"])
        for s in p["sessions"]:
            bits = 32 if s["family"] == 4 else 128
            length = bits if s["multihop"] else covering(s["local_address"], s["remote_address"])
            addr_add(r, dev, s["local_address"], length)
            addr_add(p["name"], "eth0", s["remote_address"], length)
            if s["multihop"]:
                ns(r, "ip", "route", "replace", "%s/%d" % (s["remote_address"], bits), "dev", dev)
                ns(p["name"], "ip", "route", "replace", "%s/%d" % (s["local_address"], bits), "dev", "eth0")
    # The "world": an outside AS that hears us through each transit provider.
    add_ns("world")
    for p in peers.values():
        if p["class"] != "transit":
            continue
        i = p["index"]
        link("world", "w%d" % i, p["name"], "world0")
        addr_add("world", "w%d" % i, "10.200.%d.0" % i, 31)
        addr_add(p["name"], "world0", "10.200.%d.1" % i, 31)
        addr_add("world", "w%d" % i, "fd00:200:%d::0" % i, 127)
        addr_add(p["name"], "world0", "fd00:200:%d::1" % i, 127)

    write(os.path.join(STATE, "lab.json"), json.dumps({"data": data}))
    lab = Lab()
    write(os.path.join(STATE, "irr.json"), json.dumps(irr_data(peers)))
    write(os.path.join(STATE, "roas.json"), json.dumps([[ROA_BAD, 24, 65000]]))
    write(os.path.join(STATE, "bin", "systemctl"), "#!/bin/sh\n[ \"$1\" = is-active ] && echo active\nexit 0\n", 0o700)

    print("creating tunnels with roles/tunnels/files/bgp-auto-tunnels")
    for r in routers:
        tp = b.tunnel_plan(model, r)
        if tp["errors"]:
            raise LabError("\n".join(tp["errors"]))
        cfg = os.path.join(STATE, r, "tunnels.json")
        write(cfg, json.dumps(tp))
        ns(r, sys.executable, os.path.join(ROOT, "roles", "tunnels", "files", "bgp-auto-tunnels"),
           "apply", "--config", cfg, "--state", os.path.join(STATE, r, "tunnels.managed"))

    print("starting neighbors, world view and RPKI cache")
    for p in peers.values():
        write(lab.conf(p["name"]), lab.peer_config(p))
        lab.start_bird(p["name"])
    world = ["router id 10.201.255.1;", "protocol device {}"]
    for p in peers.values():
        if p["class"] == "transit":
            for fam, a in ((4, "10.200.%d.0" % p["index"]), (6, "fd00:200:%d::0" % p["index"])):
                world.append("protocol bgp w%d_%d { local %s as %d; neighbor %s as %d; hold time 15; "
                             "graceful restart off; connect retry time 5; ipv%d { import all; export none; }; }"
                             % (p["index"], fam, a, WORLD_AS, a[:-1] + "1", p["asn"], fam))
    write(lab.conf("world"), "\n".join(world) + "\n")
    lab.start_bird("world")
    lab.start_rtr()
    for r in routers:
        write(lab.conf(r), "router id %s;\nprotocol device {}\n" % model["nodes"][r]["loopback4"])
        write(os.path.join(STATE, r, "birdc"), '#!/bin/sh\nexec birdc -s %s "$@"\n' % lab.sock(r), 0o700)
        lab.start_bird(r)

    print("deploying with playbooks/deploy.yml")
    code, out = lab.deploy()
    if code:
        raise LabError("deploy failed (log: %s/deploy.log)\n%s" % (STATE, out[-3000:]))
    lab.kick_rpki()
    print("waiting for every session")
    if not wait_for("all sessions", lambda: not lab.down_list(), 180):
        print("WARNING, still down:\n  " + "\n  ".join(lab.down_list()))
    return lab


def down():
    path = os.path.join(STATE, "namespaces")
    if not os.path.exists(path):  # never delete a directory the lab did not create
        print("no lab to remove")
        return
    with open(path) as f:
        for name in f.read().split():
            for pid in sh("ip", "netns", "pids", name, check=False).stdout.split():
                try:
                    os.kill(int(pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
            sh("ip", "netns", "del", name, check=False)
    shutil.rmtree(STATE, ignore_errors=True)
    print("lab removed")


# ---------------------------------------------------------------- scenarios


class Report:
    def __init__(self):
        self.failed = []
        self.count = 0

    def check(self, ok, what, detail=""):
        self.count += 1
        print("  %s  %s" % ("PASS" if ok else "FAIL", what), flush=True)
        if not ok:
            self.failed.append(what)
            if detail:
                print("        " + str(detail).replace("\n", "\n        "))
        return ok

    def skip(self, why):
        print("  SKIP  " + why)


def healthy(lab, rep, label="every router protocol is up"):
    ok = wait_for("healthy", lambda: not lab.down_list(), 180)
    return rep.check(ok, label, "\n".join(lab.down_list()))


def scenario_baseline(lab, rep):
    healthy(lab, rep)
    allowed = [ipaddress.ip_network(x) for x in lab.own_aggregates()]
    allowed += [ipaddress.ip_network(d["v6_block"]) for d in lab.model["nodes"].values() if d["v6_block"]]
    for p in lab.peers.values():
        got = set()
        for i in range(len(p["sessions"])):
            got |= lab.routes(p["name"], "protocol", "r_%d" % i)
        leaked = [r for r in got if not any(ipaddress.ip_network(r).version == a.version
                                            and ipaddress.ip_network(r).subnet_of(a) for a in allowed)]
        rep.check(got and not leaked, "%s (%s) receives our prefixes and nothing else" % (p["name"], p["class"]),
                  "received: %s" % (sorted(got) or "nothing"))
    for p in lab.peers.values():
        want = [r for fam in {s["family"] for s in p["sessions"]} for r in p["routes"][fam]]
        missing = [r for r in want if not wait_for(r, lambda: lab.has(p["router"], r), 30)]
        rep.check(not missing, "%s accepts the routes from %s" % (p["router"], p["name"]), "missing %s" % missing)
    if lab.backup():
        ok = wait_for("world", lambda: lab.world_via(lab.primary()), 60)
        rep.check(ok, "the world reaches us through %s" % lab.primary(),
                  {a: lab.as_path("world", a) for a in lab.own_aggregates()})


def scenario_bad_routes(lab, rep):
    nodes = lab.model["nodes"]
    own6 = [e["prefix"] for e in lab.model["own"]["6"]]
    for p in sorted(lab.peers.values(), key=lambda x: x["index"]):
        fams = {s["family"] for s in p["sessions"]}
        ix = p["class"].startswith("ix")
        bad = []
        if 4 in fams:
            bad += [("10.66.0.0/24", [], "bogon"), ("45.99.0.0/25", [], "longer than /24"),
                    ("0.0.0.0/0", [], "default route")]
            if ix:
                bad.append(("45.98.0.0/24", [3356], "tier-1 in the path"))
            if nodes[p["router"]]["rtr_servers"]:
                bad.append((ROA_BAD, [], "RPKI invalid"))
            if any(s["irr_filter"] and s["family"] == 4 for s in p["sessions"]):
                bad.append(("45.250.0.0/24", [], "not in the peer's IRR set"))
        if 6 in fams and own6:
            net = ipaddress.ip_network(own6[0])
            sub = ipaddress.ip_network((int(net.network_address) + (0xabc << 80), 48))
            bad.append((str(sub), [], "our own address space"))
        lab.announce(p, [(r, path) for r, path, _ in bad])
        names = [s["pname"] for s in p["sessions"]]

        def seen(prefix, filtered):
            args = ["filtered"] if filtered else []
            return any(prefix in lab.routes(p["router"], *args, "protocol", n) for n in names)

        try:
            for prefix, _, why in bad:
                arrived = wait_for(prefix, lambda: seen(prefix, True), 30)
                rep.check(arrived and not seen(prefix, False),
                          "%s rejects %s from %s: %s" % (p["router"], prefix, p["name"], why),
                          "never arrived" if not arrived else "accepted")
        finally:
            lab.announce(p)


def scenario_max_prefix(lab, rep):
    options = [(s["max_prefix"], p["index"], p, s) for p in lab.peers.values() for s in p["sessions"]
               if s["family"] == 4 and s["max_prefix_action"] == "disable" and s["max_prefix"] <= 2000]
    if not options:
        return rep.skip("no IX or customer session has a max_prefix of 2000 or less")
    limit, _, p, s = min(options, key=lambda o: o[:2])
    base = ipaddress.ip_network(p["routes"][4][0]).supernet(new_prefix=16)
    flood = [(str(n), []) for n in base.subnets(new_prefix=24)][1:limit + 10]
    if s["irr_filter"] is False:
        flood = [(str(ipaddress.ip_network((int(ipaddress.ip_address("46.0.0.0")) + (i << 8), 24))), [])
                 for i in range(limit + 10)]
    r = p["router"]
    lab.announce(p, flood)
    try:
        tripped = wait_for("limit", lambda: not lab.up_protocol(r, s["pname"]), 40)
        rep.check(tripped, "%s shuts %s after more than %d prefixes" % (r, s["pname"], limit),
                  lab.birdc(r, "show", "protocols", "all", s["pname"]))
        others = [x for x in lab.down_list() if s["pname"] not in x]
        rep.check(not others, "every other session stays up", "\n".join(others))
    finally:
        lab.announce(p)
        lab.birdc(r, "enable", s["pname"])
    healthy(lab, rep, "the session recovers after the leak stops and `enable`")


def scenario_rpki_down(lab, rep):
    lab.stop_rtr()
    try:
        time.sleep(10)
        bgp = [x for x in lab.down_list() if " rtr" not in x]
        rep.check(not bgp, "BGP and OSPF stay up with the RPKI cache gone", "\n".join(bgp))
        p = min((x for x in lab.peers.values() if 4 in {s["family"] for s in x["sessions"]}
                 and lab.model["nodes"][x["router"]]["rtr_servers"]), key=lambda x: x["index"])
        rep.check(all(lab.has(p["router"], r) for r in p["routes"][4]), "good routes are still there")
        names = [s["pname"] for s in p["sessions"]]
        lab.announce(p, [(ROA_BAD, [])])
        arrived = wait_for("bad", lambda: any(ROA_BAD in lab.routes(p["router"], "filtered", "protocol", n)
                                              for n in names), 30)
        rep.check(arrived, "cached ROAs still reject an invalid route")
        lab.announce(p)
    finally:
        lab.start_rtr()
        lab.kick_rpki()
    healthy(lab, rep, "RPKI sessions come back")


def scenario_transit_down(lab, rep):
    if not lab.backup():
        return rep.skip("only one router has a transit session")
    peers = lab.transit_peers(lab.primary())
    try:
        for p in peers:
            for i in range(len(p["sessions"])):
                lab.birdc(p["name"], "disable", "r_%d" % i)
        rep.check(wait_for("failover", lambda: lab.world_via(lab.backup()), 90),
                  "with %s's transit down the world reaches us through %s" % (lab.primary(), lab.backup()),
                  {a: lab.as_path("world", a) for a in lab.own_aggregates()})
        for r in lab.routers:
            probe = TRANSIT_ROUTES[4][0]
            rep.check(wait_for("route", lambda: lab.has(r, probe), 60), "%s still has transit routes" % r)
    finally:
        for p in peers:
            for i in range(len(p["sessions"])):
                lab.birdc(p["name"], "enable", "r_%d" % i)
    healthy(lab, rep, "everything recovers")
    rep.check(wait_for("failback", lambda: lab.world_via(lab.primary()), 60), "traffic returns to the primary")


def scenario_tunnel_down(lab, rep):
    pair = next(((a, t) for a in lab.routers for t in lab.model["nodes"][a]["tunnels"] if t["kind"] == "mesh"), None)
    if not pair:
        return rep.skip("no router pair has a mesh backup tunnel")
    a, bb = pair[0], pair[1]["peer"]
    na, nb = lab.model["nodes"][a], lab.model["nodes"][bb]

    def via():
        return ns(a, "ip", "route", "get", nb["loopback4"], check=False).stdout

    try:
        for node, other in ((a, nb), (bb, na)):
            ns(node, "nft", "add table inet lab; add chain inet lab in { type filter hook input priority 0; }; "
                          "add rule inet lab in ip saddr %s ip protocol gre drop" % other["gre_endpoint"])
        ok = wait_for("mesh", lambda: " grm-" in via(), 60)
        rep.check(ok, "direct GRE between %s and %s blocked: IPv4 moves to the mesh tunnel" % (a, bb), via())
        if na["loopback6"] and nb["loopback6"]:
            def via6():
                p = ns(a, "ip", "-6", "route", "get", nb["loopback6"], check=False)
                return p.stdout + p.stderr
            ok = wait_for("mesh6", lambda: " grm-" in via6(), 30)
            mtu = b.TUNNEL_DEFAULTS["mtu_mesh"]
            rep.check(ok, "IPv6 moves to the mesh tunnel too", via6().strip() + (
                "\nThe mesh tunnel MTU is %d; Linux turns IPv6 off below 1280." % mtu if mtu < 1280 else ""))
        time.sleep(35)  # past the 30 s iBGP hold time
        healthy(lab, rep, "iBGP and OSPF stay up over the mesh")
    finally:
        for node in (a, bb):
            ns(node, "nft", "delete", "table", "inet", "lab", check=False)
    rep.check(wait_for("direct", lambda: " gre-" in via(), 60), "traffic returns to the direct tunnel", via())


def scenario_primary_down(lab, rep):
    if not lab.backup():
        return rep.skip("only one router has a transit session")
    r = lab.primary()
    links = [l.split(":")[1].strip().split("@")[0] for l in ns(r, "ip", "-o", "link", "show", "type", "veth").stdout.splitlines()]
    try:
        for dev in links:
            ns(r, "ip", "link", "set", dev, "down")
        # Do not look until the backup has given up on the primary: until then it still holds the old
        # iBGP routes and the world would appear fine.
        back = lab.backup()
        lost = [p["p4"] for p in lab.model["nodes"][back]["ibgp"] if p["peer"] == r]
        rep.check(wait_for("dead", lambda: not any(lab.up_protocol(back, n) for n in lost), 200, 5),
                  "%s notices that %s is gone" % (back, r))
        time.sleep(20)
        ok = wait_for("backup", lambda: lab.world_via(back), 60, 5)
        rep.check(ok, "with router %s dead, our prefixes are still announced through %s" % (r, lab.backup()),
                  "the world's paths: %s\n%s originates: %s" % (
                      {a: lab.as_path("world", a) for a in lab.own_aggregates()},
                      lab.backup(), lab.model["nodes"][lab.backup()]["originate"]))
    finally:
        for dev in links:
            ns(r, "ip", "link", "set", dev, "up")
        # Taking a link down drops its IPv6 addresses and its routes: put them back.
        restore_links(lab, r)
    healthy(lab, rep, "everything recovers")


def restore_links(lab, r):
    model = lab.model
    node = model["nodes"][r]
    for dev, key, want in (("inet0", "gre_endpoint", lambda o: True), ("mesh0", "mesh_ip", lambda o: o["use_mesh"])):
        if key == "mesh_ip" and not node["use_mesh"]:
            continue
        for other in lab.routers:
            if other != r and want(model["nodes"][other]):
                ns(r, "ip", "route", "replace", model["nodes"][other][key] + "/32", "dev", dev, "src", node[key])
    for p in lab.peers.values():
        if p["router"] != r:
            continue
        dev = next((s["neighbor_interface"] for s in node["sessions"]
                    if s["remote_as"] == p["asn"] and s["neighbor_interface"]), "ext0")
        for s in p["sessions"]:
            bits = 32 if s["family"] == 4 else 128
            addr_add(r, dev, s["local_address"], bits if s["multihop"] else covering(s["local_address"], s["remote_address"]))
            if s["multihop"]:
                ns(r, "ip", "route", "replace", "%s/%d" % (s["remote_address"], bits), "dev", dev)


def digest(path):
    h = hashlib.sha256()
    for root, dirs, files in os.walk(path):
        dirs.sort()
        for f in sorted(files):
            with open(os.path.join(root, f), "rb") as fh:
                h.update(f.encode() + fh.read())
    return h.hexdigest()


def scenario_rollback(lab, rep):
    target = lab.backup()
    if not target:
        return rep.skip("needs a second router with a transit session")
    labels = {s["label"] for p in lab.transit_peers(target) for s in p["sessions"]}
    bad = json.loads(json.dumps(lab.data))
    for s in bad["sessions"]:
        if s["device"]["name"] == target and (s.get("name") or "session-%s" % s.get("id")) in labels:
            s["password"] = "wrong-on-purpose"
    live = os.path.join(STATE, target, "etc-bird")
    later = lab.routers[lab.routers.index(target) + 1:]
    before = {r: digest(os.path.join(STATE, r, "etc-bird")) for r in [target] + later}
    code, out = lab.deploy(bad, wait=30)
    rep.check(code != 0 and "previous config kept" in out,
              "a wrong transit password on %s fails the deploy and rolls back" % target, out[-1500:])
    rep.check(digest(live) == before[target], "%s's config files are back to what they were" % target)
    rep.check(all(digest(os.path.join(STATE, r, "etc-bird")) == before[r] for r in later),
              "the rollout stopped before %s" % (", ".join(later) or "any later router"))
    healthy(lab, rep, "the running BIRD is healthy again")


SCENARIOS = [
    ("baseline", scenario_baseline),
    ("bad-routes", scenario_bad_routes),
    ("max-prefix", scenario_max_prefix),
    ("rpki-down", scenario_rpki_down),
    ("tunnel-down", scenario_tunnel_down),
    ("transit-down", scenario_transit_down),
    ("primary-down", scenario_primary_down),
    ("rollback", scenario_rollback),
]


def test(lab, names):
    known = dict(SCENARIOS)
    unknown = [n for n in names if n not in known]
    if unknown:
        raise LabError("unknown scenario %s; choose from %s" % (", ".join(unknown), ", ".join(known)))
    rep = Report()
    for name, fn in SCENARIOS:
        if names and name not in names:
            continue
        print("\n== %s" % name, flush=True)
        try:
            fn(lab, rep)
        except LabError as e:
            rep.check(False, "%s crashed" % name, e)
    print("\n%d checks, %d failed" % (rep.count, len(rep.failed)))
    for f in rep.failed:
        print("  FAIL  " + f)
    return 1 if rep.failed else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--netbox", default=os.path.join(HERE, "netbox.json"))
    ap.add_argument("--force", action="store_true", help="run even if this host looks like a real router")
    ap.add_argument("--keep", action="store_true", help="run: leave the lab up afterwards")
    ap.add_argument("command", choices=["run", "up", "test", "status", "down", "birdc", "exec"])
    ap.add_argument("args", nargs=argparse.REMAINDER)
    a = ap.parse_args(argv)
    try:
        if a.command == "down":
            down()
        elif a.command == "up":
            up(a.netbox, a.force)
            print("lab is up. Try: sudo lab/bgplab.py status")
        elif a.command == "run":
            keep = a.keep
            try:
                return test(up(a.netbox, a.force), a.args)
            except LabError as e:
                if any(x in str(e) for x in ("already exist", "run as root", "real bgp_auto", "missing:")):
                    keep = True
                raise
            finally:
                if not keep:
                    down()
        elif a.command == "test":
            return test(Lab(), a.args)
        elif a.command == "status":
            lab = Lab()
            for r in lab.routers:
                print("== %s\n%s" % (r, lab.birdc(r, "show", "protocols")))
        elif a.command in ("birdc", "exec"):
            if len(a.args) < 2:
                raise LabError("usage: %s NODE COMMAND..." % a.command)
            lab = Lab()
            node, rest = a.args[0], a.args[1:]
            if a.command == "birdc":
                print(lab.birdc(node, *rest), end="")
            else:
                return subprocess.call(["ip", "netns", "exec", PREFIX + node] + rest)
    except LabError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
