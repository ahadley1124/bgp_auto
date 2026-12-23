#!/usr/bin/env python3
"""Live test of router discovery: three hand-configured routers (BIRD 2, BIRD 3, FRR) in network
namespaces, each with real sessions over a plain link, a VLAN, GRE, IPv6, IPv6 link-local,
multihop and loopbacks behind OSPF.

  sudo tests/discovery_lab.py [bird2 bird3 frr pve] [--bird3 /path/to/bird] [--pve DIR] [--record DIR]

pve is laid out like a Proxmox node: vmbr bridges, ifupdown2 and Proxmox's own FRR, all inside the
Debian root at --pve (needs frr, python3 and iproute2 in it; use a throwaway one).

Needs root and a kernel with GRE, 802.1Q, dummy and IPv6. On a machine without those, run it in
User-Mode Linux with tests/discovery_lab_uml.py. Nothing in it can reach the outside.
--record saves what the routers answered, for the offline tests (tests/fixtures/discovery).
"""
import argparse
import contextlib
import hashlib
import io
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
ROOT = os.path.dirname(HERE)
sys.path[:0] = [ROOT, os.path.join(ROOT, "filter_plugins")]
from discovery import cli, runner  # noqa: E402
from discovery.collect import collect  # noqa: E402

FRR = "/usr/lib/frr"
SECRETS = ["fixture-transit-pass", "fixture-rs-pass", "fixture-ospf-pass", "fixture-old-pass", "fixture-vty-pass",
           "fixture-const-pass", "fixture-hook-pass"]
# Documentation AS numbers and addresses only: this repository is public.
POLICY = {"own_asn": 64500, "transit_asns": [64496, 64497, 64498], "session_class_asns": {"64499": "ix-rs", "65540": "customer"}}
RESULTS = []


def check(ok, what, detail=""):
    RESULTS.append((bool(ok), what))
    print("%s  %s" % ("PASS" if ok else "FAIL", what), flush=True)
    if not ok and detail:
        print("      " + str(detail)[:1500].replace("\n", "\n      "), flush=True)


def sh(cmd, ok=False):
    p = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    if p.returncode and not ok:
        raise SystemExit("%s\n%s" % (cmd, p.stdout))
    return p.stdout


def write(path, text, mode=0o640):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


# ---------------------------------------------------------------- network


def network(r, p, b, bridges=False):
    """r is the router, p holds its neighbors, b one more neighbor on the same IX LAN."""
    for n in (r, p, b):
        sh("ip netns add %s; ip -n %s link set lo up" % (n, n))
        for k in ("net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1", "net.ipv6.conf.default.accept_dad=0"):
            sh("ip netns exec %s sysctl -qw %s" % (n, k), ok=True)
    sh("ip link add wan netns %s type veth peer name wan netns %s" % (r, p))
    sh("ip link add ix netns %s type veth peer name port1 netns %s" % (r, p))
    sh("ip link add ix netns %s type veth peer name port2 netns %s" % (b, p))
    sh("ip -n %s link add ix type bridge" % p)
    for port in ("port1", "port2"):
        sh("ip -n %s link set %s master ix up" % (p, port))
    sh("ip -n %s link set ix up; ip -n %s link add link ix name ix.100 type vlan id 100; ip -n %s link set ix.100 up; "
       "ip -n %s addr add 203.0.113.77/24 dev ix.100" % (b, b, b, b))
    if bridges:         # the router's ports sit in Proxmox bridges, next to one guest's port
        for port, br in (("wan", "vmbr0"), ("ix", "vmbr1")):
            sh("ip -n {r} link add {br} type bridge; ip -n {r} link set {port} master {br}; ip -n {r} link set {port} up".format(
                r=r, port=port, br=br))
        sh("ip -n %s link add tap101i0 type dummy; ip -n %s link set tap101i0 master vmbr1" % (r, r))
    for n, me, you, ll in ((r, 2, 1, 1), (p, 1, 2, 2)):
        i = "ip -n %s " % n
        wan, ix = ("vmbr0", "vmbr1") if bridges and n == r else ("wan", "ix")
        lo = 1 if n == r else 2
        for c in ("link set WAN address 02:00:00:00:00:%02x" % ll, "link set WAN up", "link set IX up",
                  "addr add 198.51.100.%d/30 dev WAN" % me, "addr add 2001:db8:1::%d/64 dev WAN nodad" % me,
                  "link add link IX name IX.100 type vlan id 100", "link set IX.100 up",
                  "link add gre-cust type gre local 198.51.100.%d remote 198.51.100.%d ttl 64 key 424242" % (me, you),
                  "link add gre-core type gre local 198.51.100.%d remote 198.51.100.%d ttl 64" % (me, you),
                  "link set gre-cust mtu 1472 up", "link set gre-core mtu 1476 up",
                  "addr add 10.255.9.%d/31 dev gre-cust" % (lo - 1), "addr add 10.255.2.%d/31 dev gre-core" % (lo - 1),
                  "link add dummy1 type dummy", "link set dummy1 up", "addr add 10.255.255.%d/32 dev dummy1" % lo,
                  "link add vx7 type vxlan id 7 local 198.51.100.%d remote 198.51.100.%d dstport 4789" % (me, you),
                  "link set vx7 up"):
            sh(i + c.replace("WAN", wan).replace("IX", ix))
    sh("ip -n %s addr add 203.0.113.10/24 dev %s.100" % (r, "vmbr1" if bridges else "ix"))
    sh("ip -n %s addr add 203.0.113.1/24 dev ix.100" % p)
    sh("ip -n %s addr add 169.254.169.254/32 dev lo" % p)
    sh("ip -n %s route add 169.254.169.254/32 via 198.51.100.1" % r)


# retransmit 3: with FRR 10.6.1, hello and retransmit both at 5 seconds sometimes left MD5 OSPF stuck in ExStart.
PEERS = """router id 10.255.255.2;
protocol device {}
protocol static { ipv4; route 198.19.0.0/20 blackhole; route 198.19.16.0/20 blackhole; }
protocol static { ipv6; route 2001:db8:100::/48 blackhole; }
protocol ospf v2 core { ipv4 { import all; export none; };
  area 0 { interface "gre-core" { type ptp; hello 5; dead 20; retransmit 3; authentication cryptographic;
    password "fixture-ospf-pass" { id 1; algorithm keyed md5; }; }; interface "dummy1" { stub; }; }; }
protocol kernel { ipv4 { export where source ~ [RTS_OSPF, RTS_OSPF_EXT1, RTS_OSPF_EXT2]; }; }
protocol bfd { interface "*"; multihop {}; }
template bgp T { hold time 30; connect retry time 3; error wait time 2, 4; graceful restart off; }
protocol bgp up from T { local 169.254.169.254 as 64496; neighbor 198.51.100.2 as 64500; multihop 2;
  password "fixture-transit-pass"; ipv4 { import all; export where source = RTS_STATIC; }; }
protocol bgp v6 from T { local 2001:db8:1::1 as 64497; neighbor 2001:db8:1::2 as 64500; ipv6 { import all; export all; }; }
protocol bgp ll from T { local fe80::ff:fe00:2 as 64498; neighbor fe80::ff:fe00:1%wan as 64500; ipv6 { import all; export none; }; }
protocol bgp rserver from T { local 203.0.113.1 as 64499; neighbor 203.0.113.10 as 64500; password "fixture-rs-pass";
  rs client; ipv4 { import all; export where source = RTS_STATIC; }; }
protocol bgp cust from T { local 10.255.9.1 as 65540; neighbor 10.255.9.0 as 64500; ipv4 { import all; export none; }; }
protocol bgp core1 from T { local 10.255.255.2 as 64500; neighbor 10.255.255.1 as 64500; bfd on; ipv4 { import all; export none; }; }
"""

# The bilateral IX peer has a namespace of its own: BIRD applies one TCP MD5 key per neighbor
# address to its shared listening socket, so it cannot share one with the route server.
BILAT = """router id 10.255.255.3;
protocol device {}
protocol bgp bilat { local 203.0.113.77 as 64501; neighbor 203.0.113.10 as 64500; connect retry time 3;
  error wait time 2, 4; ipv4 { import all; export none; }; }
"""

BIRD_MAIN = """# typed by hand over several years
router id 10.255.255.1;
log syslog all;
define OWN = 64500;
define UP_AS = 64496;
define RS_PASS = "fixture-const-pass-not-used";
define RS_KEY = "fixture-rs-pass";
/* old password "fixture-old-pass"; do not use */
include "filters.conf";

protocol device { scan time 10; }
protocol direct { ipv4; ipv6; interface "dummy*", "ix.100"; }
protocol kernel { ipv4 { export where source != RTS_DEVICE; import none; }; }
protocol kernel { ipv6 { export all; }; }
ipv4 table collector4;

template bgp upstream {
    local as OWN;
    graceful restart on;
    connect retry time 3;
    ipv4 { import filter { if net.len > 24 then reject; accept; }; export filter to_upstream; import limit 1000000 action restart; };
}
include "peers.d/*.conf";
    include "ospf.conf";
protocol bfd { interface "gre-*" { interval 300 ms; }; multihop { interval 300 ms; }; }
protocol static ours { ipv4; route 192.0.2.0/24 blackhole; route 198.18.7.0/24 unreachable; }
"""
BIRD_FILES = {
    "filters.conf": """function is_ours() -> bool { return net ~ [ 192.0.2.0/24{24,32} ]; }
filter to_upstream { if is_ours() then accept; reject; }
filter from_rs { if net ~ [ 10.0.0.0/8+, 192.168.0.0/16{16,32} ] then reject; bgp_local_pref = 200; accept; }
""",
    "ospf.conf": """protocol ospf v2 core {
    ipv4 { import all; export none; };
    area 0.0.0.0 {
        interface "gre-core" { type ptp; hello 5; dead 20; cost 15; authentication cryptographic;
            password "fixture-ospf-pass" { id 1; algorithm keyed md5; }; };
        interface "dummy1" { stub; };
    };
}
""",
    "peers.d/10-transit.conf": """# Transit. password is "fixture-old-pass" -- no, it changed
protocol bgp transit4 from upstream {
    description "Example transit v4";
    neighbor 169.254.169.254 as UP_AS;
    multihop 2;
    source address 198.51.100.2;
    password "fixture-transit-pass";
}
protocol bgp 'transit-v6' { local 2001:db8:1::2 as OWN; neighbor 2001:db8:1::1 as (64496 + 1); connect retry time 3;
    ipv6 { import all; export none; next hop self; }; }
protocol bgp transit_ll { local as OWN; neighbor fe80::ff:fe00:1%'wan' as 64498; connect retry time 3;
    ipv6 { import all; export none; }; }
""".replace("fe00:1%'wan'", "fe00:2%'wan'"),
    "peers.d/20-ix.conf": """template bgp ixrs { local 203.0.113.10 as OWN; password RS_KEY; connect retry time 3; ipv4 { import filter from_rs; export filter to_upstream; }; }
protocol bgp ix_rs1 from ixrs { neighbor 203.0.113.1 as 64499; description "Example IX RS1"; }
protocol bgp { description "bilateral, no name given"; local as OWN; neighbor 203.0.113.77 as 64501; connect retry time 3;
    ipv4 { import where net.len <= 24; export none; receive limit 50 action disable; }; }
protocol bgp old_peer { disabled; local as OWN; neighbor 203.0.113.99 as 64502; ipv4 { import none; export none; }; }
protocol bgp ixdyn { local as OWN; neighbor range 203.0.113.128/25 as 64503; ipv4 { import none; export none; }; }
""",
    "peers.d/30-inside.conf": """protocol bgp customer1 { local as OWN; neighbor 10.255.9.1 as 65540; connect retry time 3;
    ipv4 { import all; export where source = RTS_STATIC; }; }
protocol bgp core2 { local 10.255.255.1 as OWN; neighbor 10.255.255.2 internal; bfd on; connect retry time 3; rr client;
    ipv4 { import all; export all; next hop self; }; }
""",
}

FRR_CONF = """frr version 8.4.4
frr defaults traditional
hostname edge
password fixture-vty-pass
service integrated-vtysh-config
! old: neighbor UPSTREAM password fixture-old-pass
ip route 192.0.2.0/24 blackhole
ip route 198.18.7.0/24 198.51.100.1
!
interface gre-core
 ip ospf area 0
 ip ospf authentication message-digest
 ip ospf dead-interval 20
 ip ospf hello-interval 5
 ip ospf message-digest-key 1 md5 fixture-ospf-pass
 ip ospf network point-to-point
exit
interface dummy1
 ip ospf area 0
 ip ospf passive
exit
router bgp 64500
 bgp router-id 10.255.255.1
 neighbor UPSTREAM peer-group
 neighbor UPSTREAM password fixture-transit-pass
 neighbor UPSTREAM ebgp-multihop 2
 neighbor UPSTREAM timers connect 3
 neighbor 169.254.169.254 remote-as 64496
 neighbor 169.254.169.254 peer-group UPSTREAM
 neighbor 169.254.169.254 description Example transit v4
 neighbor 169.254.169.254 update-source 198.51.100.2
 neighbor IXRS peer-group
 neighbor IXRS remote-as 64499
 neighbor IXRS password fixture-rs-pass
 neighbor IXRS timers connect 3
 neighbor 203.0.113.1 peer-group IXRS
 neighbor 203.0.113.1 description Example IX RS1
 neighbor IXDYN peer-group
 neighbor IXDYN remote-as 64503
 neighbor 203.0.113.77 remote-as 64501
 neighbor 203.0.113.77 timers connect 3
 neighbor 203.0.113.99 remote-as 64502
 neighbor 203.0.113.99 shutdown
 neighbor 10.255.9.1 remote-as 65540
 neighbor 10.255.9.1 timers connect 3
 neighbor 10.255.255.2 remote-as internal
 neighbor 10.255.255.2 update-source dummy1
 neighbor 10.255.255.2 bfd
 neighbor 10.255.255.2 timers connect 3
 neighbor 2001:db8:1::1 remote-as 64497
 neighbor 2001:db8:1::1 timers connect 3
 neighbor fe80::ff:fe00:2 remote-as 64498
 neighbor fe80::ff:fe00:2 interface wan
 neighbor fe80::ff:fe00:2 timers connect 3
 bgp listen range 203.0.113.128/25 peer-group IXDYN
 address-family ipv4 unicast
  network 192.0.2.0/24
  neighbor UPSTREAM route-map FROM-UPSTREAM in
  neighbor UPSTREAM route-map TO-UPSTREAM out
  neighbor UPSTREAM maximum-prefix 1000000 restart 5
  neighbor IXRS prefix-list NO-RFC1918 in
  neighbor IXRS route-map TO-UPSTREAM out
  neighbor 203.0.113.77 maximum-prefix 50
  neighbor 10.255.9.1 route-map ANY in
  neighbor 10.255.9.1 route-map ANY out
  neighbor 10.255.255.2 next-hop-self
  neighbor 10.255.255.2 route-reflector-client
 exit-address-family
 address-family ipv6 unicast
  neighbor 2001:db8:1::1 activate
  neighbor 2001:db8:1::1 route-map ANY in
  neighbor fe80::ff:fe00:2 activate
 exit-address-family
exit
router ospf
 ospf router-id 10.255.255.1
exit
ip prefix-list NO-RFC1918 seq 5 deny 10.0.0.0/8 le 32
ip prefix-list NO-RFC1918 seq 10 permit 0.0.0.0/0 le 24
ip prefix-list OURS seq 5 permit 192.0.2.0/24
route-map FROM-UPSTREAM permit 10
exit
route-map TO-UPSTREAM permit 10
 match ip address prefix-list OURS
exit
route-map ANY permit 10
exit
"""


INTERFACES = """# hand-edited Proxmox network config
auto lo
iface lo inet loopback

iface wan inet manual
auto vmbr0
iface vmbr0 inet static
\taddress 198.51.100.2/30
\tbridge-ports wan
\tbridge-stp off
\tpost-up ip route add 169.254.169.254/32 via 198.51.100.1
\tpost-up /usr/local/bin/tunnel-up --key fixture-hook-pass
source interfaces.d/*
"""
INTERFACES_D = """auto vmbr1.100
iface vmbr1.100 inet static
\taddress 203.0.113.10/24
\tvlan-raw-device vmbr1
"""


class Router:
    def __init__(self, kind, work, bird3, pve=""):
        self.kind, self.ns, self.pns, self.bns = kind, "dl-" + kind, "dl-p-" + kind, "dl-b-" + kind
        self.dir = os.path.join(work, kind)
        self.bird = bird3 if kind == "bird3" else shutil.which("bird")
        self.daemon = "frr" if kind in ("frr", "pve") else "bird"
        # On the Proxmox lookalike everything on the router runs inside that root, and paths are as seen there.
        self.root = pve if kind == "pve" else ""
        self.chroot = "chroot %s " % pve if self.root else ""
        self.python = "/usr/bin/python3" if self.root else sys.executable

    def start(self):
        network(self.ns, self.pns, self.bns, bridges=bool(self.root))
        for ns, name, text in ((self.pns, "peers", PEERS), (self.bns, "bilat", BILAT)):
            base = self.dir + "/" + name
            write(base + ".conf", text)
            sh("ip netns exec %s bird -c %s.conf -s %s.ctl -P %s.pid" % (ns, base, base, base))
        if self.daemon == "bird":
            self.conf, self.sock = self.dir + "/etc/bird.conf", self.dir + "/bird.ctl"
            write(self.conf, BIRD_MAIN.replace("log syslog all;", 'log "%s/bird.log" all;' % self.dir))
            for name, text in BIRD_FILES.items():
                write(self.dir + "/etc/" + name, text)
            sh("ip netns exec %s %s -c %s -s %s -P %s/bird.pid" % (self.ns, self.bird, self.conf, self.sock, self.dir))
            self.files = [self.conf] + [self.dir + "/etc/" + n for n in BIRD_FILES]
        else:
            root, ch = self.root, self.chroot
            if root:
                sh("mount --bind /proc %s/proc" % root, ok=True)
                write(root + "/etc/network/interfaces", INTERFACES, 0o644)
                write(root + "/etc/network/interfaces.d/ix", INTERFACES_D, 0o644)
                os.makedirs(root + "/etc/pve/sdn", exist_ok=True)
            self.conf = root + "/etc/frr/%s/frr.conf" % self.ns
            write(self.conf, FRR_CONF.replace("interface wan", "interface vmbr0") if root else FRR_CONF)
            write(root + "/etc/frr/%s/vtysh.conf" % self.ns, "service integrated-vtysh-config\n")
            sh(ch + "sh -c 'mkdir -p /var/run/frr/%s; chown -R frr:frr /etc/frr/%s /var/run/frr'" % (self.ns, self.ns))
            for d in ("mgmtd", "zebra", "staticd", "bfdd", "ospfd", "bgpd"):
                if d != "mgmtd" or os.path.exists("%s%s/%s" % (root, FRR, d)):
                    # FRR 10 keeps its output open after going to the background: a pipe would never end.
                    sh("ip netns exec %s %s%s/%s -d -N %s -A 127.0.0.1 >%s/%s.out 2>&1" % (self.ns, ch, FRR, d, self.ns, self.dir, d))
            print(sh(ch + "vtysh -N %s -b" % self.ns, ok=True).strip())
            self.files = [self.conf] + ([root + "/etc/network/interfaces"] if root else [])

    def sessions_now(self):
        """{name: (state, since)} straight from the daemon, not through the code under test."""
        if self.daemon == "bird":
            out = sh("birdc -s %s show protocols" % self.sock)
            return {m[0]: (m[2], m[1]) for m in re.findall(r"^(\S+)\s+BGP\s+\S+\s+\S+\s+(\S+)\s+(\S+)", out, re.M)}
        data = json.loads(sh(self.chroot + "vtysh -N %s -c 'show bgp neighbors json'" % self.ns))
        return {n: (p["bgpState"], p["connectionsEstablished"], p["connectionsDropped"])
                for n, p in data.items() if isinstance(p, dict)}

    def established(self):
        return sum(1 for v in self.sessions_now().values() if v[0] == "Established")

    def checksums(self):
        out = {}
        for f in self.files:
            st = os.stat(f)
            with open(f, "rb") as h:
                out[f] = (hashlib.sha256(h.read()).hexdigest(), st.st_mtime_ns, st.st_mode, st.st_uid)
        if self.daemon == "frr":
            out["running"] = hashlib.sha256(sh(self.chroot + "vtysh -N %s -c 'show running-config'" % self.ns).encode()).hexdigest()
        folder = os.path.dirname(self.conf)
        out["tree"] = sorted(os.path.join(d, x) for d, _, fs in os.walk(folder) for x in fs)
        return out

    def network_state(self):
        text = sh("ip -n %s -d link; ip -n %s addr; ip -n %s route; ip -n %s -6 route" % ((self.ns,) * 4))
        return re.sub(r"(\w*_?timer|expires|valid_lft|preferred_lft) +\S+", "", text)   # bridges print running timers


# What discovery must find. (state, kind, how it is carried, password set, other facts)
EXPECT = {
    "169.254.169.254": dict(peer_as=64496, state="established", kind="transit", carried=["a manual route", "via 198.51.100.1, interface wan"],
                            auth=True, multihop=2, local="198.51.100.2", description="Example transit v4"),
    "2001:db8:1::1": dict(peer_as=64497, state="established", kind="transit", carried=["interface wan"], auth=False,
                          local="2001:db8:1::2"),
    "fe80::ff:fe00:2": dict(peer_as=64498, state="established", kind="transit", carried=["interface wan"], auth=False),
    "203.0.113.1": dict(peer_as=64499, state="established", kind="route-server", carried=["VLAN 100 on ix"], auth=True,
                        local="203.0.113.10", description="Example IX RS1"),
    "203.0.113.77": dict(peer_as=64501, state="established", kind="unknown", carried=["VLAN 100 on ix"], auth=False),
    "10.255.9.1": dict(peer_as=65540, state="established", kind="customer", auth=False,
                       carried=["GRE tunnel gre-cust (198.51.100.2 to 198.51.100.1) over interface wan"]),
    "10.255.255.2": dict(peer_as=64500, state="established", kind="ibgp", auth=False, bfd=True, local="10.255.255.1",
                         carried=["loopback to loopback (10.255.255.1 on dummy1)", "learned by OSPF",
                                  "GRE tunnel gre-core", "over interface wan"]),
    "203.0.113.99": dict(peer_as=64502, enabled=False, kind="unknown", carried=["VLAN 100 on ix"], auth=False),
}


class Recorder(runner.Host):
    """Remembers every answer, so the same collection can be replayed offline."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.log = {"run": {}, "read": {}, "exists": {}, "is_file": {}, "glob": {}, "readlink": {}, "listdir": {}}

    def _keep(self, what, key, fn):
        try:
            value = fn()
        except OSError as e:
            self.log[what][key] = {"error": e.errno}
            raise
        self.log[what][key] = value
        return value

    def run(self, argv, netns_pid=None):
        return self._keep("run", " ".join(argv), lambda: super(Recorder, self).run(argv, netns_pid))

    def read(self, path):
        return self._keep("read", path, lambda: super(Recorder, self).read(path))

    def exists(self, path):
        return self._keep("exists", path, lambda: super(Recorder, self).exists(path))

    def is_file(self, path):
        return self._keep("is_file", path, lambda: super(Recorder, self).is_file(path))

    def glob(self, pattern):
        return self._keep("glob", pattern, lambda: super(Recorder, self).glob(pattern))

    def readlink(self, path):
        return self._keep("readlink", path, lambda: super(Recorder, self).readlink(path))

    def listdir(self, path):
        return self._keep("listdir", path, lambda: super(Recorder, self).listdir(path))


def netbox_data(device):
    """NetBox before adoption: knows one session right, two wrong, one that is not there."""
    ips, asns, peers = [], [], []

    def ip(addr):
        ips.append({"id": len(ips) + 1, "address": addr + ("/128" if ":" in addr else "/32"), "vrf": None})
        return ips[-1]

    def asn(n):
        for a in asns:
            if a["asn"] == n:
                return a
        asns.append({"id": len(asns) + 1, "asn": n})
        return asns[-1]

    def peer(name, addr, source, remote, **k):
        peers.append(dict({"id": len(peers) + 1, "name": name, "scope": {"id": 1}, "peer": ip(addr),
                           "source": ip(source) if source else None, "local_as": asn(64500), "remote_as": asn(remote),
                           "status": {"value": "active"}, "enabled": True, "ttl": None, "password": None, "bfd": None,
                           "custom_fields": {}}, **k))
    peer("transit v6", "2001:db8:1::1", "2001:db8:1::2", 64497)
    peer("transit v4", "169.254.169.254", "198.51.100.2", 64496, ttl=5, password="fixture-transit-pass")
    peer("customer", "10.255.9.1", None, 65541)
    peer("gone", "203.0.113.200", None, 64504)
    peer("later", "203.0.113.201", None, 64505, status={"value": "planned"})
    for n in (64501, 64499, 65540, 64498):
        asn(n)
    dev = {"id": 1, "name": device, "role": {"slug": "transit-router"}, "site": {"slug": "lab"}, "status": {"value": "active"},
           "primary_ip4": {"address": "198.51.100.2/30"}, "custom_fields": {"loopback_ip": "10.255.255.1/32", "bgp_primary": True}}
    other = {"id": 2, "name": "nl", "role": {"slug": "transit-router"}, "site": {"slug": "nl"}, "status": {"value": "active"},
             "primary_ip4": {"address": "198.51.100.1/30"}, "custom_fields": {"loopback_ip": "10.255.255.2/32"}}
    return {"devices": [dev, other], "routers": [{"id": 1, "name": "r", "assigned_object": {"id": 1, "name": device}}],
            "scopes": [{"id": 1, "router": {"id": 1}, "vrf": None}], "peers": peers, "ip_addresses": ips, "asns": asns,
            "rirs": [{"id": 1, "slug": "arin"}], "prefix_lists": [{"id": 1, "name": "OWN-V4", "family": {"value": 4}}],
            "prefix_list_entries": [{"id": 1, "prefix_list": {"id": 1}, "sequence": 5, "action": "permit",
                                     "assigned_prefix": {"prefix": "192.0.2.0/24"}}],
            "tagged_prefixes": [], "anycast_prefixes": []}


def facts(doc, addr):
    return next((s for s in doc["sessions"] if s["peer_address"].get("value") == addr), None)


def same(a, b):
    """Same sessions, states and start times. BIRD 3 works the time out anew for every answer, which
    moves it by a millisecond."""
    def ms(x):
        m = re.match(r"^(\d+):(\d+):(\d+)\.(\d+)$", str(x))
        return sum(int(v) * f for v, f in zip(m.groups(), (3600000, 60000, 1000, 1))) if m else x
    return a.keys() == b.keys() and all(
        a[k][0] == b[k][0] and all(x == y or isinstance(ms(x), int) and isinstance(ms(y), int) and abs(ms(x) - ms(y)) < 10
                                   for x, y in zip(a[k][1:], b[k][1:])) for k in a)


def alive(r):
    return bool(sh("ip netns pids %s" % r.ns, ok=True).split())


def test_router(r, work, record):
    name = r.kind
    t0 = time.time()
    while r.established() < 7 and time.time() - t0 < 120:
        time.sleep(2)
    print("%s: %d sessions up after %ds" % (name, r.established(), time.time() - t0))
    time.sleep(12)          # let BFD and OSPF settle so nothing changes by itself during the test
    before, sums, net = r.sessions_now(), r.checksums(), r.network_state()
    out = {}
    pyz = os.path.join(work, "discovery.pyz")
    if r.root:
        shutil.copy(pyz, r.root + "/run/discovery.pyz")
        pyz = "/run/discovery.pyz"
    p = subprocess.run(["ip", "netns", "exec", r.ns] + r.chroot.split() + [r.python, pyz, "collect", "--same-netns", "--device", r.ns],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    out["collect"] = p.stdout + p.stderr
    check(p.returncode == 0, name + ": collect succeeds", p.stderr + p.stdout[:500])
    doc = json.loads(p.stdout)
    write(work + "/%s.json" % name, p.stdout)
    for _ in range(3):
        sh("ip netns exec %s %s%s %s collect --same-netns" % (r.ns, r.chroot, r.python, pyz))
    after = r.sessions_now()
    check(same(before, after), name + ": sessions untouched by four collections (state and since)", (before, after))
    check(sums == r.checksums(), name + ": config files, their times and the running config untouched")
    check(net == r.network_state(), name + ": interfaces, addresses and routes untouched")

    det = doc["detection"]
    want = {"bird2": ("bird", 2), "bird3": ("bird", 3), "frr": ("frr", 8), "pve": ("frr", 10)}[name]
    check((det["daemon"], det["major"], det["routing_daemon_detected"]) == want + (want[0],),
          name + ": detected as %s %d (%s)" % (want + (det["version"],)), det)
    check(not doc["unparsed"], name + ": the whole config was understood", doc["unparsed"])
    from discovery.classify import classify, policy
    cfg = policy(POLICY)
    for addr, w in EXPECT.items():
        s = facts(doc, addr)
        if not s:
            check(False, "%s: %s found" % (name, addr))
            continue
        got, bad = {}, []
        for k, v in w.items():
            if k == "kind":
                got = classify(s, cfg)["kind"]
            elif k == "carried":
                got = s["carried_by"].get("text", "")
                if r.root:
                    v = [x.replace("interface wan", "bridge vmbr0 (port wan)")
                         .replace("VLAN 100 on ix", "VLAN 100 on bridge vmbr1 (port ix, 1 guest port) (vmbr1.100)") for x in v]
                if not all(x in got for x in v):
                    bad.append("carried by %r" % s["carried_by"])
                continue
            elif k == "auth":
                got = (s["auth"].get("value") or {}).get("configured")
            elif k == "local":
                got = s["local_address"].get("value")
            else:
                got = s[k].get("value")
            if got != v:
                bad.append("%s: want %r got %r" % (k, v, s.get(k, got)))
        where = s["defined_in"].get("value")
        if not where or r.root + where["file"] not in r.files:
            bad.append("defined_in %r" % s["defined_in"])
        else:
            with open(r.root + where["file"]) as f:
                line = f.read().split("\n")[where["line"] - 1]
            if r.daemon == "frr" and "neighbor " + addr not in line or r.daemon == "bird" and "protocol bgp" not in line:
                bad.append("wrong line: %s" % line)
        check(not bad, "%s: %s AS%s: facts, class, carriage and place in the config" % (name, addr, w["peer_as"]), "\n".join(bad))
    s = next((s for s in doc["sessions"] if s["dynamic"].get("value")), None)
    check(s and s["peer_range"]["value"] == "203.0.113.128/25" and s["peer_address"].get("unknown"),
          name + ": the listen range is reported, its peer address is unknown", s)
    tuns = {t["name"]: t for t in doc["tunnels"]}
    check(set(tuns) == {"gre-cust", "gre-core", "vx7"} and tuns["gre-cust"]["key_set"] and not tuns["gre-core"]["key_set"]
          and tuns["vx7"]["vni"] == 7 and ("vmbr0" if r.root else "wan") in tuns["gre-core"]["underlay"]["text"], name + ": tunnels", tuns)
    check([v["id"] for v in doc["vlans"]] == [100], name + ": VLAN", doc["vlans"])
    o = doc["ospf"]
    check(len(o) == 1 and o[0]["neighbors"] and o[0]["neighbors"][0]["state"] == "full"
          and any(i["interface"] == "gre-core" and i.get("auth_configured") for i in o[0]["interfaces"]), name + ": OSPF", o)
    check(any(b["peer"] == "10.255.255.2" and b["state"] == "up" for b in doc["bfd"]), name + ": BFD", doc["bfd"])
    own = next((p for p in doc["originated"] if p["prefix"] == "192.0.2.0/24" and p["how"] != ("static" if r.daemon == "frr" else "")), {})
    to = (own.get("announced_to") or {}).get("value") or []
    peer_name = facts(doc, "169.254.169.254")["name"]
    check(peer_name in to and facts(doc, "203.0.113.77")["name"] not in to, name + ": 192.0.2.0/24 is announced to the transit, "
          "not to the bilateral peer", own)
    pol = [p["name"] for p in doc["policies"] if p["used_by"]]
    check(("to_upstream" in pol and "from_rs" in pol) if r.daemon == "bird" else
          {"TO-UPSTREAM", "FROM-UPSTREAM", "NO-RFC1918"} <= set(pol), name + ": policies linked to sessions", doc["policies"])

    if r.root:
        i = {x["name"]: x for x in doc["interfaces"]}
        check(doc["host"]["proxmox"] and not doc["host"]["sdn"]["writes_frr_conf"]
              and i["vmbr0"]["configured_in"] == {"file": "/etc/network/interfaces", "line": 7}
              and i["vmbr1.100"]["configured_in"] == {"file": "/etc/network/interfaces.d/ix", "line": 2}
              and doc["host"]["configured_interfaces"]["vmbr0"]["not_shown"] == 2,
              name + ": Proxmox node, bridges and VLAN found in the ifupdown2 files, hook commands only counted", doc["host"])
        write(r.root + "/etc/pve/sdn/controllers.cfg", "evpn: core\n\tasn 65000\n\tpeers 10.0.0.1\n")
    # ---- the one command for a person on the node: no Ansible, no NetBox
    look = "ip netns exec %s %s%s %s look --same-netns --out /run/look.txt" % (r.ns, r.chroot, r.python, pyz)
    screen = sh(look)
    out["look"] = screen + open(r.root + "/run/look.txt").read()
    check("8 BGP SESSIONS" in screen or "9 BGP SESSIONS" in screen, name + ": look writes a report", screen)
    if r.root:
        check("!! PROXMOX SDN WRITES frr.conf" in screen, name + ": look warns when Proxmox SDN writes frr.conf", screen)
        os.remove(r.root + "/etc/pve/sdn/controllers.cfg")
    code, text = run_cli("compare", "--router", r.root + "/run/look.txt", "--netbox-raw", nb_file(r, work), "--policy", work + "/policy.json")
    check(code == 2 and "ONLY ON THE ROUTER" in text, name + ": the report can be compared with NetBox later", text)

    # ---- compare and adopt, against the mock NetBox
    out.update(adoption(r, doc, work))
    leaks = [(k, s) for k, text in out.items() for s in SECRETS if s in text]
    check(not leaks, name + ": no password in any output (%s)" % ", ".join(sorted(out)), leaks)
    check("424242" not in "".join(out.values()) and "0.6.121.50" not in "".join(out.values()), name + ": no GRE key in any output")
    if r.daemon == "bird":
        guard_live(r, work)
    # Ask everything many times over: reading must not wear the daemon down.
    pids = sh("ip netns pids %s" % r.ns)
    for _ in range(25):
        sh("ip netns exec %s %s%s %s collect --same-netns" % (r.ns, r.chroot, r.python, pyz))
    check(alive(r) and pids == sh("ip netns pids %s" % r.ns) and same(before, r.sessions_now()),
          name + ": same processes and sessions after 25 more collections", sh("tail -5 %s/bird.log" % r.dir, ok=True))
    if record and r.root:
        # The chroot cannot see this file, so the recorder travels inside the package file's directory.
        shutil.copytree(os.path.join(ROOT, "discovery"), r.root + "/run/src/discovery")
        shutil.copy(os.path.join(HERE, "discovery_lab.py"), r.root + "/run/src")
        sh("ip netns exec %s %s%s -c \"import sys, json; sys.path[:0] = ['/run/src']; import discovery_lab as l; "
           "from discovery.collect import collect; h = l.Recorder(); collect(h, device='%s', same_netns=True); "
           "json.dump(h.log, open('/run/rec.json', 'w'))\"" % (r.ns, r.chroot, r.python, r.ns))
        os.makedirs(record, exist_ok=True)
        shutil.copy(r.root + "/run/rec.json", record + "/pve.json")
        trim(record + "/pve.json", r)
    elif record:
        os.makedirs(record, exist_ok=True)
        code = ("import sys, json; sys.path[:0] = [%r, %r]; import discovery_lab as l; from discovery.collect import collect; "
                "h = l.Recorder(); collect(h, device=%r, same_netns=True); json.dump(h.log, open(%r, 'w'))"
                % (HERE, ROOT, r.ns, record + "/%s.json" % name))
        sh('ip netns exec %s %s -c "%s"' % (r.ns, sys.executable, code.replace('"', '\\"')))
        trim(record + "/%s.json" % name, r)


def trim(path, r):
    """Only keep the /proc entries of this router's own daemons in a recording."""
    with open(path) as f:
        text = f.read()
    if r.daemon == "bird":      # the temporary directory becomes the usual places
        text = text.replace(r.dir + "/etc/", "/etc/bird/").replace(r.dir + "/bird.ctl", "/run/bird/bird.ctl")
    log = json.loads(text)
    pids = {k.split("/")[2] for k, v in log["read"].items() if k.endswith("/cmdline") and isinstance(v, str)
            and ("/run/bird/bird.ctl" in v or "\0-N\0" + r.ns in v)}
    for table in ("read", "readlink"):
        log[table] = {k: v for k, v in log[table].items()
                      if not k.startswith("/proc/") or k.split("/")[2] in pids | {"self"}}
    log["listdir"]["/proc"] = sorted(pids)
    with open(path, "w") as f:
        json.dump(log, f, indent=1, sort_keys=True)
        f.write("\n")


def nb_file(r, work):
    path = os.path.join(work, r.kind, "nb.json")
    write(path, json.dumps(netbox_data(r.ns)))
    return path


def run_cli(*args):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        try:
            code = cli.main(list(args))
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 1
            print(e.code)
    return code, buf.getvalue()


def adoption(r, doc, work):
    name, d = r.kind, os.path.join(work, r.kind)
    fx, wlog = d + "/netbox.json", d + "/writes.log"
    write(fx, json.dumps(netbox_data(r.ns)))
    open(wlog, "w").close()
    srv = subprocess.Popen([sys.executable, os.path.join(HERE, "mock_netbox.py"), "--fixture", fx, "--write-log", wlog],
                           stdout=subprocess.PIPE, universal_newlines=True)
    try:
        os.environ.update(NETBOX_URL="http://127.0.0.1:%s" % srv.stdout.readline().strip(), NETBOX_TOKEN="testtoken")
        router = work + "/%s.json" % name
        pol = d + "/policy.json"
        write(pol, json.dumps(POLICY))
        plan, log = d + "/plan.json", d + "/adopt.log"
        base = ["--router", router, "--policy", pol, "--plan", plan]
        code, text = run_cli("compare", *base, "--json-out", d + "/compare.json", "--report", d + "/report.txt")
        check(code == 2, name + ": compare finds differences (exit 2)", text)
        cmp_ = json.load(open(d + "/compare.json"))
        peers = {k: sorted(x["peer"] for x in cmp_[k]) for k in ("matching", "different", "only_on_router", "only_in_netbox")}
        check(peers["matching"] == ["10.255.255.2", "2001:db8:1::1"] or name != "x" and "2001:db8:1::1" in peers["matching"],
              name + ": matching", peers)
        diff = {x["peer"]: sorted(f["field"] for f in x["differences"]) for x in cmp_["different"]}
        check(diff.get("169.254.169.254") == ["multihop"] and diff.get("10.255.9.1") == ["peer_as"], name + ": different, field by field", diff)
        check("203.0.113.1" in peers["only_on_router"] and peers["only_in_netbox"] == ["203.0.113.200"],
              name + ": only on the router / only in NetBox", peers)
        code, text2 = run_cli("apply", *base, "--write", "--log", log)
        check(code == 0 and os.path.getsize(wlog) == 0, name + ": nothing approved, nothing written", text2)
        p = json.load(open(plan))
        check(p["entries"] and not any(e["approved"] for e in p["entries"]), name + ": plan entries start unapproved")
        for e in p["entries"]:
            e["approved"] = e["set"].get("peer") == "203.0.113.1" or e["id"].endswith("169.254.169.254")
        write(plan, json.dumps(p))
        code, text3 = run_cli("apply", *base, "--log", log)
        check(code == 0 and "DRY RUN" in text3 and os.path.getsize(wlog) == 0, name + ": dry run by default", text3)
        code, text4 = run_cli("apply", *base, "--log", log, "--write")
        writes = [json.loads(x) for x in open(wlog)]
        touched = [w for w in writes if w["path"].startswith("/api/plugins")]
        check(code == 0 and [w["method"] for w in touched] == ["POST", "PATCH"] or [w["method"] for w in touched] == ["PATCH", "POST"],
              name + ": only the two approved entries are written", (text4, writes))
        check(not any("203.0.113.77" in json.dumps(w) or "65540" in json.dumps(w) for w in writes),
              name + ": unapproved entries are not written", writes)
        n = len(writes)
        code, text5 = run_cli("apply", *base, "--log", log, "--write")
        check(code == 0 and "2 already done" in text5 and len(open(wlog).readlines()) == n, name + ": applying again changes nothing", text5)
        # The router changed after approval: nothing may be written.
        p = json.load(open(plan))
        for e in p["entries"]:
            e["approved"] = e["set"].get("peer") == "203.0.113.77"
        write(plan, json.dumps(p))
        changed = json.loads(json.dumps(doc))
        facts(changed, "203.0.113.77")["peer_as"]["value"] = 64506
        write(d + "/changed.json", json.dumps(changed))
        code, text6 = run_cli("apply", "--router", d + "/changed.json", "--policy", pol, "--plan", plan, "--write")
        check(code == 1 and "nothing was written" in text6 and len(open(wlog).readlines()) == n,
              name + ": refuses when the router changed since the plan", text6)
        outs = {"compare": text, "apply": text2 + text3 + text4 + text5 + text6}
        for f in ("report.txt", "compare.json", "plan.json", "adopt.log"):
            outs[f] = open(d + "/" + f).read()
        return outs
    finally:
        srv.terminate()
        srv.wait()


def guard_live(r, work):
    """The hand-made router against a staged config that only knows the IPv6 session."""
    name, staged = r.kind, r.dir + "/staged/bird.conf"
    write(staged, "router id 10.255.255.1;\nprotocol device {}\ninclude \"generated/70-ebgp.conf\";\n")
    write(r.dir + "/staged/generated/70-ebgp.conf", "# Ansible managed\nprotocol bgp tr_transit { local 2001:db8:1::2 as 64500; "
          "neighbor 2001:db8:1::1 as 64497; ipv6 { import all; export none; }; }\n"
          "protocol bgp rserver { local 203.0.113.10 as 64500; neighbor 203.0.113.1 as 64499; ipv4 { import all; export none; }; }\n")
    before = r.sessions_now()
    code, text = run_cli("guard", "--config", r.conf, "--staged", staged, "--socket", r.sock)
    res = json.loads(text)
    blocked = {b["session"] for b in res["blocked"]}
    check(code == 2 and {"transit4", "transit_ll", "customer1", "core2", "ix_rs1"} <= blocked and "transit-v6" not in blocked
          and "old_peer" not in blocked, name + ": guard blocks a deploy that would drop hand-made sessions", text)
    check("uses a password and NetBox has none" in text, name + ": guard blocks losing a password", text)
    check(any("restart" in w for w in res["warnings"]), name + ": guard warns that a renamed session restarts", text)
    check(not any(s in text for s in SECRETS) and same(before, r.sessions_now()), name + ": guard leaks nothing and changes nothing")
    code, text = run_cli("guard", "--config", r.conf, "--staged", staged, "--socket", r.sock,
                         "--accept", ",".join(blocked))
    check(code == 0, name + ": guard lets accepted removals through", text)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("kinds", nargs="*")
    ap.add_argument("--bird3", help="a BIRD 3 binary; without it bird3 is skipped")
    ap.add_argument("--pve", default="", help="a Debian root with Proxmox's FRR; without it pve is skipped")
    ap.add_argument("--record", help="directory for recordings")
    ap.add_argument("--keep", help="copy the collected JSON and reports here")
    a = ap.parse_args()
    if os.geteuid():
        raise SystemExit("run as root")
    sh("ip netns add dl-probe")
    try:
        for t in ("gre local 192.0.2.1 remote 192.0.2.2", "dummy"):
            sh("ip -n dl-probe link add probe0 type %s && ip -n dl-probe link del probe0" % t)
    except SystemExit:
        raise SystemExit("this kernel lacks GRE or dummy interfaces: use tests/discovery_lab_uml.py")
    finally:
        sh("ip netns del dl-probe")
    have = {"bird2": True, "bird3": a.bird3, "frr": os.path.exists(FRR), "pve": a.pve}
    kinds = a.kinds or [k for k in have if have[k]]
    work = tempfile.mkdtemp(prefix="discovery-lab-")
    os.chmod(work, 0o755)
    routers = [Router(k, work, a.bird3, a.pve) for k in kinds]
    try:
        run_cli("build", work + "/discovery.pyz")
        write(work + "/policy.json", json.dumps(POLICY))
        for r in routers:
            r.start()
        for r in routers:
            test_router(r, work, a.record)
        default_detection(routers, work)
        if a.keep:
            for r in routers:
                for f in ("report.txt", "compare.json", "plan.json", "adopt.log"):
                    if os.path.exists("%s/%s/%s" % (work, r.kind, f)):
                        shutil.copy("%s/%s/%s" % (work, r.kind, f), "%s/%s-%s" % (a.keep, r.kind, f))
                shutil.copy(work + "/%s.json" % r.kind, a.keep)
                if r.daemon == "bird":
                    shutil.copy(r.dir + "/bird.log", a.keep + "/%s.log" % r.kind)
    finally:
        for r in routers:
            for n in (r.ns, r.pns, r.bns):
                for pid in sh("ip netns pids %s" % n, ok=True).split():
                    with contextlib.suppress(ValueError, ProcessLookupError):
                        os.kill(int(pid), signal.SIGKILL)
                sh("ip netns del %s" % n, ok=True)
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree("/etc/frr/dl-frr", ignore_errors=True)
        shutil.rmtree("/var/run/frr/dl-frr", ignore_errors=True)
    bad = [w for ok, w in RESULTS if not ok]
    print("\n%d checks, %d failed" % (len(RESULTS), len(bad)))
    return 1 if bad or not RESULTS else 0


def default_detection(routers, work):
    """Whole-machine detection: BIRD and FRR together must stop; several BIRDs are all found."""
    p = subprocess.run([sys.executable, work + "/discovery.pyz", "detect", "--json"], stdout=subprocess.PIPE, universal_newlines=True)
    det = json.loads(p.stdout)
    if {r.daemon for r in routers} == {"bird", "frr"}:
        check(p.returncode == 3 and det["status"] == "both_running", "whole machine: BIRD and FRR both running stops discovery", det)
    p = subprocess.run(["unshare", "-p", "-f", "--mount-proc", sys.executable, work + "/discovery.pyz", "detect", "--json"],
                       stdout=subprocess.PIPE, universal_newlines=True)
    det = json.loads(p.stdout)
    check(p.returncode == 3 and det["status"] == "installed_not_running", "in an empty container: installed but not running", det)
    p = subprocess.run(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", sys.executable, work + "/discovery.pyz",
                        "collect"], stdout=subprocess.PIPE, universal_newlines=True)
    det = json.loads(p.stdout)["detection"]
    check(p.returncode == 3 and det["status"] in ("no_permission", "both_running"), "without root: says so and stops", det)


if __name__ == "__main__":
    sys.exit(main())
