#!/usr/bin/env python3
"""BGP simulation lab: the router under test runs the BIRD config bgp_auto renders,
every one of its neighbors is faked in its own network namespace.

  sudo python3 lab/lab.py policy --node vultr-ix1
  sudo python3 lab/lab.py load   --node vultr-ix1 --loadgen PATH --prefixes 1000,100000

policy: BIRD fake peers send crafted good and bad routes, then check exactly what the
        router accepted and exactly what each neighbor received (leak test).
load:   bgpfc's bgp_loadgen fills the IPv4 eBGP sessions with synthetic tables.

Needs root, Linux, iproute2, bird/birdc, python3-jinja2. Touches only lab-* namespaces.
"""
import argparse, atexit, csv, json, os, re, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.dont_write_bytecode = True  # a .pyc in filter_plugins is tracked by git
sys.path.insert(0, os.path.join(ROOT, "filter_plugins"))
import bgp_auto as b  # noqa: E402

# The test fixture uses documentation ASNs and prefixes, which our own bogon filters reject.
ASN_MAP = {64496: 45001, 64497: 45002, 64498: 45004, 64499: 45003}
OWN_MAP = {"192.0.2.0/24": "45.200.0.0/22", "198.18.0.0/22": "45.201.0.0/22",
           "2001:db8:5000::/36": "2a0e:5000::/36"}
LOCAL_ORIGIN = "(17290, 1000, 5)"

procs, namespaces = [], []


def sh(*a, ns=None, check=True):
    cmd = (["ip", "netns", "exec", ns] if ns else []) + list(a)
    r = subprocess.run(cmd, capture_output=True, text=True)
    if check and r.returncode:
        sys.exit("failed: %s\n%s%s" % (" ".join(cmd), r.stdout, r.stderr))
    return r.stdout


def cleanup():
    for p in procs:
        p.kill()
        p.wait()
    procs.clear()
    for n in namespaces:
        subprocess.run(["ip", "netns", "del", n], capture_output=True)
    namespaces.clear()


def prepare_fixture(path, tmp):
    raw = json.load(open(path))
    for r in raw["prefix_list_rules"]:
        if r.get("prefix_custom") in OWN_MAP:
            r["prefix_custom"] = OWN_MAP[r["prefix_custom"]]
            if r["prefix_custom"].startswith("45."):
                r["ge"] = r["le"] = None
    for s in raw["sessions"]:
        s["remote_as"]["asn"] = ASN_MAP.get(s["remote_as"]["asn"], s["remote_as"]["asn"])
        # Not simulated: TCP MD5 (bgp_loadgen cannot do it), multihop, on-link routes, BFD.
        for k in ("bgp_password", "multihop_ttl", "neighbor_interface", "bfd"):
            s["custom_fields"].pop(k, None)
    out = os.path.join(tmp, "fixture.json")
    json.dump(raw, open(out, "w"))
    return out


def netns(name):
    subprocess.run(["ip", "netns", "del", name], capture_output=True)
    sh("ip", "netns", "add", name)
    namespaces.append(name)
    sh("ip", "link", "set", "lo", "up", ns=name)


def addr(ns, dev, local, peer):
    plen = "128" if ":" in local else "32"
    extra = ["nodad"] if ":" in local else []
    sh("ip", "addr", "add", local, "peer", "%s/%s" % (peer, plen), "dev", dev, *extra, ns=ns)


class Lab:
    def __init__(self, args):
        self.tmp = tempfile.mkdtemp(prefix="bgplab")
        fx = prepare_fixture(args.fixture, self.tmp)
        subprocess.check_call([sys.executable, os.path.join(ROOT, "tests", "render_bird.py"),
                               os.path.join(self.tmp, "r"), "--fixture", fx, "--irr-json", args.irr],
                              stdout=subprocess.DEVNULL, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        model = b.build_model(json.load(open(fx)), {})
        if args.node not in model["nodes"] or not model["nodes"][args.node]["is_router"]:
            sys.exit("--node must be one of: " + ", ".join(
                n for n, x in model["nodes"].items() if x["is_router"]))
        self.node = model["nodes"][args.node]
        self.conf_dir = os.path.join(self.tmp, "r", args.node)
        self.peers = []
        for s in self.node["sessions"]:
            self.peers.append(dict(name=s["pname"], kind=s["class"], family=s["family"], asn=s["remote_as"],
                                   local=str(s["local_address"]).split("/")[0],
                                   remote=str(s["remote_address"]).split("/")[0], session=s))
        for p in self.node["ibgp"]:
            for fam, name, lo, mine in ((4, p.get("p4"), p.get("lo4"), self.node["loopback4"]),
                                        (6, p.get("p6"), p.get("lo6"), self.node.get("loopback6"))):
                if lo and mine:
                    self.peers.append(dict(name=name, kind="ibgp", family=fam, asn=self.node["policy"]["own_asn"],
                                           local=str(mine).split("/")[0], remote=str(lo).split("/")[0]))

        if not os.path.exists("/proc/net/if_inet6"):
            skipped = [p["name"] for p in self.peers if p["family"] == 6]
            self.peers = [p for p in self.peers if p["family"] != 6]
            print("NOT TESTED, host has IPv6 off: %s\n" % ", ".join(skipped))
            # BIRD must not try the IPv6 sessions either; they just stay down.

    def start(self):
        netns("lab-dut")
        igp = []
        for i, p in enumerate(self.peers):
            p["ns"], p["dev"] = "lab-p%d" % i, "p%d" % i
            netns(p["ns"])
            sh("ip", "link", "add", p["dev"], "netns", "lab-dut", "type", "veth",
               "peer", "name", "eth0", "netns", p["ns"])
            sh("ip", "link", "set", p["dev"], "up", ns="lab-dut")
            sh("ip", "link", "set", "eth0", "up", ns=p["ns"])
            addr("lab-dut", p["dev"], p["local"], p["remote"])
            addr(p["ns"], "eth0", p["remote"], p["local"])
            if p["kind"] == "ibgp":  # stands in for OSPF so iBGP next hops resolve
                igp.append('protocol static lab_igp%d { ipv%d { import filter { '
                           'bgp_large_community.add(LC_NEIGHBOR_ROUTE); accept; }; }; route %s/%d via "%s"; }'
                           % (i, p["family"], p["remote"], 128 if p["family"] == 6 else 32, p["dev"]))
        conf = os.path.join(self.conf_dir, "lab.conf")
        with open(conf, "w") as f:
            f.write('include "bird.conf";\n' + "\n".join(igp) + "\n")
        self.sock = os.path.join(self.tmp, "dut.ctl")
        self.bird = self.run_bird("lab-dut", conf, self.sock)

    def run_bird(self, ns, conf, sock):
        if os.path.exists(sock):
            os.unlink(sock)
        log = open(sock + ".log", "w")
        proc = subprocess.Popen(["ip", "netns", "exec", ns, "bird", "-f", "-c", conf, "-s", sock],
                                stdout=log, stderr=log)
        procs.append(proc)
        for _ in range(50):
            if not subprocess.run(["birdc", "-s", sock, "show", "status"], capture_output=True).returncode:
                return proc
            if proc.poll() is not None:
                break
            time.sleep(0.1)
        sys.exit("bird did not start:\n" + open(sock + ".log").read())

    def birdc(self, *cmd, sock=None):
        return sh("birdc", "-s", sock or self.sock, *cmd)

    def nets(self, *cmd, sock=None):
        out = self.birdc("show", "route", *cmd, sock=sock)
        return set(re.findall(r"^([0-9a-f][0-9a-f.:]*/\d+)\s", out, re.M))

    def state(self, name):
        out = self.birdc("show", "protocols", "all", name)
        m = re.search(r"BGP state:\s+(\S+)", out)
        n = re.search(r"Routes:\s+(\d+) imported(?:, (\d+) filtered)?", out)
        lim = "[HIT]" in out or "Received: Limit exceeded" in out
        return (m.group(1) if m else "?", int(n.group(1)) if n else 0,
                int(n.group(2) or 0) if n else 0, lim)

    def wait_established(self, peers, timeout=60):
        end = time.time() + timeout
        while time.time() < end:
            down = [p["name"] for p in peers if self.state(p["name"])[0] != "Established"]
            if not down:
                return
            time.sleep(1)
        sys.exit("sessions never came up: " + ", ".join(down))


def cases(peer, node):
    """(prefix, AS path after the peer's AS, should be accepted, why)"""
    v6 = peer["family"] == 6
    pre = "2a0d:%x::/32" if v6 else "5.%d.0.0/16"
    n = peer["index"] * 20
    c = [(pre % (n + 1), [], True, "ordinary route"),
         ("fc00:1::/48" if v6 else "10.%d.0.0/16" % n, [], False, "bogon prefix"),
         ("::/0" if v6 else "0.0.0.0/0", [], bool(peer["session"]["accept_default"]), "default route"),
         ("2a0e:5000::/48" if v6 else "45.200.0.0/22", [], False, "our own space"),
         ("2a0d:%x:0:0:1::/80" % (n + 2) if v6 else "5.%d.0.0/25" % (n + 2), [], False, "too specific"),
         (pre % (n + 3), [23456], False, "bogon ASN in path")]
    if peer["kind"] in ("ix-rs", "ix-bilateral"):
        c.append((pre % (n + 4), [3356], False, "tier-1 in IX path"))
    if peer["session"]["irr_filter"]:  # only prefixes in the AS-set may pass
        c = [(p, path, False if ok else ok, "not in IRR set" if ok else why) for p, path, ok, why in c]
        if not v6:
            c.append(("4.4.0.0/16", [], True, "in IRR set"))
    return c


def policy(lab):
    node, results = lab.node, []
    own = {4: {e["prefix"] for e in node["own_v4"]}, 6: {e["prefix"] for e in node["own_v6"]}}
    if node.get("originate_block"):
        own[6].add(node["originate_block"])
    ebgp = [p for p in lab.peers if p["kind"] != "ibgp"]
    for i, p in enumerate(lab.peers):
        p["index"] = i
        fam = "ipv%d" % p["family"]
        statics = []
        if p["kind"] == "ibgp":
            # The hub: carries our prefixes (if this router does not originate them) and a transit route.
            for net in sorted(own[p["family"]]):
                statics.append("route %s blackhole { bgp_large_community.add(%s); };" % (net, LOCAL_ORIGIN))
            p["hub_only"] = "2a0d:ffff::/32" if p["family"] == 6 else "5.255.0.0/16"
            statics.append("route %s blackhole { bgp_path.prepend(3356); };" % p["hub_only"])
            p["cases"] = []
        else:
            p["cases"] = cases(p, node)
            for net, path, _, _ in p["cases"]:
                sets = "".join(" bgp_path.prepend(%d);" % a for a in reversed(path))
                statics.append("route %s blackhole%s;" % (net, " {%s }" % sets if sets else ""))
        conf = os.path.join(lab.tmp, p["dev"] + ".conf")
        open(conf, "w").write("""router id 10.99.0.%d;
protocol device {}
protocol static src { %s { import all; }; %s }
protocol bgp dut { local %s as %d; neighbor %s as %d; %s
    %s { import keep filtered; import all; export where source = RTS_STATIC; next hop self; }; }
""" % (i + 1, fam, " ".join(statics), p["remote"], p["asn"], p["local"], node["policy"]["own_asn"],
            "multihop 16;" if p["kind"] == "ibgp" else "", fam))
        p["sock"] = os.path.join(lab.tmp, p["dev"] + ".ctl")
        lab.run_bird(p["ns"], conf, p["sock"])
    lab.wait_established(lab.peers)
    time.sleep(8)

    accepted = {4: set(), 6: set()}
    for p in ebgp:
        got = lab.nets("protocol", p["name"])
        dropped = lab.nets("filtered", "protocol", p["name"])
        for net, _, want, why in p["cases"]:
            results.append((p["name"], "import %s %s (%s)" % ("accepts" if want else "rejects", net, why),
                            (net in got) if want else (net in dropped and net not in got)))
            if want:
                accepted[p["family"]].add(net)
    for p in lab.peers:
        got = lab.nets("protocol", "dut", sock=p["sock"])
        if p["kind"] == "ibgp":
            missing = accepted[p["family"]] - got
            results.append((p["name"], "hub receives every accepted eBGP route", not missing))
        else:
            want = own[p["family"]]
            extra, missing = got - want, want - got
            results.append((p["name"], "neighbor receives no foreign routes" +
                            (": LEAKED %s" % sorted(extra) if extra else ""), not extra))
            results.append((p["name"], "neighbor receives all our prefixes" +
                            (": missing %s" % sorted(missing) if missing else ""), not missing))
    for name, what, ok in results:
        print("%-4s %-18s %s" % ("PASS" if ok else "FAIL", name, what))
    bad = sum(not ok for _, _, ok in results)
    print("\n%d checks, %d failed" % (len(results), bad))
    return bad


def rss_mib(proc):
    for line in open("/proc/%d/status" % proc.pid):
        if line.startswith("VmRSS"):
            return int(line.split()[1]) // 1024


def load(lab, args):
    targets = [p for p in lab.peers if p["kind"] != "ibgp" and p["family"] == 4]
    if not targets:
        sys.exit("no IPv4 eBGP sessions on this router")
    rows, bad = [], 0
    for count in [int(x) for x in args.prefixes.split(",")]:
        lab.start()
        gens, logs, start = [], [], time.time()
        for i, p in enumerate(targets):
            log = open(os.path.join(lab.tmp, "gen%d.log" % i), "w+")
            g = subprocess.Popen(["ip", "netns", "exec", p["ns"], args.loadgen,
                                  "--connect", p["local"] + ":179", "--asn", str(p["asn"]),
                                  "--router-id", p["remote"], "--next-hop", p["remote"],
                                  "--prefixes", str(count), "--attr-sets", str(max(1, count // 20)),
                                  "--seed", str(i + 1), "--scenario", args.scenario], stdout=log, stderr=log)
            procs.append(g)
            gens.append(g)
            logs.append(log)
        last, stable, changed = None, 0, start
        while time.time() - start < args.timeout:
            time.sleep(1)
            now = [lab.state(p["name"])[:3] for p in targets]
            if now != last:
                last, stable, changed = now, 0, time.time()
            else:
                stable += 1
            texts = [open(x.name).read() for x in logs]
            if stable >= 5 and all("event=" in t and ("load" in t or g.poll() is not None)
                                   for t, g in zip(texts, gens)):
                break
        settled = stable >= 5
        exports = {p["name"]: len(lab.nets("export", p["name"])) if lab.state(p["name"])[0] == "Established" else 0
                   for p in targets}
        own_max = {4: len(lab.node["own_v4"]), 6: len(lab.node["own_v6"]) + bool(lab.node.get("originate_block"))}
        for p in targets:
            st, imported, filtered, hit = lab.state(p["name"])
            limit = p["session"]["max_prefix"]
            ok = settled and ((hit or st != "Established") if count > limit else st == "Established")
            leak = exports[p["name"]] > own_max[4]
            bad += (not ok) + leak
            rows.append(dict(prefixes=count, session=p["name"], state=st, imported=imported, filtered=filtered,
                             limit=limit, seconds=round(changed - start, 1), bird_rss_mib=rss_mib(lab.bird),
                             exported=exports[p["name"]], result="LEAK" if leak else "ok" if ok else "FAIL"))
        cleanup()
    w = max(len(r["session"]) for r in rows)
    fmt = "%-8s %-" + str(w) + "s %-11s %9s %9s %8s %7s %5s"
    print(fmt % ("sent", "session", "state", "imported", "filtered", "settle_s", "RSS_MiB", "result"))
    for r in rows:
        print(fmt % (r["prefixes"], r["session"], r["state"], r["imported"], r["filtered"],
                     r["seconds"], r["bird_rss_mib"], r["result"]))
    if args.csv:
        with open(args.csv, "w", newline="") as f:
            wr = csv.DictWriter(f, fieldnames=rows[0].keys())
            wr.writeheader()
            wr.writerows(rows)
    return bad


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["policy", "load"])
    ap.add_argument("--node", default="vultr-ix1")
    ap.add_argument("--fixture", default=os.path.join(ROOT, "tests", "fixtures", "netbox.json"))
    ap.add_argument("--irr", default=os.path.join(ROOT, "tests", "fixtures", "irr.json"))
    ap.add_argument("--loadgen", default=shutil.which("bgp_loadgen"))
    ap.add_argument("--prefixes", default="50,1000,100000")
    ap.add_argument("--scenario", default="load", choices=["load", "churn", "withdraw-all", "flap"])
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--csv")
    args = ap.parse_args()
    if os.geteuid():
        sys.exit("run as root (network namespaces)")
    atexit.register(cleanup)
    lab = Lab(args)
    if args.mode == "policy":
        lab.start()
        sys.exit(1 if policy(lab) else 0)
    if not args.loadgen:
        sys.exit("build it in bgpfc (cargo build --release -p bgpfc-bench) and pass --loadgen PATH")
    args.loadgen = os.path.abspath(args.loadgen)
    sys.exit(1 if load(lab, args) else 0)


if __name__ == "__main__":
    main()
