"""Collect one BIRD 2 or 3 instance: `birdc -r show ...` for the live state, the config files for
where and how each session is defined."""
import re

from discovery.birdconf import BirdConfig, to_text
from discovery.facts import fact, first, unknown

MAX_EXPORT_LOOKUPS = 300
_TIME = r"(?:\d{4}-\d\d-\d\d[ T])?\d\d:\d\d(?::\d\d(?:\.\d+)?)?|\d{4}-\d\d-\d\d|[A-Z][a-z]{2}\d\d|\d+\.\d+|\d{9,}"
_PROTO = re.compile(r"^(\S+)\s+(\S+)\s+(\S+)\s+(up|down|start|stop|flush)\s*(%s)?\s*(.*)$" % _TIME)
_ROUTES = re.compile(r"(\d+) (imported|filtered|exported|preferred)")
STATES = {"established": "established", "idle": "idle", "active": "active", "connect": "connect",
          "opensent": "opensent", "openconfirm": "openconfirm", "down": "down", "close": "down",
          "passive": "passive"}
FAMILIES = {"ipv4": "ipv4-unicast", "ipv6": "ipv6-unicast", "ipv4 multicast": "ipv4-multicast",
            "ipv6 multicast": "ipv6-multicast", "ipv4 mpls": "ipv4-labeled", "ipv6 mpls": "ipv6-labeled",
            "vpn4 mpls": "vpnv4-unicast", "vpn6 mpls": "vpnv6-unicast", "flow4": "ipv4-flowspec",
            "flow6": "ipv6-flowspec", "evpn": "l2vpn-evpn"}
RUN, LIVE = "birdc: show protocols all", "birdc"


def quote(name):
    return name if re.match(r"^[A-Za-z_]\w*$", name) else "'%s'" % name


def parse_protocols(text):
    """`show protocols all` of BIRD 2 and 3 -> [{name, proto, state, since, info, details, channels}]."""
    out, cur, chan = [], None, None
    for line in text.splitlines():
        if not line.strip() or line.startswith(("BIRD ", "Access restricted", "Name ")):
            continue
        if not line[0].isspace():
            m = _PROTO.match(line)
            cur = chan = None
            if m:
                cur = {"name": m.group(1), "proto": m.group(2), "table": m.group(3), "state": m.group(4),
                       "since": (m.group(5) or "").strip() or None, "info": m.group(6).strip(),
                       "details": {}, "channels": {}}
                out.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r"^  Channel (.+?)\s*$", line)
        if m:
            chan = cur["channels"].setdefault(m.group(1), {})
            continue
        m = re.match(r"^\s+([A-Z][A-Za-z0-9 -]*?):\s*(.*?)\s*$", line)
        if m:
            into = chan if chan is not None else cur["details"]
            into.setdefault(m.group(1), m.group(2))
    return out


def _policy_from_run(text):
    if text is None:
        return None
    if text == "ACCEPT":
        return {"kind": "all"}
    if text == "REJECT":
        return {"kind": "none"}
    if text == "(unnamed)":
        return {"kind": "inline"}
    return {"kind": "filter", "name": text}


class BirdCollector:
    def __init__(self, host, inst, secrets):
        self.host, self.inst, self.secrets = host, inst, secrets
        self.warnings = []
        self.conf = None
        self.live = None
        self.live_error = None

    def birdc(self, *cmd):
        sock = ["-s", self.inst["socket"]] if self.inst.get("socket") else []
        words = [w for c in cmd for w in ([c] if c.startswith("'") else c.split())]
        rc, out, err = self.host.run(["birdc", "-r"] + sock + words)
        # Only birdc's own messages, which start a line: a session's "Last error" can say
        # "Socket: Connection closed" too.
        bad = re.search(r"^(Unable to connect|Access denied|syntax error|Connection closed).*", out + err, re.M)
        if rc or bad:
            return None, (bad.group(0) if bad else err.strip() or "birdc exited with code %d" % rc)
        return out, None

    def read_config(self):
        self.conf = BirdConfig(self.host, self.secrets)
        if self.inst.get("config"):
            self.conf.load(self.inst["config"])
        else:
            self.warnings.append("The path of the running configuration could not be worked out.")
        return self.conf

    def read_live(self):
        out, self.live_error = self.birdc("show protocols all")
        self.live = parse_protocols(out) if out is not None else None
        return self.live

    # ---- sessions
    def sessions(self):
        conf = {p["name"]: p for p in self.conf.protocols if p["type"] == "bgp" and not p["template"]}
        live = {p["name"]: p for p in self.live or [] if p["proto"] == "BGP"}
        out = []
        for name in list(live) + [n for n in conf if n not in live]:
            out.append(self._session(name, live.get(name), conf.get(name)))
        return out

    def _session(self, name, run, conf):
        o = self.conf.bgp(conf) if conf else {"opts": {}, "channels": {}, "other": [], "templates": []}
        opts, det = o["opts"], (run or {}).get("details", {})
        have_conf = conf is not None
        no_conf = "not found in the configuration files"

        def cfg(key):
            v = opts.get(key)
            return (v[0], v[1]) if v else (None, None)

        def num(key):
            m = re.match(r"^\d+$", det.get(key, "") or "")
            return int(m.group(0)) if m else None

        def option(key, default):
            """An option that only shows in the config."""
            v, src = cfg(key)
            if v is not None:
                return fact(v, src)
            return fact(default, "BIRD default") if have_conf else unknown(no_conf)

        s = {"name": name, "instance": self.inst["id"]}
        addr, _, iface = (det.get("Neighbor address") or "").partition("%")
        s["peer_address"] = first((addr or None, RUN), (None if cfg("range")[0] else cfg("peer_address")[0],
                                                        cfg("peer_address")[1])) or unknown(
            "accepts any address in a range" if det.get("Neighbor range") or cfg("range")[0] else "not in the output or config")
        s["peer_range"] = first((det.get("Neighbor range"), RUN),
                                (cfg("peer_address")[0] if cfg("range")[0] else None, cfg("peer_address")[1])) \
            or fact(None, RUN if run else cfg("peer_address")[1] or "config")
        s["peer_interface"] = first((iface or None, RUN), cfg("interface")) or fact(None, RUN if run else "config")
        s["peer_as"] = first((num("Neighbor AS"), RUN), cfg("peer_as")) or unknown("not in the output or config")
        s["local_as"] = first((num("Local AS"), RUN), cfg("local_as")) or unknown("not in the output or config")
        if s["peer_as"].get("value") is None and cfg("peer_type")[0] == "internal" and s["local_as"].get("value"):
            s["peer_as"] = fact(s["local_as"]["value"], cfg("peer_type")[1])
        s["local_address"] = first(cfg("local_address"), (det.get("Source address"), RUN)) or unknown(
            "not set in the config, and the session is not up" if have_conf else no_conf)
        for key, label in (("peer_as", "Neighbor AS"), ("local_as", "Local AS")):
            if cfg(key)[0] is not None and num(label) is not None and cfg(key)[0] != num(label):
                self.warnings.append("%s: %s is %s in %s but %s in the running daemon (config not reloaded?)"
                                     % (name, label, cfg(key)[0], cfg(key)[1], num(label)))
        if run and have_conf and addr and cfg("peer_address")[0] and not cfg("range")[0] \
                and _ip(addr) != _ip(cfg("peer_address")[0]):
            self.warnings.append("%s: neighbor is %s in %s but %s in the running daemon (config not reloaded?)"
                                 % (name, cfg("peer_address")[0], cfg("peer_address")[1], addr))
        if run:
            state = STATES.get((det.get("BGP state") or run["info"].split(" ")[0] or run["state"]).lower(), "unknown")
            s["state"] = fact(state, RUN)
            s["since"] = fact(run["since"], RUN)
            # "down" with nothing wrong means it is switched off, in the config or with `birdc disable`.
            s["enabled"] = fact(run["state"] != "down", RUN)
            s["last_error"] = fact(det.get("Last error"), RUN)
        else:
            why = self.live_error or "in the config but not in the running daemon (config not reloaded?)"
            s["state"], s["since"], s["last_error"] = unknown(why), unknown(why), unknown(why)
            s["enabled"] = option("enabled", True)
            if self.live is not None:
                self.warnings.append("%s: %s" % (name, why))
        s["description"] = first((det.get("Description"), RUN), cfg("description")) or fact(None, RUN if run else "config")
        s["multihop"] = option("multihop", None)
        if s["multihop"].get("value") is None and "multihop" in (det.get("Session") or ""):
            s["multihop"] = fact(None, "%s: multihop, hop limit not shown" % RUN)
        s["bfd"] = option("bfd", False)
        a, src = cfg("auth")
        s["auth"] = fact({"configured": bool(a), "type": a or None}, src or "BIRD default") if have_conf \
            else unknown(no_conf + "; BIRD does not show whether a password is set")
        s["passive"] = option("passive", False)
        s["rr_client"], s["rs_client"] = option("rr_client", False), option("rs_client", False)
        s["role"] = option("role", None)
        s["vrf"] = option("vrf", None)
        s["dynamic"] = fact(bool(cfg("range")[0] or det.get("Neighbor range")), RUN if run else "config")
        s["peer_group"] = fact(o["templates"][-1]["name"], "%s:%d" % (conf["file"], conf["line"])) \
            if o["templates"] else (fact(None, "config") if have_conf else unknown(no_conf))
        fams = list((run or {}).get("channels") or o["channels"])
        s["families"] = fact([FAMILIES.get(f, f) for f in fams], RUN if run else "config")
        s["channels"] = {FAMILIES.get(f, f): self._channel((run or {}).get("channels", {}).get(f), o["channels"].get(f),
                                                           bool(run), have_conf) for f in fams}
        s["defined_in"] = fact({"file": conf["file"], "line": conf["line"], "end_line": conf["end_line"],
                                "templates": o["templates"]}, "config") if have_conf else unknown(no_conf)
        s["other_options"] = o["other"]
        return s

    def _channel(self, run, conf, live, have_conf):
        conf = conf or {}
        run = run or {}

        def cfg(key):
            return conf.get(key, (None, None))
        counts = {k: int(n) for n, k in _ROUTES.findall(run.get("Routes", ""))}
        c = {"state": fact(run["State"].lower(), RUN) if run.get("State") else unknown(self.live_error or "not running")}
        c["routes"] = fact({k: counts.get(k, 0) for k in ("imported", "filtered", "exported", "preferred")}, RUN) \
            if counts else unknown("the session is not up" if live else "not running")
        c["table"] = first((run.get("Table"), RUN), cfg("table")) or unknown("not running and not in the config")
        for key, label in (("import", "Input filter"), ("export", "Output filter")):
            c[key + "_policy"] = first(cfg(key), (_policy_from_run(run.get(label)), RUN)) or unknown("not set in the config")
        lim = cfg("receive_limit") if cfg("receive_limit")[0] else cfg("import_limit")
        c["max_prefix"] = fact(*lim) if lim[0] else (fact(None, "BIRD default") if have_conf else unknown("no config"))
        c["next_hop_self"] = fact(*cfg("next_hop_self")) if cfg("next_hop_self")[0] is not None else fact(False, "BIRD default")
        c["other_options"] = conf.get("other", [])
        return c

    # ---- everything else
    def _of(self, *types):
        return [p for p in self.conf.protocols if p["type"] in types and not p["template"]]

    def protocols(self):
        """Every other protocol with its options as text, so nothing in the config goes unmentioned."""
        live = {p["name"]: p for p in self.live or []}
        out = []
        for p in self.conf.protocols:
            if p["type"] == "bgp":
                continue
            state = live.get(p["name"])
            out.append({"instance": self.inst["id"], "name": p["name"], "type": p["type"], "template": p["template"],
                        "file": p["file"], "line": p["line"],
                        "state": fact(state["state"], RUN) if state else unknown("not running"),
                        "options": [s.text(300) for s in p["block"]]})
        for name, p in live.items():
            if p["proto"] != "BGP" and name not in [x["name"] for x in out]:
                out.append({"instance": self.inst["id"], "name": name, "type": p["proto"].lower(), "template": False,
                            "file": None, "line": None, "state": fact(p["state"], RUN), "options": []})
        return out

    def ospf(self):
        out = []
        for p in [x for x in self.live or [] if x["proto"] == "OSPF"]:
            name = quote(p["name"])
            conf = next((c for c in self._of("ospf") if c["name"] == p["name"]), None)
            text, err = self.birdc("show ospf neighbors", name)
            ifs, err2 = self.birdc("show ospf interface", name)
            rec = {"instance": self.inst["id"], "name": p["name"], "state": fact(p["info"].lower() or p["state"], RUN),
                   "version": fact("v3" if conf and conf["version"] == "v3" else "v2", "config") if conf
                   else unknown("not found in the configuration files"),
                   "neighbors": [], "interfaces": [], "stub_networks": [],
                   "source": "birdc: show ospf", "defined_in": {"file": conf["file"], "line": conf["line"]} if conf else None}
            for e in (err, err2):
                if e:
                    self.warnings.append("OSPF %s: %s" % (p["name"], e))
            for line in (text or "").splitlines():
                m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s+(\S+)\s+([\d.]+)\s+(\S+)\s+(\S+)", line)
                if m:
                    rec["neighbors"].append({"router_id": m.group(1), "state": m.group(3).split("/")[0].lower(),
                                             "interface": m.group(5), "address": m.group(6)})
            cur = None
            for line in (ifs or "").splitlines():
                m = re.match(r"^Interface (\S+) \((.*)\)", line)
                if m:
                    cur = {"interface": m.group(1), "network": m.group(2)}
                    rec["interfaces"].append(cur)
                    continue
                m = re.match(r"^\s+(Type|Area|State|Cost|Hello timer|Dead timer): (.*)", line)
                if m and cur:
                    key = m.group(1).lower().replace(" timer", "")
                    cur[key] = int(m.group(2)) if m.group(2).isdigit() else m.group(2).split(" ")[0].lower()
            for s in _walk(conf["block"] if conf else []):
                if s.words()[0] == "interface":
                    auth = any(x.words()[0] in ("authentication", "password", "passwords") and x.words()[-1] != "none"
                               for x in s.block or [])
                    for cur in rec["interfaces"]:
                        if any(_wild(t.text, cur["interface"]) for t in s.head[1:] if t.kind == "string"):
                            cur["auth_configured"] = auth
                elif s.words()[0] == "stubnet" and len(s.head) > 1:
                    v = self.conf.evaluate(s.head[1:2])
                    rec["stub_networks"].append(str(v if v is not None else s.words()[1]))
            out.append(rec)
        return out

    def bfd(self):
        if not any(p["proto"] == "BFD" for p in self.live or []):
            return []
        text, err = self.birdc("show bfd sessions")
        if err:
            self.warnings.append("BFD: %s" % err)
        out = []
        for line in (text or "").splitlines():
            m = re.match(r"^([0-9A-Fa-f.:]+)\s+(\S+)\s+(Up|Down|Init|AdminDown)\s", line)
            if m:
                out.append({"instance": self.inst["id"], "peer": m.group(1),
                            "interface": None if m.group(2) == "---" else m.group(2),
                            "state": m.group(3).lower(), "source": "birdc: show bfd sessions"})
        return out

    def filters(self, sessions):
        used = {}
        for s in sessions:
            for fam, c in s["channels"].items():
                for way in ("import", "export"):
                    pol = c[way + "_policy"].get("value") or {}
                    if pol.get("kind") == "filter":
                        used.setdefault(pol["name"], []).append("%s %s %s" % (s["name"], fam, way))
        out = [{"instance": self.inst["id"], "kind": f["kind"], "name": n, "file": f["file"], "line": f["line"],
                "end_line": f["end_line"], "used_by": used.pop(n, [])} for n, f in self.conf.filters.items()]
        for n, who in used.items():
            self.warnings.append("filter %s (used by %s) was not found in the configuration files" % (n, ", ".join(who)))
        return out

    def originated(self, sessions):
        """Static routes, and which BGP sessions they are really announced on."""
        out, lookups = [], 0
        up = [s for s in sessions if (s["state"].get("value") == "established")]
        for p in self._of("static"):
            fam = None
            for s in p["block"]:
                w = s.words()
                if w[0] in ("ipv4", "ipv6"):
                    fam = w[0]
                if w[0] != "route" or len(w) < 2:
                    continue
                prefix = self.conf.evaluate(s.head[1:2]) or w[1]
                dest = to_text(s.head[2:])[:200]
                rec = {"instance": self.inst["id"], "prefix": str(prefix), "how": "static", "protocol": p["name"],
                       "destination": dest, "file": s.file, "line": s.line}
                if self.live is None:
                    rec["announced_to"] = unknown(self.live_error or "not running")
                elif not re.match(r"^[0-9A-Fa-f.:]+/\d+$", str(prefix)):
                    rec["announced_to"] = unknown("prefix not understood")
                elif lookups + len(up) > MAX_EXPORT_LOOKUPS:
                    rec["announced_to"] = unknown("too many prefixes to look each one up")
                else:
                    want = "ipv6" if ":" in str(prefix) else "ipv4"
                    names, failed = [], None
                    for b in up:
                        if want + "-unicast" not in b["channels"]:
                            continue
                        lookups += 1
                        text, err = self.birdc("show route %s export" % prefix, quote(b["name"]))
                        if err:
                            failed = err
                        elif re.search(r"^%s\s" % re.escape(str(prefix)), text, re.M):
                            names.append(b["name"])
                    rec["announced_to"] = unknown(failed) if failed else fact(names, "birdc: show route PREFIX export SESSION")
                out.append(rec)
        return out

    def route_owner(self, address):
        """Which protocol gave BIRD its route to this address: (name, type) or None."""
        text, err = self.birdc("show route for %s" % address)
        if err:
            return None
        m = re.search(r"\[(\S+) [^\]]*\] \*", text)
        if not m:
            return None
        kind = next((p["proto"].lower() for p in self.live or [] if p["name"] == m.group(1)), None)
        return (m.group(1), kind) if kind else None


def _ip(text):
    import ipaddress
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return text


def _wild(pattern, name):
    import fnmatch
    return pattern[:1] != "-" and fnmatch.fnmatchcase(name, pattern)


def _walk(stmts):
    for s in stmts:
        yield s
        for x in _walk(s.block or []):
            yield x
