"""Read an FRR configuration (the running one, or a hand-edited file) into BGP peers, groups,
policies and originated prefixes. Unknown lines go to `unparsed`; secrets are masked line by line
before anything else looks at them."""
import re

from discovery.redact import checksum

# First words that always start a new top-level statement, even in a file without `exit`.
TOP = re.compile(r"^(router|interface|vrf|route-map|ip prefix-list|ipv6 prefix-list|ip route|ipv6 route|line|log|"
                 r"hostname|domainname|ip forwarding|ipv6 forwarding|access-list|ip access-list|ipv6 access-list|"
                 r"bgp (as-path|community-list|large-community-list|extcommunity-list)|bfd$|key chain|password|enable|"
                 r"service|frr |rpki$|debug|agentx|username|ip nht|ipv6 nht|ip protocol|ipv6 protocol|end$|"
                 r"no ip|no ipv6|pbr-map|nexthop-group|mpls|segment-routing|zebra|allow-external|"
                 r"no service|banner|ip router-id|router-id|vni|ip import-table|route-target|fpm|dump)")
# Top-level and protocol settings we recognise but only show as text.
TOP_OTHER = re.compile(r"^(line|log|hostname|domainname|(no )?ip(v6)? (forwarding|nht|protocol|router-id|import-table)|"
                       r"access-list|ip(v6)? access-list|password|enable|service|no service|frr |debug|agentx|username|"
                       r"router-id|banner|zebra|allow-external|fpm|dump|mpls|nexthop-group|segment-routing|pbr-map|"
                       r"key chain|rpki$|vni)")
NEIGHBOR_OTHER = ("timers", "advertisement-interval", "capability", "disable-connected-check", "enforce-multihop",
                  "strict-capability-match", "override-capability", "dont-capability-negotiate", "graceful-restart",
                  "graceful-restart-helper", "graceful-restart-disable", "graceful-shutdown", "port", "solo",
                  "sender-as-path-loop-detection", "tcp-mss", "weight", "allowas-in", "as-override", "send-community",
                  "remove-private-AS", "soft-reconfiguration", "attribute-unchanged", "addpath-tx-all-paths",
                  "addpath-tx-bestpath-per-AS", "disable-addpath-rx", "default-originate", "advertise-map",
                  "unsuppress-map", "maximum-prefix-out", "encapsulation", "aigp", "accept-own", "path-attribute",
                  "enforce-first-as", "extended-optional-parameters", "oad", "send-nexthop-characteristics",
                  "nexthop-local", "remote-as-list", "disable-link-bw-encoding-ieee")
AFI = {"ipv4 unicast": "ipv4-unicast", "ipv6 unicast": "ipv6-unicast", "ipv4": "ipv4-unicast", "ipv6": "ipv6-unicast",
       "ipv4 multicast": "ipv4-multicast", "ipv6 multicast": "ipv6-multicast", "ipv4 labeled-unicast": "ipv4-labeled",
       "ipv6 labeled-unicast": "ipv6-labeled", "ipv4 vpn": "vpnv4-unicast", "ipv6 vpn": "vpnv6-unicast",
       "l2vpn evpn": "l2vpn-evpn", "ipv4 flowspec": "ipv4-flowspec", "ipv6 flowspec": "ipv6-flowspec"}


def new_peer():
    return {"opts": {}, "afs": {}, "other": [], "lines": []}


class FrrConfig:
    def __init__(self, secrets, path):
        self.secrets, self.path = secrets, path
        self.bgp = {}             # vrf -> {"as", "line", "peers", "groups", "listen", "networks", "other", ...}
        self.policies, self.statics, self.interfaces, self.other = {}, [], {}, []
        self.ospf, self.unparsed = [], []
        self.checksum = None
        self.line_count = 0

    def load(self, text):
        clean = [self.secrets.frr_line(l.rstrip("\r")) for l in text.splitlines()]
        self.line_count = len(clean)
        self.checksum = checksum("\n".join(clean))
        ctx, af, obj = None, None, None
        for no, raw in enumerate(clean, 1):
            line = " ".join(raw.split())
            if not line or line[0] in "!#" or line in ("end", "exit-vrf", "Building configuration...",
                                                       "Current configuration:", "exit-ldp-if"):
                if line == "exit-vrf" or line == "end":
                    ctx = af = obj = None
                continue
            if line == "exit-address-family":
                af = None
                continue
            if line == "exit":
                if af:
                    af = None
                else:
                    ctx = obj = None
                continue
            nested_vrf_route = ctx == "vrf" and re.match(r"^(no )?ip(v6)? route |^vni ", line)
            # Indented lines belong to the block they are in; an unindented one may still do so
            # in a hand-written file, unless it is a word that only exists at the top level.
            inside = ctx and raw[:1].isspace() and not re.match(r"^(router|interface|route-map) \S", line)
            if TOP.match(line) and not nested_vrf_route and not inside:
                ctx, af, obj = self._open(line, no)
                continue
            if ctx == "bgp":
                af = self._bgp(obj, af, line, no)
            elif ctx == "interface":
                obj["options"].append(line)
            elif ctx in ("ospf", "bfd", "vrf"):
                if nested_vrf_route:
                    self._static(line, no, obj)
                elif ctx == "ospf":
                    obj["options"].append(line)
                else:
                    self.other.append({"text": line, "file": self.path, "line": no})
            elif ctx == "route-map":
                obj["text"].append(line)
            elif ctx in ("other", "key", "rpki"):
                self.other.append({"text": line, "file": self.path, "line": no})
            else:
                self._miss(no, "top level", line)
        return self

    def _miss(self, no, where, line):
        self.unparsed.append({"file": self.path, "line": no, "in": where, "text": line[:160]})

    def _policy(self, kind, name, no, text):
        p = self.policies.setdefault((kind, name), {"kind": kind, "name": name, "file": self.path, "line": no, "text": []})
        p["text"].append(text)
        return p

    def _static(self, line, no, vrf=None):
        w = line.split()
        self.statics.append({"prefix": w[2] if len(w) > 2 else None, "destination": " ".join(w[3:]),
                             "vrf": vrf, "file": self.path, "line": no})

    def _open(self, line, no):
        w = line.split()
        if w[0] == "router" and w[1:2] == ["bgp"] and len(w) >= 3:
            vrf = w[w.index("vrf") + 1] if "vrf" in w[:-1] else (w[w.index("view") + 1] if "view" in w[:-1] else "default")
            r = self.bgp.setdefault(vrf, {"as": int(w[2]) if w[2].isdigit() else _dotted(w[2]), "line": no, "peers": {},
                                          "groups": {}, "listen": [], "networks": [], "router_id": None,
                                          "ipv4_default": True, "other": []})
            return "bgp", None, r
        if w[0] == "router" and w[1:2] in (["ospf"], ["ospf6"]):
            o = {"version": "v2" if w[1] == "ospf" else "v3", "file": self.path, "line": no, "options": [],
                 "vrf": w[w.index("vrf") + 1] if "vrf" in w[:-1] else "default"}
            self.ospf.append(o)
            return "ospf", None, o
        if w[0] == "interface" and len(w) >= 2:
            i = self.interfaces.setdefault(w[1], {"file": self.path, "line": no, "options": []})
            return "interface", None, i
        if w[0] == "vrf" and len(w) == 2:
            return "vrf", None, w[1]
        if w[0] == "route-map" and len(w) >= 2:
            return "route-map", None, self._policy("route-map", w[1], no, line)
        if w[0] in ("ip", "ipv6") and w[1:2] == ["prefix-list"] and len(w) > 3:
            self._policy("prefix-list", w[2], no, line)
        elif w[0] == "bgp" and len(w) > 3:
            self._policy(w[1], w[3] if w[2] in ("standard", "expanded") else w[2], no, line)
        elif w[0] in ("ip", "ipv6") and w[1:2] == ["route"]:
            self._static(line, no)
        elif w[0] == "bfd":
            return "bfd", None, None
        elif TOP_OTHER.match(line):
            self.other.append({"text": line, "file": self.path, "line": no})
            return ("key" if w[0] == "key" else "rpki" if w[0] == "rpki" else "other"), None, None
        else:
            self._miss(no, "top level", line)
            return ("other" if w[0] == "router" else None), None, None
        return None, None, None

    # ---- router bgp
    def _bgp(self, r, af, line, no):
        w = line.split()
        off = w[0] == "no"
        if off:
            w = w[1:]
        rec = {"text": line, "file": self.path, "line": no}
        if w[0] == "address-family":
            return AFI.get(" ".join(w[1:3]), " ".join(w[1:]))
        if w[0] == "neighbor" and len(w) >= 3:
            self._neighbor(r, af, w[1], w[2:], off, rec)
        elif w[0] == "network" and len(w) >= 2 and not off:
            r["networks"].append({"prefix": w[1], "how": "network", "af": af, "options": " ".join(w[2:]), "line": no})
        elif w[0] == "aggregate-address" and len(w) >= 2 and not off:
            r["networks"].append({"prefix": w[1], "how": "aggregate", "af": af, "options": " ".join(w[2:]), "line": no})
        elif w[0] == "redistribute" and not off:
            r["networks"].append({"prefix": None, "how": "redistribute " + " ".join(w[1:]), "af": af, "options": "", "line": no})
        elif w[:2] == ["bgp", "router-id"] and len(w) == 3 and not off:
            r["router_id"] = w[2]
        elif w[:3] == ["bgp", "default", "ipv4-unicast"]:
            r["ipv4_default"] = not off
        elif w[:3] == ["bgp", "listen", "range"] and "peer-group" in w[:-1]:
            r["listen"].append({"range": w[3], "group": w[w.index("peer-group") + 1], "line": no})
        elif w[0] in ("bgp", "timers", "maximum-paths", "distance", "import", "export", "label", "rd", "rt", "table-map",
                      "read-quanta", "write-quanta", "coalesce-time", "advertise-all-vni", "advertise", "advertise-default-gw",
                      "advertise-svi-ip", "vni", "route-target", "dup-addr-detection", "nexthop", "update-delay", "flooding",
                      "segment-routing", "sid", "srv6", "local-install", "auto-summary", "synchronization", "exit-vni"):
            r["other"].append(rec)
        else:
            self._miss(no, "router bgp", line)
        return af

    def _neighbor(self, r, af, name, w, off, rec):
        src = "%s:%d" % (self.path, rec["line"])
        k, args = w[0], w[1:]
        if k == "peer-group" and not args and not off:
            r["groups"].setdefault(name, new_peer())["lines"].append(rec["line"])
            return
        p = r["groups"].get(name) or r["peers"].setdefault(name, new_peer())
        p["lines"].append(rec["line"])
        o = p["opts"]

        def put(key, value):
            o[key] = (value, src)
        if af or k in ("activate", "route-map", "prefix-list", "filter-list", "distribute-list", "maximum-prefix",
                       "next-hop-self", "route-reflector-client", "route-server-client"):
            f = p["afs"].setdefault(af or "ipv4-unicast", {"other": []})
            way = args[-1] if args and args[-1] in ("in", "out") else None
            if k == "activate":
                f["activate"] = (not off, src)
            elif k == "peer-group" and args:
                put("group", args[0])
            elif k in ("route-map", "prefix-list", "filter-list", "distribute-list") and way and not off:
                f.setdefault(way, []).append(({"kind": k, "name": args[0]}, src))
            elif k == "maximum-prefix" and args and args[0].isdigit() and not off:
                action = "warning-only" if "warning-only" in args else ("restart" if "restart" in args else "disable")
                f["max_prefix"] = ({"limit": int(args[0]), "action": action}, src)
            elif k in ("next-hop-self", "route-reflector-client", "route-server-client"):
                f[k] = (not off, src)
            elif k in NEIGHBOR_OTHER:
                f["other"].append(rec)
            else:
                self._miss(rec["line"], "neighbor %s" % name, rec["text"])
            return
        if k == "remote-as" and args:
            put("peer_as", int(args[0]) if args[0].isdigit() else (_dotted(args[0]) or args[0]))
        elif k == "interface":
            rest = [a for a in args if a != "v6only"]
            if rest[:1] == ["peer-group"] and len(rest) > 1:
                put("group", rest[1])
                put("unnumbered", True)
            elif rest[:1] == ["remote-as"] and len(rest) > 1:
                put("peer_as", int(rest[1]) if rest[1].isdigit() else rest[1])
                put("unnumbered", True)
            elif rest:
                put("interface", rest[0])
            else:
                put("unnumbered", True)
        elif k == "peer-group" and args:
            put("group", args[0])
        elif k == "description":
            put("description", " ".join(args))
        elif k == "password":
            put("auth", False if off else "md5")
        elif k == "ebgp-multihop":
            put("multihop", False if off else (int(args[0]) if args and args[0].isdigit() else 255))
        elif k == "ttl-security":
            put("ttl_security", int(args[1]) if len(args) > 1 and args[1].isdigit() else True)
        elif k == "update-source" and args:
            put("source", args[0])
        elif k == "bfd":
            put("bfd", not off)
            if args and args[0] in ("profile", "check-control-plane-failure") or len(args) == 3:
                p["other"].append(rec)
        elif k == "shutdown":
            put("enabled", off)
        elif k == "passive":
            put("passive", not off)
        elif k == "local-as" and args:
            put("local_as", int(args[0]) if args[0].isdigit() else _dotted(args[0]))
        elif k == "local-role" and args:
            put("role", args[0])
        elif k in NEIGHBOR_OTHER:
            p["other"].append(rec)
        else:
            self._miss(rec["line"], "neighbor %s" % name, rec["text"])


def _dotted(text):
    """asdot AS number: 1.10 -> 65546."""
    m = re.match(r"^(\d+)\.(\d+)$", text)
    return int(m.group(1)) * 65536 + int(m.group(2)) if m else None
