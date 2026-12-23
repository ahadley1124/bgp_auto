"""Render one router's FRR config from the model that bgp_auto.build_model() produces.

Same data and same policy as roles/bgp_router/templates (BIRD); docs/FRR.md maps every BIRD rule
to its FRR counterpart. Pure Python, so it is unit tested without FRR or Ansible.

Two rules shape the output:

  * Names carry a hash of their content (IMP_tr_vultr_v4-1a2b3c4d). A changed policy is a new object
    next to the old one, and a session moves to it in one step. Nothing is ever edited while in use,
    so there is no moment where half a filter applies.
  * Lines are spelled exactly like `show running-config` spells them, otherwise frr-reload.py would
    find a difference on every run.

Anything NetBox asks for that FRR 8.4 cannot do is an error, never left out silently.
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bgp_auto as model  # noqa: E402

# Same lists as 00-defs.conf.j2 (tests/test_frr_render.py compares the two).
BOGON_V4 = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
]
BOGON_V6 = [
    "::/8", "100::/64", "2001:2::/48", "2001:10::/28", "2001:db8::/32", "2002::/16",
    "3ffe::/16", "3fff::/20", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
]
BOGON_ASNS = [(0, 0), (23456, 23456), (64496, 64511), (65535, 131071)]
PRIVATE_ASNS = [(64512, 65534), (4200000000, 4294967294)]
TIER1_ASNS = [174, 209, 701, 1239, 1299, 2914, 3257, 3320, 3356, 3491, 5511, 6453, 6461, 6762, 6830, 7018, 12956]
MAX_PATH_LEN = 100

WELL_KNOWN = {
    (65535, 0): "graceful-shutdown", (65535, 1): "accept-own", (65535, 2): "route-filter-translated-v4",
    (65535, 3): "route-filter-v4", (65535, 4): "route-filter-translated-v6", (65535, 5): "route-filter-v6",
    (65535, 6): "llgr-stale", (65535, 7): "no-llgr", (65535, 8): "accept-own-nexthop",
    (65535, 666): "blackhole", (65535, 65281): "no-export", (65535, 65282): "no-advertise",
    (65535, 65283): "local-AS", (65535, 65284): "no-peer",
}
LC_CLASS = {"transit": 1, "ix-rs": 2, "ix-bilateral": 3, "customer": 4, "collector": 1}
IFNAME = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")

DEFAULTS = {
    "max_prefix_restart_minutes": 5,
    "mgmt_ifname": "mgmt0",
    "extra_config": "",
    "tier1_asns": TIER1_ASNS,
    "frr_version": "8.4.4",
}


# ------------------------------------------------------------ number ranges as regular expressions


def _same_length(lo, hi):
    """Patterns for lo..hi, two digit strings of equal length."""
    if lo == hi:
        return [lo]
    if not lo[1:]:
        return ["[%s-%s]" % (lo, hi)]
    rest = len(lo) - 1
    out = []
    first, last = int(lo[0]), int(hi[0])
    if first == last:
        return [lo[0] + p for p in _same_length(lo[1:], hi[1:])]
    if lo[1:] != "0" * rest:
        out += [lo[0] + p for p in _same_length(lo[1:], "9" * rest)]
        first += 1
    tail = []
    if hi[1:] != "9" * rest:
        tail = [hi[0] + p for p in _same_length("0" * rest, hi[1:])]
        last -= 1
    if first <= last:
        head = str(first) if first == last else "[%d-%d]" % (first, last)
        out.append(head + "[0-9]" + ("{%d}" % rest if rest > 1 else ""))
    return out + tail


def range_regex(lo, hi):
    """Alternation that matches exactly the decimal numbers lo..hi."""
    out = []
    for n in range(len(str(lo)), len(str(hi)) + 1):
        a = max(lo, 10 ** (n - 1) if n > 1 else 0)
        b = min(hi, 10 ** n - 1)
        if a <= b:
            out += _same_length(str(a), str(b))
    return "|".join(out)


def asn_regex(ranges):
    """FRR as-path regex: some ASN of the path is in one of the ranges."""
    return "_(%s)_" % "|".join(range_regex(lo, hi) for lo, hi in ranges)


# ------------------------------------------------------------ small helpers


def _max(fam):
    return 32 if fam == 4 else 128


def _ip(fam):
    return "ip" if fam == 4 else "ipv6"


def _text(s):
    """One line of free text the way frr-reload and FRR both keep it."""
    words = re.sub(r"[^\x20-\x7e]", " ", str(s)).split()
    out = []
    for w in words:
        if ":" in w:
            try:
                w = str(ipaddress.ip_address(w))
            except ValueError:
                pass
        out.append(w)
    return " ".join(out)


def _tuple(text):
    return tuple(int(x) for x in re.findall(r"\d+", text))


def _match_term(prefix, lo, hi):
    """`permit ...` argument for prefixes inside `prefix` with a length of lo..hi."""
    net = ipaddress.ip_network(prefix, strict=False)
    top = _max(net.version)
    if lo < net.prefixlen or hi < lo or hi > top:
        raise ValueError("%s with lengths %d to %d" % (net, lo, hi))
    if net.prefixlen == 0 and lo == 0 and hi == top:
        return "any"
    if lo == hi == net.prefixlen:
        return str(net)
    if lo == net.prefixlen:
        return "%s le %d" % (net, hi)
    if hi == top:
        return "%s ge %d" % (net, lo)
    return "%s ge %d le %d" % (net, lo, hi)


def _entry_term(e, cover=False):
    """Same meaning as bgp_auto.bird_prefix_set for one entry."""
    top = _max(e["family"])
    if cover:
        return _match_term(e["prefix"], e["len"], top)
    if e.get("ge") or e.get("le"):
        return _match_term(e["prefix"], e.get("ge") or e["len"], e.get("le") or top)
    return _match_term(e["prefix"], e["len"], e["len"])


class Policy(object):
    """Collects prefix lists, as-path lists, community lists and route-maps under hashed names."""

    def __init__(self):
        self.order = []
        self.text = {}

    def add(self, kind, base, lines):
        """lines use {name} for the final name. Returns that name."""
        digest = hashlib.sha256(("%s\n%s" % (kind, "\n".join(lines))).encode()).hexdigest()[:8]
        name = "%s-%s" % (base, digest)
        if name not in self.text:
            self.text[name] = [ln.replace("{name}", name) for ln in lines]
            self.order.append((kind, name))
        return name

    def prefix_list(self, base, fam, terms):
        """terms: (action, term). Duplicates are dropped: FRR refuses them."""
        seen, lines = set(), []
        for action, term in terms:
            if term in seen:
                continue
            seen.add(term)
            lines.append("%s prefix-list {name} seq %d %s %s" % (_ip(fam), 5 * (len(lines) + 1), action, term))
        return self.add("prefix-list", base, lines)

    def as_path(self, base, regexes):
        return self.add("as-path", base, ["bgp as-path access-list {name} seq %d permit %s" % (5 * (i + 1), r)
                                          for i, r in enumerate(regexes)])

    def community(self, base, value, large=False, regex=False):
        return self.add("community", base, ["bgp %scommunity-list %s {name} seq 5 permit %s" % (
            "large-" if large else "", "expanded" if regex else "standard", value)])

    def dump(self, kinds):
        out = []
        for kind, name in self.order:
            if kind in kinds:
                out += self.text[name] + (["!"] if kind == "route-map" else [])
        return out


class RouteMap(object):
    """Numbered route-map entries with forward jumps by label."""

    def __init__(self):
        self.entries = []

    def add(self, action, match=(), sets=(), then=None, label=None):
        """then: None = stop here, "next" = go on, "@label" = jump."""
        self.entries.append((action, list(match), list(sets), then, label))

    def lines(self):
        seqs = {}
        for i, e in enumerate(self.entries):
            if e[4]:
                seqs[e[4]] = 10 * (i + 1)
        out = []
        for i, (action, match, sets, then, _) in enumerate(self.entries):
            out.append("route-map {name} %s %d" % (action, 10 * (i + 1)))
            out += [" match " + m for m in match]
            if then == "next":
                out.append(" on-match next")
            elif then:
                out.append(" on-match goto %d" % seqs[then[1:]])
            out += [" set " + s for s in sets]
            out.append("exit")
        return out

    def deny_unless(self, match, label):
        """Go on only for routes that match; everything else is rejected here."""
        self.add("permit", [match], then="@" + label)
        self.add("deny")


# ------------------------------------------------------------ policy


class Renderer(object):
    def __init__(self, node, irr_data, opts):
        self.node = node
        self.irr = irr_data or {}
        self.opts = dict(DEFAULTS, **{k: v for k, v in (opts or {}).items() if v is not None})
        self.errors = []
        self.warnings = []
        self.pol = Policy()
        self.asn = node["policy"]["own_asn"]
        self.rpki = bool(node["rtr_servers"])
        self.version = tuple(int(x) for x in re.findall(r"\d+", str(self.opts["frr_version"]))[:2])

    def err(self, msg):
        self.errors.append("%s: %s" % (self.node["name"], msg))

    def lc(self, *parts):
        return ":".join(str(p) for p in (self.asn,) + parts)

    # ---- shared objects
    def terms(self, what, entries, action="permit", cover=False):
        out = []
        for e in entries:
            try:
                out.append((action, _entry_term(e, cover)))
            except ValueError as ex:
                self.err("%s: FRR prefix lists cannot match %s" % (what, ex))
        return out

    def own_entries(self, fam):
        n = self.node
        return n["own_v4"] + n["anycast_all_v4"] if fam == 4 else n["own_v6"] + n["block_entries"] + n["anycast_all_v6"]

    def reassigned(self, fam):
        return self.node["reassigned_v%d" % fam]

    def bogons(self, fam):
        if fam == 4:
            return self.pol.prefix_list("BOGON-V4", 4, [("permit", p + " le 32") for p in BOGON_V4])
        terms = [("permit", p + " le 128") for p in BOGON_V6]
        return self.pol.prefix_list("BOGON-V6", 6, terms + [("deny", "2000::/3 le 128"), ("permit", "any")])

    def bad_length(self, fam):
        zero, lo, hi = ("0.0.0.0/0", 8, 24) if fam == 4 else ("::/0", 16, 48)
        return self.pol.prefix_list("BADLEN-V%d" % fam, fam, [
            ("permit", "%s le %d" % (zero, lo - 1)), ("permit", "%s ge %d" % (zero, hi + 1))])

    def own_cover(self, fam):
        entries = self.own_entries(fam)
        if not entries:
            return None
        return self.pol.prefix_list("OWNSPACE-V%d" % fam, fam, self.terms("reassigned", self.reassigned(fam), "deny", True)
                                    + self.terms("own", entries, "permit", True))

    def own_exact(self, fam):
        return self.pol.prefix_list("OWN-V%d" % fam, fam, self.terms("reassigned", self.reassigned(fam), "deny", True)
                                    + self.terms("own", self.own_entries(fam)) + [("deny", "any")])

    def match_pl(self, fam, name):
        return "%s address prefix-list %s" % (_ip(fam), name)

    def default_route(self, fam):
        return self.match_pl(fam, self.pol.prefix_list("DEFAULT-V%d" % fam, fam, [
            ("permit", "0.0.0.0/0" if fam == 4 else "::/0")]))

    def strip_own(self):
        """`set` lines that remove communities only we may set."""
        out = ["large-comm-list %s delete" % self.pol.community("OWN-LARGE", "^%d:" % self.asn, large=True, regex=True)]
        return out

    def own_666(self):
        if self.asn > 65535:
            return None
        return "community " + self.pol.community("OWN-BLACKHOLE", "%d:666" % self.asn)

    def irr_list(self, s):
        """Name of the IRR prefix list, or None when IRR has nothing (reject everything)."""
        terms = []
        for e in (self.irr.get(s["irr_as_set"]) or {}).get(str(s["family"])) or []:
            net = ipaddress.ip_network(e["prefix"], strict=False)
            lo = hi = net.prefixlen
            if not e.get("exact", True) or e.get("greater-equal") or e.get("less-equal"):
                lo = e.get("greater-equal") or net.prefixlen
                hi = e.get("less-equal") or _max(net.version)
            try:
                terms.append(("permit", _match_term(str(net), lo, hi)))
            except ValueError as ex:
                self.err("IRR set %s: FRR prefix lists cannot match %s" % (s["irr_as_set"], ex))
        return self.pol.prefix_list(s["irr_name"], s["family"], terms) if terms else None

    # ---- route-maps
    def import_map(self, s):
        rm, fam, pol = RouteMap(), s["family"], self.pol
        if s["class"] == "collector":
            rm.add("deny")
            return pol.add("route-map", "IMP_" + s["pname"], rm.lines())
        klass = self.lc(1000, LC_CLASS[s["class"]])
        strip = self.strip_own()
        if self.asn <= 65535:
            strip.insert(0, "comm-list %s delete" % pol.community("OWN-STD", "^%d:" % self.asn, regex=True))
        rm.add("permit", sets=strip, then="next")
        if s["accept_default"]:
            rm.add("permit", [self.default_route(fam)],
                   ["large-community %s additive" % klass, "local-preference %d" % s["local_pref"]])
        else:
            rm.add("deny", [self.default_route(fam)])
        rm.add("deny", [self.match_pl(fam, self.bogons(fam))])
        rm.add("deny", [self.match_pl(fam, self.bad_length(fam))])
        if self.own_cover(fam):
            rm.add("deny", [self.match_pl(fam, self.own_cover(fam))])
        bad_as = [asn_regex(BOGON_ASNS), r"^(([0-9]+|\{[^}]*\}) ){%d}" % MAX_PATH_LEN]
        rm.add("deny", ["as-path " + pol.as_path("BAD-PATH", bad_as)])
        if not s["allow_private_as"]:
            rm.add("deny", ["as-path " + pol.as_path("PRIVATE-AS", [asn_regex(PRIVATE_ASNS)])])
        if s["class"] in ("ix-rs", "ix-bilateral"):
            rm.add("deny", ["as-path " + pol.as_path("TIER1", ["_(%s)_" % "|".join(str(int(a)) for a in self.opts["tier1_asns"])])])
        if self.rpki:
            rm.add("deny", ["rpki invalid"])
        if s["irr_filter"]:
            name = self.irr_list(s)
            if name is None:
                rm.add("deny")
                return pol.add("route-map", "IMP_" + s["pname"], rm.lines())
            rm.deny_unless(self.match_pl(fam, name), "irr-ok")
            rm.add("permit", then="next", label="irr-ok")
        lst = s["import_prefix_list"]
        if lst and not self.node["static_lists"].get(lst):
            # BIRD's template skips the check here, which accepts everything. Not repeated for FRR.
            self.err("session %s: import_prefix_list %s has no prefixes" % (s["label"], lst))
        elif lst:
            name = pol.prefix_list("STATIC_" + model.bird_name(lst), fam, self.terms("prefix list " + lst, [
                e for e in self.node["static_lists"][lst] if e["family"] == fam]) + [("deny", "any")])
            rm.deny_unless(self.match_pl(fam, name), "static-ok")
            rm.add("permit", then="next", label="static-ok")
        if self.rpki:
            rm.add("permit", ["rpki valid"], ["large-community %s additive" % self.lc(1100, 1)], then="@tagged")
        rm.add("permit", sets=["large-community %s additive" % self.lc(1100, 2)], then="next")
        rm.add("permit", label="tagged", then="next", sets=[
            "large-community %s %s additive" % (klass, self.lc(2000, self.node["id"])),
            "local-preference %d" % s["local_pref"]])
        # RFC 8326: a peer draining its session tags routes graceful-shutdown.
        rm.add("permit", ["community " + pol.community("GSHUT", "graceful-shutdown")], ["local-preference 0"])
        rm.add("permit")
        return pol.add("route-map", "IMP_" + s["pname"], rm.lines())

    def export_map(self, s):
        rm, fam, pol = RouteMap(), s["family"], self.pol
        strip = self.strip_own()
        if self.own_666():
            rm.add("deny", [self.own_666()])
        if s["class"] == "collector":
            rm.add("deny", [self.default_route(fam)])
            rm.add("deny", [self.match_pl(fam, self.bogons(fam))])
            rm.add("permit", sets=strip)
            return pol.add("route-map", "EXP_" + s["pname"], rm.lines())
        origin = "large-community " + pol.community("LOCAL-ORIGIN", self.lc(1000, 5), large=True)
        rm.add("permit", [self.match_pl(fam, self.own_exact(fam)), origin], then="@ours")
        rm.add("deny")
        rm.add("permit", label="ours", then="next")
        anycast = self.node["anycast_all_v%d" % fam]
        if anycast and (s["anycast_prepend"] or s["anycast_std"] or s["anycast_large"]):
            sets = []
            if s["anycast_prepend"]:
                sets.append("as-path prepend " + " ".join([str(s["local_as"])] * s["anycast_prepend"]))
            if s["anycast_std"]:
                std = sorted({_tuple(c) for c in s["anycast_std"]})
                sets.append("community %s additive" % " ".join(WELL_KNOWN.get(c, "%d:%d" % c) for c in std))
            if s["anycast_large"]:
                sets.append("large-community %s additive" % " ".join(
                    "%d:%d:%d" % c for c in sorted({_tuple(c) for c in s["anycast_large"]})))
            name = pol.prefix_list("ANYCAST-V%d" % fam, fam, self.terms("anycast", anycast))
            rm.add("permit", [self.match_pl(fam, name)], sets, then="next")
        sets = []
        if s["prepend"]:
            sets.append("as-path prepend " + " ".join([str(s["local_as"])] * s["prepend"]))
        if s["graceful_shutdown"]:
            sets.append("community graceful-shutdown additive")
        # Our internal communities stay inside the AS. Removed last, after everything that adds some.
        if sets:
            rm.add("permit", sets=sets, then="next")
        rm.add("permit", sets=strip)
        return pol.add("route-map", "EXP_" + s["pname"], rm.lines())

    def ibgp_map(self, fam):
        """iBGP is trusted, but what BIRD's kernel_export filter keeps out of the kernel must stay out here too:
        a BIRD neighbor also sends its on-link neighbor routes (LC 9000:1) over iBGP."""
        rm = RouteMap()
        rm.add("deny", ["large-community " + self.pol.community("NEIGHBOR-ROUTE", self.lc(9000, 1), large=True)])
        nets = ["169.254.0.0/16 le 32", "100.64.0.0/10 le 32"] if fam == 4 else ["fe80::/10 le 128"]
        rm.add("deny", [self.match_pl(fam, self.pol.prefix_list("ONLINK-V%d" % fam, fam, [("permit", n) for n in nets]))])
        rm.add("permit")
        return self.pol.add("route-map", "IBGP-IN-V%d" % fam, rm.lines())

    def originate_map(self):
        rm = RouteMap()
        rm.add("permit", sets=["large-community %s additive" % self.lc(1000, 5)])
        return self.pol.add("route-map", "ORIGINATE", rm.lines())

    # ---- sessions
    def check_session(self, s, taken):
        what = "session %s" % s["label"]
        addr = ipaddress.ip_address(s["remote_address"])
        if addr.is_link_local and addr.version == 6:
            self.err("%s: IPv6 link-local neighbors are not supported" % what)
        if str(addr) in taken:
            self.err("%s: %s is already used by %s; FRR allows one session per neighbor address" % (what, addr, taken[str(addr)]))
        taken[str(addr)] = s["label"]
        if s["password"] and len(s["password"]) > 80:
            self.err("%s: the password is longer than the 80 characters TCP MD5 allows" % what)
        if s["multihop"] is not None and not 1 <= s["multihop"] <= 255:
            self.err("%s: multihop_ttl must be between 1 and 255" % what)
        if s["neighbor_interface"] and not IFNAME.match(s["neighbor_interface"]):
            self.err("%s: neighbor_interface %r is not an interface name" % (what, s["neighbor_interface"]))
        if s["class"] != "collector":
            if s["max_prefix_action"] not in ("restart", "disable", "warn"):
                self.err("%s: max_prefix_action %r has no FRR counterpart (use restart, disable or warn)" % (what, s["max_prefix_action"]))
            if s["max_prefix"] is None or not 1 <= s["max_prefix"] <= 4294967295:
                self.err("%s: FRR needs max_prefix to be at least 1 (got %s)" % (what, s["max_prefix"]))
        if (s["multihop"] or 1) > 1 and not s["neighbor_interface"]:
            self.warnings.append(
                "%s: %s is multihop and has no neighbor_interface. FRR starts the session only when the routing table "
                "has a route to %s other than the default route." % (self.node["name"], s["label"], addr))

    @staticmethod
    def first_as(s):
        """FRR 9.1 and later drop routes whose path does not start with the neighbor's AS. That stays on except for
        route servers, which leave their AS out, and neighbors that show another one. A choice in NetBox wins."""
        if s.get("enforce_first_as_set"):
            return s["enforce_first_as"]
        return s["class"] != "ix-rs" and s["path_asn"] == s["remote_as"]

    def ebgp(self, s):
        a = str(ipaddress.ip_address(s["remote_address"]))
        n = "neighbor %s " % a
        desc = "%s AS%s (%s%s)" % (s["label"], s["remote_as"], s["class"], ", " + s["peer_group"] if s["peer_group"] else "")
        top = [n + "remote-as %d" % s["remote_as"]]
        if s["local_as"] != self.asn:
            top.append(n + "local-as %d no-prepend replace-as" % s["local_as"])
        top.append(n + "description " + _text(desc))
        if s["bfd"]:
            top += [n + "bfd", n + "bfd profile bgp-auto"]
        if s["password"]:
            top.append(n + "password " + s["password"])
        if (s["multihop"] or 1) > 1:
            top.append(n + "ebgp-multihop %d" % s["multihop"])
        if self.version >= (9, 1):
            if not self.first_as(s):
                top.append("no " + n + "enforce-first-as")
        elif s["enforce_first_as"]:
            top.append(n + "enforce-first-as")
        if s["local_address"]:
            top.append(n + "update-source %s" % ipaddress.ip_address(s["local_address"]))
        af = [n + "route-map %s in" % self.import_map(s), n + "route-map %s out" % self.export_map(s)]
        if s["class"] != "collector":
            act = {"restart": " restart %d" % int(self.opts["max_prefix_restart_minutes"]), "warn": " warning-only"}.get(
                s["max_prefix_action"], "")
            # Counts accepted routes. `force` would count filtered ones too, like BIRD's receive limit, but in 8.4
            # it adds up the filtered routes of all neighbors and walks the whole table for every update.
            af += [n + "soft-reconfiguration inbound", n + "maximum-prefix %s%s" % (s["max_prefix"], act)]
        # Last on purpose: until this line nothing is negotiated for the address family.
        return top, af + [n + "activate"]

    def ibgp(self, p, fam):
        a = str(ipaddress.ip_address(p["lo%d" % fam]))
        n = "neighbor %s " % a
        top = [n + "remote-as %d" % self.asn,
               n + "description " + _text("iBGP %s to %s (IPv%d loopback)%s" % (
                   self.node["name"], p["peer"], fam, ", RR client" if p["client"] else ""))]
        if self.node["policy"]["ibgp_bfd"]:
            top += [n + "bfd", n + "bfd profile bgp-auto"]
        top += [n + "update-source %s" % ipaddress.ip_address(self.node["loopback%d" % fam]), n + "timers 10 30"]
        af = [n + "route-map %s in" % self.ibgp_map(fam), n + "next-hop-self force"]
        if p["client"]:
            af.append(n + "route-reflector-client")
        return top, af + [n + "activate"]

    def bgp(self):
        node, top, af = self.node, [], {4: [], 6: []}
        top += ["bgp router-id %s" % node["loopback4"], "bgp ebgp-requires-policy", "bgp log-neighbor-changes",
                "no bgp default ipv4-unicast"]
        if any(p["client"] for p in node["ibgp"]):
            top.append("bgp cluster-id %s" % node["loopback4"])
        top.append("bgp bestpath compare-routerid")
        statics = []
        origin = [e for on, e in [
            (node["originate"], node["own_v4"] + node["own_v6"]),
            (node["originate_block"], [{"prefix": node["originate_block"], "family": 6}]),
            (node["originate_anycast"], node["anycast_all_v4"] + node["anycast_all_v6"])] if on for e in e]
        for e in origin:
            line = "network %s route-map %s" % (e["prefix"], self.originate_map())
            if line not in af[e["family"]]:
                af[e["family"]].append(line)
                statics.append("%s route %s blackhole" % (_ip(e["family"]), e["prefix"]))
        taken = {}
        for p in node["ibgp"]:
            for fam in (4, 6):
                if p["lo%d" % fam] and node["loopback%d" % fam]:
                    a, b = self.ibgp(p, fam)
                    taken[str(ipaddress.ip_address(p["lo%d" % fam]))] = "iBGP to " + p["peer"]
                    top += a
                    af[fam] += b
        for s in node["sessions"]:
            self.check_session(s, taken)
            a, b = self.ebgp(s)
            top += a
            af[s["family"]] += b
            if s["neighbor_interface"]:
                r = "%s route %s/%d %s" % (_ip(s["family"]), ipaddress.ip_address(s["remote_address"]),
                                           _max(s["family"]), s["neighbor_interface"])
                if r not in statics:
                    statics.append(r)
        out = ["router bgp %d" % self.asn] + [" " + t for t in top]
        for fam in (4, 6):
            if af[fam]:
                out += [" !", " address-family ipv%d unicast" % fam] + ["  " + t for t in af[fam]]
                out += ["  maximum-paths 1", "  maximum-paths ibgp 1", " exit-address-family"]
        return out + ["exit", "!"], statics

    # ---- underlay
    def ospf(self):
        node, pol = self.node, self.node["policy"]
        v6 = bool(node["loopback6"] or node["mgmt_net"])
        lo4 = ipaddress.ip_address(node["loopback4"])
        out = []
        for t in node["tunnels"]:
            if not IFNAME.match(t["ifname"]):
                self.err("tunnel name %r is not an interface name" % t["ifname"])
            cost = pol["ospf_cost"] if t["kind"] == "direct" else pol["ospf_cost_mesh"]
            out.append("interface %s" % t["ifname"])
            for cmd, area, on in (("ip ospf", "0", True), ("ipv6 ospf6", "0", v6)):
                if on:
                    out += [" %s area %s" % (cmd, area), " %s cost %d" % (cmd, cost),
                            " %s dead-interval %d" % (cmd, pol["ospf_dead"]),
                            " %s hello-interval %d" % (cmd, pol["ospf_hello"]), " %s network point-to-point" % cmd]
            out += ["exit", "!"]
        out += ["interface lo", " ip ospf area 0 %s" % lo4, " ip ospf passive"]
        if node["loopback6"]:
            out += [" ipv6 ospf6 area 0", " ipv6 ospf6 passive"]
        out += ["exit", "!"]
        if node["mgmt_net"]:
            out += ["interface %s" % self.opts["mgmt_ifname"], " ipv6 ospf6 area 0", " ipv6 ospf6 passive", "exit", "!"]
        out += ["router ospf", " ospf router-id %s" % lo4, " log-adjacency-changes", "exit", "!"]
        if v6:
            out += ["router ospf6", " ospf6 router-id %s" % lo4, " log-adjacency-changes", "exit", "!"]
        return out

    def bfd(self):
        node, pol = self.node, self.node["policy"]
        if not (pol["ibgp_bfd"] or any(s["bfd"] for s in node["sessions"])):
            return []
        ms, mult = pol["bfd_interval_ms"], pol["bfd_multiplier"]
        if not 10 <= ms <= 60000 or not 2 <= mult <= 255:
            self.err("FRR needs a BFD interval of 10 to 60000 ms and a multiplier of 2 to 255 (got %s, %s)" % (ms, mult))
        out = ["bfd", " profile bgp-auto"]
        if mult != 3:  # 3 and 300 ms are FRR's defaults, which it does not show
            out.append("  detect-multiplier %d" % mult)
        if ms != 300:
            out += ["  transmit-interval %d" % ms, "  receive-interval %d" % ms]
        return out + [" exit", " !", "exit", "!"]

    def rtr(self):
        if not self.rpki:
            return []
        out = ["rpki", " rpki polling_period 900", " rpki retry_interval 90", " rpki expire_interval 172800"]
        for i, srv in enumerate(self.node["rtr_servers"]):
            if not re.match(r"^[A-Za-z0-9.:-]+$", str(srv["host"])):
                self.err("RTR cache %r is not a host name or address" % srv["host"])
            out.append(" rpki cache %s%s %d preference %d" % ("tcp " if self.version >= (10, 0) else "", srv["host"], srv["port"], i + 1))
        return out + ["exit", "!"]

    def render(self):
        node = self.node
        bgp, statics = self.bgp()
        lists = self.pol.dump(("prefix-list", "as-path", "community"))
        maps = self.pol.dump(("route-map",))
        out = ["! FRR config for %s (%s), written by bgp_auto. Edit NetBox, not this file." % (_text(node["name"]), node["role"]),
               "! FRR %s" % self.opts["frr_version"], "frr defaults traditional", "service integrated-vtysh-config", "!"]
        # Order matters on the first load: filters exist before any session that uses them.
        out += lists + ["!"] + maps + self.rtr() + statics + ["!"] + self.bfd() + self.ospf() + bgp
        extra = str(self.opts["extra_config"] or "").strip("\n")
        if extra:
            out += ["! frr_extra_config", extra, "!"]
        return {"config": "\n".join(out) + "\n", "errors": self.errors, "warnings": self.warnings,
                "daemons": self.daemons(), "sessions": self.known_sessions()}

    def daemons(self):
        need = ["bgpd", "ospfd"]
        if self.node["loopback6"] or self.node["mgmt_net"]:
            need.append("ospf6d")
        if self.bfd():
            need.append("bfdd")
        return need

    def known_sessions(self):
        """Neighbor addresses NetBox knows on this router, disabled ones too: those may be removed."""
        return sorted({str(ipaddress.ip_address(a)) for a in self.node.get("disabled_neighbors") or []})


def frr_render(node, irr_data=None, opts=None):
    """{"config", "errors", "warnings", "daemons", "sessions"} for one node of the model."""
    return Renderer(node, irr_data, opts).render()


class FilterModule(object):
    def filters(self):
        return {"bgp_frr_render": frr_render}
