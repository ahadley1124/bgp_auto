"""Interfaces, tunnels, routes, and how an address is reached, from `ip -j` (and `wg` for endpoints)."""
import ipaddress
import json
import re

from discovery.facts import fact, unknown

TUNNELS = {"gre": "GRE", "gretap": "GRE (Ethernet)", "ip6gre": "GRE over IPv6", "ip6gretap": "GRE (Ethernet) over IPv6",
           "ipip": "IPIP", "sit": "SIT (IPv6 in IPv4)", "ip6tnl": "IPv6 tunnel", "vti": "VTI", "vti6": "VTI6",
           "vxlan": "VXLAN", "wireguard": "WireGuard", "geneve": "GENEVE", "erspan": "ERSPAN", "xfrm": "XFRM", "tun": "TUN"}
FALLBACK = ("gre0", "gretap0", "erspan0", "ip6gre0", "ip6gretap0", "tunl0", "sit0", "ip6tnl0", "ip_vti0", "ip6_vti0")
IGP = ("ospf", "isis", "ospf6", "rip", "babel", "eigrp")
MAX_DEPTH = 4


GUEST_PORT = re.compile(r"^(tap|veth|fwpr|fwln)\d+")      # Proxmox ports of VMs and containers


class Net:
    """One network namespace."""

    def __init__(self, host, netns_pid=None):
        self.host, self.pid = host, netns_pid
        self.warnings = []
        self.links, self.addrs = {}, {}
        self.links_error = None
        data, err = self._json(["ip", "-j", "-d", "link", "show"])
        self.links_error = err
        for l in data or []:
            if l.get("ifname"):
                self.links[l["ifname"]] = l
        data, err2 = self._json(["ip", "-j", "addr", "show"])
        for l in data or []:
            if l.get("ifname"):
                self.addrs[l["ifname"]] = [a for a in l.get("addr_info", []) if a.get("local")]
        for e in (err, err2):
            if e:
                self.warnings.append("ip: %s" % e)
        self._wg = None
        self._routes = {}

    def _json(self, argv):
        rc, out, err = self.host.run(argv, netns_pid=self.pid)
        if rc:
            return None, (err.strip() or "exit code %d" % rc)
        try:
            return json.loads(out or "[]"), None
        except ValueError:
            pass
        try:       # Ubuntu's iproute2 prints a stray, unquoted "fan-map" for every VXLAN interface
            return json.loads(re.sub(r'(?<=")fan-map[^,"}]*', "", out)), None
        except ValueError:
            return None, "`%s` did not answer in JSON (iproute2 too old?)" % " ".join(argv)

    # ---- interfaces
    def _info(self, l):
        li = l.get("linkinfo") or {}
        return li.get("info_kind"), li.get("info_data") or {}

    def interfaces(self):
        out = []
        for name, l in self.links.items():
            if name in FALLBACK:
                continue
            kind, info = self._info(l)
            rec = {"name": name, "kind": kind or l.get("link_type"), "up": "UP" in (l.get("flags") or []),
                   "carrier": "LOWER_UP" in (l.get("flags") or []), "mtu": l.get("mtu"),
                   "addresses": ["%s/%s" % (a["local"], a["prefixlen"]) for a in self.addrs.get(name, [])],
                   "peers": [str(a["address"]) for a in self.addrs.get(name, []) if a.get("address")],
                   "master": l.get("master"), "parent": l.get("link"), "source": "ip -d link, ip addr"}
            if kind == "vlan":
                rec["vlan"] = {"id": info.get("id"), "parent": l.get("link"), "protocol": info.get("protocol")}
            out.append(rec)
        return out

    def vlans(self):
        return [dict(i["vlan"], name=i["name"], addresses=i["addresses"], source=i["source"])
                for i in self.interfaces() if i.get("vlan")]

    def _wireguard(self):
        """interface -> endpoints. Public keys are dropped; private keys are never asked for."""
        if self._wg is None:
            rc, out, err = self.host.run(["wg", "show", "all", "endpoints"], netns_pid=self.pid)
            self._wg = {"error": err.strip() or "wg exited with code %d" % rc} if rc else {}
            for line in out.splitlines() if not rc else []:
                f = line.split()
                if len(f) == 3:
                    self._wg.setdefault(f[0], []).append(None if f[2] == "(none)" else f[2])
        return self._wg

    def tunnels(self):
        out = []
        for name, l in self.links.items():
            kind, info = self._info(l)
            if kind not in TUNNELS or name in FALLBACK:
                continue
            local, remote, endpoints = self._ends(name)
            none = "not set on the interface"
            t = {"name": name, "kind": kind, "local": local or unknown(none),
                 "remote": remote or unknown("several or no endpoints" if kind == "wireguard" else none),
                 "ttl": info.get("ttl"), "key_set": bool(info.get("ikey") or info.get("okey")), "source": "ip -d link"}
            if info.get("encap_type") not in (None, "none") or isinstance(info.get("encap"), dict):
                enc = info["encap"] if isinstance(info.get("encap"), dict) else {}
                t["encap"] = {"type": info.get("encap_type") or enc.get("type"),
                              "port": info.get("encap_dport") or enc.get("dport")}
            if kind == "vxlan":
                t["vni"], t["port"] = info.get("id"), info.get("port")
            if endpoints:
                t["endpoints"] = endpoints
            t["underlay"] = self._underlay(remote, 1)
            out.append(t)
        return out

    def _ends(self, name):
        """(local, remote, WireGuard endpoints) of a tunnel, as facts or None."""
        kind, info = self._info(self.links[name])

        def end(*keys):
            v = next((info[k] for k in keys if info.get(k) and info[k] not in ("any", "0.0.0.0", "::")), None)
            return fact(v, "ip -d link") if v else None
        local, remote, endpoints = end("local", "local6"), end("remote", "remote6", "group", "group6"), None
        if kind == "wireguard":
            wg = self._wireguard()
            if "error" in wg:
                endpoints = unknown(wg["error"])
            else:
                endpoints = fact(wg.get(name, []), "wg show all endpoints")
                if len(endpoints["value"]) == 1 and endpoints["value"][0]:
                    remote = fact(endpoints["value"][0].rsplit(":", 1)[0].strip("[]"), "wg show all endpoints")
        return local, remote, endpoints

    def _underlay(self, remote, depth):
        if not remote:
            return None
        u = self.path(remote["value"], depth=depth + 1)
        return u if u["type"] != "unknown" else dict(u, reason="no route to the tunnel's far end")

    # ---- routes
    def routes(self):
        out = []
        for argv in (["ip", "-j", "-4", "route", "show", "default"], ["ip", "-j", "-6", "route", "show", "default"],
                     ["ip", "-j", "-4", "route", "show", "proto", "static"], ["ip", "-j", "-6", "route", "show", "proto", "static"],
                     ["ip", "-j", "-4", "route", "show", "proto", "boot"], ["ip", "-j", "-6", "route", "show", "proto", "boot"]):
            data, err = self._json(argv)
            if err:
                if argv[2] != "-6":       # a kernel without IPv6 is not worth a warning
                    self.warnings.append("%s: %s" % (" ".join(argv), err))
                continue
            for r in data:
                rec = {"destination": r.get("dst"), "type": r.get("type", "unicast"), "via": r.get("gateway"),
                       "interface": r.get("dev"), "protocol": r.get("protocol", "boot"), "metric": r.get("metric"),
                       "nexthops": [{"via": n.get("gateway"), "interface": n.get("dev")} for n in r.get("nexthops", [])],
                       "family": 6 if argv[2] == "-6" else 4, "source": "ip route"}
                if rec not in out:
                    out.append(rec)
        return out

    def _members(self, name):
        """" (port eno1, 3 guest ports)" for a bridge or bond."""
        ports = sorted(n for n, l in self.links.items() if l.get("master") == name)
        guests = [p for p in ports if GUEST_PORT.match(p)]
        shown = [p for p in ports if p not in guests]
        parts = (["port%s %s" % ("s" if len(shown) > 1 else "", ", ".join(shown))] if shown else []) \
            + (["%d guest port%s" % (len(guests), "s" if len(guests) > 1 else "")] if guests else [])
        return " (%s)" % ", ".join(parts) if parts else " (no ports)"

    def owner(self, address):
        """Interface that holds a local address."""
        want = _ip(address)
        for name, addrs in self.addrs.items():
            if want is not None and any(_ip(a["local"]) == want for a in addrs):
                return name
        return None

    def lookup(self, address, vrf=None):
        key = (address, vrf)
        if key not in self._routes:
            argv = ["ip", "-j", "route", "get", "fibmatch", address] + (["vrf", vrf] if vrf else [])
            data, err = self._json(argv)
            self._routes[key] = (data[0], None) if data else (None, err or "no route")
        return self._routes[key]

    # ---- how is an address reached?
    def path(self, address, interface=None, vrf=None, depth=0, route_owner=None):
        """{"type", "interface", "via", "route", "text", "underlay"}; type is direct, vlan, tunnel, igp,
        static, bgp or unknown."""
        res = {"type": "unknown", "interface": interface, "via": None, "route": None, "text": "", "underlay": None,
               "source": "ip route get, ip -d link"}
        if depth > MAX_DEPTH:
            return dict(res, reason="too many layers of tunnels")
        if interface is None:
            if _ip(address) is None:
                return dict(res, reason="no address to look up")
            if _ip(address).is_link_local and _ip(address).version == 6:
                return dict(res, reason="link-local address without an interface")
            route, err = self.lookup(address, vrf)
            if route is None:
                return dict(res, reason=err)
            if route.get("type", "unicast") not in ("unicast", None):
                return dict(res, type="unknown", reason="the best route is %s %s" % (route["type"], route.get("dst")))
            hop = route
            if route.get("nexthops"):
                hop = route["nexthops"][0]
            res["interface"], res["via"] = hop.get("dev"), hop.get("gateway")
            proto = route.get("protocol", "boot")
            owner = route_owner(address) if route_owner and proto == "bird" else None
            res["route"] = {"destination": route.get("dst"), "protocol": owner[1] if owner else proto,
                            "learned_by": owner[0] if owner else None}
        name = res["interface"]
        link = self.links.get(name)
        if link is None:
            return dict(res, reason="interface %s not found" % name)
        kind, info = self._info(link)
        proto = (res["route"] or {}).get("protocol")
        if kind == "vlan":
            parent = link.get("link")
            on = self.links.get(parent) or {}
            word = self._info(on)[0]
            carrier, how = "vlan", "VLAN %s on %s (%s)" % (
                info.get("id"), "%s %s%s" % (word, parent, self._members(parent)) if word in ("bridge", "bond") else parent, name)
        elif kind in TUNNELS:
            local, remote, _ = self._ends(name)
            ends = " (%s to %s)" % (local["value"] if local else "any", remote["value"]) if remote else ""
            carrier, how = "tunnel", "%s tunnel %s%s" % (TUNNELS[kind], name, ends)
            res["underlay"] = self._underlay(remote, depth)
            if res["underlay"] and res["underlay"].get("text"):
                how += " over " + res["underlay"]["text"]
        else:
            word = {None: "interface", "veth": "interface", "bridge": "bridge", "bond": "bond", "dummy": "dummy interface"}.get(kind, kind)
            carrier = kind if kind in ("bridge", "bond") else "direct"
            how = "%s %s%s" % (word, name, self._members(name) if carrier != "direct" else "")
        res["link"] = carrier
        if res["route"] is None or proto in ("kernel", "ra", "direct", "device") or not res["via"] and proto in ("boot", "static"):
            res["type"], res["text"] = carrier, how
        elif proto in IGP:
            res["type"] = "igp"
            by = " (%s)" % res["route"]["learned_by"] if res["route"]["learned_by"] else ""
            res["text"] = "a route learned by %s%s, via %s" % (proto.upper(), by, how)
        else:
            res["type"] = {"static": "static", "boot": "static", "dhcp": "static", "bgp": "bgp"}.get(proto, "routed")
            res["text"] = "%s route %s via %s, %s" % ({"boot": "a manual", "static": "a static", "dhcp": "a DHCP"}.get(
                proto, "a " + str(proto)), res["route"]["destination"], res["via"] or "?", how)
        return res


def _ip(text):
    try:
        return ipaddress.ip_address(str(text).split("/")[0].split("%")[0])
    except ValueError:
        return None
