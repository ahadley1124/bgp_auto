"""Collect one FRR router: `vtysh -c "show ... json"` for the live state, the running config for how
each session is set up, and the files in /etc/frr for where it is written down."""
import ipaddress
import json
import re

from discovery.detect import _vtysh_where
from discovery.facts import fact, first, unknown
from discovery.frrconf import FrrConfig, new_peer

MAX_PREFIX_LOOKUPS = 300
RUN, CONF = "vtysh: show bgp vrf all neighbors json", "running-config"
AF_JSON = {"ipv4Unicast": "ipv4-unicast", "ipv6Unicast": "ipv6-unicast", "ipv4Multicast": "ipv4-multicast",
           "ipv6Multicast": "ipv6-multicast", "ipv4LabeledUnicast": "ipv4-labeled", "ipv6LabeledUnicast": "ipv6-labeled",
           "ipv4Vpn": "vpnv4-unicast", "ipv6Vpn": "vpnv6-unicast", "l2VpnEvpn": "l2vpn-evpn",
           "ipv4Flowspec": "ipv4-flowspec", "ipv6Flowspec": "ipv6-flowspec"}


def _is_ip(text):
    try:
        ipaddress.ip_address(text or "")
        return True
    except ValueError:
        return False


class FrrCollector:
    def __init__(self, host, inst, secrets):
        self.host, self.inst, self.secrets = host, inst, secrets
        self.warnings, self.unparsed, self.files = [], [], []
        self.disk = []
        self.conf = None
        self.live, self.live_error = None, None

    def vtysh(self, cmd):
        rc, out, err = self.host.run(["vtysh"] + _vtysh_where(self.inst) + ["-c", cmd])
        if rc and not out.strip():
            return None, err.strip() or "vtysh exited with code %d" % rc
        return out, None

    def json(self, cmd):
        """Parsed output, or None and the reason. "bgpd is not running" and the like are plain text."""
        out, err = self.vtysh(cmd)
        if err:
            return None, err
        start = min([i for i in (out.find("{"), out.find("[")) if i >= 0] or [-1])
        if start < 0:
            return None, " ".join(out.split())[:200] or "no output"
        try:
            return json.JSONDecoder().raw_decode(out[start:])[0], None
        except ValueError:
            return None, "the answer to '%s' is not valid JSON" % cmd

    # ---- reading
    def read_config(self):
        out, err = self.vtysh("show running-config")
        self.conf = FrrConfig(self.secrets, CONF)
        if err:
            self.warnings.append("show running-config: %s" % err)
            self.conf_ok = False
        else:
            self.conf.load(out)
            self.conf_ok = True
        paths = list(self.inst.get("config_files") or [])
        folder = self.inst["config"]
        for name in ["frr.conf"] + [d + ".conf" for d in ("bgpd", "zebra", "staticd", "ospfd", "ospf6d", "bfdd")]:
            if self.host.exists(folder + "/" + name) and folder + "/" + name not in paths:
                paths.append(folder + "/" + name)
        for path in paths:
            try:
                text = self.host.read(path)
            except OSError as e:
                self.unparsed.append({"file": path, "line": 0, "in": "file", "text": "could not be read: %s" % e.strerror})
                continue
            c = FrrConfig(self.secrets, path).load(text)
            self.disk.append(c)
            self.files.append({"path": path, "lines": c.line_count, "checksum": c.checksum})
        # A line that is in the running config and in a file is reported once, with the file's line number.
        on_disk = [u for c in self.disk for u in c.unparsed]
        self.unparsed += on_disk + [u for u in self.conf.unparsed if u["text"] not in [d["text"] for d in on_disk]]
        return self.conf

    def read_live(self):
        data, err = self.json("show bgp vrf all neighbors json")
        self.live_error = err
        if data is None:
            return None
        self.live = {}
        for vrf, peers in data.items():
            if isinstance(peers, dict):
                self.live[vrf] = {n: p for n, p in peers.items() if isinstance(p, dict)}
        return self.live

    def _where(self, vrf, name):
        """File and lines that define a neighbor. Hand-written files win over the running config."""
        for c in self.disk:
            r = c.bgp.get(vrf)
            for kind in ("peers", "groups"):
                if r and name in r[kind]:
                    lines = r[kind][name]["lines"]
                    return {"file": c.path, "line": lines[0], "end_line": lines[-1], "lines": lines}
        return None

    # ---- sessions
    def sessions(self):
        out, seen = [], set()
        for vrf, peers in (self.live or {}).items():
            for name, run in peers.items():
                seen.add((vrf, name))
                out.append(self._session(vrf, name, run))
        for vrf, r in self.conf.bgp.items():
            for name in r["peers"]:
                if (vrf, name) not in seen:
                    out.append(self._session(vrf, name, None))
            for l in r["listen"]:
                out.append(self._session(vrf, l["range"], None, listen=l))
        running = {(v, n) for v, r in self.conf.bgp.items() for n in r["peers"]} | seen
        for c in self.disk:
            for vrf, r in c.bgp.items():
                for name, p in r["peers"].items():
                    if (vrf, name) not in running:
                        self.warnings.append("neighbor %s is in %s:%d but not in the running configuration (not loaded?)"
                                             % (name, c.path, p["lines"][0]))
        return out

    def _session(self, vrf, name, run, listen=None):
        router = self.conf.bgp.get(vrf) or {"as": None, "peers": {}, "groups": {}, "ipv4_default": True}
        peer = router["peers"].get(name)
        if listen:
            peer = new_peer()
            peer["opts"]["group"] = (listen["group"], CONF)
        have = peer is not None
        peer = peer or new_peer()
        run_ = run or {}
        gname = peer["opts"].get("group", (None,))[0] or run_.get("peerGroup")
        group = router["groups"].get(gname) or new_peer()

        def cfg(key):
            return peer["opts"].get(key) or group["opts"].get(key) or (None, None)

        def option(key, default):
            v, src = cfg(key)
            if v is not None:
                return fact(v, src)
            return fact(default, "FRR default") if have else unknown("not in the running configuration")
        s = {"name": name, "instance": self.inst["id"]}
        addr = name if _is_ip(name) else run_.get("bgpNeighborAddr")
        addr = addr if _is_ip(addr) else None
        unnumbered = not _is_ip(name) and not listen
        s["peer_address"] = fact(addr, RUN if run else CONF) if addr else unknown(
            "accepts any address in a range" if listen else "unnumbered session: the address is learned from the interface")
        s["peer_range"] = fact(listen["range"] if listen else None, CONF)
        s["peer_interface"] = fact(name, RUN if run else CONF) if unnumbered else fact(
            cfg("interface")[0], cfg("interface")[1] or CONF)
        las = run_.get("localAs") or cfg("local_as")[0] or router["as"]
        s["local_as"] = fact(las, RUN if run_.get("localAs") else CONF) if las else unknown("not in the output or config")
        ras, src = run_.get("remoteAs") or None, RUN
        if not ras and isinstance(cfg("peer_as")[0], int):
            ras, src = cfg("peer_as")
        if not ras and (run_.get("nbrInternalLink") or cfg("peer_as")[0] == "internal"):
            ras, src = las, (cfg("peer_as")[1] or RUN) + " (internal)"
        s["peer_as"] = fact(ras, src) if ras else unknown(
            "'remote-as %s': only known once the session is up" % (cfg("peer_as")[0] or "?"))
        source, ssrc = cfg("source")
        live_local = run_.get("hostLocal") if _is_ip(run_.get("hostLocal")) else None
        if source and _is_ip(source):
            s["local_address"] = fact(source, ssrc)
        elif live_local:
            s["local_address"] = fact(live_local, RUN)
        elif source:
            s["local_address"] = unknown("set to interface %s; the address shows once the session is up" % source)
        else:
            s["local_address"] = unknown("not set in the config, and the session is not up")
        s["local_interface"] = fact(source if source and not _is_ip(source) else None, ssrc or CONF)
        if run:
            s["state"] = fact(str(run.get("bgpState", "unknown")).lower(), RUN)
            up = run.get("bgpTimerUpEstablishedEpoch")
            s["since"] = fact(up, RUN + " (epoch seconds)")
            s["enabled"] = fact(not run.get("adminShutDown", False), RUN)
            bad = run.get("lastResetDueTo") if s["state"]["value"] != "established" else None
            s["last_error"] = fact(bad, RUN)
        else:
            why = self.live_error or ("sessions from a range show up as separate neighbors" if listen
                                      else "configured but not shown by bgpd")
            s["state"], s["since"], s["last_error"] = unknown(why), unknown(why), unknown(why)
            s["enabled"] = option("enabled", True)
        s["description"] = first((run_.get("nbrDesc"), RUN), cfg("description")) or fact(None, RUN if run else CONF)
        s["multihop"] = option("multihop", None)
        s["bfd"] = option("bfd", False)
        if s["bfd"].get("value") is not True and "peerBfdInfo" in run_:
            s["bfd"] = fact(True, RUN)
        a, src = cfg("auth")
        if a is None and "authenticationEnabled" in run_:
            a, src = "md5", RUN
        s["auth"] = fact({"configured": bool(a), "type": a or None}, src or ("FRR default" if have else RUN)) \
            if have or run else unknown("not in the running configuration")
        s["passive"], s["role"] = option("passive", False), option("role", None)
        s["ttl_security"] = option("ttl_security", None)
        s["vrf"] = fact(None if vrf == "default" else vrf, RUN if run else CONF)
        s["dynamic"] = fact(bool(listen), CONF)
        s["peer_group"] = fact(gname, (peer["opts"].get("group") or (None, RUN))[1])

        live_afs = {AF_JSON.get(k, k): v for k, v in (run_.get("addressFamilyInfo") or {}).items()}
        conf_afs = {}
        for f in set(group["afs"]) | set(peer["afs"]) | {"ipv4-unicast"}:
            own, shared = peer["afs"].get(f, {}), group["afs"].get(f, {})
            merged = dict(shared, **{k: v for k, v in own.items() if k != "other"})
            merged["other"] = shared.get("other", []) + own.get("other", [])
            active = merged.get("activate", (f == "ipv4-unicast" and router.get("ipv4_default", True) and not unnumbered,))[0]
            if active:
                conf_afs[f] = merged
        fams = sorted(live_afs) if live_afs else sorted(conf_afs)
        s["families"] = fact(fams, RUN if live_afs else CONF)
        s["channels"] = {f: self._channel(live_afs.get(f), conf_afs.get(f) or peer["afs"].get(f) or {},
                                          s["state"].get("value") == "established", have) for f in fams}

        def any_af(key):
            hits = [c[key] for c in conf_afs.values() if key in c]
            return fact(*hits[0]) if hits else (fact(False, "FRR default") if have else unknown("not in the running configuration"))
        s["rr_client"], s["rs_client"] = any_af("route-reflector-client"), any_af("route-server-client")
        where = self._where(vrf, name)
        gwhere = self._where(vrf, gname) if gname else None
        if listen:
            lines = [(c.path, l["line"]) for c in self.disk for l in c.bgp.get(vrf, {}).get("listen", [])
                     if l["range"] == listen["range"]]
            where = {"file": lines[0][0], "line": lines[0][1], "end_line": lines[0][1], "lines": [lines[0][1]]} if lines else None
        if where:
            where["templates"] = [dict(name=gname, file=gwhere["file"], line=gwhere["line"])] if gwhere else []
            s["defined_in"] = fact(where, "config files")
        else:
            s["defined_in"] = unknown("in the running configuration but in no configuration file: a restart would lose it"
                                      if have or run else "not found")
            if (have or run) and self.disk:
                self.warnings.append("%s is running but not saved in any configuration file" % name)
        s["other_options"] = group["other"] + peer["other"]
        return s

    def _channel(self, run, conf, up, have):
        c = {"state": fact("up" if up else "down", RUN) if run is not None else unknown("not running")}
        run = run or {}
        if up:
            r = {"imported": run.get("acceptedPrefixCounter", 0)}
            if "sentPrefixCounter" in run:
                r["exported"] = run["sentPrefixCounter"]
            c["routes"] = fact(r, RUN)
        else:
            c["routes"] = unknown("the session is not up")
        for key, way, ebgp, live in (("import_policy", "in", "inboundEbgpRequiresPolicy",
                                      (("incomingUpdatePrefixFilterList", "prefix-list"), ("routeMapForIncomingAdvertisements", "route-map"),
                                       ("incomingUpdateAsPathFilterList", "filter-list"), ("incomingUpdateNetworkFilterList", "distribute-list"))),
                                     ("export_policy", "out", "outboundEbgpRequiresPolicy",
                                      (("outgoingUpdatePrefixFilterList", "prefix-list"), ("routeMapForOutgoingAdvertisements", "route-map"),
                                       ("outgoingUpdateAsPathFilterList", "filter-list"), ("outgoingUpdateNetworkFilterList", "distribute-list")))):
            rules = conf.get(way) or [({"kind": kind, "name": str(run[k])}, RUN) for k, kind in live if k in run]
            if rules:
                parts = []
                for rule, _ in rules:
                    p = self.conf.policies.get(({"filter-list": "as-path"}.get(rule["kind"], rule["kind"]), rule["name"]))
                    parts.append(dict(rule, defined=bool(p)))
                c[key] = fact({"kind": "filters", "filters": parts}, rules[0][1])
            elif ebgp in run:
                c[key] = fact({"kind": "none", "why": "eBGP without a policy: FRR drops everything (RFC 8212)"}, RUN)
            else:
                c[key] = fact({"kind": "all"}, RUN if run else "FRR default") if have or run else unknown("no config")
        if conf.get("max_prefix"):
            c["max_prefix"] = fact(*conf["max_prefix"])
        elif run.get("prefixAllowedMax"):
            c["max_prefix"] = fact({"limit": run["prefixAllowedMax"], "action": None}, RUN)
        else:
            c["max_prefix"] = fact(None, "FRR default") if have or run else unknown("no config")
        c["next_hop_self"] = fact(*conf["next-hop-self"]) if "next-hop-self" in conf else fact(
            bool(run.get("routerAlwaysNextHop")), RUN if run else "FRR default")
        c["other_options"] = conf.get("other", [])
        return c

    # ---- everything else
    def _file_line(self, table, key, record):
        for c in self.disk:
            hit = getattr(c, table).get(key)
            if hit:
                return hit["file"], hit["line"]
        return record["file"], record["line"]

    def filters(self, sessions):
        used = {}
        for s in sessions:
            for fam, c in s["channels"].items():
                for way in ("import", "export"):
                    for f in (c[way + "_policy"].get("value") or {}).get("filters", []):
                        kind = {"filter-list": "as-path"}.get(f["kind"], f["kind"])
                        used.setdefault((kind, f["name"]), []).append("%s %s %s" % (s["name"], fam, way))
        out = []
        for key, p in self.conf.policies.items():
            file, line = self._file_line("policies", key, p)
            out.append({"instance": self.inst["id"], "kind": p["kind"], "name": p["name"], "file": file, "line": line,
                        "text": p["text"], "used_by": used.pop(key, [])})
        for (kind, name), who in used.items():
            self.warnings.append("%s %s is used by %s but does not exist" % (kind, name, ", ".join(who)))
        return out

    def protocols(self):
        out = []
        for o in self.conf.ospf:
            out.append({"instance": self.inst["id"], "name": "ospf" if o["version"] == "v2" else "ospf6", "type": "ospf",
                        "template": False, "file": o["file"], "line": o["line"], "state": unknown("see ospf"),
                        "options": o["options"]})
        for vrf, r in self.conf.bgp.items():
            out.append({"instance": self.inst["id"], "name": "bgp " + vrf, "type": "bgp-options", "template": False,
                        "file": CONF, "line": r["line"], "state": unknown("options only"),
                        "options": [x["text"] for x in r["other"]]})
        for name, i in self.conf.interfaces.items():
            out.append({"instance": self.inst["id"], "name": name, "type": "interface", "template": False,
                        "file": i["file"], "line": i["line"], "state": unknown("options only"), "options": i["options"]})
        if self.conf.other:
            out.append({"instance": self.inst["id"], "name": "other", "type": "settings", "template": False, "file": CONF,
                        "line": self.conf.other[0]["line"], "state": unknown("options only"),
                        "options": [x["text"] for x in self.conf.other]})
        return out

    def ospf(self):
        out = []
        for o in self.conf.ospf:
            rec = {"instance": self.inst["id"], "name": ("ospf" if o["version"] == "v2" else "ospf6")
                   + ("" if o["vrf"] == "default" else " vrf " + o["vrf"]), "version": fact(o["version"], CONF),
                   "neighbors": [], "interfaces": [], "stub_networks": [], "defined_in": {"file": o["file"], "line": o["line"]}}
            if o["version"] == "v3":
                data, err = self.json("show ipv6 ospf6 vrf all neighbor json")
                rec["source"] = "vtysh: show ipv6 ospf6 vrf all neighbor json"
                for n in _find(data, "neighbors") or []:
                    if isinstance(n, dict):
                        rec["neighbors"].append({"router_id": n.get("neighborId"), "state": str(n.get("state", "")).lower(),
                                                 "interface": n.get("interfaceName"), "address": None})
                if err:
                    self.warnings.append("OSPFv3: %s" % err)
                rec["state"] = unknown(err) if err else fact("running", rec["source"])
                out.append(rec)
                continue
            rec["source"] = "vtysh: show ip ospf vrf all ... json"
            data, err = self.json("show ip ospf vrf all neighbor json")
            for rid, entries in ((data or {}).get(o["vrf"], {}).get("neighbors") or {}).items():
                for n in entries if isinstance(entries, list) else []:
                    rec["neighbors"].append({
                        "router_id": rid, "state": str(n.get("nbrState") or n.get("state") or "").split("/")[0].lower(),
                        "interface": str(n.get("ifaceName", "")).split(":")[0], "address": n.get("ifaceAddress") or n.get("address")})
            ifs, err2 = self.json("show ip ospf vrf all interface json")
            for name, i in ((ifs or {}).get(o["vrf"], {}).get("interfaces") or {}).items():
                opts = (self.conf.interfaces.get(name) or {"options": []})["options"]
                rec["interfaces"].append({
                    "interface": name, "network": "%s/%s" % (i["ipAddress"], i.get("ipAddressPrefixlen")) if i.get("ipAddress") else None,
                    "area": i.get("area"), "cost": i.get("cost"), "state": str(i.get("state", "")).lower(),
                    "type": str(i.get("networkType", "")).lower(), "hello": (i.get("timerMsecs") or 0) // 1000,
                    "dead": i.get("timerDeadSecs"),
                    "auth_configured": any(re.match(r"^ip ospf (authentication|message-digest-key)", x) for x in opts)})
            for e in (err, err2):
                if e:
                    self.warnings.append("OSPF: %s" % e)
            rec["state"] = unknown(err) if err else fact("running", rec["source"])
            out.append(rec)
        return out

    def bfd(self):
        data, err = self.json("show bfd peers json")
        if data is None:
            if "bfdd" in self.inst.get("daemons", []):
                self.warnings.append("BFD: %s" % err)
            return []
        return [{"instance": self.inst["id"], "peer": p.get("peer"), "interface": p.get("interface"),
                 "state": p.get("status"), "source": "vtysh: show bfd peers json"} for p in data if isinstance(p, dict)]

    def originated(self, sessions):
        out, lookups = [], 0
        names = {s["name"] for s in sessions}
        for vrf, r in self.conf.bgp.items():
            for n in r["networks"]:
                rec = {"instance": self.inst["id"], "prefix": n["prefix"], "how": n["how"], "protocol": "bgp",
                       "destination": n["options"], "file": CONF, "line": n["line"]}
                for c in self.disk:
                    for m in c.bgp.get(vrf, {}).get("networks", []):
                        if (m["prefix"], m["how"]) == (n["prefix"], n["how"]):
                            rec["file"], rec["line"] = c.path, m["line"]
                if n["prefix"] is None:
                    rec["announced_to"] = unknown("depends on what is redistributed")
                elif lookups >= MAX_PREFIX_LOOKUPS:
                    rec["announced_to"] = unknown("too many prefixes to look each one up")
                else:
                    lookups += 1
                    afi = "ipv6" if ":" in n["prefix"] else "ipv4"
                    scope = "" if vrf == "default" else "vrf %s " % vrf
                    data, err = self.json("show bgp %s%s unicast %s json" % (scope, afi, n["prefix"]))
                    if err:
                        rec["announced_to"] = unknown(err)
                    else:
                        to = data.get("advertisedTo") or {}
                        rec["announced_to"] = fact([k for k in to if k in names] + sorted(set(to) - names),
                                                   "vtysh: show bgp %s unicast PREFIX json" % afi)
                out.append(rec)
        for s in self.conf.statics:
            file, line = s["file"], s["line"]
            for c in self.disk:
                for t in c.statics:
                    if (t["prefix"], t["destination"], t["vrf"]) == (s["prefix"], s["destination"], s["vrf"]):
                        file, line = c.path, t["line"]
            out.append({"instance": self.inst["id"], "prefix": s["prefix"], "how": "static", "protocol": "static",
                        "destination": s["destination"], "file": file, "line": line,
                        "announced_to": unknown("a static route is only announced through network or redistribute")})
        return out

    def route_owner(self, address):
        return None        # FRR puts the protocol name on the kernel route itself


def _find(data, key):
    """First value of `key` anywhere in nested JSON (the VRF level differs between FRR versions)."""
    if isinstance(data, dict):
        if key in data:
            return data[key]
        for v in data.values():
            hit = _find(v, key)
            if hit is not None:
                return hit
    return None
