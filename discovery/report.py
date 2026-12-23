"""The readable report."""
from discovery.compare import label
from discovery.facts import val


def _show(v):
    if v is None:
        return "not set"
    return {True: "yes", False: "no"}.get(v, str(v)) if isinstance(v, bool) else str(v)


def _row(r):
    out = ["  %s  AS%s%s" % (r["peer"], r["peer_as"] or "?", "" if r["peer"].startswith(r["router"]) else "  " + r["router"])
           + ("  \"%s\"" % r["description"] if r["description"] else "")]
    out.append("      state %s; %s: %s" % (r["state"] or "unknown", r["class"]["kind"], r["class"]["reason"]))
    out.append("      carried by %s" % r["carried_by"])
    d = r["defined_in"]
    if d:
        line = "      defined in %s:%s" % (d["file"], d["line"])
        for t in d.get("templates") or []:
            line += ", with %s from %s:%s" % (t["name"], t["file"], t["line"])
        out.append(line)
    else:
        out.append("      defined in: unknown (%s)" % r["defined_unknown"])
    return out


def _details(s):
    """One line: families with counts, password, multihop, BFD."""
    parts = []
    for fam, c in s["channels"].items():
        n = val(c, "routes")
        parts.append(fam + (" in %s out %s" % (n.get("imported", "?"), n.get("exported", "?")) if n else ""))
    auth = val(s, "auth")
    parts.append("password " + ("unknown" if auth is None else "set" if auth["configured"] else "not set"))
    if val(s, "multihop"):
        parts.append("multihop %s" % val(s, "multihop"))
    if val(s, "bfd"):
        parts.append("BFD on")
    return "; ".join(parts)


def report(router, cmp_=None, plan=None, classes=None):
    """classes: {(instance, name): class} for a report without NetBox."""
    det = router["detection"]
    out = ["Router %s, looked at %s" % (router["device"], router["collected_at"]), det["message"]]
    out += ["Note: " + n for n in det.get("notes", [])]
    info = router.get("host") or {}
    if info.get("proxmox"):
        out.append("This is a Proxmox VE node%s." % (" (%s)" % info["proxmox_version"] if info["proxmox_version"] else ""))
        if info["sdn"]["writes_frr_conf"]:
            out += ["", "!! PROXMOX SDN WRITES frr.conf ON THIS NODE (%s)" % "; ".join(info["sdn"]["because"]),
                    "!! Anything deployed to frr.conf is overwritten the next time SDN is applied.", ""]
        else:
            out.append("Proxmox SDN does not manage FRR here.")
    if det["status"] != "ok":
        return "\n".join(out) + "\n"
    if cmp_:
        out += ["", "%d matching, %d different, %d only on the router, %d only in NetBox" % (
            len(cmp_["matching"]), len(cmp_["different"]), len(cmp_["only_on_router"]), len(cmp_["only_in_netbox"]))]
        if not cmp_["device_in_model"]:
            out.append("NetBox has no active transit-router/ix-router/monitoring device called %s, so the deploy does not "
                       "manage this router yet." % router["device"])
        for key, title in (("different", "DIFFERENT"), ("only_on_router", "ONLY ON THE ROUTER"), ("matching", "MATCHING")):
            if cmp_[key]:
                out += ["", title]
            for r in cmp_[key]:
                out += _row(r)
                for d in r.get("differences", []):
                    out.append("      * %s: router %s, NetBox %s" % (d["field"], _show(d["router"]), _show(d["netbox"])))
                for d in r.get("not_compared", []):
                    out.append("      ? %s not compared: %s" % (d["field"], d["reason"]))
        if cmp_["only_in_netbox"]:
            out += ["", "ONLY IN NETBOX"]
            out += ["  %s  AS%s  %s (from the %s)" % (n["peer"], n["peer_as"], n["netbox"]["name"], n["netbox"]["origin"])
                    for n in cmp_["only_in_netbox"]]
        if cmp_["inactive_in_netbox"]:
            out += ["", "Not active in NetBox and not on the router: "
                    + ", ".join("%s (%s)" % (n["peer"], n["status"]) for n in cmp_["inactive_in_netbox"])]
    if not cmp_:
        out += ["", "%d BGP SESSIONS (not compared with NetBox)" % len(router["sessions"])]
        for s in router["sessions"]:
            cls = (classes or {}).get((s["instance"], s["name"])) or {"kind": "unknown", "reason": "not classified"}
            out += _row({"peer": label(s), "peer_as": val(s, "peer_as"), "router": s["name"], "description": val(s, "description"),
                         "state": val(s, "state"), "class": cls,
                         "carried_by": s["carried_by"].get("text") or "unknown: " + str(s["carried_by"].get("reason")),
                         "defined_in": s["defined_in"].get("value"), "defined_unknown": s["defined_in"].get("unknown")})
            out.append("      " + _details(s))
            if len(router["instances"]) > 1:
                out.append("      on %s" % s["instance"])
    if router["interfaces"]:
        out += ["", "INTERFACES"]
        for i in router["interfaces"]:
            where = i.get("configured_in")
            out.append("  %s  %s%s  %s%s%s" % (
                i["name"], i["kind"], " %s on %s" % (i["vlan"]["id"], i["vlan"]["parent"]) if i.get("vlan") else "",
                "up" if i["up"] else "down", "  " + " ".join(i["addresses"]) if i["addresses"] else "",
                "  (%s:%s)" % (where["file"], where["line"]) if where else ""))
    if router["tunnels"]:
        out += ["", "TUNNELS"]
        for t in router["tunnels"]:
            u = t.get("underlay") or {}
            out.append("  %s  %s  %s to %s  over %s" % (t["name"], t["kind"], t["local"].get("value") or "?",
                                                       t["remote"].get("value") or "?", u.get("text") or "unknown"))
    if router["originated"]:
        out += ["", "PREFIXES DEFINED HERE"]
        for o in router["originated"]:
            a = o["announced_to"]
            who = ", ".join(a["value"]) or "nobody" if a.get("value") is not None else "unknown (%s)" % a.get("unknown")
            out.append("  %s  %s %s  %s:%s  announced to: %s" % (o["prefix"] or "-", o["how"], o["destination"], o["file"],
                                                               o["line"], who))
    if router["unparsed"]:
        out += ["", "CONFIG NOT UNDERSTOOD (check these by hand; they may matter)"]
        out += ["  %s:%s  in %s: %s" % (u["file"], u["line"], u["in"], u["text"]) for u in router["unparsed"]]
    if router["warnings"]:
        out += ["", "WARNINGS"] + ["  " + w for w in router["warnings"]]
    if plan:
        out += ["", "PLAN: %d proposed NetBox change(s), none approved" % len(plan["entries"])]
        for e in plan["entries"]:
            out.append("  [ ] %s" % e["summary"])
            out += ["        " + n for n in e["notes"]]
        out += ["  not proposed: %s (%s): %s" % (n["peer"], n["session"], n["reason"]) for n in plan["not_proposed"]]
    return "\n".join(out) + "\n"
