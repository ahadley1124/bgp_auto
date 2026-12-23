"""The readable report."""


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


def report(router, cmp_=None, plan=None):
    det = router["detection"]
    out = ["Router %s, looked at %s" % (router["device"], router["collected_at"]), det["message"]]
    out += ["Note: " + n for n in det.get("notes", [])]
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
