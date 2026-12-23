"""Router against NetBox: matching, different, only on the router, only in NetBox. And the
adoption plan that would bring NetBox in line with the router."""
import copy
import ipaddress

from discovery import PLAN_SCHEMA, PLAN_VERSION
from discovery.classify import bgp_auto, classify, policy
from discovery.redact import MASK
from discovery.facts import is_unknown, val

CATEGORIES = ("matching", "different", "only_on_router", "only_in_netbox")


def norm(addr):
    try:
        return str(ipaddress.ip_address(str(addr).split("/")[0].split("%")[0]))
    except ValueError:
        return None


def netbox_sessions(raw, device):
    """This device's NetBox sessions in plain form. The password is reduced to yes/no here."""
    b = bgp_auto()
    adapted = b._adapt_netbox_routing(raw)
    peers = {p.get("id"): p for p in raw.get("peers") or []}
    scopes = {s.get("id"): s for s in raw.get("scopes") or []}
    out = []
    for s in adapted.get("sessions") or []:
        if (s.get("device") or {}).get("name") != device:
            continue
        cf = s.get("custom_fields") or {}
        scope = scopes.get(b._ref_id((peers.get(s["id"]) or {}).get("scope"))) or {}
        vrf = scope.get("vrf")
        out.append({
            "id": s.get("id"), "name": s.get("name"), "peer_address": norm(b._strip(s.get("remote_address"))),
            "local_address": norm(b._strip(s.get("local_address"))) if b._strip(s.get("local_address")) else None,
            "peer_as": b._int((s.get("remote_as") or {}).get("asn")), "local_as": b._int((s.get("local_as") or {}).get("asn")),
            "status": b._val(s.get("status")) or "active", "multihop": b._int(cf.get("multihop_ttl")),
            "bfd": b._bool(cf.get("bfd")), "auth": bool(s.get("password") or cf.get("bgp_password")),
            "session_class": b._val(cf.get("session_class")), "max_prefix": b._int(cf.get("max_prefix")),
            "vrf": vrf.get("name") if isinstance(vrf, dict) else vrf, "origin": "BGP peer"})
    return out


def device_list_ibgp(raw, device, cfg_over):
    """iBGP sessions the deploy builds from the device list, not from NetBox sessions."""
    model = bgp_auto().build_model(raw, cfg_over or {})
    node = model["nodes"].get(device)
    out = []
    for p in (node or {}).get("ibgp", []):
        for mine, theirs, name in ((node["loopback4"], p["lo4"], p["p4"]), (node["loopback6"], p["lo6"], p["p6"])):
            if mine and theirs:
                out.append({"id": None, "name": name, "peer_address": norm(theirs), "local_address": norm(mine),
                            "peer_as": node["policy"]["own_asn"], "local_as": node["policy"]["own_asn"], "status": "active",
                            "multihop": None, "bfd": node["policy"]["ibgp_bfd"], "auth": False, "session_class": None,
                            "max_prefix": None, "vrf": None, "origin": "device list"})
    return out, node is not None


def _fields(s, n, cfg):
    """(differences, fields that could not be compared)"""
    diff, skipped = [], []

    def check(field, router, netbox, known=True, why=None):
        if not known:
            skipped.append({"field": field, "netbox": netbox, "reason": why or "unknown on the router"})
        elif router != netbox:
            diff.append({"field": field, "router": router, "netbox": netbox})
    check("peer_as", val(s, "peer_as"), n["peer_as"], not is_unknown(s, "peer_as"), s["peer_as"].get("unknown"))
    check("local_as", val(s, "local_as"), n["local_as"] if n["local_as"] is not None else cfg["own_asn"],
          not is_unknown(s, "local_as"), s["local_as"].get("unknown"))
    local, src = val(s, "local_address"), str((s.get("local_address") or {}).get("source"))
    live_only = "show " in src
    if n["local_address"] is None and (local is None or live_only):
        pass            # neither side pins it; the kernel picks one
    else:
        check("local_address", norm(local) if local else None, n["local_address"], not is_unknown(s, "local_address"),
              s["local_address"].get("unknown"))
    check("status", "active" if val(s, "enabled") else "offline", "active" if n["status"] == "active" else "offline",
          not is_unknown(s, "enabled"), s["enabled"].get("unknown"))
    if n["origin"] == "BGP peer":
        hop = val(s, "multihop")
        why = s["multihop"].get("unknown")
        shown = "hop limit not shown" in str(s["multihop"].get("source"))
        check("multihop", hop or None, n["multihop"] or None, why is None and not shown, why or "the hop limit is not shown")
    check("bfd", bool(val(s, "bfd")), n["bfd"], not is_unknown(s, "bfd"), s["bfd"].get("unknown"))
    auth = val(s, "auth")
    check("password_set", bool((auth or {}).get("configured")), n["auth"], auth is not None, s["auth"].get("unknown"))
    if n["max_prefix"] is not None:
        limits = [(c["max_prefix"].get("value") or {}).get("limit") for c in s["channels"].values()]
        limits = [x for x in limits if x is not None]
        check("max_prefix", limits[0] if limits else None, n["max_prefix"], len(set(limits)) < 2, "differs per address family")
    if (val(s, "vrf") or None) != (n["vrf"] or None):
        check("vrf", val(s, "vrf"), n["vrf"], not is_unknown(s, "vrf"), s["vrf"].get("unknown"))
    return diff, skipped


def _score(s, n):
    return (n["peer_as"] == val(s, "peer_as"), n["local_as"] == val(s, "local_as"),
            bool(n["local_address"]) and n["local_address"] == norm(val(s, "local_address") or ""),
            n["status"] == "active", n["origin"] == "BGP peer")


def label(s):
    who = val(s, "peer_address") or val(s, "peer_range") or "?"
    if val(s, "peer_interface"):
        who += "%" + val(s, "peer_interface")
    return who


def compare(router, raw, cfg_over=None):
    cfg = policy(cfg_over)
    device = router["device"]
    in_netbox = netbox_sessions(raw, device)
    ibgp, managed = device_list_ibgp(raw, device, cfg_over)
    # NetBox may record an iBGP session as well; the device list is what the deploy uses.
    built = {n["peer_address"] for n in ibgp}
    left = ibgp + [n for n in in_netbox if n["peer_address"] not in built]
    res = {"device": device, "router_collected_at": router["collected_at"], "complete": router["complete"],
           "device_in_model": managed, "unparsed": len(router["unparsed"])}
    res.update({c: [] for c in CATEGORIES})
    for s in router["sessions"]:
        hits = [n for n in left if n["peer_address"] and n["peer_address"] == norm(val(s, "peer_address") or "")]
        n = max(hits, key=lambda x: _score(s, x)) if hits else None
        cls = classify(s, cfg, (n or {}).get("session_class"))
        row = {"router": s["name"], "instance": s["instance"], "peer": label(s), "peer_as": val(s, "peer_as"),
               "description": val(s, "description"), "state": val(s, "state"), "class": cls,
               "carried_by": s["carried_by"].get("text") or "unknown: " + str(s["carried_by"].get("reason")),
               "defined_in": s["defined_in"].get("value"), "defined_unknown": s["defined_in"].get("unknown")}
        if n is None:
            res["only_on_router"].append(row)
            continue
        left.remove(n)
        diff, skipped = _fields(s, n, cfg)
        row.update(netbox={"id": n["id"], "name": n["name"], "origin": n["origin"]}, differences=diff, not_compared=skipped)
        res["different" if diff else "matching"].append(row)
    for n in left:
        res["only_in_netbox"].append({"netbox": {"id": n["id"], "name": n["name"], "origin": n["origin"]},
                                      "peer": n["peer_address"], "peer_as": n["peer_as"], "status": n["status"]})
    # A session NetBox keeps as planned/offline and the router does not have is as it should be.
    res["inactive_in_netbox"] = [n for n in res["only_in_netbox"] if n["status"] != "active"]
    res["only_in_netbox"] = [n for n in res["only_in_netbox"] if n["status"] == "active"]
    res["in_sync"] = not (res["different"] or res["only_on_router"] or res["only_in_netbox"])
    return res


# ---------------------------------------------------------------- adoption plan


def _notes(s, cls, creating, differs=()):
    notes = []
    if (val(s, "auth") or {}).get("configured") and (creating or "password_set" in differs):
        notes.append("The router uses a password here. Discovery never reads it out: type it into the NetBox session "
                     "yourself. Until you do, the BIRD deploy refuses to touch this session.")
    if val(s, "bfd") and (creating or "bfd" in differs):
        notes.append("BFD is on. NetBox needs a BFD profile on the session; pick one by hand.")
    if creating and cls["kind"] == "unknown":
        notes.append(cls["reason"])
    if creating and cls["deploy_class"] and cls["kind"] != "unknown":
        notes.append("The deploy will treat it as %s (%s)." % (cls["deploy_class"], cls["reason"]))
    return notes


def _wanted(s):
    """The NetBox values for a router session. Only what NetBox can store and the deploy uses."""
    on = bool(val(s, "enabled"))
    w = {"peer": norm(val(s, "peer_address")), "remote_as": val(s, "peer_as"), "local_as": val(s, "local_as"),
         "status": "active" if on else "offline", "enabled": on}
    if val(s, "local_address"):
        w["source"] = norm(val(s, "local_address"))
    if val(s, "multihop"):
        w["ttl"] = val(s, "multihop")
    return w


def session_name(s):
    """Name for a new NetBox session. The deploy names its BIRD protocol after it."""
    desc = (val(s, "description") or "").strip()
    if s["name"] and not norm(s["name"]) and not val(s, "peer_interface"):
        return s["name"][:100]
    return (desc[:100] if MASK not in desc else "") or "AS%s %s" % (val(s, "peer_as"), val(s, "peer_address"))


def make_plan(router, cmp_, raw, cfg_over=None, now=None):
    cfg = policy(cfg_over)
    sessions = {(s["instance"], s["name"]): s for s in router["sessions"]}
    entries, not_proposed = [], []

    def skip(row, why):
        not_proposed.append({"session": row.get("router") or row["netbox"]["name"], "peer": row["peer"], "reason": why})
    for row in cmp_["only_on_router"]:
        s = sessions[(row["instance"], row["router"])]
        addr = val(s, "peer_address")
        if row["class"]["kind"] == "ibgp":
            skip(row, "iBGP is built from the device list in NetBox (roles, hub, loopbacks), not from sessions.")
        elif val(s, "peer_as") == cfg["own_asn"]:
            skip(row, row["class"]["reason"])
        elif addr is None:
            skip(row, s["peer_address"].get("unknown") or "no peer address")
        elif ipaddress.ip_address(addr).is_link_local and ":" in addr:
            skip(row, "The deploy cannot render an IPv6 link-local neighbor.")
        elif val(s, "vrf"):
            skip(row, "The deploy does not support VRFs.")
        elif val(s, "peer_as") is None or val(s, "local_as") is None:
            skip(row, "An AS number is unknown.")
        elif is_unknown(s, "enabled"):
            skip(row, "It is not known whether the session is enabled.")
        else:
            want = dict(_wanted(s), name=session_name(s))
            if val(s, "description") and MASK not in val(s, "description"):
                want["description"] = val(s, "description")[:200]
            entries.append({"id": "create %s %s" % (s["instance"], addr), "approved": False, "action": "create",
                            "session": s["name"], "summary": "Add %s (AS%s, %s) to NetBox" % (
                                addr, val(s, "peer_as"), row["class"]["kind"]),
                            "set": want, "notes": _notes(s, row["class"], True)})
    settable = {"peer_as": "remote_as", "local_as": "local_as", "local_address": "source", "status": "status",
                "multihop": "ttl"}
    for row in cmp_["different"]:
        s = sessions[(row["instance"], row["router"])]
        if row["netbox"]["origin"] != "BGP peer":
            skip(row, "iBGP is built from the device list in NetBox. Differs: "
                 + ", ".join(d["field"] for d in row["differences"]))
            continue
        want, before = {}, {}
        for d in row["differences"]:
            if d["field"] in settable and not (d["router"] is None and d["field"] != "multihop"):
                want[settable[d["field"]]], before[settable[d["field"]]] = d["router"], d["netbox"]
        if "status" in want:
            want["enabled"] = want["status"] == "active"
        rest = [d["field"] for d in row["differences"] if settable.get(d["field"]) not in want]
        if not want:
            skip(row, "Only differs in fields to fix by hand in NetBox: " + ", ".join(rest))
            continue
        notes = _notes(s, row["class"], False, [d["field"] for d in row["differences"]])
        if rest:
            notes.append("Also differs, fix by hand in NetBox: " + ", ".join(rest))
        entries.append({"id": "update %s %s" % (row["netbox"]["id"], row["peer"]), "approved": False, "action": "update",
                        "session": s["name"], "netbox_id": row["netbox"]["id"],
                        "summary": "Change %s of NetBox session %s to what the router has" % (
                            ", ".join(sorted(k for k in want if k != "enabled")), row["netbox"]["name"]),
                        "from": before, "set": want, "notes": notes})
    for row in cmp_["only_in_netbox"]:
        skip(row, "In NetBox but not on the router. Deploying creates it; if it is gone for good, set it to offline in NetBox.")
    return {"schema": PLAN_SCHEMA, "schema_version": PLAN_VERSION, "device": router["device"],
            "router_collected_at": router["collected_at"],
            "how_to": "Set \"approved\": true on the entries you want, leave the rest, then run playbooks/adopt.yml.",
            "entries": copy.deepcopy(entries), "not_proposed": not_proposed}
