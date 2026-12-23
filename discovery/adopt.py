"""Write approved plan entries to NetBox. Dry run unless told otherwise; never touches the router.

Before anything is written, the router's fresh discovery and NetBox's current data are compared
again and the plan is rebuilt from them. An approved entry must come out exactly as it was
approved, or already be done; otherwise nothing at all is written.
"""
import datetime
import json

from discovery import PLAN_SCHEMA, PLAN_VERSION
from discovery.classify import bgp_auto
from discovery.compare import compare, make_plan, netbox_sessions, norm

PEERS = "/api/plugins/routing/bgp/peer/"
SCOPES = "/api/plugins/routing/bgp/scope/"
ADDRESSES = "/api/ipam/ip-addresses/"
ASNS = "/api/ipam/asns/"
RIRS = "/api/ipam/rirs/"


class Stop(Exception):
    """Nothing was written."""


def check_plan(plan):
    if plan.get("schema") != PLAN_SCHEMA or plan.get("schema_version") != PLAN_VERSION:
        raise Stop("this is not a version %d adoption plan" % PLAN_VERSION)
    ids = [e.get("id") for e in plan.get("entries", [])]
    if len(ids) != len(set(ids)):
        raise Stop("the plan has two entries with the same id")
    for e in plan["entries"]:
        if not isinstance(e.get("approved"), bool):
            raise Stop("entry %r: \"approved\" must be true or false, not %r" % (e.get("id"), e.get("approved")))
    return [e for e in plan["entries"] if e["approved"]]


def _current(raw, device, entry):
    """The NetBox session an entry is about, in the terms entries use, or None."""
    for n in netbox_sessions(raw, device):
        if (n["id"] == entry["netbox_id"]) if entry["action"] == "update" else (n["peer_address"] == entry["set"]["peer"]):
            return n
    return None


def _as_set(n):
    return {"peer": n["peer_address"], "remote_as": n["peer_as"], "local_as": n["local_as"], "source": n["local_address"],
            "status": n["status"], "ttl": n["multihop"], "enabled": n["status"] == "active", "name": n["name"]}


def precheck(plan, router, raw, cfg_over=None):
    """[(entry, "write" | "done")] for the approved entries, or Stop."""
    approved = check_plan(plan)
    if router["device"] != plan["device"]:
        raise Stop("the plan is for %s but the router data is for %s" % (plan["device"], router["device"]))
    if router["detection"]["status"] != "ok":
        raise Stop("the router could not be read again: " + router["detection"]["message"])
    fresh = {e["id"]: e for e in make_plan(router, compare(router, raw, cfg_over), raw, cfg_over)["entries"]}
    out, problems = [], []
    for e in approved:
        now = _current(raw, plan["device"], e)
        if now and all(_as_set(now).get(k) == v for k, v in e["set"].items() if k not in ("name", "description")):
            out.append((e, "done"))
            continue
        f = fresh.get(e["id"])
        if f is None:
            problems.append("%s: the router or NetBox changed since the plan was made; this change no longer applies" % e["id"])
        elif any(f.get(k) != e.get(k) for k in ("action", "session", "netbox_id", "from", "set")):
            keys = sorted(set(f["set"]) | set(e["set"]))
            what = [k for k in keys if f["set"].get(k) != e["set"].get(k)] or ["current NetBox values"]
            problems.append("%s: changed since the plan was made (%s)" % (e["id"], ", ".join(what)))
        else:
            out.append((e, "write"))
    if problems:
        raise Stop("nothing was written. Run playbooks/discover.yml again for a new plan.\n  " + "\n  ".join(problems))
    return out


class Writer:
    """Turns entries into NetBox calls. In a dry run it only says what it would do."""

    def __init__(self, nb, raw, device, log, write=False, rir=None):
        self.nb, self.raw, self.device, self.log, self.write, self.rir = nb, raw, device, log, write, rir
        self.made = {}

    def _call(self, method, path, body, what):
        self.log({"action": method, "path": path, "body": body, "what": what,
                  "result": "sending" if self.write else "dry run, not sent"})
        if not self.write:
            return {"id": None}
        res = self.nb.call(path, method, body)
        self.log({"action": method, "path": path, "what": what, "result": "ok", "id": (res or {}).get("id")})
        return res

    # ---- objects a session points at
    def find_asn(self, asn):
        return next((r for r in self.nb.all(ASNS + "?asn=%d" % asn) if r.get("asn") == asn), None)

    def find_address(self, addr):
        rows = [r for r in self.nb.all(ADDRESSES + "?address=" + addr) if norm(r.get("address")) == addr and not r.get("vrf")]
        if len(rows) > 1:
            raise Stop("NetBox has %d IP address objects for %s; merge them first. Nothing was written." % (len(rows), addr))
        return rows[0] if rows else None

    def router(self):
        b = bgp_auto()
        rows = [r for r in self.raw.get("routers") or [] if b._router_device(r) == self.device]
        if len(rows) != 1:
            raise Stop("NetBox needs exactly one BGP router (Routing > BGP > Routers) assigned to device %s, found %d. "
                       "Create it by hand first. Nothing was written." % (self.device, len(rows)))
        return rows[0]

    def check(self, entries):
        """Find everything that would stop a write half-way before the first write."""
        for e in entries:
            if e["action"] == "create":
                self.router()
            for k in ("remote_as", "local_as"):
                if e["set"].get(k) and not self.find_asn(e["set"][k]) and not self.rir:
                    raise Stop("AS%d has no ASN object in NetBox. Create it there, or name the RIR to file new ASNs under "
                               "(adopt_asn_rir / --asn-rir). Nothing was written." % e["set"][k])
            for k in ("peer", "source"):
                if e["set"].get(k):
                    self.find_address(e["set"][k])
        if self.rir and not [r for r in self.nb.all(RIRS + "?slug=" + self.rir) if r.get("slug") == self.rir]:
            raise Stop("RIR %s does not exist in NetBox. Nothing was written." % self.rir)

    def asn(self, asn):
        key = ("asn", asn)
        if key not in self.made:
            row = self.find_asn(asn)
            if not row:
                rir = [r for r in self.nb.all(RIRS + "?slug=" + self.rir) if r.get("slug") == self.rir][0]
                row = self._call("POST", ASNS, {"asn": asn, "rir": rir["id"]}, "ASN object for AS%d" % asn)
            self.made[key] = row["id"]
        return self.made[key]

    def address(self, addr):
        key = ("ip", addr)
        if key not in self.made:
            row = self.find_address(addr)
            if not row:
                row = self._call("POST", ADDRESSES, {"address": addr + ("/128" if ":" in addr else "/32"), "status": "active",
                                                     "description": "BGP address, added by router discovery"},
                                 "IP address %s" % addr)
            self.made[key] = row["id"]
        return self.made[key]

    def scope(self):
        if "scope" not in self.made:
            rid = self.router()["id"]
            ref = bgp_auto()._ref_id
            row = next((s for s in self.raw.get("scopes") or [] if ref(s.get("router")) == rid and not s.get("vrf")), None)
            if not row:
                row = self._call("POST", SCOPES, {"router": rid, "vrf": None}, "global BGP scope for %s" % self.device)
            self.made["scope"] = row["id"]
        return self.made["scope"]

    # ---- entries
    def entry(self, e):
        body = {k: v for k, v in e["set"].items() if k in ("name", "status", "enabled", "ttl", "description")}
        for k in ("remote_as", "local_as"):
            if e["set"].get(k):
                body[k] = self.asn(e["set"][k])
        for k in ("peer", "source"):
            if e["set"].get(k):
                body[k] = self.address(e["set"][k])
        if e["action"] == "create":
            body["scope"] = self.scope()
            self._call("POST", PEERS, body, e["summary"])
        else:
            self._call("PATCH", "%s%d/" % (PEERS, e["netbox_id"]), body, e["summary"])


def apply(plan, router, raw, nb, log, cfg_over=None, write=False, rir=None):
    """Returns (written or would-be written, already done, not approved)."""
    todo = precheck(plan, router, raw, cfg_over)
    writer = Writer(nb, raw, plan["device"], log, write, rir)
    pending = [e for e, state in todo if state == "write"]
    writer.check(pending)
    for e, state in todo:
        if state == "done":
            log({"entry": e["id"], "result": "already done"})
    for e in pending:
        log({"entry": e["id"], "result": "approved, applying" if write else "approved, dry run"})
        writer.entry(e)
    skipped = [e for e in plan["entries"] if not e["approved"]]
    for e in skipped:
        log({"entry": e["id"], "result": "not approved, left alone"})
    return len(pending), len(todo) - len(pending), len(skipped)


class Log:
    """One JSON object per line, appended, plus the same lines in short on the screen."""

    def __init__(self, path=None, out=print):
        self.path, self.out = path, out

    def __call__(self, record):
        at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if self.path:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(dict(at=at, **record), sort_keys=True) + "\n")
        if "entry" in record:
            self.out("%s: %s" % (record["entry"], record["result"]))
        elif record["result"] != "ok":
            self.out("  %s %s  %s (%s)" % (record["action"], record["path"], record["what"], record["result"]))
