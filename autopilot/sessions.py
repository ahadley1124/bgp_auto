"""BGP sessions: what is new in NetBox compared with the baseline, is it safe to add alone, and add it.

The baseline is the NetBox data the router was last configured from. Every deploy gets exactly the baseline plus the
sessions that passed; all other differences in NetBox stay out of it and are listed as pending.
"""
import copy
import ipaddress
import json
import os
import re
import subprocess
import sys

from . import ROOT, Stop, model
from .deploy import DeployError
from .nbapi import NetBoxError, value
from .proxmox_vm.journal import write_json
from .state import audit, content_id, paused

HOLD_CLASSES = ("transit", "collector")
AS_SET = re.compile(r"^AS[0-9A-Z][0-9A-Z:_-]{0,80}$", re.I)
DERIVED_KEYS = ("sessions", "static_lists", "disabled_neighbors", "has_ebgp")
POLICY_LINE = ("ip prefix-list ", "ipv6 prefix-list ", "route-map ", "bgp as-path ", "bgp community-list ", "bgp large-community-list ",
               "match ", "set ", "on-match ", "call ", "exit", "address-family ", "!")


# ---------------------------------------------------------------- reading


def fetch(nb):
    """The data the playbooks would read, through the same queries."""
    raw = {}
    for key, (path, query) in model.endpoints().items():
        try:
            raw[key] = nb.all(path, **query)
        except NetBoxError as e:
            if e.status == 400:
                raise Stop("NetBox does not know %s yet. Run scripts/netbox_bootstrap.py once (%s)" % (", ".join(sum(query.values(), [])), e))
            raise
    return raw


def normalise(raw):
    """Ready means status active and not disabled. A session without a status counts as planned here."""
    raw = copy.deepcopy(raw)
    for p in raw.get("peers") or []:
        if p.get("enabled") is False or value(p.get("status")) != "active":
            p["status"] = {"value": "offline" if value(p.get("status")) in ("offline", "failed") else "planned"}
    return raw


def unsafe_text(x, where=""):
    """Text that Ansible or FRR could take for a command. Refused, never escaped."""
    if isinstance(x, dict):
        return [m for k, v in x.items() if k != "url" and k != "comments" for m in unsafe_text(v, "%s.%s" % (where, k) if where else str(k))]
    if isinstance(x, list):
        return [m for v in x for m in unsafe_text(v, where)]
    if isinstance(x, str) and (re.search(r"\{\{|\{%|\{#|!unsafe|!vault", x) or re.search(r"[\x00-\x1f\x7f\u2028\u2029]", x)):
        return ["%s has characters that are not allowed" % where]
    return []


def strip_comments(raw):
    """Free-text comments are used nowhere and may hold anything."""
    return {k: [{a: b for a, b in r.items() if a != "comments"} for r in rows] for k, rows in raw.items()}


# ---------------------------------------------------------------- comparing


def ref(x):
    return x.get("id") if isinstance(x, dict) else x


class View(object):
    """One set of NetBox data, seen from one router."""

    def __init__(self, raw, policy, node):
        self.raw, self.policy, self.name = raw, policy, node
        self.model = model.build(raw, policy)
        self.errors = self.model["errors"]
        self.node = self.model["nodes"].get(node)
        if self.node is None or not self.node["is_router"]:
            raise Stop("%s is not an active router in NetBox (role transit-router or ix-router, status active)" % node)
        self.sessions = {s["id"]: s for s in self.node["sessions"]}
        self.rest = {k: v for k, v in self.node.items() if k not in DERIVED_KEYS}

    def peer(self, i):
        return next((p for p in self.raw["peers"] if p["id"] == i), None)


def public(s):
    """A session without its password, for output and digests that are shown."""
    return dict(s, password="<set>" if s.get("password") else None)


def compose(base, cur, take=(), drop=(), router=False):
    """The baseline, with the named sessions as they are in NetBox now. `router`: also everything that is not a session."""
    out = dict(cur if router else base)
    take, drop = set(take), set(drop)
    peers = [p for p in base["peers"] if p["id"] not in take]
    for p in peers:
        if p["id"] in drop:       # still named, so the deploy tool knows this removal is meant
            peers[peers.index(p)] = dict(p, status={"value": "offline"})
    new = [p for p in cur["peers"] if p["id"] in take]
    out["peers"] = peers + new

    def add(kind, wanted):
        have = {r["id"] for r in out[kind]}
        out[kind] = out[kind] + [r for r in cur[kind] if r["id"] in wanted and r["id"] not in have]
    scopes = {ref(p.get("scope")) for p in new}
    if router:                    # sessions that are kept as they were still need their own scope and router
        for kind in ("scopes", "routers"):
            have = {r["id"] for r in out[kind]}
            out[kind] = out[kind] + [r for r in base[kind] if r["id"] not in have]
    add("scopes", scopes)
    add("routers", {ref(s.get("router")) for s in out["scopes"] if s["id"] in scopes})
    # A static import list that only the new sessions use
    names = {(p.get("custom_fields") or {}).get("import_prefix_list") for p in new} - {None, ""}
    have = {r["name"] for r in out["prefix_lists"]}
    ids = {r["id"] for r in cur["prefix_lists"] if r["name"] in names - have}
    out["prefix_lists"] = out["prefix_lists"] + [r for r in cur["prefix_lists"] if r["id"] in ids]
    out["prefix_list_entries"] = out["prefix_list_entries"] + [e for e in cur["prefix_list_entries"] if ref(e.get("prefix_list")) in ids]
    return out


# ---------------------------------------------------------------- one new session


def check_new(s, view, peer, addresses):
    """(problems, reasons to ask first) for a session dict from the model. Problems cannot be approved away."""
    bad, ask = [], []
    bad += unsafe_text({k: v for k, v in peer.items() if k != "comments"})
    own = view.node["policy"]["own_asn"]
    try:
        remote = ipaddress.ip_address(s["remote_address"])
    except ValueError:
        return bad + ["bad neighbor address"], ask
    if remote.is_multicast or remote.is_unspecified or remote.is_loopback or remote.is_link_local and remote.version == 6:
        bad.append("%s cannot be a neighbor" % remote)
    if str(remote) in addresses:
        bad.append("the neighbor address %s is one of this router's own addresses" % remote)
    if not s["local_address"]:
        bad.append("no source address")
    elif str(ipaddress.ip_address(s["local_address"])) not in addresses:
        bad.append("source address %s is not on an interface of %s in NetBox" % (s["local_address"], view.name))
    asn = s["remote_as"]
    if not 0 < asn < 4294967295 or asn in (23456, 65535):
        bad.append("AS%s is not usable" % asn)
    elif any(lo <= asn <= hi for lo, hi in model.frr().PRIVATE_ASNS) and s["class"] != "transit":
        ask.append("AS%s is a private AS number" % asn)
    if s["local_as"] != own:
        ask.append("it uses local AS %s instead of %s" % (s["local_as"], own))
    if s["irr_as_set"] and not AS_SET.match(s["irr_as_set"]):
        bad.append("bad IRR set %r" % s["irr_as_set"][:40])
    if s["class"] in HOLD_CLASSES:
        ask.append("it is a %s session, which touches transit policy" % s["class"])
    defaults = model.bgp()._merge(model.bgp().DEFAULT_POLICY, view.policy)
    c, fam = s["class"], str(s["family"])
    if s["max_prefix"] is None or s["max_prefix"] < 1:
        (ask if c in HOLD_CLASSES else bad).append("no usable max-prefix limit")
    elif s["max_prefix"] > defaults["max_prefix"][c][fam]:
        ask.append("max prefix %d is above the usual %d for %s" % (s["max_prefix"], defaults["max_prefix"][c][fam], c))
    if defaults["irr_filter"][c] and not s["irr_filter"] and not s["import_prefix_list"]:
        ask.append("its IRR filter is switched off and no import prefix list replaces it")
    if s["local_pref"] > defaults["local_pref"][c]:
        ask.append("local preference %d is above the usual %d" % (s["local_pref"], defaults["local_pref"][c]))
    for flag, text in (("accept_default", "it would accept a default route"), ("allow_private_as", "it would accept private AS numbers in paths"),
                       ("neighbor_interface", "it adds a static route to the neighbor")):
        if s.get(flag):
            ask.append(text)
    return bad, ask


def diff_problems(diff, neighbors):
    """Lines of a router diff that go beyond adding these neighbors and their own policies."""
    bad = []
    for line in (diff or "").splitlines():
        if line[:1] not in "+-" or not line.strip():
            continue
        text = line[1:].strip()
        m = re.match(r"neighbor (\S+)", text)
        fine = line[0] == "+" and (m.group(1) in neighbors if m else text.startswith(POLICY_LINE))
        if not fine:
            bad.append(line.strip()[:120])
    return bad


# ---------------------------------------------------------------- the job


class Sessions(object):
    def __init__(self, cfg, nb, state, deployer, say=print):
        self.cfg, self.nb, self.state, self.dep, self.say = cfg, nb, state, deployer, say
        self.file = cfg.path("baseline.json")
        self.policy = model.load_policy(cfg.sessions["policy_file"])
        self.node = cfg.site["node"]
        self.writes = cfg.sessions["mode"] == "write"
        self.alerts = []

    # ---- baseline
    def baseline(self):
        try:
            with open(self.file) as f:
                b = json.load(f)
        except FileNotFoundError:
            return None
        except ValueError:
            raise Stop("%s is damaged. Remove it and run `baseline` again" % self.file)
        if b["node"] != self.node:
            raise Stop("the baseline is for %s, the settings say %s" % (b["node"], self.node))
        return b

    def save_baseline(self, raw, irr, policy, irr_at):
        write_json(self.file, {"node": self.node, "raw": raw, "irr": irr, "policy": policy, "irr_at": irr_at, "at": self.state.clock()})

    def make_baseline(self, raw):
        """Only when the router already runs exactly this. Otherwise the first deploy is yours."""
        raw = strip_comments(normalise(raw))
        bad = unsafe_text(raw)
        view = View(raw, self.policy, self.node)
        if bad or view.errors:
            raise Stop("NetBox has problems to fix first:\n  " + "\n  ".join((bad + view.errors)[:20]))
        irr = self.irr(view.model["irr_sets"], {})
        got = self.dep.plan(raw, irr, self.policy)
        if got["state"] != "planned" or got["changed"]:
            raise Stop("%s does not run what NetBox says yet, so this is no baseline:\n%s\nAdopt or fix the differences, deploy once by hand "
                       "(docs/AUTOPILOT.md), then try again." % (self.node, got.get("error") or got.get("diff")))
        self.save_baseline(raw, irr, self.policy, self.state.clock())
        return view

    def irr(self, sets, have):
        """Prefix lists for these IRR sets; the ones in `have` are not fetched again."""
        out = {s: have[s] for s in sets if s in have}
        need = [s for s in sets if s not in have]
        if not need:
            return out
        if self.cfg.sessions["irr_file"]:
            with open(self.cfg.sessions["irr_file"]) as f:
                got = json.load(f)
        else:
            path = self.cfg.path("irr", "new.json")
            p = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "irr_fetch.py"), "--out", path, "--cache", self.cfg.path("irr", "cache"),
                                "--ttl", "12"] + need, capture_output=True, text=True, timeout=1200, env={"PATH": os.environ.get("PATH", "")})
            if p.returncode:
                raise DeployError("IRR lookup failed: %s" % p.stderr.strip()[-300:])
            with open(path) as f:
                got = json.load(f)
        missing = [s for s in need if s not in got]
        if missing:
            raise DeployError("no IRR data for %s" % ", ".join(missing))
        out.update({s: got[s] for s in need})
        return out

    # ---- one tick
    def tick(self, raw, addresses, vm_addresses=None):
        """Returns the pending list. `vm_addresses`: address -> VM that is not built yet."""
        base = self.baseline()
        cur_raw = strip_comments(normalise(raw))
        cur = View(cur_raw, self.policy, self.node)
        if base is None:
            self.pend("baseline", content_id(self.node), "no baseline yet. Run `autopilot baseline` once the router matches NetBox", False)
            return
        old = View(base["raw"], base["policy"], self.node)
        base = self.settle_inflight(base, old)
        if base is None:
            return
        old = View(base["raw"], base["policy"], self.node)
        work = self.sort_out(base, old, cur, addresses, vm_addresses or {})
        self.go(base, old, cur, work)

    def pend(self, key, digest, why, can_approve=True, **more):
        self.state.d["pending"][key] = dict(more, digest=digest, why=why, can_approve=can_approve)

    def sort_out(self, base, old, cur, addresses, vm_addresses):
        """Compare, list what has to wait, and return what may be done now: [(key, kind, ids, item)]."""
        work = []
        same_rest = self.rest_is_same(base, old, cur)
        if not same_rest:
            merged = View(compose(old.raw, cur.raw, router=True), self.policy, self.node)
            fields = model.node_diff(old.rest, merged.rest) or model.node_diff(old.sessions, merged.sessions)
            key, digest = "router", content_id([merged.rest, {i: s for i, s in merged.sessions.items()}])
            if self.state.is_approved(key, digest):
                work.append((key, "router", None, self.state.item(key, digest)))
            else:
                self.pend(key, digest, "settings of %s other than its sessions changed (%s)" % (self.node, ", ".join(fields[:8])))
        age = (self.state.clock() - base["irr_at"]) / 86400
        if base["irr"] and age > self.cfg.sessions["irr_max_age_days"]:
            digest = content_id(int(base["irr_at"]))
            if self.state.is_approved("irr", digest):
                work.append(("irr", "irr", None, self.state.item("irr", digest)))
            else:
                self.pend("irr", digest, "the IRR filters of existing sessions are %d days old. Approve to fetch them again" % age)
        for i in sorted(set(old.sessions) - set(cur.sessions)):
            s = old.sessions[i]
            now = cur.peer(i)
            key, digest = "session-%d-remove" % i, content_id(public(s))
            if self.state.is_approved(key, digest):
                work.append((key, "remove", i, self.state.item(key, digest)))
            else:
                self.pend(key, digest, "%s was %s in NetBox. It stays on the router until you approve the removal" % (
                    title(s), "deleted" if now is None else "set to %s or made unusable" % (value(now.get("status")) or "no status")))
        for i in sorted(set(old.sessions) & set(cur.sessions)):
            a, b = old.sessions[i], cur.sessions[i]
            if a == b:
                continue
            fields = [f for f in sorted(set(a) | set(b)) if a.get(f) != b.get(f)]
            key, digest = "session-%d-change" % i, content_id(b)
            if self.state.is_approved(key, digest):
                work.append((key, "change", i, self.state.item(key, digest)))
            else:
                self.pend(key, digest, "%s changed: %s" % (title(a), "; ".join(
                    "%s" % f if f == "password" else "%s %s -> %s" % (f, a.get(f), b.get(f)) for f in fields)))
        for i in sorted(set(cur.sessions) - set(old.sessions)):
            self.new(i, base, old, cur, addresses, vm_addresses, work)
        for p in cur.raw["peers"]:          # ready, but the model could not even read it
            if value(p["status"]) == "active" and p["id"] not in cur.sessions and p["id"] not in old.sessions and self.on_node(cur, p):
                label = str(p.get("name") or p.get("display") or "session-%s" % p["id"])
                why = [e for e in cur.errors if label in e] or ["it is incomplete, or an iBGP session (those come from the device list)"]
                if ref(p.get("remote_as")) and (p["remote_as"] or {}).get("asn") == cur.node["policy"]["own_asn"]:
                    continue
                self.pend("session-%d-add" % p["id"], content_id(p), "%s: %s" % (label[:60], "; ".join(why)), False)
        return work

    def on_node(self, view, peer):
        return any((s.get("device") or {}).get("name") == self.node for s in model.bgp()._adapt_netbox_routing(dict(view.raw, peers=[peer]))["sessions"])

    def rest_is_same(self, base, old, cur):
        merged = View(compose(old.raw, cur.raw, router=True), self.policy, self.node)
        return merged.rest == old.rest and merged.sessions == old.sessions and not [e for e in merged.errors if e not in old.errors]

    def new(self, i, base, old, cur, addresses, vm_addresses, work):
        s, peer = cur.sessions[i], cur.peer(i)
        key, digest = "session-%d-add" % i, content_id([peer, s])
        it = self.state.item(key, digest)
        bad, ask = check_new(s, cur, peer, addresses)
        if not bad:
            bad += self.try_out(i, base, old, cur)
        waiting = vm_addresses.get(s["remote_address"])
        if bad:
            self.pend(key, digest, "%s cannot be added: %s" % (title(s), "; ".join(bad)), False)
        elif ask and not self.state.is_approved(key, digest):
            self.pend(key, digest, "%s is new, but %s" % (title(s), "; ".join(ask)))
        elif waiting:
            self.pend(key, digest, "%s waits until VM %s is built" % (title(s), waiting), False)
        elif not self.state.settled(it, self.cfg.sessions["settle_minutes"]):
            self.pend(key, digest, "%s is new; waiting %d minutes in case it is still being edited" % (title(s), self.cfg.sessions["settle_minutes"]), False)
        else:
            work.append((key, "add", i, it))

    def try_out(self, i, base, old, cur):
        """Would adding just this one session work, and leave everything else exactly as it is?"""
        policy = self.policy if self.rest_is_same(base, old, cur) else base["policy"]
        view = View(compose(old.raw, cur.raw, take=[i]), policy, self.node)
        bad = [e for e in view.errors if e not in old.errors]
        if i not in view.sessions:
            return bad or ["it does not reach the router's model"]
        if view.rest != old.rest or {k: v for k, v in view.sessions.items() if k != i} != old.sessions:
            bad.append("adding it would change other things on this router (is its name used twice?)")
        # An IRR set may not be fetched yet; an empty one renders as "reject everything", which is enough for this check.
        irr = dict({x: {} for x in view.model["irr_sets"]}, **base["irr"])
        got = model.frr().frr_render(view.node, irr, {"extra_config": self.cfg.sessions["ansible_vars"].get("frr_extra_config") or ""})
        return bad + list(got["errors"])

    # ---- doing it
    def go(self, base, old, cur, work):
        limit, order = self.cfg.sessions["max_per_run"], {"remove": 0, "change": 1, "router": 2, "irr": 3, "add": 4}
        done, checked = 0, False
        for key, kind, i, it in sorted(work, key=lambda w: (order[w[1]], w[0])):
            what = title(cur.sessions[i]) if kind in ("add", "change") else title(old.sessions[i]) if kind == "remove" else key
            digest = it["digest"]
            if not self.writes:
                self.pend(key, digest, "%s: would %s it now, but sessions.mode is observe" % (what, kind), False)
                continue
            if self.state.gave_up(it):
                self.pend(key, digest, "%s: gave up after %d tries: %s. Fix it in NetBox or run `retry %s`" % (what, it["tries"], it["error"], key), False)
                continue
            if not self.state.may_try(it):
                self.pend(key, digest, "%s: failed (%s), will be tried again later" % (what, it["error"]), False)
                continue
            if done >= limit:
                self.pend(key, digest, "%s: its turn comes in the next run (limit %d per run)" % (what, limit), False)
                continue
            if paused(self.cfg):
                self.pend(key, digest, "%s: paused" % what, False)
                continue
            done += 1
            try:
                if not checked:
                    self.router_is_as_expected(base)
                    checked = True
                base = self.one(base, cur, key, kind, i, digest)
                old = View(base["raw"], base["policy"], self.node)
                self.state.d["approved"].pop(key, None)
                self.state.d["items"].pop(key, None)
                self.say("%s: %s done" % (what, kind))
            except (DeployError, Stop) as e:
                self.state.failed(it, str(e)[:400])
                self.alerts.append("%s: could not %s it on %s: %s" % (what, kind, self.node, str(e)[:800]))
                audit(self.cfg, "failed", item=key, why=str(e)[:800], tries=it["tries"])
                self.pend(key, digest, "%s: failed: %s" % (what, str(e)[:300]), False)
                break       # do not pile a second change on a router that just refused one
            finally:
                self.state.save()

    def router_is_as_expected(self, base):
        got = self.dep.plan(base["raw"], base["irr"], base["policy"])
        if got["state"] == "failed":
            raise DeployError(got.get("error") or "the router could not be compared")
        if got["state"] != "planned" or got["changed"]:
            raise DeployError("the router differs from what was deployed last, so nothing is changed. Someone edited it by hand, or bgp_auto itself "
                              "changed. Deploy by hand, then run `autopilot baseline`. Details: %s" % (got.get("error") or got.get("diff") or "")[:600])

    def still_the_same(self, i, cur):
        """NetBox may have been edited since this run read it."""
        row = self.nb.get("%s/%d" % (model.endpoints()["peers"][0], i))
        now = strip_comments(normalise({"peers": [row]}))["peers"][0]
        if content_id(now) != content_id(cur.peer(i)):
            raise DeployError("it was edited in NetBox while this run was going; the next run looks at it again")

    def one(self, base, cur, key, kind, i, digest):
        policy, irr_at, have = base["policy"], base["irr_at"], base["irr"]
        if kind in ("add", "change"):
            self.still_the_same(i, cur)
            raw = compose(base["raw"], cur.raw, take=[i])
        elif kind == "remove":
            raw = compose(base["raw"], cur.raw, drop=[i])
        elif kind == "router":
            raw, policy = compose(base["raw"], cur.raw, router=True), self.policy
        else:
            raw, have, irr_at = base["raw"], {}, self.state.clock()
        if kind == "add" and self.rest_is_same(base, View(base["raw"], base["policy"], self.node), cur):
            policy = self.policy        # say, a new AS number got its class; nothing existing is affected
        view, before = View(raw, policy, self.node), View(base["raw"], base["policy"], self.node)
        new_errors = [e for e in view.errors if e not in before.errors]
        if new_errors:
            raise DeployError("; ".join(new_errors))
        irr = self.irr(view.model["irr_sets"], have)
        bad = unsafe_text(raw)
        if bad:
            raise DeployError("NetBox data: " + "; ".join(bad[:5]))
        got = self.dep.plan(raw, irr, policy)
        if got["state"] != "planned":
            raise DeployError(got.get("error") or got["state"])
        gone = [before.sessions[i]["remote_address"]] if kind in ("remove", "change") else []
        extra = [r for r in got.get("removes") or [] if r.split(" ")[0] not in gone]
        if extra:
            raise DeployError("this would also remove %s" % ", ".join(extra))
        if kind == "add":
            beyond = diff_problems(got.get("diff"), {view.sessions[i]["remote_address"]}) + list(got.get("resets") or [])
            if beyond:
                raise DeployError("this would change more than the new session: %s" % "; ".join(beyond[:6]))
        if got["changed"]:
            self.state.d["inflight"] = {"raw": raw, "irr": irr, "policy": policy, "irr_at": irr_at, "key": key}
            self.state.save()
            audit(self.cfg, "deploying", item=key, kind=kind, router=self.node, diff=got.get("diff"))
            health = self.dep.apply(raw, irr, policy)
            after = self.dep.plan(raw, irr, policy)
            if after["state"] != "planned" or after["changed"]:
                raise DeployError("the deploy ended, but the router does not run the new config")
            self.look_at(health, view.sessions[i] if kind == "add" else None, gone)
        self.save_baseline(raw, irr, policy, irr_at)
        self.state.d["inflight"] = None
        audit(self.cfg, "deployed", item=key, kind=kind, router=self.node, health={k: health.get(k) for k in ("state", "reset", "down", "received")}
              if got["changed"] else None)
        return self.baseline()

    def look_at(self, health, new, touched):
        """The role kept the change. Say what happened to the sessions, and alert when an old one paid for it."""
        mine = {new["remote_address"]} if new else set(touched)
        hurt = ["%s was reset" % n for n in health.get("reset") or [] if n not in mine]
        for n, (was, now) in sorted((health.get("received") or {}).items()):
            if n not in mine and was >= 10 and now * 2 < was:
                hurt.append("%s went from %d to %d routes" % (n, was, now))
        if hurt:
            self.alerts.append("%s: the change stayed, but look at these sessions: %s" % (self.node, "; ".join(hurt)))
        if new:
            up = new["remote_address"] not in (health.get("down") or [])
            routes = (health.get("received") or {}).get(new["remote_address"], [0, 0])[1]
            self.say("%s: %s" % (title(new), "up, %d routes accepted" % routes if up else "configured, but not up. The other side may not be ready"))

    def settle_inflight(self, base, old):
        """A run ended in the middle of a deploy, or the deploy failed: ask the router which config it kept."""
        fly = self.state.d["inflight"]
        if not fly:
            return base
        try:
            new = self.dep.plan(fly["raw"], fly["irr"], fly["policy"])
            if new["state"] == "planned" and not new["changed"]:
                self.save_baseline(fly["raw"], fly["irr"], fly["policy"], fly["irr_at"])
                audit(self.cfg, "deployed", item=fly["key"], note="found on the router after an interrupted run")
            else:
                was = self.dep.plan(base["raw"], base["irr"], base["policy"])
                if was["state"] != "planned" or was["changed"]:
                    self.alerts.append("%s runs neither the old nor the new config after an interrupted deploy (%s). Look at it: %s"
                                       % (self.node, fly["key"], (was.get("error") or was.get("diff") or "")[:600]))
                    self.pend("router-state", content_id(was), "%s needs a look after an interrupted deploy" % self.node, False)
                    return None
        except DeployError as e:
            self.alerts.append("%s cannot be checked after an interrupted deploy: %s" % (self.node, e))
            self.pend("router-state", content_id(str(e)), "%s cannot be reached to finish an interrupted deploy" % self.node, False)
            return None
        self.state.d["inflight"] = None
        self.state.save()
        return self.baseline()


def title(s):
    name = re.sub(r"[^\x20-\x7e]", "?", str(s["label"]))[:60]
    return "session %s (%s, AS%s)" % (name, s["remote_address"], s["remote_as"])


def node_addresses(nb, node):
    """Addresses NetBox puts on the router's interfaces, plus its loopbacks."""
    return {str(r["address"]).split("/")[0] for r in nb.all("ipam/ip-addresses", device=node)}
