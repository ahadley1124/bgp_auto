"""Plan and carry out a NetBox cleanup: keep one site, propose the rest for deletion, delete only what was approved."""
import fnmatch
import json
import os
import re
import time

from . import Stop, model
from .export import hidden_from_view, snapshot, verify
from .graph import MEMBERSHIP, Graph, digest, network, split
from .nbapi import NetBoxError, value
from .proxmox_vm.journal import write_json

PLAN_FORMAT = 1
KEEP, DELETE, UNSURE = "keep", "delete", "unsure"
UNUSED = "has no site and nothing uses it"
MAX_BACKUP_AGE = 3600

# Following these leads from an object to the site it belongs to.
OWNER = {"site", "location", "rack", "device", "virtual_machine", "cluster", "scope", "router", "assigned_object", "parent", "object",
         "interface", "interface_a", "interface_b", "a_terminations", "b_terminations", "termination", "power_panel", "module",
         "devices", "virtual_chassis", "device_bay", "module_bay", "peer_address_family", "address_family"}
# In the lists below, a trailing * stands for anything.
# Never proposed, not even as "unsure": people, rights and the way NetBox itself is set up.
SETTINGS = ("users/*", "core/*", "extras/custom-fields", "extras/custom-field-choice-sets", "extras/custom-links", "extras/export-templates",
            "extras/saved-filters", "extras/table-configs", "extras/webhooks", "extras/event-rules", "extras/scripts*", "extras/notification*",
            "extras/config-templates")
# Used by many sites, so having no site means nothing. "unsure" only when everything that uses them is proposed for deletion.
SHARED = ("ipam/asns", "ipam/asn-ranges", "ipam/aggregates", "ipam/rirs", "ipam/roles", "ipam/vrfs", "ipam/route-targets", "ipam/vlan-groups",
          "ipam/service-templates", "ipam/vlan-translation*", "dcim/regions", "dcim/site-groups", "dcim/manufacturers", "dcim/device-types",
          "dcim/device-roles", "dcim/module-types", "dcim/module-type-profiles", "dcim/platforms", "dcim/rack-roles", "dcim/rack-types",
          "dcim/inventory-item-roles", "dcim/cable-bundles", "dcim/*-templates", "tenancy/tenant*", "tenancy/contacts", "tenancy/contact-groups",
          "tenancy/contact-roles", "extras/tags", "extras/config-contexts", "extras/config-context-profiles", "virtualization/cluster-types",
          "virtualization/cluster-groups", "virtualization/virtual-machine-types", "circuits/provider*", "circuits/circuit-types",
          "circuits/circuit-groups", "circuits/virtual-circuit-types", "vpn/ike*", "vpn/ipsec*", "vpn/tunnel-groups", "wireless/wireless-lan-groups",
          "plugins/routing/bgp/bfd-profile", "plugins/routing/bgp/*-template", "plugins/routing/objects/*", "plugins/routing/community*")
# A part (a port of a device type, an entry of a prefix list) goes the way of what it belongs to.
PARTS = ("dcim/*-templates", "plugins/routing/objects/*-entry", "circuits/circuit-terminations", "circuits/virtual-circuit-terminations",
         "vpn/tunnel-terminations", "vpn/l2vpn-terminations")
PART_OF = ("prefix_list", "route_map", "community_list", "aspath", "as_path", "device_type", "module_type", "circuit", "virtual_circuit",
           "tunnel", "l2vpn")
# These join two ends. With one end kept and the other not, a person decides about the whole.
JOINTS = ("vpn/tunnels", "vpn/l2vpns", "circuits/circuits", "circuits/virtual-circuits")
NETWORKS = ("ipam/prefixes", "ipam/aggregates")


def _in(path, patterns):
    return any(fnmatch.fnmatchcase(path, p) for p in patterns)


class Item(object):
    __slots__ = ("key", "verdict", "reason", "sites", "live")

    def __init__(self, key, verdict, reason, sites=(), live=False):
        self.key, self.verdict, self.reason, self.sites, self.live = key, verdict, reason, tuple(sorted(sites)), live


class Classifier(object):
    def __init__(self, snap, keep, live=()):
        self.g = Graph(snap)
        self.snap = snap
        self.slug = {k: r.get("slug") for k, r in self.g.obj.items() if split(k)[0] == "dcim/sites"}
        by_slug = {s: k for k, s in self.slug.items()}
        unknown = [s for s in list(keep) + list(live) if s not in by_slug]
        if unknown or not keep:
            raise Stop("%s. Sites in NetBox: %s" % ("no site called %s" % ", ".join(unknown) if unknown else "say which site to keep (site.keep or --keep)",
                       ", ".join("%s (%s)" % (s, self.g.name(k)) for s, k in sorted(by_slug.items()))))
        self.keep = {by_slug[s] for s in keep}
        self.live = {by_slug[s] for s in live}
        self._sites = {}
        self.items = {}

    # ---- which sites an object belongs to
    def sites(self, key, stack=()):
        if key in self._sites:
            return self._sites[key]
        if key in stack or key not in self.g.obj:
            return frozenset()
        path = split(key)[0]
        if path == "dcim/sites":
            out = frozenset([key])
        else:
            out = frozenset()
            for ln in self.g.links[key]:
                if ln.field in OWNER and not (path == "dcim/devices" and ln.field == "cluster"):
                    out |= self.sites(ln.to, stack + (key,))
            if not out and path == "ipam/vlans":
                for ln in self.g.links[key]:
                    if ln.field == "group":
                        out |= self.sites(ln.to, stack + (key,))
        if not stack or out:
            self._sites[key] = out
        return out

    def users(self, key):
        """Who refers to it, tags and memberships left out."""
        return [(k, ln) for k, ln in self.g.back.get(key, []) if ln.field != "tags" and (split(k)[0], ln.field) not in MEMBERSHIP and k in self.g.obj]

    def text(self, sites):
        return ", ".join(sorted(self.slug.get(s) or s for s in sites))

    # ---- verdicts
    def run(self):
        g, items = self.g, self.items
        todo = []
        for key, row in g.obj.items():
            path = split(key)[0]
            s = self.sites(key)
            live = bool(s & self.live)
            if _in(path, SETTINGS):
                items[key] = Item(key, KEEP, "NetBox settings, users and rights are never touched")
            elif s and s <= self.keep:
                items[key] = Item(key, KEEP, "belongs to %s" % self.text(s), s)
            elif s & self.keep:
                items[key] = Item(key, KEEP if _in(path, SHARED) else UNSURE, "belongs to both %s and %s" % (self.text(s & self.keep), self.text(s - self.keep)), s, live)
            elif live:
                items[key] = Item(key, UNSURE, "belongs to %s, whose routers still get their config from this NetBox" % self.text(s), s, True)
            elif s and not _in(path, SHARED):
                items[key] = Item(key, DELETE, "belongs to %s" % self.text(s), s)
            else:
                todo.append(key)
        self._announced()
        self._no_site(todo)
        self._prefixes()
        self._protect()
        return self

    def _set(self, key, verdict, reason, live=None):
        it = self.items.get(key)
        sites = it.sites if it else self.sites(key)
        self.items[key] = Item(key, verdict, reason, sites, it.live if live is None and it else bool(live))

    def _announced(self):
        """Networks bgp_auto treats as ours: tagged, or in a prefix list."""
        self.announced = {}
        for key, row in self.g.obj.items():
            path = split(key)[0]
            if path == "ipam/prefixes":
                tags = {t.get("slug") for t in row.get("tags") or [] if isinstance(t, dict)} & {"bgp-originate", "bgp-anycast"}
                if tags:
                    self.announced[key] = "announced (tag %s)" % ", ".join(sorted(tags))
            for ln in self.g.links[key]:
                if ln.field == "assigned_prefix" and split(ln.to)[0] == "ipam/prefixes":
                    self.announced[ln.to] = "in prefix list %s" % self.g.name(next((x.to for x in self.g.links[key] if x.field == "prefix_list"), key))

    def _no_site(self, todo):
        """Objects without a site go by who uses them, parts by what they belong to."""
        g = self.g
        owner = {}
        for key in todo:
            if _in(split(key)[0], PARTS):
                to = next((ln.to for ln in g.links[key] if ln.field in PART_OF and ln.to in g.obj), None)
                if to:
                    owner[key] = to
        left = [k for k in todo if split(k)[0] not in NETWORKS]
        while left:
            rest = []
            for key in left:
                if not self._by_use(key, owner, False):
                    rest.append(key)
            if len(rest) == len(left):          # a loop of undecided objects: decide the first with what is known
                self._by_use(rest.pop(0), owner, True)
            left = rest

    def _by_use(self, key, owner, force):
        """Sets the verdict, or returns False while something it depends on has none yet."""
        g, path = self.g, split(key)[0]
        if key in owner:
            to = self.items.get(owner[key])
            if to is None and not force:
                return False
            self._set(key, to.verdict if to else UNSURE, "part of %s" % g.name(owner[key]), bool(to and to.live))
            return True
        using = [k for k, _ in self.users(key) if owner.get(k) != key and split(k)[0] not in NETWORKS]
        if not force and any(k not in self.items for k in using):
            return False
        using = [self.items[k] for k in using if k in self.items]
        verdicts = {i.verdict for i in using}
        live = any(i.live for i in using)
        if _in(path, SHARED):
            if verdicts == {DELETE}:
                self._set(key, UNSURE, "shared, but only used by objects that are proposed for deletion")
            else:
                self._set(key, KEEP, "shared, not tied to a site")
        elif path in JOINTS and KEEP in verdicts and len(verdicts) > 1:
            for k, _ in [(key, None)] + self.users(key):
                self._set(k, UNSURE, "%s connects a kept site with another one" % g.name(key))
        elif KEEP in verdicts:
            self._set(key, KEEP, "used by %s" % g.name(next(i.key for i in using if i.verdict == KEEP)))
        elif verdicts == {DELETE}:
            self._set(key, DELETE, "only used by objects that are proposed for deletion")
        elif verdicts:
            self._set(key, UNSURE, "used by objects that are not decided", live)
        else:
            self._set(key, UNSURE, UNUSED)
        return True

    def _prefixes(self):
        """Prefixes, ranges and unassigned addresses without a site go by what is inside them."""
        g = self.g
        nets = []
        for key, row in g.obj.items():
            path = split(key)[0]
            if path in ("ipam/prefixes", "ipam/aggregates"):
                n = network(row.get("prefix"))
            elif path == "ipam/ip-addresses":
                n = network(str(row.get("address")).split("/")[0])
            else:
                continue
            if n is not None:
                vrf = (row.get("vrf") or {}).get("id") if isinstance(row.get("vrf"), dict) else None
                nets.append((key, path, n, vrf))
        nets.sort(key=lambda x: (x[2].version, -x[2].prefixlen))
        for key, path, n, vrf in nets:
            if path == "ipam/ip-addresses":
                if self.items[key].reason == UNUSED:
                    home = [k for k, p, m, v in nets if p == "ipam/prefixes" and v == vrf and m.version == n.version and n.subnet_of(m) and self.sites(k)]
                    if home and self.sites(home[0]) <= self.keep:
                        self._set(key, KEEP, "inside %s, which belongs to %s" % (g.name(home[0]), self.text(self.sites(home[0]))))
                continue
            if path == "ipam/aggregates":
                self._set(key, KEEP, "shared, not tied to a site")
                continue
            public = n.is_global
            if key in self.announced:
                self._set(key, KEEP, self.announced[key])
                continue
            has_site = bool(self.sites(key))
            if has_site and self.items[key].verdict != DELETE:
                continue
            inside = [self.items[k] for k, p, m, v in nets if k != key and v == vrf and m.version == n.version and m.subnet_of(n)
                      and (m != n or p == "ipam/ip-addresses") and k in self.items]
            kept = [i for i in inside if i.verdict == KEEP]
            if kept:
                self._set(key, UNSURE if has_site else KEEP, ("belongs to %s, but holds " % self.text(self.sites(key)) if has_site else "holds ") + g.name(kept[0].key))
            elif public:
                self._set(key, UNSURE, "public address space%s; is it still yours or announced anywhere?" % (" of " + self.text(self.sites(key)) if has_site else " without a site"))
            elif has_site:
                continue
            elif inside and all(i.verdict == DELETE for i in inside):
                self._set(key, DELETE, "private, and everything in it is proposed for deletion")
            elif inside:
                self._set(key, UNSURE, "private, holds undecided objects")
            else:
                self._set(key, UNSURE, "private, no site and nothing in it")
        for key in g.obj:
            if key not in self.items:
                self._set(key, UNSURE, "no site found")

    def _protect(self):
        """Nothing that a kept object or a live router refers to may stay on the delete list."""
        g = self.g
        todo = [k for k, i in self.items.items() if i.verdict == KEEP or i.live]
        while todo:
            key = todo.pop()
            it = self.items[key]
            for ln in g.links[key]:
                to = self.items.get(ln.to)
                if to is None or to.verdict != DELETE or (split(key)[0], ln.field) in MEMBERSHIP or ln.field == "tags":
                    continue
                why = "%s, which %s, refers to it (%s)" % (g.name(key), "is kept" if it.verdict == KEEP else "a live or kept object needs", ln.field)
                # live here means "needed": what this one refers to is needed as well
                self.items[ln.to] = Item(ln.to, UNSURE, "belongs to %s, but %s" % (self.text(to.sites), why) if to.sites else why, to.sites, True)
                todo.append(ln.to)

    def waits_for(self, keys):
        """Undecided objects that refer to these: they have to be approved as well."""
        return {k for key in keys for k, ln in self.g.back.get(key, []) if k in self.items and self.items[k].verdict == UNSURE
                and (split(k)[0], ln.field) not in MEMBERSHIP and k not in keys}


# ---------------------------------------------------------------- the plan


def _groups(c):
    out = {}
    for it in c.items.values():
        if it.verdict == KEEP:
            continue
        path = split(it.key)[0]
        where = c.text(it.sites) if it.sites else "no site"
        reason = re.sub(r"^(belongs to .*?, but ).*(refers to it).*", r"\1something kept \2", it.reason)
        reason = re.sub(r"^.*, which .*, refers to it.*$", r"something kept refers to it", reason)
        reason = re.sub(r"^holds .*", "holds kept objects", reason)
        out.setdefault((it.verdict, not it.live, where, path, reason), []).append(it)
    return sorted(out.items(), key=lambda kv: (kv[0][0], kv[0][1], kv[0][2], kv[0][3], kv[0][4]))


def make_plan(snap, where, keep, live=(), node=None, policy=None):
    c = Classifier(snap, keep, live).run()
    groups, items = [], []
    for n, ((verdict, not_live, site, path, reason), rows) in enumerate(_groups(c), 1):
        gid = "G%d" % n
        groups.append({"id": gid, "verdict": verdict, "type": path, "site": site, "reason": reason, "count": len(rows),
                       "highlight": not not_live, "approved": False})
        for it in sorted(rows, key=lambda i: split(i.key)[1]):
            items.append({"id": it.key, "name": c.g.name(it.key), "verdict": verdict, "group": gid, "reason": it.reason,
                          "digest": digest(c.g.obj[it.key]), "approved": False})
    group_of = {i["id"]: i["group"] for i in items}
    for g in groups:
        g["also_needs"] = sorted({group_of[k] for k in c.waits_for({i["id"] for i in items if i["group"] == g["id"]}) if group_of[k] != g["id"]},
                                 key=lambda x: int(x[1:]))
    plan = {"format": PLAN_FORMAT, "netbox_url": snap["netbox_url"], "backup": os.path.abspath(where), "taken_at": snap["taken_at"],
            "keep": list(keep), "live_sites": list(live), "node": node, "groups": groups, "items": items,
            "kept": {}, "notes": _notes(c, snap, node, policy, items)}
    for it in c.items.values():
        if it.verdict == KEEP:
            p = split(it.key)[0]
            plan["kept"][p] = plan["kept"].get(p, 0) + 1
    return plan, c


def _notes(c, snap, node, policy, items):
    out = []
    hidden = hidden_from_view(snap)
    if hidden:
        out.append("The token could not read %s. Links from there are unknown, so `cleanup apply` will refuse." % ", ".join(sorted(hidden)))
    for key, it in sorted(c.items.items()):
        for ln in c.g.links[key]:
            if it.verdict == KEEP and (split(key)[0], ln.field) in MEMBERSHIP and c.items.get(ln.to) and c.items[ln.to].verdict == DELETE:
                out.append("%s stays, but loses its link to %s." % (c.g.name(key), c.g.name(ln.to)))
    if node:
        gone = {i["id"] for i in items if i["verdict"] == DELETE}
        out.append(model.effect(snap, gone, node, policy)[1])
    return out


def report(plan):
    lines = ["NetBox cleanup plan: keep %s" % ", ".join(plan["keep"]),
             "Backup: %s" % plan["backup"], "Nothing is approved. Nothing has been changed.", ""]
    for n in plan["notes"]:
        lines.append("! " + n)
    by = {}
    for i in plan["items"]:
        by.setdefault(i["group"], []).append(i)
    for verdict, title in ((DELETE, "PROPOSED FOR DELETION"), (UNSURE, "NOT SURE, please decide")):
        gs = [g for g in plan["groups"] if g["verdict"] == verdict]
        lines += ["", "%s: %d object(s)" % (title, sum(g["count"] for g in gs))]
        for g in sorted(gs, key=lambda g: not g["highlight"]):
            lines.append("  [%s] %s%s, %s: %d. %s" % ("x" if g["approved"] else " ", "*** STILL NEEDED *** " if g["highlight"] else "", g["id"], g["type"], g["count"],
                                                     g["reason"][0].upper() + g["reason"][1:]))
            if g.get("also_needs"):
                lines.append("        can only go together with what refers to it in: %s" % ", ".join(g["also_needs"]))
            rows = by[g["id"]]
            for i in rows[:15]:
                extra = "" if i["reason"] == g["reason"] else "  <- " + i["reason"]
                lines.append("        %s %s  (%s)%s" % ("x" if i["approved"] else " ", i["name"], i["id"], extra))
            if len(rows) > 15:
                lines.append("          ... and %d more, all listed in the plan file" % (len(rows) - 15))
    lines += ["", "KEPT: %d object(s)" % sum(plan["kept"].values())]
    lines += ["  %-50s %d" % kv for kv in sorted(plan["kept"].items())]
    return "\n".join(lines) + "\n"


def load_plan(path):
    try:
        with open(path) as f:
            plan = json.load(f)
        if plan["format"] != PLAN_FORMAT or not isinstance(plan["items"], list):
            raise ValueError("unknown format")
        return plan
    except (OSError, ValueError, KeyError) as e:
        raise Stop("%s is not a cleanup plan: %s" % (path, e))


def approve(plan, wanted, undo=False):
    """wanted: group ids (G3) and object ids (dcim/devices/7)."""
    groups, items = {g["id"]: g for g in plan["groups"]}, {i["id"]: i for i in plan["items"]}
    bad = [w for w in wanted if w not in groups and w not in items]
    if bad:
        raise Stop("not in the plan: %s" % ", ".join(bad))
    n = 0
    for w in wanted:
        if w in groups:
            groups[w]["approved"] = not undo
            for i in plan["items"]:
                if i["group"] == w:
                    i["approved"] = not undo
                    n += 1
        else:
            items[w]["approved"] = not undo
            n += 1
    return n


def approved_keys(plan):
    groups = {g["id"] for g in plan["groups"] if g.get("approved") is True}
    return [i["id"] for i in plan["items"] if i.get("approved") is True or i["group"] in groups]


# ---------------------------------------------------------------- deleting


def check_plan(plan, backup, now):
    """Everything that must hold before the first deletion. Returns (graph of now, keys in deletion order)."""
    keys = approved_keys(plan)
    if not keys:
        raise Stop("nothing in the plan is approved")
    if plan["netbox_url"] != now["netbox_url"] or backup["netbox_url"] != now["netbox_url"]:
        raise Stop("the plan or the backup is from another NetBox")
    hidden = hidden_from_view(now)
    if hidden:
        raise Stop("the token cannot read %s, so links to approved objects could be missed" % ", ".join(sorted(hidden)))
    if time.time() - backup["taken_at"] > MAX_BACKUP_AGE:
        raise Stop("the backup is older than an hour. Run `export` again and use that one")
    old, cur = Graph(backup), Graph(now)
    a, b = ({k: digest(r) for k, r in g.obj.items() if not _in(split(k)[0], ("users/*", "core/*"))} for g in (old, cur))
    diff = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
    if diff:
        raise Stop("NetBox changed since the backup (%s%s). Run `export` again" % (", ".join(diff[:5]), ", ..." if len(diff) > 5 else ""))
    want, bad = set(keys), []
    c = Classifier(now, plan["keep"], plan["live_sites"]).run()
    planned = {i["id"]: i for i in plan["items"]}
    for k in keys:
        if k not in cur.obj:
            bad.append("%s is gone already" % k)
        elif digest(cur.obj[k]) != planned[k]["digest"]:
            bad.append("%s changed since the plan was made" % cur.name(k))
        elif c.items[k].verdict == KEEP:
            bad.append("%s is something to keep now: %s" % (cur.name(k), c.items[k].reason))
        for who, ln in cur.back.get(k, []):
            if who in want or (split(who)[0], ln.field) in MEMBERSHIP:
                continue
            bad.append("%s cannot go: %s (%s) refers to it as %s and is not approved" % (cur.name(k), cur.name(who), who, ln.field))
    if bad:
        raise Stop("Refused, nothing was deleted:\n  " + "\n  ".join(bad[:40]) + ("\n  ... and %d more" % (len(bad) - 40) if len(bad) > 40 else ""))
    return cur, order(cur, want)


def order(g, want):
    """Whoever refers to something goes before it, so that NetBox never has to cascade."""
    out, state = [], {}

    def visit(root):
        stack = [(root, iter([k for k, ln in g.back.get(root, []) if k in want and not ln.weak]))]
        state[root] = 1
        while stack:
            key, it = stack[-1]
            nxt = next((k for k in it if k not in state), None)
            if nxt is None:
                stack.pop()
                out.append(key)
            else:
                state[nxt] = 1
                stack.append((nxt, iter([k for k, ln in g.back.get(nxt, []) if k in want and not ln.weak])))
    for k in sorted(want):
        if k not in state:
            visit(k)
    return out


class Log(object):
    def __init__(self, path):
        self.path = path

    def __call__(self, **event):
        event["at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with open(os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a") as f:
            f.write(json.dumps(event, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())


def apply(nb, plan, backup_dir, log_path, write=False, node=None, policy=None, accept_config_change=False, say=print):
    backup = verify(backup_dir)
    now = snapshot(nb)
    cur, keys = check_plan(plan, backup, now)
    changed, text = model.effect(now, set(keys), node, policy) if node else (False, "No router is set for this site, so the effect on its config was not checked.")
    say(text)
    if changed and not accept_config_change:
        raise Stop("Refused, nothing was deleted: this would change the config of %s. Add --accept-config-change if that is meant" % node)
    say("%d object(s) in this order:" % len(keys))
    for k in keys[:200]:
        say("  delete %s (%s)" % (cur.name(k), k))
    if len(keys) > 200:
        say("  ... and %d more" % (len(keys) - 200))
    if not write:
        say("Dry run: nothing was deleted. Add --write to delete.")
        return []
    if not now["change_log"]:
        raise Stop("the token cannot read NetBox's change log (view objectchange), which is needed to notice unexpected deletions")
    log = Log(log_path)
    log(event="start", backup=os.path.abspath(backup_dir), count=len(keys))
    return Deleter(nb, now, cur, keys, log, say).run()


class Deleter(object):
    def __init__(self, nb, now, cur, keys, log, say):
        self.nb, self.now, self.cur, self.keys, self.log, self.say = nb, now, cur, keys, log, say
        self.want, self.gone, self.together = set(keys), set(), set()
        self.seen = now["last_change"]
        self.types = {v: k for k, v in cur.types.items()}

    def changes(self):
        """Entries in NetBox's change log that this run has not looked at yet."""
        out, path = [], self.now["change_log"]
        while True:
            page = self.nb.get(path, limit=100, ordering="-id", offset=len(out))["results"]
            new = [r for r in page if r["id"] > self.seen]
            out += new
            if len(new) < len(page) or not page:
                break
        self.seen = max([self.seen] + [r["id"] for r in out])
        return out

    def stop(self, why):
        self.log(event="stopped", why=why, deleted=len(self.gone))
        raise Stop("Stopped after %d deletion(s): %s\nEverything done so far is in %s. To put it back: `restore --run %s`"
                   % (len(self.gone), why, self.log.path, self.log.path))

    def retire_routers(self):
        """Devices first leave the bgp_auto model, so a run that stops half way cannot make a deploy act on half a router."""
        for k in self.keys:
            if split(k)[0] == "dcim/devices" and value(self.cur.obj[k].get("status")) == "active":
                try:
                    self.nb.request("PATCH", k, {"status": "decommissioning"})
                except NetBoxError as e:
                    self.stop("%s: %s" % (self.cur.name(k), e))
                self.cur.obj[k] = dict(self.cur.obj[k], status="decommissioning")
                self.log(event="retired", id=k, name=self.cur.name(k))
        for r in self.changes():
            if value(r.get("action")) == "delete":
                self.stop("someone else deleted %s" % r.get("object_repr"))

    def run(self):
        self.retire_routers()
        for k in self.keys:
            if k in self.gone:
                continue
            others = self.changes()
            if others:
                self.stop("NetBox was changed by %s while this was running (%s)" % (others[0].get("user_name"), others[0].get("object_repr")))
            try:
                row, etag = self.nb.get_with_etag(k)
                if digest(row, self.gone) != digest(self.cur.obj[k], self.gone):
                    self.stop("%s was changed in the meantime" % self.cur.name(k))
                self.nb.request("DELETE", k, etag=etag)
            except NetBoxError as e:
                if e.status == 405:         # the two ends of a cable, for one: NetBox removes them with the cable
                    self.together.add(k)
                    continue
                self.stop("%s (%s): %s" % (self.cur.name(k), k, e))
            self.gone.add(k)
            self.log(event="deleted", id=k, name=self.cur.name(k))
            self.after(k)
        stay = []
        for k in sorted(self.together - self.gone):
            try:
                self.nb.get(k)
                stay.append(k)
            except NetBoxError as e:
                if e.status != 404:
                    self.stop(str(e))
                self.gone.add(k)
                self.log(event="deleted", id=k, name=self.cur.name(k), by="with its owner")
        if stay:
            self.stop("NetBox does not allow deleting %s" % ", ".join(stay[:5]))
        self.say("Deleted %d object(s). Checking what is left." % len(self.gone))
        self.check_rest()
        self.log(event="done", deleted=len(self.gone))
        return sorted(self.gone)

    def after(self, k):
        """NetBox logs every object it removed, also those it removed by itself."""
        for r in self.changes():
            if value(r.get("action")) != "delete":
                continue
            path = self.cur.types.get(r.get("changed_object_type"))
            other = "%s/%s" % (path, r.get("changed_object_id")) if path else None
            if other == k:
                continue
            if other in self.want:
                self.gone.add(other)
                self.log(event="deleted", id=other, name=self.cur.name(other), by="cascade from " + k)
            else:
                self.log(event="unexpected", id=other or r.get("changed_object_type"), name=r.get("object_repr"), by="cascade from " + k)
                self.stop("deleting %s also removed %s %s, which was not approved" % (self.cur.name(k), r.get("changed_object_type"), r.get("object_repr")))

    def check_rest(self):
        after = Graph(snapshot(self.nb))
        lost = [k for k in self.cur.obj if k not in self.gone and k not in after.obj]
        altered = [k for k in self.cur.obj if k in after.obj and digest(after.obj[k]) != digest(self.cur.obj[k], self.gone)]
        for k in lost + altered:
            self.log(event="lost" if k in lost else "altered", id=k, name=self.cur.name(k))
        if lost or altered:
            self.stop("objects that were not approved are %s: %s" % ("missing" if lost else "different", ", ".join((lost + altered)[:10])))


def save_plan(path, plan):
    write_json(path, plan)
