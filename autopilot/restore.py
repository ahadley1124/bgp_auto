"""Create deleted objects again from a full backup. New ids, no history: docs/AUTOPILOT.md lists the limits."""
import json

from . import Stop
from .cleanup import KEEP, Classifier, Log, order
from .export import object_types, verify
from .graph import DERIVED, NUMBER_LINKS, WEAK, Graph, key_of_url, split
from .nbapi import NetBoxError, value
from .proxmox_vm.journal import write_json

# NetBox makes these itself when a device or module is created from its type.
COMPONENTS = ("dcim/interfaces", "dcim/console-ports", "dcim/console-server-ports", "dcim/power-ports", "dcim/power-outlets", "dcim/front-ports",
              "dcim/rear-ports", "dcim/device-bays", "dcim/module-bays", "dcim/inventory-items")
# How to recognise something that is there already, by type; the default is slug, then name.
NATURAL = {"ipam/prefixes": ("prefix", "vrf"), "ipam/aggregates": ("prefix",), "ipam/ip-addresses": ("address", "vrf", "assigned_object"),
           "ipam/asns": ("asn",), "ipam/vlans": ("vid", "site", "group"), "dcim/interfaces": ("device", "name"),
           "virtualization/interfaces": ("virtual_machine", "name"), "virtualization/virtual-machines": ("cluster", "name"),
           "dcim/devices": ("site", "name"), "circuits/circuits": ("provider", "cid"), "dcim/device-types": ("slug", "manufacturer"),
           "dcim/cables": ("a_terminations", "b_terminations"), "vpn/tunnel-terminations": ("tunnel", "termination"),
           "circuits/circuit-terminations": ("circuit", "term_side"), "extras/journal-entries": ("assigned_object", "comments"),
           "dcim/mac-addresses": ("mac_address", "assigned_object"), "ipam/services": ("parent", "name"),
           "plugins/routing/objects/prefix-list-entry": ("prefix_list", "sequence"), "plugins/routing/bgp/router": ("assigned_object", "asn"), "plugins/routing/bgp/scope": ("router", "vrf"),
           "plugins/routing/bgp/peer": ("scope", "peer", "name")}
SKIP_TYPES = ("users/", "core/", "dcim/cable-terminations", "extras/scripts", "extras/image-attachments")


def from_run(path):
    """Ids of everything a cleanup run deleted, and the statuses it changed before that."""
    try:
        with open(path) as f:
            events = [json.loads(line) for line in f if line.strip()]
    except (OSError, ValueError) as e:
        raise Stop("%s is not a cleanup log: %s" % (path, e))
    return [e["id"] for e in events if e.get("event") in ("deleted", "unexpected") and "/" in str(e.get("id"))]


class Restore(object):
    def __init__(self, nb, backup_dir, say=print):
        self.nb, self.say = nb, say
        self.snap = verify(backup_dir)
        self.g = Graph(self.snap)
        self.live, self.map, self.schema, self.problems = {}, {}, {}, []
        _, self.live_type_ids = object_types(nb)
        self.type_id = {v: int(k) for k, v in self.live_type_ids.items()}

    # ---- what
    def select(self, run=None, site=None, items=None):
        if run:
            keys = from_run(run)
        elif site:
            c = Classifier(self.snap, [site]).run()
            keys = [k for k, i in c.items.items() if i.verdict == KEEP and i.sites]
        else:
            keys = list(items or [])
        unknown = [k for k in keys if k not in self.g.obj]
        if unknown and items:
            raise Stop("not in the backup: %s" % ", ".join(unknown))
        want, todo = set(), [k for k in keys if k in self.g.obj]
        while todo:                              # and everything they need
            k = todo.pop()
            if k in want or split(k)[0].startswith(SKIP_TYPES):
                continue
            want.add(k)
            todo += [ln.to for ln in self.g.links[k] if ln.to in self.g.obj]
        # A cable's ends come with the cable; what belongs to a device's parts comes with them.
        return [k for k in reversed(order(self.g, want))]

    # ---- is it there already
    def rows(self, path):
        if path not in self.live:
            try:
                self.live[path] = self.nb.all(path)
            except NetBoxError as e:
                if e.status == 404:
                    raise Stop("this NetBox has no /api/%s/. Is a plugin missing?" % path)
                raise
        return self.live[path]

    def ident(self, path, row, mapped):
        fields = NATURAL.get(path) or (("slug",) if row.get("slug") else ("name",) if row.get("name") else ())
        out = []
        for f in fields:
            v = row.get(f)
            many = v if isinstance(v, list) else [v]
            keys = []
            for x in many:
                k = self.g._target(x)
                if k and mapped:
                    k = self.map.get(k)
                    if k is None:
                        return None
                keys.append(k or value(x))
            out.append(tuple(sorted(map(str, keys))) if isinstance(v, list) else keys[0])
        return tuple(out) if out and any(x is not None for x in out) else None

    def existing(self, key):
        path, i = split(key)
        want = self.ident(path, self.g.obj[key], True)
        if want is None:
            return next((r for r in self.rows(path) if r["id"] == i and r.get("display") == self.g.obj[key].get("display")), None)
        hits = [r for r in self.rows(path) if self.ident(path, r, False) == want]
        return next((r for r in hits if r["id"] == i), hits[0] if hits else None)

    # ---- how to write it
    def fields(self, path):
        """Writable fields, from NetBox itself."""
        if path not in self.schema:
            got = self.nb.request("OPTIONS", path)[0] or {}
            post = (got.get("actions") or {}).get("POST")
            if not post:
                raise Stop("the token may not create objects in /api/%s/" % path)
            self.schema[path] = {k: v for k, v in post.items() if not v.get("read_only")}
        return self.schema[path]

    def body(self, key, keep_status):
        """(fields to send now, fields that have to wait for objects that do not exist yet)."""
        path, row = split(key)[0], self.g.obj[key]
        now, later = {}, {}
        for f in self.fields(path):
            if f not in row or f in DERIVED and f not in ("mac_address", "size"):
                continue
            v = row[f]
            if v is None or v == [] or v == {}:
                continue
            if f in WEAK and path != "ipam/ip-addresses":
                later[f] = v
                continue
            ok, new = self.convert(f, v, row)
            (now if ok else later)[f] = new if ok else v
        for f in [f for f in now if f.endswith("_id") and f[:-3] + "_type" in row]:
            to = self.g._typed(self.type_name(row[f[:-3] + "_type"]), row[f]) if row.get(f[:-3] + "_type") else None
            if to in self.map:
                now[f] = split(self.map[to])[1]
            elif to:
                later[f], later[f[:-3] + "_type"] = now.pop(f), now.pop(f[:-3] + "_type", row[f[:-3] + "_type"])
        if not keep_status and path in ("dcim/devices", "virtualization/virtual-machines") and now.get("status") in ("active", "staged"):
            now["status"] = "offline"
        return now, later

    def type_name(self, v):
        return self.g.type_ids.get(str(v), v) if isinstance(v, int) else v

    def convert(self, f, v, row):
        if f.endswith("_type") and isinstance(v, int) and self.type_name(v) in self.type_id:
            return True, self.type_id[self.type_name(v)]
        if f in NUMBER_LINKS and isinstance(v, int):
            to = self.map.get("%s/%d" % (NUMBER_LINKS[f], v))
            return (True, split(to)[1]) if to else (False, v)
        if f == "custom_fields":
            out = {}
            for cf, x in v.items():
                ok, new = self.convert("", x, row)
                if x is not None and ok:
                    out[cf] = new
            return True, out
        if isinstance(v, dict):
            if v.get("object_type") and "object_id" in v:
                to = self.map.get(self.g._typed(v["object_type"], v["object_id"]))
                return (True, {"object_type": v["object_type"], "object_id": split(to)[1]}) if to else (False, v)
            k = key_of_url(v.get("url"))
            if k:
                return (True, split(self.map[k])[1]) if k in self.map else (False, v)
            return True, v["value"] if set(v) == {"value", "label"} else v
        if isinstance(v, list):
            out = [self.convert("", x, row) for x in v]
            return all(ok for ok, _ in out), [x for _, x in out]
        return True, v

    # ---- do it
    def run(self, keys, write=False, keep_status=False, log_path=None):
        if not write:
            for k in keys:
                have = self.existing(k)
                if have:
                    self.map[k] = "%s/%d" % (split(k)[0], have["id"])
                else:
                    self.say("  create %s (%s)" % (self.g.name(k), k))
            self.say("%d there already, %d to create. Dry run: nothing was written. Add --write." % (len(self.map), len(keys) - len(self.map)))
            return self.map
        log = Log(log_path)
        later = []
        for k in keys:
            path = split(k)[0]
            have = self.existing(k)
            if have:
                self.map[k] = "%s/%d" % (path, have["id"])
                continue
            now, wait = self.body(k, keep_status)
            try:
                got = self.nb.request("POST", path, now)[0]
            except NetBoxError as e:
                self.problems.append("%s (%s): %s" % (self.g.name(k), k, e))
                log(event="not restored", id=k, why=str(e))
                continue
            self.map[k] = "%s/%d" % (path, got["id"])
            if path in self.live:
                self.live[path].append(got)
            log(event="created", id=k, now=self.map[k], name=self.g.name(k))
            if path in ("dcim/devices", "dcim/modules"):
                self.adopt_components(got, path)
            if wait:
                later.append((k, wait))
        for k, wait in later:
            ready = {}
            for f, v in wait.items():
                ok, new = self.convert(f, v, self.g.obj[k])
                if f.endswith("_id") and f[:-3] + "_type" in wait:
                    to = self.map.get(self.g._typed(self.type_name(wait[f[:-3] + "_type"]), v))
                    ok, new = bool(to), split(to)[1] if to else None
                if ok:
                    ready[f] = new
                else:
                    self.problems.append("%s: %s could not be set again" % (self.g.name(k), f))
            if ready:
                try:
                    self.nb.request("PATCH", self.map[k], ready)
                except NetBoxError as e:
                    self.problems.append("%s: %s" % (self.g.name(k), e))
        write_json(log_path + ".ids", self.map)
        self.say("%d object(s) restored or found. Old and new ids: %s.ids" % (len(self.map), log_path))
        for p in self.problems:
            self.say("  NOT RESTORED: " + p)
        return self.map

    def adopt_components(self, got, path):
        """Interfaces that NetBox made from the device type get their old settings instead of being created twice."""
        dev = "dcim/devices/%d" % (got["id"] if path == "dcim/devices" else got["device"]["id"])
        for comp in COMPONENTS:
            made = {r["name"]: r for r in self.nb.all(comp, device_id=split(dev)[1]) if "%s/%d" % (comp, r["id"]) not in self.map.values()}
            if not made:
                continue
            for old, row in self.g.obj.items():
                if split(old)[0] != comp or old in self.map or self.map.get(key_of_url((row.get("device") or {}).get("url"))) != dev:
                    continue
                hit = made.pop(row.get("name"), None)
                if hit:
                    self.map[old] = "%s/%d" % (comp, hit["id"])
                    now, _ = self.body(old, True)
                    now.pop("device", None)
                    try:
                        self.nb.request("PATCH", self.map[old], now)
                    except NetBoxError as e:
                        self.problems.append("%s: %s" % (self.g.name(old), e))
            for name in made if path == "dcim/devices" else ():
                self.problems.append("%s: NetBox added %s from the device type; it was not there before" % (got["name"], name))
