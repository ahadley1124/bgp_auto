#!/usr/bin/env python3
"""The export, cleanup, restore and VM job against a REAL, THROWAWAY NetBox with the netbox-routing plugin.

It fills that NetBox and deletes from it, so it only runs on an empty one at 127.0.0.1. docs/AUTOPILOT.md says how to
set it up. Environment: NB_URL, NB_CA, and the tokens NB_ADMIN (superuser), NB_READER (view everything), NB_NOBODY (no
rights) and NB_TIMER (the narrow token from docs/AUTOPILOT.md).
"""
import copy
import json
import os
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(os.path.dirname(HERE))]
sys.dont_write_bytecode = True
import fakes  # noqa: E402
import seed  # noqa: E402
from autopilot import Stop, cleanup, export, graph, restore, sessions, state, vms  # noqa: E402
from autopilot.nbapi import NetBox, NetBoxError, value  # noqa: E402
from autopilot.proxmox_vm import FileJournal  # noqa: E402

URL, CA = os.environ["NB_URL"], os.environ["NB_CA"]


def client(who):
    return NetBox(URL, os.environ["NB_" + who], CA)


class Live(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.nb = client("ADMIN")
        if not URL.startswith("https://127.0.0.1:") or cls.nb.all("dcim/sites") or cls.nb.all("dcim/devices"):
            raise SystemExit("this needs an empty NetBox on 127.0.0.1")
        cls.ids = seed.Seed(cls.nb).run()
        t = tempfile.TemporaryDirectory()
        cls.addClassCleanup(t.cleanup)
        cls.tmp = t.name
        cls.said = []

    def backup(self, who="READER"):
        return export.save(export.snapshot(client(who)), os.path.join(self.tmp, "backups"))

    def plan(self, where):
        return cleanup.make_plan(export.verify(where), where, ["columbus"], node="col-1", policy={})

    def key(self, path, name):
        return "%s/%d" % (path, self.ids[name])

    def apply(self, plan, where, write=True, nb=None):
        self.log = os.path.join(self.tmp, "run-%d.jsonl" % time.time_ns())
        return cleanup.apply(nb or self.nb, plan, where, self.log, write, "col-1", {}, True, self.said.append)

    def approve_east(self, plan):
        keys = {self.key("vpn/tunnels", "tunnel"), self.key("ipam/prefixes", "east public")}
        cleanup.approve(plan, [g["id"] for g in plan["groups"] if g["verdict"] == "delete" or "connects" in g["reason"]]
                        + [i["id"] for i in plan["items"] if i["id"] in keys])

    # ---- export
    def test_01_export(self):
        where = self.backup()
        Live.where = where
        snap = export.verify(where)
        self.assertEqual(export.hidden_from_view(snap), {})
        self.assertEqual(len(snap["data"]["dcim/devices"]), 3)
        texts = []
        for f in ("full.json", "shareable.json"):
            with open(os.path.join(where, f)) as h:
                texts.append(h.read())
        full, share = texts
        for s in ("fixture-bgp-pass-col", "fixture-wg-key-col-1", "fixture-snmp-string", "fixture-in-text"):
            self.assertIn(s, full)
            self.assertNotIn(s, share)
        for s in ("192.0.2.10/24", "col-1", "AS17290"):
            self.assertIn(s, share)
        self.assertEqual({oct(os.stat(os.path.join(where, f)).st_mode & 0o777) for f in os.listdir(where)}, {"0o600"})

    def test_02_tokens_without_rights(self):
        with self.assertRaises(Stop):
            export.save(export.snapshot(client("NOBODY")), os.path.join(self.tmp, "none"))
        narrow = export.snapshot(client("TIMER"))
        self.assertIn("dcim/cables", export.hidden_from_view(narrow))

    # ---- plan
    def test_03_plan(self):
        plan, c = self.plan(self.where)
        self.assertFalse(cleanup.approved_keys(plan))
        got = {k: c.items[self.key(*k)].verdict for k in (
            ("dcim/devices", "col-1"), ("dcim/devices", "east-1"), ("dcim/sites", "east"), ("ipam/asns", "as17290"), ("ipam/prefixes", "own"), ("ipam/prefixes", "own6"),
            ("ipam/aggregates", "agg"), ("ipam/prefixes", "lan"), ("ipam/prefixes", "east lan"), ("ipam/prefixes", "east public"), ("ipam/prefixes", "gre pool"),
            ("ipam/prefixes", "gre empty"), ("dcim/manufacturers", "mfr"), ("dcim/device-types", "dt"), ("dcim/device-types", "dt east"),
            ("plugins/routing/bgp/peer", "bgp col"), ("plugins/routing/bgp/peer", "bgp east"), ("ipam/ip-addresses", "peer col"),
            ("ipam/ip-addresses", "peer east"), ("vpn/tunnels", "tunnel"), ("dcim/cables", "cable"), ("circuits/circuits", "circ east"),
            ("circuits/providers", "prov"), ("virtualization/virtual-machines", "vm columbus"), ("virtualization/virtual-machines", "vm east"),
            ("virtualization/clusters", "cluster columbus"), ("plugins/routing/objects/prefix-list", "own v4"), ("extras/config-contexts", "ctx"))}
        K, D, U = "keep", "delete", "unsure"
        self.assertEqual([v for v in got.values()], [K, D, D, K, K, K, K, K, D, U, U, U, K, K, U, K, D, K, D, U, D, D, U, K, D, K, K, K], got)
        self.assertTrue(any("CHANGE the config of col-1" in n for n in plan["notes"]), plan["notes"])
        self.assertNotIn("users/users", {cleanup.split(i["id"])[0] for i in plan["items"]})

    def test_04_a_site_that_is_still_live_is_not_proposed(self):
        plan, c = cleanup.make_plan(export.verify(self.where), self.where, ["columbus"], ["east"])
        self.assertEqual(c.items[self.key("dcim/devices", "east-1")].verdict, "unsure")
        self.assertTrue([g for g in plan["groups"] if g["highlight"]])
        self.assertNotIn(self.key("plugins/routing/bgp/peer", "bgp east"), [i["id"] for i in plan["items"] if i["verdict"] == "delete"])

    # ---- refusals: NetBox must be the same afterwards
    def test_05_refusals(self):
        before = graph.Graph(export.snapshot(self.nb))

        def refused(plan, text, **kw):
            with self.assertRaises(Stop) as e:
                self.apply(plan, kw.pop("where", self.where), **kw)
            self.assertIn(text, str(e.exception))
        plan, _ = self.plan(self.where)
        refused(plan, "nothing in the plan is approved")
        p = copy.deepcopy(plan)
        cleanup.approve(p, [self.key("dcim/devices", "east-1")])
        refused(p, "refers to it as device and is not approved")
        p = copy.deepcopy(plan)                              # a cascade into something kept: own prefix -> prefix list entry
        own = self.key("ipam/prefixes", "own")
        p["items"].append({"id": own, "name": "x", "group": "G1", "digest": graph.digest(before.obj[own]), "approved": True, "verdict": "delete", "reason": ""})
        refused(p, "is something to keep now")
        p = copy.deepcopy(plan)
        self.approve_east(p)
        refused(p, "HTTP 403", nb=client("READER"))
        old = export.verify(self.where)
        old["taken_at"] -= 4000
        refused(p, "older than an hour", where=export.save(old, os.path.join(self.tmp, "old")))
        after = graph.Graph(export.snapshot(self.nb))
        self.assertEqual({k: graph.digest(r) for k, r in before.obj.items()}, {k: graph.digest(r) for k, r in after.obj.items()})

    def test_06_netbox_edited_before_and_during(self):
        plan, _ = self.plan(self.where)
        self.approve_east(plan)
        lan = self.key("ipam/prefixes", "lan")
        self.nb.request("PATCH", lan, {"description": "edited"})
        with self.assertRaises(Stop) as e:
            self.apply(plan, self.where)
        self.assertIn("changed since the backup", str(e.exception))
        where = self.backup()
        plan, _ = self.plan(where)
        self.approve_east(plan)
        nb, n = client("ADMIN"), [0]
        real = nb.request

        def meddle(method, path, *a, **kw):
            if method == "DELETE":
                n[0] += 1
                if n[0] == 3:
                    self.nb.request("PATCH", lan, {"description": "edited while deleting"})
            return real(method, path, *a, **kw)
        nb.request = meddle
        with self.assertRaises(Stop) as e:
            self.apply(plan, where, nb=nb)
        self.assertIn("NetBox was changed by admin", str(e.exception))
        self.assertLess(n[0], 5)
        # A half-done cleanup: the other site's routers are out of the bgp_auto model already.
        for d in self.nb.all("dcim/devices"):
            self.assertEqual(value(d["status"]), "active" if d["name"] == "col-1" else "decommissioning")
        r = restore.Restore(self.nb, where, self.said.append)
        r.run(r.select(run=self.log), True, True, self.log + ".restore")
        self.assertEqual(r.problems, [])
        for d in self.nb.all("dcim/devices"):
            self.nb.request("PATCH", "dcim/devices/%d" % d["id"], {"status": "active"})

    # ---- the real thing
    def test_07_cleanup_and_restore_of_a_whole_site(self):
        where = self.backup()
        snap = export.verify(where)
        old = graph.Graph(snap)
        plan, c = self.plan(where)
        self.approve_east(plan)
        self.assertEqual(self.apply(plan, where, write=False), [])
        gone = set(self.apply(plan, where))
        want = set(cleanup.approved_keys(plan))
        self.assertEqual(gone, want)
        left = graph.Graph(export.snapshot(self.nb))
        self.assertFalse(gone & set(left.obj))
        self.assertEqual(set(old.obj) - gone - set(left.obj), set())
        self.assertEqual([d["name"] for d in self.nb.all("dcim/devices")], ["col-1"])
        raw = sessions.fetch(self.nb)
        self.assertEqual([d["name"] for d in raw["devices"]], ["col-1"], "removed routers are out of the inventory, so nothing contacts them")

        r = restore.Restore(self.nb, where, self.said.append)
        keys = r.select(site="east")
        r.run(keys, True, False, self.log + ".restore")
        r2 = restore.Restore(self.nb, where, self.said.append)
        r2.run(r2.select(run=self.log), True, False, self.log + ".restore2")
        self.assertEqual(r.problems + r2.problems, [])
        new = graph.Graph(export.snapshot(self.nb))
        diff = {}
        for k in want:
            if k.startswith("dcim/cable-terminations/"):
                continue            # made by NetBox together with the cable, which is compared
            m = r2.map.get(k)
            self.assertIsNotNone(m, k)
            a, b = graph.canonical(old.obj[k]), graph.canonical(new.obj[m])
            for f in a:
                if json.dumps(self.moved(a[f], r2.map), sort_keys=True) != json.dumps(self.strip(b.get(f)), sort_keys=True) and f != "id" and not f.endswith("_id"):
                    diff.setdefault(f, []).append((k, a[f], b.get(f)))
        self.assertEqual({(f, x[1], x[2]) for f, rows in diff.items() for x in rows}, {("status", "active", "offline")}, diff)
        again = restore.Restore(self.nb, where, self.said.append)
        again.run(again.select(run=self.log))
        self.assertIn("0 to create", self.said[-1])

    def strip(self, x):
        if isinstance(x, list):
            return sorted((self.strip(y) for y in x), key=lambda y: json.dumps(y, sort_keys=True))
        return {k: self.strip(v) for k, v in x.items() if k != "object_id"} if isinstance(x, dict) else x

    def moved(self, x, ids):
        if isinstance(x, str):
            return ids.get(x, x)
        if isinstance(x, list):
            return sorted((self.moved(y, ids) for y in x), key=lambda y: json.dumps(y, sort_keys=True))
        return {k: self.moved(v, ids) for k, v in x.items() if k != "object_id"} if isinstance(x, dict) else x

    # ---- the VM job, with the narrow token and a fake Proxmox
    def test_08_vm_from_netbox(self):
        vms.setup_fields(self.nb, True, self.said.append)
        vms.setup_fields(self.nb, True, self.said.append)
        a, i = seed.Seed(self.nb), self.ids
        self.nb.request("PATCH", self.key("ipam/prefixes", "lan"), {"custom_fields": {"vm_gateway": "192.0.2.1"}})
        vlan = a.add("vlan", "ipam/vlans", vid=30, name="customers", site=i["columbus"])
        vm = a.add("vm", "virtualization/virtual-machines", name="web1", cluster=i["cluster columbus"], status="staged", vcpus=2, memory=2048, disk=20000,
                   custom_fields={"ssh_public_keys": fakes.KEY_CUSTOMER})
        nic = a.add("nic", "virtualization/interfaces", virtual_machine=vm, name="eth0", mode="access", untagged_vlan=vlan)
        a.add("ip", "ipam/ip-addresses", address="192.0.2.60/24", assigned_object_type="virtualization.vminterface", assigned_object_id=nic)
        other = a.add("vm2", "virtualization/virtual-machines", name="not-yours", cluster=i["cluster columbus"], status="active")
        pve = fakes.FakeProxmox().start()
        self.addCleanup(pve.stop)
        fake = type("N", (), {"url": URL, "ca": CA})
        cfg = fakes.site(self.tmp, fake, pve, vms={"settle_minutes": 0}, proxmox={"ca_file": pve.ca}, site={"node": ""})
        timer, st = client("TIMER"), state.State(cfg)
        job = vms.VMs(cfg, timer, st, tuple(int(x) for x in self.nb.status()["netbox-version"].split("-")[0].split(".")[:2]),
                      vms.make_builder(cfg, FileJournal(cfg.path("vms", "")), self.said.append), self.said.append)
        job.read()
        job.tick()
        self.assertEqual((job.alerts, st.d["pending"]), ([], {}))
        row = self.nb.get("virtualization/virtual-machines/%d" % vm)
        self.assertEqual((value(row["status"]), row["custom_fields"]["proxmox_vmid"]), ("active", 20000 + vm))
        c = pve.vms[20000 + vm]["config"]
        self.assertEqual((c["net0"], c["ipconfig0"]), ("virtio,bridge=vmbr0,firewall=1,tag=30", "ip=192.0.2.60/24,gw=192.0.2.1"))
        self.assertIn("customer", c["sshkeys"])
        self.assertNotIn("site%40example", c["sshkeys"])
        for method, path in (("DELETE", "virtualization/virtual-machines/%d" % other), ("PATCH", self.key("dcim/devices", "col-1")), ("DELETE", self.key("ipam/prefixes", "own"))):
            with self.assertRaises(NetBoxError):
                timer.request(method, path, {"name": "x"} if method == "PATCH" else None)

    def test_09_sessions_from_netbox(self):
        """The session half reads this NetBox with the narrow token; the router is a stand-in."""
        for tag in ("bgp-originate",):
            self.assertTrue(self.nb.all("extras/tags", slug=tag))
        raw = sessions.fetch(client("TIMER"))
        view = sessions.View(sessions.strip_comments(sessions.normalise(raw)), {}, "col-1")
        self.assertEqual([s["label"] for s in view.sessions.values()], ["col-peer"])
        own = sessions.node_addresses(client("TIMER"), "col-1")
        self.assertIn("192.0.2.10", own)
        s = next(iter(view.sessions.values()))
        bad, ask = sessions.check_new(s, view, view.peer(s["id"]), own)
        self.assertEqual((bad, ask), ([], []))


if __name__ == "__main__":
    unittest.main(failfast=True)
