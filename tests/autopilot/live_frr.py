#!/usr/bin/env python3
"""The session half of the 10-minute job against a REAL FRR in a network namespace, through the real playbooks.

Uses the lab of tests/frr. Needs root, frr, bird2 and ansible; set FRR_TEST_RPKI_DIR like for tests/frr/live_test.py.
"""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(os.path.dirname(HERE), "frr")]
sys.dont_write_bytecode = True
import fakes  # noqa: E402
import lab  # noqa: E402
from autopilot import deploy, model, sessions, state  # noqa: E402
from autopilot.nbapi import NetBox  # noqa: E402
from autopilot.tick import tick  # noqa: E402

PEER = "plugins/routing/bgp/peer"


class LiveFrr(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="apfrr-")
        os.chmod(cls.tmp, 0o755)
        cls.addClassCleanup(shutil.rmtree, cls.tmp, True)
        # The router starts with three sessions; NetBox marks the others as planned.
        cls.start = {"vultr", "peer", "rs"}
        raw = lab.netbox()
        for p in raw["peers"]:
            if p["name"] not in cls.start and p["scope"]["id"] == 1:
                p["status"] = {"value": "planned"}
            p["enabled"] = True
        cls.F = lab.Island("a", "frr", cls.tmp, raw)
        cls.addClassCleanup(cls.F.down)
        cls.F.up()
        lab.write(cls.F.path("etc", "daemons"), "bgpd=yes\nospfd=yes\nospf6d=yes\nbfdd=yes\nbgpd_options=\"-A 127.0.0.1 -M rpki\"\n", 0o640)
        cls.nb = fakes.FakeNetBox().start()
        cls.addClassCleanup(cls.nb.stop)
        for key, (path, _) in model.endpoints().items():
            for r in raw[key]:
                if key == "anycast_prefixes":
                    r = dict(r, tags=[{"slug": "bgp-anycast"}])
                cls.nb.put(path, r)
        cls.nb.rows["dcim/interfaces"] = []
        cls.nb.put("dcim/interfaces", {"name": "ext0", "device": {"id": 1, "name": "dut"}})
        fakes.ip(cls.nb, lab.DUT_LAN + "/24", ("dcim.interface", 1))
        irr = os.path.join(cls.tmp, "irr-lab.json")
        lab.write(irr, json.dumps(dict(lab.IRR, **{"AS%d" % a: {"4": [], "6": []} for a in (219040, 13030, 35661)})))
        bin_ = os.path.join(cls.tmp, "bin")
        os.makedirs(bin_)
        lab.write(os.path.join(bin_, "systemctl"), "#!/bin/sh\nexit 0\n", 0o755)
        os.environ["PATH"] = bin_ + os.pathsep + os.environ["PATH"]
        v = {"routing_daemon": "frr", "bgp_connection": "local", "ansible_become": False, "bgp_manage_rpki": False, "frr_vty_socket": cls.F.run, "frr_conf_dir": cls.F.etc,
             "bgp_state_dir": cls.F.path("state"), "frr_backup_dir": cls.F.path("backup"), "frr_deploy_bin": os.path.join(bin_, "bgp-auto-frr"),
             "frr_systemd_dir": cls.tmp, "frr_health_settle": 6, "frr_health_wait": 40, "frr_confirm_wait": 30,
             "ansible_remote_tmp": os.path.join(cls.tmp, "at"), "ansible_async_dir": os.path.join(cls.tmp, "async")}
        if cls.F.rpki_dir:
            v["frr_bgpd_check_args"] = ["--moduledir=" + cls.F.rpki_dir]
        cls.cfg = fakes.site(cls.tmp, cls.nb, None, site={"node": "dut", "cluster": ""}, sessions={"irr_file": irr, "ansible_vars": v})
        cls.clock = fakes.Clock()
        cls.dep = deploy.Deployer(cls.cfg)
        s = cls.job()
        good = sessions.strip_comments(sessions.normalise(sessions.fetch(cls.client())))
        view = sessions.View(good, s.policy, "dut")
        got = cls.dep.plan(good, s.irr(view.model["irr_sets"], {}), s.policy)       # not deployed yet: no baseline
        assert got["state"] == "planned" and got["changed"], got
        cls.dep.apply(good, s.irr(view.model["irr_sets"], {}), s.policy)            # the first deploy, by hand
        s.make_baseline(sessions.fetch(cls.client()))

    @classmethod
    def client(cls):
        return NetBox(cls.nb.url, fakes.NB_TOKEN, cls.nb.ca)

    @classmethod
    def job(cls):
        return sessions.Sessions(cls.cfg, cls.client(), state.State(cls.cfg, cls.clock), cls.dep, lambda m: None)

    def tick(self, want=0):
        self.clock.t += 700
        out, err = [], io.StringIO()
        with contextlib.redirect_stderr(err):
            code = tick(self.cfg, self.client(), self.dep, None, out.append, self.clock)
        text = "\n".join(out) + err.getvalue()
        self.assertEqual(code, want, text)
        for p in lab.PASSWORDS.values():
            self.assertNotIn(p, text)
        return text

    def ready(self, name, **kw):
        row = next(r for r in self.nb.rows[PEER] if r["name"] == name)
        return self.nb.put(PEER, dict(row, status={"value": "active"}, **kw))

    def up(self, *names):
        addr = {s[0]: s[2] for s in lab.SESSIONS}
        return lab.wait_for(lambda: all(addr[n] in self.F.counters() for n in names), 40)

    def neighbors(self):
        text = self.F.vtysh("show running-config")
        return {s[0] for s in lab.SESSIONS if "neighbor %s remote-as" % s[2] in text}

    def test_0_untested_frr_version_is_refused(self):
        self.assertTrue(self.up(*self.start))
        d = os.path.join(self.tmp, "otherfrr")
        os.makedirs(d)
        lab.write(os.path.join(d, "vtysh"), "#!/bin/sh\ncase \"$*\" in *'show version'*) echo 'FRRouting 9.9.1 (fixture).' ;; *) exec /usr/bin/vtysh \"$@\" ;; esac\n", 0o755)
        v = self.cfg.sessions["ansible_vars"]
        v["frr_bin_dir"] = d
        try:
            self.ready("cust")
            self.tick()
            self.assertIn("this is FRR 9.9", self.tick(1))
        finally:
            del v["frr_bin_dir"]
        self.assertEqual(self.neighbors(), self.start)

    def test_1_new_customer_comes_up_and_the_others_do_not_notice(self):
        self.assertTrue(self.up(*self.start))
        before = self.F.counters()
        self.assertEqual(self.neighbors(), self.start)
        text = self.tick()          # ready since the test before; the failure there made it wait
        self.assertRegex(text, r"session cust .*(up, \d+ routes accepted|not up)")
        self.assertEqual(self.neighbors(), self.start | {"cust"}, "irr_filter is off, but an import list replaces it")
        self.assertTrue(self.up("cust"))
        after = self.F.counters()
        for a, was in before.items():
            self.assertEqual(was[:2], after[a][:2], "%s was reset" % a)

    def test_2_second_run_does_nothing(self):
        conf = self.F.vtysh("show running-config")
        self.assertNotIn("pending", self.tick())
        self.assertEqual(self.F.vtysh("show running-config"), conf)

    def test_3_transit_waits_for_approval(self):
        self.ready("lsg")
        self.tick()
        self.assertIn("transit policy", self.tick())
        self.assertNotIn("lsg", self.neighbors())
        st = state.State(self.cfg)
        st.approve("session-2-add")
        st.save()
        self.tick()
        self.assertTrue(self.up("lsg"))

    def test_4_hand_edit_on_the_router_blocks(self):
        self.F.vtysh("configure terminal", "ip route 192.0.2.128/25 blackhole")
        self.ready("coll")
        st = state.State(self.cfg)
        self.tick()
        st = state.State(self.cfg)
        st.approve("session-6-add")
        st.save()
        self.assertIn("differs from what was deployed last", self.tick(1))
        self.assertNotIn("coll", self.neighbors())
        self.F.vtysh("configure terminal", "no ip route 192.0.2.128/25 blackhole")

    def test_5_removal_waits_then_works(self):
        rows = self.nb.rows[PEER]
        rows.remove(next(r for r in rows if r["name"] == "cust"))
        self.nb.put(PEER, dict(next(r for r in rows if r["name"] == "coll"), status={"value": "planned"}))
        self.assertIn("stays on the router until you approve", self.tick())
        self.assertIn("cust", self.neighbors())
        st = state.State(self.cfg)
        st.approve("session-5-remove")
        st.save()
        self.tick()
        self.assertEqual(self.neighbors(), self.start | {"lsg"})


if __name__ == "__main__":
    unittest.main(failfast=True)
