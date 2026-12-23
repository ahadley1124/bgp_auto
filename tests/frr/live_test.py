#!/usr/bin/env python3
"""Live test of the FRR support: real FRR 8.4 and BIRD in network namespaces, driven by the real playbook.

  sudo tests/frr/live_test.py [-v] [Test.name ...]        about ten minutes

Needs root, iproute2, bird, FRR with frr-pythontools and its rpki module, and ansible-playbook. Skips itself
otherwise. FRR_TEST_RPKI_DIR=DIR takes FRR's modules from DIR (see docs/FRR.md, "Tests").
The tests in a class build on each other and run in order. IPv6 sessions are played over IPv4 (see lab.py).
"""
import copy
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lab  # noqa: E402
from lab import bf, read, sh, wait_for  # noqa: E402


def why_not():
    if os.geteuid():
        return "needs root"
    for t in ("bird", "birdc", "ip", "unshare", "ansible-playbook", lab.CHROOT + lab.LIB + "/bgpd", lab.CHROOT + lab.LIB + "/frr-reload.py"):
        if not (shutil.which(t) or os.path.exists(t)):
            return "needs " + t
    p = subprocess.run(["ip", "netns", "add", "ftprobe%d" % os.getpid()], stderr=subprocess.DEVNULL)
    if p.returncode:
        return "network namespaces are not available"
    sh("ip", "netns", "del", "ftprobe%d" % os.getpid())
    where = os.environ.get("FRR_TEST_RPKI_DIR") or lab.CHROOT + "/usr/lib/x86_64-linux-gnu/frr/modules"
    if not os.path.exists(os.path.join(where, "bgpd_rpki.so")):
        return "needs FRR's rpki module (package frr-rpki-rtrlib)"
    return None


SKIP = why_not()
SETTLE, WAIT = "6", "40"
NAME = {s[2]: s[0] for s in lab.SESSIONS}
ADDR = {s[0]: s[2] for s in lab.SESSIONS}
BIRD_NAME = {"vultr": "tr_vultr", "lsg": "tr_lsg", "rs": "rs_rs", "peer": "bi_peer", "cust": "cu_cust", "coll": "co_coll",
             "dflt": "tr_dflt", "las": "tr_las", "off": "tr_off"}
DUT_SESSIONS = [s for s in lab.SESSIONS if s[1] == 1 and s[0] != "off"]
OWN = {"45.200.0.0/22", "45.200.2.0/24"}


class Base(unittest.TestCase):
    maxDiff = None
    islands = ()

    @classmethod
    def setUpClass(cls):
        cls.tmp = lab.make_tmp()
        cls.shown = []      # everything a person or a log would get to see
        cls.islands = []
        try:
            cls.build()
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for i in cls.islands:
            i.down()
        if not os.environ.get("FRR_TEST_KEEP"):
            lab.drop_tmp(cls.tmp)

    @classmethod
    def island(cls, *args, **kw):
        i = lab.Island(args[0], args[1], cls.tmp, *args[2:], **{k: v for k, v in kw.items() if k == "fam"})
        cls.islands.append(i)
        return i

    def tool(self, *args):
        out = self.F.tool(*args)
        self.shown.append(out[2])
        return out

    def apply(self, raw=None, *more, **opts):
        path, known = self.F.render(raw, **opts)
        return self.tool("apply", path, "--settle", SETTLE, "--wait", WAIT, *(known + list(more)))

    def running(self):
        return self.F.vtysh("show running-config")

    def established(self, *names):
        up = self.F.counters()
        return all(ADDR.get(n, n) in up for n in names)

    def assert_undisturbed(self, before, after, but=()):
        """Same connection count, no drops, and up since the same moment."""
        for a in before:
            if a in but:
                continue
            self.assertIn(a, after, "%s went down" % NAME.get(a, a))
            self.assertEqual(before[a][:2], after[a][:2], "%s was reset" % NAME.get(a, a))
            self.assertAlmostEqual(before[a][2], after[a][2], delta=2, msg="%s was reset" % NAME.get(a, a))


@unittest.skipIf(SKIP, SKIP)
class Live(Base):
    """BIRD and FRR from the same data, then everything that can happen to a running FRR router."""

    @classmethod
    def build(cls):
        cls.raw = lab.netbox()
        cls.B = cls.island("b", "bird", cls.raw).up()
        cls.F = cls.island("f", "frr", cls.raw).up()
        lab.write(cls.F.path("etc", "daemons"), "bgpd=yes\nospfd=yes\nospf6d=yes\nbfdd=yes\nbgpd_options=\"-A 127.0.0.1 -M rpki\"\n", 0o640)
        cls.bin = os.path.join(cls.tmp, "bin")
        lab.write(os.path.join(cls.bin, "systemctl"), "#!/bin/sh\necho \"$@\" >> %s/systemctl.log\n" % cls.tmp, 0o755)

    def playbook(self, raw=None, *extra, **ev):
        """playbooks/deploy.yml --tags frr against a fake NetBox, for the FRR router only."""
        fixture = os.path.join(self.tmp, "netbox.json")
        lab.write(fixture, json.dumps(raw or self.raw))
        lab.write(os.path.join(self.tmp, "irr.json"), json.dumps(lab.IRR))
        srv = subprocess.Popen([sys.executable, os.path.join(lab.TESTS, "mock_netbox.py"), "--fixture", fixture, "--page", "50"],
                               stdout=subprocess.PIPE, universal_newlines=True)
        try:
            url = "http://127.0.0.1:%s" % srv.stdout.readline().strip()
            v = {"netbox_model_irr_file": os.path.join(self.tmp, "irr.json"), "netbox_model_work_dir": os.path.join(self.tmp, "work"),
                 "bgp_connection": "local", "ansible_become": False, "bgp_mesh": False, "bgp_manage_rpki": False, "bgp_limit": "dut",
                 "routing_daemon": "frr", "frr_vty_socket": self.F.run, "frr_conf_dir": self.F.etc, "bgp_state_dir": self.F.path("state"),
                 "frr_backup_dir": self.F.path("backup"), "frr_deploy_bin": os.path.join(self.bin, "bgp-auto-frr"),
                 "frr_systemd_dir": self.tmp, "frr_bin_dir": self.F.bindir, "frr_lib_dir": self.F.libdir,
                 "frr_reload_script": self.F.reload_script, "frr_root": lab.CHROOT or "/", "frr_install": False, "frr_health_settle": int(SETTLE), "frr_health_wait": int(WAIT), "frr_confirm_wait": 30}
            if self.F.rpki_dir:
                v["frr_bgpd_check_args"] = ["--moduledir=" + self.F.rpki_dir]
            v.update(ev)
            env = dict(self.F.env(), NETBOX_URL=url, NETBOX_TOKEN="testtoken", ANSIBLE_FORCE_COLOR="0", ANSIBLE_NOCOWS="1",
                       ANSIBLE_CONFIG=os.path.join(lab.ROOT, "ansible.cfg"), PATH=self.bin + os.pathsep + os.environ["PATH"],
                       ANSIBLE_LOCAL_TEMP=os.path.join(self.tmp, "at"), ANSIBLE_REMOTE_TEMP=os.path.join(self.tmp, "at"),
                       ANSIBLE_ASYNC_DIR=os.path.join(self.tmp, "async"))
            p = subprocess.run(["ansible-playbook", "-i", "localhost,", os.path.join(lab.ROOT, "playbooks", "deploy.yml"), "--tags", "frr",
                                "-e", json.dumps(v)] + list(extra), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               universal_newlines=True, env=env, cwd=lab.ROOT)
            self.shown.append(p.stdout)
            return p.returncode, p.stdout
        finally:
            srv.terminate()
            srv.wait()
            srv.stdout.close()

    def disk(self):
        return read(os.path.join(self.F.etc, "frr.conf"))

    # ---- first deploy
    def test_01_invalid_config_never_reaches_the_router(self):
        path, known = self.F.render()
        text = read(path)
        before = self.running()
        for good, bad in ((" remote-as 6447", " remote-as 99999999999"), ("permit 45.200.0.0/22 le 24", "permit 45.200.0.0/22 le 99"),
                          (" set local-preference 90", " set local-preference fast")):
            self.assertIn(good, text)
            lab.write(path, text.replace(good, bad))
            code, out, _ = self.tool("apply", path, *known)
            self.assertEqual((code, out["state"]), (2, "refused"), out)
        self.assertEqual(self.running(), before)

    def test_02_check_mode_changes_nothing(self):
        before, disk = self.running(), self.disk()
        code, out = self.playbook(None, "--check")
        self.assertEqual(code, 0, out[-3000:])
        self.assertIn("neighbor 203.0.113.103 remote-as 24381", out, "the diff is shown")
        self.assertEqual((self.running(), self.disk()), (before, disk))
        self.assertEqual(os.listdir(self.F.path("state")), ["frr.lock"], "left by the test before this one")
        self.assertEqual(os.listdir(self.F.path("backup")), [])

    def test_03_first_deploy(self):
        code, out = self.playbook()
        self.assertEqual(code, 0, out[-4000:])
        want = [s[0] for s in DUT_SESSIONS] + ["10.255.255.2", "10.255.255.3"]
        self.assertTrue(wait_for(lambda: self.established(*want), 60), self.F.vtysh("show bgp ipv4 summary"))
        self.assertIn("bgp ebgp-requires-policy", self.disk())
        self.assertEqual(os.stat(os.path.join(self.F.etc, "frr.conf")).st_mode & 0o777, 0o640)
        calls = read(os.path.join(self.tmp, "systemctl.log"))
        self.assertIn("enable --now bgp-auto-frr-rpki.timer", calls)
        self.assertNotIn("restart", calls)
        time.sleep(3)

    def test_04_second_deploy_changes_nothing(self):
        before = self.F.counters()
        code, out = self.playbook()
        self.assertEqual(code, 0, out[-3000:])
        self.assertRegex(out, r"dut +: ok=\d+ +changed=0 ")
        self.assert_undisturbed(before, self.F.counters())

    def test_05_a_restart_needs_permission(self):
        path = os.path.join(self.F.etc, "daemons")
        good, log = read(path), os.path.join(self.tmp, "systemctl.log")
        lab.write(path, good.replace(" -M rpki", ""), 0o640)
        code, out = self.playbook()
        self.assertNotEqual(code, 0)
        self.assertIn("frr_allow_restart=true", out)
        self.assertNotIn("restart", read(log))
        self.assertNotIn("rpki", read(path))
        code, out = self.playbook(frr_allow_restart=True)   # systemctl is a stub here: nothing really restarts
        self.assertEqual(code, 0, out[-3000:])
        self.assertIn("restart frr", read(log))
        self.assertEqual(read(path), good)

    # ---- same policy as BIRD
    def test_10_accepts_exactly_what_bird_accepts(self):
        frr = self.F.frr_routes(NAME)
        self.assertEqual(frr["rs"]["26.5.0.0/24"]["std"], [(65535, 666), (65535, 65281)], "documented FRR behaviour")
        for s in DUT_SESSIONS:
            bird = self.B.bird_routes("dut", BIRD_NAME[s[0]])
            # BIRD itself refuses to announce 224.0.0.0/3, so the outside never sends that one
            want = {r[0] for r in lab.ROUTES[4] if lab.accepted(s, r, 4)}
            with self.subTest(session=s[0]):
                self.assertEqual(set(frr[s[0]]), want, "FRR against the policy")
                self.assertEqual(set(bird), want, "BIRD against the policy")
                self.assertEqual(lab.no_extra_no_export(frr[s[0]]), bird, "path, local-pref and communities")
        self.assertEqual(frr["rs"]["26.1.0.0/24"]["lp"], 0, "graceful shutdown")
        self.assertEqual(frr["rs"]["26.3.0.0/24"]["large"], [(174, 1, 1), (17290, 1000, 2), (17290, 1100, 2), (17290, 2000, 1)], "forged tags are gone")
        self.assertIn((17290, 1100, 1), frr["rs"]["8.8.8.0/24"]["large"], "RPKI valid")

    def test_11_exports_exactly_what_bird_exports(self):
        for s in DUT_SESSIONS:
            f, bd = (lab.same_choice(i.bird_routes("ext-" + s[0], "dut")) for i in (self.F, self.B))
            if s[0] == "coll":
                self.assertIn("26.5.0.0/24", bd)
                self.assertNotIn("26.5.0.0/24", f, "FRR marks blackhole routes no-export, so they stay inside")
                del bd["26.5.0.0/24"]
            with self.subTest(session=s[0]):
                self.assertEqual({p: (r["path"], r["std"], r["large"]) for p, r in f.items()},
                                 {p: (r["path"], r["std"], r["large"]) for p, r in bd.items()})
                if s[0] == "coll":
                    self.assertGreater(len(f), 20, "the collector gets the whole view")
                    self.assertNotIn("0.0.0.0/0", f)
                else:
                    self.assertEqual(set(f), OWN, "nobody else gets anything but our own prefixes")
        f = {n: self.F.bird_routes("ext-" + n, "dut") for n in ("lsg", "dflt", "las", "vultr")}
        self.assertEqual(f["vultr"]["45.200.0.0/22"]["path"], "17290")
        self.assertEqual(f["lsg"]["45.200.0.0/22"]["path"], "17290 17290 17290", "prepend 2")
        self.assertEqual(f["las"]["45.200.0.0/22"]["path"], "40064 40064", "local AS and prepend 1")
        self.assertEqual(f["dflt"]["45.200.0.0/22"]["std"], [(65535, 0)], "graceful shutdown")
        self.assertEqual(f["dflt"]["45.200.2.0/24"]["path"], "17290 17290", "anycast prepend")
        self.assertEqual(f["dflt"]["45.200.2.0/24"]["std"], [(64601, 3356), (65535, 0), (65535, 666)])
        self.assertEqual(f["dflt"]["45.200.2.0/24"]["large"], [(20473, 6001, 3356)])

    def test_12_ibgp(self):
        for node in ("nl", "ix"):
            f, bd = (lab.no_extra_no_export(lab.same_choice(i.bird_routes(node, "ibgp4_dut"))) for i in (self.F, self.B))
            # BIRD's `export all` also sends OSPF and on-link routes. FRR sends BGP routes only (and passes on BIRD's).
            f, bd = ({p: r for p, r in x.items() if not p.startswith(("10.25", "169.254."))} for x in (f, bd))
            self.assertEqual(f, bd, node)
            self.assertIn("4.4.0.0/16", f)
            raw = self.F.birdc(node, "show", "route", "all", "protocol", "ibgp4_dut")
            self.assertEqual(set(re.findall(r"BGP.next_hop: (\S+)", raw)), {"10.255.255.1"}, "next-hop-self")
        self.assertIn("8.8.8.0/24", self.F.bird_routes("ix", "ibgp4_dut"))
        only_nl = [p for p, r in self.F.bird_routes("ix", "ibgp4_dut").items() if r["path"].startswith("218995")]
        self.assertEqual(only_nl, [p for p, r in self.B.bird_routes("ix", "ibgp4_dut").items() if r["path"].startswith("218995")])
        # An on-link neighbor route that a BIRD router sends over iBGP must not get into the kernel
        self.assertNotIn("169.254.7", self.F.ns("dut", "ip", "route"))

    def leaks(self, name):
        got = set(re.findall(r"dut\.ipv4 > (?:added|updated)\S*(?: \[best\])? (\S+)", self.F.ext_log(name)))
        return got - OWN

    def test_13_nothing_leaked_at_any_moment(self):
        for s in DUT_SESSIONS:
            if s[0] != "coll":
                self.assertEqual(self.leaks(s[0]), set(), s[0])
                self.assertIn("dut.ipv4 > added", self.F.ext_log(s[0]))

    # ---- changes on a running router
    def test_20_adding_a_session_leaves_the_others_alone(self):
        off = [s for s in lab.SESSIONS if s[0] == "off"][0]
        self.F.ext_start(off)          # announces everything, good and bad, from the first second
        before = self.F.counters()
        self.raw["peers"][8]["status"] = {"value": "active"}
        seen, stop = set(), threading.Event()

        def look():
            while not stop.is_set():
                for prefix, paths in (self.F.vj("show bgp ipv4 unicast json").get("routes") or {}).items():
                    if any(p.get("peerId") == off[2] for p in paths):
                        seen.add(prefix)
        t = threading.Thread(target=look)
        t.start()
        code, out = self.playbook(self.raw)
        self.assertTrue(wait_for(lambda: self.established("off"), 40))
        time.sleep(3)
        stop.set()
        t.join()
        self.assertEqual(code, 0, out[-3000:])
        self.assert_undisturbed(before, self.F.counters())
        want = {r[0] for r in lab.ROUTES[4] if lab.accepted(off, r, 4)}
        self.assertEqual(seen, want, "bad routes were never in the table, not even at the start")
        self.assertEqual(self.leaks("off"), set())
        self.assertEqual(set(self.F.bird_routes("ext-off", "dut")), OWN)

    def test_21_policy_change_without_reset_or_withdrawal(self):
        before = self.F.counters()
        marks = {n: len(self.F.ext_log(n)) for n in ("lsg", "vultr", "rs")}
        self.raw["peers"][1]["custom_fields"].update(local_pref=150, export_prepend=3)
        code, out, _ = self.apply(self.raw)
        self.assertEqual((code, out["state"], out["reset"]), (0, "applied", []), out)
        self.assert_undisturbed(before, self.F.counters())
        self.assertEqual(self.F.frr_routes(NAME)["lsg"]["12.0.0.0/8"]["lp"], 150)
        self.assertEqual(self.F.bird_routes("ext-lsg", "dut")["45.200.0.0/22"]["path"], "17290 17290 17290 17290")
        for n, m in marks.items():
            self.assertNotIn("removed", self.F.ext_log(n)[m:], "our prefixes were withdrawn from %s for a moment" % n)

    def test_22_bad_change_goes_back_by_itself(self):
        before, running, disk = self.F.counters(), self.running(), self.disk()
        raw = copy.deepcopy(self.raw)
        raw["peers"][0]["password"] = "fixture-pass-wrong"
        code, out = self.playbook(raw, frr_health_wait=15)
        self.assertNotEqual(code, 0)
        self.assertIn("the previous config is back", out)
        self.assertIn("169.254.169.254", out)
        self.assertEqual(self.running(), running)
        self.assertEqual(self.disk(), disk)
        self.assertTrue(self.established("vultr"), "the session is up again with the old password")
        self.assert_undisturbed(before, self.F.counters(), but=[ADDR["vultr"]])

    def test_23_unmanaged_config_is_refused_by_name(self):
        self.F.vtysh("configure", "router bgp 17290", "neighbor 203.0.113.200 remote-as 64999", "neighbor 203.0.113.200 description by hand",
                     "neighbor 203.0.113.200 password fixture-pass-byhand", "exit", "ip route 198.51.100.77/32 Null0")
        running = self.running()
        code, out = self.playbook(self.raw)
        self.assertNotEqual(code, 0)
        for text in ("203.0.113.200 AS64999 (by hand)", "ip route 198.51.100.77/32 Null0", "allow_unmanaged_removal"):
            self.assertIn(text, out)
        self.assertEqual(self.running(), running)
        # the static route is adopted, the session is dropped on purpose
        before = self.F.counters()
        code, out, _ = self.apply(self.raw, extra_config="ip route 198.51.100.77/32 Null0")
        self.assertEqual(code, 2)
        self.assertNotIn("198.51.100.77", out["error"])
        code, out, _ = self.apply(self.raw, "--allow-unmanaged-removal", extra_config="ip route 198.51.100.77/32 Null0")
        self.assertEqual((code, out["state"], out["removes"]), (0, "applied", ["203.0.113.200 AS64999 (by hand)"]), out)
        self.assertNotIn("203.0.113.200", self.running())
        self.assertIn("ip route 198.51.100.77/32 Null0", self.running())
        # what an earlier run wrote may go without the flag
        code, out, _ = self.apply(self.raw)
        self.assertEqual((code, out["state"]), (0, "applied"), out)
        self.assertNotIn("198.51.100.77", self.running())
        self.assert_undisturbed(before, self.F.counters())

    def test_24_session_that_is_offline_in_netbox_goes(self):
        before = self.F.counters()
        gone = copy.deepcopy(self.raw)
        gone["peers"] = [p for p in gone["peers"] if p["name"] != "off"]
        code, out, _ = self.apply(gone)
        self.assertEqual(code, 2, "deleted from NetBox altogether: refused")
        self.assertIn(ADDR["off"], out["error"])
        self.raw["peers"][8]["status"] = {"value": "offline"}
        code, out, _ = self.apply(self.raw)
        self.assertEqual((code, out["state"]), (0, "applied"), out)
        self.assertNotIn(ADDR["off"], self.F.counters())
        self.assert_undisturbed(before, self.F.counters(), but=[ADDR["off"]])

    def changed(self):
        raw = copy.deepcopy(self.raw)
        raw["peers"][2]["custom_fields"]["local_pref"] = 210
        return raw

    def test_25_change_nobody_confirms_goes_back(self):
        before, running, disk = self.F.counters(), self.running(), self.disk()
        code, out, _ = self.apply(self.changed(), "--confirm-wait", "3", "--run", "r25")
        self.assertEqual((code, out["state"]), (3, "rolled-back"), out)
        self.assertIn("nobody confirmed", out["error"])
        self.assertEqual((self.running(), self.disk()), (running, disk))
        self.assert_undisturbed(before, self.F.counters())

    def start(self, *more):
        path, known = self.F.render(self.changed())
        p = subprocess.Popen([sys.executable, lab.TOOL, "apply", path, "--settle", "20", "--wait", "40"] + known + list(more)
                             + self.F.tool_args(), env=self.F.env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        status = self.F.path("state", "frr-status.json")
        self.assertTrue(wait_for(lambda: json.loads(read(status))["state"] == "watching", 30))
        return p

    def test_26_interrupted_runs(self):
        before, running, disk = self.F.counters(), self.running(), self.disk()
        p = self.start()
        self.assertNotEqual(self.running(), running)
        code, out, _ = self.apply(self.raw)
        self.assertEqual(code, 2)
        self.assertIn("another bgp-auto-frr is running", out["error"])
        p.send_signal(signal.SIGHUP)       # the SSH session is gone: carry on
        time.sleep(1)
        self.assertIsNone(p.poll())
        p.send_signal(signal.SIGTERM)
        out, err = p.communicate(timeout=60)
        self.assertEqual(json.loads(out.splitlines()[-1])["state"], "rolled-back", err)
        self.assertEqual((p.returncode, self.running(), self.disk()), (3, running, disk))
        # the router lost power: FRR comes back with the old file, and the next run asks someone to look
        path = self.F.path("state", "frr-status.json")
        lab.write(path, json.dumps(dict(json.loads(read(path)), state="watching")))
        code, out, _ = self.apply(self.raw)
        self.assertEqual(code, 2)
        self.assertIn("cut off in the middle", out["error"])
        code, out, _ = self.tool("rollback", "--settle", SETTLE)
        self.assertEqual((code, out["state"]), (0, "restored"), out)
        self.assertEqual(self.running(), running)
        code, out, _ = self.apply(self.raw)
        self.assertEqual((code, out["state"]), (0, "unchanged"), out)
        self.assert_undisturbed(before, self.F.counters())

    # ---- behaviour of a running router
    def test_30_roa_changes_and_a_late_validator(self):
        self.assertNotIn("1.1.1.0/24", self.F.frr_routes(NAME)["vultr"])
        roas = self.F.path("roas.json")
        lab.write(roas, json.dumps([r if r[0] != "1.1.1.0/24" else ["1.1.1.0/24", 24, 15169] for r in lab.ROAS]))
        pid = [x for x in sh("ip", "netns", "pids", self.F.prefix + "dut").split()
               if "rtr.py" in read("/proc/%s/cmdline" % x)]
        for x in pid:
            os.kill(int(x), signal.SIGHUP)
        time.sleep(3)
        self.assertNotIn("1.1.1.0/24", self.F.frr_routes(NAME)["vultr"], "FRR does not notice a corrected ROA")
        self.assertEqual(self.tool("rpki-check")[1]["changed"], True, "first look since the deploy")
        self.assertTrue(wait_for(lambda: "1.1.1.0/24" in self.F.frr_routes(NAME)["vultr"], 10), "the routine re-check does")
        lab.write(roas, json.dumps(lab.ROAS))
        for x in pid:
            os.kill(int(x), signal.SIGHUP)
        self.assertTrue(wait_for(lambda: "1.1.1.0/24" not in self.F.frr_routes(NAME)["vultr"], 30), "a route that turns invalid goes at once")
        # bgpd restarts while the validator is down: everything is unknown and accepted, as with BIRD
        for x in pid:
            os.kill(int(x), signal.SIGTERM)
        os.kill(int(read(os.path.join(self.F.run, "bgpd.pid"))), signal.SIGTERM)
        self.assertTrue(wait_for(lambda: not os.path.exists(os.path.join(self.F.run, "bgpd.vty")) or
                                 subprocess.run([self.F.bindir + "/vtysh", "--vty_socket", self.F.run, "-d", "bgpd", "-c", "show version"],
                                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode, 20))
        if os.path.exists(os.path.join(self.F.run, "bgpd.vty")):
            os.unlink(os.path.join(self.F.run, "bgpd.vty"))
        self.F.start_daemon("bgpd")
        self.F.vtysh_file(os.path.join(self.F.etc, "frr.conf"))
        self.assertTrue(wait_for(lambda: "1.1.1.0/24" in self.F.frr_routes(NAME)["vultr"], 60))
        self.assertEqual(self.tool("rpki-check")[1]["changed"], False)
        self.F.vtysh("configure", "rpki", "rpki retry_interval 1", "exit")
        self.F.vtysh("rpki reset", check=False)
        self.F.spawn("dut", sys.executable, os.path.join(lab.HERE, "rtr.py"), roas, "3323")
        self.F.vtysh("rpki reset", check=False)
        self.assertTrue(wait_for(lambda: self.F.vtysh("show rpki cache-connection").startswith("Connected"), 40))
        before = self.F.counters()
        self.assertEqual(self.tool("rpki-check")[1]["changed"], True)
        self.assertTrue(wait_for(lambda: "1.1.1.0/24" not in self.F.frr_routes(NAME)["vultr"], 10), "the timer's check removes it")
        self.assertEqual(self.tool("rpki-check")[1]["changed"], False, "once is enough")
        self.assertEqual(self.tool("rpki-check", "--recheck", "0")[1]["changed"], True)
        self.assert_undisturbed(before, self.F.counters())
        self.F.vtysh("configure", "rpki", "rpki retry_interval 90", "exit")

    def test_31_max_prefix_stops_only_the_leaking_session(self):
        self.assertTrue(wait_for(lambda: self.established(*[s[0] for s in DUT_SESSIONS]), 60))
        before = self.F.counters()
        flood = [("5.%d.%d.0/24" % (100 + i // 256, i % 256), [15169], [], [], lab.OK) for i in range(210)]
        self.F.ext_reload("cust", routes=flood)
        self.assertTrue(wait_for(lambda: not self.established("cust"), 30))
        time.sleep(5)
        self.assertFalse(self.established("cust"), "stays down until someone looks")
        self.assert_undisturbed(before, self.F.counters(), but=[ADDR["cust"]])
        self.assertEqual(self.tool("plan", *self.args_for_plan())[1]["changed"], False)
        self.F.ext_reload("cust")
        self.F.vtysh("clear bgp ipv4 unicast %s" % ADDR["cust"])
        self.assertTrue(wait_for(lambda: self.established("cust"), 40))

    def args_for_plan(self):
        path, known = self.F.render(self.raw)
        return [path] + known

    # ---- secrets
    def test_40_password_rotation(self):
        new = "fixture-pass-rotated-7"
        before = self.F.counters()
        self.raw["peers"][1]["password"] = new
        argv, stop = set(), threading.Event()

        def spy():
            while not stop.is_set():
                for pid in os.listdir("/proc"):
                    if pid.isdigit():
                        try:
                            argv.add(read("/proc/%s/cmdline" % pid))
                        except OSError:
                            pass
        t = threading.Thread(target=spy)
        t.start()
        try:
            self.F.ext_reload("lsg", password=new)
            code, out, _ = self.apply(self.raw)
        finally:
            stop.set()
            t.join()
        self.assertEqual((code, out["state"]), (0, "applied"), out)
        self.assertEqual(out["resets"], ["203.0.113.102 (password changes)"])
        self.assertIn("password <hidden>", out["diff"])
        self.assertTrue(wait_for(lambda: self.established("lsg"), 40))
        self.assert_undisturbed(before, self.F.counters(), but=[ADDR["lsg"]])
        self.assertTrue(any("frr-reload" in a for a in argv), "the spy saw the reload")
        self.assertFalse([a for a in argv if "fixture-pass-" in a], "a password was on a command line")

    def test_41_passwords_are_nowhere_to_be_read(self):
        self.assertGreater(len(self.shown), 20)
        for text in self.shown:
            self.assertNotIn("fixture-pass-", text)
        for name in os.listdir(self.F.run):
            if name.endswith(".log"):
                self.assertNotIn("fixture-pass-", read(os.path.join(self.F.run, name)), name)
        for top, _, files in os.walk(self.tmp):
            for name in files:
                path = os.path.join(top, name)
                if os.path.commonpath([top, self.F.path()]) != self.F.path() and name not in ("netbox.json",) and "/b/" not in path + "/":
                    self.assertNotIn("fixture-pass-", read(path), path)
        for top in ("state", "backup"):
            for d, _, files in os.walk(self.F.path(top)):
                for name in files:
                    path = os.path.join(d, name)
                    if "fixture-pass-" in read(path):
                        self.assertTrue(name.endswith(".conf"), path)
                        self.assertEqual(os.stat(path).st_mode & 0o077, 0, "%s is readable by others" % path)
        for d in (tempfile.gettempdir(), self.F.path("state")):
            self.assertEqual([x for x in os.listdir(d) if x.startswith("bgp-auto-frr")], [], "work directories are removed")


@unittest.skipIf(SKIP, SKIP)
class V6Policy(Base):
    """The IPv6 filters, exercised over IPv4 sessions so that it also runs where the kernel has no IPv6."""

    @classmethod
    def build(cls):
        rows = [r for r in lab.SESSIONS if r[1] == 1 and r[0] != "off"]
        cls.v6 = {r[0]: "2001:db8:1::%d" % i for i, r in enumerate(rows, 1)}
        v6rows = []
        for r in lab.SESSIONS:
            cf = dict(r[6])
            if cf.get("import_prefix_list"):
                cf["import_prefix_list"] = "CUST-V6"
            v6rows.append((r[0], r[1], cls.v6[r[0]] if r[0] in cls.v6 else "2001:db8:2::%d" % len(v6rows), r[3], r[4], r[5], cf))
        cls.raw = lab.netbox(v6rows)
        cls.B = cls.island("b6", "bird", cls.raw, fam=6)
        real = cls.B.bird_dut

        def bird():
            conf = real()
            path = os.path.join(os.path.dirname(conf), "generated", "70-ebgp.conf")
            text = cls.over_v4(read(path), "2001:db8:1::10").replace("    ipv6 {\n        import", "    ipv6 {\n        gateway recursive;\n        import")
            text = re.sub(r"(neighbor \S+ as \d+;)(?!\n    multihop)", r"\1\n    multihop 2;", text)
            text = re.sub(r"protocol static static_nbr6 \{.*?\n\}\n", "", text, flags=re.S)
            lab.write(path, text)
            return conf
        cls.B.bird_dut = bird
        cls.B.up()
        cls.F = cls.island("f6", "frr", cls.raw, fam=6).up()

    @classmethod
    def over_v4(cls, text, local):
        for name, a in sorted(cls.v6.items(), key=lambda x: -len(x[1])):
            text = re.sub(re.escape(a) + r"(?![0-9a-f:])", ADDR[name], text)
        return text.replace(local, lab.DUT_LAN)

    def test_1_accepts_exactly_what_bird_accepts(self):
        path, known = self.F.render()
        text = self.over_v4(read(path), "2001:db8:1::10")
        lab.write(path, re.sub(r"ipv6 route %s/128 .*\n" % re.escape(ADDR["vultr"]), "ip route %s/32 ext0\n" % ADDR["vultr"], text))
        code, out, _ = self.tool("apply", path, "--settle", SETTLE, "--wait", WAIT, *known)
        self.assertEqual(code, 0, out)
        names = {ADDR[n]: n for n in self.v6}
        self.assertTrue(wait_for(lambda: len(set(self.F.counters()) & set(names)) == len(names), 60), self.F.vtysh("show bgp ipv6 summary"))
        time.sleep(3)
        frr = self.F.frr_routes(names)
        for s in DUT_SESSIONS:
            want = {r[0] for r in lab.ROUTES[6] if lab.accepted(s, r, 6)}
            bird = self.B.bird_routes("dut", BIRD_NAME[s[0]], "table", "master6")
            with self.subTest(session=s[0]):
                self.assertEqual(set(frr[s[0]]), want, "FRR against the policy")
                self.assertEqual(set(bird), want, "BIRD against the policy")
                self.assertEqual(lab.no_extra_no_export(frr[s[0]]), bird, "path, local-pref and communities")


class Spy(object):
    """Every command line that was visible while it ran."""

    def __enter__(self):
        self.argv, self.stop = set(), threading.Event()
        self.thread = threading.Thread(target=self.look)
        self.thread.start()
        return self

    def look(self):
        while not self.stop.is_set():
            for pid in os.listdir("/proc"):
                if pid.isdigit():
                    try:
                        self.argv.add(read("/proc/%s/cmdline" % pid))
                    except OSError:
                        pass

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join()


@unittest.skipIf(SKIP, SKIP)
class Trouble(Base):
    """The ways a run can break off, and what the router is left with."""

    @classmethod
    def build(cls):
        cls.raw = lab.netbox([s for s in lab.SESSIONS if s[0] in ("lsg", "rs", "nlup")])
        cls.F = cls.island("x", "frr", cls.raw).up()

    def setUp(self):
        code, out, _ = self.apply(self.raw)
        self.assertEqual(code, 0, out)
        self.assertTrue(wait_for(lambda: self.established("lsg", "rs", "10.255.255.2"), 60))
        self.before, self.was = self.F.counters(), (self.running(), read(os.path.join(self.F.etc, "frr.conf")))

    def now(self):
        return self.running(), read(os.path.join(self.F.etc, "frr.conf"))

    def changed(self):
        raw = copy.deepcopy(self.raw)
        raw["peers"][0]["custom_fields"].update(export_prepend=3, local_pref=150)
        return raw

    def status(self):
        try:
            return json.loads(read(self.F.path("state", "frr-status.json")))["state"]
        except (OSError, ValueError):
            return ""

    def start(self, *more, **kw):
        path, known = self.F.render(self.changed())
        p = subprocess.Popen([sys.executable, lab.TOOL, "apply", path, "--settle", "10", "--wait", "30"] + known + list(more) + self.F.tool_args(),
                             env=self.F.env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, start_new_session=True)
        self.assertTrue(wait_for(lambda: self.status() == kw.get("until", "watching"), 40, 0.05))
        return p

    def leaks(self, name):
        return set(re.findall(r"dut\.ipv4 > (?:added|updated)\S*(?: \[best\])? (\S+)", self.F.ext_log(name))) - OWN

    def test_1_half_deleted_filters_are_not_used(self):
        """frr-reload.py deletes the old filters entry by entry. Stopped there, a rollback finds a route-map whose
        first entries, the ones that reject, are gone."""
        code, out, _ = self.apply(self.changed())
        self.assertEqual((code, out["state"]), (0, "applied"), out)
        saved = read(os.path.join(out["backup"], "running.conf"))
        rest = re.findall(r"^route-map EXP_tr_lsg-.*?^exit$", saved, re.S | re.M)[3:]
        self.assertTrue(rest and " deny " not in rest[0], rest)
        lab.write(self.F.path("half.conf"), "\n".join(rest) + "\n")
        self.F.vtysh_file(self.F.path("half.conf"))
        code, out, _ = self.tool("rollback", "--settle", SETTLE)
        self.assertEqual((code, out["state"]), (0, "restored"), out)
        self.assertEqual(self.leaks("lsg"), set(), "the full table went to a transit")
        self.assertEqual(self.now(), self.was)
        self.assert_undisturbed(self.before, self.F.counters())

    def test_2_killed_while_watching(self):
        p = self.start("--run", "k2")
        os.killpg(p.pid, signal.SIGKILL)
        p.communicate()
        self.assertTrue(wait_for(lambda: self.status() == "rolled-back", 60), self.status())
        self.assertEqual(self.now(), self.was)
        code, out, _ = self.tool("await", "k2", "--final", "--wait", "5")
        self.assertEqual((out["state"], out["error"]), ("rolled-back", "the deploy process was killed"))
        self.assert_undisturbed(self.before, self.F.counters())

    def test_3_killed_while_changing(self):
        p = self.start(until="applying")
        self.assertTrue(wait_for(lambda: self.running() != self.was[0], 20, 0.05))
        os.killpg(p.pid, signal.SIGKILL)
        p.communicate()
        self.assertTrue(wait_for(lambda: self.status() == "rolled-back", 90), self.status())
        self.assertEqual(self.now(), self.was)
        self.assertEqual(self.leaks("lsg"), set())
        self.assert_undisturbed(self.before, self.F.counters())
        self.assertEqual([x for x in os.listdir(self.F.path("state")) if x.startswith("bgp-auto-frr")], [])

    def test_4_disk_full(self):
        state = self.F.path("state")
        shutil.rmtree(state)
        os.makedirs(state)
        sh("mount", "-t", "tmpfs", "-o", "size=4m", "none", state)
        self.addCleanup(sh, "umount", state)
        p = self.start("--confirm-wait", "2")
        stop = threading.Event()

        def fill():  # takes every byte that becomes free
            n = 0
            while not stop.is_set():
                n += 1
                try:
                    with open(os.path.join(state, "junk%d" % n), "wb", buffering=0) as f:
                        while True:
                            f.write(b"x" * 4096)
                except OSError:
                    time.sleep(0.01)
        t = threading.Thread(target=fill)
        t.start()
        try:
            out, err = p.communicate(timeout=120)
        finally:
            stop.set()
            t.join()
        self.assertEqual(self.now(), self.was, err)
        out = json.loads(out.splitlines()[-1])
        self.assertEqual((p.returncode, out["state"]), (3, "rolled-back"), err)
        self.assert_undisturbed(self.before, self.F.counters())
        # and with no room to begin with nothing is touched
        path, known = self.F.render(self.changed())
        for name in os.listdir(state):
            if name.startswith("junk"):
                os.unlink(os.path.join(state, name))
        with open(os.path.join(state, "junk"), "wb") as f:
            f.write(b"x" * (3 << 20) + b"x" * (300 << 10))
        code, out, _ = self.tool("apply", path, *known)
        self.assertEqual((code, out["state"]), (2, "refused"), out)
        self.assertIn("not enough free space", out["error"])
        self.assertEqual(self.now(), self.was)

    def test_5_second_address_family_is_not_dropped_silently(self):
        self.F.vtysh("configure", "router bgp 17290", "address-family ipv6 unicast", "neighbor %s activate" % ADDR["rs"])
        code, out, _ = self.apply(self.raw)
        self.assertEqual(code, 2, out)
        self.assertIn("its `address-family ipv6 unicast`", out["error"])


HAND_WRITTEN = """frr defaults traditional
log syslog informational
ip prefix-list MINE seq 5 permit 45.200.0.0/22
route-map ALL permit 10
exit
route-map TO-UP permit 10
 match ip address prefix-list MINE
exit
ip route 45.200.0.0/22 Null0
router bgp 17290
 bgp router-id 10.255.255.1
 no bgp ebgp-requires-policy
 neighbor UPSTREAMS peer-group
 neighbor OLD peer-group
 neighbor OLD password fixture-pass-group
 neighbor 203.0.113.102 remote-as 205941
 neighbor 203.0.113.102 password %s
 neighbor 203.0.113.102 update-source 203.0.113.10
 neighbor 203.0.113.103 remote-as 24381
 neighbor 203.0.113.103 update-source 203.0.113.10
 neighbor 203.0.113.107 remote-as 34927
 neighbor 203.0.113.107 peer-group UPSTREAMS
 address-family ipv4 unicast
  network 45.200.0.0/22
  neighbor 203.0.113.102 route-map ALL in
  neighbor 203.0.113.102 route-map TO-UP out
 exit-address-family
exit
""" % lab.PASSWORDS["lsg"]


@unittest.skipIf(SKIP, SKIP)
class TakeOver(Base):
    """A router with a config someone wrote by hand becomes managed."""

    @classmethod
    def build(cls):
        cls.raw = lab.netbox([s for s in lab.SESSIONS if s[0] in ("lsg", "rs", "dflt", "nlup")])
        cls.F = cls.island("t", "frr", cls.raw)
        cls.F.model = lab.build(cls.raw, {"ibgp_bfd": True})
        cls.F.up(frr_start=HAND_WRITTEN)

    def render(self):
        r = bf.frr_render(self.F.model["nodes"]["dut"], lab.IRR, {"frr_version": lab.VERSION})
        self.assertEqual(r["errors"], [])
        lab.write(self.F.path("new.conf"), r["config"])
        return self.F.path("new.conf")

    def test_1_take_over(self):
        self.assertTrue(wait_for(lambda: self.established("lsg", "rs", "dflt"), 60))
        before, host = self.F.counters(), re.search(r"^hostname .*", self.running(), re.M).group(0)
        # the hand-written config takes every bad route the lab announces, so more than half of them go
        args = ["apply", self.render(), "--settle", SETTLE, "--wait", "20"]
        code, out, _ = self.tool(*args)
        self.assertEqual(code, 2)
        self.assertIn("203.0.113.107 AS34927 in peer-group UPSTREAMS", out["error"])
        self.assertIn("ip route 45.200.0.0/22 Null0", out["error"])
        code, out, _ = self.tool(*(args + ["--allow-unmanaged-removal", "--allow-peer-group-conversion"]))
        self.assertEqual((code, out["state"]), (3, "rolled-back"), out)
        self.assertRegex(out["error"], r"203\.0\.113\.103: up, but only 21 of 4\d routes accepted")
        self.assertIn("frr_max_route_loss_percent", out["error"])
        args += ["--max-route-loss", "70"]
        self.assertTrue(wait_for(lambda: self.established("lsg", "rs", "dflt"), 60))
        before = self.F.counters()
        mark = len(self.F.ext_log("lsg"))
        self.assertIn("45.200.0.0/22", self.F.bird_routes("ext-lsg", "dut"))
        with Spy() as spy:
            code, out, _ = self.tool(*(args + ["--allow-unmanaged-removal", "--allow-peer-group-conversion"]))
        self.assertEqual((code, out["state"], out["reset"]), (0, "applied", ["203.0.113.107"]), out)
        self.assertFalse([a for a in spy.argv if "fixture-pass-" in a], "a password was on a command line")
        self.assertNotRegex(self.F.ext_log("lsg")[mark:], r"dut\.ipv4 > removed", "our prefix was withdrawn for a moment")
        self.assert_undisturbed(before, self.F.counters(), but=[ADDR["dflt"]])
        text = self.running()
        self.assertNotIn("no bgp ebgp-requires-policy", text)
        self.assertNotIn("UPSTREAMS", text)
        self.assertIn(host, text)
        self.assertIn("log syslog informational", text)
        self.assertIn(host, read(os.path.join(self.F.etc, "frr.conf")))
        self.assertEqual(self.tool("plan", self.render())[1]["changed"], False)

    def test_2_rs_without_a_policy_got_one(self):
        rs = [s for s in lab.SESSIONS if s[0] == "rs"][0]
        self.assertTrue(wait_for(lambda: set(self.F.frr_routes(NAME)["rs"]) == {r[0] for r in lab.ROUTES[4] if lab.accepted(rs, r, 4)}, 20))

    def test_3_ibgp_with_bfd(self):
        self.assertTrue(wait_for(lambda: self.established("10.255.255.2", "10.255.255.3"), 60))
        # the BIRD neighbors were rendered with BFD as well

        def bfd():
            return [p for p in self.F.vj("show bfd peers json") or [] if p.get("status") == "up"]
        wait_for(lambda: len(bfd()) == 2, 40)
        up = bfd()
        self.assertEqual({p["peer"] for p in up}, {"10.255.255.2", "10.255.255.3"})
        self.assertEqual({(p["receive-interval"], p["detect-multiplier"]) for p in up}, {(1000, 5)})


if __name__ == "__main__":
    unittest.main()
