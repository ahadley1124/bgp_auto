"""The 10-minute job against a fake NetBox, a fake Proxmox and the repo's own model and FRR renderer."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "autopilot"))
import fakes  # noqa: E402
from autopilot import cli, sessions, state, vms  # noqa: E402
from autopilot.nbapi import NetBox, NetBoxError  # noqa: E402
from autopilot.proxmox_vm import FileJournal  # noqa: E402
from autopilot.tick import accept_counts, tick  # noqa: E402

PEER = "plugins/routing/bgp/peer"


class Base(unittest.TestCase):
    sections = {}

    def setUp(self):
        self.nb = fakes.FakeNetBox().start()
        self.pve = fakes.FakeProxmox().start()
        self.addCleanup(self.nb.stop)
        self.addCleanup(self.pve.stop)
        fakes.small_netbox(self.nb)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.clock = fakes.Clock()
        self.configure(**self.sections)
        self.router = fakes.FakeRouter(self.cfg)

    def configure(self, **sections):
        self.cfg = fakes.site(self.tmp, self.nb, self.pve, **sections)
        self.cfg_builder()

    def cfg_builder(self):
        b = vms.make_builder(self.cfg, FileJournal(self.cfg.path("vms", "")), lambda m: None)
        b.s = type(b.s)(**dict(vars(b.s), poll=0.01, clone_wait=1, start_wait=0.05))
        self.builder = b

    def baseline(self):
        """What a first deploy by hand and `autopilot baseline` leave behind."""
        raw = sessions.fetch(self.client())
        s = sessions.Sessions(self.cfg, self.client(), state.State(self.cfg, self.clock), self.router, lambda m: None)
        good = sessions.strip_comments(sessions.normalise(raw))
        view = sessions.View(good, s.policy, "col-1")
        self.router.apply(good, s.irr(view.model["irr_sets"], {}), s.policy)
        self.router.applied.clear()
        s.make_baseline(raw)

    def client(self):
        return NetBox(self.nb.url, fakes.NB_TOKEN, self.nb.ca, page=2)

    def tick(self, want=0, later=0):
        self.clock.t += later
        self.out, err = [], io.StringIO()
        with contextlib.redirect_stderr(err):
            code = tick(self.cfg, self.client(), self.router, self.builder, self.out.append, self.clock)
        self.err = err.getvalue()
        self.text = "\n".join(self.out) + self.err
        self.assertEqual(code, want, self.text)
        return self.text

    def pending(self):
        return state.State(self.cfg).d["pending"]

    def settle(self, want=0):
        """Two runs, ten minutes apart, as the timer makes them."""
        self.tick()
        return self.tick(want, 600)


class NewSessions(Base):
    def setUp(self):
        super().setUp()
        self.baseline()

    def test_ready_session_is_added_once(self):
        fakes.session(self.nb, "cust", "192.0.2.80", 64498)
        self.assertIn("still being edited", self.tick())
        self.assertEqual(self.router.applied, [])
        self.tick(0, 600)
        self.assertEqual(self.router.applied, [["192.0.2.77", "192.0.2.80"]])
        self.assertEqual(self.pending(), {})
        self.tick(0, 600)
        self.assertEqual(len(self.router.applied), 1, "a second run has nothing to do")

    def test_only_status_active_counts_as_ready(self):
        for i, kw in enumerate(({"status": "planned"}, {"status": None}, {"enabled": False}, {"status": "offline"})):
            fakes.session(self.nb, "s%d" % i, "192.0.2.%d" % (90 + i), 64500 + i, **kw)
        self.settle()
        self.assertEqual(self.router.applied, [])

    def test_transit_and_wide_open_sessions_wait_for_approval(self):
        fakes.session(self.nb, "up", "192.0.2.81", 64501, cf={"session_class": "transit"})
        fakes.session(self.nb, "noirr", "192.0.2.82", 64502, cf={"irr_filter": False})
        fakes.session(self.nb, "many", "192.0.2.83", 64503, cf={"max_prefix": 900000})
        fakes.session(self.nb, "dflt", "192.0.2.84", 64504, cf={"accept_default": True})
        fakes.session(self.nb, "via", "192.0.2.85", 64505, cf={"neighbor_interface": "vmbr0"})
        fakes.session(self.nb, "feed", "192.0.2.86", 64506, cf={"session_class": "collector"})
        self.settle()
        self.assertEqual(self.router.applied, [])
        self.assertEqual({k for k, p in self.pending().items() if p["can_approve"]}, {"session-%d-add" % i for i in range(2, 8)})
        with contextlib.redirect_stdout(io.StringIO()):
            cli.run(cli.parser().parse_args(["approve", "session-2-add"]), self.cfg)
        self.tick(0, 600)
        self.assertEqual(self.router.applied, [["192.0.2.77", "192.0.2.81"]])

    def test_change_and_removal_wait_and_approval_covers_only_what_was_shown(self):
        row = self.nb.rows[PEER][0]
        self.nb.put(PEER, dict(row, password="fixture-new-pass"))
        fakes.session(self.nb, "cust", "192.0.2.80", 64498)
        text = self.settle()
        self.assertIn("password", self.pending()["session-1-change"]["why"])
        self.assertNotIn("fixture-new-pass", text)
        self.assertEqual(self.router.applied, [["192.0.2.77", "192.0.2.80"]])
        self.assertNotIn("password", self.router.running[0], "the unapproved change must not ride along")
        st = state.State(self.cfg)
        st.approve("session-1-change")
        st.save()
        self.nb.put(PEER, dict(row, password="fixture-another-pass"))       # edited after the approval
        self.tick(0, 600)
        self.assertEqual(len(self.router.applied), 1)
        st = state.State(self.cfg)
        st.approve("session-1-change")
        st.save()
        self.tick(0, 600)
        self.assertIn("fixture-another-pass", self.router.running[0])

    def test_deleted_session_stays_until_approved(self):
        fakes.session(self.nb, "cust", "192.0.2.80", 64498)
        self.settle()
        self.nb.rows[PEER] = [r for r in self.nb.rows[PEER] if r["id"] != 1]
        self.tick(0, 600)
        self.assertEqual(self.router.running[1], {"192.0.2.77", "192.0.2.80"})
        st = state.State(self.cfg)
        st.approve("session-1-remove")
        st.save()
        self.tick(0, 600)
        self.assertEqual(self.router.running[1], {"192.0.2.80"})
        self.tick(0, 600)
        self.assertEqual(self.pending(), {})

    def test_own_prefix_and_device_changes_wait(self):
        path = "plugins/routing/objects/prefix-list-entry"
        e = self.nb.rows[path][0]
        self.nb.put(path, dict(e, assigned_prefix={"prefix": "198.51.100.0/25"}))
        fakes.session(self.nb, "cust", "192.0.2.80", 64498)
        self.settle()
        self.assertTrue(self.pending()["router"]["can_approve"])
        self.assertIn("198.51.100.0/24", self.router.running[0])
        self.assertNotIn("198.51.100.0/25", self.router.running[0])
        self.assertEqual(len(self.router.applied), 1)

    def test_bad_sessions_are_never_applied(self):
        fakes.session(self.nb, "{{ lookup('pipe','id') }}", "192.0.2.90", 64501)
        fakes.session(self.nb, "x\nrouter bgp 1", "192.0.2.91", 64502)
        fakes.session(self.nb, "self", "10.255.255.1", 64503)
        fakes.session(self.nb, "src", "192.0.2.92", 64504, source={"id": 9, "address": "192.0.2.99/24"})
        fakes.session(self.nb, "nosrc", "192.0.2.93", 64505, source=None)
        fakes.session(self.nb, "twice", "192.0.2.77", 64506)
        fakes.session(self.nb, "irr", "192.0.2.94", 64507, cf={"irr_as_set": "-f /etc/passwd"})
        fakes.session(self.nb, "pw", "192.0.2.95", 64508, password='a"b')
        self.settle()
        self.assertEqual(self.router.applied, [])
        p = self.pending()
        self.assertEqual(len(p), 8, json.dumps(p, indent=1))
        self.assertFalse(any(x["can_approve"] for x in p.values()))

    def test_the_roles_health_result_is_reported(self):
        fakes.session(self.nb, "cust", "192.0.2.80", 64498)
        self.router.health = {"down": ["192.0.2.80"], "received": {"192.0.2.77": [900, 12]}}
        self.tick()
        text = self.tick(1, 600)
        self.assertIn("not up", text)
        self.assertIn("192.0.2.77 went from 900 to 12 routes", text)
        self.assertEqual(self.pending(), {})

    def test_limit_per_run(self):
        for i in range(5):
            fakes.session(self.nb, "c%d" % i, "192.0.2.%d" % (100 + i), 64500 + i)
        self.settle()
        self.assertEqual(len(self.router.applied), 2)
        self.tick(0, 600)
        self.tick(0, 600)
        self.assertEqual(len(self.router.running[1]), 6)

    def test_failure_backs_off_gives_up_and_retry_works(self):
        fakes.session(self.nb, "cust", "192.0.2.80", 64498)
        self.router.broken = "rolled back"
        self.tick()
        self.tick(1, 600)
        self.tick(0, 60)                    # too early
        for _ in range(40):
            self.clock.t += 6 * 3600
            with contextlib.redirect_stderr(io.StringIO()):
                tick(self.cfg, self.client(), self.router, self.builder, lambda m: None, self.clock)
        with open(self.cfg.path("audit.jsonl")) as f:
            self.assertEqual(f.read().count('"event": "failed"'), 5)
        self.assertIn("gave up after 5", self.pending()["session-2-add"]["why"])
        self.router.broken = None
        with contextlib.redirect_stdout(io.StringIO()):
            cli.run(cli.parser().parse_args(["retry", "session-2-add"]), self.cfg)
        self.tick(0, 600)
        self.assertEqual(len(self.router.applied), 1)

    def test_killed_during_the_deploy(self):
        """Whether the router kept the change or undid it, the next run finds out and never deploys twice."""
        for crash, applied in (("after", 1), ("before", 0)):
            with self.subTest(crash):
                self.setUp()
                fakes.session(self.nb, "cust", "192.0.2.80", 64498)
                self.tick()
                self.router.crash = crash
                with self.assertRaises(KeyboardInterrupt):
                    self.tick(0, 600)
                self.assertEqual(len(self.router.applied), applied)
                self.router.crash = None
                self.tick(0, 600)
                self.tick(0, 600)
                self.assertEqual(self.router.applied, [["192.0.2.77", "192.0.2.80"]])
                self.assertIsNone(state.State(self.cfg).d["inflight"])

    def test_edited_between_reading_and_deploying(self):
        row = fakes.session(self.nb, "cust", "192.0.2.80", 64498)
        self.tick()

        def edit(method, path):
            if path.endswith("/bgp/peer/%d/" % row["id"]):       # the last look before the deploy
                self.nb.hook = None
                self.nb.put(PEER, dict(row, remote_as={"id": 1, "asn": 64510}))
        self.nb.hook = edit
        self.assertIn("edited in NetBox", self.tick(1, 600))
        self.assertEqual(self.router.applied, [])

    def test_router_edited_by_hand_stops_everything(self):
        fakes.session(self.nb, "cust", "192.0.2.80", 64498)
        self.tick()
        self.router.running = (self.router.running[0] + "\nip route 0.0.0.0/0 192.0.2.1", self.router.running[1])
        self.assertIn("differs from what was deployed last", self.tick(1, 600))
        self.assertEqual(self.router.applied, [])

    def test_other_routers_are_left_alone(self):
        """A second site comes and goes in NetBox: nothing is deployed anywhere because of it."""
        d = self.nb.put("dcim/devices", dict(self.nb.rows["dcim/devices"][0], id=2, name="mon-1", role={"slug": "monitoring"}, custom_fields={"bgp_primary": False}))
        self.settle()
        self.nb.rows["dcim/devices"].remove(d)
        accept_counts(self.cfg)
        self.tick(0, 600)
        self.assertEqual((self.router.applied, self.pending()), ([], {}))

    def test_diff_that_does_more_than_add_the_session_is_refused(self):
        bad = sessions.diff_problems("  router bgp 17290\n+  neighbor 192.0.2.80 remote-as 1\n+ route-map X permit 10\n- neighbor 192.0.2.77 remote-as 2\n"
                                     "+  neighbor 192.0.2.77 shutdown\n+ ip route 0.0.0.0/0 blackhole\n+  network 198.51.100.0/24", {"192.0.2.80"})
        self.assertEqual(len(bad), 4, bad)


class NetBoxTrouble(Base):
    def setUp(self):
        super().setUp()
        self.baseline()
        fakes.session(self.nb, "cust", "192.0.2.80", 64498)
        fakes.machine(self.nb)
        self.tick()

    def nothing_changed(self):
        self.assertEqual(self.router.applied, [])
        self.assertEqual(self.pve.writes(), [])

    def test_empty_answers(self):
        for k in self.nb.rows:
            self.nb.rows[k] = []
        self.tick(1, 600)
        self.nothing_changed()

    def test_much_smaller_answer(self):
        for i in range(10):
            fakes.session(self.nb, "p%d" % i, "192.0.2.%d" % (120 + i), 64500, status="planned")
        self.tick()
        keep = self.nb.rows[PEER]
        self.nb.rows[PEER] = keep[:6]
        self.assertIn("much less than last time", self.tick(1, 600))
        self.nothing_changed()
        accept_counts(self.cfg)
        self.tick(0, 600)
        self.assertEqual(len(self.router.applied), 1)

    def test_errors_and_nonsense(self):
        for code, body in ((500, {"detail": "x"}), (403, {"detail": "x"}), (302, None), (200, []), (200, {"count": 99, "results": []})):
            self.nb.hook = lambda m, p, r=(code, body, {"Location": "https://127.0.0.1:1/"}): r if "bgp/peer" in p else None
            self.tick(1, 600)
            self.nothing_changed()

    def test_unreachable(self):
        self.nb.stop()
        self.tick(1, 600)
        self.nothing_changed()

    def test_token_for_another_ca_is_never_sent(self):
        n = len(self.nb.calls)
        nb = NetBox(self.nb.url, fakes.NB_TOKEN, os.path.join(fakes.Tls.get(), "other-ca.pem"))
        with self.assertRaises(NetBoxError):
            nb.status()
        self.assertEqual(len(self.nb.calls), n)
        for url in ("http://netbox.example.com", "https://user:pw@netbox.example.com", "ftp://x"):
            with self.assertRaises(ValueError):
                NetBox(url, "x")

    def test_pause(self):
        with contextlib.redirect_stdout(io.StringIO()):
            cli.run(cli.parser().parse_args(["pause", "maintenance"]), self.cfg)
        n = len(self.nb.calls)
        self.tick(0, 600)
        self.assertEqual(len(self.nb.calls), n)
        self.nothing_changed()
        with contextlib.redirect_stdout(io.StringIO()):
            cli.run(cli.parser().parse_args(["resume"]), self.cfg)
        self.tick(0, 600)
        self.assertEqual(len(self.router.applied), 1)

    def test_observe_is_the_default_and_changes_nothing(self):
        from autopilot.config import Config
        self.assertEqual((Config({"netbox": {"url": "https://x"}, "data_dir": "/tmp/x"}, "a", "a").sessions["mode"],
                          Config({"netbox": {"url": "https://x"}, "data_dir": "/tmp/x"}, "a", "a").vms["mode"]), ("observe", "observe"))
        self.configure(sessions={"mode": "observe"}, vms={"mode": "observe"})
        text = self.tick(0, 600)
        self.assertIn("would add it now", text)
        self.assertIn("would create web1", text)
        self.nothing_changed()


class NewVMs(Base):
    def vm(self):
        return self.nb.rows["virtualization/virtual-machines"][0]

    def setUp(self):
        super().setUp()
        self.baseline()

    def test_staged_vm_is_built_and_written_back(self):
        fakes.machine(self.nb)
        fakes.machine(self.nb, "later", "planned", "192.0.2.51/24")
        fakes.machine(self.nb, "elsewhere", "staged", "192.0.2.52/24", cluster=2)
        self.settle()
        self.assertEqual(sorted(self.pve.vms), [9000, 20001])
        self.assertEqual((self.vm()["status"]["value"], self.vm()["custom_fields"]["proxmox_vmid"]), ("active", 20001))
        c = self.pve.vms[20001]["config"]
        self.assertEqual(c["ipconfig0"], "ip=192.0.2.50/24,gw=192.0.2.1")
        self.assertIn("size=20G", c["scsi0"])
        n = len(self.pve.writes())
        self.tick(0, 600)
        self.assertEqual(len(self.pve.writes()), n)

    def keys(self, vmid=20001):
        return urllib.parse.unquote(self.pve.vms[vmid]["config"]["sshkeys"]).split("\n")[:-1]

    def test_default_key_only_without_keys_in_netbox(self):
        fakes.machine(self.nb)
        self.settle()
        self.assertEqual(self.keys(), [fakes.KEY_SITE])

    def test_keys_in_netbox_replace_the_default(self):
        self.pve.vms[9000]["config"]["sshkeys"] = urllib.parse.quote(fakes.KEY_SITE)       # not even through the template
        fakes.machine(self.nb, keys=fakes.KEY_CUSTOMER + "\n")
        self.settle()
        self.assertEqual(self.keys(), [fakes.KEY_CUSTOMER])

    def test_broken_key_is_an_error_not_the_default(self):
        for bad in ("oops", fakes.KEY_CUSTOMER[:40], fakes.KEY_CUSTOMER + "\noops"):
            self.setUp()
            fakes.machine(self.nb, keys=bad)
            self.assertIn("ssh_public_keys: SSH key", self.settle())
            self.assertEqual(self.pve.writes(), [])

    def test_no_key_anywhere_is_refused(self):
        self.configure(vms={"ssh_keys": []})
        fakes.machine(self.nb, keys="  \n")
        self.assertIn("no SSH public key", self.settle())
        self.assertEqual(self.pve.writes(), [])

    def test_template_per_vm(self):
        self.pve.vms[9001] = fakes.FakeProxmox.vm("other-os", template=1, config=dict(self.pve.vms[9000]["config"]))
        self.pve.privs["/vms/9001"] = ["VM.Clone", "VM.Audit"]
        fakes.machine(self.nb, cf={"vm_template": "other-os"})
        self.settle()
        self.assertIn(("POST", "/api2/json/nodes/pve1/qemu/9001/clone"), self.pve.writes())

    def test_incomplete_or_hostile_records(self):
        cases = ({"name": "web;id"}, {"name": "{{ 7*7 }}"}, {"memory": None}, {"vcpus": 1.5}, {"address": None}, {"cf": {"proxmox_vmid": 5}},
                 {"cf": {"vm_template": "x y"}}, {"iface": {"custom_fields": {"proxmox_bridge": "vmbr0,trunks=1"}}}, {"iface": {"mode": {"value": "tagged-all"}}},
                 {"iface": {"mac_address": "zz"}}, {"address": "192.0.2.10/24"}, {"address": "203.0.113.5/24"})
        for kw in cases:
            with self.subTest(kw):
                self.setUp()
                fakes.machine(self.nb, **kw)
                self.settle()
                self.assertEqual(self.pve.writes(), [])
                self.assertEqual(len(self.pending()), 1, self.text)

    def test_write_back_fails_then_succeeds_without_a_second_vm(self):
        fakes.machine(self.nb)
        self.nb.read_only = True
        self.assertIn("could not be updated", self.settle(1))
        self.assertEqual(self.vm()["status"]["value"], "staged")
        self.nb.read_only = False
        self.tick(0, 1200)
        self.assertEqual(self.vm()["custom_fields"]["proxmox_vmid"], 20001)
        self.assertEqual(sum(c[1].endswith("/clone") for c in self.pve.writes()), 1)

    def test_killed_after_the_clone(self):
        fakes.machine(self.nb)
        self.tick()
        self.pve.fail["POST config"] = "drop"
        self.tick(1, 600)
        self.assertEqual(self.vm()["status"]["value"], "staged")
        self.tick(0, 1200)
        self.assertEqual(self.vm()["status"]["value"], "active")
        self.assertEqual(sorted(self.pve.vms), [9000, 20001])

    def test_customer_session_waits_for_its_vm_and_follows_it(self):
        fakes.machine(self.nb, address="192.0.2.80/24")
        self.pve.agent_answers = False
        s = fakes.session(self.nb, "cust", "192.0.2.80", 64498)
        ips = self.nb.rows["ipam/ip-addresses"]                       # one address object, as in a real NetBox
        self.nb.rows["ipam/ip-addresses"] = [i for i in ips if i["id"] != s["peer"]["id"]]
        self.assertIn("waits until VM web1", self.settle())
        self.assertEqual(self.router.applied, [])
        self.pve.agent_answers = True
        self.tick(0, 600)
        self.tick(0, 600)
        self.assertEqual(self.vm()["status"]["value"], "active")
        self.assertEqual(len(self.router.applied), 1)

    def test_one_vm_per_run(self):
        for i in range(3):
            fakes.machine(self.nb, "web%d" % i, address="192.0.2.%d/24" % (60 + i))
        self.settle()
        self.assertEqual(len(self.pve.vms), 2)

    def test_disk_units(self):
        self.assertEqual([vms.disk_gb(20000, (4, 6)), vms.disk_gb(20480, (4, 1)), vms.disk_gb(20, (4, 0)), vms.disk_gb(10500, (4, 6))], [20, 20, 20, 11])


class TwoAtOnce(Base):
    def test_second_run_backs_out(self):
        with state.lock(self.cfg):
            with self.assertRaises(state.Busy):
                self.tick()

    def test_eight_processes_one_winner(self):
        code = ("import sys,time; sys.path[:0]=[%r,%r]\nimport fakes\nfrom autopilot import state\n"
                "class C: name='x'\nC.path=staticmethod(lambda *a: %r+'/'.join(a))\n"
                "try:\n with state.lock(C): print('in'); time.sleep(3)\nexcept state.Busy: print('busy')" % (fakes.ROOT, fakes.HERE, self.tmp + "/"))
        ps = [subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True) for _ in range(8)]
        self.assertEqual(sorted(p.communicate()[0].strip() for p in ps), ["busy"] * 7 + ["in"])


class Alerts(Base):
    def test_webhook_gets_each_message_once_a_day(self):
        got = []

        class Hook(fakes.Server):
            def handle(self, method, path, query, raw, headers):
                got.append(json.loads(raw)["text"])
                return 200, {}, None
        hook = Hook().start()
        self.addCleanup(hook.stop)
        with open(os.open(os.path.join(self.tmp, "credentials", "hook"), os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
            f.write(hook.url + "/fixture")
        self.configure(alerts={"webhook": "hook"})
        os.environ["SSL_CERT_FILE"] = hook.ca
        self.addCleanup(os.environ.pop, "SSL_CERT_FILE")
        st = state.State(self.cfg, self.clock)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            for _ in range(3):
                state.alert(self.cfg, st, ["broken"])
            self.clock.t += 90000
            state.alert(self.cfg, st, ["broken"])
        self.assertEqual(len(got), 2, err.getvalue())


class Secrets(Base):
    def test_nothing_secret_in_output_logs_or_state(self):
        fakes.session(self.nb, "cust", "192.0.2.80", 64498, password="fixture-bgp-pass")
        fakes.machine(self.nb)
        self.baseline()
        seen = self.settle()
        for name in ("audit.jsonl", "state.json"):
            with open(self.cfg.path(name)) as f:
                seen += f.read()
        for secret in ("fixture-bgp-pass", fakes.NB_TOKEN, fakes.TOKEN):
            self.assertNotIn(secret, seen)
        for d, _, files in os.walk(self.cfg.data_dir):
            for f in files:
                self.assertEqual(os.stat(os.path.join(d, f)).st_mode & 0o077, 0, f)


if __name__ == "__main__":
    threading.stack_size(256 * 1024)
    unittest.main()
