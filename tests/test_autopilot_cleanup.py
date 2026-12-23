"""Export, redaction, planning, settings and credentials, offline. tests/autopilot/live_netbox.py does the same on a real NetBox."""
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(HERE, "autopilot"))
import fakes  # noqa: E402
from autopilot import Stop, cleanup, config, export, graph, model  # noqa: E402

URL = "https://netbox.example.com/api/"


class Snap(object):
    """Builds a snapshot by hand."""

    def __init__(self):
        self.data = {}
        self.n = 0

    def add(self, path, name=None, **row):
        self.n += 1
        row = dict(row, id=self.n, name=name, display=name, url="%s%s/%d/" % (URL, path, self.n))
        if path == "dcim/sites":
            row["slug"] = name
        self.data.setdefault(path, []).append(row)
        return {k: row[k] for k in ("id", "url", "display", "name")}

    def done(self, **kw):
        return dict({"format": 1, "netbox_url": URL[:-5], "netbox_version": "4.6.10", "taken_at": time.time(), "last_change": 1, "change_log": "core/object-changes",
                     "object_types": {}, "object_type_ids": {}, "skipped": {}, "data": self.data}, **kw)


def two_sites():
    s = Snap()
    s.col, s.east = s.add("dcim/sites", "columbus"), s.add("dcim/sites", "east")
    s.dc, s.de = s.add("dcim/devices", "col-1", site=s.col, custom_fields={}), s.add("dcim/devices", "east-1", site=s.east, custom_fields={})
    s.ie = s.add("dcim/interfaces", "wan", device=s.de)
    s.ipe = s.add("ipam/ip-addresses", None, address="10.20.0.1/24", assigned_object_type="dcim.interface", assigned_object_id=s.ie["id"], assigned_object=s.ie)
    s.data["dcim/devices"][1]["primary_ip4"] = s.ipe
    return s


class Planner(unittest.TestCase):
    def verdict(self, s, ref, path, **kw):
        c = cleanup.Classifier(s.done(), ["columbus"], **kw).run()
        return c.items["%s/%d" % (path, ref["id"])]

    def test_unknown_site_names_the_ones_there_are(self):
        with self.assertRaisesRegex(Stop, "columbus.*east"):
            cleanup.Classifier(two_sites().done(), ["ohio"])

    def test_kept_object_protects_everything_it_needs(self):
        s = two_sites()
        s.add("plugins/routing/bgp/router", "r", assigned_object=s.dc, assigned_object_type="dcim.device", assigned_object_id=s.dc["id"], asn=None)
        s.add("ipam/services", "s", parent=s.dc, ipaddresses=[s.ipe])       # a Columbus service on an address of the other router
        for ref, path in ((s.ipe, "ipam/ip-addresses"), (s.ie, "dcim/interfaces"), (s.de, "dcim/devices"), (s.east, "dcim/sites")):
            it = self.verdict(s, ref, path)
            self.assertEqual(it.verdict, "unsure", path)
            self.assertIn("refers to it", it.reason)

    def test_hub_named_only_by_name_counts_as_a_link(self):
        s = two_sites()
        s.data["dcim/devices"][0]["custom_fields"] = {"hub": "EAST-1"}
        self.assertEqual(self.verdict(s, s.de, "dcim/devices").verdict, "unsure")

    def test_numbers_as_links(self):
        s = two_sites()
        pl = s.add("plugins/routing/objects/prefix-list", "ONLY-HERE")
        s.add("plugins/routing/bgp/peer-address-family", None, prefixlist_in=pl["id"], assigned_object=s.dc)
        g = graph.Graph(s.done())
        self.assertIn("prefixlist_in", [ln.field for _, ln in g.back["plugins/routing/objects/prefix-list/%d" % pl["id"]]])

    def test_order_and_loops(self):
        s = two_sites()
        g = graph.Graph(s.done())
        want = {"dcim/devices/4", "dcim/interfaces/5", "ipam/ip-addresses/6", "dcim/sites/2"}
        self.assertEqual(cleanup.order(g, want), ["ipam/ip-addresses/6", "dcim/interfaces/5", "dcim/devices/4", "dcim/sites/2"])

    def test_nothing_is_approved_by_default_and_only_true_counts(self):
        plan, _ = cleanup.make_plan(two_sites().done(), "/x", ["columbus"])
        self.assertEqual(cleanup.approved_keys(plan), [])
        plan["items"][0]["approved"] = "false"
        self.assertEqual(cleanup.approved_keys(plan), [])
        with self.assertRaises(Stop):
            cleanup.approve(plan, ["G99"])

    def test_blind_token_means_no_deletion(self):
        s = two_sites()
        plan, _ = cleanup.make_plan(s.done(), "/x", ["columbus"])
        cleanup.approve(plan, [g["id"] for g in plan["groups"]])
        with self.assertRaisesRegex(Stop, "cannot read"):
            cleanup.check_plan(plan, s.done(), s.done(skipped={"dcim/cables": "HTTP 403"}))
        g, keys = cleanup.check_plan(plan, s.done(), s.done())
        self.assertEqual(len(keys), 4)

    def test_unexpected_cascade_stops_at_once(self):
        """NetBox removed something nobody approved, through a link the API does not show."""
        s = two_sites()
        now = s.done()
        rows, log, deleted = {"%s/%d" % (p, r["id"]): r for p, rs in s.data.items() for r in rs}, [], []

        class Nb(object):
            def get(self, path, **kw):
                return {"results": log[::-1] if not kw.get("offset") else []}

            def get_with_etag(self, key):
                return rows[key], None

            def request(self, method, key, body=None, etag=None):
                if method == "PATCH":
                    rows[key] = dict(rows[key], **body)
                    return
                deleted.append(key)
                entry = {"action": {"value": "delete"}, "changed_object_type": "dcim.device", "object_repr": "col-1", "changed_object_id": 3}
                log.append(dict(entry, id=len(log) + 2, changed_object_type="ipam.ipaddress", changed_object_id=6))
                log.append(dict(entry, id=len(log) + 2))

        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "run.jsonl")
            g = graph.Graph(now)
            job = cleanup.Deleter(Nb(), now, g, cleanup.order(g, {"dcim/devices/4", "dcim/interfaces/5", "ipam/ip-addresses/6"}), cleanup.Log(path), lambda m: None)
            with self.assertRaisesRegex(Stop, "also removed dcim.device col-1, which was not approved"):
                job.run()
            self.assertEqual(deleted, ["ipam/ip-addresses/6"], "nothing more after the surprise")
            from autopilot.restore import from_run
            self.assertEqual(from_run(path), ["ipam/ip-addresses/6", "dcim/devices/3"], "restore --run brings both back")

    def test_removed_routers_leave_the_model_and_the_kept_one_stays_the_same(self):
        """What a deploy would contact comes from the model, so a router that is gone from NetBox is never contacted."""
        nb = fakes.FakeNetBox().start()
        self.addCleanup(nb.stop)
        fakes.small_netbox(nb)
        nb.put("dcim/devices", dict(nb.rows["dcim/devices"][0], id=2, name="mon-1", role={"slug": "monitoring"}, custom_fields={}))
        snap = {"data": nb.rows}
        self.assertEqual(sorted(model.build(model.raw_from_snapshot(snap), {})["order"]), ["col-1", "mon-1"])
        self.assertEqual(model.build(model.raw_from_snapshot(snap, {"dcim/devices/2"}), {})["order"], ["col-1"])
        self.assertFalse(model.effect(snap, {"dcim/devices/2"}, "col-1", {})[0])
        self.assertTrue(model.effect(snap, {"dcim/devices/1"}, "col-1", {})[0])


class Redaction(unittest.TestCase):
    def test_secrets_go_and_the_rest_stays(self):
        s = two_sites()
        s.data["dcim/devices"][0].update(custom_fields={"wg_private_key": "fixture-wg", "ansible_user": "root"}, local_context_data={"a": "fixture-ctx"},
                                         comments="login password: fixture-text and\n-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-pem\n-----END OPENSSH PRIVATE KEY-----")
        s.add("plugins/routing/bgp/peer", "p", password="fixture-pass", description="uses fixture-pass", ttl=2)
        s.add("extras/config-contexts", "c", data={"x": {"community": "fixture-snmp"}})
        s.add("wireless/wireless-lans", "w", auth_psk="fixture-psk")
        s.add("vpn/ike-policies", "i", preshared_key="fixture-ike")
        s.add("extras/webhooks", "h", secret="fixture-hook", additional_headers="X: fixture-head")
        text = json.dumps(export.redact(s.done()))
        self.assertNotIn("fixture-", text)
        self.assertIn("10.20.0.1/24", text)
        self.assertIn('"ansible_user": "root"', text)

    def test_backup_is_private_and_damage_is_noticed(self):
        with tempfile.TemporaryDirectory() as d:
            where = export.save(two_sites().done(), d)
            self.assertEqual({stat.S_IMODE(os.stat(os.path.join(where, f)).st_mode) for f in os.listdir(where)}, {0o600})
            export.verify(where)
            with open(os.path.join(where, "full.json"), "a") as f:
                f.write(" ")
            with self.assertRaisesRegex(Stop, "damaged"):
                export.verify(where)


class Settings(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = t.name

    def secret(self, mode, text="fixture-token\n"):
        path = os.path.join(self.dir, "tok")
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, mode)
        return path

    def test_credential_files(self):
        self.secret(0o600)
        self.assertEqual(config.read_credential("tok", self.dir), "fixture-token")
        for mode in (0o644, 0o640, 0o604):
            self.secret(mode)
            with self.assertRaisesRegex(Stop, "read by others"):
                config.read_credential("tok", self.dir)
        self.secret(0o600, "two words\n")
        with self.assertRaises(Stop):
            config.read_credential("tok", self.dir)
        os.symlink(self.secret(0o600), os.path.join(self.dir, "link"))
        with self.assertRaises(Stop):
            config.read_credential("link", self.dir)

    def test_systemd_credentials(self):
        self.secret(0o440)
        os.environ["CREDENTIALS_DIRECTORY"] = self.dir
        self.addCleanup(os.environ.pop, "CREDENTIALS_DIRECTORY")
        self.assertEqual(config.read_credential("tok", "/nonexistent"), "fixture-token")

    def test_bad_settings(self):
        ok = {"netbox": {"url": "https://netbox.example.com"}, "data_dir": self.dir}
        config.Config(ok, "x", "x")
        for change in ({"data_dir": os.path.join(ROOT, "backups")}, {"netbox": {"url": "http://netbox.example.com"}}, {"netbox": {"url": "https://CHANGE-ME"}}, {"site": {"cluster": "c"}, "vms": {"bridge": "CHANGE-ME"}},
                       {"nets": {}}, {"sessions": {"mode": "on"}}, {"sessions": {"max_per_run": "2"}}, {"vms": {"ssh_key": []}}, {"sessions": {"ansible_vars": {"frr_allow_untested_version": True}}},
                       {"sessions": {"ansible_vars": {"allow_unmanaged_removal": False}}},
                       {"netbox": {"url": "https://x", "token": "fixture token with spaces"}}):
            with self.assertRaises(Stop, msg=str(change)):
                config.Config(dict(ok, **change), "x", "x")
        self.assertTrue(config.Config({"netbox": ok["netbox"]}, "x", "x").data_dir.startswith("/var/lib/"))

    def test_the_site_key_is_a_site_setting_only(self):
        """The repository is public: nobody else may end up with a key they did not choose."""
        self.assertEqual(config.DEFAULTS["vms"]["ssh_keys"], [])
        files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split("\n")
        with_key = []
        for f in filter(None, files):
            with open(os.path.join(ROOT, f), "rb") as h:
                if re.search(rb"AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{40}", h.read()):
                    with_key.append(f)
        self.assertEqual(with_key, ["autopilot/sites/columbus.toml"])

    def test_exports_are_ignored_by_git(self):
        for f in ("backups/x/full.json", "x/shareable.json", "x/plan.json", "runs/cleanup-1.jsonl", "audit.jsonl", "baseline.json", "credentials/netbox-timer"):
            self.assertEqual(subprocess.run(["git", "check-ignore", "-q", f], cwd=ROOT).returncode, 0, f)


class Template(unittest.TestCase):
    """scripts/make_debian13_template.sh with stand-ins for curl and the Proxmox commands."""

    def run_it(self, sums, *args, existing=False, snippets="local"):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        d = t.name

        def tool(name, text):
            with open(os.path.join(d, name), "w") as f:
                f.write("#!/bin/bash\n" + text)
            os.chmod(os.path.join(d, name), 0o755)
        tool("curl", 'for a; do last=$a; done\nwhile [ "$1" != -o ]; do shift; done\ncase $last in *SUMS) echo "%s" ;; *) printf image ;; esac > "$2"\n' % sums)
        tool("qm", 'echo "$@" >> %s/log\n[ "$1" != status ] || exit %d\n' % (d, 0 if existing else 2))
        tool("pct", "exit 2\n")
        tool("pvesm", "echo 'Name Type Status'; echo '%s dir active'\n" % snippets)
        p = subprocess.run(["bash", os.path.join(ROOT, "scripts", "make_debian13_template.sh"), "--storage", "local-zfs", "--bridge", "vmbr0"] + list(args),
                           env={"PATH": d + ":" + os.environ["PATH"], "SNIPPET_DIR": os.path.join(d, "snip")}, capture_output=True, text=True)
        with open(os.path.join(d, "log")) as f:
            return p, [x for x in f.read().splitlines() if not x.startswith("status")]

    GOOD = subprocess.run(["sha512sum"], input=b"image", capture_output=True).stdout.decode().split()[0]

    def test_right_checksum(self):
        p, log = self.run_it(self.GOOD + "  debian-13-genericcloud-amd64.qcow2")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual([x.split()[0] for x in log], ["create", "template"])
        self.assertNotIn("password", " ".join(log))
        self.assertNotIn("sshkeys", " ".join(log))

    def test_refusals(self):
        line = self.GOOD + "  debian-13-genericcloud-amd64.qcow2"
        for sums, args, kw, text in (("0" * 128 + "  debian-13-genericcloud-amd64.qcow2", (), {}, "MISMATCH"), (self.GOOD + "  other.qcow2", (), {}, "no checksum"),
                                     (line, ("--sha512", "0" * 128), {}, "MISMATCH"), (line, (), {"existing": True}, "exists already"),
                                     (line, (), {"snippets": "other"}, "snippets")):
            p, log = self.run_it(sums, *args, **kw)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn(text, p.stderr)
            self.assertEqual(log, [])


if __name__ == "__main__":
    unittest.main()
