"""FRR renderer, deploy tool helpers and playbook wiring. No root and no running FRR needed; the live
behaviour is in tests/frr/live_test.py."""
import copy
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "filter_plugins"))
import bgp_auto as b  # noqa: E402
import bgp_auto_frr as bf  # noqa: E402

TOOL = os.path.join(ROOT, "roles", "bgp_router_frr", "files", "bgp-auto-frr")


def load(path):
    with open(path) as f:
        return f.read()


RAW = json.loads(load(os.path.join(HERE, "fixtures", "netbox.json")))
IRR = json.loads(load(os.path.join(HERE, "fixtures", "irr.json")))


def tool():
    loader = importlib.machinery.SourceFileLoader("bgp_auto_frr_tool", TOOL)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    m = importlib.util.module_from_spec(spec)
    old, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        loader.exec_module(m)
    finally:
        sys.dont_write_bytecode = old
    return m


def node(name="vultr-ix1", change=None, policy=None):
    raw = copy.deepcopy(RAW)
    if change:
        change(raw)
    m = b.build_model(raw, policy or {})
    assert not m["errors"], m["errors"]
    return m["nodes"][name]


def peer(raw, name):
    return [p for p in raw["peers"] if p["name"] == name][0]


def block(text, head):
    """The lines of one route-map (all entries) or of one `head ... exit` block."""
    return re.findall(r"^%s.*?^exit$" % re.escape(head), text, re.S | re.M)


class Ranges(unittest.TestCase):
    def test_regex_matches_exactly_the_range(self):
        for lo, hi in bf.BOGON_ASNS + bf.PRIVATE_ASNS + [(5, 5), (7, 1234), (99, 100), (1000, 1999), (10, 4294967295)]:
            rx = re.compile("^(%s)$" % bf.range_regex(lo, hi))
            near = {x + d for x in (lo, hi, 10, 100, 9999, 65535, 65536, 99999, 100000, 131071, 10 ** 9, 4 * 10 ** 9) for d in range(-120, 121)}
            for n in near | set(range(0, 140000, 7)):
                if 0 <= n <= 4294967295:
                    self.assertEqual(bool(rx.match(str(n))), lo <= n <= hi, (lo, hi, n))

    def test_same_bogons_as_bird(self):
        text = load(os.path.join(ROOT, "roles", "bgp_router", "templates", "00-defs.conf.j2"))

        def names(what):
            return re.findall(r"[0-9a-f:.]+/\d+", re.search(r"define %s = \[(.*?)\];" % what, text, re.S).group(1))
        import ipaddress
        self.assertEqual([ipaddress.ip_network(x) for x in names("BOGON_V4")], [ipaddress.ip_network(x) for x in bf.BOGON_V4])
        self.assertEqual([ipaddress.ip_network(x) for x in names("BOGON_V6")], [ipaddress.ip_network(x) for x in bf.BOGON_V6])

        def asns(what):
            body = re.search(r"define %s\s*= \[(.*?)\];" % what, text).group(1)
            return [(int(x.split("..")[0]), int(x.split("..")[-1])) for x in body.split(",")]
        self.assertEqual(asns("BOGON_ASNS"), bf.BOGON_ASNS)
        self.assertEqual(asns("PRIVATE_ASNS"), bf.PRIVATE_ASNS)
        for role in ("bgp_router", "bgp_router_frr"):
            line = re.search(r"^bird_tier1_asns: \[(.*)\]", load(os.path.join(ROOT, "roles", role, "defaults", "main.yml")), re.M).group(1)
            self.assertEqual([int(x) for x in line.split(",")], bf.TIER1_ASNS, role)


class Render(unittest.TestCase):
    def render(self, *a, **kw):
        opts = kw.pop("opts", None)
        r = bf.frr_render(node(*a, **kw), IRR, opts)
        self.assertEqual(r["errors"], [])
        return r

    def errors(self, *a, **kw):
        return "\n".join(bf.frr_render(node(*a, **kw), IRR)["errors"])

    def test_every_session_has_both_policies_before_it_is_activated(self):
        for name in ("vultr-transit", "nl-transit", "vultr-ix1", "nl-ix1"):
            n = node(name)
            text = self.render(name)["config"]
            self.assertLess(max(m.start() for m in re.finditer(r"^route-map ", text, re.M)),
                            text.index("\nrouter bgp "), "policies are defined before the sessions")
            for s in n["sessions"]:
                a = "  neighbor %s " % s["remote_address"]
                at = [text.index(a + x) for x in ("route-map IMP_", "route-map EXP_", "activate")]
                self.assertEqual(at, sorted(at), s["label"])
            head = text[text.index("\nrouter bgp "):]
            for must in (" bgp ebgp-requires-policy\n", " no bgp default ipv4-unicast\n"):
                self.assertLess(head.index(must), head.index(" neighbor "))

    def test_every_name_used_is_defined(self):
        for name in ("vultr-transit", "nl-transit", "vultr-ix1", "nl-ix1"):
            text = self.render(name)["config"]
            defined = set(re.findall(r"^(?:ip|ipv6) prefix-list (\S+)", text, re.M)) | set(re.findall(r"^route-map (\S+)", text, re.M))
            defined |= set(re.findall(r"^bgp (?:as-path access-list|(?:large-)?community-list \w+) (\S+)", text, re.M))
            used = set(re.findall(r"(?:prefix-list|match as-path|match (?:large-)?community|(?:large-)?comm-list|neighbor \S+ route-map|network \S+ route-map) (\S+)", text))
            self.assertTrue(used)
            self.assertEqual(used - defined, set())

    def test_names_follow_the_content(self):
        one = self.render()["config"]
        self.assertEqual(one, self.render()["config"])
        two = self.render(change=lambda r: peer(r, "ix1-rs1-v4")["custom_fields"].update(local_pref=123))["config"]
        a, z = (set(re.findall(r"^route-map (\S+)", t, re.M)) for t in (one, two))
        self.assertEqual([x.rsplit("-", 1)[0] for x in a - z], ["IMP_rs_ix1_rs1_v4"], "only the changed policy gets a new name")

    def test_empty_irr_set_rejects_everything(self):
        text = bf.frr_render(node(), {})["config"]
        name = re.search(r"route-map (IMP_bi_ix1_peer_v4-\w+)", text).group(1)
        last = block(text, "route-map %s" % name)[-1]
        self.assertRegex(last, r"^route-map \S+ deny \d+\nexit$")

    def test_tier1_and_private_checks_per_class(self):
        ix = self.render("vultr-ix1")["config"]
        tr = self.render("vultr-transit")["config"]
        self.assertIn("match as-path TIER1-", ix)
        self.assertNotIn("match as-path TIER1-", tr)
        self.assertNotIn("match as-path PRIVATE-AS-", tr, "the Vultr sessions allow private ASNs")

    def test_no_validator_no_rpki(self):
        text = self.render(change=lambda r: r["devices"][2]["custom_fields"].update(rpki_validator=False, hub="vultr-transit"))["config"]
        self.assertIn("rpki cache 10.255.255.1 3323", text)
        n = node()
        n["rtr_servers"] = []
        self.assertNotIn("rpki", bf.frr_render(n, IRR)["config"])

    def test_disabled_sessions_are_known_but_not_rendered(self):
        r = self.render()
        self.assertEqual(r["sessions"], ["192.0.2.88"])
        self.assertNotIn("192.0.2.88", r["config"])

    def test_what_frr_cannot_do_is_an_error(self):
        def field(name, **cf):
            return lambda r: peer(r, name)["custom_fields"].update(cf)
        self.assertIn("max_prefix_action 'block'", self.errors(policy={"max_prefix_action": {"ix-rs": "block"}}))
        self.assertIn("max_prefix to be at least 1", self.errors(change=field("ix1-rs1-v4", max_prefix=0)))
        self.assertIn("link-local", self.errors(change=lambda r: peer(r, "ix1-rs1-v6").update(peer={"address": "fe80::1/128"})))
        self.assertIn("already used by", self.errors(change=lambda r: peer(r, "ix1-peer-v4").update(peer={"address": "192.0.2.1/32"})))
        self.assertIn("80 characters", self.errors(change=lambda r: peer(r, "ix1-rs1-v4").update(password="x" * 81)))
        self.assertIn("not an interface name", self.errors(change=field("ix1-rs1-v4", neighbor_interface="eth0\n!")))
        self.assertIn("multihop_ttl", self.errors(change=lambda r: peer(r, "ix1-rs1-v4").update(ttl=300)))
        self.assertIn("cannot match", self.errors(change=lambda r: r["prefix_list_entries"][1].update(ge=20, le=24)))

        def empty_list(r):
            r["prefix_lists"].append({"id": 9, "name": "EMPTY", "family": {"value": 4}})
            peer(r, "ix1-rs1-v4")["custom_fields"]["import_prefix_list"] = "EMPTY"
        self.assertIn("EMPTY has no prefixes", self.errors(change=empty_list))
        self.assertIn("BFD", self.errors(policy={"ibgp_bfd": True, "bfd_multiplier": 1}))

    def test_free_text_cannot_add_config_lines(self):
        def evil(r):
            peer(r, "ix1-rs1-v4").update(name="rs1\n neighbor 192.0.2.1 shutdown\x00", peer_group={"name": "x\nexit"})
        text = self.render(change=evil)["config"]
        self.assertNotRegex(text, r"(?m)^\s*neighbor 192\.0\.2\.1 shutdown")
        self.assertIn("description rs1 neighbor 192.0.2.1 shutdown AS64496 (ix-rs, x exit)", text)

    def test_device_name_cannot_add_config_lines(self):
        n = node()
        n["name"] = "x\nrouter bgp 666"
        self.assertNotIn("\nrouter bgp 666", bf.frr_render(n, IRR)["config"])

    def test_extra_config_and_multihop_note(self):
        r = self.render("vultr-transit", opts={"extra_config": "ip route 192.0.2.128/25 Null0\n"})
        self.assertIn("! frr_extra_config\nip route 192.0.2.128/25 Null0\n", r["config"])
        self.assertEqual(len(r["warnings"]), 1)
        self.assertIn("vultr-v6 is multihop and has no neighbor_interface", r["warnings"][0])

    def test_unknown_daemon_is_a_model_error(self):
        raw = copy.deepcopy(RAW)
        raw["devices"][0]["custom_fields"]["routing_daemon"] = "quagga"
        self.assertIn("routing_daemon 'quagga'", "\n".join(b.build_model(raw, {})["errors"]))
        self.assertEqual(node("vultr-transit")["routing_daemon"], "bird")


class Tool(unittest.TestCase):
    def test_redactor(self):
        r = tool().Redactor()
        r.learn(" neighbor 1.1.1.1 password fixture'pass\"x\n ip ospf message-digest-key 1 md5 fixture-ospf\n")
        out = r("+  neighbor 1.1.1.1 password fixture'pass\"x\n"
                "[' neighbor 1.1.1.1 password fixture\\'pass\"x\\n']\n"
                "Failed to execute no neighbor 9.9.9.9 password never-seen before\n"
                "somewhere fixture-ospf else\n enable password 8 fixture-hash\n neighbor 1.1.1.1 remote-as 5")
        for secret in ("fixture", "never-seen", "before"):
            self.assertNotIn(secret, out)
        self.assertIn("neighbor 1.1.1.1 remote-as 5", out)

    def daemons(self, text, *args):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        path = os.path.join(d, "daemons")
        with open(path, "w") as f:
            f.write(text)
        p = subprocess.run([sys.executable, TOOL, "daemons", "--confdir", d, "--need", "bgpd,ospfd"] + list(args),
                           stdout=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(p.returncode, 0)
        return json.loads(p.stdout.splitlines()[-1]), load(path)

    def test_daemons_file(self):
        fresh = 'bgpd=no\nospfd=no\nbgpd_options="   -A 127.0.0.1"\n'
        r, text = self.daemons(fresh, "--rpki")
        self.assertEqual((r["changed"], r["disruptive"], text), (True, False, fresh), "only a look")
        r, text = self.daemons(fresh, "--rpki", "--write")
        self.assertEqual(text, 'bgpd=yes\nospfd=yes\nbgpd_options="-A 127.0.0.1 -M rpki"\n')
        self.assertEqual(self.daemons(text, "--rpki")[0]["changed"], False)
        self.assertEqual(self.daemons(fresh.replace("bgpd=no", "bgpd=yes"))[0]["disruptive"], True)


@unittest.skipUnless(shutil.which("vtysh") and os.path.exists("/usr/lib/frr/bgpd"), "needs FRR")
class Syntax(unittest.TestCase):
    def validate(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".conf") as f:
            f.write(text)
            f.flush()
            p = subprocess.run([sys.executable, TOOL, "validate", f.name], stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        return p.returncode, p.stdout + p.stderr

    def test_frr_parses_every_router(self):
        for name in ("vultr-transit", "nl-transit", "vultr-ix1", "nl-ix1"):
            n = node(name, policy={"ibgp_bfd": True})
            code, out = self.validate(bf.frr_render(n, IRR)["config"])
            self.assertEqual(code, 0, out)

    def test_errors_are_found_and_passwords_are_not_shown(self):
        text = bf.frr_render(node(change=lambda r: peer(r, "ix1-rs1-v4").update(password="fixture-pass-x")), IRR)["config"]
        for good, bad in ((" bgp log-neighbor-changes", " bgp log-neighbour-changes"), ("password fixture-pass-x", "passwort fixture-pass-x"),
                          ("remote-as 64496", "remote-as 0")):
            self.assertIn(good, text)
            code, out = self.validate(text.replace(good, bad))
            self.assertEqual(code, 2, bad)
            if "passwort" not in bad:
                self.assertNotIn("fixture-pass-x", out)


@unittest.skipUnless(shutil.which("ansible-playbook") and shutil.which("bird"), "needs ansible-playbook and bird")
class Wiring(unittest.TestCase):
    """Which role a host gets, and the refusal when discovery found something else."""

    def run_playbook(self, playbook, field=None, **ev):
        tmp = tempfile.mkdtemp(prefix="frrwire")
        self.addCleanup(shutil.rmtree, tmp)
        raw = copy.deepcopy(RAW)
        if field:
            raw["devices"][2]["custom_fields"]["routing_daemon"] = field
        for i, d in enumerate(raw["devices"]):
            d["custom_fields"]["mesh_ip"] = "100.96.0.%d/32" % (10 + i)
        fx = os.path.join(tmp, "netbox.json")
        with open(fx, "w") as f:
            json.dump(raw, f)
        srv = subprocess.Popen([sys.executable, os.path.join(HERE, "mock_netbox.py"), "--fixture", fx, "--page", "50"],
                               stdout=subprocess.PIPE, universal_newlines=True)
        try:
            env = dict(os.environ, NETBOX_URL="http://127.0.0.1:%s" % srv.stdout.readline().strip(), NETBOX_TOKEN="testtoken",
                       ANSIBLE_FORCE_COLOR="0", ANSIBLE_CONFIG=os.path.join(ROOT, "ansible.cfg"))
            v = dict({"netbox_model_irr_file": os.path.join(HERE, "fixtures", "irr.json"), "netbox_model_work_dir": tmp + "/work",
                      "validate_dir": tmp + "/validate", "bgp_connection": "local", "ansible_become": False, "bgp_mesh": False,
                      "bird_install": False, "bgp_manage_rpki": False, "bgp_limit": "vultr-ix1", "bgp_validate_only": True,
                      "bird_staging_dir": tmp + "/staging", "bird_conf_dir": tmp + "/etc-bird", "frr_conf_dir": tmp + "/etc-frr",
                      "bgp_state_dir": tmp + "/state", "frr_install": False, "frr_manage_service": False}, **ev)
            p = subprocess.run(["ansible-playbook", "-i", "localhost,", os.path.join(ROOT, "playbooks", playbook), "-e", json.dumps(v)]
                               + (["--tags", "routing"] if playbook == "deploy.yml" else []), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, env=env, cwd=ROOT)
            files = sorted(os.listdir(tmp + "/validate/vultr-ix1")) if os.path.isdir(tmp + "/validate/vultr-ix1") else []
            return p.returncode, p.stdout, files
        finally:
            srv.terminate()
            srv.wait()
            srv.stdout.close()

    def test_bird_is_the_default(self):
        code, out, _ = self.run_playbook("deploy.yml", routing_daemon_detected="bird")
        self.assertEqual(code, 0, out[-2000:])
        self.assertIn("bgp_router : Check the rendered config with BIRD", out)
        self.assertNotRegex(out, r"TASK \[bgp_router_frr : Render the FRR config\] \*+\n(?!skipping)")

    @unittest.skipUnless(shutil.which("vtysh"), "needs FRR")
    def test_frr_from_the_netbox_field(self):
        code, out, _ = self.run_playbook("deploy.yml", field="frr")
        self.assertEqual(code, 0, out[-2000:])
        self.assertRegex(out, r"TASK \[bgp_router_frr : Check the rendered config with vtysh and bgpd\] \*+\nok")
        self.assertNotIn("Check the rendered config with BIRD] ****\nok", out)

    def test_refuses_the_wrong_daemon(self):
        for ev, field in (({"routing_daemon_detected": "frr"}, None), ({"routing_daemon_detected": "bird"}, "frr")):
            code, out, _ = self.run_playbook("deploy.yml", field=field, **ev)
            self.assertNotEqual(code, 0)
            self.assertIn("but discovery found %s" % ev["routing_daemon_detected"], out)
            self.assertNotIn("Load this router's model", out)
        code, out, _ = self.run_playbook("deploy.yml", routing_daemon="quagga")
        self.assertNotEqual(code, 0)
        self.assertIn("must be bird or frr", out)

    def test_refuses_next_to_the_other_daemon(self):
        """NetBox says frr on a BIRD router (or the field was emptied on an FRR router): two daemons would fight."""
        for comm, field in (("bird", "frr"), ("bgpd", None)):
            tmp = tempfile.mkdtemp(prefix="frrother")
            self.addCleanup(shutil.rmtree, tmp)
            shutil.copy(shutil.which("sleep"), os.path.join(tmp, comm))
            p = subprocess.Popen([os.path.join(tmp, comm), "300"])
            try:
                code, out, _ = self.run_playbook("deploy.yml", field=field, bgp_validate_only=False)
            finally:
                p.kill()
                p.wait()
            self.assertNotEqual(code, 0)
            self.assertRegex(re.sub(r"\s+", " ", out), r"is running here \(pid [^)]*\b%d\b" % p.pid)
            self.assertNotIn("Load this router's model", out)

    @unittest.skipUnless(shutil.which("vtysh"), "needs FRR")
    def test_validate_renders_both_kinds(self):
        code, out, files = self.run_playbook("validate.yml", field="frr")
        self.assertEqual(code, 0, out[-2000:])
        self.assertIn("frr.conf", files)
        self.assertNotIn("bird.conf", files)


if __name__ == "__main__":
    unittest.main()
