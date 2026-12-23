"""Router discovery, offline: detection, parsing, classification, comparison, adoption, guard."""
import base64, copy, datetime, io, json, os, sys, tempfile, unittest
from unittest import mock

from discovery_replay import POLICY, SECRETS, Replay, fake_host, recording
from discovery import adopt, birdconf, cli
from discovery.classify import bgp_auto, classify, policy
from discovery.collect import collect
from discovery.compare import compare, make_plan
from discovery.detect import detect
from discovery.facts import fact, unknown, val
from discovery.frrconf import FrrConfig
from discovery.guard import guard
from discovery.linux import Net
from discovery.redact import MASK, Secrets
from discovery.report import report
from discovery.runner import Host
import discovery_lab as lab

KINDS = ("bird2", "bird3", "frr", "pve")
NOW = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
BIN = ("/usr/sbin/bird",)
UP2 = {"birdc -r -s /run/bird/bird.ctl show status": (0, "BIRD 2.14 ready.\nAccess restricted\nBIRD 2.14\nRouter ID is 1.1.1.1\n", ""),
       "birdc -r show status": (1, "", "Unable to connect to server control socket (/run/bird/bird.ctl): No such file or directory")}
FRR_UP = {"vtysh -c show version": (0, "FRRouting 8.4.4 (edge) on Linux(6.1.0).\n", "")}


def docs():
    return {k: collect(Replay(recording(k)), device="dl-" + k, same_netns=True, now=NOW) for k in KINDS}


def session(doc, addr):
    return next(s for s in doc["sessions"] if val(s, "peer_address") == addr)


class Detection(unittest.TestCase):
    def bird(self, pid=10, args=("/usr/sbin/bird", "-f", "-u", "bird"), pidns="1", netns="1"):
        return (pid, list(args), pidns, netns)

    def frr(self, netns="1", pidns="1"):
        return [(20, ["/usr/lib/frr/zebra", "-d"], pidns, netns), (21, ["/usr/lib/frr/bgpd", "-d"], pidns, netns)]

    def check(self, host, status, detected, **kw):
        r = detect(host, **kw)
        self.assertEqual((r["status"], r["routing_daemon_detected"]), (status, detected), r)
        self.assertTrue(r["message"])
        if status != "ok":
            self.assertIsNone(r["daemon"])
        return r

    def test_recorded_routers(self):
        for kind, want in (("bird2", ("bird", 2, "2.14")), ("bird3", ("bird", 3, "3.1.8")), ("frr", ("frr", 8, "8.4.4")),
                           ("pve", ("frr", 10, "10.6.1"))):
            r = detect(Replay(recording(kind)), same_netns=True)
            self.assertEqual((r["daemon"], r["major"], r["version"]), want)
            self.assertEqual(r["routing_daemon_detected"], want[0])

    def test_both_running(self):
        h = fake_host(procs=[self.bird()] + self.frr(), run=dict(UP2, **FRR_UP), sockets=["/run/bird/bird.ctl"], binaries=BIN)
        r = self.check(h, "both_running", "both")
        self.assertIn("Both BIRD", r["message"])
        doc = collect(h)
        self.assertEqual((doc["sessions"], doc["complete"]), ([], False), "nothing is collected")

    def test_both_in_different_namespaces(self):
        h = fake_host(procs=[self.bird(netns="9")] + self.frr(), run=dict(UP2, **FRR_UP), sockets=["/run/bird/bird.ctl"])
        self.check(h, "both_running", "both")
        self.check(h, "ok", "frr", same_netns=True)

    def test_neither(self):
        self.check(fake_host(), "not_installed", "none")

    def test_installed_but_not_running(self):
        r = self.check(fake_host(binaries=BIN), "installed_not_running", "not-running")
        self.assertIn("BIRD is installed but not running", r["message"])

    def test_no_permission(self):
        denied = {"birdc -r -s /run/bird/bird.ctl show status": (1, "", "Unable to connect to server control socket "
                                                                        "(/run/bird/bird.ctl): Permission denied")}
        h = fake_host(procs=[self.bird(pidns=None, netns=None)], run=denied, euid=1000, sockets=["/run/bird/bird.ctl"], binaries=BIN)
        self.assertIn("root", self.check(h, "no_permission", "no-permission")["message"])
        # /proc hides other users' processes, but the socket is there
        self.check(fake_host(run=denied, euid=1000, sockets=["/run/bird/bird.ctl"], binaries=BIN), "no_permission", "no-permission")
        h = fake_host(euid=1000, binaries=BIN)
        h.log["listdir"]["/proc"] = ["77"]
        self.check(h, "no_permission", "no-permission")
        h = fake_host(procs=self.frr(), euid=1000, run={"vtysh -c show version": (1, "", "Exiting: failed to connect to any daemons.")})
        self.check(h, "no_permission", "no-permission")

    def test_running_but_not_answering(self):
        h = fake_host(procs=[self.bird()], run=UP2, binaries=BIN)
        self.check(h, "unreachable", "unreachable")

    def test_containers_are_not_this_router(self):
        """A Proxmox host running FRR sees the BIRD inside its containers in /proc."""
        h = fake_host(procs=self.frr() + [self.bird(pidns="2", netns="2")], run=dict(UP2, **FRR_UP))
        r = self.check(h, "ok", "frr")
        self.assertTrue(any("container" in n for n in r["notes"]))

    def test_several_birds(self):
        run = dict(UP2)
        run["birdc -r -s /run/ix.ctl show status"] = (0, "BIRD 3.1.8 ready.\nAccess restricted\nBIRD 3.1.8\n", "")
        h = fake_host(procs=[self.bird(), self.bird(11, ("bird", "-c", "ix.conf", "-s/run/ix.ctl"), netns="7")], run=run,
                      sockets=["/run/bird/bird.ctl"], binaries=BIN)
        r = self.check(h, "ok", "bird")
        self.assertEqual([(i["id"], i["version"], i["socket"], i["config"]) for i in r["instances"]],
                         [("bird1", "2.14", "/run/bird/bird.ctl", "/etc/bird/bird.conf"), ("bird2", "3.1.8", "/run/ix.ctl", "/ix.conf")])
        self.assertTrue(any("side by side" in n for n in r["notes"]))

    def test_other_versions(self):
        h = fake_host(procs=[self.bird()], sockets=["/run/bird/bird.ctl"], run={
            "birdc -r -s /run/bird/bird.ctl show status": (0, "BIRD 1.6.8 ready.\nAccess restricted\nBIRD 1.6.8\n", "")})
        self.check(h, "unsupported", "unsupported")
        h = fake_host(procs=self.frr(), run={"vtysh -c show version": (0, "Quagga 1.2.4 (x).\n", "")})
        self.check(h, "unsupported", "unsupported")

    def test_lookalikes(self):
        h = fake_host(procs=[(30, ["/usr/bin/vim", "bird"], "1", "1"), (31, ["/usr/sbin/bird_exporter"], "1", "1"),
                             (32, ["/usr/lib/frr/watchfrr", "zebra"], "1", "1")])
        self.check(h, "not_installed", "none")


class Collected(unittest.TestCase):
    """The recorded answers of three hand-made routers."""

    @classmethod
    def setUpClass(cls):
        cls.docs = docs()

    def test_sessions(self):
        cfg = policy(POLICY)
        for kind, doc in self.docs.items():
            self.assertEqual(doc["unparsed"], [], kind)
            for addr, want in lab.EXPECT.items():
                s = session(doc, addr)
                self.assertEqual(classify(s, cfg)["kind"], want["kind"], (kind, addr))
                for text in want["carried"] if kind != "pve" else []:
                    self.assertIn(text, s["carried_by"]["text"], (kind, addr))
                self.assertEqual(val(s, "auth")["configured"], want["auth"], (kind, addr))
                self.assertEqual(val(s, "peer_as"), want["peer_as"])
                self.assertTrue(val(s, "defined_in")["file"].startswith("/etc/"))

    def test_every_fact_has_a_source_or_a_reason(self):
        def walk(x, at):
            if isinstance(x, dict):
                if "value" in x and set(x) <= {"value", "source", "unknown"}:
                    self.assertTrue(("source" in x and x["source"]) or (x["value"] is None and x.get("unknown")), (at, x))
                for k, v in x.items():
                    walk(v, at + [k])
            elif isinstance(x, list):
                for i, v in enumerate(x):
                    walk(v, at + [i])
        for kind, doc in self.docs.items():
            walk(doc, [kind])
            for s in doc["sessions"]:
                for key in ("peer_address", "peer_as", "local_as", "local_address", "state", "enabled", "families", "description",
                            "multihop", "bfd", "auth", "defined_in", "peer_group", "vrf"):
                    self.assertTrue({"source", "unknown"} & set(s[key]), (kind, s["name"], key))
            for part in ("interfaces", "tunnels", "vlans", "routes", "ospf", "bfd"):
                self.assertTrue(doc[part], (kind, part))
                self.assertTrue(all(r.get("source") for r in doc[part]), (kind, part))

    def test_same_shape_for_both_daemons(self):
        shape = [set(s) - {"rr_client", "ttl_security", "local_interface"} for d in self.docs.values() for s in d["sessions"]]
        self.assertTrue(all(s == shape[0] for s in shape))
        self.assertEqual({(d["schema"], d["schema_version"]) for d in self.docs.values()}, {("bgp_auto/router-discovery", 1)})

    def test_secrets_never_get_out(self):
        for kind in KINDS:
            log = json.dumps(recording(kind))
            self.assertTrue(any(s in log for s in SECRETS), "the recording does hold them")
            text = json.dumps(self.docs[kind]) + report(self.docs[kind])
            for s in SECRETS:
                self.assertNotIn(s, text, kind)
            self.assertNotIn("0.6.121.50", text, "the GRE key, as ip prints it")

    def test_secret_repeated_in_a_description(self):
        log = recording("bird2")
        key = next(k for k in log["run"] if k.endswith("show protocols all"))
        log["run"][key][1] = log["run"][key][1].replace("Example transit v4", "pw is fixture-transit-pass")
        doc = collect(Replay(log), same_netns=True)
        self.assertEqual(val(session(doc, "169.254.169.254"), "description"), "pw is " + MASK)

    def test_routes_counts_and_policies(self):
        for kind, doc in self.docs.items():
            ch = session(doc, "169.254.169.254")["channels"]["ipv4-unicast"]
            self.assertEqual(val(ch, "routes")["imported"], 2, kind)
            self.assertEqual(val(ch, "max_prefix"), {"limit": 1000000, "action": "restart"}, kind)
        ch = session(self.docs["bird2"], "203.0.113.1")["channels"]["ipv4-unicast"]
        self.assertEqual(val(ch, "import_policy"), {"kind": "filter", "name": "from_rs",
                                                    "defined_in": {"file": "/etc/bird/filters.conf", "line": 3}})
        ch = session(self.docs["frr"], "203.0.113.1")["channels"]["ipv4-unicast"]
        self.assertEqual([(f["kind"], f["name"]) for f in val(ch, "import_policy")["filters"]], [("prefix-list", "NO-RFC1918")])
        ch = session(self.docs["frr"], "fe80::ff:fe00:2")["channels"]["ipv6-unicast"]
        self.assertEqual(val(ch, "import_policy")["kind"], "none", "FRR drops eBGP routes without a policy")

    def test_no_live_answer_means_unknown_not_down(self):
        log = recording("bird2")
        key = next(k for k in log["run"] if k.endswith("show protocols all"))
        log["run"][key] = [1, "", "Unable to connect to server control socket: Connection refused"]
        doc = collect(Replay(log), same_netns=True)
        s = session(doc, "203.0.113.1")
        self.assertIn("Unable to connect", s["state"]["unknown"])
        self.assertTrue(val(s, "enabled"))
        self.assertTrue(doc["warnings"])

    def test_error_text_inside_a_session_is_not_an_error(self):
        """Seen on BIRD 3: "Last error: Socket: Connection closed" was taken for a dead birdc."""
        log = recording("bird3")
        key = next(k for k in log["run"] if k.endswith("show protocols all"))
        log["run"][key][1] = log["run"][key][1].replace("  BGP state:          Established",
            "  BGP state:          Active\n    Last error:       Socket: Connection closed", 1)
        doc = collect(Replay(log), same_netns=True)
        self.assertTrue(all("value" in s["state"] and not s["state"].get("unknown") for s in doc["sessions"]))
        self.assertIn("Socket: Connection closed", [val(s, "last_error") for s in doc["sessions"]])

    def test_config_changed_but_not_loaded(self):
        log = recording("bird2")
        log["read"]["/etc/bird/peers.d/10-transit.conf"] = log["read"]["/etc/bird/peers.d/10-transit.conf"].replace(
            "neighbor 169.254.169.254 as UP_AS", "neighbor 169.254.169.254 as 64502")
        log["read"]["/etc/bird/peers.d/30-inside.conf"] += "protocol bgp fresh { local as OWN; neighbor 192.0.2.9 as 65000; ipv4 { import none; export none; }; }\n"
        doc = collect(Replay(log), same_netns=True)
        self.assertEqual(val(session(doc, "169.254.169.254"), "peer_as"), 64496, "the running daemon wins")
        self.assertTrue(any("64502" in w for w in doc["warnings"]))
        self.assertTrue(any("fresh" in w and "not reloaded" in w for w in doc["warnings"]))

    def test_frr_session_that_was_never_saved(self):
        log = recording("frr")
        conf = log["read"]["/etc/frr/dl-frr/frr.conf"]
        log["read"]["/etc/frr/dl-frr/frr.conf"] = "\n".join(l for l in conf.splitlines() if "10.255.9.1" not in l)
        doc = collect(Replay(log), same_netns=True)
        self.assertIn("restart would lose it", session(doc, "10.255.9.1")["defined_in"]["unknown"])


class ProxmoxNode(unittest.TestCase):
    """FRR 10.6.1 from Proxmox, with vmbr bridges."""

    def test_carriers(self):
        doc = collect(Replay(recording("pve")), same_netns=True)
        self.assertEqual(session(doc, "169.254.169.254")["carried_by"]["text"],
                         "a manual route 169.254.169.254 via 198.51.100.1, bridge vmbr0 (port wan)")
        self.assertEqual(session(doc, "203.0.113.1")["carried_by"]["text"],
                         "VLAN 100 on bridge vmbr1 (port ix, 1 guest port) (vmbr1.100)")
        self.assertIn("over bridge vmbr0", session(doc, "10.255.9.1")["carried_by"]["text"])
        self.assertTrue(doc["host"]["proxmox"])
        self.assertIn("SDN does not manage FRR", report(doc))
        vmbr0 = next(i for i in doc["interfaces"] if i["name"] == "vmbr0")
        self.assertEqual(vmbr0["configured_in"]["file"], "/etc/network/interfaces")

    def test_sdn(self):
        for path, text in (("/etc/pve/sdn/controllers.cfg", "evpn: core\n\tasn 65000\n"), ("/etc/frr/frr.conf.local", "x"),
                           ("/etc/pve/sdn/fabrics.cfg", "ospf: under\n")):
            log = recording("pve")
            log["read"][path] = text
            log["exists"][path] = True
            doc = collect(Replay(log), same_netns=True)
            self.assertTrue(doc["host"]["sdn"]["writes_frr_conf"], path)
            self.assertIn("overwritten", doc["warnings"][0])
            self.assertIn("!! PROXMOX SDN WRITES frr.conf", report(doc))
        log = recording("pve")
        log["read"]["/etc/pve/sdn/zones.cfg"] = "simple: lan\n"
        log["exists"]["/etc/pve/sdn/zones.cfg"] = True
        info = collect(Replay(log), same_netns=True)["host"]["sdn"]
        self.assertEqual((info["writes_frr_conf"], info["zones"]), (False, ["simple lan"]), "a plain zone does not touch FRR")

    def test_interfaces_file(self):
        from discovery.hostinfo import host_info
        info, bad = host_info(fake_host({"/etc/network/interfaces": "auto vmbr0\niface vmbr0 inet static\n address 192.0.2.1/24\n"
                                         " bridge-ports \\\n  eno1 eno2\n post-up wg set wg0 private-key fixture-hook\nwobble fixture-odd\n"
                                         "source /etc/network/interfaces\nstray fixture-stray\n"}))
        self.assertEqual(info["configured_interfaces"]["vmbr0"], {"file": "/etc/network/interfaces", "line": 2, "not_shown": 2,
                         "options": ["address 192.0.2.1/24", "bridge-ports eno1 eno2"]})
        self.assertEqual(bad[0]["line"], 9)
        self.assertNotIn("fixture", json.dumps([info, bad]))


class Look(unittest.TestCase):
    def test_policy_without_yaml(self):
        """A router without PyYAML must read the same rules."""
        path = os.path.join(lab.ROOT, "group_vars", "all.yml")
        with open(path) as f:
            mine = cli._policy_without_yaml(f.read())
        try:
            import yaml
        except ImportError:
            self.skipTest("no PyYAML")
        with open(path) as f:
            real = yaml.safe_load(f)["bgp_policy"]
        self.assertEqual(mine, {k: real[k] for k in ("transit_asns", "session_class_asns")})

    def test_the_report_file_is_also_the_data(self):
        doc = collect(Replay(recording("frr")), same_netns=True)
        with tempfile.TemporaryDirectory() as d:
            with open(d + "/r.txt", "w") as f:
                f.write(report(doc) + "\n" + cli.MARKER + json.dumps(doc))
            self.assertEqual(cli._router(d + "/r.txt"), json.loads(json.dumps(doc)))

    def test_nothing_lands_in_the_repository_unnoticed(self):
        self.assertIn("git repository", cli.in_git(os.path.join(lab.ROOT, "x.txt")))
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(cli.in_git(d + "/x.txt"))
        with open(os.path.join(lab.ROOT, "roles", "router_discovery", "defaults", "main.yml")) as f:
            line = next(l for l in f if l.startswith("discovery_out_dir:"))
        self.assertNotIn("playbook_dir", line)


class TypedSecrets(unittest.TestCase):
    """Secrets where no parser expects one: descriptions, unknown lines, encoded copies."""

    def test_typed_text(self):
        from discovery.redact import typed_text
        for text in ("Feeder password fixture-x1", "psk: fixture-x1", "wg_psk=fixture-x1", "token=fixture-x1 call noc", 'pw "fixture-x1"',
                     "API key fixture-x1", "VPN key fixture-x1", "key: fixture-x1", "the secret is fixture-x1", "MD5 fixture-x1",
                     "snmp community fixture-x1", "https://bob:fixture-x1@example.net/", "passphrase = fixture x1",
                     "{\"password\": \"fixture-x1\"}", "PrivateKey = fixture-x1", "md5-key fixture-x1", "ghp_fixture-x1fixture"):
            got = typed_text(text)
            self.assertNotIn("x1", got, text)
            self.assertIn(MASK, got, text)
        for opaque in ("aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9A=", "0123456789abcdef0123456789abcdef", "aB3dE5fG7hI9jK1lM3nO5p",
                       "12345678-1234-1234-1234-123456789abc", "$1$fixture$fixture"):
            self.assertEqual(typed_text("x %s y" % opaque), "x %s y" % MASK)
        for fine in ("Example transit v4", "IX-RS1 AS64499 2001:db8:1111:2222:3333:4444:5555:6666", "Passive peer, port key-west-2",
                     "RM-Transit-Vultr-64515-IN", "customer 1234567890", "keys to the rack are with Bob", "compass net", "/etc/frr/frr.conf:12"):
            self.assertEqual(typed_text(fine), fine)

    def test_the_whole_way_through(self):
        log = recording("pve")
        conf = next(v for k, v in log["run"].items() if k.endswith("show running-config"))
        self.assertIn("router bgp 64500", conf[1])
        conf[1] += ("route-map RX permit 10\n description portal token fixture-plant1\nexit\ninterface e9\n description psk=fixture-plant2\n"
                    "exit\nwobble pass fixture-plant3\nrouter bgp 64500\n neighbor 192.0.2.77 remote-as 64511\n"
                    " neighbor 192.0.2.77 description pw fixture-plant4\n neighbor 192.0.2.78 remote-as 64511\n"
                    " neighbor 192.0.2.78 description %s\nexit\n" % base64.b64encode(b"fixture-transit-pass").decode())
        doc = collect(Replay(log), same_netns=True)
        text = json.dumps(doc) + report(doc)
        self.assertNotIn("fixture-plant", text)
        self.assertNotIn(base64.b64encode(b"fixture-transit-pass").decode(), text)
        self.assertEqual(val(session(doc, "192.0.2.77"), "description"), "pw " + MASK)

    def test_policy_names_survive(self):
        s = Secrets()
        s.add("fixture-known")
        doc = {"policies": [{"name": "PASS", "text": ["route-map PASS permit 10", "description key fixture-1x"]}]}
        self.assertEqual(s.scrub(doc)["policies"][0]["text"], ["route-map PASS permit 10", "description key " + MASK])

    def test_abbreviated_password_when_the_running_config_is_not_there(self):
        """FRR accepts shortened words in its file; the parser does not know them."""
        log = recording("pve")
        log["run"][next(k for k in log["run"] if k.endswith("show running-config"))] = [1, "", "no answer"]
        path = next(k for k in log["read"] if k.endswith("frr.conf"))
        log["read"][path] += "\nrouter bgp 64500\n nei 192.0.2.1 passw fixture-plant5\n tcp-md5-auth fixture-plant6\n"
        self.assertNotIn("fixture-plant", json.dumps(collect(Replay(log), same_netns=True)))


class RunAsRoot(unittest.TestCase):
    def test_programs_get_no_home_and_no_vtysh_log(self):
        """vtysh -c appends to ~/.history_frr and to $VTYSH_LOG."""
        with mock.patch.dict(os.environ, {"HOME": "/root", "VTYSH_LOG": "/tmp/x", "VTYSH_HISTFILE": "/tmp/y", "PATH": ":/opt/x:.:"}):
            env = Host._env()
        self.assertFalse(os.path.exists(env["HOME"]))
        self.assertEqual([k for k in env if k.startswith("VTYSH_")], ["VTYSH_PAGER"])
        self.assertTrue(all(p.startswith("/") for p in env["PATH"].split(":")))
        self.assertTrue(env["PATH"].startswith("/opt/x:"))

    def test_a_hung_daemon_is_not_asked_for_ever(self):
        with tempfile.TemporaryDirectory() as d:
            with open(d + "/vtysh", "w") as f:
                f.write("#!/bin/sh\necho x >> %s/asked\nexec sleep 30\n" % d)
            os.chmod(d + "/vtysh", 0o755)
            h = Host(tools={"vtysh": d + "/vtysh"}, timeout=0.5)
            self.assertEqual([h.run(["vtysh", "-c", "show version"])[0] for _ in range(6)], [124] * 6)
            with open(d + "/asked") as f:
                self.assertEqual(len(f.readlines()), 3)

    def test_the_report_is_not_written_through_a_link(self):
        with tempfile.TemporaryDirectory() as d:
            victim = d + "/victim"
            with open(victim, "w") as f:
                f.write("keep")
            os.symlink(victim, d + "/soft")
            os.link(victim, d + "/hard")
            os.mkfifo(d + "/fifo")
            for name in ("soft", "hard", "fifo"):
                with self.assertRaises(SystemExit, msg=name):
                    cli._save(d + "/" + name, "report")
            with open(victim) as f:
                self.assertEqual(f.read(), "keep")

    def test_an_old_readable_report_becomes_private(self):
        with tempfile.TemporaryDirectory() as d:
            with open(d + "/r", "w") as f:
                f.write("x" * 100)
            os.chmod(d + "/r", 0o644)
            cli._save(d + "/r", "odd \udc80 text")
            self.assertEqual(os.stat(d + "/r").st_mode & 0o777, 0o600)
            with open(d + "/r") as f:
                self.assertEqual(f.read(), "odd \\udc80 text")

    def test_printing_works_in_any_locale_and_cannot_steer_the_terminal(self):
        raw = io.BytesIO()
        out = io.TextIOWrapper(raw, encoding="ascii")
        with mock.patch("sys.stdout", out):
            cli._print("Z\u00fcrich \x1b]0;x\x07\n")
            sys.stdout.flush()
        self.assertEqual(raw.getvalue(), b"Z?rich ?]0;x?\n")


class BirdParser(unittest.TestCase):
    def load(self, text, **files):
        sec = Secrets()
        all_files = {"/etc/bird/bird.conf": text}
        all_files.update({"/etc/bird/" + k.replace("__", "/").replace("_conf", ".conf"): v for k, v in files.items()})
        return birdconf.BirdConfig(fake_host(all_files), sec).load("/etc/bird/bird.conf"), sec

    def opts(self, c, name):
        r = c.bgp(next(p for p in c.protocols if p["name"] == name))
        return {k: v[0] for k, v in r["opts"].items()}, r

    def test_templates_and_constants(self):
        c, _ = self.load("""define ME = 64500; define BASE = 64000; define PEER = 192.0.2.1;
          template bgp a { local as ME; multihop; bfd on; ipv4 { import none; export none; receive limit 10; }; }
          template bgp b from a { multihop 3; ipv4 { import all; }; }
          protocol bgp x from b { neighbor PEER as (BASE + 5 * 2); bfd off; }""")
        o, r = self.opts(c, "x")
        self.assertEqual((o["local_as"], o["peer_as"], o["peer_address"], o["multihop"], o["bfd"]), (64500, 64010, "192.0.2.1", 3, False))
        self.assertEqual(r["channels"]["ipv4"]["import"][0], {"kind": "all"})
        self.assertEqual(r["channels"]["ipv4"]["receive_limit"][0]["limit"], 10)
        self.assertEqual([t["name"] for t in r["templates"]], ["a", "b"])

    def test_include_inside_a_block_and_missing_files(self):
        c, _ = self.load('protocol bgp x {\n include "x_conf";\n neighbor 192.0.2.1 as 2; }\ninclude "gone/one.conf";\ninclude "none/*.conf";\n'
                         .replace("x_conf", "x.conf"), x_conf="local as 1;\nmultihop 2;")
        self.assertEqual(self.opts(c, "x")[0]["local_as"], 1)
        self.assertEqual(self.opts(c, "x")[1]["opts"]["multihop"][1], "/etc/bird/x.conf:2")
        self.assertEqual([u["file"] for u in c.unparsed], ["/etc/bird/gone/one.conf"], "a missing file is reported, an empty glob is fine")

    def test_unknown_config_is_reported_with_its_place(self):
        c, _ = self.load('frobnicate yes;\nprotocol bgp x { neighbor 192.0.2.1 as 2;\n  warp speed 9;\n ipv4 { import all;\n  wobble; }; }\n'
                         'protocol quantum q { }\nprotocol bgp y { neighbor NOWHERE as 5; }\n')
        for p in c.protocols:
            c.bgp(p)
        got = {(u["line"], u["text"].split(" ")[0]) for u in c.unparsed}
        self.assertLessEqual({(1, "frobnicate"), (3, "warp"), (5, "wobble"), (6, "protocol"), (7, "address")}, got)

    def test_broken_files_do_not_crash(self):
        for text in ("protocol bgp x {", "}", '"', "/* never closed", "protocol", "{}", ";;;", "protocol bgp x { neighbor ; }",
                     "define X", "include", 'include "bird.conf";', "'a", "protocol bgp { ipv4 { import; export filter; }; }",
                     "{" * 5000, "a " * 1000):
            c, _ = self.load(text)
            for p in c.protocols:
                c.bgp(p)
        self.assertTrue(self.load('include "bird.conf";')[0].unparsed, "an include loop is reported")

    def test_passwords_in_every_form(self):
        c, sec = self.load('''define PW = "fixture-a"; define PW2 = PW;
          # password "fixture-comment";
          protocol bgp a { neighbor 192.0.2.1 as 2; password "fixture-b"; }
          protocol bgp b { neighbor 192.0.2.2 as 2; password PW2; }
          protocol bgp c { neighbor 192.0.2.3 as 2; passwords { key "fixture-c" { id 1; }; }; }
          protocol bgp d { neighbor 192.0.2.4 as 2; authentication ao; keys { key { id 1; secret "fixture-d"; algorithm hmac sha1; }; }; }
          frob "x" password "fixture-e";
          protocol bgp e { neighbor 192.0.2.5 as 2; }''')
        for name, want in (("a", "md5"), ("b", "md5"), ("c", "md5"), ("d", "ao"), ("e", None)):
            self.assertEqual(self.opts(c, name)[0].get("auth"), want, name)
        self.assertEqual(sec.seen, {"fixture-a", "fixture-b", "fixture-c", "fixture-d", "fixture-e"})
        text = json.dumps([c.files, c.unparsed, [s.text() for s in c.statements]])
        self.assertNotIn("fixture", text)

    def test_checksum_does_not_depend_on_the_password(self):
        a, b, c = [self.load('protocol bgp a { neighbor 192.0.2.1 as %d; password "%s"; } # password "%s";' % x)[0].files[0]["checksum"]
                   for x in ((2, "fixture-1", "old-1"), (2, "fixture-2", "old-2"), (3, "fixture-1", "old-1"))]
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)

    def test_debug_and_log_lists(self):
        c, _ = self.load('log "/x" { info, remote };\ndebug protocols { states, routes };\nprotocol bgp x { debug { events }; neighbor 192.0.2.1 as 2; }')
        self.assertEqual(self.opts(c, "x")[0]["peer_as"], 2)
        self.assertEqual(c.unparsed, [])

    def test_prefix_sets_do_not_look_like_blocks(self):
        c, _ = self.load("define S = [ 10.0.0.0/8{16,24}, 2001:db8::/32+ ];\nfilter f { if net ~ [ 1.0.0.0/8{8,24} ] then accept; reject; }\n"
                         "protocol bgp x { neighbor 192.0.2.1 as 2; ipv4 { import where net ~ [ 10.0.0.0/8{8,32} ]; export filter f; }; }")
        self.assertEqual(c.unparsed, [])
        ch = self.opts(c, "x")[1]["channels"]["ipv4"]
        self.assertEqual((ch["import"][0]["kind"], ch["export"][0]["name"], ch["export"][0]["defined_in"]["line"]), ("where", "f", 2))


class FrrParser(unittest.TestCase):
    def load(self, text):
        s = Secrets()
        return FrrConfig(s, "/etc/frr/frr.conf").load(text), s

    def test_messy_file_without_exits_or_indentation(self):
        c, _ = self.load("router bgp 65000\nneighbor 192.0.2.1 remote-as 1.10\nneighbor 192.0.2.1 shutdown\naddress-family ipv6 unicast\n"
                         "neighbor 192.0.2.1 activate\nexit-address-family\nrouter bgp 65001 vrf blue\n neighbor 192.0.2.1 remote-as 7\n"
                         "ip prefix-list A seq 5 permit any\nroute-map B permit 10\n match ip address prefix-list A\n")
        self.assertEqual(c.unparsed, [])
        self.assertEqual(c.bgp["default"]["peers"]["192.0.2.1"]["opts"]["peer_as"][0], 65546)
        self.assertFalse(c.bgp["default"]["peers"]["192.0.2.1"]["opts"]["enabled"][0])
        self.assertEqual(c.bgp["blue"]["peers"]["192.0.2.1"]["opts"]["peer_as"], (7, "/etc/frr/frr.conf:8"))
        self.assertEqual(c.policies[("route-map", "B")]["text"][-1], "match ip address prefix-list A")

    def test_unknown_lines(self):
        c, _ = self.load("router bgp 1\n neighbor 192.0.2.1 remote-as 2\n neighbor 192.0.2.1 teleport 3\n frobnicate\nexit\nwobble 3\n")
        self.assertEqual([(u["line"], u["text"]) for u in c.unparsed],
                         [(3, "neighbor 192.0.2.1 teleport 3"), (4, "frobnicate"), (6, "wobble 3")])

    def test_secrets(self):
        lines = ["password fixture-1", "enable password 8 fixture-2", "router bgp 1", " neighbor A password fixture 3 with spaces",
                 "interface e", " ip ospf message-digest-key 1 md5 fixture-4", " ip ospf authentication-key fixture-5",
                 " isis password md5 fixture-6", " ipv6 ospf6 authentication key-id 1 hash-algo hmac-sha-256 key fixture-7",
                 " ip nhrp authentication fixture-8", "key chain k", " key 1", "  key-string fixture-9",
                 "mpls ldp", " neighbor 1.1.1.1 password fixture-10", "snmp-server community fixture-11", "novel secret fixture-12"]
        c, s = self.load("\n".join(lines))
        text = json.dumps([c.bgp, c.unparsed, c.other, c.interfaces, c.ospf])
        self.assertNotIn("fixture", text)
        self.assertNotIn("with spaces", text)
        c, _ = self.load("router bgp 1\n neighbor 1.1.1.1 remote-as 2\n neighbor 1.1.1.1 description ask Bob for the password again\n")
        self.assertEqual(c.bgp["default"]["peers"]["1.1.1.1"]["opts"]["description"][0], "ask Bob for the password again")


class Linux(unittest.TestCase):
    def test_wireguard_endpoint_without_keys(self):
        """The test kernels have no WireGuard, so this one is made up from `wg` and `ip` formats."""
        key = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
        run = {"ip -j -d link show": (0, json.dumps([
                   {"ifname": "eth0", "flags": ["UP"], "link_type": "ether"},
                   {"ifname": "wg0", "flags": ["UP"], "link_type": "none", "linkinfo": {"info_kind": "wireguard"}}]), ""),
               "ip -j addr show": (0, "[]", ""),
               "wg show all endpoints": (0, "wg0\t%s\t198.51.100.7:51820\n" % key, ""),
               "ip -j route get fibmatch 10.9.0.2": (0, '[{"dst":"10.9.0.0/24","dev":"wg0","protocol":"kernel"}]', ""),
               "ip -j route get fibmatch 198.51.100.7": (0, '[{"dst":"default","gateway":"192.0.2.1","dev":"eth0","protocol":"static"}]', "")}
        net = Net(fake_host(run=run))
        t = net.tunnels()[0]
        self.assertEqual(t["remote"]["value"], "198.51.100.7")
        self.assertIn("eth0", t["underlay"]["text"])
        self.assertNotIn(key, json.dumps([t, net.path("10.9.0.2")]))
        self.assertIn("WireGuard tunnel wg0", net.path("10.9.0.2")["text"])
        run["wg show all endpoints"] = (1, "", "Operation not permitted")
        self.assertIn("not permitted", Net(fake_host(run=run)).tunnels()[0]["endpoints"]["unknown"])

    def test_ubuntu_iproute2_vxlan_bug(self):
        broken = '[{"ifname":"vx7","linkinfo":{"info_kind":"vxlan","info_data":{"id":7,"remote":"192.0.2.2"fan-map ,"local":"192.0.2.1"}}}]'
        net = Net(fake_host(run={"ip -j -d link show": (0, broken, ""), "ip -j addr show": (0, "[]", "")}))
        self.assertEqual(net.tunnels()[0]["vni"], 7)

    def test_tunnel_through_itself_ends(self):
        run = {"ip -j -d link show": (0, json.dumps([{"ifname": "g", "linkinfo": {"info_kind": "gre", "info_data": {
                   "local": "192.0.2.1", "remote": "192.0.2.2"}}}]), ""), "ip -j addr show": (0, "[]", ""),
               "ip -j route get fibmatch 192.0.2.2": (0, '[{"dst":"192.0.2.2","dev":"g"}]', "")}
        self.assertEqual(Net(fake_host(run=run)).path("192.0.2.2")["type"], "tunnel")


class Classification(unittest.TestCase):
    def s(self, asn, role=None, local=64500):
        return {"peer_as": fact(asn, "t") if asn else unknown("t"), "local_as": fact(local, "t"),
                "peer_address": fact("192.0.2.1", "t"), "role": fact(role, "t"), "rs_client": fact(False, "t")}

    def test_same_answer_as_the_deploy(self):
        b, cfg = bgp_auto(), policy(dict(POLICY, session_class_asns={"6447": "collector", "64499": "ix-rs", "64496": "customer"}))
        for asn in (64496, 64497, 6447, 64499, 64501):
            for cls in (None, "customer", "transit"):
                view = b._session_view({"remote_address": "192.0.2.1", "remote_as": {"asn": asn}, "custom_fields": {"session_class": cls}},
                                       cfg, [], {})
                self.assertEqual(classify(self.s(asn), cfg, cls)["deploy_class"], view["class"], (asn, cls))

    def test_reasons(self):
        cfg = policy(POLICY)
        for s, nb, kind, why in ((self.s(64500), None, "ibgp", "both ends"), (self.s(64511, local=64511), None, "ibgp", "both ends"),
                                 (self.s(64500, local=64511), None, "unknown", "our own AS"),
                                 (self.s(64496), None, "transit", "transit_asns"), (self.s(64499), None, "route-server", "session_class_asns"),
                                 (self.s(64501), "customer", "customer", "in NetBox"), (self.s(64501, "customer"), None, "transit", "role"),
                                 (self.s(64501), None, "unknown", "ix-bilateral"), (self.s(None), None, "unknown", "not known")):
            c = classify(s, cfg, nb)
            self.assertEqual(c["kind"], kind)
            self.assertIn(why, c["reason"])


class FakeNetBox:
    """In memory, and it keeps every write."""

    def __init__(self, data):
        self.d, self.writes = data, []
        self.tables = {adopt.PEERS: "peers", adopt.SCOPES: "scopes", adopt.ADDRESSES: "ip_addresses", adopt.ASNS: "asns", adopt.RIRS: "rirs"}

    def all(self, path):
        return list(self.d.get(self.tables[path.split("?")[0]], []))

    def call(self, path, method="GET", body=None):
        self.writes.append((method, path, body))
        ref = {"peer": "ip_addresses", "source": "ip_addresses", "remote_as": "asns", "local_as": "asns"}
        new = {k: next(r for r in self.d[ref[k]] if r["id"] == v) if k in ref else v for k, v in body.items()}
        for k in ("router", "scope"):
            if k in new:
                new[k] = {"id": new[k]}
        if method == "POST":
            rows = self.d.setdefault(self.tables[path], [])
            rows.append(dict(new, id=1000 + len(rows)))
            return rows[-1]
        base, _, oid = path.rstrip("/").rpartition("/")
        row = next(r for r in self.d[self.tables[base + "/"]] if r["id"] == int(oid))
        row.update(new)
        return row


class CompareAndAdopt(unittest.TestCase):
    def setUp(self):
        self.doc = collect(Replay(recording("bird2")), device="dl-bird2", same_netns=True, now=NOW)
        self.raw = lab.netbox_data("dl-bird2")
        self.nb = FakeNetBox(self.raw)
        self.log = []

    def plan(self, *approve):
        cmp_ = compare(self.doc, self.raw, POLICY)
        p = make_plan(self.doc, cmp_, self.raw, POLICY)
        for e in p["entries"]:
            e["approved"] = any(a in e["id"] for a in approve)
        return p

    def apply(self, plan, **kw):
        kw.setdefault("write", True)
        return adopt.apply(plan, self.doc, self.raw, self.nb, self.log.append, POLICY, **kw)

    def test_categories(self):
        c = compare(self.doc, self.raw, POLICY)
        self.assertEqual([r["peer"] for r in c["matching"]], ["2001:db8:1::1"])
        self.assertEqual({r["peer"]: r["differences"] for r in c["different"]}["169.254.169.254"],
                         [{"field": "multihop", "router": 2, "netbox": 5}])
        self.assertEqual([r["peer"] for r in c["only_in_netbox"]], ["203.0.113.200"])
        self.assertEqual([r["peer"] for r in c["inactive_in_netbox"]], ["203.0.113.201"])
        self.assertFalse(c["in_sync"])
        self.assertTrue(c["device_in_model"])
        self.assertNotIn("fixture-transit-pass", json.dumps(c), "NetBox's password stays out too")

    def test_unknown_is_not_a_difference(self):
        self.doc["sessions"] = [s for s in self.doc["sessions"] if val(s, "peer_address") == "169.254.169.254"]
        s = self.doc["sessions"][0]
        s["multihop"] = unknown("no config")
        s["auth"] = unknown("no config")
        row = compare(self.doc, self.raw, POLICY)["matching"][0]
        self.assertEqual({x["field"] for x in row["not_compared"]}, {"multihop", "password_set"})

    def test_nothing_is_approved_by_default(self):
        p = make_plan(self.doc, compare(self.doc, self.raw, POLICY), self.raw, POLICY)
        self.assertTrue(p["entries"])
        self.assertEqual({e["approved"] for e in p["entries"]}, {False})
        self.assertEqual(self.apply(p)[0], 0)
        self.assertEqual(self.nb.writes, [])

    def test_what_is_not_proposed(self):
        why = {n["peer"]: n["reason"] for n in self.plan()["not_proposed"]}
        self.assertIn("link-local", why["fe80::ff:fe00:2%wan"])
        self.assertIn("device list", why["10.255.255.2"])
        self.assertIn("not on the router", why["203.0.113.200"])
        self.assertIn("range", why["203.0.113.128/25"])

    def test_only_approved_entries_are_written_and_twice_is_once(self):
        p = self.plan("203.0.113.1", "NOTHING")
        p["entries"] = [e for e in p["entries"]]
        for e in p["entries"]:
            e["approved"] = e["set"].get("peer") == "203.0.113.1"
        self.assertEqual(self.apply(p), (1, 0, len(p["entries"]) - 1))
        peers = [w for w in self.nb.writes if w[1].startswith(adopt.PEERS)]
        self.assertEqual(len(peers), 1)
        self.assertEqual((peers[0][0], peers[0][2]["name"], peers[0][2]["status"]), ("POST", "ix_rs1", "active"))
        self.assertNotIn("password", peers[0][2])
        n = len(self.nb.writes)
        self.assertEqual(self.apply(p)[:2], (0, 1))
        self.assertEqual(len(self.nb.writes), n)
        row = next(r for r in compare(self.doc, self.raw, POLICY)["different"] if r["peer"] == "203.0.113.1")
        self.assertEqual([d["field"] for d in row["differences"]], ["password_set"], "the password is left to a person")

    def test_dry_run_writes_nothing(self):
        self.assertEqual(self.apply(self.plan("203.0.113.77"), write=False)[0], 1)
        self.assertEqual(self.nb.writes, [])
        self.assertTrue(any("dry run" in str(r.get("result")) for r in self.log))

    def test_stops_when_the_router_changed(self):
        p = self.plan("203.0.113.77", "169.254.169.254")
        session(self.doc, "203.0.113.77")["peer_as"]["value"] = 64502
        with self.assertRaises(adopt.Stop):
            self.apply(p)
        self.assertEqual(self.nb.writes, [], "not even the entry that still fits")

    def test_stops_when_netbox_changed(self):
        p = self.plan("169.254.169.254")
        next(x for x in self.raw["peers"] if x["name"] == "transit v4")["ttl"] = 9
        with self.assertRaises(adopt.Stop):
            self.apply(p)
        self.assertEqual(self.nb.writes, [])

    def test_an_edited_plan_is_refused(self):
        p = self.plan("203.0.113.77")
        next(e for e in p["entries"] if e["approved"])["set"]["remote_as"] = 1
        with self.assertRaises(adopt.Stop):
            self.apply(p)
        for bad in ("yes", 1, None):
            p = self.plan()
            p["entries"][0]["approved"] = bad
            with self.assertRaises(adopt.Stop):
                self.apply(p)
        p = self.plan()
        p["device"] = "other"
        with self.assertRaises(adopt.Stop):
            self.apply(p)

    def test_missing_objects_stop_before_the_first_write(self):
        p = self.plan("203.0.113.99", "169.254.169.254")      # AS64502 has no ASN object
        with self.assertRaisesRegex(adopt.Stop, "AS64502 has no ASN object"):
            self.apply(p)
        self.assertEqual(self.nb.writes, [])
        self.apply(p, rir="arin")
        self.assertIn(("POST", adopt.ASNS, {"asn": 64502, "rir": 1}), self.nb.writes)
        old = next(w for w in self.nb.writes if w[1] == adopt.PEERS)
        self.assertEqual((old[2]["status"], old[2]["enabled"]), ("offline", False), "a disabled session is adopted as offline")
        self.raw["routers"] = []
        with self.assertRaisesRegex(adopt.Stop, "BGP router"):
            self.apply(self.plan("203.0.113.77"))

    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            def run(doc, raw):
                for name, x in (("r", doc), ("n", raw), ("p", POLICY)):
                    with open(d + "/" + name + ".json", "w") as f:
                        json.dump(x, f)
                out, sys.stdout = sys.stdout, open(os.devnull, "w")
                try:
                    return cli.main(["compare", "--router", d + "/r.json", "--netbox-raw", d + "/n.json", "--policy", d + "/p.json"])
                finally:
                    sys.stdout.close()
                    sys.stdout = out
            self.assertEqual(run(self.doc, self.raw), 2)
            same = copy.deepcopy(self.doc)
            same["sessions"] = [session(same, "2001:db8:1::1")]
            raw = copy.deepcopy(self.raw)
            raw["peers"] = raw["peers"][:1]
            raw["devices"] = []
            self.assertEqual(run(same, raw), 0)
            same["complete"] = False
            self.assertEqual(run(same, raw), 4)
            self.assertEqual(run(collect(fake_host()), raw), 3)
        with self.assertRaises(SystemExit) as e, open(os.devnull, "w") as null:
            err, sys.stderr = sys.stderr, null
            try:
                cli.main(["nonsense"])
            finally:
                sys.stderr = err
        self.assertEqual(e.exception.code, 64)

    def test_approvals_survive_a_second_discovery(self):
        with tempfile.TemporaryDirectory() as d:
            for name, x in (("r", self.doc), ("n", self.raw), ("p", POLICY)):
                with open(d + "/" + name + ".json", "w") as f:
                    json.dump(x, f)
            args = ["compare", "--router", d + "/r.json", "--netbox-raw", d + "/n.json", "--policy", d + "/p.json", "--plan", d + "/plan"]
            out, sys.stdout = sys.stdout, open(os.devnull, "w")
            try:
                cli.main(args)
                with open(d + "/plan") as f:
                    p = json.load(f)
                p["entries"][0]["approved"] = True
                with open(d + "/plan", "w") as f:
                    json.dump(p, f)
                cli.main(args)
                with open(d + "/plan") as f:
                    self.assertTrue(json.load(f)["entries"][0]["approved"])
                self.assertFalse(os.path.exists(d + "/plan.old"))
                self.doc["sessions"].remove(session(self.doc, "203.0.113.77"))
                with open(d + "/r.json", "w") as f:
                    json.dump(self.doc, f)
                cli.main(args)
                with open(d + "/plan") as f:
                    self.assertFalse(any(e["approved"] for e in json.load(f)["entries"]))
                self.assertTrue(os.path.exists(d + "/plan.old"))
            finally:
                sys.stdout.close()
                sys.stdout = out


class Guard(unittest.TestCase):
    LIVE = "BIRD 3.1.8 ready.\nAccess restricted\nName Proto Table State Since Info\n%s"

    def go(self, live_conf, staged, rows=(), manifest=None, running=True, accept=(), birdc=None):
        files = {"/s/bird.conf": staged}
        if live_conf is not None:
            files.update(live_conf if isinstance(live_conf, dict) else {"/etc/bird/bird.conf": live_conf})
        if manifest is not None:
            files["/m.json"] = manifest
        text = self.LIVE % "\n".join("%s BGP --- up 12:00:00.000 Established\n  BGP state: Established\n    Neighbor address: %s\n"
                                     "    Neighbor AS: %s\n    Local AS: 64500\n" % r for r in rows)
        h = fake_host(files, run={"birdc -r show protocols all": birdc or (0, text, "")})
        return guard(h, "/etc/bird/bird.conf", "/s/bird.conf", manifest_path="/m.json", running=running, accept=accept)

    MINE = 'protocol bgp mine { local as 64500; neighbor 192.0.2.1 as 2; password "fixture-x"; ipv4 { import all; export none; }; }\n'

    def test_new_router(self):
        self.assertEqual(self.go(None, self.MINE, running=False), {"blocked": [], "warnings": [], "adopted": []})

    def test_hand_made_session_blocks(self):
        r = self.go(self.MINE, "protocol device {}", [("mine", "192.0.2.1", 2)])
        self.assertEqual([b["session"] for b in r["blocked"]], ["mine"])
        self.assertIn("/etc/bird/bird.conf:1", r["blocked"][0]["reason"])
        self.assertNotIn("fixture-x", json.dumps(r))
        self.assertEqual(self.go(self.MINE, "protocol device {}", accept=["192.0.2.1"])["blocked"], [])
        self.assertTrue(self.go(self.MINE, "protocol device {}", running=False)["blocked"], "also when BIRD is stopped")

    def test_session_only_in_the_running_daemon(self):
        r = self.go("protocol device {}", "protocol device {}", [("ghost", "192.0.2.7", 7)])
        self.assertEqual([b["session"] for b in r["blocked"]], ["ghost"])

    def test_adopted_session(self):
        r = self.go(self.MINE, self.MINE, [("mine", "192.0.2.1", 2)])
        self.assertEqual((r["blocked"], r["adopted"]), ([], ["mine"]))
        renamed = self.go(self.MINE, self.MINE.replace("bgp mine", "bgp tr_mine"), [("mine", "192.0.2.1", 2)])
        self.assertEqual(renamed["blocked"], [])
        self.assertTrue(any("restart" in w for w in renamed["warnings"]))

    def test_losing_the_password_or_changing_the_as_blocks(self):
        r = self.go(self.MINE, self.MINE.replace('password "fixture-x"; ', ""))
        self.assertIn("password", r["blocked"][0]["reason"])
        r = self.go(self.MINE, self.MINE.replace("as 2;", "as 3;"))
        self.assertIn("from 2 to 3", r["blocked"][0]["reason"])

    def test_our_own_sessions_may_go(self):
        gen = {"/etc/bird/bird.conf": 'include "generated/70-ebgp.conf";', "/etc/bird/generated/70-ebgp.conf": "# Ansible managed\n" + self.MINE}
        self.assertEqual(self.go(gen, "protocol device {}")["blocked"], [])
        # Once a deploy has recorded its sessions, one typed into a generated file is seen for what it is.
        self.assertTrue(self.go(gen, "protocol device {}", manifest='{"peers": ["192.0.2.99"]}')["blocked"])
        self.assertEqual(self.go(gen, "protocol device {}", manifest='{"peers": ["192.0.2.1"]}')["blocked"], [])
        # A look-alike file without our header is not ours.
        gen["/etc/bird/generated/70-ebgp.conf"] = self.MINE
        self.assertTrue(self.go(gen, "protocol device {}")["blocked"])

    def test_cannot_tell_means_no(self):
        self.assertTrue(self.go(self.MINE, self.MINE, birdc=(1, "", "Unable to connect to server control socket"))["blocked"])
        self.assertTrue(self.go(self.MINE, "protocol bgp x {")["blocked"], "staged config not readable")

    def test_disabled_session_only_warns(self):
        r = self.go(self.MINE.replace("{ local", "{ disabled; local"), "protocol device {}", running=False)
        self.assertEqual(r["blocked"], [])
        self.assertTrue(any("mine" in w for w in r["warnings"]))

    def test_other_protocols_are_mentioned(self):
        r = self.go("protocol static extra { ipv4; route 10.0.0.0/8 blackhole; }", "protocol device {}")
        self.assertTrue(any("extra" in w for w in r["warnings"]))


if __name__ == "__main__":
    unittest.main()
