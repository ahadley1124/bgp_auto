"""The playbooks around router discovery: the BIRD deploy's check for hand-made sessions, and
discover.yml / adopt.yml against a real BIRD in a network namespace and a fake NetBox."""
import json, os, shutil, subprocess, sys, tempfile, time, unittest

from discovery_replay import HERE, ROOT, SECRETS
import discovery_lab as lab
import test_ansible


@unittest.skipUnless(test_ansible.HAVE, "needs ansible-playbook and bird")
class DeployGuard(unittest.TestCase):
    """deploy.yml on one router that somebody configured by hand."""
    ansible, calls = test_ansible.AnsibleFlow.ansible, test_ansible.AnsibleFlow.calls

    @classmethod
    def setUpClass(cls):
        test_ansible.AnsibleFlow.setUpClass.__func__(cls)

    @classmethod
    def tearDownClass(cls):
        test_ansible.AnsibleFlow.tearDownClass.__func__(cls)

    def deploy(self, **ev):
        return self.ansible("deploy.yml", "--tags", "bird", "-e", json.dumps(dict(ev, bgp_limit="vultr-transit")))

    def test_hand_made_session(self):
        host = os.path.join(self.tmp, "vultr-transit")
        conf = host + "/etc-bird/bird.conf"
        os.makedirs(host + "/etc-bird/peers")
        mine = {conf: 'router id 10.255.255.1;\nprotocol device {}\ninclude "peers/*.conf";\n',
                host + "/etc-bird/peers/friend.conf": 'protocol bgp friend { local as 17290; neighbor 192.0.2.200 as 64496;\n'
                                                      '  password "fixture-friend-pass"; ipv4 { import none; export none; }; }\n'}
        for path, text in mine.items():
            with open(path, "w") as f:
                f.write(text)
        with open(os.path.join(self.tmp, "HANDMADE_vultr-transit"), "w") as f:
            f.write("friend 192.0.2.200 64496\n")

        r = self.deploy()
        out = r.stdout + r.stderr
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("hand-made session friend to 192.0.2.200 AS64496", out)
        self.assertIn("nothing was changed", out)
        self.assertNotIn("fixture-friend-pass", out)
        self.assertFalse([c for c in self.calls() if c[2].startswith("configure")], "BIRD was not told anything")
        for path, text in mine.items():
            with open(path) as f:
                self.assertEqual(f.read(), text)
        self.assertFalse(os.path.exists(host + "/etc-bird/generated"))
        self.assertFalse(os.path.exists(host + "/bgp-auto/managed-sessions.json"))

        r = self.deploy(bgp_accept_session_removal=["192.0.2.200"])
        self.assertEqual(r.returncode, 0, r.stdout[-3000:])
        self.assertTrue(any(c[2].startswith("configure confirm") for c in self.calls()))
        with open(host + "/bgp-auto/managed-sessions.json") as f:
            self.assertIn("169.254.169.254", json.load(f)["peers"])

        # Still running according to birdc, so the next change is refused, or only warned about when asked.
        with open(host + "/etc-bird/generated/70-ebgp.conf", "a") as f:
            f.write("# touched\n")
        self.assertNotEqual(self.deploy().returncode, 0)
        r = self.deploy(bgp_handmade_sessions="warn")
        self.assertEqual(r.returncode, 0, r.stdout[-3000:])
        self.assertIn("WARNING, going ahead", r.stdout)


def netns_works():
    if os.geteuid() or not shutil.which("ip"):
        return False
    name = "dsc-probe-%d" % os.getpid()
    ok = subprocess.run(["ip", "netns", "add", name], stderr=subprocess.DEVNULL).returncode == 0
    subprocess.run(["ip", "netns", "del", name], stderr=subprocess.DEVNULL)
    return ok


@unittest.skipUnless(test_ansible.HAVE and netns_works(), "needs root, ansible-playbook, bird and network namespaces")
class Playbooks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="dsc-play")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.ns = "dsc-t%d" % os.getpid()
        lab.sh("ip netns add %s; ip -n %s link set lo up" % (self.ns, self.ns))
        self.addCleanup(lab.sh, "ip netns del " + self.ns, True)
        for a in ("192.0.2.1", "192.0.2.2", "192.0.2.3"):
            lab.sh("ip -n %s addr add %s/32 dev lo" % (self.ns, a))

    def spawn(self, *cmd, **kw):
        p = subprocess.Popen(["ip", "netns", "exec", self.ns] + list(cmd), **kw)

        def stop():
            p.kill()
            p.wait()
            if p.stdout:
                p.stdout.close()
        self.addCleanup(stop)
        return p

    def bird(self, name, text):
        base = os.path.join(self.tmp, name)
        with open(base + ".conf", "w") as f:
            f.write(text)
        self.spawn("bird", "-f", "-c", base + ".conf", "-s", base + ".ctl", stderr=subprocess.DEVNULL)

    def play(self, book, **ev):
        ev = dict({"discovery_out_dir": self.tmp + "/out", "discovery_same_netns": True}, **ev)
        r = subprocess.run(["ip", "netns", "exec", self.ns, "ansible-playbook", "-i", self.tmp + "/hosts.yml",
                            os.path.join(ROOT, "playbooks", book), "-e", json.dumps(ev)],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, env=self.env, cwd=ROOT)
        self.output += r.stdout
        return r

    def test_discover_then_adopt(self):
        self.output = ""
        me = ('protocol device {}\nprotocol bgp %s { strict bind; local 192.0.2.%d as %d; neighbor 192.0.2.%d as %d; multihop 2; '
              'connect retry time 1; password "fixture-transit-pass"; ipv4 { import all; export none; }; }\n')
        self.bird("peer", "router id 192.0.2.2;\n" + me % ("edge", 2, 64496, 1, 64500))
        self.bird("edge", "router id 192.0.2.1;\n" + me % ("transit", 1, 64500, 2, 64496)
                  + "protocol bgp spare { strict bind; local 192.0.2.1 as 64500; neighbor 192.0.2.3 as 64501; multihop 2; ipv4 { import none; export none; }; }\n")
        data = lab.netbox_data("edge")
        data["peers"] = []
        with open(self.tmp + "/netbox.json", "w") as f:
            json.dump(data, f)
        open(self.tmp + "/writes", "w").close()
        srv = self.spawn(sys.executable, os.path.join(HERE, "mock_netbox.py"), "--fixture", self.tmp + "/netbox.json",
                         "--write-log", self.tmp + "/writes", stdout=subprocess.PIPE, text=True)
        self.env = dict(os.environ, NETBOX_URL="http://127.0.0.1:" + srv.stdout.readline().strip(), NETBOX_TOKEN="testtoken",
                        ANSIBLE_FORCE_COLOR="0", ANSIBLE_CONFIG=os.path.join(ROOT, "ansible.cfg"))
        with open(self.tmp + "/hosts.yml", "w") as f:
            f.write("all: {hosts: {edge: {ansible_connection: local, discovery_socket: %s/edge.ctl}}}\n" % self.tmp)

        # Two BIRDs in this namespace (the neighbor is one): both are found.
        r = self.play("discover.yml", discovery_compare=False)
        self.assertEqual(r.returncode, 0, r.stdout[-3000:])
        with open(self.tmp + "/out/edge.json") as f:
            both = json.load(f)
        self.assertEqual(len(both["instances"]), 2)
        self.assertEqual({s["name"] for s in both["sessions"]}, {"edge", "transit", "spare"})

        # The neighbor's side of the session has the router's own address as peer; adopt only what is ours.
        def established():
            return "Established" in lab.sh("birdc -s %s/edge.ctl show protocols transit" % self.tmp)
        end = time.time() + 40
        while not established() and time.time() < end:
            time.sleep(1)
        before = lab.sh("birdc -s %s/edge.ctl show protocols | tail -n +2" % self.tmp)
        self.assertIn("Established", before)

        r = self.play("discover.yml")
        self.assertEqual(r.returncode, 0, r.stdout[-3000:])
        self.assertIn("bird: BIRD", r.stdout)
        self.assertNotEqual(self.play("discover.yml", discovery_strict=True).returncode, 0, "strict fails on differences")
        path = self.tmp + "/out/edge.plan.json"
        with open(path) as f:
            plan = json.load(f)
        self.assertEqual({e["approved"] for e in plan["entries"]}, {False})
        self.assertEqual(self.play("adopt.yml", adopt_write=True).returncode, 0)
        self.assertEqual(os.path.getsize(self.tmp + "/writes"), 0, "nothing approved, nothing written")

        for e in plan["entries"]:
            e["approved"] = e["session"] == "transit"
        self.assertEqual(sum(e["approved"] for e in plan["entries"]), 1)
        with open(path, "w") as f:
            json.dump(plan, f)
        r = self.play("adopt.yml")
        self.assertIn("DRY RUN", r.stdout)
        self.assertEqual(os.path.getsize(self.tmp + "/writes"), 0, "dry run by default")
        r = self.play("adopt.yml", adopt_write=True)
        self.assertEqual(r.returncode, 0, r.stdout[-3000:])
        with open(self.tmp + "/writes") as f:
            writes = [json.loads(l) for l in f]
        peers = [w for w in writes if "/bgp/peer/" in w["path"]]
        self.assertEqual([(w["method"], w["body"]["name"]) for w in peers], [("POST", "transit")])
        self.assertNotIn("192.0.2.3", json.dumps(writes))
        self.assertIn("1 already done", self.play("adopt.yml", adopt_write=True).stdout)
        with open(self.tmp + "/writes") as f:
            self.assertEqual(len(f.readlines()), len(writes))

        self.assertEqual(lab.sh("birdc -s %s/edge.ctl show protocols | tail -n +2" % self.tmp), before, "sessions untouched")
        for name in os.listdir(self.tmp + "/out"):
            if not name.endswith(".pyz"):
                with open(self.tmp + "/out/" + name) as f:
                    self.output += f.read()
        for s in SECRETS:
            self.assertNotIn(s, self.output)


if __name__ == "__main__":
    unittest.main()
