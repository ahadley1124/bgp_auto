"""Router discovery may only read. These tests are the fence around that promise."""
import ast, os, unittest

from discovery_replay import ROOT
from discovery import runner

ROUTER_SIDE = ["detect", "bird", "birdconf", "frr", "frrconf", "linux", "collect", "hostinfo", "guard", "redact", "facts"]


class AllowList(unittest.TestCase):
    def test_nothing_that_changes_a_router_is_allowed(self):
        for cmd in (["birdc", "-r", "configure"], ["birdc", "-r", "disable", "all"], ["birdc", "-r", "restart", "x"],
                    ["birdc", "-r", "reload", "in", "all"], ["birdc", "-r", "down"], ["birdc", "-r", "configure", "check"],
                    ["birdc", "show", "protocols", "all"],                 # without -r BIRD would accept changes
                    ["birdc", "-s", "/run/bird.ctl", "show", "status"],
                    ["birdc", "-r", "show", "protocols", "all", "configure"],
                    ["birdc", "-r", "show", "route"],                       # a full table
                    ["vtysh", "-c", "configure terminal"], ["vtysh", "-c", "clear bgp *"], ["vtysh", "-w"],
                    ["vtysh", "-c", "write memory"], ["vtysh", "-b"], ["vtysh", "-f", "/tmp/x"],
                    ["vtysh", "-c", "show version", "-c", "configure terminal"],
                    ["vtysh", "-c", "show version\nconfigure terminal"], ["vtysh", "-c", "show version\n"],
                    ["vtysh", "-c", "show bgp ipv4 unicast 192.0.2.0/24\nclear json"],
                    ["ip", "link", "set", "eth0", "down"], ["ip", "-j", "route", "add", "default"],
                    ["ip", "-j", "route", "flush", "cache"], ["ip", "netns", "exec", "x", "sh"],
                    ["ip", "xfrm", "state"],                                 # prints IPsec keys
                    ["wg", "show", "all", "dump"], ["wg", "showconf", "wg0"], ["wg", "show", "wg0", "private-key"],
                    ["wg", "show", "all", "preshared-keys"], ["wg", "set", "wg0"],
                    ["bird", "-c", "/etc/bird/bird.conf"], ["bird"], ["sh", "-c", "true"], ["cat", "/etc/shadow"], []):
            self.assertFalse(runner.allowed(cmd), cmd)
            with self.assertRaises(runner.Refused):
                runner.Host().run(cmd)

    def test_arguments_cannot_smuggle_anything_in(self):
        ok = ["birdc", "-r", "-s", "/run/bird/bird.ctl", "show", "route", "192.0.2.0/24", "export", "peer1"]
        self.assertTrue(runner.allowed(ok))
        for i, bad in ((3, "/run/x; reboot"), (3, "--help"), (3, "/run/x\n"), (6, "all"), (6, "192.0.2.0/24 all"),
                       (8, "peer1; configure"), (8, "peer1\nconfigure"), (8, "'a b'"), (8, "-r")):
            self.assertFalse(runner.allowed(ok[:i] + [bad] + ok[i + 1:]), bad)
        for bad in ("10.0.0.1; reboot", "-6", "10.0.0.1\n", "all"):
            self.assertFalse(runner.allowed(["ip", "-j", "route", "get", "fibmatch", bad]), bad)

    def test_every_entry_only_shows(self):
        for entry in runner.ALLOWED:
            text = " ".join(entry)
            self.assertRegex(text, r"\bshow\b|^ip -j (route|addr|-d)|^bird --(version|help)$|^pveversion$", text)
            if entry[0] == "birdc":
                self.assertEqual(entry[1], "-r")
            for word in ("set", "add", "del", "delete", "flush", "replace", "change", "configure", "clear", "write", "dump",
                         "private", "preshared", "reload", "restart", "enable", "disable"):
                self.assertNotIn(word, text.split(), text)

    def test_only_ip_and_wg_enter_another_namespace(self):
        with self.assertRaises(runner.Refused):
            runner.Host().run(["bird", "--version"], netns_pid=1)
        with self.assertRaises(ValueError):
            runner.Host().run(["ip", "-j", "addr", "show"], netns_pid="1; reboot")


class Source(unittest.TestCase):
    """No router-side module may run a program or open a file itself."""

    def test_modules_go_through_the_runner(self):
        for name in ROUTER_SIDE:
            with open(os.path.join(ROOT, "discovery", name + ".py")) as f:
                tree = ast.parse(f.read())
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    mods = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module]
                    for m in mods:
                        self.assertNotIn(m.split(".")[0], ("subprocess", "socket", "shutil", "ctypes", "pty", "urllib", "http",
                                                          "tempfile", "pathlib"), "%s imports %s" % (name, m))
                if isinstance(node, ast.Call):
                    f = node.func
                    called = f.id if isinstance(f, ast.Name) else (f.value.id + "." + f.attr if isinstance(f, ast.Attribute)
                                                                   and isinstance(f.value, ast.Name) else "")
                    self.assertNotIn(called, ("open", "exec", "eval", "__import__"), name)
                    if called.startswith("os."):
                        self.fail("%s calls %s" % (name, called))

    def test_the_runner_only_opens_for_reading(self):
        with open(os.path.join(ROOT, "discovery", "runner.py")) as f:
            tree = ast.parse(f.read())
        opens = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "open"]
        self.assertEqual([n.args[1].value for n in opens], ["rb"])
        runs = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and isinstance(n.func.value, ast.Name) and n.func.value.id == "subprocess"]
        self.assertEqual(len(runs), 1)
        self.assertNotIn("shell", [k.arg for k in runs[0].keywords])


if __name__ == "__main__":
    unittest.main()
