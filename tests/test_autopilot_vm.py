"""autopilot.proxmox_vm against a fake Proxmox that enforces the real API schema (pve-docs 9.3.1)."""
import ast
import dataclasses
import os
import sys
import tempfile
import unittest
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "autopilot"))
import fakes  # noqa: E402
from autopilot.proxmox_vm import Builder, Client, FileJournal, Nic, Settings, VMSpec, parse_ssh_keys  # noqa: E402
from autopilot.proxmox_vm.spec import SpecError  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.pve = fakes.FakeProxmox().start()
        self.addCleanup(self.pve.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.journal = FileJournal(self.dir)
        self.b = self.builder()

    def builder(self, **kw):
        s = dict(node="pve1", pool="built", storage="local-zfs", allowed_bridges=("vmbr0", "vmbr1", "vmbr9"), poll=0.01, clone_wait=1, start_wait=0.05)
        s.update(kw)
        return Builder(Client(self.pve.url, fakes.TOKEN, self.pve.ca), Settings(**s), FileJournal(self.dir))

    def spec(self, **kw):
        d = dict(key="req-1", vmid=20001, name="web1", template="debian-13", cores=2, memory_mb=2048, disk_gb=20, ssh_keys=(fakes.KEY_SITE,),
                 nics=(Nic("vmbr0", ("192.0.2.50/24", "2001:db8:1::50/64"), ("192.0.2.1", "2001:db8:1::1"), vlan=30),), nameservers=("192.0.2.53",))
        d.update(kw)
        return VMSpec(**d)

    def refused(self, spec, text, builder=None):
        r = (builder or self.b).build(spec)
        self.assertEqual(r.status, "refused", r)
        self.assertIn(text, r.message)
        self.assertEqual(self.pve.writes(), [], "a refused request must not reach Proxmox")


class Build(Base):
    def test_builds_configures_starts_and_confirms(self):
        r = self.b.build(self.spec())
        self.assertEqual((r.status, r.vmid), ("done", 20001), r)
        vm = self.pve.vms[20001]
        c = vm["config"]
        self.assertEqual((vm["name"], vm["status"], vm["pool"]), ("web1", "running", "built"))
        self.assertEqual((c["cores"], c["memory"], c["onboot"]), ("2", "2048", "1"))
        self.assertIn("size=20G", c["scsi0"])
        self.assertEqual(c["net0"], "virtio,bridge=vmbr0,firewall=1,tag=30")
        self.assertEqual(c["ipconfig0"], "ip=192.0.2.50/24,ip6=2001:db8:1::50/64,gw=192.0.2.1,gw6=2001:db8:1::1")
        self.assertEqual(urllib.parse.unquote(c["sshkeys"]), fakes.KEY_SITE + "\n")
        self.assertNotIn("cipassword", c)

    def test_second_call_changes_nothing(self):
        self.b.build(self.spec())
        n = len(self.pve.writes())
        self.assertEqual(self.builder().build(self.spec()).status, "done")
        self.assertEqual(len(self.pve.writes()), n)

    def test_dry_run_checks_but_writes_nothing(self):
        r = self.b.build(self.spec(), dry_run=True)
        self.assertEqual(r.status, "checked")
        self.assertEqual(self.pve.writes(), [])
        self.assertIsNone(self.journal.get("req-1"))

    def test_slow_clone_is_picked_up_by_the_next_call(self):
        self.pve.clone_polls = 10 ** 6
        self.assertEqual(self.builder(clone_wait=0).build(self.spec()).status, "pending")
        for t in self.pve.tasks.values():
            t["polls"] = 1
        self.assertEqual(self.b.build(self.spec()).status, "done")
        self.assertEqual(sum(c[1].endswith("/clone") for c in self.pve.writes()), 1)

    def test_crash_after_every_single_write_never_makes_a_second_vm(self):
        """The process dies right after Proxmox did what it was asked, before it hears back."""
        for step in ("POST clone", "POST config", "PUT resize", "POST start"):
            with self.subTest(step):
                self.setUp()
                self.pve.fail[step] = "drop"
                self.assertNotEqual(self.b.build(self.spec()).status, "done")
                r = self.builder().build(self.spec())
                self.assertEqual(r.status, "done", r)
                self.assertEqual(sorted(self.pve.vms), [9000, 20001])
                self.assertEqual(sum(c[1].endswith("/clone") for c in self.pve.writes()), 1)
                self.assertIn("size=20G", self.pve.vms[20001]["config"]["scsi0"])

    def test_lost_journal_finds_its_own_vm_again(self):
        self.b.build(self.spec())
        for f in os.listdir(self.dir):
            os.unlink(os.path.join(self.dir, f))
        n = len(self.pve.writes())
        self.assertEqual(self.builder().build(self.spec()).status, "done")
        self.assertEqual(len(self.pve.writes()), n, "a running VM must not be configured again")

    def test_failed_clone_that_left_nothing_can_be_tried_again(self):
        self.pve.clone_result = "clone failed: no space"
        r = self.b.build(self.spec())
        self.assertEqual(r.status, "refused")
        self.assertIn("no space", r.message)
        self.pve.clone_result = "OK"
        self.assertEqual(self.b.build(self.spec()).status, "done")

    def test_vm_that_does_not_come_up_is_pending_then_failed_and_left_alone(self):
        self.pve.agent_answers = False
        r = self.b.build(self.spec())
        self.assertEqual(r.status, "pending")
        self.assertIn("agent", r.message)
        r = self.builder(give_up_after=0).build(self.spec())
        self.assertEqual(r.status, "failed")
        self.assertEqual(self.pve.vms[20001]["status"], "running")
        self.pve.agent_answers = True
        b = self.builder()
        self.assertEqual(b.build(self.spec()).status, "failed", "a failure stays until a person says retry")
        self.assertTrue(b.retry("req-1"))
        self.assertEqual(b.build(self.spec()).status, "done")

    def test_edit_while_building_keeps_the_first_version_and_says_so(self):
        self.pve.agent_answers = False
        self.b.build(self.spec())
        self.pve.agent_answers = True
        r = self.b.build(self.spec(memory_mb=8192))
        self.assertEqual((r.status, r.spec_changed), ("done", True))
        self.assertEqual(self.pve.vms[20001]["config"]["memory"], "2048")

    def test_vm_swapped_for_another_one_is_not_touched(self):
        self.pve.fail["POST config"] = (500, "timeout")
        self.b.build(self.spec())
        self.pve.vms[20001] = fakes.FakeProxmox.vm("someone-elses", config={"scsi0": "x:y,size=5G"})
        n = len(self.pve.writes())
        r = self.b.build(self.spec())
        self.assertEqual(r.status, "failed")
        self.assertIn("marker", r.message)
        self.assertEqual(len(self.pve.writes()), n)


class Refusals(Base):
    def test_no_key_no_vm(self):
        self.refused(self.spec(ssh_keys=()), "no SSH public key")

    def test_template_with_password_or_without_cloud_init(self):
        self.pve.vms[9000]["config"]["cipassword"] = "**********"
        self.refused(self.spec(), "password")
        del self.pve.vms[9000]["config"]["cipassword"], self.pve.vms[9000]["config"]["ide2"]
        self.refused(self.spec(), "no cloud-init drive")

    def test_template_must_be_a_template(self):
        self.pve.vms[500] = fakes.FakeProxmox.vm("plain")
        self.refused(self.spec(template="plain"), "found 0")
        self.refused(self.spec(template="500"), "found 0")
        self.refused(self.spec(disk_gb=2), "never shrunk")

    def test_duplicates(self):
        self.pve.vms[20001] = fakes.FakeProxmox.vm("other")
        self.refused(self.spec(), "VMID 20001 is in use")
        self.pve.vms = {9000: self.pve.vms[9000], 300: fakes.FakeProxmox.vm("WEB1", config={"ipconfig0": "ip=192.0.2.50/26,gw=192.0.2.1"})}
        r = self.b.build(self.spec())
        self.assertIn("a guest named web1 exists", r.message)
        self.assertIn("address 192.0.2.50 is used by guest WEB1", r.message)
        self.pve.vms[300] = fakes.FakeProxmox.vm("ct", kind="lxc", config={"net0": "name=eth0,bridge=vmbr0,ip=192.0.2.50/24"})
        self.refused(self.spec(), "used by guest ct")

    def test_token_that_sees_only_its_pool_is_refused(self):
        self.pve.privs["/"].remove("VM.Audit")
        self.refused(self.spec(), "cannot see all VMs")

    def test_bridges(self):
        self.refused(self.spec(nics=(Nic("vmbr7", ("192.0.2.50/24",)),)), "not in allowed_bridges")
        self.refused(self.spec(nics=(Nic("vmbr9", ("192.0.2.50/24",)),)), "is down")
        self.refused(self.spec(nics=(Nic("vmbr5", ("192.0.2.50/24",)),)), "does not exist", self.builder(allowed_bridges=("vmbr5",)))
        self.refused(self.spec(), "VLAN 30", self.builder(allowed_vlans=(40,)))

    def test_capacity(self):
        self.pve.vms[300] = fakes.FakeProxmox.vm("big", memory=60000)
        self.refused(self.spec(), "not enough memory")
        del self.pve.vms[300]
        self.pve.free = 60
        self.refused(self.spec(), "not enough space")
        self.refused(self.spec(cores=16), "over the limit")

    def test_missing_rights_are_reported(self):
        self.pve.privs["/pool/built"].remove("VM.Allocate")
        r = self.b.build(self.spec())
        self.assertEqual(r.status, "refused")
        self.assertIn("403", r.message)
        self.assertEqual(sorted(self.pve.vms), [9000])

    def test_hostile_values(self):
        for bad in ("web1;reboot", "web1\nsshkeys: x", "$(id)", "{{ x }}", "-web", "a" * 64, "", "web1\n"):
            self.assertTrue(self.spec(name=bad).problems(), bad)
        for nic in (Nic("vmbr0,tag=1", ("192.0.2.50/24",)), Nic("vmbr0", ("192.0.2.50/24,gw=6.6.6.6",)), Nic("vmbr0", ("192.0.2.50/24",), ("192.0.2.1,x",)),
                    Nic("vmbr0", ("192.0.2.50/24",), mac="BC:24:11:00:00:01,bridge=vmbr9"), Nic("vmbr0", ("192.0.2.0/24",)), Nic("vmbr0", ("127.0.0.1/8",)),
                    Nic("vmbr0", ("192.0.2.50/24",), ("198.51.100.1",)), Nic("vmbr0", ("192.0.2.50/24",), vlan=5000), Nic("vmbr0", ())):
            self.assertTrue(self.spec(nics=(nic,)).problems(), nic)
        for kw in ({"user": "root"}, {"user": "a b"}, {"template": "x/../y"}, {"tags": ("a;b",)}, {"searchdomain": "a b"}, {"nameservers": ("x",)},
                   {"cores": True}, {"memory_mb": 2048.5}, {"key": "a\nb"}):
            self.assertTrue(self.spec(**kw).problems(), kw)
        self.assertEqual(self.spec().problems(), [])


class Keys(unittest.TestCase):
    def test_good(self):
        self.assertEqual(parse_ssh_keys("\n%s\r\n\n%s\n" % (fakes.KEY_SITE, fakes.KEY_CUSTOMER)), [fakes.KEY_SITE, fakes.KEY_CUSTOMER])

    def test_bad(self):
        k = fakes.KEY_SITE.split(" ")
        for bad in ("hello", "ssh-ed25519", "ssh-ed25519 AAAA", "ssh-rsa " + k[1], 'command="id" ' + fakes.KEY_SITE, k[0] + " " + k[1][:-8] + "AAAA AAAA",
                    fakes.KEY_SITE + "`id`", "ssh-dss " + k[1], "#cloud-config", k[0] + " " + k[1][:40]):
            with self.assertRaises(SpecError, msg=bad):
                parse_ssh_keys(bad)
        with self.assertRaises(SpecError):
            parse_ssh_keys(fakes.KEY_SITE + "\nnot a key")


class SelfContained(unittest.TestCase):
    def test_no_imports_from_outside_and_no_foreign_words(self):
        """It will be reused elsewhere, so it may know nothing about NetBox or BGP."""
        d = os.path.join(fakes.ROOT, "autopilot", "proxmox_vm")
        for name in sorted(f for f in os.listdir(d) if f.endswith(".py")):
            with open(os.path.join(d, name)) as f:
                text = f.read()
            for w in ("netbox", "bgp", "bandit", "session"):
                self.assertNotIn(w, text.lower(), name)
            for n in ast.walk(ast.parse(text)):
                if isinstance(n, ast.ImportFrom) and n.level:
                    self.assertEqual(n.level, 1, name)
                elif isinstance(n, (ast.Import, ast.ImportFrom)):
                    for m in [n.module] if isinstance(n, ast.ImportFrom) else [a.name for a in n.names]:
                        self.assertIn(m.split(".")[0], sys.stdlib_module_names, name)

    def test_spec_survives_the_journal(self):
        s = VMSpec(key="k", vmid=1000, name="a", template="t", cores=1, memory_mb=512, disk_gb=5, nics=(Nic("vmbr0", ("192.0.2.9/24",)),), ssh_keys=("x",))
        self.assertEqual(VMSpec.from_dict(s.to_dict()), s)
        self.assertNotEqual(dataclasses.replace(s, cores=2).digest(), s.digest())


if __name__ == "__main__":
    unittest.main()
