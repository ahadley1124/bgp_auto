"""Clone, configure, start and check one VM. Every step is written to the journal before it is taken."""
import dataclasses
import ipaddress
import re
import time
import typing
import urllib.parse

from .client import ProxmoxError
from .spec import Result, VMSpec, parse_ssh_keys

MARK = "vm-builder-key: "
DISK = re.compile(r"^(scsi|virtio|sata|ide)\d+$")
# Steps in the journal: clone-requested, cloning, cloned, configured, starting, started, done; or refused, failed.


@dataclasses.dataclass(frozen=True)
class Settings:
    node: str
    pool: str
    storage: str
    allowed_bridges: typing.Tuple[str, ...]
    allowed_vlans: typing.Optional[typing.Tuple[int, ...]] = None   # None: any
    memory_reserve_mb: int = 4096       # stays free for the host itself
    disk_reserve_gb: int = 50           # stays free on the storage
    max_cores: int = 8                  # per VM
    max_memory_mb: int = 16384
    max_disk_gb: int = 200
    confirm: str = "agent"              # agent: the guest agent reports the IP; running: Proxmox says it runs
    clone_wait: int = 540               # seconds build() waits for the clone; after that it returns "pending"
    start_wait: int = 240               # the same for the VM to come up
    give_up_after: int = 3600           # a started VM that still does not answer after this long is "failed"
    poll: float = 3.0


class Refuse(Exception):
    """Nothing was made for this request."""

    def __init__(self, problems):
        self.problems = [problems] if isinstance(problems, str) else list(problems)
        super().__init__("; ".join(self.problems))


class Broken(Exception):
    """A VM exists or may exist and a person has to look."""


class Builder(object):
    def __init__(self, client, settings, journal, log=None, clock=time.time):
        if settings.confirm not in ("agent", "running"):
            raise ValueError("confirm must be agent or running")
        self.c, self.s, self.j = client, settings, journal
        self.log = log or (lambda msg: None)
        self.clock = clock

    # ------------------------------------------------------------ public
    def build(self, spec, dry_run=False):
        """Create the VM, or go on where an earlier call stopped."""
        entry = self.j.get(spec.key)
        if entry and entry["step"] != "refused":
            first = VMSpec.from_dict(entry["spec"])
            res = self._result(entry) if dry_run or entry["step"] in ("done", "failed") else self._run(first, entry)
            res.spec_changed = first.digest() != spec.digest()
            return res
        try:
            template = self.check(spec)
        except Refuse as e:
            return Result("refused", None, str(e), "check", e.problems)
        except ProxmoxError as e:
            return Result("refused", None, str(e), "check", [str(e)])
        if dry_run:
            return Result("checked", spec.vmid, "would create %s (VMID %d) from template %d" % (spec.name, spec.vmid, template), "check")
        entry = {"spec": spec.to_dict(), "vmid": spec.vmid, "template": template, "step": "clone-requested", "at": self.clock()}
        if self._mine_exists(spec):          # the journal was lost, the VM was not
            entry.update(step="cloned" if self._never_started(spec) else "started", started_at=self.clock())
            self.log("VMID %d already carries this request's marker; going on with it" % spec.vmid)
        self.j.put(spec.key, entry)
        return self._run(spec, entry)

    def retry(self, key):
        """After a person fixed the cause: forget a failure and continue at the step that failed."""
        entry = self.j.get(key)
        if not entry or entry["step"] != "failed":
            return False
        self.j.put(key, dict(entry, step=entry.get("failed_step", "clone-requested"), error=None, started_at=self.clock()))
        return True

    # ------------------------------------------------------------ checks, before anything is made
    def check(self, spec):
        """Raises Refuse with every problem found; returns the template's VMID."""
        s, bad = self.s, list(spec.problems())
        if bad:
            raise Refuse(bad)
        for name, value, top in (("vCPUs", spec.cores, s.max_cores), ("memory (MB)", spec.memory_mb, s.max_memory_mb),
                                 ("disk (GB)", spec.disk_gb, s.max_disk_gb)):
            if value > top:
                bad.append("%s: %d is over the limit of %d" % (name, value, top))
        self._can_see_everything()
        guests = self.guests()
        mine = [g for g in guests if g.get("vmid") == spec.vmid and self._marker(g, spec)]
        if not mine:
            bad += self._free_vmid(spec.vmid)
            for g in guests:
                if str(g.get("name") or "").lower() == spec.name.lower():
                    bad.append("a guest named %s exists already (VMID %s)" % (spec.name, g.get("vmid")))
        bad += self._ip_clashes(spec, guests)
        template = self._template(spec, guests, bad)
        bad += self._bridges(spec)
        bad += self._capacity(spec, [g for g in guests if g not in mine])
        if bad:
            raise Refuse(bad)
        return template

    def guests(self):
        return self.c.get("cluster", "resources", type="vm") or []

    def _can_see_everything(self):
        """A token that sees only its own pool would call a used name or address free."""
        perms = self.c.get("access", "permissions") or {}
        for path in ("/vms", "/"):
            if "VM.Audit" in (perms.get(path) or {}):
                if perms[path]["VM.Audit"]:
                    return
                break
        raise Refuse("the Proxmox token cannot see all VMs (VM.Audit on /vms, propagated), so duplicates could not be found")

    def _config(self, g):
        return self.c.get("nodes", g["node"], g["type"], g["vmid"], "config") or {}

    def _marker(self, g, spec):
        if g.get("type") != "qemu" or g.get("template"):
            return False
        return (MARK + spec.key) in str(self._config(g).get("description") or "").splitlines()

    def _mine_exists(self, spec):
        return any(self._marker(g, spec) for g in self.guests() if g.get("vmid") == spec.vmid)

    def _free_vmid(self, vmid):
        try:
            self.c.get("cluster", "nextid", vmid=vmid)
            return []
        except ProxmoxError as e:
            if e.status in (400, 500):
                return ["VMID %d is in use by something else" % vmid]
            raise

    def _ip_clashes(self, spec, guests):
        want, bad = {str(i) for i in spec.ips()}, []
        for g in guests:
            if g.get("template") or g.get("vmid") == spec.vmid:
                continue
            for k, v in self._config(g).items():
                if not re.match(r"^(ipconfig|net)\d+$", k):
                    continue
                for a in re.findall(r"(?:^|,)ip6?=([^,/]+)/", str(v)):
                    try:
                        a = str(ipaddress.ip_address(a))
                    except ValueError:
                        continue
                    if a in want:
                        bad.append("address %s is used by guest %s (VMID %s)" % (a, g.get("name"), g.get("vmid")))
        return bad

    def _template(self, spec, guests, bad):
        want = str(spec.template)
        hits = [g for g in guests if g.get("type") == "qemu" and g.get("template") and want in (str(g.get("vmid")), g.get("name"))]
        if len(hits) != 1:
            bad.append("template %s: found %d on Proxmox that this token can see, need exactly one" % (want, len(hits)))
            return None
        t = hits[0]
        if t.get("node") != self.s.node:
            bad.append("template %s is on node %s, not on %s" % (want, t.get("node"), self.s.node))
            return None
        cfg = self._config(t)
        if t.get("lock") or cfg.get("lock"):
            bad.append("template %s is locked right now" % want)
        if "cipassword" in cfg:
            bad.append("template %s sets a password. Remove it: VMs are SSH key only" % want)
        if not any("cloudinit" in str(v) for k, v in cfg.items() if DISK.match(k)):
            bad.append("template %s has no cloud-init drive" % want)
        try:
            _, size = boot_disk(cfg)
            if size > spec.disk_gb * 1024:
                bad.append("the template's disk (%d MB) is larger than the %d GB asked for, and disks are never shrunk" % (size, spec.disk_gb))
        except ValueError as e:
            bad.append("template %s: %s" % (want, e))
        return int(t["vmid"])

    def _bridges(self, spec):
        have, bad = {}, []
        for n in self.c.get("nodes", self.s.node, "network", type="any_bridge") or []:
            have[n.get("iface")] = n
        for nic in spec.nics:
            if nic.bridge not in self.s.allowed_bridges:
                bad.append("bridge %s is not in allowed_bridges" % nic.bridge)
            elif nic.bridge not in have:
                bad.append("bridge %s does not exist on %s" % (nic.bridge, self.s.node))
            elif have[nic.bridge].get("active") in (0, "0"):
                bad.append("bridge %s on %s is down" % (nic.bridge, self.s.node))
            if self.s.allowed_vlans is not None and nic.vlan is not None and nic.vlan not in self.s.allowed_vlans:
                bad.append("VLAN %s is not in allowed_vlans" % nic.vlan)
        return bad

    def _capacity(self, spec, guests):
        s, bad = self.s, []
        st = self.c.get("nodes", s.node, "status") or {}
        total = int((st.get("memory") or {}).get("total") or 0) // 2 ** 20
        # What every guest may use, running or not: they can all be started again.
        given = sum(int(g.get("maxmem") or 0) for g in guests if g.get("node") == s.node and not g.get("template")) // 2 ** 20
        if given + spec.memory_mb + s.memory_reserve_mb > total:
            bad.append("not enough memory on %s: %d MB, of which guests have %d and %d stay reserved; %d more were asked for"
                       % (s.node, total, given, s.memory_reserve_mb, spec.memory_mb))
        cpus = int((st.get("cpuinfo") or {}).get("cpus") or 0)
        if spec.cores > cpus:
            bad.append("%s has only %d CPU threads" % (s.node, cpus))
        d = self.c.get("nodes", s.node, "storage", s.storage, "status") or {}
        free = int(d.get("avail") or 0) // 2 ** 30
        if not d.get("active", 1) or not d.get("enabled", 1):
            bad.append("storage %s is not active" % s.storage)
        elif "images" not in str(d.get("content") or "images"):
            bad.append("storage %s does not hold VM disks" % s.storage)
        elif free - spec.disk_gb < s.disk_reserve_gb:
            bad.append("not enough space on %s: %d GB free, %d stay reserved, %d were asked for" % (s.storage, free, s.disk_reserve_gb, spec.disk_gb))
        return bad

    # ------------------------------------------------------------ building
    def _save(self, entry, step, **more):
        entry.update(more, step=step, at=self.clock())
        self.j.put(entry["spec"]["key"], entry)
        self.log("VMID %d %s: %s" % (entry["vmid"], entry["spec"]["name"], step))

    def _result(self, entry):
        step, vmid = entry["step"], entry["vmid"]
        if step == "done":
            return Result("done", vmid, "VM %s is running as VMID %d" % (entry["spec"]["name"], vmid), step)
        if step == "failed":
            return Result("failed", vmid, entry.get("error") or "failed", entry.get("failed_step", ""), [entry.get("error") or "failed"])
        return Result("pending", vmid, entry.get("note") or "at step %s" % step, step)

    def _run(self, spec, entry):
        entry.pop("note", None)
        try:
            for step, act in (("clone-requested", self._clone), ("cloning", self._cloning), ("cloned", self._configure),
                              ("configured", self._start), ("starting", self._starting), ("started", self._confirm)):
                if entry["step"] == step and not act(spec, entry):
                    break
        except ProxmoxError as e:
            # Nothing is known to be wrong with the VM: keep the step, the caller tries again later.
            entry["note"] = "stopped at step %s: %s" % (entry["step"], e)
            self.j.put(spec.key, entry)
            return Result("failed", entry["vmid"], entry["note"], entry["step"], [str(e)])
        except Refuse as e:
            self.j.put(spec.key, dict(entry, step="refused", error=str(e)))
            return Result("refused", None, str(e), "clone", e.problems)
        except Broken as e:
            self._save(entry, "failed", failed_step=entry["step"], error=str(e))
        return self._result(entry)

    def _look(self, spec):
        """The VM's config, after proving that it is the one this request made."""
        try:
            cfg = self.c.get("nodes", self.s.node, "qemu", spec.vmid, "config") or {}
        except ProxmoxError as e:
            if e.status in (403, 404, 500):
                raise Broken("VMID %d cannot be read any more (%s). Was it removed?" % (spec.vmid, e))
            raise
        if (MARK + spec.key) not in str(cfg.get("description") or "").splitlines():
            raise Broken("VMID %d does not carry the marker of this request; leaving it alone" % spec.vmid)
        return cfg

    def _clone(self, spec, entry):
        used = [g for g in self.guests() if g.get("vmid") == spec.vmid]
        if used:
            if self._marker(used[0], spec) and not used[0].get("lock"):
                self._save(entry, "cloned")
                return True
            if used[0].get("lock") in ("clone", "create"):
                entry["note"] = "a clone into VMID %d is still running" % spec.vmid
                self.j.put(spec.key, entry)
                return False
            raise Broken("VMID %d exists but does not carry the marker of this request; leaving it alone" % spec.vmid)
        try:
            upid = self.c.post("nodes", self.s.node, "qemu", entry["template"], "clone", newid=spec.vmid, name=spec.name, full=1,
                               pool=self.s.pool, storage=self.s.storage,
                               description="Built automatically. Keep the next line: it says who asked for this VM.\n" + MARK + spec.key)
        except ProxmoxError as e:
            if e.status in (400, 401, 403):
                raise Refuse("Proxmox refused the clone: %s" % e)
            raise
        self._save(entry, "cloning", upid=upid)
        return True

    def _cloning(self, spec, entry):
        end = self.c.wait(self.s.node, entry["upid"], self.s.clone_wait, self.s.poll)
        if end is None:
            entry["note"] = "the clone is still running"
            self.j.put(spec.key, entry)
            return False
        if end != "OK" and not end.startswith("WARNINGS"):
            if any(g.get("vmid") == spec.vmid for g in self.guests()):
                raise Broken("the clone failed (%s) and left VMID %d behind. Remove it by hand, then retry" % (end, spec.vmid))
            raise Refuse("the clone failed and left nothing behind: %s" % end)
        self._save(entry, "cloned")
        return True

    def _never_started(self, spec):
        st = self.c.get("nodes", self.s.node, "qemu", spec.vmid, "status", "current") or {}
        return st.get("status") == "stopped"

    def _configure(self, spec, entry):
        cfg = self._look(spec)
        if cfg.get("lock"):
            entry["note"] = "VMID %d is locked (%s)" % (spec.vmid, cfg["lock"])
            self.j.put(spec.key, entry)
            return False
        if not self._never_started(spec):
            raise Broken("VMID %d is running before it was configured; leaving it alone" % spec.vmid)
        self._done(self.c.post("nodes", self.s.node, "qemu", spec.vmid, "config", **vm_config(spec, cfg)), "configuring")
        disk, size = boot_disk(self._look(spec))
        if size > spec.disk_gb * 1024:
            raise Broken("the disk is larger than asked for, and disks are never shrunk")
        if size < spec.disk_gb * 1024:
            self._done(self.c.put("nodes", self.s.node, "qemu", spec.vmid, "resize", disk=disk, size="%dG" % spec.disk_gb), "growing the disk")
        self._save(entry, "configured")
        return True

    def _done(self, upid, what):
        if not upid:
            return
        end = self.c.wait(self.s.node, upid, 300, self.s.poll)
        if end is None or (end != "OK" and not end.startswith("WARNINGS")):
            raise ProxmoxError("%s did not finish: %s" % (what, end or "still running"))

    def _start(self, spec, entry):
        cfg = self._look(spec)
        if not str(cfg.get("sshkeys") or "") or "cipassword" in cfg:
            raise Broken("VMID %d has no SSH key set, or has a password; not starting it" % spec.vmid)
        self._save(entry, "starting")
        return True

    def _starting(self, spec, entry):
        self._look(spec)
        if self._never_started(spec):
            upid = self.c.post("nodes", self.s.node, "qemu", spec.vmid, "status", "start")
            end = self.c.wait(self.s.node, upid, 300, self.s.poll)
            if end is None or (end != "OK" and not end.startswith("WARNINGS")):
                raise Broken("VMID %d did not start: %s" % (spec.vmid, end or "still trying after 5 minutes"))
        self._save(entry, "started", started_at=self.clock())
        return True

    def _confirm(self, spec, entry):
        end, want, why = time.monotonic() + self.s.start_wait, {str(i) for i in spec.ips()}, ""
        while True:
            st = self.c.get("nodes", self.s.node, "qemu", spec.vmid, "status", "current") or {}
            if st.get("status") != "running":
                raise Broken("VMID %d started but is %s now" % (spec.vmid, st.get("status")))
            if self.s.confirm == "running":
                break
            try:
                have = agent_ips(self.c.get("nodes", self.s.node, "qemu", spec.vmid, "agent", "network-get-interfaces"))
                if want <= have:
                    break
                why = "the guest has %s, not %s" % (", ".join(sorted(have)) or "no address", ", ".join(sorted(want - have)))
            except ProxmoxError as e:
                if e.status in (401, 403):
                    raise
                why = "the guest agent does not answer yet"
            if time.monotonic() >= end:
                if self.clock() - entry.get("started_at", 0) > self.s.give_up_after:
                    raise Broken("VMID %d runs, but %s. Look at its console; it was left as it is" % (spec.vmid, why))
                entry["note"] = "VMID %d runs, but %s" % (spec.vmid, why)
                self.j.put(spec.key, entry)
                return False
            time.sleep(self.s.poll)
        self._save(entry, "done")
        return True


# ---------------------------------------------------------------- config helpers


def _size_mb(text):
    m = re.search(r"(?:^|,)size=(\d+(?:\.\d+)?)([KMGT]?)(?:,|$)", text)
    if not m:
        raise ValueError("its disk has no size")
    return int(float(m.group(1)) * {"": 2 ** -20, "K": 2 ** -10, "M": 1, "G": 1024, "T": 1024 ** 2}[m.group(2)])


def boot_disk(cfg):
    """(name, size in MB) of the disk the VM boots from."""
    m = re.search(r"order=([^,]+)", str(cfg.get("boot") or ""))
    names = [n for n in (m.group(1).split(";") if m else []) if DISK.match(n)]
    names += sorted(k for k in cfg if DISK.match(k) and k not in names)
    for n in names:
        v = str(cfg.get(n) or "")
        if v and "media=cdrom" not in v and "cloudinit" not in v:
            return n, _size_mb(v)
    raise ValueError("it has no disk")


def vm_config(spec, current):
    """Parameters for the config call. Every value was checked by VMSpec.problems() and is rebuilt from parsed parts."""
    out = {"cores": spec.cores, "sockets": 1, "memory": spec.memory_mb, "onboot": spec.onboot, "agent": "enabled=1",
           "ciuser": spec.user, "digest": current.get("digest"),
           # Proxmox wants this one encoded once more than the form itself.
           "sshkeys": urllib.parse.quote("\n".join(parse_ssh_keys(spec.ssh_keys)) + "\n", safe="")}
    if spec.tags:
        out["tags"] = ";".join(spec.tags)
    if spec.nameservers:
        out["nameserver"] = " ".join(str(ipaddress.ip_address(a)) for a in spec.nameservers)
    if spec.searchdomain:
        out["searchdomain"] = spec.searchdomain
    for i, n in enumerate(spec.nics):
        out["net%d" % i] = "virtio%s,bridge=%s,firewall=1%s" % (
            "=" + n.mac.upper() if n.mac else "", n.bridge, ",tag=%d" % n.vlan if n.vlan is not None else "")
        parts = []
        for a in n.addresses:
            ip = ipaddress.ip_interface(a)
            parts.append("%s=%s" % ("ip" if ip.version == 4 else "ip6", ip))
        for g in n.gateways:
            gw = ipaddress.ip_address(g)
            parts.append("%s=%s" % ("gw" if gw.version == 4 else "gw6", gw))
        if parts:
            out["ipconfig%d" % i] = ",".join(parts)
    # What the template brought along for interfaces this VM does not have.
    drop = [k for k in current if re.match(r"^(net|ipconfig)\d+$", k) and k not in out]
    if drop:
        out["delete"] = ",".join(sorted(drop))
    return out


def agent_ips(answer):
    rows = answer.get("result") if isinstance(answer, dict) else answer
    out = set()
    for iface in rows or []:
        for a in iface.get("ip-addresses") or []:
            try:
                out.add(str(ipaddress.ip_address(str(a.get("ip-address")).split("%")[0])))
            except ValueError:
                pass
    return out
