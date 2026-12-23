"""Virtual machines: NetBox records marked `staged` become a VMSpec for proxmox_vm, and the result goes back into NetBox."""
import ipaddress
import re

from . import Stop
from .nbapi import NetBoxError, value
from .proxmox_vm import Builder, Client, FileJournal, Nic, Settings, SpecError, VMSpec, parse_ssh_keys
from .state import audit, content_id, paused

PATH = "virtualization/virtual-machines"
FIELDS = [
    {"object_types": ["virtualization.virtualmachine"], "name": "proxmox_vmid", "label": "Proxmox VMID", "type": "integer",
     "description": "Filled in by the autopilot when it has built the VM"},
    {"object_types": ["virtualization.virtualmachine"], "name": "ssh_public_keys", "label": "SSH public keys", "type": "longtext",
     "description": "One per line. Replaces the default key of the site"},
    {"object_types": ["virtualization.virtualmachine"], "name": "vm_template", "label": "Proxmox template", "type": "text",
     "description": "Name or VMID. Empty: the default template"},
    {"object_types": ["virtualization.vminterface"], "name": "proxmox_bridge", "label": "Proxmox bridge", "type": "text",
     "description": "Empty: the default bridge"},
    {"object_types": ["ipam.prefix"], "name": "vm_gateway", "label": "Gateway for VMs", "type": "text",
     "description": "Address of the router for VMs in this prefix"},
]


def setup_fields(nb, write, say=print):
    """Create the custom fields above. Existing ones are left alone."""
    have = {r["name"] for r in nb.all("extras/custom-fields")}
    for f in FIELDS:
        if f["name"] in have:
            say("exists        %s" % f["name"])
        elif write:
            nb.request("POST", "extras/custom-fields", dict(f, required=False))
            say("created       %s" % f["name"])
        else:
            say("would create  %s (%s)" % (f["name"], f["description"]))


def disk_gb(mb, version):
    """NetBox counts disks in MB since 4.1 and in GB before. 20 GB is written as 20000 or as 20480."""
    if version < (4, 1):
        return int(mb)
    return int(mb // 1000 if mb % 1000 == 0 else -(-mb // 1024))


class VMs(object):
    def __init__(self, cfg, nb, state, version, builder=None, say=print):
        self.cfg, self.nb, self.state, self.version, self.say = cfg, nb, state, version, say
        self.set = cfg.vms
        self.writes = cfg.vms["mode"] == "write"
        self.journal = FileJournal(cfg.path("vms", ""))
        self.builder = builder or make_builder(cfg, self.journal, say)
        self.alerts = []

    # ---- reading
    def read(self):
        clusters = self.nb.all("virtualization/clusters", name=self.cfg.site["cluster"])
        clusters = [c for c in clusters if c["name"] == self.cfg.site["cluster"]]
        if len(clusters) != 1:
            raise Stop("NetBox has %d clusters named %s, need exactly one" % (len(clusters), self.cfg.site["cluster"]))
        cid = clusters[0]["id"]
        self.vms = [v for v in self.nb.all(PATH, cluster_id=cid) if (v.get("cluster") or {}).get("id") == cid]
        ids = {v["id"] for v in self.vms}
        self.ifaces = [i for i in (self.nb.all("virtualization/interfaces", cluster_id=cid) if self.vms else []) if i["virtual_machine"]["id"] in ids]
        self.ips = {}
        for v in self.waiting():
            for ip in self.nb.all("ipam/ip-addresses", virtual_machine_id=v["id"]):
                if ip.get("assigned_object_type") == "virtualization.vminterface":
                    self.ips.setdefault(ip["assigned_object_id"], []).append(ip)
        return len(self.vms)

    def waiting(self):
        return [v for v in self.vms if value(v.get("status")) == self.set["ready_status"]]

    def unbuilt_addresses(self):
        """address -> VM name, for VMs that are ready but not running yet."""
        names = {i["id"]: i["virtual_machine"]["name"] for i in self.ifaces}
        return {ip["address"].split("/")[0]: names[k] for k, ips in self.ips.items() for ip in ips if k in names}

    # ---- NetBox record -> VMSpec
    def spec(self, vm):
        bad, cf = [], vm.get("custom_fields") or {}
        ifaces = sorted((i for i in self.ifaces if i["virtual_machine"]["id"] == vm["id"] and i.get("enabled", True)), key=lambda i: natural(i["name"]))
        nics = [self.nic(i, bad) for i in ifaces]
        text = cf.get("ssh_public_keys")
        keys = ()
        try:
            # Keys on the VM replace the default. A broken one is an error, never a reason to fall back.
            keys = tuple(parse_ssh_keys(text if text and text.strip() else self.set["ssh_keys"]))
        except SpecError as e:
            bad += ["%s: %s" % ("ssh_public_keys" if text and text.strip() else "vms.ssh_keys in the settings", p) for p in e.problems]
        for name in ("vcpus", "memory", "disk"):
            if not vm.get(name):
                bad.append("%s is empty" % name)
        cores = float(vm.get("vcpus") or 0)
        if cores != int(cores):
            bad.append("vCPUs must be a whole number")
        if bad:
            raise SpecError(bad)
        spec = VMSpec(key="netbox-vm-%d" % vm["id"], vmid=self.set["vmid_base"] + vm["id"], name=str(vm["name"]),
                      template=str(cf.get("vm_template") or self.set["template"]).strip(), cores=int(cores), memory_mb=int(vm["memory"]),
                      disk_gb=disk_gb(int(vm["disk"]), self.version), nics=tuple(nics), ssh_keys=keys, user=self.set["user"],
                      nameservers=tuple(self.set["nameservers"]), searchdomain=self.set["searchdomain"] or None, tags=("bgp-autopilot",))
        if spec.problems():
            raise SpecError(spec.problems())
        return spec

    def nic(self, iface, bad):
        cf, mode = iface.get("custom_fields") or {}, value(iface.get("mode"))
        vlan = iface.get("untagged_vlan")
        if iface.get("tagged_vlans") or mode in ("tagged", "tagged-all", "q-in-q"):
            bad.append("%s: only an untagged VLAN is supported" % iface["name"])
        addresses, gateways = [], []
        for ip in self.ips.get(iface["id"], []):
            if value(ip.get("status")) not in ("active", "reserved"):
                bad.append("%s: %s is %s" % (iface["name"], ip["address"], value(ip.get("status"))))
            addresses.append(ip["address"])
            bad += self.used_elsewhere(ip)
            gw = self.gateway(ip, bad)
            if gw:
                gateways.append(gw)
        if len(self.ips.get(iface["id"], [])) == 0:
            bad.append("%s has no IP address" % iface["name"])
        mac = iface.get("mac_address") or (iface.get("primary_mac_address") or {}).get("mac_address")
        return Nic(bridge=str(cf.get("proxmox_bridge") or self.set["bridge"]).strip(), addresses=tuple(addresses), gateways=tuple(gateways),
                   vlan=vlan["vid"] if vlan else None, mac=mac or None)

    def used_elsewhere(self, ip):
        host = ip["address"].split("/")[0]
        return ["%s is in NetBox twice (id %d and %d)" % (host, ip["id"], r["id"]) for r in self.nb.all("ipam/ip-addresses", address=host)
                if r["id"] != ip["id"] and r["address"].split("/")[0] == host]

    def gateway(self, ip, bad):
        """From the closest prefix with a vm_gateway, else from vms.gateways in the settings."""
        me = ipaddress.ip_interface(ip["address"])
        best = None
        for p in self.nb.all("ipam/prefixes", contains=str(me.ip)):
            net, gw = ipaddress.ip_network(p["prefix"]), (p.get("custom_fields") or {}).get("vm_gateway")
            if gw and me.ip in net and (best is None or net.prefixlen > best[0]):
                best = (net.prefixlen, gw)
        for pfx, gw in self.set["gateways"].items():
            net = ipaddress.ip_network(pfx)
            if best is None and net.version == me.version and me.ip in net:
                best = (net.prefixlen, gw)
        if best is None:
            bad.append("no gateway for %s: set vm_gateway on its prefix in NetBox" % ip["address"])
            return None
        return str(best[1]).strip().split("/")[0]

    def digest(self, vm):
        ifs = [i for i in self.ifaces if i["virtual_machine"]["id"] == vm["id"]]
        slim = [{k: v for k, v in i.items() if k not in ("last_updated", "created")} for i in ifs + sum((self.ips.get(i["id"], []) for i in ifs), [])]
        return content_id([{k: v for k, v in vm.items() if k not in ("last_updated", "created", "config_context")}, slim])

    # ---- one tick
    def tick(self):
        """Needs read() first."""
        done = 0
        for vm in sorted(self.waiting(), key=lambda v: v["id"]):
            key, digest = "vm-%d" % vm["id"], self.digest(vm)
            what = "VM %s" % re.sub(r"[^\x20-\x7e]", "?", str(vm["name"]))[:63]
            it = self.state.item(key, digest)
            begun = self.journal.get("netbox-vm-%d" % vm["id"])
            begun = begun if begun and begun["step"] != "refused" else None

            def pend(why, key=key, digest=digest, what=what):
                self.state.d["pending"][key] = {"digest": digest, "why": "%s: %s" % (what, why), "can_approve": False}
            if (vm.get("custom_fields") or {}).get("proxmox_vmid") and not begun:
                pend("is %s but has a VMID already. A VM that exists is never built or changed again" % self.set["ready_status"])
                continue
            try:
                spec = self.spec(vm)
            except (SpecError, ValueError) as e:
                if not begun:
                    pend("cannot be built: %s" % e)
                    continue
                spec = VMSpec.from_dict(begun["spec"])
            if not begun and not self.state.settled(it, self.set["settle_minutes"]):
                pend("is new; waiting %d minutes in case it is still being edited" % self.set["settle_minutes"])
                continue
            if not self.writes:
                res = self.builder.build(spec, dry_run=True)
                pend(("%s, but vms.mode is observe" if res.ok else "cannot be built: %s") % res.message)
                continue
            if self.state.gave_up(it):
                pend("gave up after %d tries: %s. Fix it, then run `retry %s`" % (it["tries"], it["error"], key))
                continue
            if not self.state.may_try(it):
                pend("failed (%s), will be tried again later" % it["error"])
                continue
            if done >= self.set["max_per_run"]:
                pend("its turn comes in the next run (limit %d per run)" % self.set["max_per_run"])
                continue
            if paused(self.cfg):
                pend("paused")
                continue
            done += 1
            if not begun:
                audit(self.cfg, "building", vm=spec.name, vmid=spec.vmid, netbox_id=vm["id"], spec=spec.to_dict())
            res = self.builder.build(spec)
            if res.status == "done":
                self.finish(vm, res, what, it, pend)
            elif res.status == "pending":
                pend(res.message)
            else:
                self.state.failed(it, res.message[:400])
                self.alerts.append("%s could not be built (%s): %s" % (what, res.status, res.message))
                audit(self.cfg, "failed", vm=spec.name, vmid=res.vmid, why=res.message, status=res.status, tries=it["tries"])
                pend(res.message)
            self.state.save()

    def finish(self, vm, res, what, it, pend):
        """Write the VMID and `active` back. Repeated until it works; the VM itself is not built again."""
        audit(self.cfg, "built", vm=vm["name"], vmid=res.vmid, netbox_id=vm["id"])
        body = {"status": "active", "custom_fields": {"proxmox_vmid": res.vmid}}
        if res.spec_changed:
            body.pop("status")
        try:
            now, etag = self.nb.get_with_etag("%s/%d" % (PATH, vm["id"]))
            have = (now.get("custom_fields") or {})
            if "proxmox_vmid" not in have:
                raise NetBoxError("the custom field proxmox_vmid does not exist. Run `setup-netbox --write`")
            if have["proxmox_vmid"] not in (None, res.vmid):
                raise NetBoxError("NetBox has another VMID (%s) for it now" % have["proxmox_vmid"])
            if value(now.get("status")) != self.set["ready_status"]:
                body.pop("status", None)        # someone set it by hand; that stands
            self.nb.request("PATCH", "%s/%d" % (PATH, vm["id"]), body, etag=etag)
        except NetBoxError as e:
            self.state.failed(it, str(e)[:400])
            self.alerts.append("%s runs as VMID %d, but NetBox could not be updated: %s" % (what, res.vmid, e))
            pend("runs as VMID %d, but NetBox could not be updated: %s" % (res.vmid, e))
            return
        if res.spec_changed:
            pend("runs as VMID %d, but its NetBox record was edited while it was being built. Compare the two, change the VM by hand, "
                 "then set the record to active" % res.vmid)
            self.alerts.append("%s was edited in NetBox while it was being built; the VM has the older settings" % what)
            return
        audit(self.cfg, "recorded", vm=vm["name"], vmid=res.vmid)
        self.state.d["items"].pop("vm-%d" % vm["id"], None)
        self.say("%s runs as VMID %d" % (what, res.vmid))


def natural(name):
    return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", str(name))]


def make_builder(cfg, journal, say=print):
    p = cfg.proxmox
    for k in ("url", "node", "pool", "storage", "allowed_bridges"):
        if not p[k]:
            raise Stop("fill in proxmox.%s in %s" % (k, cfg.file))
    client = Client(p["url"], cfg.credential(p["token"]), p["ca_file"] or None)
    return Builder(client, Settings(node=p["node"], pool=p["pool"], storage=p["storage"], allowed_bridges=tuple(p["allowed_bridges"]),
                                    allowed_vlans=tuple(p["allowed_vlans"]) or None, memory_reserve_mb=p["memory_reserve_mb"],
                                    disk_reserve_gb=p["disk_reserve_gb"], max_cores=p["max_cores"], max_memory_mb=p["max_memory_mb"],
                                    max_disk_gb=p["max_disk_gb"], confirm=p["confirm"]), journal, say)

