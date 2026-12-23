"""Fill a throwaway NetBox with a small network: Columbus, one other site, and things in between.

Only documentation addresses and ASNs. Used by live_netbox.py.
"""


from autopilot.nbapi import NetBoxError


class Seed(object):
    def __init__(self, nb):
        self.nb, self.ids = nb, {}

    def add(self, name, path, /, **body):
        try:
            got = self.nb.request("POST", path, body)[0]
        except NetBoxError as e:
            if "Expected pk value" not in str(e):
                raise
            # netbox-routing 0.5 wants the number of the object type here
            types = {"%s.%s" % (r["app_label"], r["model"]): r["id"] for r in self.nb.all("core/object-types")}
            got = self.nb.request("POST", path, {k: types.get(v, v) if k.endswith("_type") else v for k, v in body.items()})[0]
        self.ids[name] = got["id"]
        return got["id"]

    def patch(self, path, name, /, **body):
        self.nb.request("PATCH", "%s/%d" % (path, self.ids[name]), body)

    def run(self):
        a, i = self.add, self.ids
        for obj, name, kind, extra in (
                ("dcim.device", "loopback_ip", "text", {}), ("dcim.device", "bgp_primary", "boolean", {}), ("dcim.device", "hub", "text", {}),
                ("dcim.device", "short_name", "text", {}), ("dcim.device", "routing_daemon", "text", {}), ("dcim.device", "peers", "json", {}),
                ("dcim.device", "wg_private_key", "text", {}), ("dcim.device", "ansible_user", "text", {}),
                ("virtualization.virtualmachine", "owner_device", "object", {"related_object_type": "dcim.device"})):
            a("cf " + name, "extras/custom-fields", name=name, type=kind, object_types=[obj], **extra)
        a("tag originate", "extras/tags", name="bgp-originate", slug="bgp-originate")
        a("tag anycast", "extras/tags", name="bgp-anycast", slug="bgp-anycast")
        a("tag east", "extras/tags", name="only-east", slug="only-east")
        a("columbus", "dcim/sites", name="Columbus", slug="columbus", status="active")
        a("east", "dcim/sites", name="East", slug="east", status="active")
        a("mfr", "dcim/manufacturers", name="Generic", slug="generic")
        a("dt", "dcim/device-types", manufacturer=i["mfr"], model="Server", slug="server")
        a("dt lo", "dcim/interface-templates", device_type=i["dt"], name="lo", type="virtual")
        a("dt wan", "dcim/interface-templates", device_type=i["dt"], name="wan", type="1000base-t")
        a("dt east", "dcim/device-types", manufacturer=i["mfr"], model="East only", slug="east-only")
        a("transit", "dcim/device-roles", name="Transit Router", slug="transit-router")
        a("ix", "dcim/device-roles", name="IX Router", slug="ix-router")
        a("mon", "dcim/device-roles", name="Monitoring", slug="monitoring")
        a("rir", "ipam/rirs", name="Example RIR", slug="example-rir")
        for asn in (17290, 64496, 64497, 64499):
            a("as%d" % asn, "ipam/asns", asn=asn, rir=i["rir"])
        self.patch("dcim/sites", "columbus", asns=[i["as17290"]])
        self.patch("dcim/sites", "east", asns=[i["as17290"]])
        a("agg", "ipam/aggregates", prefix="198.51.100.0/24", rir=i["rir"])
        a("own", "ipam/prefixes", prefix="198.51.100.0/24", tags=[{"slug": "bgp-originate"}])
        a("own6", "ipam/prefixes", prefix="2001:db8:5000::/36")
        a("lan", "ipam/prefixes", prefix="192.0.2.0/24", scope_type="dcim.site", scope_id=i["columbus"])
        a("east lan", "ipam/prefixes", prefix="10.20.0.0/24", scope_type="dcim.site", scope_id=i["east"])
        a("east public", "ipam/prefixes", prefix="8.8.8.0/24", scope_type="dcim.site", scope_id=i["east"])
        a("gre pool", "ipam/prefixes", prefix="10.255.0.0/16", status="container")
        a("gre east", "ipam/prefixes", prefix="10.255.2.0/31")
        a("gre empty", "ipam/prefixes", prefix="10.255.2.8/31")
        # devices; interfaces come from the device type
        for name, site, role, dt, lo in (("col-1", "columbus", "transit", "dt", "10.255.255.1"), ("east-1", "east", "transit", "dt", "10.255.255.2"),
                                         ("east-2", "east", "ix", "dt east", "10.255.255.3")):
            a(name, "dcim/devices", name=name, site=i[site], role=i[role], device_type=i[dt], status="active", custom_fields={
                "loopback_ip": lo + "/32", "bgp_primary": name == "col-1", "short_name": name.replace("-", ""), "routing_daemon": "frr",
                "hub": "east-1" if name == "east-2" else None, "wg_private_key": "fixture-wg-key-" + name})
            for r in self.nb.all("dcim/interfaces", device_id=i[name]):
                i["%s %s" % (name, r["name"])] = r["id"]
        a("east-2 wan", "dcim/interfaces", device=i["east-2"], name="wan", type="1000base-t")
        a("east-2 lag", "dcim/interfaces", device=i["east-2"], name="bond0", type="lag")
        self.nb.request("PATCH", "dcim/interfaces/%d" % i["east-2 wan"], {"lag": i["east-2 lag"]})

        def ip(name, address, iface=None, kind="dcim.interface", **kw):
            a(name, "ipam/ip-addresses", address=address, **dict(kw, **({"assigned_object_type": kind, "assigned_object_id": i[iface]} if iface else {})))
        ip("ip col-1", "192.0.2.10/24", "col-1 wan")
        ip("ip east-1", "10.20.0.1/24", "east-1 wan")
        ip("ip gre", "10.255.2.0/31", "east-1 lo")
        ip("ip east-2", "10.20.0.2/24", "east-2 wan")
        self.patch("dcim/devices", "col-1", primary_ip4=i["ip col-1"])
        self.patch("dcim/devices", "east-1", primary_ip4=i["ip east-1"])
        self.patch("dcim/devices", "east-2", primary_ip4=i["ip east-2"])
        a("cable", "dcim/cables", a_terminations=[{"object_type": "dcim.interface", "object_id": i["east-1 wan"]}],
          b_terminations=[{"object_type": "dcim.interface", "object_id": i["east-2 wan"]}])
        a("prov", "circuits/providers", name="Example Carrier", slug="example-carrier")
        a("ctype", "circuits/circuit-types", name="Transit", slug="transit")
        a("circ east", "circuits/circuits", cid="EAST-1", provider=i["prov"], type=i["ctype"])
        a("circ term", "circuits/circuit-terminations", circuit=i["circ east"], term_side="A", termination_type="dcim.site", termination_id=i["east"])
        a("tunnel", "vpn/tunnels", name="col-1 to east-1", status="active", encapsulation="gre")
        a("tt a", "vpn/tunnel-terminations", tunnel=i["tunnel"], role="peer", termination_type="dcim.interface", termination_id=i["col-1 lo"])
        a("tt b", "vpn/tunnel-terminations", tunnel=i["tunnel"], role="peer", termination_type="dcim.interface", termination_id=i["east-1 lo"])
        a("cltype", "virtualization/cluster-types", name="Proxmox", slug="proxmox")
        for c in ("columbus", "east"):
            a("cluster " + c, "virtualization/clusters", name=c, type=i["cltype"], scope_type="dcim.site", scope_id=i[c])
            a("vm " + c, "virtualization/virtual-machines", name="vm-" + c, cluster=i["cluster " + c], status="active")
            a("vmif " + c, "virtualization/interfaces", virtual_machine=i["vm " + c], name="eth0")
        ip("ip vm col", "192.0.2.50/24", "vmif columbus", "virtualization.vminterface")
        ip("ip vm east", "10.20.0.50/24", "vmif east", "virtualization.vminterface")
        a("note", "extras/journal-entries", assigned_object_type="dcim.device", assigned_object_id=i["east-1"], comments="password: fixture-in-text")
        a("ctx", "extras/config-contexts", name="ctx", data={"snmp": "fixture-snmp-string"}, sites=[i["columbus"]])
        self.bgp(ip)
        return self.ids

    def bgp(self, ip):
        a, i = self.add, self.ids
        r = "plugins/routing/"
        a("own v4", r + "objects/prefix-list", name="OWN-V4", family=4)
        a("own v4 1", r + "objects/prefix-list-entry", prefix_list=i["own v4"], sequence=10, action="permit",
          assigned_prefix_type="ipam.prefix", assigned_prefix_id=i["own"])
        a("own v6", r + "objects/prefix-list", name="OWN-V6", family=6)
        a("own v6 1", r + "objects/prefix-list-entry", prefix_list=i["own v6"], sequence=10, action="permit",
          assigned_prefix_type="ipam.prefix", assigned_prefix_id=i["own6"])
        for dev in ("col-1", "east-1"):
            a("router " + dev, r + "bgp/router", name=dev, asn=i["as17290"], assigned_object_type="dcim.device", assigned_object_id=i[dev])
            a("scope " + dev, r + "bgp/scope", router=i["router " + dev])
        ip("peer col", "192.0.2.77/24")
        ip("peer east", "10.20.0.77/24")
        a("bgp col", r + "bgp/peer", name="col-peer", scope=i["scope col-1"], peer=i["peer col"], source=i["ip col-1"], remote_as=i["as64496"],
          local_as=i["as17290"], status="active", enabled=True, password="fixture-bgp-pass-col")
        a("bgp east", r + "bgp/peer", name="east-peer", scope=i["scope east-1"], peer=i["peer east"], source=i["ip east-1"], remote_as=i["as64499"],
          local_as=i["as17290"], status="active", enabled=True, password="fixture-bgp-pass-east")
