"""Which NetBox object refers to which. Built from a snapshot, for any endpoint, plugins included."""
import hashlib
import ipaddress
import json
import re

# Shown on an object but owned by another one, or calculated. Not a link this object holds.
DERIVED = {
    "url", "display_url", "display", "cable", "cable_end", "cable_connector", "cable_positions", "link_peers", "link_peers_type",
    "connected_endpoints", "connected_endpoints_type", "connected_endpoints_reachable", "wireless_link", "l2vpn_termination",
    "tunnel_termination", "mac_addresses", "mac_address", "parent_bay", "parent_device", "children", "family", "_depth", "_occupied",
    "occupied", "utilization", "prefixes", "ip_addresses", "available_vids", "config_context", "last_updated", "created",
    "installed_module_bay", "count_ipaddresses", "count_fhrp_groups", "termination_a", "termination_z", "size", "segments",
    "circuit_terminations", "interface_count", "terminations", "last_used", "last_login",
}
# NetBox empties these by itself when their target goes. They also close loops (device <-> its address).
WEAK = {"primary_ip", "primary_ip4", "primary_ip6", "oob_ip", "master", "primary_mac_address", "lag", "bridge", "nat_inside"}
# Lists where NetBox only drops the entry, with no effect on anything else.
MEMBERSHIP = {("ipam/asns", "sites"), ("ipam/asns", "providers"), ("ipam/asns", "sites_list"), ("circuits/providers", "asns")}
# netbox-routing gives some links as a bare number.
NUMBER_LINKS = {
    "bfd": "plugins/routing/bgp/bfd-profile", "prefixlist_in": "plugins/routing/objects/prefix-list",
    "prefixlist_out": "plugins/routing/objects/prefix-list", "routemap_in": "plugins/routing/objects/route-map",
    "routemap_out": "plugins/routing/objects/route-map", "redistribute_routemap": "plugins/routing/objects/route-map",
    "peer_policy": "plugins/routing/bgp/policy-template",
}
# Device custom fields in which bgp_auto keeps the NAME of another device.
DEVICE_NAMES = ("hub", "mgmt_parent", "peers", "wg_peers")
# For NetBox versions that do not list their object types with an endpoint.
TYPES = {
    "dcim.device": "dcim/devices", "dcim.interface": "dcim/interfaces", "dcim.site": "dcim/sites", "dcim.location": "dcim/locations",
    "dcim.rack": "dcim/racks", "dcim.region": "dcim/regions", "dcim.sitegroup": "dcim/site-groups", "dcim.cable": "dcim/cables",
    "dcim.frontport": "dcim/front-ports", "dcim.rearport": "dcim/rear-ports", "dcim.consoleport": "dcim/console-ports",
    "dcim.consoleserverport": "dcim/console-server-ports", "dcim.powerport": "dcim/power-ports", "dcim.poweroutlet": "dcim/power-outlets",
    "dcim.powerfeed": "dcim/power-feeds", "dcim.macaddress": "dcim/mac-addresses", "dcim.module": "dcim/modules",
    "virtualization.virtualmachine": "virtualization/virtual-machines", "virtualization.vminterface": "virtualization/interfaces",
    "virtualization.cluster": "virtualization/clusters", "virtualization.clustergroup": "virtualization/cluster-groups",
    "ipam.prefix": "ipam/prefixes", "ipam.ipaddress": "ipam/ip-addresses", "ipam.fhrpgroup": "ipam/fhrp-groups", "ipam.vlan": "ipam/vlans",
    "ipam.asn": "ipam/asns", "circuits.circuit": "circuits/circuits", "circuits.circuittermination": "circuits/circuit-terminations",
    "circuits.providernetwork": "circuits/provider-networks", "tenancy.contact": "tenancy/contacts", "tenancy.tenant": "tenancy/tenants",
    "vpn.tunnel": "vpn/tunnels", "vpn.l2vpn": "vpn/l2vpns", "netbox_routing.bgprouter": "plugins/routing/bgp/router",
    "netbox_routing.bgpscope": "plugins/routing/bgp/scope", "netbox_routing.bgppeer": "plugins/routing/bgp/peer",
    "netbox_routing.customprefix": "plugins/routing/objects/custom-prefix",
}


def key_of_url(url):
    m = re.search(r"/api/([a-z0-9/_-]+?)/(\d+)/?$", str(url or ""))
    return "%s/%s" % (m.group(1), m.group(2)) if m else None


def split(key):
    path, _, i = key.rpartition("/")
    return path, int(i)


class Link(object):
    __slots__ = ("field", "to", "many")

    def __init__(self, field, to, many=False):
        self.field, self.to, self.many = field, to, many

    @property
    def weak(self):
        return self.field in WEAK


class Graph(object):
    def __init__(self, snap):
        self.snap = snap
        self.types = dict(TYPES, **(snap.get("object_types") or {}))
        self.type_ids = snap.get("object_type_ids") or {}
        self.obj = {}
        for path, rows in snap["data"].items():
            for r in rows:
                if isinstance(r.get("id"), int):
                    self.obj["%s/%d" % (path, r["id"])] = r
        self.device_by_name = {}
        for k, r in self.obj.items():
            if k.startswith("dcim/devices/") and r.get("name"):
                self.device_by_name.setdefault(str(r["name"]).lower(), []).append(k)
        self.links = {k: self._links(k, r) for k, r in self.obj.items()}
        self.back = {}
        for k, links in self.links.items():
            for ln in links:
                self.back.setdefault(ln.to, []).append((k, ln))

    def _target(self, v):
        """Key of a nested object, or None."""
        if not isinstance(v, dict):
            return None
        k = key_of_url(v.get("url"))
        if k:
            return k
        if v.get("object_type") and v.get("object_id") is not None:
            return self._typed(v["object_type"], v["object_id"])
        return None

    def _typed(self, type_name, i):
        path = self.types.get(str(type_name))
        return "%s/%s" % (path, i) if path and i is not None else None

    def _links(self, key, row):
        path = split(key)[0]
        out, have = [], set()

        def add(field, to, many=False):
            if to and to != key and (field, to) not in have:
                have.add((field, to))
                out.append(Link(field, to, many))

        def field(name, v):
            if isinstance(v, list):
                for x in v:
                    add(name, self._target(x), True)
            elif isinstance(v, dict):
                add(name, self._target(v))
        for name, v in row.items():
            if name in ("custom_fields",) and isinstance(v, dict):
                for cf, x in v.items():
                    field("custom_fields." + cf, x)
                if path == "dcim/devices":
                    for cf in DEVICE_NAMES:
                        names = v.get(cf) if isinstance(v.get(cf), list) else re.split(r"[\s,\[\]\"']+", str(v.get(cf) or ""))
                        for n in names:
                            for to in self.device_by_name.get(str(n).lower(), []) if n else []:
                                add("custom_fields." + cf, to)
            elif name in DERIVED:
                continue
            elif name in NUMBER_LINKS and isinstance(v, int) and not isinstance(v, bool):
                add(name, "%s/%d" % (NUMBER_LINKS[name], v))
            else:
                field(name, v)
            if name.endswith("_type") and isinstance(v, int) and not isinstance(v, bool):
                v = self.type_ids.get(str(v))       # some plugins give the type as a number
            if name.endswith("_type") and isinstance(v, str) and "." in v:
                base = name[:-5]
                if base not in DERIVED:
                    add(base, self._typed(v, row.get(base + "_id")))
        return out

    def name(self, key):
        r = self.obj.get(key)
        if r is None:
            return key
        text = str(r.get("display") or r.get("name") or r.get("id"))
        for f in ("device", "virtual_machine"):
            if isinstance(r.get(f), dict) and (r[f].get("name") or r[f].get("display")):
                text = "%s: %s" % (r[f].get("name") or r[f]["display"], text)
        return re.sub(r"[^\x20-\x7e]", "?", text)[:100]


# ---------------------------------------------------------------- comparing objects


def canonical(row, gone=()):
    """The object without counters, texts NetBox writes itself and details of other objects.

    Links to objects in `gone` count as empty: NetBox clears them when those objects are deleted.
    """
    def slim(v):
        if isinstance(v, dict):
            k = key_of_url(v.get("url"))
            if k:
                return None if k in gone else k
            if set(v) == {"value", "label"}:
                return v["value"]
            return {a: slim(b) for a, b in sorted(v.items()) if a not in ("display", "display_url", "url")}
        if isinstance(v, list):
            return sorted((y for y in map(slim, v) if y is not None), key=lambda x: json.dumps(x, sort_keys=True))
        return v
    return {k: slim(v) for k, v in row.items() if k not in DERIVED and not k.endswith("_count")}


def digest(row, gone=()):
    return hashlib.sha256(json.dumps(canonical(row, gone), sort_keys=True).encode()).hexdigest()[:20]


def network(text):
    try:
        return ipaddress.ip_network(str(text), strict=False)
    except ValueError:
        return None
