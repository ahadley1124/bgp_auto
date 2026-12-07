#!/usr/bin/env python3
"""Regenerate lab/netbox.json, the NetBox-shaped data the lab uses by default.

Own prefixes are the real AS17290 ones. Everything else is made up: the lab is a closed set of
network namespaces with no route to the outside, so nothing here can leak.
"""
import json
import os


def addr(a):
    return {"address": a + ("/128" if ":" in a else "/32")}


def dev(i, name, role, site, public, short, hub=None, primary=False, mesh=None):
    return {"id": i, "name": name, "role": {"slug": role}, "site": {"slug": site}, "status": {"value": "active"},
            "primary_ip4": addr(public),
            "custom_fields": {"loopback_ip": "10.255.255.%d/32" % i, "loopback_ip6": "fd17:290::%d/128" % i,
                              "short_name": short, "hub": hub, "bgp_primary": primary,
                              "mesh_ip": mesh and mesh + "/32"}}


def sess(i, name, device, local, remote, remote_as, **cf):
    return {"id": i, "name": name, "device": {"name": device}, "local_address": addr(local),
            "remote_address": addr(remote), "local_as": {"asn": 17290}, "remote_as": {"asn": remote_as},
            "status": {"value": "active"}, "custom_fields": cf}


def rule(i, plist, name, prefix, le=None):
    return {"id": i, "index": i * 10, "action": "permit", "prefix_list": {"id": plist, "name": name},
            "prefix_custom": prefix, "ge": None, "le": le}


vultr = dict(session_class="transit", bgp_password="labVultr1", multihop_ttl=2, allow_private_as=True,
             neighbor_interface="enp1s0")
nl = dict(session_class="transit", bgp_password="labNl1", export_prepend=3)
data = {
    "devices": [
        dev(1, "vultr-transit", "transit-router", "vultr-chi", "203.0.113.10", "vultr", primary=True, mesh="100.96.0.11"),
        dev(2, "nl-transit", "transit-router", "nl-1", "198.51.100.20", "nl", mesh="100.96.0.12"),
        dev(3, "vultr-ix1", "ix-router", "vultr-chi", "203.0.113.30", "vix1", hub="vultr-transit"),
        dev(4, "nl-ix1", "ix-router", "nl-1", "198.51.100.40", "nix1", hub="nl-transit"),
    ],
    "sessions": [
        sess(1, "vultr-v4", "vultr-transit", "203.0.113.10", "169.254.169.254", 64515, **vultr),
        sess(2, "vultr-v6", "vultr-transit", "2001:db8:10::10", "2001:19f0:ffff::1", 64515, **vultr),
        sess(3, "nl-v4", "nl-transit", "192.0.2.2", "192.0.2.1", 205941, **nl),
        sess(4, "nl-v6", "nl-transit", "2001:db8:100::2", "2001:db8:100::1", 205941, **nl),
        sess(5, "ix1-rs-v4", "vultr-ix1", "192.0.2.138", "192.0.2.129", 55010, session_class="ix-rs", max_prefix=50),
        sess(6, "ix1-rs-v6", "vultr-ix1", "2001:db8:ffff::10", "2001:db8:ffff::1", 55010, session_class="ix-rs"),
        sess(7, "ix1-peer-v4", "vultr-ix1", "192.0.2.138", "192.0.2.177", 55020, session_class="ix-bilateral",
             irr_as_set="AS-LABPEER", max_prefix=20),
        sess(8, "nlix-rs-v4", "nl-ix1", "192.0.2.202", "192.0.2.193", 55030, session_class="ix-rs"),
    ],
    "prefix_lists": [{"id": 1, "name": "OWN-V4"}, {"id": 2, "name": "OWN-V6"}],
    "prefix_list_rules": [rule(1, 1, "OWN-V4", "44.32.199.0/24"), rule(2, 2, "OWN-V6", "2602:fa86::/36", le=48)],
    "tagged_prefixes": [],
}

if __name__ == "__main__":
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "netbox.json")
    with open(path, "w") as f:
        json.dump(data, f, indent=1)
        f.write("\n")
    print("wrote", path)
