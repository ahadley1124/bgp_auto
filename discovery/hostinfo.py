"""What else manages this machine's network: Proxmox VE, its SDN, and ifupdown2 (/etc/network/interfaces)."""
import re

INTERFACES = "/etc/network/interfaces"
SDN_DIR = "/etc/pve/sdn"
MAX_DEPTH = 8
# Options that are safe and useful to show. Anything else, hook commands above all, is only counted:
# a post-up line can hold a key.
SHOWN = re.compile(r"^(address|gateway|mtu|hwaddress|vlan-id|vlan-raw-device|vrf|ovs_(type|ports|bridge)|"
                   r"bridge[-_](ports|vlan-aware|vids|pvid|access|stp|fd)|bond-[a-z-]+|slaves|"
                   r"tunnel-(mode|local|endpoint|ttl|physdev)|vxlan-(id|local-tunnelip|remoteip|physdev))$")


def sdn(host):
    """Whether Proxmox SDN writes frr.conf. Only section names are read, not their settings."""
    out = {"writes_frr_conf": False, "because": [], "zones": [], "source": SDN_DIR}
    for name in ("controllers", "fabrics", "route-maps", "prefix-lists", "zones"):
        path = "%s/%s.cfg" % (SDN_DIR, name)
        if not host.exists(path):
            continue
        try:
            text = host.read(path)
        except OSError as e:
            out["because"].append("%s could not be read (%s)" % (path, e.strerror))
            continue
        found = re.findall(r"^([a-z][a-z0-9_-]*):\s*(\S+)\s*$", text, re.M)
        if name == "zones":
            out["zones"] = ["%s %s" % x for x in found]
        elif found:
            out["writes_frr_conf"] = True
            out["because"] += ["%s in %s" % (" ".join(x), path) for x in found]
    if host.exists("/etc/frr/frr.conf.local"):       # Proxmox merges this file into the frr.conf it writes
        out["writes_frr_conf"] = True
        out["because"].append("/etc/frr/frr.conf.local exists")
    return out


def _read_interfaces(host, path, depth, res):
    if depth > MAX_DEPTH or path in res["files"]:
        return
    try:
        lines = host.read(path).split("\n")
    except OSError as e:
        res["unparsed"].append({"file": path, "line": 0, "in": "file", "text": "could not be read: %s" % e.strerror})
        return
    res["files"].append(path)
    cur, i = None, 0
    while i < len(lines):
        no, line = i + 1, lines[i]
        while line.endswith("\\") and i + 1 < len(lines):
            i += 1
            line = line[:-1] + " " + lines[i]
        i += 1
        w = line.split()
        if not w or w[0].startswith("#"):
            continue
        if w[0] in ("iface", "vlan", "bridge") and len(w) > 1:
            cur = res["interfaces"].setdefault(w[1], {"file": path, "line": no, "options": [], "not_shown": 0})
        elif w[0] in ("source", "source-directory") and len(w) > 1:
            cur = None
            pattern = w[1] if w[1].startswith("/") else "/etc/network/" + w[1]
            for name in host.glob(pattern + ("/*" if w[0] == "source-directory" else "")):
                _read_interfaces(host, name, depth + 1, res)
        elif w[0] == "auto" or w[0].startswith("allow-") or w[0] in ("mapping", "no-auto-down", "no-scripts", "rename"):
            cur = None
        elif cur is not None:
            if SHOWN.match(w[0]):
                cur["options"].append(" ".join(w))
            else:
                cur["not_shown"] += 1
        else:
            res["unparsed"].append({"file": path, "line": no, "in": "interfaces",
                                    "text": "a line that belongs to no interface (not shown, it could hold a key)"})


def host_info(host):
    res = {"proxmox": host.exists("/etc/pve"), "proxmox_version": None, "sdn": None, "network_files": [],
           "configured_interfaces": {}}
    if res["proxmox"]:
        rc, out, _ = host.run(["pveversion"])
        m = re.match(r"^pve-manager/([^/\s]+)", out)
        res["proxmox_version"] = m.group(1) if not rc and m else None
        res["sdn"] = sdn(host)
    unparsed = []
    if host.exists(INTERFACES):
        net = {"files": [], "interfaces": {}, "unparsed": unparsed}
        _read_interfaces(host, INTERFACES, 0, net)
        res["network_files"], res["configured_interfaces"] = net["files"], net["interfaces"]
    return res, unparsed
