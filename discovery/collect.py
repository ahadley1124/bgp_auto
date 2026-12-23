"""Put it together: detect the daemon, collect every instance, work out how sessions are carried."""
import datetime
import platform

from discovery import SCHEMA, SCHEMA_VERSION
from discovery.bird import BirdCollector
from discovery.detect import detect
from discovery.facts import unknown, val
from discovery.frr import FrrCollector
from discovery.hostinfo import host_info
from discovery.linux import Net
from discovery.redact import Secrets


def _carried(net, col, s):
    """How the packets of one session travel."""
    peer, iface = val(s, "peer_address"), val(s, "peer_interface")
    link_local = peer and peer.lower().startswith("fe80:")
    if peer is None and iface is None:
        return dict(type="unknown", text="", reason="no single peer address")
    if link_local or peer is None:
        path = net.path(peer, interface=iface) if iface else dict(type="unknown", text="", reason="link-local "
                                                                  "peer without a known interface")
        return path
    path = net.path(peer, vrf=val(s, "vrf"), route_owner=col.route_owner)
    local = val(s, "local_address")
    owner = net.owner(local) if local else None
    kind = (net.links.get(owner, {}).get("linkinfo") or {}).get("info_kind")
    if owner and (owner == "lo" or kind == "dummy") and path["type"] != "unknown":
        path["local_loopback"] = owner
        what = "loopback-igp" if path["type"] == "igp" else "loopback"
        path["type"], path["text"] = what, "loopback to loopback (%s on %s), reached by %s" % (local, owner, path["text"])
    return path


def collect(host, device=None, same_netns=False, birdc_socket=None, now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc)
    secrets = Secrets()
    found = detect(host, same_netns=same_netns, birdc_socket=birdc_socket)
    doc = {"schema": SCHEMA, "schema_version": SCHEMA_VERSION, "device": device or platform.node(),
           "collected_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "detection": found, "complete": False,
           "instances": [], "sessions": [], "interfaces": [], "vlans": [], "tunnels": [], "routes": [],
           "ospf": [], "bfd": [], "policies": [], "originated": [], "protocols": [],
           "unparsed": [], "warnings": []}
    doc["host"], unparsed = host_info(host)
    if found["status"] == "ok":
        nets = {}
        for inst in found["instances"]:
            _instance(host, inst, doc, nets, secrets)
        doc["unparsed"] += unparsed
        for i in doc["interfaces"]:
            conf = doc["host"]["configured_interfaces"].get(i["name"]) if i["netns"] == "this" else None
            i["configured_in"] = {"file": conf["file"], "line": conf["line"]} if conf else None
        if (doc["host"]["sdn"] or {}).get("writes_frr_conf") and found["daemon"] == "frr":
            doc["warnings"].insert(0, "Proxmox SDN writes /etc/frr/frr.conf on this node (%s). Whatever is deployed there "
                                      "by hand or by Ansible is overwritten the next time SDN is applied."
                                   % "; ".join(doc["host"]["sdn"]["because"]))
        doc["complete"] = not doc["unparsed"]
    for inst in found["instances"]:
        inst.pop("netns_pid", None)
    doc["commands_run"] = host.commands
    return secrets.scrub(doc)


def _instance(host, inst, doc, nets, secrets):
    pid = inst["netns_pid"]
    key = inst["net_ns"]
    if key not in nets:
        nets[key] = Net(host, pid)
        label = "this" if pid is None else key
        for part in ("interfaces", "vlans", "tunnels", "routes"):
            for rec in getattr(nets[key], part)():
                doc[part].append(dict(rec, netns=label))
        doc["warnings"] += nets[key].warnings
    net = nets[key]
    col = (BirdCollector if inst["daemon"] == "bird" else FrrCollector)(host, inst, secrets)
    conf = col.read_config()
    col.read_live()
    if col.live is None:
        doc["warnings"].append("%s: no live BGP state: %s" % (inst["id"], col.live_error))
    sessions = col.sessions()
    for s in sessions:
        s["carried_by"] = _carried(net, col, s) if not net.links_error else dict(
            type="unknown", text="", reason=net.links_error)
    files = conf.files if inst["daemon"] == "bird" else col.files
    router_id = conf.router_id["value"] if inst["daemon"] == "bird" and conf.router_id else next(
        (r["router_id"] for r in getattr(conf, "bgp", {}).values() if r.get("router_id")), None)
    doc["instances"].append({
        "id": inst["id"], "daemon": inst["daemon"], "version": inst["version"], "pids": inst["pids"],
        "socket": inst["socket"], "netns": "this" if pid is None else key, "config_files": files,
        "router_id": {"value": router_id, "source": "config"} if router_id else unknown("not set in the config"),
        "live": col.live is not None})
    doc["sessions"] += sessions
    doc["ospf"] += col.ospf()
    doc["bfd"] += col.bfd()
    doc["policies"] += col.filters(sessions)
    doc["originated"] += col.originated(sessions)
    doc["protocols"] += col.protocols()
    doc["unparsed"] += [dict(u, instance=inst["id"]) for u in (conf.unparsed if inst["daemon"] == "bird" else col.unparsed)]
    doc["warnings"] += ["%s: %s" % (inst["id"], w) for w in col.warnings]
