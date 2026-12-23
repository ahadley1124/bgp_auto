"""Would deploying this BIRD config drop or break a session somebody made by hand?

Runs on the router, just before the deploy copies the staged config into place. It reads the
sessions BIRD has now (live, and in the config on disk) and the sessions in the staged config
with the same parser. A session is ours when the last deploy recorded it, or when it is written
in a file the deploy generated. Everything else is hand-made.
"""
import json
import re

from discovery.bird import BirdCollector
from discovery.compare import norm
from discovery.facts import val
from discovery.redact import Secrets

GENERATED = re.compile(r"/generated/\d\d-[a-z0-9-]+\.conf$")


def _collector(host, config, socket=None):
    inst = {"id": "bird1", "daemon": "bird", "config": config, "socket": socket}
    col = BirdCollector(host, inst, Secrets())
    col.read_config()
    return col


def _key(s):
    peer = norm(val(s, "peer_address") or "") or val(s, "peer_range")
    return (peer, val(s, "peer_interface") if (peer or "").startswith("fe80:") else None)


def _managed_by_us(host, s, manifest):
    where = val(s, "defined_in")
    if manifest is not None:
        return norm(val(s, "peer_address") or "") in manifest
    if not where or not GENERATED.search(where["file"]):
        return False
    try:
        return "ansible managed" in host.read(where["file"]).split("\n", 1)[0].lower()
    except OSError:
        return False


def guard(host, config, staged, manifest_path=None, running=True, socket=None, accept=()):
    """{"blocked": [...], "warnings": [...], "adopted": [...]}; blocked means: do not deploy."""
    res = {"blocked": [], "warnings": [], "adopted": []}

    def block(session, why, peer=None):
        res["blocked"].append({"session": session, "peer": peer, "reason": why})
    have_conf = host.exists(config)
    if not have_conf and not running:
        return res
    now = _collector(host, config if have_conf else None, socket)
    if running:
        now.read_live()
        if now.live is None:
            block("(all)", "BIRD is running but its sessions could not be read (%s), so it is not known what this "
                           "deploy would remove." % now.live_error)
            return res
    new = _collector(host, staged)
    if new.conf.unparsed:
        block("(all)", "the staged config could not be read completely: %s" % new.conf.unparsed[0]["text"])
        return res
    if have_conf:
        for u in now.conf.unparsed:
            # Something unreadable may hide a session that is not running right now.
            res["warnings"].append("config not understood: %s:%s %s" % (u["file"], u["line"], u["text"]))
    manifest = None
    if manifest_path and host.exists(manifest_path):
        try:
            manifest = {norm(p) for p in json.loads(host.read(manifest_path))["peers"]}
        except (OSError, ValueError, KeyError, TypeError):
            res["warnings"].append("%s could not be read, so only generated files count as ours" % manifest_path)
    accepted = {norm(a) or a for a in accept}
    staged_sessions = {_key(s): s for s in new.sessions()}
    for s in now.sessions():
        key, name = _key(s), s["name"]
        peer = key[0] or name
        if _managed_by_us(host, s, manifest):
            continue
        ours = staged_sessions.get(key)
        where = val(s, "defined_in")
        at = " (%s:%s)" % (where["file"], where["line"]) if where else ""
        if ours is None:
            why = "hand-made session %s to %s AS%s%s is not in NetBox and this deploy would remove it" % (
                name, peer, val(s, "peer_as") or "?", at)
            if peer in accepted or name in accepted:
                res["warnings"].append(why + "; accepted by bgp_accept_session_removal")
            elif val(s, "enabled") is False:
                res["warnings"].append(why + "; it is disabled, so only its config is lost")
            else:
                block(name, why, peer)
            continue
        wrong = []
        for f, text in (("peer_as", "neighbor AS"), ("local_as", "local AS")):
            if val(s, f) and val(ours, f) and val(s, f) != val(ours, f):
                wrong.append("%s changes from %s to %s" % (text, val(s, f), val(ours, f)))
        had, has = (val(s, "auth") or {}).get("configured"), (val(ours, "auth") or {}).get("configured")
        if had and not has:
            wrong.append("it uses a password and NetBox has none for it")
        if wrong and not (peer in accepted or name in accepted):
            block(name, "hand-made session %s to %s%s would break: %s" % (name, peer, at, "; ".join(wrong)), peer)
            continue
        res["adopted"].append(name)
        res["warnings"] += ["%s: %s" % (name, w) for w in wrong]
        if name != ours["name"] and val(s, "state") == "established":
            res["warnings"].append("session %s to %s is adopted but BIRD will restart it, because the deploy calls it %s"
                                   % (name, peer, ours["name"]))
        if val(s, "bfd") and not val(ours, "bfd"):
            res["warnings"].append("session %s to %s loses BFD (no BFD profile in NetBox)" % (name, peer))
    kept = {p["name"] for p in new.conf.protocols}
    for p in now.conf.protocols:
        if p["type"] in ("bgp", "device") or p["template"] or p["name"] in kept or GENERATED.search(p["file"]):
            continue
        res["warnings"].append("%s protocol %s (%s:%s) is not in the new config and will be removed"
                               % (p["type"], p["name"], p["file"], p["line"]))
    return res
