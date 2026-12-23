"""The bridge to the rest of bgp_auto: NetBox data -> what a router would get. Imports, never copies, that code."""
import importlib.util
import json
import os
import sys

import yaml

from . import ROOT, Stop


def _load(name, *path):
    if name not in sys.modules:
        full = os.path.join(ROOT, *path)
        spec = importlib.util.spec_from_file_location(name, full)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    return sys.modules[name]


def bgp():
    return _load("bgp_auto", "filter_plugins", "bgp_auto.py")


def frr():
    bgp()
    return _load("bgp_auto_frr", "filter_plugins", "bgp_auto_frr.py")


def endpoints():
    """The same queries the playbooks make: key -> (path, filters)."""
    from urllib.parse import parse_qs, urlsplit
    fetch = _load("bgp_auto_netbox_fetch", "scripts", "netbox_fetch.py")
    out = {}
    for key, url in fetch.ENDPOINTS.items():
        u = urlsplit(url)
        out[key] = (u.path.strip("/")[len("api/"):], parse_qs(u.query))
    return out


def load_policy(path):
    """bgp_policy from group_vars/all.yml. The playbooks do not read that file by themselves, so it is passed on."""
    full = path if os.path.isabs(path) else os.path.join(ROOT, path)
    try:
        with open(full) as f:
            return (yaml.safe_load(f) or {}).get("bgp_policy") or {}
    except (OSError, yaml.YAMLError) as e:
        raise Stop("cannot read the policy from %s: %s" % (full, e))


def raw_from_snapshot(snap, gone=()):
    """What netbox_fetch.py would return, from a full export, without the objects in `gone`."""
    out = {}
    for key, (path, query) in endpoints().items():
        rows = [r for r in snap["data"].get(path, []) if "%s/%s" % (path, r["id"]) not in gone]
        if "role" in query:
            rows = [r for r in rows if ((r.get("role") or r.get("device_role") or {}).get("slug")) in query["role"]]
        if "tag" in query:
            rows = [r for r in rows if {t.get("slug") for t in r.get("tags") or []} & set(query["tag"])]
        out[key] = rows
    return out


def build(raw, policy):
    return bgp().build_model(json.loads(json.dumps(raw)), policy or {})


def node_diff(a, b, prefix=""):
    """Names of the fields in which two node dicts differ."""
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for k in sorted(set(a) | set(b)):
            if a.get(k) != b.get(k):
                out += node_diff(a.get(k), b.get(k), prefix + "." + str(k) if prefix else str(k))
        return out
    return [prefix]


def effect(snap, gone, node, policy):
    """(changed?, sentence): does deleting `gone` change what bgp_auto would configure on `node`?"""
    before, after = build(raw_from_snapshot(snap), policy), build(raw_from_snapshot(snap, gone), policy)
    a, b = before["nodes"].get(node), after["nodes"].get(node)
    if a is None and b is None:
        return False, "%s is not a router in the bgp_auto model yet, so there is no config that could change." % node
    if a is None or b is None:
        return True, "%s would %s the bgp_auto model." % (node, "enter" if a is None else "DROP OUT of")
    diff = node_diff(a, b)
    if diff:
        return True, "This would CHANGE the config of %s: %s." % (node, ", ".join(diff[:12]))
    new = [e for e in after["errors"] if e not in before["errors"]]
    if new:
        return True, "This would make bgp_auto stop with: %s" % "; ".join(new[:5])
    return False, "The config of %s stays exactly the same after this." % node
