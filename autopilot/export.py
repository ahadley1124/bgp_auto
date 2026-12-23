"""Read-only copy of everything NetBox's API shows, as JSON, plus a copy without secrets."""
import hashlib
import json
import os
import re
import time

from . import Stop
from .nbapi import NetBoxError
from .proxmox_vm.journal import write_json

FORMAT = 1
# Not data, or a log that only grows. Object changes stay in the database dump.
SKIP = {"status", "schema", "authentication-check", "core/object-changes", "core/jobs", "core/background-queues", "core/background-tasks",
        "core/background-workers", "core/data-files", "extras/dashboard", "extras/object-types", "core/object-types", "users/config",
        "plugins/installed-plugins", "dcim/connected-device", "extras/tagged-objects"}
# Losing sight of these does not hide a link to a device, so a token without them is fine for the cleanup.
MAY_BE_HIDDEN = ("users/", "core/", "extras/scripts", "extras/notifications", "extras/notification-groups", "extras/subscriptions",
                 "extras/bookmarks", "extras/webhooks", "extras/event-rules")
HIDDEN = "<redacted>"
SECRET_KEY = re.compile(r"pass(word|phrase|wd)?$|passw|secret|private.?key|priv_key|(^|_)psk|preshared|auth_?key|api_?key|^key$|token|"
                        r"credential|community_string|snmp|additional_headers|^parameters$|ciphertext|md5", re.I)
WHOLE = {"config_context", "local_context_data"}
IN_TEXT = re.compile(r"(?i)\b(pass(?:word|wd|phrase)?|secret|token|psk|api[ _-]?key|private[ _-]?key|community)(\s*(?:is|[:=])\s*)(\S+)")
PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S)


def discover(nb):
    """endpoint path -> its rows, None for a list that has to be read page by page, or a text saying why it cannot be read.

    Walks the API root, plugins included.
    """
    found, todo, seen = {}, [""], set()
    while todo:
        path = todo.pop()
        if path in seen or path in SKIP:
            continue
        seen.add(path)
        if len(seen) > 2000:
            raise Stop("the NetBox API has an unexpected layout (too many endpoints)")
        try:
            got = nb.get(path, limit=nb.page, ordering="id") if path.count("/") else nb.get(path)
        except NetBoxError as e:
            if e.status in (400, 403, 404, 405, 501):
                found[path] = "HTTP %d" % e.status
                continue
            raise
        if isinstance(got, dict) and "results" in got and "count" in got:
            found[path] = got["results"] if len(got["results"]) == got["count"] else None
        elif isinstance(got, dict):
            for name, url in got.items():
                m = re.search(r"/api/(.+?)/?$", str(url)) if isinstance(url, str) else None
                if m and "?" not in m.group(1) and m.group(1).startswith(path):
                    todo.append(m.group(1))
    return found


def object_types(nb):
    """({'dcim.device': 'dcim/devices'}, {'12': 'dcim.device'}). Before 4.4 NetBox gives no endpoint; graph.py has a list."""
    for path in ("core/object-types", "extras/object-types"):
        try:
            rows = nb.all(path)
        except NetBoxError:
            continue
        out, ids = {}, {}
        for r in rows:
            ids[str(r.get("id"))] = "%s.%s" % (r.get("app_label"), r.get("model"))
            m = re.search(r"/api/(.+?)/?$", str(r.get("rest_api_endpoint") or ""))
            if m:
                out["%s.%s" % (r.get("app_label"), r.get("model"))] = m.group(1)
        return out, ids
    return {}, {}


def last_change(nb):
    """Id of the newest entry in NetBox's change log, and the path of the log."""
    for path in ("core/object-changes", "extras/object-changes"):
        try:
            got = nb.get(path, limit=1, ordering="-id")
        except NetBoxError as e:
            if e.status in (403, 404):
                continue
            raise
        return path, (got["results"][0]["id"] if got["results"] else 0)
    return None, None


def snapshot(nb, log=lambda m: None):
    st = nb.status()
    taken = time.time()
    log_path, change = last_change(nb)
    data, skipped = {}, {}
    for path, got in sorted(discover(nb).items()):
        if isinstance(got, str):
            skipped[path] = got
            continue
        try:
            data[path] = nb.all(path) if got is None else got
        except NetBoxError as e:
            if e.status not in (403, 500):
                raise
            skipped[path] = "HTTP %d" % e.status
        else:
            log("%-55s %d" % (path, len(data[path])))
    types, type_ids = object_types(nb)
    _, after = last_change(nb)
    if after != change:
        raise Stop("NetBox was changed while it was being read. Run the export again")
    return {"format": FORMAT, "netbox_url": nb.url, "netbox_version": st["netbox-version"], "plugins": st.get("plugins") or {},
            "taken_at": taken, "last_change": change, "change_log": log_path, "object_types": types, "object_type_ids": type_ids,
            "skipped": skipped, "data": data}


# ---------------------------------------------------------------- the copy that may be shared


def redact(snap):
    secrets = set()

    def learn(v):
        if isinstance(v, str) and len(v) >= 6:
            secrets.add(v)
        elif isinstance(v, dict):
            for x in v.values():
                learn(x)
        elif isinstance(v, list):
            for x in v:
                learn(x)

    def walk(x, key=""):
        if key in WHOLE and x:
            learn(x)
            return HIDDEN
        if SECRET_KEY.search(key) and x not in (None, "", [], {}, True, False) and not key.endswith(("_count", "_type", "_id")):
            learn(x)
            return HIDDEN
        if isinstance(x, dict):
            return {k: walk(v, k) for k, v in x.items()}
        if isinstance(x, list):
            return [walk(v, "") for v in x]
        if isinstance(x, str):
            x = PEM.sub(HIDDEN, x)
            return IN_TEXT.sub(lambda m: m.group(1) + m.group(2) + HIDDEN, x)
        return x

    out = dict(snap, data={}, redacted=True)
    for path, rows in snap["data"].items():
        if path == "extras/config-contexts":
            rows = [dict(r, data=HIDDEN) for r in rows if learn(r.get("data")) is None]
        if path.startswith("users/tokens") or "secret" in path:
            for r in rows:
                learn({k: v for k, v in r.items() if k in ("key", "plaintext", "ciphertext", "hash", "salt", "token")})
        out["data"][path] = [walk(r) for r in rows]
    # Names, addresses and numbers are not secrets, even when a config context happens to hold them too.
    known = set()
    for rows in snap["data"].values():
        for r in rows:
            known.update(str(r.get(k)) for k in ("name", "slug", "display", "address", "prefix", "url", "asn", "description"))
    marks = sorted((s for s in secrets if s not in known), key=len, reverse=True)

    def scrub(x):
        if isinstance(x, dict):
            return {k: scrub(v) for k, v in x.items()}
        if isinstance(x, list):
            return [scrub(v) for v in x]
        if isinstance(x, str):
            for s in marks:
                if s in x:
                    x = x.replace(s, HIDDEN)
        return x
    out["data"] = scrub(out["data"])
    return out


# ---------------------------------------------------------------- on disk


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def save(snap, directory):
    """<directory>/<time>/{full,shareable,manifest}.json. All 0600; only shareable.json may leave this machine."""
    base = os.path.join(directory, time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(snap["taken_at"])))
    where, n = base, 1
    while os.path.exists(where):
        n += 1
        where = "%s-%d" % (base, n)
    os.makedirs(where, mode=0o700)
    write_json(os.path.join(where, "full.json"), snap)
    write_json(os.path.join(where, "shareable.json"), redact(snap))
    write_json(os.path.join(where, "manifest.json"), {
        "format": FORMAT, "taken_at": snap["taken_at"], "netbox_url": snap["netbox_url"], "netbox_version": snap["netbox_version"],
        "sha256": {f: _sha(os.path.join(where, f)) for f in ("full.json", "shareable.json")},
        "rows": {p: len(r) for p, r in snap["data"].items()}, "skipped": snap["skipped"]})
    verify(where)
    return where


def verify(where):
    """Reads a backup back from disk and checks it. Returns the snapshot."""
    try:
        with open(os.path.join(where, "manifest.json")) as f:
            man = json.load(f)
        for name, want in man["sha256"].items():
            if _sha(os.path.join(where, name)) != want:
                raise Stop("%s/%s is damaged (checksum)" % (where, name))
        with open(os.path.join(where, "full.json")) as f:
            snap = json.load(f)
    except (OSError, ValueError, KeyError) as e:
        raise Stop("%s is not a complete backup: %s" % (where, e))
    if snap.get("format") != FORMAT or {p: len(r) for p, r in snap["data"].items()} != man["rows"]:
        raise Stop("%s: the counts do not match the manifest" % where)
    if not snap["data"].get("dcim/sites") and not snap["data"].get("dcim/devices"):
        raise Stop("%s holds no sites and no devices. Was the token allowed to see them?" % where)
    return snap


def hidden_from_view(snap):
    """Endpoints the token could not read and that could hold links the cleanup has to know about."""
    return {p: w for p, w in snap["skipped"].items() if not p.startswith(MAY_BE_HIDDEN) and w != "HTTP 404" and w != "HTTP 405"}
