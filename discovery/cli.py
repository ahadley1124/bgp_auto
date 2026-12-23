"""Command line. Run with `python3 -m discovery COMMAND` from the repository root.

On the router (read-only):
  look                   everything, as one report file to read or send (no NetBox, no Ansible)
  detect                 which daemon runs here
  collect                everything, as JSON
  guard                  used by the BIRD deploy
On the controller:
  compare                router JSON against NetBox: report, JSON, plan
  apply                  approved plan entries into NetBox (dry run without --write)
  build                  pack this package into one file for the router

Exit codes: 0 fine / everything matches, 1 error, 2 differences found (guard: deploy blocked),
3 no single usable routing daemon, 4 matches but part of the config was not understood,
64 wrong command line.
"""
import argparse
import json
import os
import re
import stat
import sys

from discovery import SCHEMA, SCHEMA_VERSION

MARKER = "===== THE SAME DATA FOR PROGRAMS (JSON) =====\n"
OK, ERROR, DIFFERENT, NO_DAEMON, INCOMPLETE, USAGE = 0, 1, 2, 3, 4, 64


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(USAGE, "%s: %s\n" % (self.prog, message))


def _load(path, what):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        raise SystemExit("%s %s: %s" % (what, path, e))


def in_git(path):
    """A warning when a file with router data would land inside a git repository."""
    d = os.path.dirname(os.path.abspath(path))
    while True:
        if os.path.exists(os.path.join(d, ".git")):
            return "WARNING: %s is inside the git repository %s. It describes your network: do not commit it." % (path, d)
        if d == os.path.dirname(d):
            return None
        d = os.path.dirname(d)


def _save(path, data, mode=0o600):
    if in_git(path):
        sys.stderr.write(in_git(path) + "\n")
    text = data if isinstance(data, str) else json.dumps(data, indent=2, sort_keys=False) + "\n"
    # This runs as root: never write through a link somebody else put there, and never leave the
    # content readable because an older file was.
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, mode)
    except OSError as e:
        raise SystemExit("%s: %s" % (path, "is a symbolic link; not written" if os.path.islink(path) else e.strerror))
    with os.fdopen(fd, "w", encoding="utf-8", errors="backslashreplace") as f:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.geteuid():
            raise SystemExit("%s: not a plain file of this user; not written" % path)
        os.fchmod(fd, mode)
        os.ftruncate(fd, 0)
        f.write(text)


def _print(text):
    """For a person: works in any locale, and text from the router cannot steer the terminal."""
    text = "".join(c if c == "\n" or c.isprintable() else "?" for c in text)
    enc = sys.stdout.encoding or "ascii"
    sys.stdout.write(text.encode(enc, "replace").decode(enc))


def _policy(path):
    """bgp_policy from a JSON file or from group_vars YAML."""
    if not path:
        return {}
    if path.endswith((".yml", ".yaml")):
        with open(path, encoding="utf-8") as f:
            return _yaml_policy(f.read())
    data = _load(path, "policy")
    return data.get("bgp_policy", data) or {}


def _yaml_policy(text):
    try:
        import yaml
    except ImportError:            # a router without Ansible
        return _policy_without_yaml(text)
    data = yaml.safe_load(text) or {}
    return data.get("bgp_policy", data) or {}


def _own_rules():
    """group_vars/all.yml of this repository, or the copy packed into discovery.pyz."""
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "group_vars", "all.yml")
    if os.path.exists(path):
        return _policy(path)
    import pkgutil
    try:
        return _yaml_policy(pkgutil.get_data("discovery", "rules.yml").decode("utf-8"))
    except (OSError, AttributeError):
        return {}


def _policy_without_yaml(text):
    """Only the two settings that decide session classes, in the form group_vars/all.yml uses."""
    out = {}
    m = re.search(r"^  transit_asns:\s*\[([\d,\s]*)\]", text, re.M)
    if m:
        out["transit_asns"] = [int(x) for x in re.findall(r"\d+", m.group(1))]
    m = re.search(r"^  session_class_asns:[^\n]*\n((?:    [^\n]*\n|\s*#[^\n]*\n)*)", text + "\n", re.M)
    if m:
        out["session_class_asns"] = {int(a): c for a, c in re.findall(r"^    (\d+):\s*([a-z-]+)", m.group(1), re.M)}
    return out


def _router(path):
    """`collect` output, or a report written by `look`, which has the same data at its end."""
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
        r = json.loads(text.split(MARKER, 1)[1] if MARKER in text else text)
    except (OSError, ValueError) as e:
        raise SystemExit("router data %s: %s" % (path, e))
    if r.get("schema") != SCHEMA or r.get("schema_version") != SCHEMA_VERSION:
        raise SystemExit("%s: not version %d output of `discovery collect`" % (path, SCHEMA_VERSION))
    return r


def _netbox(a):
    """(raw data, client or None). Straight from NetBox: the raw data has passwords in it, so it is
    never written to disk here."""
    if getattr(a, "netbox_raw", None):
        return _load(a.netbox_raw, "NetBox data"), None
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
    import netbox_fetch as nbf
    nb = nbf.client()
    return {k: nb.all(p) for k, p in nbf.endpoints().items() if p}, nb


def _host(a):
    from discovery.runner import Host
    return Host(tools=dict(t.split("=", 1) for t in a.tool or []))


def cmd_detect(a):
    from discovery.detect import detect
    res = detect(_host(a), same_netns=a.same_netns, birdc_socket=a.socket)
    for i in res["instances"]:
        i.pop("netns_pid", None)
    print(json.dumps(res, indent=2) if a.json else res["message"])
    return OK if res["status"] == "ok" else NO_DAEMON


def cmd_collect(a):
    from discovery.collect import collect
    doc = collect(_host(a), device=a.device, same_netns=a.same_netns, birdc_socket=a.socket)
    print(json.dumps(doc, indent=None if a.compact else 2))
    return OK if doc["detection"]["status"] == "ok" else NO_DAEMON


def cmd_look(a):
    """For a person on the router: one command, one file."""
    from discovery.classify import classify, policy
    from discovery.collect import collect
    from discovery.report import report
    doc = collect(_host(a), device=a.device, same_netns=a.same_netns, birdc_socket=a.socket)
    cfg = policy(_policy(a.policy) if a.policy else _own_rules())
    text = report(doc, classes={(s["instance"], s["name"]): classify(s, cfg) for s in doc["sessions"]})
    out = a.out or os.path.join(os.path.expanduser("~"), "router-report-%s.txt" % re.sub(r"[^A-Za-z0-9._-]", "_", doc["device"]))
    _save(out, text + "\n" + MARKER + json.dumps(doc, indent=1) + "\n")
    _print(text + "\nWritten to %s. It holds addresses, AS numbers, descriptions and config text. Passwords and keys were "
                  "taken out, but a secret typed into a description can be missed: read it before you send it, send it "
                  "privately and do not commit it. Nothing else on this machine was changed.\n" % os.path.abspath(out))
    return OK if doc["detection"]["status"] == "ok" else NO_DAEMON


def cmd_guard(a):
    from discovery.guard import guard
    res = guard(_host(a), a.config, a.staged, manifest_path=a.manifest, running=not a.not_running, socket=a.socket,
                accept=[x.strip() for x in (a.accept or "").split(",") if x.strip()])
    print(json.dumps(res))
    return DIFFERENT if res["blocked"] else OK


def cmd_compare(a):
    from discovery.compare import compare, make_plan
    from discovery.report import report
    router = _router(a.router)
    if router["detection"]["status"] != "ok":
        text = report(router)
        sys.stdout.write(text)
        if a.report:
            _save(a.report, text)
        return NO_DAEMON
    over = _policy(a.policy)
    raw, _ = _netbox(a)
    res = compare(router, raw, over)
    plan = make_plan(router, res, raw, over)
    text = report(router, res, plan)
    sys.stdout.write(text)
    if a.report:
        _save(a.report, text)
    if a.json_out:
        _save(a.json_out, res)
    if a.plan:
        old = _load(a.plan, "plan") if os.path.exists(a.plan) else None
        if old and any(e.get("approved") for e in old.get("entries", [])):
            if old["entries"] != [dict(e, approved=o.get("approved")) for e, o in zip(plan["entries"], old["entries"])] \
                    or len(old["entries"]) != len(plan["entries"]):
                _save(a.plan + ".old", old)
                print("The old plan had approvals and no longer fits; it is kept as %s.old" % a.plan)
                _save(a.plan, plan)
            else:
                print("The plan has not changed; your approvals in %s are kept." % a.plan)
        else:
            _save(a.plan, plan)
    if not res["in_sync"]:
        return DIFFERENT
    return OK if res["complete"] else INCOMPLETE


def cmd_apply(a):
    from discovery.adopt import Log, Stop, apply
    plan, router = _load(a.plan, "plan"), _router(a.router)
    if a.max_age and _age(router["collected_at"]) > a.max_age * 60:
        raise SystemExit("the router data is older than %d minutes; collect it again first" % a.max_age)
    raw, nb = _netbox(a)
    try:
        n, done, left = apply(plan, router, raw, nb, Log(a.log), _policy(a.policy), a.write, a.asn_rir)
    except Stop as e:
        print("STOPPED: %s" % e)
        return ERROR
    print("%s %d change(s), %d already done, %d not approved." % ("Wrote" if a.write else "DRY RUN: would write", n, done, left))
    return OK


def _age(stamp):
    import datetime
    t = datetime.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    return abs((datetime.datetime.now(datetime.timezone.utc) - t).total_seconds())


def cmd_build(a):
    """One runnable file with only this package in it. Written whole and then renamed, so two runs at
    the same time cannot hand a router half a file."""
    import zipfile
    here = os.path.dirname(os.path.abspath(__file__))
    tmp = "%s.%d" % (a.out, os.getpid())
    with open(tmp, "wb") as f:
        f.write(b"#!/usr/bin/env python3\n")
        with zipfile.ZipFile(f, "w", zipfile.ZIP_DEFLATED) as z:
            for name in sorted(n for n in os.listdir(here) if n.endswith(".py")):
                z.write(os.path.join(here, name), "discovery/" + name)
            root = os.path.dirname(here)       # what `look` needs to classify sessions
            z.write(os.path.join(root, "filter_plugins", "bgp_auto.py"), "bgp_auto.py")
            z.write(os.path.join(root, "group_vars", "all.yml"), "discovery/rules.yml")
            z.writestr("__main__.py", "from discovery.cli import run\nrun()\n")
    os.replace(tmp, a.out)
    return OK


def parser():
    p = Parser(prog="discovery", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", metavar="COMMAND")
    sub.required = True

    def add(name, fn, router_side=True):
        s = sub.add_parser(name)
        s.set_defaults(fn=fn)
        if router_side:
            s.add_argument("--socket", help="BIRD control socket, when there is one BIRD and it is not in the usual place")
            s.add_argument("--tool", action="append", metavar="NAME=PATH", help="use this program for birdc, bird, vtysh, ip or wg")
        return s
    for name, fn in (("look", cmd_look), ("detect", cmd_detect), ("collect", cmd_collect)):
        s = add(name, fn)
        s.add_argument("--same-netns", action="store_true", help="only daemons in this network namespace")
        if name == "detect":
            s.add_argument("--json", action="store_true")
        else:
            s.add_argument("--device", help="NetBox device name (default: hostname)")
            s.add_argument("--compact", action="store_true")
        if name == "look":
            s.add_argument("--out", help="report file (default: router-report-<device>.txt in the home directory)")
            s.add_argument("--policy", help="session class rules (default: group_vars/all.yml of this repository)")
    s = add("guard", cmd_guard)
    s.add_argument("--config", default="/etc/bird/bird.conf")
    s.add_argument("--staged", required=True)
    s.add_argument("--manifest")
    s.add_argument("--not-running", action="store_true", help="BIRD is not running, only look at the files")
    s.add_argument("--accept", help="comma separated peer addresses or names that may be removed")
    for name, fn in (("compare", cmd_compare), ("apply", cmd_apply)):
        s = add(name, fn, False)
        s.add_argument("--router", required=True, help="output of `collect`")
        s.add_argument("--policy", help="group_vars/all.yml or a JSON file with bgp_policy")
        if name == "compare":
            s.add_argument("--netbox-raw", help="output of netbox_fetch.py fetch instead of asking NetBox")
            s.add_argument("--json-out")
            s.add_argument("--report")
            s.add_argument("--plan", help="write the adoption plan here")
        else:
            s.add_argument("--plan", required=True)
            s.add_argument("--log", help="append what was done here, one JSON object per line")
            s.add_argument("--write", action="store_true", help="really write to NetBox (default: dry run)")
            s.add_argument("--asn-rir", help="slug of the RIR for ASN objects that have to be created")
            s.add_argument("--max-age", type=int, default=15, help="refuse router data older than this many minutes (0: any age)")
    s = add("build", cmd_build, False)
    s.add_argument("out")
    return p


def main(argv):
    a = parser().parse_args(argv)
    return a.fn(a)


def run():
    sys.exit(main(sys.argv[1:]))
