"""Command line. `python3 -m autopilot --help`."""
import argparse
import os
import sys
import time

from . import Stop, cleanup, export, model, sessions, vms
from .config import load
from .deploy import DeployError, Deployer
from .nbapi import connect, version_tuple
from .proxmox_vm import FileJournal, ProxmoxError
from .restore import Restore
from .state import Busy, State, audit, lock, paused
from .tick import accept_counts, tick


def out(msg=""):
    print(msg, flush=True)


def parser():
    ap = argparse.ArgumentParser(prog="autopilot", description="bgp_auto: NetBox backup, cleanup, restore and the 10-minute job. See docs/AUTOPILOT.md")
    ap.add_argument("--site", default=os.environ.get("BGP_AUTOPILOT_SITE", "columbus"), help="name of /etc/bgp-autopilot/<site>.toml, or a path")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add(name, text, *args):
        p = sub.add_parser(name, help=text, description=text)
        for flags, kw in args:
            p.add_argument(*flags, **kw)
        return p

    def token(default):
        return (["--token"], {"default": default, "metavar": "NAME", "help": "credential file to use (default: %s)" % default})
    write = (["--write"], {"action": "store_true", "help": "really do it (default: only show)"})
    add("export", "back up everything the NetBox API shows", token("netbox-read"))
    add("verify", "check a backup", (["backup"], {}))
    p = sub.add_parser("cleanup", help="plan and carry out the NetBox cleanup")
    c = p.add_subparsers(dest="what", required=True)
    x = c.add_parser("plan", help="classify every object; changes nothing")
    x.add_argument("--backup", required=True)
    x.add_argument("--keep", action="append", help="site slug to keep (default: site.keep)")
    x.add_argument("--plan", help="file to write (default: plan.json next to the backup)")
    x = c.add_parser("approve", help="mark groups (G3) or objects (dcim/devices/7) in a plan")
    x.add_argument("plan")
    x.add_argument("ids", nargs="+")
    x.add_argument("--undo", action="store_true")
    x = c.add_parser("show", help="print a plan")
    x.add_argument("plan")
    x = c.add_parser("apply", help="delete what is approved")
    x.add_argument("plan")
    x.add_argument("--backup", required=True, help="a backup made within the last hour")
    x.add_argument("--accept-config-change", action="store_true")
    for flags, kw in (token("netbox-cleanup"), write):
        x.add_argument(*flags, **kw)
    add("restore", "create deleted objects again from a backup", token("netbox-cleanup"), write, (["--backup"], {"required": True}),
        (["--run"], {"help": "log of a cleanup run: put back what it deleted"}), (["--from-site"], {"help": "site slug: put back that whole site"}),
        (["--object"], {"action": "append", "help": "one object, e.g. ipam/prefixes/12"}),
        (["--keep-status"], {"action": "store_true", "help": "restored devices and VMs keep their old status instead of offline"}))
    add("setup-netbox", "create the custom fields the VM job uses", token("netbox-cleanup"), write)
    add("check", "test settings, tokens and connections; changes nothing")
    add("baseline", "record that the router runs exactly what NetBox says now")
    add("tick", "one run of the 10-minute job")
    add("status", "what is pending, failed, paused")
    add("approve", "let the next run do a pending change", (["ids"], {"nargs": "+"}))
    add("retry", "try a failed item again", (["ids"], {"nargs": "+"}))
    add("accept-counts", "NetBox is much smaller than before, and that is right")
    add("pause", "stop doing anything", (["reason"], {"nargs": "?", "default": ""}))
    add("resume", "go on")
    return ap


def main(argv=None):
    os.umask(0o077)
    a = parser().parse_args(argv)
    try:
        return run(a, load(a.site)) or 0
    except Busy as e:
        print(e, file=sys.stderr)
        return 75
    except (Stop, ProxmoxError, DeployError) as e:
        print("autopilot: %s" % e, file=sys.stderr)
        return 2


def run(a, cfg):
    if a.cmd == "export":
        where = export.save(export.snapshot(connect(cfg, a.token), out), cfg.path("backups"))
        out("Backup: %s (checked). full.json holds passwords; only shareable.json is meant for others, and look through it first." % where)
    elif a.cmd == "verify":
        snap = export.verify(a.backup)
        out("fine: %d objects of %d types" % (sum(map(len, snap["data"].values())), len(snap["data"])))
    elif a.cmd == "cleanup":
        return run_cleanup(a, cfg)
    elif a.cmd == "restore":
        if sum(map(bool, (a.run, a.from_site, a.object))) != 1:
            raise Stop("give one of --run, --from-site or --object")
        r = Restore(connect(cfg, a.token), a.backup, out)
        r.run(r.select(a.run, a.from_site, a.object), a.write, a.keep_status, cfg.path("runs", "restore-%s.jsonl" % stamp()))
        return 1 if r.problems else 0
    elif a.cmd == "setup-netbox":
        vms.setup_fields(connect(cfg, a.token), a.write, out)
    elif a.cmd == "check":
        return check(cfg)
    elif a.cmd == "baseline":
        with lock(cfg, wait=30):
            state, nb = State(cfg), connect(cfg)
            s = sessions.Sessions(cfg, nb, state, Deployer(cfg, out), out)
            view = s.make_baseline(sessions.fetch(nb))
            state.d["inflight"], state.d["items"], state.d["approved"] = None, {}, {}
            state.save()
            audit(cfg, "baseline", router=cfg.site["node"], sessions=len(view.sessions))
            out("Baseline recorded: %s runs %d sessions from NetBox." % (cfg.site["node"], len(view.sessions)))
    elif a.cmd == "tick":
        return tick(cfg, say=out)
    elif a.cmd == "status":
        status(cfg)
    elif a.cmd == "approve":
        with lock(cfg, wait=30):
            state = State(cfg)
            for key in a.ids:
                p = state.approve(key)
                audit(cfg, "approved", item=key, what=p["why"], digest=p["digest"])
                out("approved for the next run, as long as it stays exactly like this: %s" % p["why"])
            state.save()
    elif a.cmd == "retry":
        with lock(cfg, wait=30):
            state, journal = State(cfg), FileJournal(cfg.path("vms", ""))
            for key in a.ids:
                if key not in state.d["items"]:
                    raise Stop("%s has not failed" % key)
                state.d["items"][key].update(tries=0, next=0)
                if key.startswith("vm-"):
                    retry_vm(journal, "netbox-" + key)
                audit(cfg, "retry", item=key)
            state.save()
    elif a.cmd == "accept-counts":
        accept_counts(cfg)
    elif a.cmd == "pause":
        with open(cfg.path("paused"), "w") as f:
            f.write("%s %s\n" % (time.strftime("%Y-%m-%d %H:%M"), a.reason))
        audit(cfg, "paused", why=a.reason)
        out("Paused. A step that is running now is finished first.")
    elif a.cmd == "resume":
        if paused(cfg):
            os.unlink(cfg.path("paused"))
            audit(cfg, "resumed")
        out("Running again.")


def retry_vm(journal, key):
    entry = journal.get(key)
    if entry and entry["step"] == "failed":
        journal.put(key, dict(entry, step=entry.get("failed_step") or "clone-requested", error=None, started_at=time.time()))


def stamp():
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())


def run_cleanup(a, cfg):
    node = cfg.site["node"]
    if a.what == "plan":
        snap = export.verify(a.backup)
        plan, _ = cleanup.make_plan(snap, a.backup, a.keep or cfg.site["keep"], cfg.site["live_sites"], node, model.load_policy(cfg.sessions["policy_file"]))
        path = a.plan or os.path.join(a.backup, "plan.json")
        cleanup.save_plan(path, plan)
        text = cleanup.report(plan)
        with open(os.path.splitext(path)[0] + ".txt", "w") as f:
            f.write(text)
        out(text)
        out("Plan: %s   Report: %s.txt" % (path, os.path.splitext(path)[0]))
        return 0
    plan = cleanup.load_plan(a.plan)
    if a.what == "show":
        out(cleanup.report(plan))
    elif a.what == "approve":
        n = cleanup.approve(plan, a.ids, a.undo)
        cleanup.save_plan(a.plan, plan)
        out("%s %d object(s); %d approved in all" % ("took back" if a.undo else "approved", n, len(cleanup.approved_keys(plan))))
    else:
        with lock(cfg, wait=600):         # never next to a run of the 10-minute job
            log = cfg.path("runs", "cleanup-%s.jsonl" % stamp())
            gone = cleanup.apply(connect(cfg, a.token), plan, a.backup, log, a.write, node, model.load_policy(cfg.sessions["policy_file"]),
                                 a.accept_config_change, out)
            if gone:
                audit(cfg, "cleanup", deleted=len(gone), log=log)
                state = State(cfg)
                state.d["counts"] = {}    # NetBox is smaller now, and that is right
                state.save()
                out("Log: %s" % log)
    return 0


def status(cfg):
    state = State(cfg)
    last = state.d["last_run"]
    out("site %s: sessions %s, VMs %s%s" % (cfg.name, cfg.sessions["mode"], cfg.vms["mode"], ", PAUSED" if paused(cfg) else ""))
    out("last run: %s" % (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(last["at"])) + (" fine" if last["ok"] else " FAILED") if last else "never"))
    for m in (last or {}).get("alerts") or []:
        out("  " + m)
    if state.d["inflight"]:
        out("a deploy was interrupted (%s); the next run checks the router first" % state.d["inflight"]["key"])
    for key, p in sorted(state.d["pending"].items()):
        out("%-10s %-22s %s" % ("approved" if state.is_approved(key, p["digest"]) else "to approve" if p["can_approve"] else "waiting", key, p["why"]))
    if not state.d["pending"]:
        out("nothing is pending")


def check(cfg):
    bad = 0

    def test(name, fn):
        nonlocal bad
        try:
            out("ok    %s%s" % (name, fn() or ""))
        except Exception as e:     # every kind of failure is an answer here
            bad += 1
            out("FAIL  %s: %s" % (name, e))
    nb = [None]

    def netbox():
        nb[0] = connect(cfg)
        return " (version %s)" % nb[0].status()["netbox-version"]
    test("NetBox", netbox)
    if nb[0] and cfg.site["node"]:
        def router():
            raw = sessions.fetch(nb[0])
            view = sessions.View(sessions.normalise(raw), model.load_policy(cfg.sessions["policy_file"]), cfg.site["node"])
            daemon = cfg.sessions["ansible_vars"].get("routing_daemon") or view.node["routing_daemon"]
            if daemon != "frr":
                raise Stop("%s runs %s; the session job supports FRR routers only" % (cfg.site["node"], daemon))
            return ": %s has %d active sessions" % (cfg.site["node"], len(view.sessions))
        test("sessions in NetBox", router)
    if nb[0] and cfg.site["cluster"]:
        def machines():
            state = State(cfg)
            v = vms.VMs(cfg, nb[0], state, version_tuple(nb[0].status()["netbox-version"]), say=out)
            v.read()
            v.builder._can_see_everything()
            return ": %d in NetBox, %d ready to build, Proxmox answers" % (len(v.vms), len(v.waiting()))
        test("VMs", machines)
    return 1 if bad else 0
