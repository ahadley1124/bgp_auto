"""One run of the 10-minute job. Running it twice does nothing the second time."""
import time

from . import Stop, sessions, vms
from .deploy import DeployError, Deployer
from .nbapi import connect, version_tuple
from .proxmox_vm import ProxmoxError
from .state import State, alert, audit, lock, paused


def tick(cfg, nb=None, deployer=None, builder=None, say=print, clock=time.time):
    """0: fine (things may be pending), 1: something failed. Raises Stop when nothing could be done at all."""
    with lock(cfg):
        state = State(cfg, clock)
        alerts = []
        try:
            if paused(cfg):
                say("paused: `resume` to go on")
                return 0
            _tick(cfg, state, alerts, nb, deployer, builder, say)
        except (Stop, DeployError, ProxmoxError, OSError, ValueError, KeyError, TypeError) as e:
            why = str(e) if isinstance(e, (Stop, DeployError, ProxmoxError)) else "%s: %s" % (type(e).__name__, e)
            alerts.append("run stopped, nothing further was changed: %s" % why)
            audit(cfg, "stopped", why=why)
        finally:
            state.d["last_run"] = {"at": clock(), "ok": not alerts, "alerts": alerts}
            state.forget_old()
            alert(cfg, state, alerts)
            state.save()
        for key, p in sorted(state.d["pending"].items()):
            say("pending  %-22s %s%s" % (key, p["why"], "" if not p["can_approve"] else "  [approve %s]" % key))
        return 1 if alerts else 0


def _tick(cfg, state, alerts, nb, deployer, builder, say):
    nb = nb or connect(cfg)
    version = version_tuple(nb.status()["netbox-version"])
    want_sessions, want_vms = bool(cfg.site["node"]), bool(cfg.site["cluster"])
    # Read everything first. An error or an implausible answer ends the run before anything is changed.
    counts, raw, own = {}, None, set()
    if want_sessions:
        raw = sessions.fetch(nb)
        own = sessions.node_addresses(nb, cfg.site["node"])
        counts.update({k: len(v) for k, v in raw.items() if k in ("devices", "peers", "routers", "scopes", "prefix_lists", "prefix_list_entries")})
        counts["router addresses"] = len(own)
    v = None
    if want_vms:
        v = vms.VMs(cfg, nb, state, version, builder, say)
        counts["virtual machines"] = v.read()
    if want_sessions and not raw["devices"]:
        raise Stop("NetBox shows no routers at all. Nothing is changed")
    lost = state.shrunk(counts)
    if lost:
        raise Stop("NetBox shows much less than last time (%s). Nothing is changed. If that is right, run `accept-counts`" % "; ".join(lost))
    state.d["counts"] = counts
    state.d["pending"] = {}
    unbuilt = {}
    if v:
        try:
            v.tick()
        except (Stop, ProxmoxError) as e:
            alerts.append("VMs: %s" % e)
        alerts += v.alerts
        unbuilt = v.unbuilt_addresses()
        for vm in v.vms:                       # built in this very run
            j = v.journal.get("netbox-vm-%d" % vm["id"])
            if j and j["step"] == "done":
                unbuilt = {a: n for a, n in unbuilt.items() if n != vm["name"]}
    if want_sessions:
        s = sessions.Sessions(cfg, nb, state, deployer or Deployer(cfg, say), say)
        try:
            s.tick(raw, own, unbuilt)
        except (Stop, DeployError) as e:
            alerts.append("sessions: %s" % e)
        alerts += s.alerts


def accept_counts(cfg):
    with lock(cfg, wait=30):
        state = State(cfg)
        state.d["counts"] = {}
        state.save()
    audit(cfg, "counts accepted")
