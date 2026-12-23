"""What the 10-minute job remembers: a lock, pending and failed items, approvals, a log, alerts."""
import contextlib
import fcntl
import hashlib
import json
import os
import subprocess
import sys
import time

from . import Stop
from .proxmox_vm.httpjson import HttpError, check_url, https_context, request_json
from .proxmox_vm.journal import write_json


class Busy(Stop):
    pass


@contextlib.contextmanager
def lock(cfg, wait=0):
    """Only one run at a time. The kernel drops the lock when the process ends, however it ends."""
    fd = os.open(cfg.path("lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        end = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= end:
                    raise Busy("another autopilot run for %s is still going" % cfg.name)
                time.sleep(0.5)
        yield
    finally:
        os.close(fd)


def content_id(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()[:16]


class State(object):
    """state.json. `items` holds one entry per thing the job has noticed: key -> {digest, first_seen, ...}."""

    def __init__(self, cfg, clock=time.time):
        self.cfg, self.clock = cfg, clock
        self.file = cfg.path("state.json")
        try:
            with open(self.file) as f:
                self.d = json.load(f)
        except FileNotFoundError:
            self.d = {}
        except ValueError:
            raise Stop("%s is damaged. Look at it before you delete it: failed items and approvals are in there" % self.file)
        for k, v in (("items", {}), ("approved", {}), ("pending", {}), ("counts", {}), ("alerts", {}), ("inflight", None), ("last_run", None)):
            self.d.setdefault(k, v)

    def save(self):
        write_json(self.file, self.d)

    # ---- settling and backing off
    def item(self, key, digest):
        """The memory of one new thing. A changed thing starts again from nothing."""
        it = self.d["items"].get(key)
        if not it or it["digest"] != digest:
            it = self.d["items"][key] = {"digest": digest, "first_seen": self.clock(), "tries": 0, "next": 0, "error": ""}
        it["seen"] = self.clock()
        return it

    def settled(self, it, minutes):
        """A record that is still being typed in keeps changing; wait until it has been the same for a while."""
        return self.clock() - it["first_seen"] >= minutes * 60

    def may_try(self, it):
        return it["tries"] < self.cfg.limits["max_attempts"] and self.clock() >= it["next"]

    def failed(self, it, why):
        it["tries"] += 1
        it["next"] = self.clock() + min(600 * 2 ** (it["tries"] - 1), 86400)
        it["error"] = why

    def gave_up(self, it):
        return it["tries"] >= self.cfg.limits["max_attempts"]

    def forget_old(self, days=30):
        old = self.clock() - days * 86400
        self.d["items"] = {k: v for k, v in self.d["items"].items() if v.get("seen", 0) > old}
        self.d["approved"] = {k: v for k, v in self.d["approved"].items() if v["at"] > old}

    # ---- approvals: only for exactly what was shown
    def approve(self, key):
        p = self.d["pending"].get(key)
        if not p:
            raise Stop("nothing pending is called %s. `status` lists what is" % key)
        if not p.get("can_approve"):
            raise Stop("%s cannot be approved: %s" % (key, p["why"]))
        self.d["approved"][key] = {"digest": p["digest"], "at": self.clock()}
        return p

    def is_approved(self, key, digest):
        a = self.d["approved"].get(key)
        return bool(a) and a["digest"] == digest

    # ---- a much smaller NetBox is a broken answer, not a wish
    def shrunk(self, counts):
        out = []
        for name, n in counts.items():
            was = self.d["counts"].get(name, 0)
            lost = was - n
            if was and (n == 0 or (lost >= 3 and lost * 100 > was * self.cfg.limits["max_shrink_percent"])):
                out.append("%s: %d, was %d" % (name, n, was))
        return out


def paused(cfg):
    return os.path.exists(cfg.path("paused"))


def audit(cfg, event, **more):
    line = json.dumps(dict(more, event=event, at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())), sort_keys=True, default=str)
    fd = os.open(cfg.path("audit.jsonl"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a") as f:
        f.write(line + "\n")
        f.flush()
        os.fsync(f.fileno())


def alert(cfg, state, messages):
    """Log always; webhook and mail once per message, again after alerts.repeat_hours."""
    now, fresh = state.clock(), []
    for m in messages:
        print("ALERT " + m, file=sys.stderr, flush=True)
        k = content_id(m)
        if now - state.d["alerts"].get(k, 0) >= cfg.alerts["repeat_hours"] * 3600:
            fresh.append(m)
    state.d["alerts"] = {k: t for k, t in state.d["alerts"].items() if now - t < 30 * 86400}
    if not fresh:
        return
    sent = True
    text = "bgp_auto autopilot (%s):\n%s" % (cfg.name, "\n".join("- " + m for m in fresh))
    if cfg.alerts["webhook"]:
        try:
            # The address is a secret itself for most chat services, so it lives in a credential file.
            request_json(https_context(), "POST", check_url(cfg.credential(cfg.alerts["webhook"])), {"User-Agent": "bgp_auto-autopilot/1.0"},
                         body={"text": text, "content": text}, timeout=20)
        except HttpError as e:
            if e.status is None or e.status >= 300:      # a 200 with a body that is not JSON is fine
                sent = False
                print("webhook failed: %s" % ("HTTP %s" % e.status if e.status else "no connection"), file=sys.stderr)
        except (Stop, ValueError):
            sent = False
            print("webhook failed: bad or missing credential %s" % cfg.alerts["webhook"], file=sys.stderr)
    if cfg.alerts["mail_to"]:
        head = "To: %s\nFrom: %s\nSubject: bgp_auto autopilot %s\nContent-Type: text/plain; charset=utf-8\n\n" % (
            cfg.alerts["mail_to"], cfg.alerts["mail_from"] or "bgp-autopilot", cfg.name)
        try:
            subprocess.run(["/usr/sbin/sendmail", "-t", "-oi"], input=(head + text + "\n").encode(), timeout=60, check=True, capture_output=True)
        except (OSError, subprocess.SubprocessError) as e:
            sent = False
            print("mail failed: %s" % e, file=sys.stderr)
    if sent:                    # otherwise the next run tries again
        state.d["alerts"].update({content_id(m): now for m in fresh})
