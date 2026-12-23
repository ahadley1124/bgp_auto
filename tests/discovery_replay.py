"""Answers recorded from real routers (BIRD 2.14, BIRD 3.1.8, FRR 8.4.4; tests/discovery_lab.py
--record), played back so the whole collection runs anywhere."""
import copy, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
for _p in (ROOT, os.path.join(ROOT, "filter_plugins"), HERE):
    if _p not in sys.path:
        sys.path.insert(0, _p)
from discovery import runner  # noqa: E402

POLICY = {"transit_asns": [64515, 205941, 34927], "session_class_asns": {"24381": "ix-rs", "219040": "customer"}}
SECRETS = ("fixture-vultr-pass", "fixture-rs-pass", "fixture-ospf-pass", "fixture-old-pass", "fixture-vty-pass",
           "fixture-const-pass")


def recording(name):
    with open(os.path.join(HERE, "fixtures", "discovery", name + ".json")) as f:
        return json.load(f)


class Replay(runner.Host):
    def __init__(self, log, euid=0):
        super().__init__()
        self.log, self.euid = copy.deepcopy(log), euid

    def _get(self, what, key):
        if key not in self.log[what]:
            raise OSError(2, "not in the recording: " + key)
        v = self.log[what][key]
        if isinstance(v, dict) and "error" in v:
            raise OSError(v["error"], "recorded error")
        return v

    def run(self, argv, netns_pid=None):
        if not runner.allowed(argv):
            raise runner.Refused(argv)
        key = " ".join(argv)
        self.commands.append(key)
        return tuple(self.log["run"].get(key, (127, "", "not in the recording: " + key)))

    def read(self, path): return self._get("read", path)
    def readlink(self, path): return self._get("readlink", path)
    def listdir(self, path): return self._get("listdir", path)
    def glob(self, pattern): return self.log["glob"].get(pattern, [])
    def exists(self, path): return bool(self.log["exists"].get(path, path in self.log["read"]))
    def is_file(self, path): return bool(self.log["is_file"].get(path, False))


def fake_host(files=None, procs=(), run=None, euid=0, sockets=(), binaries=()):
    """A made-up machine. procs: (pid, args, pid namespace, net namespace)."""
    log = {"run": run or {}, "read": dict(files or {}), "exists": {s: True for s in sockets}, "glob": {},
           "is_file": {b: True for b in binaries}, "listdir": {}, "readlink": {
               "/proc/self/ns/pid": "pid:[1]", "/proc/self/ns/net": "net:[1]"}}
    pids = ["1"]
    for pid, args, pidns, netns in procs:
        pids.append(str(pid))
        log["read"]["/proc/%d/cmdline" % pid] = "\0".join(args) + "\0"
        log["read"]["/proc/%d/comm" % pid] = os.path.basename(args[0]) + "\n"
        if pidns:
            log["readlink"]["/proc/%d/ns/pid" % pid] = "pid:[%s]" % pidns
        if netns:
            log["readlink"]["/proc/%d/ns/net" % pid] = "net:[%s]" % netns
        log["readlink"]["/proc/%d/cwd" % pid] = "/"
    log["listdir"]["/proc"] = pids + ["cpuinfo"]
    h = Replay(log, euid)
    import fnmatch
    h.glob = lambda pattern: sorted(p for p in log["read"] if fnmatch.fnmatch(p, pattern))
    return h
