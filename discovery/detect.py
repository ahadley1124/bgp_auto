"""Which routing daemon runs here: BIRD 2, BIRD 3, FRR, both, or neither?

Looks at running processes first, then asks each daemon for its version over its own socket
(the installed binary can be newer than the process that is still running), and only then at
what is merely installed. Every answer other than one supported daemon stops discovery.
"""
import os
import re

FRR_DAEMONS = ("zebra", "bgpd", "ospfd", "ospf6d", "bfdd", "staticd", "isisd", "ripd", "ripngd", "pimd",
               "pim6d", "ldpd", "nhrpd", "eigrpd", "babeld", "sharpd", "pbrd", "vrrpd", "pathd",
               "fabricd", "mgmtd")
FRR_CORE = ("zebra", "bgpd")        # one of these must run for "FRR is running"
BIRD_BIN = re.compile(r"^bird[236]?$")
BIN_DIRS = ("/usr/sbin", "/usr/local/sbin", "/sbin", "/usr/bin", "/usr/local/bin", "/usr/lib/frr", "/opt/frr/sbin")
BIRD_SOCKETS = ("/run/bird/bird.ctl", "/var/run/bird/bird.ctl", "/run/bird.ctl", "/var/run/bird.ctl",
                "/usr/local/var/run/bird.ctl")
BIRD_CONFS = ("/etc/bird/bird.conf", "/etc/bird.conf", "/usr/local/etc/bird.conf")
FRR_CONF_DIR = "/etc/frr"
FRR_SOCK_DIR = "/var/run/frr"

# status -> what routing_daemon_detected says when there is no single usable daemon
STATUS = {
    "ok": None,
    "both_running": "both",
    "not_installed": "none",
    "installed_not_running": "not-running",
    "no_permission": "no-permission",
    "unreachable": "unreachable",
    "unsupported": "unsupported",
}


def _opts(args, with_value, flags=""):
    """Small getopt: {"-c": "x"} from "-c x", "-cx", "--long x" and "--long=x"."""
    out, i = {}, 1
    while i < len(args):
        a = args[i]
        i += 1
        if a.startswith("--"):
            key, eq, value = a.partition("=")
            if key in with_value:
                if not eq and i < len(args):
                    value = args[i]
                    i += 1
                out[key] = value
        elif a.startswith("-") and len(a) > 1:
            for pos, ch in enumerate(a[1:], 1):
                key = "-" + ch
                if key in with_value:
                    value = a[pos + 1:]
                    if not value and i < len(args):
                        value = args[i]
                        i += 1
                    out[key] = value
                    break
                out[key] = True
    return out


def processes(host):
    """Running routing daemons, and what could not be looked at."""
    found, containers, hidden = [], [], False
    try:
        pids = [p for p in host.listdir("/proc") if p.isdigit()]
    except OSError:
        return [], [], True

    def link(pid, what):
        try:
            return host.readlink("/proc/%s/%s" % (pid, what))
        except OSError:
            return None
    own_pid_ns, own_net_ns = link("self", "ns/pid"), link("self", "ns/net")
    if host.euid != 0 and "1" not in pids:
        hidden = True            # /proc mounted with hidepid
    for pid in sorted(pids, key=int):
        try:
            args = [a for a in host.read("/proc/%s/cmdline" % pid).split("\0")]
            comm = host.read("/proc/%s/comm" % pid).strip()
        except OSError:
            continue
        while args and args[-1] == "":
            args.pop()
        if not args:
            continue             # kernel thread or zombie
        name = os.path.basename(args[0])
        kind = None
        if BIRD_BIN.match(name) and comm.startswith("bird"):
            kind = "bird"
        elif name in FRR_DAEMONS and comm == name[:15]:
            kind = "frr"
        if not kind:
            continue
        p = {"pid": int(pid), "kind": kind, "name": name, "args": args, "cwd": link(pid, "cwd"),
             "net_ns": link(pid, "ns/net"), "pid_ns": link(pid, "ns/pid")}
        p["own_netns"] = p["net_ns"] == own_net_ns if p["net_ns"] and own_net_ns else None
        if p["pid_ns"] and own_pid_ns and p["pid_ns"] != own_pid_ns:
            containers.append(p)     # belongs to a container on this host, which is its own router
        else:
            found.append(p)
    return found, containers, hidden


def _abs(path, cwd):
    if path.startswith("/"):
        return os.path.normpath(path)
    return os.path.normpath(os.path.join(cwd, path)) if cwd else None


def _denied(text):
    return "permission denied" in text.lower() or "operation not permitted" in text.lower()


def _bird_defaults(host):
    """The compiled-in config path, straight from the binary, then the usual places."""
    rc, out, err = host.run(["bird", "--help"])
    m = re.search(r"configuration file instead of\s+(/\S+)", out + err)
    paths = ([m.group(1)] if m else []) + [c for c in BIRD_CONFS]
    return next((p for p in paths if host.exists(p)), paths[0])


def bird_version(host, sock):
    """(version or None, error kind or None, message)."""
    rc, out, err = host.run(["birdc", "-r"] + (["-s", sock] if sock else []) + ["show", "status"])
    text = out + err
    m = re.search(r"^BIRD (?:v)?(\d+\.\S+?)\.? ?(?:ready\.?)?$", out, re.M)
    if m and "Unable to connect" not in text:
        return m.group(1), None, ""
    if rc in (126,) or _denied(text):
        return None, "no_permission", text.strip()
    return None, "unreachable", text.strip()


def _bird_instance(host, p, default_conf):
    o = _opts(p["args"], ("-c", "-s", "-P", "-D", "-u", "-g"))
    if o.get("-l"):
        conf, sock = _abs("bird.conf", p["cwd"]), _abs("bird.ctl", p["cwd"])
    else:
        conf = _abs(o["-c"], p["cwd"]) if o.get("-c") else default_conf
        sock = _abs(o["-s"], p["cwd"]) if o.get("-s") else None
    if sock is None and not o.get("-s"):
        sock = next((s for s in BIRD_SOCKETS if host.exists(s)), None)
    return {"daemon": "bird", "pids": [p["pid"]], "socket": sock, "config": conf,
            "netns_pid": p["pid"] if p["own_netns"] is False else None,
            "net_ns": p["net_ns"], "own_netns": p["own_netns"]}


def _vtysh_where(inst):
    if inst.get("pathspace"):
        return ["-N", inst["pathspace"]]
    if inst.get("socket") and inst["socket"] != FRR_SOCK_DIR:
        return ["--vty_socket", inst["socket"]]
    return []


def frr_version(host, inst):
    rc, out, err = host.run(["vtysh"] + _vtysh_where(inst) + ["-c", "show version"])
    text = out + err
    m = re.search(r"^FRRouting (\S+)", out, re.M)
    if m:
        return m.group(1), None, ""
    if rc == 127:
        return None, "unreachable", "vtysh is not installed"
    if rc == 126 or _denied(text) or (host.euid != 0 and "failed to connect" in text.lower()):
        return None, "no_permission", text.strip()
    if "Quagga" in out:
        return None, "unsupported", "this is Quagga, not FRR"
    return None, "unreachable", text.strip()


def _frr_instances(procs):
    """FRR daemons that share a socket directory and network namespace are one router."""
    groups = {}
    for p in procs:
        o = _opts(p["args"], ("--vty_socket", "-N", "--pathspace", "-f", "--config_file", "-i", "--pid_file",
                              "-z", "--socket", "-A", "--vty_addr", "-P", "--vty_port", "-u", "--user",
                              "-g", "--group", "-M", "--module", "--log", "--log-level", "--moduledir",
                              "-n", "--instance", "-l", "--listenon", "-p", "--bgp_port", "-e", "--ecmp",
                              "-s", "--nl-bufsize", "-o", "--vrfdefaultname"))
        space = o.get("-N") or o.get("--pathspace")
        sock = o.get("--vty_socket") or (FRR_SOCK_DIR + "/" + space if space else FRR_SOCK_DIR)
        g = groups.setdefault((p["net_ns"], sock), {
            "daemon": "frr", "pids": [], "daemons": [], "socket": sock, "pathspace": space,
            "config": FRR_CONF_DIR + ("/" + space if space else ""), "config_files": [],
            "netns_pid": p["pid"] if p["own_netns"] is False else None,
            "net_ns": p["net_ns"], "own_netns": p["own_netns"]})
        g["pids"].append(p["pid"])
        g["daemons"].append(p["name"])
        conf = o.get("-f") or o.get("--config_file")
        if conf and _abs(conf, p["cwd"]) and _abs(conf, p["cwd"]) not in g["config_files"]:
            g["config_files"].append(_abs(conf, p["cwd"]))
    return [g for g in groups.values() if set(g["daemons"]) & set(FRR_CORE)]


def installed(host):
    out = []
    for name, daemon in (("bird", "bird"), ("bird6", "bird"), ("bgpd", "frr"), ("vtysh", "frr")):
        for d in BIN_DIRS:
            if host.is_file(d + "/" + name):
                out.append({"daemon": daemon, "path": d + "/" + name})
                break
    return out


def detect(host, same_netns=False, birdc_socket=None):
    """same_netns: only look at daemons in the network namespace this runs in."""
    procs, containers, hidden = processes(host)
    if same_netns:
        procs = [p for p in procs if p["own_netns"] is not False]
    res = {"status": None, "daemon": None, "version": None, "major": None, "message": "",
           "instances": [], "installed": installed(host), "notes": []}
    if containers:
        res["notes"].append("Ignored daemons that belong to containers on this host (run discovery inside each): "
                            + ", ".join("%s pid %d" % (p["name"], p["pid"]) for p in containers))
    birds = [p for p in procs if p["kind"] == "bird"]
    frrs = _frr_instances([p for p in procs if p["kind"] == "frr"])
    problems = []

    def add(inst, answer):
        inst["version"], kind, why = answer
        inst["id"] = "%s%d" % (inst["daemon"], sum(1 for i in res["instances"] if i["daemon"] == inst["daemon"]) + 1)
        if kind:
            inst["problem"] = why or kind
            problems.append((kind, inst))
        res["instances"].append(inst)

    if birds:
        default_conf = _bird_defaults(host)
        for p in birds:
            inst = _bird_instance(host, p, default_conf)
            if birdc_socket and len(birds) == 1:
                inst["socket"] = birdc_socket
            add(inst, bird_version(host, inst["socket"]))
    for inst in frrs:
        add(inst, frr_version(host, inst))

    if birds and frrs:
        return _finish(res, "both_running",
                       "Both BIRD (pid %s) and FRR (%s) are running. Stop one of them, or look at one network "
                       "namespace at a time with --same-netns. Nothing was collected."
                       % (", ".join(str(p["pid"]) for p in birds),
                          ", ".join(sorted({d for i in frrs for d in i["daemons"]}))))
    if res["instances"]:
        bad = {k for k, _ in problems}
        for kind in ("no_permission", "unsupported", "unreachable"):
            if kind in bad:
                inst = next(i for k, i in problems if k == kind)
                hint = {"no_permission": "This user may not talk to %s. Run as root (--become).",
                        "unsupported": "This daemon is not supported (%s).",
                        "unreachable": "%s is running but does not answer on its control socket."}[kind]
                return _finish(res, kind, (hint % inst["daemon"].upper()) + " Details: " + inst["problem"])
        majors = {int(i["version"].split(".")[0]) for i in res["instances"]}
        daemon = res["instances"][0]["daemon"]
        res.update(daemon=daemon, version=res["instances"][0]["version"], major=min(majors))
        if daemon == "bird" and not majors <= {2, 3}:
            return _finish(res, "unsupported", "BIRD %s is running; only BIRD 2 and 3 are supported." % res["version"])
        if len(majors) > 1:
            res["notes"].append("Different versions run side by side: "
                                + ", ".join(i["version"] for i in res["instances"]))
        name = "BIRD" if daemon == "bird" else "FRR"
        if any(i["daemon"] != daemon for i in res["installed"]):
            res["notes"].append("%s is also installed but not running." % ("FRR" if daemon == "bird" else "BIRD"))
        n = len(res["instances"])
        return _finish(res, "ok", "%s %s is running%s." % (name, res["version"], ", %d instances" % n if n > 1 else ""))

    # Nothing seen running. Is that because it is not there, or because we may not look?
    for sock in BIRD_SOCKETS:
        if host.exists(sock):
            _, kind, why = bird_version(host, sock)
            if kind == "no_permission":
                return _finish(res, "no_permission", "There is a BIRD socket at %s this user may not open. "
                                                     "Run as root (--become)." % sock)
    if hidden:
        return _finish(res, "no_permission", "This user cannot see other users' processes, so it cannot tell "
                                             "whether a routing daemon runs. Run as root (--become).")
    if res["installed"]:
        names = sorted({"BIRD" if i["daemon"] == "bird" else "FRR" for i in res["installed"]})
        return _finish(res, "installed_not_running", "%s installed but not running." % (
            names[0] + " is" if len(names) == 1 else " and ".join(names) + " are"))
    return _finish(res, "not_installed", "Neither BIRD nor FRR is installed or running.")


def _finish(res, status, message):
    res["status"], res["message"] = status, message
    res["routing_daemon_detected"] = STATUS[status] or res["daemon"]
    if status != "ok":
        res["daemon"] = None
    return res
