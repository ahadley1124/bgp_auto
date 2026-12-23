#!/usr/bin/env python3
"""Run tests/discovery_lab.py inside User-Mode Linux, for machines whose own kernel lacks GRE or IPv6.

  tests/discovery_lab_uml.py --kernel linux.uml --modules /usr/lib/uml/modules/VERSION [--out DIR] -- LAB ARGS

Both come from Debian's user-mode-linux package (7.3um1 worked; 6.12 crashes on some CPUs).
The guest sees this machine's file system read-only and can only write to memory and to --out.
"""
import argparse
import os
import shlex
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
WANTED = ["ipv6", "veth", "dummy", "8021q", "ip_gre", "vxlan", "bridge"]

# The Debian root is read-only in the guest: give it a copy of /etc and empty run and tmp in memory.
PVE = """mkdir /run/pve-etc; cp -a {r}/etc/. /run/pve-etc; mount --bind /run/pve-etc {r}/etc
mount -t tmpfs t {r}/run; mount -t tmpfs t {r}/tmp; mkdir -p {r}/run/frr"""


def load_modules(base):
    """modprobe without kmod: insert the wanted modules and what they need. Runs in the guest."""
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    deps = {}
    with open(os.path.join(base, "modules.dep")) as f:
        for line in f:
            key, _, rest = line.partition(":")
            deps[key] = rest.split()
    names = {os.path.basename(p).split(".ko")[0].replace("-", "_"): p for p in deps}
    for want in WANTED:
        path = names.get(want)
        for p in list(reversed(deps.get(path, []))) + [path] if path else []:
            with open(os.path.join(base, p), "rb") as f:
                data = f.read()
            libc.syscall(175, data, ctypes.c_ulong(len(data)), b"")      # init_module; already loaded is fine


def main():
    if sys.argv[1:2] == ["--load"]:
        return load_modules(sys.argv[2])
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--modules", required=True)
    ap.add_argument("--out", help="directory the guest may write to")
    ap.add_argument("--mem", default="1500M")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("lab", nargs="*")
    a = ap.parse_args()
    out = os.path.abspath(a.out) if a.out else tempfile.mkdtemp(prefix="discovery-uml-")
    boot = tempfile.mkdtemp(prefix="discovery-uml-boot-")
    init = os.path.join(boot, "init")
    with open(init, "w") as f:
        f.write("""#!/bin/sh
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root TMPDIR=/tmp PYTHONDONTWRITEBYTECODE=1
mount -t proc p /proc; mount -t sysfs s /sys
python3 {me} --load {modules}
mkdir -p /run; mount -t tmpfs t /run; mkdir -p /run/out /run/frr; mount -t hostfs h /run/out -o {out}
mount -t tmpfs t /etc/frr; mount -t tmpfs t /var/tmp
echo 'service integrated-vtysh-config' > /etc/frr/vtysh.conf
ip link set lo up; cd /
{pve}
: > /run/out/lab.log
mount -t tmpfs t {tmp_cover}
python3 {lab} {args} > /run/out/lab.log 2>&1
echo "exit $?" >> /run/out/lab.log
sync; echo o > /proc/sysrq-trigger; sleep 10
""".format(me=shlex.quote(os.path.abspath(__file__)), modules=shlex.quote(os.path.abspath(a.modules)), out=shlex.quote(out),
           tmp_cover="/mnt", lab=shlex.quote(os.path.join(HERE, "discovery_lab.py")), args=" ".join(map(shlex.quote, a.lab)), pve=PVE.format(r=shlex.quote(a.lab[a.lab.index("--pve") + 1])) if "--pve" in a.lab else "")
                .replace("TMPDIR=/tmp", "TMPDIR=/mnt"))
    os.chmod(init, 0o755)
    subprocess.run([os.path.abspath(a.kernel), "mem=" + a.mem, "root=/dev/root", "rootfstype=hostfs", "rootflags=/", "ro",
                    "init=" + init, "con=null", "con0=fd:0,fd:1"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=a.timeout)
    with open(os.path.join(out, "lab.log")) as f:
        text = f.read()
    print(text)
    return 0 if text.rstrip().endswith("exit 0") else 1


if __name__ == "__main__":
    sys.exit(main())
