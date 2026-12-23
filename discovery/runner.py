"""The only place in the router-side code that runs a command or opens a file.

Every command must match an entry in ALLOWED, argument by argument. There is no shell, no
entry that changes anything, and files are only ever opened for reading. birdc is always
started with -r, so BIRD itself also refuses anything but `show`.
tests/test_discovery_readonly.py checks these rules, including that no other router-side
module runs commands or opens files.
"""
import glob
import ipaddress
import os
import re
import subprocess


class Refused(Exception):
    """A command that is not on the allow-list. Always a bug, never something to work around."""


def _is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _is_prefix(text):
    try:
        ipaddress.ip_network(text, strict=False)
        return "/" in text
    except ValueError:
        return False


def _rx(pattern):
    compiled = re.compile(pattern)
    return lambda text: bool(compiled.fullmatch(text))


PLACEHOLDERS = {
    "{path}": _rx(r"/[A-Za-z0-9_./@:+-]*"),
    "{name}": _rx(r"[A-Za-z_][A-Za-z0-9_]*|'[A-Za-z0-9_.:-]+'"),   # BIRD protocol name
    "{word}": _rx(r"[A-Za-z0-9_][A-Za-z0-9_.-]*"),                 # interface, VRF, FRR pathspace
    "{ip}": _is_ip,
    "{prefix}": _is_prefix,
    "{afi}": _rx(r"ipv4|ipv6"),
}

_BIRD_SHOW = (
    "show status",
    "show protocols all",
    "show ospf neighbors {name}",
    "show ospf interface {name}",
    "show bfd sessions",
    "show route for {ip}",
    "show route {prefix} export {name}",
)
_VTYSH_SHOW = (
    "show version",
    "show running-config",
    "show bgp vrf all neighbors json",
    "show bgp {afi} unicast {prefix} json",
    "show bgp vrf {word} {afi} unicast {prefix} json",
    "show bfd peers json",
    "show ip ospf vrf all interface json",
    "show ip ospf vrf all neighbor json",
    "show ipv6 ospf6 vrf all neighbor json",
)

ALLOWED = (
    [["bird", "--version"], ["bird", "--help"], ["pveversion"]]
    + [["birdc", "-r"] + sock + cmd.split() for sock in ([], ["-s", "{path}"]) for cmd in _BIRD_SHOW]
    + [["vtysh"] + where + ["-c", cmd]
       for where in ([], ["--vty_socket", "{path}"], ["-N", "{word}"]) for cmd in _VTYSH_SHOW]
    + [
        ["ip", "-j", "-d", "link", "show"],
        ["ip", "-j", "addr", "show"],
        ["ip", "-j", "-4", "route", "show", "default"],
        ["ip", "-j", "-6", "route", "show", "default"],
        ["ip", "-j", "-4", "route", "show", "proto", "static"],
        ["ip", "-j", "-6", "route", "show", "proto", "static"],
        ["ip", "-j", "-4", "route", "show", "proto", "boot"],
        ["ip", "-j", "-6", "route", "show", "proto", "boot"],
        ["ip", "-j", "route", "get", "fibmatch", "{ip}"],
        ["ip", "-j", "route", "get", "fibmatch", "{ip}", "vrf", "{word}"],
        # Never `wg show all dump` or `wg showconf`: those print private keys.
        ["wg", "show", "all", "endpoints"],
        ["wg", "show", "all", "listen-port"],
    ]
)
MAX_SILENT = 3
NO_HOME = "/nonexistent"
_IN_NETNS = ("ip", "wg")   # tools that may be run inside another process's network namespace


def _arg_ok(want, got):
    if "{" not in want:
        return want == got
    if want in PLACEHOLDERS:
        return PLACEHOLDERS[want](got)
    # A vtysh command is one argument: compare it word by word. Splitting on a single space
    # means a newline or a second command can never match.
    w, g = want.split(" "), got.split(" ")
    return len(w) == len(g) and all(_arg_ok(a, b) for a, b in zip(w, g))


def allowed(argv):
    return any(len(argv) == len(entry) and all(_arg_ok(w, g) for w, g in zip(entry, argv))
               for entry in ALLOWED)


class Host:
    """Read-only access to the machine. `root` and `tools` exist so tests can fake one."""

    def __init__(self, root="/", tools=None, timeout=60):
        self.root = root
        self.tools = tools or {}
        self.timeout = timeout
        self.commands = []        # what was run, for the output
        self.silent = {}          # program -> how often it did not answer in time
        self.euid = os.geteuid()

    # ---- commands
    def run(self, argv, netns_pid=None):
        """Returns (code, stdout, stderr). Code 127 means the program is not installed."""
        argv = [str(a) for a in argv]
        if not allowed(argv):
            raise Refused("not on the read-only list: %r" % (argv,))
        real = [self.tools.get(argv[0], argv[0])] + argv[1:]
        if netns_pid is not None:
            if argv[0] not in _IN_NETNS:
                raise Refused("%s may not be run in another network namespace" % argv[0])
            real = ["nsenter", "--net=/proc/%d/ns/net" % int(netns_pid), "--"] + real
        shown = " ".join(argv)
        if shown not in self.commands:
            self.commands.append(shown)
        if self.silent.get(argv[0], 0) >= MAX_SILENT:      # a hung daemon must not cost a minute per question
            return 124, "", "%s: not asked, it did not answer %d times" % (argv[0], MAX_SILENT)
        env = self._env()
        try:
            p = subprocess.run(real, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=self.timeout, env=env)
        except FileNotFoundError:
            return 127, "", "%s: not found" % argv[0]
        except PermissionError:
            return 126, "", "%s: Permission denied" % argv[0]
        except subprocess.TimeoutExpired:
            self.silent[argv[0]] = self.silent.get(argv[0], 0) + 1
            return 124, "", "%s: no answer in %ss" % (argv[0], self.timeout)
        return (p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace"))

    @staticmethod
    def _env():
        """vtysh adds every command, also with -c, to ~/.history_frr, and to a log file when VTYSH_LOG is
        set. With a home directory that does not exist it writes nothing."""
        env = {k: v for k, v in os.environ.items() if not k.startswith("VTYSH_")}
        env.update(LC_ALL="C", VTYSH_PAGER="cat", HOME=NO_HOME)
        # No empty entry: that would mean the current directory.
        path = [p for p in env.get("PATH", "").split(":") if p.startswith("/")]
        env["PATH"] = ":".join(path + ["/usr/sbin", "/sbin", "/usr/local/sbin", "/usr/bin", "/bin"])
        return env

    # ---- files
    def _real(self, path):
        return path if self.root == "/" else os.path.join(self.root, path.lstrip("/"))

    def _shown(self, path):
        return path if self.root == "/" else "/" + os.path.relpath(path, self.root)

    def read(self, path):
        """File text. Raises OSError."""
        with open(self._real(path), "rb") as f:
            return f.read().decode("utf-8", "replace")

    def exists(self, path):
        return os.path.exists(self._real(path))

    def is_file(self, path):
        return os.path.isfile(self._real(path))

    def listdir(self, path):
        return sorted(os.listdir(self._real(path)))

    def readlink(self, path):
        return os.readlink(self._real(path))

    def glob(self, pattern):
        return sorted(self._shown(p) for p in glob.glob(self._real(pattern)))
