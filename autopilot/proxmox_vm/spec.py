"""What a VM should look like, and strict checks of every field: this data may come from anyone."""
import base64
import dataclasses
import hashlib
import ipaddress
import json
import re
import struct
import typing

NAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$", re.I)
USER = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
BRIDGE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,14}$")
MAC = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", re.I)
TAG = re.compile(r"^[a-z0-9_][a-z0-9_+.-]{0,62}$")
KEY_TYPES = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
             "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")


class SpecError(ValueError):
    def __init__(self, problems):
        self.problems = [problems] if isinstance(problems, str) else list(problems)
        super().__init__("; ".join(self.problems))


def _strings(blob):
    out, pos = [], 0
    while pos < len(blob):
        if pos + 4 > len(blob):
            raise ValueError("cut off")
        n = struct.unpack(">I", blob[pos:pos + 4])[0]
        if pos + 4 + n > len(blob):
            raise ValueError("cut off")
        out.append(blob[pos + 4:pos + 4 + n])
        pos += 4 + n
    return out


def parse_ssh_keys(text):
    """One public key per line -> list of clean `type base64 [comment]` lines. Anything else is an error.

    Options in front of a key (command=..., from=...) are refused: they are not keys, and cloud-init would pass them on.
    """
    if not isinstance(text, str):
        text = "\n".join(text or [])
    good, bad = [], []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 2)
        why = None
        if parts[0] not in KEY_TYPES:
            why = "does not start with a known key type"
        elif len(parts) < 2:
            why = "has no key"
        else:
            try:
                fields = _strings(base64.b64decode(parts[1], validate=True))
                if not fields or fields[0] != parts[0].encode():
                    why = "holds another key type than it says"
                elif parts[0] == "ssh-ed25519" and (len(fields) != 2 or len(fields[1]) != 32):
                    why = "is not a complete ed25519 key"
                elif parts[0] == "ssh-rsa" and (len(fields) != 3 or len(fields[2].lstrip(b"\0")) < 256):
                    why = "is a broken RSA key or one below 2048 bits"
                elif len(fields) < 2:
                    why = "is not complete"
            except ValueError:
                why = "is not a valid key"
        if not why and len(parts) == 3 and not re.match(r"^[A-Za-z0-9 @._:+/=-]{1,120}$", parts[2]):
            why = "has a comment with unusual characters"
        if why:
            bad.append("SSH key on line %d %s" % (n, why))
        else:
            clean = " ".join(" ".join(parts).split())
            if clean not in good:
                good.append(clean)
    if bad:
        raise SpecError(bad)
    return good


@dataclasses.dataclass(frozen=True)
class Nic:
    bridge: str
    addresses: typing.Tuple[str, ...] = ()       # "192.0.2.10/24"; at most one IPv4 and one IPv6
    gateways: typing.Tuple[str, ...] = ()        # at most one per family, inside the address's network
    vlan: typing.Optional[int] = None
    mac: typing.Optional[str] = None


@dataclasses.dataclass(frozen=True)
class VMSpec:
    key: str                                     # who asked; the same key never makes two VMs
    vmid: int
    name: str
    template: str                                # name or VMID of a cloud-init template
    cores: int
    memory_mb: int
    disk_gb: int
    nics: typing.Tuple[Nic, ...]
    ssh_keys: typing.Tuple[str, ...]             # required: there is no password login
    user: str = "admin"
    nameservers: typing.Tuple[str, ...] = ()
    searchdomain: typing.Optional[str] = None
    tags: typing.Tuple[str, ...] = ()
    onboot: bool = True

    def to_dict(self):
        return json.loads(json.dumps(dataclasses.asdict(self)))

    @classmethod
    def from_dict(cls, d):
        d = dict(d)
        d["nics"] = tuple(Nic(**{k: tuple(v) if isinstance(v, list) else v for k, v in n.items()}) for n in d["nics"])
        return cls(**{k: tuple(v) if isinstance(v, list) else v for k, v in d.items()})

    def digest(self):
        return hashlib.sha256(json.dumps(self.to_dict(), sort_keys=True).encode()).hexdigest()[:16]

    def ips(self):
        return [ipaddress.ip_interface(a).ip for n in self.nics for a in n.addresses]

    def problems(self):
        """Everything wrong with the request itself; empty when it is fine."""
        out = []

        def whole(name, value, lo, hi):
            if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
                out.append("%s must be a whole number from %d to %d, not %r" % (name, lo, hi, value))
        if not isinstance(self.key, str) or not re.match(r"^[A-Za-z0-9_.:-]{1,80}$", self.key):
            out.append("bad request key %r" % (self.key,))
        if not isinstance(self.name, str) or len(self.name) > 63 or not NAME.match(self.name) or self.name.endswith("\n"):
            out.append("name %r is not a host name (letters, digits, - and . only, up to 63)" % (self.name,))
        whole("vmid", self.vmid, 100, 999999999)
        whole("vCPUs", self.cores, 1, 512)
        whole("memory (MB)", self.memory_mb, 256, 16 * 1024 * 1024)
        whole("disk (GB)", self.disk_gb, 1, 1024 * 1024)
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}", str(self.template or "")):
            out.append("bad template %r" % (self.template,))
        if not USER.fullmatch(self.user or ""):
            out.append("bad login name %r" % (self.user,))
        if self.user == "root":
            out.append("the login name must not be root")
        for t in self.tags:
            if not TAG.fullmatch(t):
                out.append("bad tag %r" % (t,))
        if self.searchdomain and not NAME.fullmatch(self.searchdomain):
            out.append("bad search domain %r" % (self.searchdomain,))
        for a in self.nameservers:
            try:
                ipaddress.ip_address(a)
            except ValueError:
                out.append("bad name server %r" % (a,))
        try:
            if not parse_ssh_keys(self.ssh_keys):
                out.append("no SSH public key: the VM would have no way in, because password login is off")
        except SpecError as e:
            out += e.problems
        if not self.nics:
            out.append("no network interface")
        if len(self.nics) > 8:
            out.append("more than 8 network interfaces")
        seen, gw_seen = set(), set()
        for i, n in enumerate(self.nics):
            out += self._nic_problems("interface %d" % (i + 1), n, seen, gw_seen)
        if not seen:
            out.append("no IP address")
        return out

    @staticmethod
    def _nic_problems(label, n, seen, gw_seen):
        out = []
        if not BRIDGE.fullmatch(n.bridge or ""):
            out.append("%s: bad bridge %r" % (label, n.bridge))
        if n.vlan is not None and (isinstance(n.vlan, bool) or not isinstance(n.vlan, int) or not 1 <= n.vlan <= 4094):
            out.append("%s: bad VLAN %r" % (label, n.vlan))
        if n.mac is not None and (not MAC.fullmatch(n.mac) or int(n.mac[:2], 16) & 1):
            out.append("%s: bad MAC address %r" % (label, n.mac))
        nets = {}
        for a in n.addresses:
            try:
                ip = ipaddress.ip_interface(a)
            except ValueError:
                out.append("%s: bad address %r" % (label, a))
                continue
            net, short = ip.network, ip.version == 4 and ip.network.prefixlen >= 31 or ip.version == 6 and ip.network.prefixlen >= 127
            if "/" not in str(a):
                out.append("%s: %s has no prefix length" % (label, a))
            if ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local:
                out.append("%s: %s cannot be a VM's address" % (label, a))
            if not short and ip.ip in (net.network_address, net.broadcast_address if ip.version == 4 else net.network_address):
                out.append("%s: %s is the network or broadcast address" % (label, a))
            if ip.version in nets:
                out.append("%s: more than one IPv%d address; cloud-init on Proxmox takes one per interface" % (label, ip.version))
            if ip.ip in seen:
                out.append("%s: %s is given twice" % (label, ip.ip))
            seen.add(ip.ip)
            nets[ip.version] = ip
        fams = set()
        for g in n.gateways:
            try:
                gw = ipaddress.ip_address(g)
            except ValueError:
                out.append("%s: bad gateway %r" % (label, g))
                continue
            ip = nets.get(gw.version)
            if ip is None or (gw not in ip.network and not (gw.version == 6 and gw.is_link_local)):
                out.append("%s: gateway %s is not in the network of its address" % (label, g))
            elif gw == ip.ip:
                out.append("%s: gateway %s is the VM's own address" % (label, g))
            if gw.version in fams or gw.version in gw_seen:
                out.append("%s: more than one IPv%d gateway" % (label, gw.version))
            fams.add(gw.version)
        gw_seen |= fams
        return out


@dataclasses.dataclass
class Result:
    status: str                                  # done | pending | refused | failed | checked
    vmid: typing.Optional[int]
    message: str
    step: str = ""
    problems: typing.List[str] = dataclasses.field(default_factory=list)
    spec_changed: bool = False                   # the request was edited after building had begun; the first version counts

    @property
    def ok(self):
        return self.status in ("done", "pending", "checked")
