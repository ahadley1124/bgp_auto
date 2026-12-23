"""Site settings (TOML) and credentials (files only)."""
import os
import re
import stat
import tomllib

from . import ROOT, Stop
from .proxmox_vm.httpjson import check_url

CONFIG_DIR = "/etc/bgp-autopilot"
DATA_DIR = "/var/lib/bgp-autopilot"
OBSERVE, WRITE = "observe", "write"

DEFAULTS = {
    "netbox": {"url": None, "ca_file": "", "token": "netbox-timer"},
    "site": {"keep": [], "live_sites": [], "node": None, "cluster": ""},
    "sessions": {"mode": OBSERVE, "max_per_run": 2, "settle_minutes": 5, "policy_file": "group_vars/all.yml", "irr_file": "",
                 "irr_max_age_days": 7, "local": False, "ansible_vars": {}},
    "vms": {"mode": OBSERVE, "max_per_run": 1, "settle_minutes": 5, "ready_status": "staged", "vmid_base": 20000,
            "template": "debian-13", "bridge": "", "user": "admin", "ssh_keys": [], "nameservers": [], "searchdomain": "",
            "gateways": {}},
    "proxmox": {"url": "", "ca_file": "", "token": "proxmox", "node": "", "pool": "", "storage": "", "allowed_bridges": [],
                "allowed_vlans": [], "memory_reserve_mb": 4096, "disk_reserve_gb": 50, "max_cores": 8, "max_memory_mb": 16384,
                "max_disk_gb": 200, "confirm": "agent"},
    "limits": {"max_shrink_percent": 20, "max_attempts": 5},
    "alerts": {"webhook": "", "mail_to": "", "mail_from": "", "repeat_hours": 24},
}


# Switches that take a safety check out of the deploy. A person may use them by hand; the timer never does.
BY_HAND_ONLY = ("frr_allow_untested_version", "allow_unmanaged_removal", "frr_allow_peer_group_conversion", "frr_allow_restart", "bgp_limit",
                "device_name", "bgp_policy")


class Config(object):
    def __init__(self, data, name, path):
        self.name, self.file = name, path
        unknown = [s for s in data if s not in DEFAULTS and s not in ("data_dir", "credentials_dir")]
        for section, defaults in DEFAULTS.items():
            given = data.get(section) or {}
            if not isinstance(given, dict):
                raise Stop("%s: [%s] must be a section" % (path, section))
            unknown += ["%s.%s" % (section, k) for k in given if k not in defaults]
            for k, v in given.items():
                want = defaults.get(k)
                if k in defaults and want is not None and (type(v) is not type(want)):
                    raise Stop("%s: %s.%s must be like %r" % (path, section, k, want))
            setattr(self, section, dict(defaults, **given))
        if unknown:
            raise Stop("%s: unknown settings: %s" % (path, ", ".join(sorted(unknown))))
        used = ["netbox", "site", "sessions", "limits", "alerts"] + (["vms", "proxmox"] if self.site["cluster"] else [])
        for section in used:
            for k, v in getattr(self, section).items():
                if "CHANGE-ME" in repr(v):
                    raise Stop("%s: fill in %s.%s first" % (path, section, k))
        for section in ("sessions", "vms"):
            if getattr(self, section)["mode"] not in (OBSERVE, WRITE):
                raise Stop("%s: %s.mode must be %s or %s" % (path, section, OBSERVE, WRITE))
        no = sorted(set(BY_HAND_ONLY) & set(self.sessions["ansible_vars"]))
        if no or any(k.startswith("netbox_model_") for k in self.sessions["ansible_vars"]):
            raise Stop("%s: not allowed in sessions.ansible_vars: %s" % (path, ", ".join(no) or "netbox_model_*"))
        self.data_dir = os.path.abspath(data.get("data_dir") or os.path.join(DATA_DIR, name))
        self.credentials_dir = data.get("credentials_dir") or os.path.join(CONFIG_DIR, "credentials")
        if os.path.commonpath([os.path.realpath(self.data_dir), os.path.realpath(ROOT)]) == os.path.realpath(ROOT):
            raise Stop("data_dir %s is inside the repository, which is public. Choose a place outside it" % self.data_dir)
        try:
            check_url(self.netbox["url"])
            if self.proxmox["url"] and self.site["cluster"]:
                check_url(self.proxmox["url"])
        except ValueError as e:
            raise Stop("%s: %s" % (path, e))
        for section, key in (("netbox", "token"), ("proxmox", "token")):
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", getattr(self, section)[key]):
                raise Stop("%s: %s.%s is the NAME of a credential file, never the token itself" % (path, section, key))

    def path(self, *parts):
        """A private path below data_dir."""
        os.makedirs(self.data_dir, mode=0o700, exist_ok=True)
        full = os.path.join(self.data_dir, *parts)
        os.makedirs(os.path.dirname(full), mode=0o700, exist_ok=True)
        return full

    def credential(self, name):
        return read_credential(name, self.credentials_dir)


def load(name_or_path):
    path = name_or_path if "/" in name_or_path or name_or_path.endswith(".toml") else os.path.join(CONFIG_DIR, name_or_path + ".toml")
    name = os.path.basename(path).rsplit(".", 1)[0]
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,30}", name):
        raise Stop("bad site name %r" % name)
    try:
        with open(path, "rb") as f:
            return Config(tomllib.load(f), name, path)
    except FileNotFoundError:
        raise Stop("no settings at %s (copy autopilot/sites/columbus.toml there and fill it in)" % path)
    except tomllib.TOMLDecodeError as e:
        raise Stop("%s: %s" % (path, e))


def read_credential(name, directory):
    """Reads a secret from systemd's credential directory, or from a file only its owner can read."""
    systemd = os.environ.get("CREDENTIALS_DIRECTORY")
    from_systemd = bool(systemd) and os.path.exists(os.path.join(systemd, name))
    path = os.path.join(systemd if from_systemd else directory, name) if "/" not in name else name
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        raise Stop("no credential file %s" % path)
    except OSError as e:
        raise Stop("credential file %s: %s" % (path, e.strerror))
    with os.fdopen(fd) as f:
        st = os.fstat(f.fileno())
        # systemd hands credentials out as 0440 for a service user; everywhere else only the owner may look.
        if not stat.S_ISREG(st.st_mode) or st.st_mode & (0o007 if from_systemd else 0o077):
            raise Stop("credential file %s can be read by others. Run: chmod 600 %s" % (path, path))
        if st.st_uid not in (0, os.geteuid()):
            raise Stop("credential file %s belongs to another user" % path)
        value = f.read(10000).strip()
    if not value or re.search(r"\s", value):
        raise Stop("credential file %s must hold one value on one line" % path)
    return value
