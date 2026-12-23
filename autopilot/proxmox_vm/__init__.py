"""Create one Proxmox VM from a cloud-init template: a VMSpec in, a Result out.

Self-contained on purpose: standard library only, and nothing here knows where the request came from
or what the VM is for. Copy or import this directory to use it elsewhere.

    client = Client("https://pve.example.net:8006", token, ca_file="/etc/ssl/pve-ca.pem")
    settings = Settings(node="pve1", pool="built", storage="local-zfs", allowed_bridges=("vmbr0",))
    builder = Builder(client, settings, FileJournal("/var/lib/example/vms"))
    result = builder.build(VMSpec(key="request-17", vmid=20017, name="web1", ...))

* `key` identifies the request. Calling build() again with the same key continues, never duplicates.
* Result.status: done | pending (call again later) | refused (nothing was made) | failed (look at it) | checked (dry run).
* It never deletes, stops or shrinks a VM, and only configures a VM that carries its own marker and has not been
  started yet.
"""
from .builder import Builder, Settings
from .client import Client, ProxmoxError
from .httpjson import HttpError, https_context, request_json
from .journal import FileJournal
from .spec import Nic, Result, SpecError, VMSpec, parse_ssh_keys

__all__ = ["Builder", "Client", "FileJournal", "HttpError", "Nic", "ProxmoxError", "Result", "Settings", "SpecError",
           "VMSpec", "https_context", "parse_ssh_keys", "request_json"]
