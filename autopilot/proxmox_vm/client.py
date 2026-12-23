"""The few Proxmox VE API calls the builder needs."""
import re
import time
import urllib.parse

from .httpjson import HttpError, check_url, https_context, request_json

TOKEN = re.compile(r"^[^\s@!=]+@[^\s@!=]+![^\s@!=]+=[A-Za-z0-9-]+$")


class ProxmoxError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class Client(object):
    def __init__(self, url, token, ca_file=None, timeout=60):
        self.url = check_url(url) + "/api2/json"
        if not TOKEN.match(token or ""):
            raise ValueError("the Proxmox token must look like user@realm!name=uuid")
        self._auth = "PVEAPIToken=" + token
        self._ctx = https_context(ca_file)
        self.timeout = timeout

    def call(self, method, path, **params):
        path = "/".join(urllib.parse.quote(str(p), safe="") for p in path.split("/")) if isinstance(path, str) \
            else "/" + "/".join(urllib.parse.quote(str(p), safe="") for p in path)
        url = self.url + path
        params = {k: (int(v) if isinstance(v, bool) else v) for k, v in params.items() if v is not None}
        form = None
        if method == "GET":
            url += "?" + urllib.parse.urlencode(params) if params else ""
        else:
            form = params
        try:
            got, _ = request_json(self._ctx, method, url, {"Authorization": self._auth}, form=form, timeout=self.timeout)
        except HttpError as e:
            detail = re.sub(r"\s+", " ", e.body)[:400].strip()
            raise ProxmoxError("Proxmox: %s%s" % (e, " " + detail if detail else ""), e.status) from None
        return (got or {}).get("data")

    def get(self, *path, **params):
        return self.call("GET", path, **params)

    def post(self, *path, **params):
        return self.call("POST", path, **params)

    def put(self, *path, **params):
        return self.call("PUT", path, **params)

    def task(self, node, upid):
        """None while it runs, else its exit status ('OK' when fine)."""
        st = self.get("nodes", node, "tasks", upid, "status") or {}
        return None if st.get("status") == "running" else str(st.get("exitstatus") or "unknown")

    def wait(self, node, upid, seconds, every=2.0):
        end = time.monotonic() + seconds
        while True:
            got = self.task(node, upid)
            if got is not None or time.monotonic() >= end:
                return got
            time.sleep(every)
