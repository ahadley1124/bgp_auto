"""NetBox REST client: https only, complete lists or an error, never a partial answer."""
import re
import urllib.parse

from . import Stop
from .proxmox_vm.httpjson import HttpError, check_url, https_context, request_json

AGENT = "bgp_auto-autopilot/1.0"      # Cloudflare in front of some NetBoxes blocks urllib's own name


class NetBoxError(Stop):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class NetBox(object):
    def __init__(self, url, token, ca_file=None, page=200, timeout=60):
        self.url = check_url(url)
        self.page, self.timeout = page, timeout
        # v2 tokens (NetBox 4.5 and later) start with nbt_ and use another keyword.
        self._headers = {"Authorization": ("Bearer " if token.startswith("nbt_") else "Token ") + token, "User-Agent": AGENT}
        self._ctx = https_context(ca_file)

    def request(self, method, path, body=None, params=None, etag=None):
        url = self.url + "/api/" + path.strip("/") + "/" if path.strip("/") else self.url + "/api/"
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        headers = dict(self._headers, **({"If-Match": etag} if etag else {}))
        try:
            return request_json(self._ctx, method, url, headers, body=body, timeout=self.timeout)
        except HttpError as e:
            hint = {401: " (is the token right?)", 403: " (the token may not do this)"}.get(e.status, "")
            raise NetBoxError("NetBox: %s%s %s" % (e, hint, re.sub(r"\s+", " ", e.body)[:500]), e.status) from None

    def get(self, path, **params):
        return self.request("GET", path, params=params)[0]

    def get_with_etag(self, path):
        obj, headers = self.request("GET", path)
        return obj, headers.get("ETag")

    def status(self):
        st = self.get("status")
        if not isinstance(st, dict) or not st.get("netbox-version"):
            raise NetBoxError("%s/api/status/ does not look like NetBox" % self.url)
        return st

    def all(self, path, **params):
        """Every row, in id order. Lists that change while being read are read again, then refused."""
        for _ in range(3):
            rows, total, stable = [], None, True
            while True:
                page = self.get(path, limit=self.page, offset=len(rows), ordering="id", **params)
                if not isinstance(page, dict) or not isinstance(page.get("results"), list) or not isinstance(page.get("count"), int):
                    raise NetBoxError("NetBox: /api/%s/ did not answer with a list" % path)
                if total is not None and page["count"] != total:
                    stable = False
                total = page["count"]
                rows += page["results"]
                if len(rows) >= total or not page["results"]:
                    break
            ids = [r.get("id") for r in rows]
            if stable and len(rows) == total and len(set(ids)) == len(ids):
                return rows
        raise NetBoxError("NetBox: /api/%s/ keeps changing while it is read (got %d of %s rows)" % (path, len(rows), total))


def version_tuple(text):
    m = re.match(r"(\d+)\.(\d+)", str(text))
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def value(x):
    """NetBox writes choices as {"value": .., "label": ..}."""
    return x.get("value") if isinstance(x, dict) else x


def connect(cfg, credential=None):
    return NetBox(cfg.netbox["url"], cfg.credential(credential or cfg.netbox["token"]), cfg.netbox["ca_file"] or None)
