"""HTTPS + JSON with the standard library. Certificates are always checked and redirects are never followed."""
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request


class HttpError(Exception):
    """status is None when there was no answer at all."""

    def __init__(self, message, status=None, body=""):
        super().__init__(message)
        self.status = status
        self.body = body


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # following it would send the token to another place


def https_context(ca_file=None):
    ctx = ssl.create_default_context(cafile=ca_file or None)
    if ca_file and hasattr(ssl, "VERIFY_X509_STRICT"):
        # Python 3.13 turned this on. Private CAs such as Proxmox's lack an extension it wants.
        # Chain, expiry and host name are still checked.
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return ctx


def check_url(url):
    u = urllib.parse.urlsplit(url or "")
    if u.scheme != "https" or not u.hostname:
        raise ValueError("%r must be an https:// address" % url)
    if u.username or u.password or u.query or u.fragment:
        raise ValueError("%r must be a plain address, without user, password or query" % url)
    return url.rstrip("/")


def request_json(ctx, method, url, headers, body=None, form=None, timeout=60, limit=256 * 1024 * 1024):
    """Returns (parsed JSON or None, response headers)."""
    data = None
    headers = dict(headers, Accept="application/json")
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect())
    where = "%s %s" % (method, urllib.parse.urlsplit(url).path)
    try:
        with opener.open(req, timeout=timeout) as r:
            raw = r.read(limit + 1)
            if len(raw) > limit:
                raise HttpError("%s: the answer is too large" % where)
            try:
                return (json.loads(raw) if raw.strip() else None), r.headers
            except ValueError:
                raise HttpError("%s: the answer is not JSON (is this the right address?)" % where)
    except urllib.error.HTTPError as e:
        text = e.read(4000).decode("utf-8", "replace")
        raise HttpError("%s: HTTP %s" % (where, e.code), e.code, text) from None
    except (urllib.error.URLError, OSError) as e:
        raise HttpError("%s: no connection: %s" % (where, getattr(e, "reason", e))) from None
