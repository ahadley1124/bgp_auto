"""Read a hand-written BIRD 2/3 configuration: includes, templates, constants, filters.

This is not a full BIRD grammar. It understands the statements discovery reports on, keeps
the text of everything else it recognises, and puts whatever it does not recognise in
`unparsed` with its file and line.
"""
import os
import re

from discovery.redact import MASK, checksum

_WORD = re.compile(r"[A-Za-z0-9_.:]+(?:%[A-Za-z0-9_.-]+)?(?:/\d+[+-]?(?![A-Za-z0-9_]))?")
_IN_COMMENT = re.compile(r"((?:password|secret|key|passphrase)\s+)\S[^;\n]*")
_SECRET_WORDS = ("password", "secret", "key", "passphrase")
MAX_DEPTH = 8       # same limit as BIRD

TOP_LEVEL = ("router", "log", "debug", "mrtdump", "timeformat", "watchdog", "graceful", "hostname", "cli",
             "threads", "thread", "listen", "eval", "attribute", "vrf", "mpls", "roa", "aspa", "table",
             "ipv4", "ipv6", "vpn4", "vpn6", "roa4", "roa6", "flow4", "flow6", "eth", "evpn", "neighbor", "sadr")
PROTOCOLS = ("bgp", "ospf", "static", "kernel", "device", "direct", "bfd", "rpki", "pipe", "radv", "babel",
             "rip", "perf", "mrt", "l3vpn", "bmp", "aggregator", "evpn", "bridge")
CHANNELS = ("ipv4", "ipv6", "vpn4", "vpn6", "flow4", "flow6", "eth", "evpn", "mpls", "roa4", "roa6")
# Recognised BGP options we show as text but do not interpret.
BGP_OTHER = ("hold", "keepalive", "connect", "error", "startup", "enforce", "allow", "graceful", "long", "route",
             "strict", "check", "capabilities", "advertise", "med", "missing", "path", "prefer", "deterministic",
             "igp", "setkey", "ttl", "interpret", "require", "debug", "confederation", "default", "gateway",
             "min", "send", "tx", "rx", "vrf", "free", "enable", "secondary", "add", "disable", "mrtdump",
             "restart", "netlink", "onlink", "dynamic", "local", "extended", "router")


class Token:
    __slots__ = ("kind", "text", "file", "line", "bol")

    def __init__(self, kind, text, file, line, bol):
        self.kind, self.text, self.file, self.line, self.bol = kind, text, file, line, bol

    def __repr__(self):
        return "%s:%s" % (self.kind, self.text)


class Stmt:
    """One statement: the tokens before the block, and the block when there is one."""

    def __init__(self, head, block=None, opaque=None, end=None):
        self.head, self.block, self.opaque = head, block, opaque
        self.file, self.line = head[0].file, head[0].line
        self.end = end or head[-1].line

    def words(self):
        return [t.text for t in self.head]

    def text(self, limit=400):
        out = to_text(self.head)
        if self.opaque is not None:
            out += " { " + to_text(self.opaque) + " }"
        if self.block is not None:
            out += " { " + " ".join(s.text(limit) + ";" for s in self.block) + " }"
        return out if len(out) <= limit else out[:limit] + " ..."


def to_text(tokens):
    out = ""
    for t in tokens:
        text = '"%s"' % t.text if t.kind == "string" else ("'%s'" % t.text if t.kind == "sym" else t.text)
        tight = text in (",", ";", ")", "]") or out.endswith(("(", "[")) or not out
        out += text if tight else " " + text
    return out


class BirdConfig:
    def __init__(self, host, secrets):
        self.host, self.secrets = host, secrets
        self.files, self.unparsed, self.warnings = [], [], []
        self.defines, self.protocols, self.filters = {}, [], {}
        self.router_id = None
        self._tokens = []
        self._secret_names = set()

    # ---- entry point
    def load(self, path):
        self._lex_file(path, 1, [])
        self._drop_secrets()
        self._checksums()
        try:
            self.statements = self._parse(self._tokens, 0, False)[0]
        except RecursionError:
            self.statements = []
            self._miss(path, 1, "configuration", "nested too deeply to read")
        for s in self.statements:
            self._top(s)
        self._auto_names()
        return self

    def _auto_names(self):
        """BIRD calls protocols without a name bgp1, bgp2, static1, ..."""
        taken, count = {p["name"] for p in self.protocols}, {}
        for p in self.protocols:
            if p["name"] is None and not p["template"]:
                while True:
                    count[p["type"]] = count.get(p["type"], 0) + 1
                    p["name"] = "%s%d" % (p["type"], count[p["type"]])
                    if p["name"] not in taken:
                        break

    def _miss(self, file, line, where, text):
        self.unparsed.append({"file": file, "line": line, "in": where, "text": text})

    # ---- lexer
    def _lex_file(self, path, depth, stack):
        if depth > MAX_DEPTH or path in stack:
            return self._miss(path, 0, "include", "included too deeply or in a loop")
        try:
            text = self.host.read(path)
        except OSError as e:
            return self._miss(path, 0, "file", "could not be read: %s" % (e.strerror or e))
        if path not in [f["path"] for f in self.files]:
            self.files.append({"path": path, "lines": text.count("\n") + (not text.endswith("\n")), "_raw": text})
        i, line, bol, n = 0, 1, True, len(text)
        toks = self._tokens
        while i < n:
            c = text[i]
            if c == "\n":
                line, bol, i = line + 1, True, i + 1
            elif c.isspace():
                i += 1
            elif c == "#":
                while i < n and text[i] != "\n":
                    i += 1
            elif text.startswith("/*", i):
                end = text.find("*/", i + 2)
                if end < 0:
                    self._miss(path, line, "file", "comment is never closed")
                    return
                line += text.count("\n", i, end)
                i = end + 2
            elif c in "\"'":
                end = text.find(c, i + 1)
                if end < 0:
                    self._miss(path, line, "file", "quote is never closed")
                    return
                body = text[i + 1:end]
                prev = toks[-1] if toks else None
                if c == "'" and prev and prev.text == "%" and len(toks) > 1:   # fe80::1%'eth-0'
                    toks.pop()
                    toks[-1].text += "%" + body
                else:
                    toks.append(Token("string" if c == '"' else "sym", body, path, line, bol))
                line += body.count("\n")
                bol, i = False, end + 1
            else:
                m = _WORD.match(text, i)
                if m:
                    word = m.group(0)
                    i = m.end()
                    if word == "include" and bol:
                        done, i, line = self._include(text, i, line, path, depth, stack)
                        if done:
                            bol = False
                            continue
                    toks.append(Token("word", word, path, line, bol))
                else:
                    toks.append(Token("punct", c, path, line, bol))
                    i += 1
                bol = False

    def _include(self, text, i, line, path, depth, stack):
        m = re.compile(r'\s*"([^"]*)"\s*;').match(text, i)
        if not m:
            return False, i, line
        target = m.group(1)
        if not target.startswith("/"):
            target = os.path.join(os.path.dirname(path), target)
        wild = any(ch in target for ch in "*?[")
        names = self.host.glob(target) if wild else [target]
        for name in names:
            self._lex_file(os.path.normpath(name), depth + 1, stack + [path])
        return True, m.end(), line + m.group(0).count("\n")

    # ---- secrets
    def _drop_secrets(self):
        """Forget every password before anything else looks at the tokens."""
        toks = self._tokens
        for i, t in enumerate(toks[:-1]):
            if t.kind != "word" or t.text not in _SECRET_WORDS:
                continue
            nxt = toks[i + 1]
            if nxt.kind == "string":
                self.secrets.add(nxt.text)
                nxt.text = MASK
            elif nxt.kind in ("word", "sym"):      # password MY_CONSTANT; or a hex byte string
                if re.match(r"^(hex:)?[0-9A-Fa-f:]{8,}$", nxt.text):
                    self.secrets.add(nxt.text)
                    nxt.text = MASK
                else:
                    self._secret_names.add(nxt.text)
        done = set()
        while self._secret_names - done:           # a constant can point at another constant
            done |= self._secret_names
            for i, t in enumerate(toks[:-3]):
                if t.kind != "word" or t.text != "define" or toks[i + 1].text not in self._secret_names:
                    continue
                for u in toks[i + 3:]:
                    if u.text == ";" and u.kind == "punct":
                        break
                    if u.kind == "string":
                        self.secrets.add(u.text)
                        u.text = MASK
                    elif u.kind in ("word", "sym"):
                        self._secret_names.add(u.text)

    def _checksums(self):
        for f in self.files:
            raw = f.pop("_raw")
            for s in sorted(self.secrets.seen, key=len, reverse=True):
                raw = raw.replace(s, MASK)
            raw = _IN_COMMENT.sub(r"\1" + MASK, raw)      # commented-out passwords too
            f["checksum"] = checksum(raw)

    # ---- statements
    def _balanced(self, toks, i):
        """toks[i] is '{'. Returns (tokens inside, index after the matching '}')."""
        depth, start = 0, i + 1
        while i < len(toks):
            if toks[i].kind == "punct" and toks[i].text == "{":
                depth += 1
            elif toks[i].kind == "punct" and toks[i].text == "}":
                depth -= 1
                if depth == 0:
                    return toks[start:i], i + 1
            i += 1
        return None, len(toks)

    def _parse(self, toks, i, inner):
        out, head, brackets = [], [], 0
        while i < len(toks):
            t = toks[i]
            p = t.text if t.kind == "punct" else None
            if p == "}" and not brackets:
                if head:
                    self._miss(head[0].file, head[0].line, "statement", "no ';' at the end: " + to_text(head)[:120])
                if inner:
                    return out, i
                self._miss(t.file, t.line, "file", "unexpected '}'")
                head, i = [], i + 1
            elif p == ";" and not brackets:
                if head:
                    out.append(Stmt(head))
                head, i = [], i + 1
            elif p == "{":
                prev = head[-1] if head else None
                inline = brackets or (prev is not None and "/" in prev.text and prev.kind == "word")
                body, after = self._balanced(toks, i)
                if body is None:
                    self._miss(t.file, t.line, "file", "'{' is never closed")
                    return out, len(toks)
                if inline:
                    head += toks[i:after]
                    i = after
                    continue
                if not head:
                    self._miss(t.file, t.line, "file", "block without a name")
                    i = after
                    continue
                words = [h.text for h in head if h.kind == "word"]
                end = toks[after - 1].line
                # The inside of these is code or a plain list, not statements.
                code = words and (words[0] in ("filter", "function", "define", "eval", "debug", "log", "mrtdump") or words[-1] == "filter"
                                  or "where" in words)
                if code:
                    out.append(Stmt(head, opaque=body, end=end))
                else:
                    out.append(Stmt(head, block=self._parse(body, 0, False)[0], end=end))
                head, i = [], after
                if i < len(toks) and toks[i].kind == "punct" and toks[i].text == ";":
                    i += 1
            else:
                if p in ("[", "("):
                    brackets += 1
                elif p in ("]", ")"):
                    brackets = max(0, brackets - 1)
                head.append(t)
                i += 1
        if head:
            self._miss(head[0].file, head[0].line, "statement", "no ';' at the end: " + to_text(head)[:120])
        return out, i

    def _top(self, s):
        w = s.words()
        kind = w[0]
        where = {"file": s.file, "line": s.line}
        if s.head[0].kind != "word":
            return self._miss(s.file, s.line, "top level", s.text(160))
        if kind == "define" and len(w) > 3 and w[2] == "=":
            self.defines[w[1]] = s.head[3:]
        elif kind in ("protocol", "template") and len(w) > 1 and w[1] in PROTOCOLS and s.block is not None:
            self._protocol(s, kind == "template")
        elif kind in ("filter", "function") and len(w) > 1 and s.opaque is not None:
            self.filters[w[1]] = dict(where, kind=kind, name=w[1], end_line=s.end)
        elif kind == "router" and w[1:2] == ["id"]:
            v = self.evaluate(s.head[2:])
            if v is not None:
                self.router_id = dict(where, value=str(v))
        elif kind not in TOP_LEVEL:
            self._miss(s.file, s.line, "top level", s.text(160))

    def _protocol(self, s, template):
        rest = s.head[2:]
        p = {"type": s.head[1].text, "version": None, "name": None, "parent": None, "template": template,
             "file": s.file, "line": s.line, "end_line": s.end, "block": s.block}
        if rest and rest[0].text in ("v2", "v3", "ng") and p["type"] in ("ospf", "rip"):
            p["version"] = rest.pop(0).text
        if rest and rest[0].text != "from":
            p["name"] = rest.pop(0).text
        if len(rest) == 2 and rest[0].text == "from":
            p["parent"] = rest[1].text
            rest = []
        if rest:
            self._miss(s.file, s.line, "protocol", "not understood: " + to_text(s.head)[:120])
        self.protocols.append(p)

    # ---- constants
    def evaluate(self, toks, depth=0):
        """Value of a constant expression: int, address/word as str, or None when unknown."""
        toks = list(toks)
        if not toks or depth > 20:
            return None
        if len(toks) == 1:
            t = toks[0]
            if t.kind == "string":
                return t.text
            if t.text in self.defines and t.kind in ("word", "sym"):
                return self.evaluate(self.defines[t.text], depth + 1)
            if re.match(r"^\d+$", t.text):
                return int(t.text)
            if re.match(r"^0x[0-9A-Fa-f]+$", t.text):
                return int(t.text, 16)
            return t.text if re.search(r"[.:]", t.text) else None
        if toks[0].text == "(" and toks[-1].text == ")":
            inner = self.evaluate(toks[1:-1], depth + 1)
            if inner is not None:
                return inner
        level = 0
        for ops in ("+-", "*/"):
            for i in range(len(toks) - 1, 0, -1):
                x = toks[i].text if toks[i].kind == "punct" else ""
                level += (x == ")") - (x == "(")
                if not level and x and x in ops:
                    a, b = self.evaluate(toks[:i], depth + 1), self.evaluate(toks[i + 1:], depth + 1)
                    if not isinstance(a, int) or not isinstance(b, int) or (x == "/" and not b):
                        return None
                    return {"+": a + b, "-": a - b, "*": a * b}.get(x, a // b if b else None)
        return None

    # ---- BGP
    def chain(self, p):
        """The protocol and its templates, base first."""
        out, seen = [p], set()
        while out[0]["parent"] and out[0]["parent"] not in seen:
            seen.add(out[0]["parent"])
            up = next((q for q in self.protocols if q["name"] == out[0]["parent"]), None)
            if up is None:
                self._miss(p["file"], p["line"], "protocol", "template %s not found" % out[0]["parent"])
                break
            out.insert(0, up)
        return out

    def bgp(self, p):
        """Options of one BGP protocol with its templates applied: later ones win."""
        r = {"opts": {}, "channels": {}, "other": []}
        chain = self.chain(p)
        for q in chain:
            for s in q["block"]:
                self._bgp_option(s, r, q["name"] or "bgp")
        r["templates"] = [{"name": q["name"], "file": q["file"], "line": q["line"]} for q in chain[:-1]]
        return r

    def _set(self, r, key, value, s):
        r["opts"][key] = (value, "%s:%d" % (s.file, s.line))

    def _bool(self, words):
        """`x;` and `x yes;` are on, `x no;` is off."""
        return not (words and words[-1] in ("off", "no", "0"))

    def _bgp_option(self, s, r, name):
        w, h = s.words(), s.head
        k = w[0]
        if k in CHANNELS and h[0].kind == "word" and all(x in ("multicast", "mpls") for x in w[1:]):
            return self._channel(s, r, " ".join(w), name)
        if k == "local" and w[1:2] != ["role"]:
            return self._endpoint(s, r, "local")
        if k == "neighbor":
            return self._endpoint(s, r, "neighbor")
        if k == "local" and len(w) == 3:
            return self._set(r, "role", w[2], s)
        if k == "source" and w[1:2] == ["address"]:
            v = self.evaluate(h[2:])
            return self._set(r, "local_address", v, s) if v else self._other(r, s)
        if k == "interface" and len(w) == 2:
            return self._set(r, "interface", w[1], s)
        if k == "description" and len(w) == 2:
            return self._set(r, "description", w[1], s)
        if k == "multihop":
            v = self.evaluate(h[1:]) if len(h) > 1 else 64      # BIRD's default
            return self._set(r, "multihop", v, s) if v is not None else self._other(r, s)
        if k == "direct" and len(w) == 1:
            return self._set(r, "multihop", False, s)
        if k in ("password", "passwords", "keys"):
            return self._set(r, "auth", r["opts"].get("auth", ("md5",))[0] if k != "keys" else "ao", s)
        if k == "authentication" and len(w) == 2:
            return self._set(r, "auth", w[1] if w[1] != "none" else False, s)
        if k == "bfd":
            return self._set(r, "bfd", True if s.block is not None else self._bool(w[1:]), s)
        if k == "disabled":
            return self._set(r, "enabled", not self._bool(w[1:]), s)
        if k == "passive":
            return self._set(r, "passive", self._bool(w[1:]), s)
        if k == "rr" and w[1:2] == ["client"]:
            return self._set(r, "rr_client", self._bool(w[2:]), s)
        if k == "rs" and w[1:2] == ["client"]:
            return self._set(r, "rs_client", self._bool(w[2:]), s)
        if k == "vrf" and len(w) == 2:
            return self._set(r, "vrf", w[1], s)
        if k == "rr" or k in BGP_OTHER:
            return self._other(r, s)
        self._miss(s.file, s.line, "bgp " + name, s.text(160))

    def _other(self, r, s):
        r["other"].append({"text": s.text(200), "file": s.file, "line": s.line})

    def _endpoint(self, s, r, side):
        """local [ADDR] [port N] [as N];   neighbor [range] [ADDR] [port N] [as N|internal|external];"""
        h, i = s.head, 1
        parts = {"addr": [], "port": [], "as": []}
        cur = "addr"
        while i < len(h):
            t = h[i].text
            if h[i].kind == "word" and t in ("port", "as"):
                cur = t
            elif h[i].kind == "word" and t in ("internal", "external"):
                self._set(r, "peer_type", t, s)
            elif side == "neighbor" and t == "range" and h[i].kind == "word":
                self._set(r, "range", True, s)
            else:
                parts[cur].append(h[i])
            i += 1
        if parts["addr"]:
            v = self.evaluate(parts["addr"])
            if v is None:
                self._miss(s.file, s.line, side, "address not understood: " + to_text(h)[:120])
            else:
                addr, _, iface = str(v).partition("%")
                self._set(r, "local_address" if side == "local" else "peer_address", addr, s)
                if iface:
                    self._set(r, "interface", iface, s)
        if parts["as"]:
            v = self.evaluate(parts["as"])
            if isinstance(v, int):
                self._set(r, "local_as" if side == "local" else "peer_as", v, s)
            else:
                self._miss(s.file, s.line, side, "AS number not understood: " + to_text(h)[:120])
        if parts["port"]:
            self._set(r, side + "_port", self.evaluate(parts["port"]), s)

    def _policy(self, s):
        """import/export all|none|filter NAME|filter {..}|where EXPR"""
        w = s.words()[1:]
        src = {"file": s.file, "line": s.line}
        if w in (["all"], ["none"]):
            return {"kind": w[0]}
        if w[:1] == ["filter"] and len(w) >= 2:
            f = self.filters.get(w[1])
            out = {"kind": "filter", "name": w[1],
                   "defined_in": {"file": f["file"], "line": f["line"]} if f else None}
            if len(w) > 2:
                out["args"] = to_text(s.head[3:])[:200]
            return out
        if w == ["filter"] and s.opaque is not None:
            return dict(src, kind="inline", text="{ " + to_text(s.opaque)[:400] + " }")
        if w[:1] == ["where"]:
            extra = " { " + to_text(s.opaque) + " }" if s.opaque is not None else ""
            return dict(src, kind="where", text=(to_text(s.head[2:]) + extra)[:400])
        return None

    def _channel(self, s, r, fam, name):
        ch = r["channels"].setdefault(fam, {"other": []})
        for o in s.block or []:
            w = o.words()
            k = " ".join(w[:2])
            where = "%s:%d" % (o.file, o.line)
            if w[0] in ("import", "export") and w[1:2] and w[1] not in ("keep", "table", "limit", "in"):
                pol = self._policy(o)
                if pol:
                    ch[w[0]] = (pol, where)
                else:
                    self._miss(o.file, o.line, "bgp %s %s" % (name, fam), o.text(160))
            elif k in ("import limit", "receive limit", "export limit"):
                num = [t for t in o.head[2:] if t.text != "action"][:1]
                action = w[w.index("action") + 1] if "action" in w[:-1] else None
                if w[2:3] == ["off"]:
                    ch.pop(w[0] + "_limit", None)
                else:
                    ch[w[0] + "_limit"] = ({"limit": self.evaluate(num), "action": action}, where)
            elif w[0] == "table" and len(w) == 2:
                ch["table"] = (w[1], where)
            elif k == "next hop":
                ch["next_hop_self"] = (len(w) > 2 and w[2] == "self" and w[-1] not in ("off", "no"), where)
                if w[2:3] != ["self"]:
                    ch["other"].append({"text": o.text(200), "file": o.file, "line": o.line})
            elif w[0] in BGP_OTHER or w[0] in ("import", "export", "preference", "cost", "extended", "aigp", "mandatory",
                                               "bgp", "trie", "label", "optimize", "validate"):
                ch["other"].append({"text": o.text(200), "file": o.file, "line": o.line})
            else:
                self._miss(o.file, o.line, "bgp %s %s" % (name, fam), o.text(160))
