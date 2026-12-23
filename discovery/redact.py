"""Keep secrets out of the output.

First line of defence: the config parsers throw a secret away the moment they read it and keep
only the fact that one is set. Second line: every secret they saw is remembered in memory and
scrubbed from the finished document, in case someone also typed it into a description, as it is
or in base64, hex or URL form. Third line: text a person typed freely (descriptions, comments,
config nobody could parse) also loses whatever follows a word like "password" or "token" and
whatever looks like a key. That last one is a guess: it cannot know every secret, so whoever sends
a report is told to read it first.
"""
import base64
import hashlib
import re

MASK = "<redacted>"

# FRR secrets are not quoted, so everything after the keyword goes.
_FRR = [re.compile(p, re.I) for p in (
    r"^(\s*(?:no\s+)?(?:enable\s+)?(?:password|secret)\s+)(.+)$",
    r"^(\s*(?:no\s+)?neighbor\s+\S+\s+password\s+)(.+)$",
    r"^(.*\bmessage-digest-key\s+\d+\s+md5\s+)(.+)$",
    r"^(.*\bauthentication-key\s+)(.+)$",
    r"^(.*\bkey-string\s+)(.+)$",
    r"^(.*\b(?:isis\s+password|area-password|domain-password)\s+)(.+)$",
    r"^(.*\bhash-algo\s+\S+\s+key\s+)(.+)$",
    r"^(.*\bauthentication\s+string\s+)(.+)$",
    r"^(.*\bnhrp\s+authentication\s+)(.+)$",
    r"^(\s*snmp-server\s+community\s+)(.+)$",
    r"^(.*\btcp-md5-auth\s+)(.+)$",
    # Anything else that says password/secret/passphrase, wherever it is.
    r"^(?!\s*(?:no\s+)?neighbor\s+\S+\s+description\b)(.*\b(?:password|secret|passphrase)\s+)(.+)$",
)]

# A word that announces a secret, and everything after it.
_ANNOUNCED = re.compile(
    r"(?<![A-Za-z0-9])((?:pass(?:w\w*|phrases?|codes?|key)?|pwd|pw|psk|pin|secrets?|credentials?|creds?|tokens?|bearer|md5|"
    r"snmp[ _-]?community|(?:api|pre-?shared|private|priv|shared|auth\w*|wg|wireguard|vpn|tcp|ssh|access|digest|secret)[ _-]?key)"
    r"(?![A-Za-z0-9])[\"']?\s*(?:[:=]|is\b|\s)\s*|"
    r"(?<![A-Za-z0-9])keys?[\"']?\s*(?:[:=]|is\b|\s)\s*(?=\S*\d)(?=\S{6}))(?!\s|(?:is\s+|[:=]\s*)?[\"']?<redacted>)(.+)", re.I)
# Things that are a key whatever stands around them.
_LOOKS_LIKE_KEY = re.compile(
    r"(?<=://)[^\s/@]+:[^\s/@]+(?=@)|"                                                         # http://user:pass@host
    r"\b(?:gh[a-z]_|github_pat_|glpat-|xox[a-z]-|sk-|AKIA|tskey-|eyJ)[A-Za-z0-9_.-]{8,}|"      # well-known tokens
    r"\$(?:\d\w?|2[aby]|y)\$\S+|"                                                              # crypt hashes
    r"\b[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\b|"                                # Proxmox API tokens
    r"(?<![0-9A-Za-z:])(?=[0-9A-Fa-f]*[0-9])(?=[0-9A-Fa-f]*[A-Fa-f])[0-9A-Fa-f]{24,}(?![0-9A-Za-z:])|"
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{8,}={1,2}(?![A-Za-z0-9=])|"                              # padded base64, WireGuard
    r"(?<![A-Za-z0-9+/])(?=[A-Za-z0-9+]*[a-z])(?=[A-Za-z0-9+]*[A-Z])(?=[A-Za-z0-9+]*[0-9])[A-Za-z0-9+]{20,}(?![A-Za-z0-9+/])")
# Text people type: all of it for these keys, in config lines only what follows such a word.
_TYPED_KEYS = ("description", "last_error")
_LINE_KEYS = ("text", "options", "other_options", "destination")
_TYPED_IN_LINE = re.compile(r"^(.*?\b(?:description|remark|banner motd line|label)\s+)(.+)$", re.S)


def typed_text(text):
    """Free text without anything that looks like a secret."""
    text = _LOOKS_LIKE_KEY.sub(MASK, text)
    m = _ANNOUNCED.search(text)
    return text[:m.start(2)] + MASK if m else text


def config_line(text):
    m = _TYPED_IN_LINE.match(text)
    if m:
        return _LOOKS_LIKE_KEY.sub(MASK, m.group(1)) + typed_text(m.group(2))
    return _LOOKS_LIKE_KEY.sub(MASK, text)


def _other_forms(secret):
    raw = secret.encode("utf-8")
    url = "".join(chr(c) if re.match(r"[\w.~-]", chr(c), re.A) else "%%%02X" % c for c in raw)
    b64 = base64.b64encode(raw).decode()
    return {b64, b64.rstrip("="), base64.urlsafe_b64encode(raw).decode().rstrip("="), raw.hex(),
            url, url.lower(), secret.strip("\"'")}


class Secrets:
    def __init__(self):
        self.seen = set()

    def add(self, value):
        value = (value or "").strip()
        if value and value != MASK:
            self.seen.add(value)

    def frr_line(self, line):
        for rx in _FRR:
            m = rx.match(line)
            if m:
                self.add(m.group(2))
                for word in m.group(2).split():   # "8 <hash>", "md5 <key>"
                    if len(word) > 3:
                        self.add(word)
                return m.group(1) + MASK
        return line

    def scrub(self, doc):
        """The whole document again, with every known secret masked wherever it turns up, and typed
        text also without what looks like one."""
        known = set(self.seen)
        for s in self.seen:
            if len(s) >= 5:
                known |= {f for f in _other_forms(s) if len(f) >= 5}
        # Long secrets go wherever they appear. Short ones (a password "bird") only as a whole
        # word, so they cannot shred unrelated text.
        parts = [re.escape(s) if len(s) >= 6 else r"(?<![\w.:-])%s(?![\w.:-])" % re.escape(s)
                 for s in sorted(known, key=len, reverse=True)]
        rx = re.compile("|".join(parts)) if parts else None

        def walk(x, key=None, typed=False):
            if isinstance(x, str):
                x = rx.sub(MASK, x) if rx else x
                if typed or key in _TYPED_KEYS:
                    return typed_text(x)
                return config_line(x) if key in _LINE_KEYS else x
            if isinstance(x, list):
                return [walk(i, key, typed or key == "unparsed") for i in x]
            if isinstance(x, dict):
                # In a fact the text is under "value"; an unparsed line is typed text as a whole.
                return {rx.sub(MASK, k) if rx and isinstance(k, str) else k:
                        walk(v, key if k == "value" else k, typed and k == "text") for k, v in x.items()}
            return x
        return walk(doc)


def checksum(redacted_text):
    """Hash of a config file with its secrets already masked. A hash of the raw file would let
    someone who knows the rest of the file test guesses for a weak password offline."""
    return hashlib.sha256(redacted_text.encode("utf-8")).hexdigest()
