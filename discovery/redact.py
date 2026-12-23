"""Keep secrets out of the output.

First line of defence: the config parsers throw a secret away the moment they read it and keep
only the fact that one is set. Second line: every secret they saw is remembered in memory and
scrubbed from the finished document, in case someone also typed it into a description.
"""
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
    # Anything else that says password/secret/passphrase, wherever it is.
    r"^(?!\s*(?:no\s+)?neighbor\s+\S+\s+description\b)(.*\b(?:password|secret|passphrase)\s+)(.+)$",
)]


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

    def scrub(self, obj):
        """The whole document again, with every known secret masked wherever it turns up."""
        if not self.seen:
            return obj
        # Long secrets go wherever they appear. Short ones (a password "bird") only as a whole
        # word, so they cannot shred unrelated text.
        parts = [re.escape(s) if len(s) >= 6 else r"(?<![\w.:-])%s(?![\w.:-])" % re.escape(s)
                 for s in sorted(self.seen, key=len, reverse=True)]
        rx = re.compile("|".join(parts))

        def walk(x):
            if isinstance(x, str):
                return rx.sub(MASK, x)
            if isinstance(x, list):
                return [walk(i) for i in x]
            if isinstance(x, dict):
                return {rx.sub(MASK, k) if isinstance(k, str) else k: walk(v) for k, v in x.items()}
            return x
        return walk(obj)


def checksum(redacted_text):
    """Hash of a config file with its secrets already masked. A hash of the raw file would let
    someone who knows the rest of the file test guesses for a weak password offline."""
    return hashlib.sha256(redacted_text.encode("utf-8")).hexdigest()
