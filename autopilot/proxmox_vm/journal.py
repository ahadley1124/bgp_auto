"""Where the builder writes down what it is about to do, before doing it."""
import hashlib
import json
import os
import re


def write_json(path, data, mode=0o600):
    """Atomic and on disk when this returns."""
    tmp = "%s.tmp.%d" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=1, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    d = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    try:
        os.fsync(d)
    finally:
        os.close(d)


class FileJournal(object):
    """One JSON file per request. Any object with get(key) and put(key, dict) will do instead."""

    def __init__(self, directory):
        self.dir = directory
        os.makedirs(directory, mode=0o700, exist_ok=True)

    def _path(self, key):
        safe = re.sub(r"[^A-Za-z0-9_-]", "_", key)[:60]
        return os.path.join(self.dir, "%s-%s.json" % (safe, hashlib.sha256(key.encode()).hexdigest()[:8]))

    def get(self, key):
        try:
            with open(self._path(key)) as f:
                return json.load(f)
        except FileNotFoundError:
            return None

    def put(self, key, entry):
        write_json(self._path(key), dict(entry, key=key))

    def all(self):
        out = []
        for name in sorted(os.listdir(self.dir)):
            if name.endswith(".json"):
                with open(os.path.join(self.dir, name)) as f:
                    out.append(json.load(f))
        return out
