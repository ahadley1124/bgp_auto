"""A fact is {"value": v, "source": s}. When it cannot be told: {"value": null, "unknown": why}."""


def fact(value, source):
    return {"value": value, "source": source}


def unknown(why):
    return {"value": None, "unknown": why}


def val(record, key):
    f = (record or {}).get(key)
    return f.get("value") if isinstance(f, dict) else None


def is_unknown(record, key):
    f = (record or {}).get(key)
    return not isinstance(f, dict) or "unknown" in f


def first(*candidates):
    """The first (value, source) pair whose value is not None, as a fact; else None."""
    for value, source in candidates:
        if value is not None:
            return fact(value, source)
    return None
