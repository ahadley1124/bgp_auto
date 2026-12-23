"""What is each session for? Uses the deploy's own rules (filter_plugins/bgp_auto.py), then says why.

The deploy treats every AS it has no rule for as ix-bilateral. Discovery does not guess like
that: without a rule or other evidence the answer is "unknown", and `deploy_class` says what the
deploy would do with it.
"""
import os
import sys

from discovery.facts import val

KINDS = {"transit": "transit", "ix-rs": "route-server", "ix-bilateral": "peer", "customer": "customer",
         "collector": "collector"}
# RFC 9234 roles as set on OUR side.
ROLES = {"customer": ("transit", "they are our provider"), "provider": ("customer", "they are our customer"),
         "peer": ("peer", "they are a peer"), "rs_client": ("route-server", "we are a client of their route server"),
         "rs-client": ("route-server", "we are a client of their route server")}


def bgp_auto():
    """The filter plugin, wherever this package is run from in the repository."""
    here = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "filter_plugins")
    if here not in sys.path:
        sys.path.insert(0, here)
    import bgp_auto as module
    return module


def policy(overrides=None):
    b = bgp_auto()
    return b._merge(b.DEFAULT_POLICY, overrides or {})


def classify(session, cfg, netbox_class=None):
    """{"kind", "reason", "deploy_class"}"""
    b = bgp_auto()
    peer_as, local_as = val(session, "peer_as"), val(session, "local_as")
    if peer_as is None:
        return {"kind": "unknown", "reason": "the neighbor's AS number is not known", "deploy_class": None}
    if peer_as == local_as:
        return {"kind": "ibgp", "reason": "AS%s on both ends" % peer_as, "deploy_class": None}
    if peer_as == cfg["own_asn"]:
        return {"kind": "unknown", "reason": "eBGP to our own AS%s from AS%s; the deploy never makes such a session"
                                             % (peer_as, local_as or "?"), "deploy_class": None}
    # Ask the deploy itself, so this can never drift from what it does.
    view = b._session_view({"name": "x", "remote_address": val(session, "peer_address") or "192.0.2.1",
                            "remote_as": {"asn": peer_as}, "custom_fields": {"session_class": netbox_class}}, cfg, [], {})
    deploy = view["class"] if view else None
    listed = {int(k) for k in (cfg.get("session_class_asns") or {})}
    if netbox_class and deploy:
        return {"kind": KINDS[deploy], "reason": "session_class is %s in NetBox" % netbox_class, "deploy_class": deploy}
    if peer_as in listed and deploy:
        return {"kind": KINDS[deploy], "reason": "AS%s is %s in bgp_policy.session_class_asns" % (peer_as, deploy),
                "deploy_class": deploy}
    if peer_as in cfg["transit_asns"]:
        return {"kind": "transit", "reason": "AS%s is in bgp_policy.transit_asns" % peer_as, "deploy_class": deploy}
    role = str(val(session, "role") or "").lower()
    if role in ROLES:
        kind, why = ROLES[role]
        return {"kind": kind, "reason": "the router sets BGP role %s: %s" % (role, why), "deploy_class": deploy}
    more = ""
    if val(session, "rs_client"):
        more = " The router treats it as a client of a route server run here."
    return {"kind": "unknown", "deploy_class": deploy,
            "reason": "AS%s is in no rule. Add it to bgp_policy in group_vars/all.yml; until then the deploy would "
                      "treat it as %s.%s" % (peer_as, deploy, more)}
