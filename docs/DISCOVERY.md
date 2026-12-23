# Router discovery

Point it at a router and it works out what runs there (BIRD 2, BIRD 3 or FRR), which BGP sessions exist, how
each one is carried, and how that differs from NetBox. Then you choose what goes into NetBox.

Discovery only reads. It never changes a router, and it never prints a password or key.

## Use it

```sh
export NETBOX_URL=... NETBOX_TOKEN=...
# 1. Look. Changes nothing anywhere.
ansible-playbook -i inventory/netbox.yml playbooks/discover.yml --become -e device_name=vultr-1

# 2. Read .cache/discovery/vultr-1.txt, then open .cache/discovery/vultr-1.plan.json and set
#    "approved": true on the entries you want.

# 3. See what would be written, then write it. Only NetBox is changed.
ansible-playbook -i inventory/netbox.yml playbooks/adopt.yml --become -e device_name=vultr-1
ansible-playbook -i inventory/netbox.yml playbooks/adopt.yml --become -e device_name=vultr-1 -e adopt_write=true
```

The router needs `python3` and nothing else. One file is copied there, run, and deleted.

| Variable | Default | Meaning |
|---|---|---|
| `device_name` | all hosts | which routers |
| `discovery_compare` | `true` | `false`: only look at the router, NetBox is not asked |
| `discovery_strict` | `false` | `true`: fail when a router differs from NetBox (for scheduled checks) |
| `discovery_same_netns` | `false` | only look at daemons in the network namespace Ansible lands in |
| `discovery_socket` | found by itself | BIRD control socket, if it is in an odd place |
| `discovery_policy_file` | `group_vars/all.yml` | where `bgp_policy` (the session class rules) comes from |
| `adopt_write` | `false` | `true`: really write to NetBox |
| `adopt_asn_rir` | none | RIR slug for ASN objects NetBox does not have yet; without it adopt stops and names them |

Files in `.cache/discovery`: `<host>.json` (everything found), `<host>.txt` (report), `<host>.compare.json`,
`<host>.plan.json`, and `adopt.log` (one JSON line per action).

## Which daemon

`routing_daemon_detected` is set as a host variable:

| Value | Meaning | Goes on? |
|---|---|---|
| `bird`, `frr` | that one is running (`discovery_data.detection` has version and instances) | yes |
| `both` | BIRD and FRR both run | no |
| `none` | neither is installed | no |
| `not-running` | installed, not running | no |
| `no-permission` | this user may not look; use `--become` | no |
| `unreachable` | running, but its control socket does not answer | no |
| `unsupported` | BIRD 1 or Quagga | no |

Several BIRD processes are all collected, each with its own socket, config and network namespace. Daemons inside
containers on the same host (LXC on a Proxmox host) are named in a note and otherwise ignored.

## Example

From the test lab, a BIRD 2 router typed by hand (shortened):

```
BIRD 2.14 is running.

1 matching, 3 different, 5 only on the router, 1 only in NetBox

DIFFERENT
  169.254.169.254  AS64515  vultr4  "Vultr ORD v4"
      state established; transit: AS64515 is in bgp_policy.transit_asns
      carried by a manual route 169.254.169.254 via 198.51.100.1, interface wan
      defined in /etc/bird/peers.d/10-transit.conf:2, with upstream from /etc/bird/bird.conf:17
      * multihop: router 2, NetBox 5

ONLY ON THE ROUTER
  203.0.113.1  AS24381  ixfabric_rs1  "ixFabric RS1"
      state established; route-server: AS24381 is ix-rs in bgp_policy.session_class_asns
      carried by VLAN 100 on ix (ix.100)
      defined in /etc/bird/peers.d/20-ix.conf:2, with ixrs from /etc/bird/peers.d/20-ix.conf:1

PLAN: 5 proposed NetBox change(s), none approved
  [ ] Add 203.0.113.1 (AS24381, route-server) to NetBox
        The router uses a password here. Discovery never reads it out: type it into the NetBox session yourself.
```

The matching plan entry:

```json
{"id": "create bird1 203.0.113.1", "approved": false, "action": "create", "session": "ixfabric_rs1",
 "set": {"peer": "203.0.113.1", "remote_as": 24381, "local_as": 17290, "status": "active", "enabled": true,
         "source": "203.0.113.10", "name": "ixfabric_rs1", "description": "ixFabric RS1"}}
```

## Adopting

* Everything starts unapproved. Only entries with `"approved": true` are written.
* Before writing, the router and NetBox are both read again. If an approved entry no longer comes out exactly the same,
  nothing at all is written; run `discover.yml` again. Do not edit other fields of the plan: that counts as a change.
* Running it twice writes once.
* The device needs a BGP router object in NetBox (Routing > BGP > Routers, assigned to the device). Create it by hand
  once. IP addresses and the global scope are created when missing.
* Not proposed, with the reason in the report: iBGP (built from the device list), IPv6 link-local neighbors, ranges and
  VRFs (the deploy cannot render them), and removing NetBox sessions the router does not have.
* Set by hand: the password, the BFD profile, and the class of an AS that has no rule yet (`bgp_policy`).

## The deploy will not remove what it does not know

Before `deploy.yml` copies a new BIRD config into place, it compares the sessions BIRD has now with the new config.
If a session somebody made by hand would disappear, change AS number, or lose its password, it stops before touching
anything. Sessions this deploy made itself (recorded in `/etc/bgp-auto/managed-sessions.json`) can go as usual.

* `bgp_handmade_sessions: warn` says so and carries on. `ignore` does not look.
* `bgp_accept_session_removal: ["192.0.2.200"]` lets named sessions go.
* **An adopted BIRD session still restarts once** if its protocol name changes, because BIRD treats a renamed protocol as
  a new one. The deploy names it after its class and NetBox name (`tr_vultr4`). The check warns about each one.

This covers the `bgp_router` role. The old `bird` role only writes its own files in `/etc/bird/generated` and has no check.

## The JSON

`schema: bgp_auto/router-discovery`, `schema_version: 1`, the same for BIRD and FRR. The version goes up when a field
changes meaning or goes away.

A fact is `{"value": ..., "source": "..."}`, where the source is a command or `file:line`. What cannot be told is
`{"value": null, "unknown": "why"}`. Records such as interfaces and routes have one `source` for the whole record.

| Part | Holds |
|---|---|
| `detection` | daemon, version, instances, message |
| `sessions` | addresses, ASNs, state, families, route counts, policies, max prefix, multihop, BFD, whether a password is set, `defined_in`, `carried_by` |
| `interfaces`, `vlans`, `tunnels` | tunnels name what they run over; GRE keys only as `key_set` |
| `routes` | default, static and manually added kernel routes |
| `ospf`, `bfd` | neighbors, interfaces, sessions |
| `policies` | filters, route-maps and lists, where they are, who uses them |
| `originated` | prefixes defined here and which sessions really announce them |
| `protocols` | every other protocol and setting, as text |
| `unparsed` | config that was not understood, with file and line. `complete` is `false` when there is any |
| `commands_run` | every command that was run |

Session classes come from the deploy's own rules. An AS without a rule is `unknown`, with the class the deploy would use.
Discovery reads those rules from `group_vars/all.yml` directly. `deploy.yml` and `validate.yml` do not: Ansible only loads
`group_vars` next to the playbook or the inventory, not from the repository root, so they run with the defaults in
`filter_plugins/bgp_auto.py`. Until that is fixed, pass `-e @group_vars/all.yml` to them to get the classes shown here.

## By hand, without Ansible

```sh
python3 -m discovery build /tmp/discovery.pyz          # copy this one file to the router
sudo python3 discovery.pyz detect
sudo python3 discovery.pyz collect --device vultr-1 > vultr-1.json
python3 -m discovery compare --router vultr-1.json --policy group_vars/all.yml --plan plan.json
```

Exit codes: 0 matches, 1 error, 2 differences, 3 no single usable daemon, 4 matches but part of the config was not
understood, 64 wrong command line.

## How "read-only" is enforced

`discovery/runner.py` holds the full list of allowed commands and is the only router-side module that can start a program
or open a file, always for reading. `birdc` always runs with `-r`, so BIRD itself refuses anything but `show`. Commands
that print keys (`wg show all dump`, `ip xfrm state`) are not on the list. `tests/test_discovery_readonly.py` checks this.

It never asks for a full routing table. On BIRD it does one lookup per static prefix and session, at most 300.

## Tests

* `tests/run_tests.sh` runs the offline tests, which replay answers recorded from real BIRD 2.14, BIRD 3.1.8 and FRR 8.4.4.
* `sudo tests/discovery_lab.py --bird3 /path/to/bird` builds the three routers in network namespaces and checks them live:
  facts, no secrets in any output, session start times and config files unchanged, adoption, the deploy check. It needs
  a kernel with GRE, VLAN, dummy and IPv6. `tests/discovery_lab_uml.py` runs it on a machine without those.

Not tested: a real NetBox (the fake one follows netbox-routing 0.5.1's API), a real WireGuard interface, BIRD or FRR
with full tables, and versions other than the three above.
