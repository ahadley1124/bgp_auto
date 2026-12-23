# Router discovery

Point it at a router and it works out what runs there (BIRD 2, BIRD 3 or FRR), which BGP sessions exist, how
each one is carried, and how that differs from NetBox. Then you choose what goes into NetBox.

Discovery only reads. It never changes a router, and it takes passwords and keys out of what it shows (see below for the limits).

**This repository is public. Never commit a report, plan, capture or NetBox export**: they hold no passwords, but they
describe the real network. They are written outside the repository by default, and `.gitignore` covers the usual names.

## Quickest: one command on the router

No NetBox, no Ansible. As root on the node (it needs `curl` and `python3`):

```sh
REV=main   # better: the full commit hash you reviewed
d=$(mktemp -d) && curl -fsSL https://github.com/ahadley1124/bgp_auto/archive/$REV.tar.gz | tar xz -C "$d" --strip-components=1 && (cd "$d" && python3 -B -m discovery look); rm -rf "$d"
```

It shows the report and writes it to `~/router-report-<name>.txt`. Send that file back privately. It has the same data
in JSON at the end, so it can be compared with NetBox later on another machine:

```sh
python3 -m discovery compare --router router-report-NODE.txt --policy group_vars/all.yml --plan ~/plan.json
```

Add `--device NAME` to `look` when the NetBox name is not the hostname. The report is the only file left behind (only its
owner can read it). It is not written through a symbolic link.

**Read the report before you send it.** Passwords and keys in the config are taken out, also where they are repeated
elsewhere, encoded or not. In descriptions and in config it does not understand, it takes out what follows a word like
`password`, `token` or `key`, and what looks like a key. That is a guess: a secret in a description with nothing to mark
it as one stays in.

## With Ansible

```sh
export NETBOX_URL=... NETBOX_TOKEN=...
# 1. Look. Changes nothing anywhere.
ansible-playbook -i inventory/netbox.yml playbooks/discover.yml --become -e device_name=vultr-1

# 2. In ~/.local/state/bgp-auto/discovery: read vultr-1.txt, then open vultr-1.plan.json and set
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
| `discovery_out_dir` | `~/.local/state/bgp-auto/discovery` | where results go; keep it outside the repository |
| `adopt_write` | `false` | `true`: really write to NetBox |
| `adopt_asn_rir` | none | RIR slug for ASN objects NetBox does not have yet; without it adopt stops and names them |

Files in `~/.local/state/bgp-auto/discovery` (change it with `discovery_out_dir`): `<host>.json` (everything found), `<host>.txt` (report), `<host>.compare.json`,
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

## Proxmox nodes

* `vmbr` bridges, bonds and VLANs are named as what carries a session: `VLAN 100 on bridge vmbr1 (port eno2, 3 guest ports)`.
* Each interface shows where `/etc/network/interfaces` (ifupdown2, with its `source` files) defines it. Hook commands such
  as `post-up` are only counted, never shown, because they can hold keys.
* If Proxmox SDN writes `frr.conf` (a controller, fabric, route map or prefix list in `/etc/pve/sdn`, or
  `/etc/frr/frr.conf.local`), the report says so at the top: anything deployed there would be overwritten.

## Example

From the test lab, a BIRD 2 router typed by hand (shortened):

```
BIRD 2.14 is running.

1 matching, 3 different, 5 only on the router, 1 only in NetBox

DIFFERENT
  169.254.169.254  AS64496  transit4  "Example transit v4"
      state established; transit: AS64496 is in bgp_policy.transit_asns
      carried by a manual route 169.254.169.254 via 198.51.100.1, interface wan
      defined in /etc/bird/peers.d/10-transit.conf:2, with upstream from /etc/bird/bird.conf:17
      * multihop: router 2, NetBox 5

ONLY ON THE ROUTER
  203.0.113.1  AS64499  ix_rs1  "Example IX RS1"
      state established; route-server: AS64499 is ix-rs in bgp_policy.session_class_asns
      carried by VLAN 100 on ix (ix.100)
      defined in /etc/bird/peers.d/20-ix.conf:2, with ixrs from /etc/bird/peers.d/20-ix.conf:1

PLAN: 5 proposed NetBox change(s), none approved
  [ ] Add 203.0.113.1 (AS64499, route-server) to NetBox
        The router uses a password here. Discovery never reads it out: type it into the NetBox session yourself.
```

The matching plan entry:

```json
{"id": "create bird1 203.0.113.1", "approved": false, "action": "create", "session": "ix_rs1",
 "set": {"peer": "203.0.113.1", "remote_as": 64499, "local_as": 64500, "status": "active", "enabled": true,
         "source": "203.0.113.10", "name": "ix_rs1", "description": "Example IX RS1"}}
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
  a new one. The deploy names it after its class and NetBox name (`tr_transit4`). The check warns about each one.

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
| `host` | Proxmox, its SDN, and what `/etc/network/interfaces` defines |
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
sudo python3 discovery.pyz look
sudo python3 discovery.pyz detect
sudo python3 discovery.pyz collect --device vultr-1 > vultr-1.json
python3 -m discovery compare --router vultr-1.json --policy group_vars/all.yml --plan ~/plan.json
```

Exit codes: 0 matches, 1 error, 2 differences, 3 no single usable daemon, 4 matches but part of the config was not
understood, 64 wrong command line.

## How "read-only" is enforced

`discovery/runner.py` holds the full list of allowed commands and is the only router-side module that can start a program
or open a file, always for reading. `birdc` always runs with `-r`, so BIRD itself refuses anything but `show`. Commands
that print keys (`wg show all dump`, `ip xfrm state`) are not on the list. `tests/test_discovery_readonly.py` checks this.

Programs run without a home directory, because `vtysh -c` otherwise adds each command to `~/.history_frr`. A program that
does not answer within 60 seconds three times is not asked again.

It never prints a full routing table. `ip route show default` does make the kernel walk its table: measured on FRR 10.6.1
with 250,000 routes, that took 0.13 seconds, the whole run 1.3 seconds, and the BGP session stayed up. On BIRD it does one lookup per static prefix and session, at most 300.

## Tests

* `tests/run_tests.sh` runs the offline tests, which replay answers recorded from real BIRD 2.14, BIRD 3.1.8,
  FRR 8.4.4 and Proxmox's FRR 10.6.1.
* `sudo tests/discovery_lab.py --bird3 /path/to/bird --pve /path/to/debian13-root` builds the four routers in network namespaces and checks them live:
  facts, no secrets in any output, session start times and config files unchanged, adoption, the deploy check. It needs
  a kernel with GRE, VLAN, dummy and IPv6. `tests/discovery_lab_uml.py` runs it on a machine without those.

Not tested: a real NetBox (the fake one follows netbox-routing 0.5.1's API), a real WireGuard interface, BIRD with a
full table, FRR with more than 250,000 routes, and versions other than those above, and a real Proxmox installation
(its FRR package was tested with a copy of the file layout, without `pveversion`).
