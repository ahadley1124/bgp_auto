# FRR routers

A router can run FRR instead of BIRD. It gets its config from the same NetBox data, with the same policy.
Tested with **FRR 8.4.4**; other versions are refused unless you set `frr_allow_untested_version`.

## Switch a router to FRR

Set the device custom field `routing_daemon` to `frr` in NetBox (`scripts/netbox_bootstrap.py` creates the field),
or the Ansible host variable `routing_daemon: frr`. The variable wins. The default is `bird`, and nothing changes for
those hosts. If the fact `routing_daemon_detected` is set and names another daemon, the playbook stops. It also stops
when the other daemon is running on the router: two daemons with one router id would fight over every session. Moving a
router from BIRD to FRR therefore starts by hand with `systemctl disable --now bird`, which drops its sessions.

```
ansible-playbook -i localhost, playbooks/validate.yml                                              # render and parse only
ansible-playbook -i inventory/netbox.yml playbooks/deploy.yml -e bgp_limit=<host> --check          # show the diff
ansible-playbook -i inventory/netbox.yml playbooks/deploy.yml -e bgp_limit=<host>
```

Limit a run to the routing daemon with `--tags frr` (or `--tags routing` for BIRD and FRR hosts).

**Proxmox:** if Proxmox SDN is configured to use FRR, Proxmox writes `/etc/frr/frr.conf` itself and the two would
overwrite each other. Do not use this role on such a host.

## What a deploy does

1. Checks the config with `vtysh -C` and `bgpd -C`. The router is not touched if either complains.
2. Compares it with the running config, shows the difference (passwords hidden) and refuses unsafe changes (below).
3. Reserves the disk space an undo needs, and saves the running config and `frr.conf` in
   `/var/backups/bgp-auto/frr-<time>/`.
4. Creates the new filters next to the old ones, checks that FRR has them completely, moves each session to its new
   filter in one step, then lets
   `frr-reload.py` apply the rest. Sessions that did not change stay up.
5. Watches for at least `frr_health_settle` (45 s) and at most `frr_health_wait` (120 s). Every session and OSPF
   adjacency that was up and is still configured must be up. Ansible must then still reach the router.
6. Only now writes `/etc/frr/frr.conf`. A reboot before this point loads the old config.

If anything fails, the router puts the old config back by itself, even when Ansible has lost it, and the rollout
stops. That includes a full disk, and a deploy process that is killed: a second process waits for that and undoes the
change. Sessions that were not up before do not fail a deploy; they are listed at the end.

By hand, on the router: `bgp-auto-frr plan|apply|rollback --help`. If the router itself went down half way, FRR
starts with the old config, and the next run refuses and names the backup to restore with `bgp-auto-frr rollback`.

## What is refused

| Situation | To go on |
|---|---|
| A BGP session on the router that NetBox does not know. Each one is named | Add it to NetBox (status `offline` if it should go), or `allow_unmanaged_removal=true` |
| A session that also carries another address family (say IPv6 routes over an IPv4 session). NetBox sessions have one | Make it two sessions, or `allow_unmanaged_removal=true` |
| Other config that bgp_auto did not write (static routes, interface addresses, VRFs, ...) | Put the lines in `frr_extra_config`, or `allow_unmanaged_removal=true` |
| A NetBox session that is now in a hand-written peer-group. FRR resets it when it leaves the group | `frr_allow_peer_group_conversion=true` |
| `/etc/frr/daemons` needs a change (a daemon, or `-M rpki` for bgpd) while FRR is in use | `frr_allow_restart=true`; every session drops |
| `frr defaults` other than `traditional`, no integrated config, untested version | Change the router |

A session deleted from NetBox counts as unknown. Set it to `offline` first, deploy, then delete it.
Host name, `log`, `debug`, `service`, `username` and `line vty` lines are kept. `log commands` is removed because it
would log passwords.

## No open moment

* `bgp ebgp-requires-policy` is always on: an eBGP session without filters exchanges nothing.
* `no bgp default ipv4-unicast` is set, and `activate` is the last line of each session, after both filters.
* Filter names carry a hash of their content (`IMP_tr_vultr_v4-2b3a7838`). A changed filter is a new one, so a filter
  is never edited while it is in use. Filters in `frr_extra_config` have no hash and are edited in place.
* A rollback first completes old filters that were already partly deleted, then moves sessions to them.
* When a hand-written router is taken over, its prefixes stay announced: they get their origin tag and the new blackhole
  route before the sessions get filters that need them.

## BIRD rule by rule

| BIRD | FRR | Same? |
|---|---|---|
| `filter IMP_*` / `EXP_*` per session | `route-map IMP_*-hash` / `EXP_*-hash` | yes |
| Remove `17290:*` and `17290:*:*` on import | `set comm-list OWN-STD delete`, `set large-comm-list OWN-LARGE delete` | yes |
| Default route: reject, or accept with `accept_default` | prefix-list `DEFAULT-V*` | yes |
| `is_bogon_prefix` | prefix-lists `BOGON-V4`, `BOGON-V6` (with "not in 2000::/3") | yes |
| `bad_prefix_len` (/8 to /24, /16 to /48) | prefix-lists `BADLEN-V*` | yes |
| `is_own_space`, minus reassigned space | prefix-lists `OWNSPACE-V*`, reassigned blocks as `deny` first | yes |
| `bad_as_path`: bogon and private ASNs, more than 100 ASNs | as-path lists `BAD-PATH`, `PRIVATE-AS` (generated expressions) | yes |
| `path_has_tier1` on IX sessions | as-path list `TIER1` | yes |
| `rpki_invalid` rejects, valid / unknown tag | `match rpki invalid`, `match rpki valid` | see 1 |
| IRR set, empty set rejects all | prefix-list `IRR_*`, or a plain `deny` | yes |
| `import_prefix_list` | prefix-list `STATIC_*` | an empty list is an error; BIRD accepts everything |
| Local-pref, class / device / RPKI tags | `set local-preference`, `set large-community ... additive` | yes |
| `65535:0` received: local-pref 0 | community-list `GSHUT` | yes |
| `export_ok`: own prefix, tagged as ours, not `17290:666` | prefix-list `OWN-V*` and `LOCAL-ORIGIN`, `OWN-BLACKHOLE` denied | yes |
| Collector: everything learned, nothing accepted | `EXP_co_*`, import is a plain `deny` | see 2 |
| `export_prepend`, `anycast_prepend`, `anycast_communities`, `graceful_shutdown` | `set as-path prepend`, `set community`, `set large-community` | yes |
| `receive limit N action restart / disable / warn` | `maximum-prefix N restart 5` / (none) / `warning-only` | see 3 |
| `import keep filtered` | `soft-reconfiguration inbound` | yes, same memory cost |
| `enforce first as`, `multihop`, `password`, `local ... as` | `enforce-first-as`, `ebgp-multihop`, `password`, `update-source`, `local-as X no-prepend replace-as` | yes |
| `static originate*` blackholes with the origin tag | `ip route P blackhole` and `network P route-map ORIGINATE` | see 4 |
| `static_nbr*` | `ip route <neighbor>/32 <interface>` | see 5 |
| iBGP: next hop self, RR client, cluster id, hold 30 | `next-hop-self force`, `route-reflector-client`, `bgp cluster-id`, `timers 10 30` | yes |
| `kernel_export*`: no on-link neighbor routes in the kernel | route-map `IBGP-IN-V*` on iBGP | yes |
| OSPFv2 / v3 on `gre-*` and `grm-*`, loopbacks | `ip ospf` / `ipv6 ospf6` on each tunnel from NetBox and on `lo` | see 6 |
| `protocol bfd` | `bfd` profile `bgp-auto` | yes |
| `graceful restart on` | FRR's default: helper only | see 7 |

### Differences to know

1. **RPKI.** Both accept routes as "unknown" while the validator is away. When it comes up, BIRD checks all routes
   again; FRR 8.4 does not, so invalid routes would stay after every FRR start. FRR also does not take a rejected route
   back when its ROA is corrected. The timer `bgp-auto-frr-rpki` closes both holes: it filters all routes again within a
   minute after the validator connects, and every hour (`frr_rpki_recheck_seconds`). A route that *turns* invalid goes
   at once.
2. **Blackhole community.** Neither daemon honours blackhole requests: a /32 is rejected as too long. FRR adds
   `no-export` to every route that carries `65535:666`, so collectors do not get those routes from an FRR router.
3. **Max prefix counts accepted routes only.** BIRD counts what arrives, before the filters. FRR's `force` option should
   do that, but in 8.4 it adds up the filtered routes of all neighbors (seen in the lab: 317 counted, 47 sent).
   So a neighbor that floods only bad routes is filtered but not shut down. The limit trips at N+2, not N+1.
4. FRR announces its own prefixes with MED 0, BIRD without MED. Neighbors treat a missing MED as 0 by default.
5. On FRR the route to such a neighbor also goes into the kernel. A multihop neighbor without `neighbor_interface`
   needs some route other than the default route; the render prints a note.
6. The loopback costs 0 instead of 1, and every IPv6 address on `lo` is announced, not only the loopback.
   OSPF runs only on tunnels NetBox knows; BIRD uses every interface named `gre-*` or `grm-*`.
7. If bgpd restarts, neighbors drop our routes at once instead of keeping them for a while.
8. BIRD's `export all` on iBGP also sends its OSPF and on-link routes. FRR sends BGP routes only.
9. When two transits on one router are equal in everything, BIRD prefers the directly connected one; FRR goes by
   router id.
10. eBGP hold time: FRR proposes 180 s, BIRD 240 s.

### Not possible: the render fails

`max_prefix_action: block`; `max_prefix` below 1; IPv6 link-local neighbors; two sessions to one neighbor address;
passwords over 80 characters; prefix list entries that also match shorter prefixes (`ge` below the prefix length);
BFD intervals outside 10 to 60000 ms or a multiplier below 2.

## Settings

All in `roles/bgp_router_frr/defaults/main.yml`. `bgp_policy` applies to BIRD and FRR alike. The hub's Routinator is set
up as on BIRD routers. There is no FRR metrics exporter yet: Prometheus gets node metrics only, so the BGP alerts do
**not** cover FRR routers.

## Tests

`tests/test_frr.py` runs with `tests/run_tests.sh`. The live test takes about 16 minutes and needs root:

```
apt install frr frr-pythontools frr-rpki-rtrlib bird2 ansible-core
sudo tests/frr/live_test.py -v
```

It builds two copies of the network in namespaces, one router on BIRD and one on FRR from the same data, with a BIRD
process per neighbor. Every neighbor announces good and bad routes; what each router accepts and announces is compared
route by route, with path, local-pref and communities. The real playbook then runs against the FRR router: first
deploy, no change, new session, bad password, unknown sessions, killed runs, a full disk, password rotation. Set
`FRR_TEST_RPKI_DIR` to use FRR modules from another directory, for example an unpacked package.

Not covered: systemd (`systemctl` is a stub), package installation, SSH, real GRE tunnels (veth pairs with the same
names), IPv6 transport and OSPFv3 (the test machine's kernel had no IPv6; the IPv6 filters run over IPv4 sessions),
full tables, Routinator (a small stand-in serves the ROAs).
