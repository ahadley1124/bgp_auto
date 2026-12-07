# BGP lab

A closed copy of the network in Linux network namespaces on one VM, with failure tests. Nothing in it
can reach the outside, so it is safe to use real prefixes and ASNs.

## Run it

Use a **throwaway** VM: Debian 13 (BIRD 3, like the routers), 2 vCPU, 4 GB RAM. A real VM, not an
LXC container: the host kernel must provide GRE, FOU and dummy interfaces.

```sh
git clone https://github.com/ahadley1124/bgp_auto && cd bgp_auto
sudo lab/setup.sh
sudo lab/bgplab.py run                 # build, deploy, test, tear down
```

To poke at it instead:

```sh
sudo lab/bgplab.py up
sudo lab/bgplab.py test transit-down tunnel-down
sudo lab/bgplab.py status
sudo lab/bgplab.py birdc vultr-transit show route
sudo lab/bgplab.py exec vultr-ix1 ip route
sudo lab/bgplab.py down
```

## What is in it

| Area | Namespaces |
|---|---|
| Public internet (direct GRE) | `bl-inet` |
| Cloudflare Mesh stand-in (GRE-in-UDP) | `bl-mesh` |
| Routers | `bl-<device name>` |
| Each router's transit link or IX LAN | `bl-x-<device name>` |
| Neighbors (one per router and ASN) | `bl-p<n>-as<asn>` |
| An outside network that hears us through both transits | `bl-world` |

Routers are configured by the real `playbooks/deploy.yml` (`--tags bird`) against `tests/mock_netbox.py`,
and tunnels by the real `bgp-auto-tunnels`. State and logs are in `/var/lib/bgplab`.

## Scenarios

| Name | Checks |
|---|---|
| `baseline` | sessions up, neighbors get only our prefixes, the world prefers the primary |
| `bad-routes` | bogons, too long, default, our own space, tier-1 on IX, RPKI invalid, outside IRR |
| `max-prefix` | a leaking peer is shut down alone, and recovers |
| `rpki-down` | the validator dies; sessions and filtering carry on |
| `tunnel-down` | direct GRE between the transits dies; traffic moves to the mesh tunnel |
| `transit-down` | the primary's transit sessions drop; traffic moves to the other transit |
| `primary-down` | the whole primary router dies; are our prefixes still announced? |
| `rollback` | a bad change fails the health check, is undone, and the rollout stops |

## Known failures with the current settings

* `tunnel-down`, IPv6: the mesh tunnel MTU is 1240 (`mtu_mesh`), and Linux turns IPv6 off on a link
  below 1280, so there is no IPv6 backup between the transits.
* `primary-down`: only the primary originates our prefixes by default, so if that router dies they are
  withdrawn everywhere. The device custom field `originate_prefixes` on the other transit changes that.

## Your own NetBox data

```sh
NETBOX_URL=... NETBOX_TOKEN=... python3 scripts/netbox_fetch.py fetch > ~/netbox-export.json
sudo lab/bgplab.py --netbox ~/netbox-export.json run
```

The export holds BGP passwords: keep it out of git and delete it afterwards. The monitoring VM is left
out, and missing Mesh addresses are made up.

## What it does not prove

* Neighbors are plain BIRD, not Vultr, AS205941 or your IX route servers.
* Routes are a handful of test prefixes, not full tables: nothing about memory or convergence time at scale.
* The Mesh is a plain network; Cloudflare's client is not run.
* IRR sets and ROAs are made up.
* Only the `bird` part of the playbook runs (no `mesh`, `exporters` or `prometheus`).
