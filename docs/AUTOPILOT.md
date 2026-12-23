# Autopilot

Three tools around NetBox, in one command called `autopilot`:

1. **Backup, cleanup, restore.** Save everything in NetBox, keep one site, delete the rest after you approved it, put it
   back if needed.
2. **The 10-minute job.** Looks for new BGP sessions and new VMs in NetBox and creates them.
3. **A VM builder** (`autopilot/proxmox_vm`) that knows nothing about NetBox and can be used by other projects.

After installing, nothing runs and nothing is changed until you switch it on.

## What marks something as ready

| | Ready when | After that |
|---|---|---|
| BGP session (netbox-routing *BGP Peer*) | **status `active`** and not disabled. No status counts as not ready | nothing is written back |
| VM in the site's cluster | **status `staged`** | status `active`, and the VMID in the field `proxmox_vmid` |

Use `planned` while you are still typing. A ready record must also stay unchanged for 5 minutes, so a new one is
picked up by the second run that sees it, after 10 to 20 minutes.

## What the job does alone, and what it asks

**Alone:** add a new session, build a new VM. At most 2 sessions and 1 VM per run.

**Only after `autopilot approve <id>`:**
- any change to a session that exists, and any removal
- a new transit or collector session
- a new session that opens more than usual: private AS, another local AS, no IRR filter and no prefix list, a higher max
  prefix or local-pref than its class has, a default route, a static route to the neighbor
- everything else about the router: own prefixes, prefix lists, addresses, tunnels, the policy in `group_vars/all.yml`
- fetching the IRR filters of existing sessions again (offered when they are 7 days old)

An approval counts for exactly what `autopilot status` showed. If the record is edited afterwards, it asks again.

**Never:** delete, stop, resize or reconfigure a VM that exists; deploy to any router other than `site.node`; act on a
session that is incomplete, that has text Ansible or FRR could misread, or whose source address is not on the router in
NetBox.

**It changes nothing at all when** NetBox cannot be reached, answers with an error, or shows much less than last time
(more than 20 % and at least 3 of any kind gone, or none left). If NetBox really is that much smaller now, run `autopilot accept-counts`.

A session goes through the repo's own `deploy.yml`, which watches the router and puts the old config back if something
breaks. The deploy gets exactly the data that was checked, not a second reading of NetBox. Before that, the router is
compared with what was deployed last; if someone edited it by hand, the job stops and says so.

After a failure it tries again after 10, 20, 40 and 80 minutes, then gives up until the record changes or you run
`autopilot retry <id>`.

**The session half works for routers that run FRR** (`routing_daemon: frr`), and only for FRR versions the
`bgp_router_frr` role accepts. See [FRR.md](FRR.md).

## Where it runs

**Recommended: its own small VM** (Debian 13, 1 vCPU, 1 GB, 10 GB) on the same Proxmox node.
- Ansible, bgpq4 and the tokens stay off the hypervisor, and a Proxmox upgrade does not break the job.
- The job runs as a user without rights. The code belongs to root.
- You can snapshot it, or shut it down to stop everything.

It has one weak point: it holds an SSH key that can log in to the router as root. Lock that key to the VM's address
(step 3), and give nobody else a login on this VM.

**On the node itself** it works too (`-e autopilot_user=root`, `local = true` in the settings). There is no SSH key and no
second machine, but everything runs as root on the hypervisor.

If a deploy cuts the VM off from the router, the router undoes the change by itself.

## Set it up, in this order

### 1. Back up the NetBox database

The only backup that restores everything exactly. On the NetBox server:

```sh
sudo -u postgres pg_dump -Fc netbox > /root/netbox-$(date +%F).dump
```

Copy it, and NetBox's `media` directory, somewhere else.

### 2. Install

From your checkout of this repo:

```sh
ansible-playbook -i autopilot.example.net, playbooks/autopilot_install.yml -u root      # its own VM
ansible-playbook -i localhost, -c local playbooks/autopilot_install.yml -e autopilot_user=root   # or on the node
```

Then open `/etc/bgp-autopilot/columbus.toml` on that machine. For now it only needs the NetBox address, and `keep` with the
site's slug (`cleanup plan` lists the sites if you do not know it). Later steps fill in the rest.

The settings file in this repo names the SSH key that gets into new VMs. **If this is not your network, replace it.**

### 3. Tokens

Each token is a file in `/etc/bgp-autopilot/credentials`, readable by root only. Files others can read are refused. Do not
put a token on a command line; this asks for it:

```sh
umask 077; read -rs T && printf '%s\n' "$T" > /etc/bgp-autopilot/credentials/netbox-read; unset T
```

| File | For | NetBox rights |
|---|---|---|
| `netbox-read` | `export` | Write **off**. A user with *view* on all object types |
| `netbox-cleanup` | `cleanup apply`, `restore`, `setup-netbox` | Write on, **expires in a day**. *view*, *add*, *change*, *delete* on all types except users, groups, permissions and tokens. Delete file and token when done |
| `netbox-timer` | the 10-minute job | Its own user with only what is below. Limit the token to the machine's address (*allowed IPs*) |

The timer's user needs two permissions:
- *view* on: device, IP address, prefix, ASN, virtual machine, VM interface, cluster, and netbox-routing's BGP peer, scope,
  router, prefix list and prefix list entry
- *change* on: virtual machine, with the constraint `{"cluster__name": "<your cluster>"}`

BGP passwords are readable with both the read and the timer token, because netbox-routing shows them in its API.

For the router (not when the job runs on the node itself):

```sh
ssh-keygen -t ed25519 -N '' -C bgp-autopilot -f /etc/bgp-autopilot/credentials/ssh-key
# on the router, in /root/.ssh/authorized_keys:
#   from="<address of the autopilot VM>",no-agent-forwarding,no-port-forwarding,no-X11-forwarding ssh-ed25519 AAAA...
install -d -o bgp-autopilot -m 700 /var/lib/bgp-autopilot/.ssh
ssh-keyscan -t ed25519 <router> > /var/lib/bgp-autopilot/.ssh/known_hosts    # compare it with the router's own key
```

### 4. Export, plan, clean up

```sh
autopilot export                                       # note the directory it prints
autopilot cleanup plan --backup <directory>            # writes plan.json and plan.txt next to the backup
```

`plan.txt` puts every object in one of three groups:

| | |
|---|---|
| **keep** | belongs to the site, is used by something kept, or is shared (ASNs, aggregates, RIRs, manufacturers, tenants, prefix lists, ...). Users, rights and custom fields are never touched |
| **delete** | belongs to another site, or is only used by such objects |
| **not sure** | no site and nothing uses it, public address space, joins a kept and another site, or something kept still needs it (`*** STILL NEEDED ***`) |

It also says whether the config of your router would change. If a router at another site still gets its config from this
NetBox, name the site in `live_sites`; its objects then move to "not sure".

```sh
autopilot cleanup approve <plan.json> G4 G5 dcim/sites/3     # whole groups or single objects; --undo takes it back
autopilot export                                             # a new one: it may not be older than an hour
autopilot cleanup apply <plan.json> --backup <new directory>             # dry run
autopilot cleanup apply <plan.json> --backup <new directory> --write
```

Before deleting it checks that the backup is complete and NetBox has not changed since, that every approved object is
still as it was in the plan, and that nothing outside the approved list refers to one of them. It deletes in an order
that never needs a cascade, and reads NetBox's change log after every step: if anything else disappeared, or anybody else
changed something, it stops. At the end it compares all remaining objects with the backup.

**The other routers are not contacted.** Their devices are first set to `decommissioning` and then deleted, which takes them
out of the inventory. They keep running with the config they have. Still, use `-e bgp_limit=<router>` for every deploy by
hand while a cleanup is unfinished.

### 5. Existing sessions and the first deploy

1. Put the sessions the router already has into NetBox with router discovery (`playbooks/discover.yml`, `adopt.yml`).
2. Deploy once by hand, looking at the diff first (`NETBOX_URL` and `NETBOX_TOKEN` set as always):

   ```sh
   ansible-playbook -i localhost, playbooks/deploy.yml --tags frr -e bgp_limit=<router> -e @group_vars/all.yml --check
   ansible-playbook -i localhost, playbooks/deploy.yml --tags frr -e bgp_limit=<router> -e @group_vars/all.yml
   ```

3. Fill in `site.node`, then record that the router now runs what NetBox says:

   ```sh
   autopilot check
   autopilot baseline          # refuses, and shows why, when the two differ
   ```

Variables you always give `deploy.yml` belong in `ansible_vars` in the settings. After any later deploy by hand, run
`autopilot baseline` again.

### 6. Proxmox: template and token

On the Proxmox node, build the Debian 13 template. The script downloads Debian's cloud image and stops if its SHA-512 does
not match Debian's list. That list comes from the same server, so for a second opinion compare the hash from another network
and pass it with `--sha512`.

```sh
scripts/make_debian13_template.sh --storage <storage> --bridge vmbr0        # VMID 9000, name debian-13
```

VMs from it accept SSH keys only, and install the guest agent at first boot (so they need internet access). The job
refuses a template that has a password.

Then a user that may work in one pool only:

```sh
pveum pool add autopilot
pveum role add AutopilotBuild --privs "VM.Allocate VM.Audit VM.Config.CPU VM.Config.Memory VM.Config.Disk VM.Config.Network VM.Config.Options VM.Config.Cloudinit VM.PowerMgmt VM.GuestAgent.Audit"
pveum role add AutopilotClone --privs "VM.Clone VM.Audit"
pveum role add AutopilotDisk  --privs "Datastore.AllocateSpace Datastore.Audit"
pveum role add AutopilotNet   --privs "SDN.Use"
pveum user add autopilot@pve
pveum user token add autopilot@pve timer --privsep 1      # shows the secret once
for who in "--users autopilot@pve" "--tokens autopilot@pve!timer"; do
  pveum acl modify /                   $who --roles PVEAuditor          # read only: to find duplicates and free memory
  pveum acl modify /pool/autopilot     $who --roles AutopilotBuild
  pveum acl modify /vms/9000           $who --roles AutopilotClone
  pveum acl modify /storage/<storage>  $who --roles AutopilotDisk
  pveum acl modify /sdn/zones/localnetwork/vmbr0 $who --roles AutopilotNet
done
```

Save it as `credentials/proxmox`, on one line: `autopilot@pve!timer=<secret>`. Copy `/etc/pve/pve-root-ca.pem` from the node to
`/etc/bgp-autopilot/`. The name in `proxmox.url` must be one that is in the node's certificate.

Proxmox has no right to create without also having the right to delete and stop, inside that pool. The code has no call
for either, but someone who steals the token could do it. Keep other VMs out of the pool.

### 7. NetBox fields for VMs

```sh
autopilot setup-netbox           # shows the custom fields it would create
autopilot setup-netbox --write
```

Fill in `site.cluster`, `[vms]` and `[proxmox]` in the settings, then set `vm_gateway` on the prefixes your VMs are in; NetBox has no gateway of its own.

### 8. Watch, then switch on

```sh
systemctl enable --now bgp-autopilot@columbus.timer
autopilot status
journalctl -u bgp-autopilot@columbus
```

It now only reports what it would do. When that looks right for a few days, set `mode = "write"` under `[sessions]` or
`[vms]` in the settings, one at a time. The next run uses it.

## Add a VM

Create it in NetBox in the site's cluster with status `planned`: name (a valid host name), vCPUs, memory, disk, an interface
with its IP addresses. Then set the status to `staged`.

| Optional field | |
|---|---|
| `ssh_public_keys` | one per line. They **replace** the site's default key, they are not added to it. A broken key is an error, not a reason to use the default |
| `vm_template` | another template, by name or VMID (give the token `AutopilotClone` on it) |
| `proxmox_bridge` on the interface | another bridge, out of `allowed_bridges` |
| untagged VLAN, MAC address on the interface | used as they are |

Without any SSH key the VM is not made. It is also refused when the name, VMID or an address is in use, the bridge is
missing or down, or memory or disk would go below the reserve. It looks for used addresses in NetBox and Proxmox only: a
machine that is in neither is not noticed.

If the VM is a BGP customer, add its session as well. It waits until the VM is up; max prefix and filters come from the
session's record and class like for any other.

The VMID is `vmid_base` plus the VM's NetBox id, so one record can never become two VMs, even when the job is killed half
way. An unfinished VM is continued by the next run. If you edit a record while its VM is being built, the VM gets the older
values and you are told.

## By hand

| | |
|---|---|
| `autopilot status` | what is pending, waiting or failed |
| `autopilot approve <id>`, `retry <id>` | |
| `autopilot pause [reason]`, `resume` | a step that is running is finished first |
| `autopilot tick` | one run now |
| `autopilot check` | test settings, tokens and connections |

Everything is in `/var/lib/bgp-autopilot/<site>`: `audit.jsonl` (what was done), `state.json`, `baseline.json`, `backups/`, `runs/`.
**It holds passwords.** Only `shareable.json` of a backup is meant for others, and read it first: secrets are removed by field name
and by pattern, and free text can hide one.

Alerts go to the journal, and to a webhook or mail address if set. A run with a problem ends with an error, so
`systemctl --failed` shows it. The same message is sent once a day at most.

Exit codes: 0 fine, 1 something failed, 2 refused, 75 another run is going.

## Put something back

```sh
autopilot restore --backup <directory> --run /var/lib/bgp-autopilot/<site>/runs/cleanup-....jsonl     # what that run deleted
autopilot restore --backup <directory> --from-site <slug>                                    # a whole site
autopilot restore --backup <directory> --object ipam/prefixes/12
```

Add `--write` to do it. What is there already is found and not made twice. Devices and VMs come back with status `offline`, so
no deploy touches those routers until you set them to `active` (or use `--keep-status`).

What it cannot do:
- **ids are new.** bgp_auto derives tunnel addresses from device ids, so tunnels of a restored router get other addresses. The
  old and new ids are in the `.ids` file next to the log.
- history, creation dates, images, files, users, tokens, scripts and jobs do not come back
- secrets that a plugin does not show in its API (netbox-secrets) are not in the export
- a change to a kept object, such as an ASN that lost its link to a removed site, comes back only with that site

For anything beyond that, restore the database dump.

## More than one site

Copy the settings to `/etc/bgp-autopilot/<name>.toml`, use other names for the token files if they differ, and enable
`bgp-autopilot@<name>.timer`. By hand: `autopilot --site <name> ...`. Give each site its own `vmid_base` if they share a Proxmox cluster.
The service reads the credentials `netbox-timer`, `proxmox`, `ssh-key` and `webhook`; for others add a drop-in with
`LoadCredential=`.

## Use the VM builder elsewhere

`autopilot/proxmox_vm` needs only Python's standard library. `VMSpec` in, `Result` out; its docstring has an example. It
checks the request and the node, clones, configures, starts and waits, and continues after a crash.

## Tests

`tests/run_tests.sh` runs the offline tests. The fake Proxmox checks every call against the parameter list of the real API
(taken from pve-docs 9.3.1) and fails on any call the job must not make.

Two more need something real:

```sh
sudo tests/autopilot/live_frr.py -v        # new session, approval, hand edit, removal on a real FRR in a namespace, 6 minutes
tests/autopilot/live_netbox.py -v          # against an empty throwaway NetBox on 127.0.0.1; the file says what it needs
```

Last run against NetBox 4.6.10 with netbox-routing 0.5.0, NetBox 4.7.8 with netbox-routing 1.0.0, and FRR 8.4.4.

**Not tested:** a real Proxmox. The VM calls, the token's rights and the template script follow the documentation and were
only run against stand-ins, so try them with one test VM first. Also not tested: the systemd units on a running system, a
real bgpq4 lookup, SSH to the router, and VMs with IPv6 only.
