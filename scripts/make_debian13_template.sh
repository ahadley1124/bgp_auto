#!/bin/bash
# Build the Debian 13 cloud-init template on a Proxmox VE node. Run it there, as root. It refuses to touch an existing VMID.
#
#   make_debian13_template.sh --storage local-zfs --bridge vmbr0 [--vmid 9000] [--name debian-13] [--sha512 HEX]
#
# The image comes from cloud.debian.org and is only used when its SHA-512 matches: the one in Debian's list next to it,
# and the one you give with --sha512, if you do. Logins are by SSH key only, and the template itself holds no key.
set -euo pipefail

BASE=${DEBIAN_CLOUD_URL:-https://cloud.debian.org/images/cloud/trixie/latest}
IMAGE=debian-13-genericcloud-amd64.qcow2
VMID=9000 NAME=debian-13 STORAGE="" BRIDGE="" SHA="" SNIPPETS=local
SNIPPET_DIR=${SNIPPET_DIR:-/var/lib/vz/snippets}

die() { echo "make_debian13_template: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    [ $# -ge 2 ] || die "$1 needs a value"
    case $1 in
        --vmid) VMID=$2 ;;
        --name) NAME=$2 ;;
        --storage) STORAGE=$2 ;;
        --bridge) BRIDGE=$2 ;;
        --sha512) SHA=$2 ;;
        *) die "unknown option $1" ;;
    esac
    shift 2
done
[ -n "$STORAGE" ] && [ -n "$BRIDGE" ] || die "--storage and --bridge are required"
[[ $VMID =~ ^[1-9][0-9]{2,8}$ ]] || die "bad --vmid"
[[ $NAME =~ ^[a-z0-9][a-z0-9-]*$ ]] || die "bad --name"
[ -z "$SHA" ] || [[ $SHA =~ ^[0-9a-f]{128}$ ]] || die "--sha512 must be 128 hex digits"
command -v qm >/dev/null || die "qm not found: run this on the Proxmox node"
if qm status "$VMID" >/dev/null 2>&1; then die "VMID $VMID exists already; nothing was changed"; fi
if pct status "$VMID" >/dev/null 2>&1; then die "VMID $VMID exists already (a container); nothing was changed"; fi

work=$(mktemp -d /var/tmp/debian13.XXXXXX)
trap 'rm -rf "$work"' EXIT
echo "Downloading $BASE/$IMAGE"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' -o "$work/SHA512SUMS" "$BASE/SHA512SUMS"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' -o "$work/$IMAGE" "$BASE/$IMAGE"
want=$(awk -v f="$IMAGE" '$2 == f || $2 == "*" f {print $1}' "$work/SHA512SUMS")
[[ $want =~ ^[0-9a-f]{128}$ ]] || die "no checksum for $IMAGE in Debian's list"
have=$(sha512sum "$work/$IMAGE" | cut -d' ' -f1)
[ "$have" = "$want" ] || die "CHECKSUM MISMATCH: the image is not the one Debian lists. Nothing was made"
[ -z "$SHA" ] || [ "$have" = "$SHA" ] || die "CHECKSUM MISMATCH with --sha512. Nothing was made"
echo "Checksum verified: $have"

# First boot of every clone: install the guest agent (the autopilot asks it whether the VM is up), no password logins.
mkdir -p "$SNIPPET_DIR"
cat > "$SNIPPET_DIR/bgp-autopilot-vendor.yaml" <<'EOF'
#cloud-config
ssh_pwauth: false
disable_root: true
package_update: true
packages: [qemu-guest-agent]
runcmd:
  - [systemctl, enable, --now, qemu-guest-agent]
EOF
have_snippets=$(pvesm status --content snippets 2>/dev/null | awk -v s="$SNIPPETS" 'NR > 1 && $1 == s {print "yes"}')
[ "$have_snippets" = yes ] ||
    die "storage '$SNIPPETS' does not allow snippets. Look at its content with 'pvesm status' and 'cat /etc/pve/storage.cfg', then add snippets to it: pvesm set $SNIPPETS --content <what it has now>,snippets"

qm create "$VMID" --name "$NAME" --description "Debian 13 cloud image, sha512 $have" --ostype l26 --cpu host --cores 1 --memory 1024 \
    --net0 "virtio,bridge=$BRIDGE,firewall=1" --scsihw virtio-scsi-single --serial0 socket --vga serial0 --agent enabled=1 \
    --scsi0 "$STORAGE:0,import-from=$work/$IMAGE,discard=on,iothread=1" --ide2 "$STORAGE:cloudinit" --boot order=scsi0 \
    --cicustom "vendor=$SNIPPETS:snippets/bgp-autopilot-vendor.yaml"
qm template "$VMID"
echo "Template $NAME is VMID $VMID on $STORAGE."
