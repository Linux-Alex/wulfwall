#!/usr/bin/env bash
# Wulfwall — a small real machine for testing remote management.
#
# A container shares the host kernel, so it cannot exercise a reboot, systemd units or a
# boot-time ruleset. This script builds a throw-away Ubuntu cloud VM on the machine's own
# KVM/libvirt instead: full kernel, systemd, sshd with password login, and a snapshot we
# can throw away. It is the fixture for anything that has to survive a boot, and it is a
# genuinely separate machine for the SSH transport.
#
# Usage:
#   vm-lab.sh up        create and start (prints the address and host key)
#   vm-lab.sh down      destroy the domain and delete its disk
#   vm-lab.sh ip        print the guest address
#   vm-lab.sh ssh [cmd] run over ssh from the host (lab/labpass)
#   vm-lab.sh console   serial console (virsh console)
#   vm-lab.sh snapshot  take a named snapshot of the clean state
#   vm-lab.sh revert    return to the clean state
#
# Requires: KVM, libvirt with the default network, virt-install, qemu-img. No sudo.
set -uo pipefail

domain="wulfwall-vm-lab"
# qemu:///system runs qemu as the libvirt-qemu user, which cannot read $HOME (mode 0700).
# /var/tmp is world-traversable and survives a reboot, so the images live there instead.
cache_dir="${WULFWALL_VM_CACHE:-/var/tmp/wulfwall-vm-cache}"
work_dir="${WULFWALL_VM_DIR:-/var/tmp/wulfwall-vm}"
image_url="https://cloud-images.ubuntu.com/minimal/releases/noble/release/ubuntu-24.04-minimal-cloudimg-amd64.img"
base_image="$cache_dir/${image_url##*/}"
overlay="$work_dir/$domain.qcow2"
user_data="$work_dir/user-data.yaml"
snapshot="clean"

libvirt_ok() {
    command -v virsh >/dev/null 2>&1 && virsh --connect qemu:///system domstate "$domain" >/dev/null 2>&1
        true
}

domain_exists() { virsh --connect qemu:///system dominfo "$domain" >/dev/null 2>&1; }

domain_ip() {
    # The DHCP lease is authoritative; the guest asks for one on the libvirt network.
    for _ in $(seq 1 60); do
        local addr
        addr="$(virsh --connect qemu:///system domifaddr "$domain" --source lease 2>/dev/null \
            | awk '/ipv4/ {print $4}' | cut -d/ -f1 | head -1)"
        if [[ -n "$addr" ]]; then
            echo "$addr"
            return 0
        fi
        sleep 2
    done
    return 1
}

wait_for_ssh() {
    local addr="$1"
    for _ in $(seq 1 90); do
        if (exec 3<>"/dev/tcp/$addr/22") 2>/dev/null; then
            exec 3<&- 2>/dev/null
            return 0
        fi
        sleep 2
    done
    return 1
}

write_user_data() {
    mkdir -p "$work_dir"
    cat > "$user_data" <<'CLOUD_CONFIG'
#cloud-config
# A laboratory account with the password an operator would have. sudo asks for it, so the
# password bootstrap is exercised exactly as it would be on a real server.
users:
  - default
  - name: lab
    groups: [sudo]
    shell: /bin/bash
    lock_passwd: false
    plain_text_passwd: labpass
ssh_pwauth: true
# A normal Ubuntu install maps its own host name in /etc/hosts. Without that, sudo tries
# to resolve the name over DNS on every invocation -- and a firewall that denies DNS makes
# every sudo command hang or fail.
manage_etc_hosts: true
chpasswd:
  expire: false
package_update: false
packages:
  - nftables
  - iptables
  - sudo
  - openssh-server
runcmd:
  - [ systemctl, enable, --now, ssh ]
CLOUD_CONFIG
}

ensure_base_image() {
    mkdir -p "$cache_dir"
    if [[ -s "$base_image" ]]; then
        echo "using cached image $base_image"
        return 0
    fi
    echo "downloading $image_url"
    curl -fL --retry 3 -o "$base_image.part" "$image_url" || { rm -f "$base_image.part"; return 1; }
    mv "$base_image.part" "$base_image"
}

case "${1:-up}" in
up)
    command -v virt-install >/dev/null 2>&1 || { echo "virt-install is missing" >&2; exit 77; }
    [[ -r /dev/kvm ]] || { echo "/dev/kvm is not readable; KVM acceleration is unavailable" >&2; exit 77; }
    virsh --connect qemu:///system net-info default >/dev/null 2>&1 \
        || { echo "the libvirt 'default' network is not available" >&2; exit 77; }

    ensure_base_image || exit 1
    write_user_data
    mkdir -p "$work_dir"
    # The libvirt-qemu user needs to traverse and read these paths.
    chmod 0755 "$cache_dir" "$work_dir"
    chmod 0644 "$base_image" 2>/dev/null || true

    if domain_exists; then
        echo "destroying the previous domain"
        virsh --connect qemu:///system destroy "$domain" >/dev/null 2>&1
        virsh --connect qemu:///system undefine "$domain" --nvram >/dev/null 2>&1
    fi
    rm -f "$overlay"
    # A copy-on-write overlay: the 350 MB base image is never modified, so a clean start
    # costs a new 200 KB file instead of a new download.
    qemu-img create -q -f qcow2 -F qcow2 -b "$base_image" "$overlay" 12G || exit 1
    chmod 0644 "$overlay"

    virt-install --connect qemu:///system \
        --name "$domain" \
        --memory 1024 --vcpus 2 \
        --disk path="$overlay",format=qcow2,bus=virtio \
        --network network=default,model=virtio \
        --os-variant ubuntu24.04 \
        --cloud-init user-data="$user_data" \
        --graphics none --noautoconsole --import --quiet || exit 1

    addr="$(domain_ip)" || { echo "the guest did not obtain an address" >&2; exit 1; }
    echo "guest address: $addr"
    wait_for_ssh "$addr" || { echo "sshd did not come up in the guest" >&2; exit 1; }
    echo "sshd is up"
    echo "host key: $(ssh-keyscan -T 5 "$addr" 2>/dev/null | grep 'ssh-ed25519' \
        | ssh-keygen -lf - -E sha256 | awk '{print $2}')"
    echo "connect with: $0 ssh"
    ;;
down)
    if domain_exists; then
        virsh --connect qemu:///system destroy "$domain" >/dev/null 2>&1
        virsh --connect qemu:///system undefine "$domain" --nvram >/dev/null 2>&1
    fi
    rm -f "$overlay" "$user_data"
    echo "vm lab removed"
    ;;
ip)
    domain_ip
    ;;
ssh)
    # Never prompt: the agent key installed by "wulfwall nodes bootstrap" is used, with
    # BatchMode and public-key-only authentication. An interactive password prompt from a
    # script would hang a test run, which is exactly what happened once here.
    shift
    addr="$(domain_ip)" || { echo "no address" >&2; exit 1; }
    key="${WULFWALL_VM_KEY:-}"
    if [[ -z "$key" ]]; then
        state="${WULFWALL_STATE_DIR:-${WULFWALL_DATA_DIR:+${WULFWALL_DATA_DIR}/state}}"
        if [[ -n "$state" && -d "$state/ssh" ]]; then
            key="$(ls "$state"/ssh/*.key 2>/dev/null | head -1)"
        fi
    fi
    args=(-o BatchMode=yes -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no
          -o PreferredAuthentications=publickey -o StrictHostKeyChecking=no
          -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
    if [[ -n "$key" ]]; then
        exec ssh "${args[@]}" -i "$key" wulfwall-agent@"$addr" "$@"
    fi
    echo "no agent key found (run 'wulfwall nodes bootstrap' first, or set WULFWALL_VM_KEY)" >&2
    exit 1
    ;;
console)
    exec virsh --connect qemu:///system console "$domain"
    ;;
snapshot)
    virsh --connect qemu:///system snapshot-create-as "$domain" "$snapshot" \
        --description "clean state after first boot" >/dev/null && echo "snapshot $snapshot taken"
    ;;
revert)
    virsh --connect qemu:///system snapshot-revert "$domain" "$snapshot" >/dev/null \
        && echo "reverted to $snapshot"
    ;;
*)
    echo "usage: vm-lab.sh up|down|ip|ssh|console|snapshot|revert" >&2
    exit 64
    ;;
esac