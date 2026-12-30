#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077

fail() { printf '%s\n' "$1" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || fail 'Run this once as an administrator with sudo.'
if_unconfigured=false
if [ "${1:-}" = --if-unconfigured ]; then
    if_unconfigured=true
    shift
fi
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || fail 'Usage: enable-signed-agent-updates.sh [--if-unconfigured] RELEASE_PUBLIC_KEY [AGENT_USER]'
agent=${2:-wulfwall-agent}
printf '%s\n' "$agent" | grep -Eq '^[a-z_][a-z0-9_-]*$' || fail 'Invalid agent username.'
[ "$(id -u "$agent")" -ne 0 ] || fail 'Select an existing unprivileged agent account.'
[ -x /usr/local/lib/wulfwall/ctl ] || fail 'Bootstrap the agent before enabling signed updates.'
for tool in ssh-keygen dpkg visudo flock timeout; do
    command -v "$tool" >/dev/null || fail "Missing dependency: $tool."
done

source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
state=/etc/wulfwall-signed-updates
updater=/usr/local/libexec/wulfwall-agent-updater
sudo_rule=/etc/sudoers.d/wulfwall-signed-update
install -d -o root -g root -m 0700 -- "$state"
stage=$(mktemp -d "$state/.setup.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
head -c 16384 -- "$1" | awk 'NR == 1 && $1 == "ssh-ed25519" && $2 ~ /^[A-Za-z0-9+\/=]+$/ { print $1, $2 }' > "$stage/key.pub"
ssh-keygen -lf "$stage/key.pub" || fail 'Use an OpenSSH Ed25519 public key for release signing.'
printf 'wulfwall-release namespaces="wulfwall-agent@wulfwall.marinic.eu" %s\n' "$(cat "$stage/key.pub")" > "$stage/signers"
printf '%s ALL=(root) NOPASSWD: %s install\n' "$agent" "$updater" > "$stage/sudoers"
visudo -c -q -f "$stage/sudoers" || fail 'The signed updater sudoers rule failed validation.'

exec 9>"$state/lock"
flock -n 9 || fail 'A signed agent update or signer setup is already running.'
if "$if_unconfigured"; then
    if cmp -s -- "$stage/signers" "$state/allowed_signers" &&
        cmp -s -- "$stage/sudoers" "$sudo_rule" && [ -x "$updater" ]; then
        printf 'Signed agent updates are already enabled for %s.\n' "$agent"
        exit 0
    fi
    if { [ -e "$state/allowed_signers" ] && ! cmp -s -- "$stage/signers" "$state/allowed_signers"; } ||
        { [ -e "$sudo_rule" ] && ! cmp -s -- "$stage/sudoers" "$sudo_rule"; } ||
        { [ -e "$updater" ] && ! cmp -s -- "$source_dir/wulfwall-agent-updater.sh" "$updater"; } ||
        [ -L "$state/allowed_signers" ] || [ -L "$sudo_rule" ] || [ -L "$updater" ]; then
        printf 'Kept the existing signed updater configuration. See the One-click setup guide to review it.\n'
        exit 0
    fi
fi
install -d -o root -g root -m 0755 -- /usr/local/libexec
install -o root -g root -m 0755 -- "$source_dir/wulfwall-agent-updater.sh" "$updater"
mv -f -- "$stage/signers" "$state/allowed_signers"
install -o root -g root -m 0440 -- "$stage/sudoers" "$sudo_rule"
printf 'Signed agent updates enabled for %s.\n' "$agent"
