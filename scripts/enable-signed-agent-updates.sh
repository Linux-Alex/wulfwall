#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077

fail() { printf '%s\n' "$1" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || fail 'Run this once as an administrator with sudo.'
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || fail 'Usage: enable-signed-agent-updates.sh RELEASE_PUBLIC_KEY [AGENT_USER]'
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
install -d -o root -g root -m 0755 -- /usr/local/libexec
install -o root -g root -m 0755 -- "$source_dir/wulfwall-agent-updater.sh" "$updater"
mv -f -- "$stage/signers" "$state/allowed_signers"
install -o root -g root -m 0440 -- "$stage/sudoers" /etc/sudoers.d/wulfwall-signed-update
printf 'Signed agent updates enabled for %s.\n' "$agent"
