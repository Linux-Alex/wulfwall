#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077

state=/etc/wulfwall-signed-updates
ctl=/usr/local/lib/wulfwall/ctl
namespace=wulfwall-agent@wulfwall.marinic.eu

fail() { printf '%s\n' "$1" >&2; exit 1; }
stable_version() { printf '%s\n' "$1" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; }

[ "$(id -u)" -eq 0 ] || fail 'The signed updater must run through sudo.'
[ "$#" -eq 1 ] && [ "$1" = install ] || fail 'The signed updater accepts only install, with a bundle on standard input.'
[ -r "$state/allowed_signers" ] || fail 'No agent release signer is configured.'
[ -x "$ctl" ] || fail 'Bootstrap the Wulfwall agent before installing an update.'

stage=$(mktemp -d "$state/.incoming.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
timeout 30 head -c 262145 > "$stage/bundle" || fail 'Timed out reading the signed bundle.'
[ "$(wc -c < "$stage/bundle")" -le 262144 ] || fail 'Signed bundle exceeds 256 KiB.'
head -n 1 "$stage/bundle" | base64 -d > "$stage/signature" || fail 'Invalid signature encoding.'
tail -n +2 "$stage/bundle" > "$stage/update.sh"

exec 9>"$state/lock"
flock -n 9 || fail 'A signed agent update or signer setup is already running.'
ssh-keygen -Y verify -f "$state/allowed_signers" -I wulfwall-release -n "$namespace" \
    -s "$stage/signature" < "$stage/update.sh" >/dev/null 2>&1 || fail 'Agent release signature rejected.'

header=$(sed -n '2p' "$stage/update.sh")
version=${header#\# Wulfwall agent release }
stable_version "$version" || fail 'Signed bundle is missing a stable agent release version.'
current=$($ctl version)
current=${current%% *}
stable_version "$current" || fail 'Use an administrator update to bring this legacy agent up to date first.'
dpkg --compare-versions "$version" gt "$current" || fail "Agent $current is already at or above release $version."
if [ -f "$state/highest" ]; then
    highest=$(cat "$state/highest")
    stable_version "$highest" || fail 'The recorded signed agent version is invalid.'
    dpkg --compare-versions "$version" ge "$highest" || fail "Agent release $version is older than previously accepted release $highest."
fi

sh -n "$stage/update.sh" || fail 'Signed installer did not pass the shell syntax check.'
printf '%s\n' "$version" > "$stage/highest"
mv -f -- "$stage/highest" "$state/highest"
sh "$stage/update.sh" </dev/null
installed=$($ctl version)
[ "${installed%% *}" = "$version" ] || fail 'Installer returned without installing the signed version.'
