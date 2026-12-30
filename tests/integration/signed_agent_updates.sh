#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
if [ "${1:-}" != in-namespace ]; then
    for tool in unshare ssh-keygen dpkg visudo flock timeout; do
        command -v "$tool" >/dev/null || { echo "Missing $tool"; exit 77; }
    done
    unshare -Ur true 2>/dev/null || { echo 'User namespaces unavailable'; exit 77; }
    exec unshare -Ur "$0" in-namespace "$@"
fi
shift
cli=$1
source_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../../scripts" && pwd)
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
mkdir -p "$root/lib" "$root/libexec" "$root/sudoers.d"
rewrite_paths() {
    sed -e "s#/usr/local/lib/wulfwall#$root/lib#g" \
        -e "s#/etc/wulfwall-signed-updates#$root/state#g" \
        -e "s#/usr/local/libexec#$root/libexec#g" \
        -e "s#/etc/sudoers.d#$root/sudoers.d#g" \
        -e "s#/run/wulfwall-agent-update.lock#$root/legacy.lock#g" \
        -e "s#/var/lib/wulfwall-agent-updates#$root/backups#g"
}
rewrite_paths < "$source_dir/enable-signed-agent-updates.sh" > "$root/enable-signed-agent-updates.sh"
rewrite_paths < "$source_dir/wulfwall-agent-updater.sh" > "$root/wulfwall-agent-updater.sh"
printf '#!/bin/sh\necho "0.0.1 (agent revision 1)"\n' > "$root/lib/ctl"
chmod +x "$root/lib/ctl"
ssh-keygen -q -t ed25519 -N '' -f "$root/trusted"
ssh-keygen -q -t ed25519 -N '' -f "$root/other"
# Provision a narrow sudoers rule for an existing unprivileged user. Its files
# remain inside the fixture. The root-mapped test invokes the verifier directly.
sh "$root/enable-signed-agent-updates.sh" "$root/trusted.pub" nobody
cd "$root"
"$cli" agent-update-installer | rewrite_paths > update.sh
version=$(sed -n '2s/^# Wulfwall agent release //p' update.sh)
signed=$("$source_dir/sign-agent-update.sh" "$root/trusted" update.sh)
updater="$root/libexec/wulfwall-agent-updater"
verify_failure() {
    if "$updater" install < "$1" > result 2>&1; then
        echo "Unexpectedly accepted $1" >&2
        exit 1
    fi
    grep -F "$2" result
}
cp "$signed" altered.signed
printf '\n# changed after signing\n' >> altered.signed
verify_failure altered.signed 'signature rejected'
mkdir other-bundle
(cd other-bundle && "$source_dir/sign-agent-update.sh" "$root/other" ../update.sh)
verify_failure "other-bundle/$signed" 'signature rejected'
"$updater" install < "$signed"
test "$(cat "$root/state/highest")" = "$version"
test "$("$root/lib/ctl" version)" = "$version (agent revision 1)"
test -f "$(find "$root/backups" -name ctl -print -quit)"
verify_failure "$signed" 'already at or above release'
printf '#!/bin/sh\necho "0.0.1 (agent revision 1)"\n' > "$root/lib/ctl"
sed '2c# Wulfwall agent release 0.0.2' update.sh > old.sh
older=$("$source_dir/sign-agent-update.sh" "$root/trusted" old.sh)
verify_failure "$older" 'older than previously accepted'

# The administrator installer must enroll the packaged key on an existing node,
# while preserving a signer that the administrator previously configured.
printf 'nobody ALL=(root) NOPASSWD: %s/lib/ctl\n' "$root" > "$root/sudoers.d/wulfwall-agent"
"$cli" agent-update-installer nobody | rewrite_paths > admin-update.sh
cp "$root/state/allowed_signers" expected-signer
sh admin-update.sh > result
grep -F 'Kept the existing signed updater configuration' result
cmp expected-signer "$root/state/allowed_signers"
test "$(cat "$root/state/highest")" = "$version"
rm -- "$root/state/allowed_signers" "$root/state/highest" "$root/sudoers.d/wulfwall-signed-update" "$updater"
sh admin-update.sh > result
grep -F 'Signed agent updates enabled for nobody' result
official_key=$(awk 'NR == 1 { print $1, $2 }' "$source_dir/../packaging/wulfwall-agent-release.pub")
grep -F "$official_key" "$root/state/allowed_signers"
grep -Fx "nobody ALL=(root) NOPASSWD: $updater install" "$root/sudoers.d/wulfwall-signed-update"
sh admin-update.sh > result
grep -F 'Signed agent updates are already enabled for nobody' result
printf 'Verified signed installation, version checks, and automatic administrator enrollment.\n'
