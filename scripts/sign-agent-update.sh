#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
if [[ $# != 2 ]]; then
    printf 'Usage: %s SIGNING_KEY INSTALLER_SCRIPT\n' "$0" >&2
    exit 64
fi
installer=$2
version=$(sed -n '2s/^# Wulfwall agent release //p' "$installer")
if [[ ! "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
    printf 'Export a versioned Wulfwall agent installer first.\n' >&2
    exit 65
fi
sh -n "$installer"
signature=$(ssh-keygen -Y sign -f "$1" -n wulfwall-agent@wulfwall.marinic.eu < "$installer" | base64 -w 0)
output="wulfwall-agent-v$version.signed"
if (( ${#signature} + 1 + $(wc -c < "$installer") > 262144 )); then
    printf 'Signed bundle exceeds 256 KiB.\n' >&2
    exit 65
fi
(set -o noclobber; { printf '%s\n' "$signature"; cat -- "$installer"; } > "$output")
printf '%s\n' "$output"
