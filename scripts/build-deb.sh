#!/usr/bin/env bash
# Wulfwall — build a Debian package.
#
# Configures the release preset, builds it, and asks CPack for a .deb. The package is
# written inside the build tree, so nothing on the system is touched and nothing has to be
# installed to build it.
#
# Usage: scripts/build-deb.sh [--output DIR]
# Prints the path of the produced .deb on the last line.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
output_dir=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --output) output_dir="${2:-}"; shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

echo "== configure (release)"
cmake --preset release

echo "== build"
cmake --build --preset release

echo "== package"
target_dir="${output_dir}"
if [[ -z "$target_dir" ]]; then
    target_dir="${repo_root}/build/release"
else
    mkdir -p "$target_dir"
fi
cpack --config "${repo_root}/build/release/CPackConfig.cmake" -G DEB -B "$target_dir"

deb="$(ls -t "$target_dir"/*.deb 2>/dev/null | sed -n '1p')"
if [[ -z "$deb" ]]; then
    echo "packaging produced no .deb" >&2
    exit 1
fi
echo "== package summary"
dpkg-deb -I "$deb" | sed -n '1,25p'
echo "== files (first 24)"
dpkg-deb -c "$deb" | awk 'NR <= 24 {print $6}'
echo "$deb"
