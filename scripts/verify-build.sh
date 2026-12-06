#!/usr/bin/env bash
# Wulfwall — local verification script.
#
# Configures, builds, runs the automated tests, then renders every GUI page to
# PNG so a layout regression is visible without opening a window. Rendered pages
# are written outside the repository unless a directory is given.
#
# Usage: scripts/verify-build.sh [--asan] [--screenshots DIR]
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
build_dir="${repo_root}/build/verify"
screenshot_dir=""
use_asan=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --asan) use_asan=1; shift ;;
        --screenshots) screenshot_dir="${2:-}"; shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

sanitizer_flag="OFF"
if [[ "${use_asan}" -eq 1 ]]; then
    sanitizer_flag="ON"
    build_dir="${repo_root}/build/verify-asan"
fi

echo "== configure (${build_dir})"
cmake -S "${repo_root}" -B "${build_dir}" -G Ninja \
    -DCMAKE_BUILD_TYPE=Debug \
    -DWULFWALL_BUILD_GUI=ON \
    -DWULFWALL_BUILD_CLI=ON \
    -DWULFWALL_BUILD_TESTS=ON \
    -DWULFWALL_ENABLE_SANITIZERS="${sanitizer_flag}"

echo "== build"
cmake --build "${build_dir}"

echo "== test"
ctest --test-dir "${build_dir}" --output-on-failure

if [[ -n "${screenshot_dir}" ]]; then
    echo "== render pages into ${screenshot_dir}"
    mkdir -p "${screenshot_dir}"
    data_dir="$(mktemp -d)"
    QT_QPA_PLATFORM=offscreen WULFWALL_DATA_DIR="${data_dir}" \
        "${build_dir}/src/frontends/gui/wulfwall-gui" --capture-pages "${screenshot_dir}"
    rm -rf "${data_dir}"
fi

echo "== smoke check the CLI"
data_dir="$(mktemp -d)"
WULFWALL_DATA_DIR="${data_dir}" "${build_dir}/src/frontends/cli/wulfwall" status
rm -rf "${data_dir}"

echo "verify-build: ok"
