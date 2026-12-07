#!/usr/bin/env bash
# Wulfwall — live nftables backend test inside an isolated network namespace.
#
# Creates a throw-away user+network namespace (no root needed on the host), brings up
# two veth pairs and a bridge, then runs the backend test suite there. Nothing outside
# the namespace is touched: no host firewall rule, no host interface, no host route.
#
# Usage: nftables_namespace.sh [path-to-tst_nftables_backend]
# Exit codes: 0 pass, 1 failure, 77 skipped (namespace support unavailable).
set -uo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
binary="${1:-${repo_root}/build/debug/tests/tst_nftables_backend}"

if [[ ! -x "${binary}" ]]; then
    echo "cannot find ${binary}; build the tests first (cmake --build --preset debug)"
    exit 1
fi
if ! command -v unshare >/dev/null 2>&1; then
    echo "unshare not available; skipping the live backend test"
    exit 77
fi
if ! unshare -rn true >/dev/null 2>&1; then
    echo "unprivileged user+network namespaces are disabled; skipping"
    exit 77
fi
if ! command -v nft >/dev/null 2>&1; then
    echo "nft not installed; skipping the live backend test"
    exit 77
fi

echo "== running the live backend test inside a throw-away network namespace"
unshare -rn bash -c '
set -uo pipefail
ip link add wwtest-a type veth peer name wwtest-b >/dev/null 2>&1 || true
ip link set wwtest-a up >/dev/null 2>&1 || true
ip link set wwtest-b up >/dev/null 2>&1 || true
ip link add wwbr0 type bridge >/dev/null 2>&1 || true
ip link set wwbr0 up >/dev/null 2>&1 || true
ip addr add 10.99.0.1/24 dev wwtest-a >/dev/null 2>&1 || true
# The backend verifies the declaration against /proc/self/ns/net before it acts, so
# the identity is read here, inside the namespace, and handed to the test.
export WULFWALL_NFT_TESTS=1
export WULFWALL_NFT_NS_ID="$(readlink /proc/self/ns/net)"
export QT_QPA_PLATFORM=offscreen
echo "== namespace identity: $WULFWALL_NFT_NS_ID"
exec "$1"
' bash "${binary}"
status=$?
echo "== live backend test exit status: ${status}"
exit "${status}"
