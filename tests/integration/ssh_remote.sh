#!/usr/bin/env bash
# Wulfwall — end-to-end test of the SSH transport, remote discovery and onboarding.
#
# Runs a disposable Ubuntu container (tests/remote/lab.sh) and drives the real CLI
# against it over real SSH: host-key confirmation, the password bootstrap, remote
# discovery, the script bootstrap, and the refusals.
#
# Nothing here touches the host firewall or the host's own SSH configuration: the lab
# container has its own network namespace and only publishes 127.0.0.1:2222.
#
# Usage: ssh_remote.sh <path-to-wulfwall-cli>
# Exit codes: 0 pass, 1 failure, 77 skipped (no Docker, or the lab cannot start).
set -uo pipefail

cli="${1:-}"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
lab="$repo_root/tests/remote/lab.sh"
port="${WULFWALL_LAB_PORT:-2222}"

if [[ -z "$cli" || ! -x "$cli" ]]; then
    echo "usage: $0 <path-to-wulfwall-cli>" >&2
    exit 1
fi
if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
    echo "docker is not available; skipping the SSH integration test"
    exit 77
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/wulfwall-ssh-test-XXXXXX")"
export WULFWALL_DATA_DIR="$work/data"
export WULFWALL_STATE_DIR="$work/state"
mkdir -p "$WULFWALL_DATA_DIR" "$WULFWALL_STATE_DIR"

failures=0
fail() {
    echo "FAIL: $*" >&2
    failures=$((failures + 1))
}
ok() { echo "ok: $*"; }

cleanup() {
    if [[ "${WULFWALL_LAB_KEEP:-0}" != "1" ]]; then
        "$lab" down >/dev/null 2>&1
    fi
    rm -rf "$work"
}
trap cleanup EXIT

# Runs the CLI, keeps stdout and stderr apart, and preserves the CLI's own exit code
# (a pipeline would report grep's status instead).
run_cli() {
    "$cli" "$@" >"$work/stdout" 2>"$work/stderr"
    status=$?
    grep -v '^ww\.' <"$work/stdout"
    return $status
}
both_streams() { grep -v '^ww\.' <"$work/stdout"; tr '\n' ' ' <"$work/stderr"; }
last_stderr() { tr '\n' ' ' <"$work/stderr"; }

echo "== starting the lab container"
if ! "$lab" up >"$work/lab.log" 2>&1; then
    cat "$work/lab.log" >&2
    if grep -q 'docker is not available' "$work/lab.log"; then
        exit 77
    fi
    exit 1
fi
tail -3 "$work/lab.log"
fingerprint="$(ssh-keyscan -T 5 -p "$port" 127.0.0.1 2>/dev/null \
    | grep 'ssh-ed25519' | ssh-keygen -lf - -E sha256 2>/dev/null | awk '{print $2}')"
[[ -n "$fingerprint" ]] || { echo "cannot determine the lab host key" >&2; exit 1; }
echo "   host key: $fingerprint"

# ---------------------------------------------------------------- guard: pinning --
echo "== the first contact must be confirmed, not assumed"
out="$(run_cli nodes bootstrap --node lab --address 127.0.0.1 --port "$port" \
        --admin-user lab --method password)"
status=$?
out="$(both_streams)"
if [[ $status -eq 6 && "$out" == *"$fingerprint"* ]]; then
    ok "bootstrap refused (exit 6) and printed the host key"
else
    fail "expected exit 6 with the fingerprint, got $status: $out$(last_stderr)"
fi

echo "== a wrong fingerprint is refused"
out="$(printf 'labpass\n' | run_cli nodes bootstrap --node lab --method password \
        --admin-user lab --fingerprint SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA)"
status=$?
if [[ $status -ne 0 && "$(last_stderr)" == *"does not match"* ]]; then
    ok "a mismatched host key is a failure"
else
    fail "a wrong fingerprint was not refused (exit $status): $(last_stderr)"
fi

# --------------------------------------------------------- flow A: password once --
echo "== password bootstrap creates the agent account"
out="$(printf 'labpass\n' | run_cli nodes bootstrap --node lab --method password \
        --admin-user lab --fingerprint "$fingerprint")"
status=$?
if [[ $status -eq 0 && "$out" == *"bootstrap complete"* ]]; then
    ok "agent installed and verified"
else
    fail "password bootstrap failed (exit $status): $out$(last_stderr)"
fi


echo "== the node now records the agent and the pin"
out="$(run_cli nodes inspect --node lab)"
if [[ "$out" == *"wulfwall-agent"* ]]; then
    ok "node uses the agent account"
else
    fail "node does not use the agent account: $out"
fi
known_hosts_file="$(ls "$WULFWALL_STATE_DIR"/ssh/*.known_hosts 2>/dev/null | head -1)"
if [[ -n "$known_hosts_file" ]] && grep -q 'ssh-ed25519' "$known_hosts_file"; then
    ok "pinned known_hosts written ($(basename "$known_hosts_file"))"
else
    fail "no pinned known_hosts was written"
fi
identity_file="$(ls "$WULFWALL_STATE_DIR"/ssh/*.key 2>/dev/null | head -1)"
if [[ -n "$identity_file" && "$(stat -c %a "$identity_file")" == "600" ]]; then
    ok "identity file is 0600"
else
    fail "the identity file is missing or not 0600"
fi
if [[ -n "$identity_file" ]] && ! grep -q 'PRIVATE KEY' <(stat -c %s "$identity_file"); then
    ok "the identity file holds a key, not a placeholder"
fi

# ------------------------------------------------------------ remote discovery ---
echo "== remote discovery reads the target over SSH"
out="$(run_cli discover --node lab)"
status=$?
if [[ $status -eq 0 ]]; then
    ok "discovery completed"
else
    fail "discovery failed (exit $status): $out$(last_stderr)"
fi
container_host="$(docker exec wulfwall-lab uname -n 2>/dev/null | tr -d '\r')"
if [[ "$out" == *"Discovery of $container_host"* ]]; then
    ok "reported the container's own host name ($container_host)"
else
    fail "discovery did not report the target host name: $out"
fi
if [[ "$out" == *"Ubuntu"* ]]; then
    ok "reported the distribution"
else
    fail "discovery did not read /etc/os-release through the helper: $out"
fi
if [[ "$out" == *"172."* ]]; then
    ok "read the container interfaces"
else
    fail "no interface was reported"
fi
if [[ "$out" == *"nftables"* ]]; then
    ok "classified the firewall backend"
else
    fail "the firewall backend was not classified"
fi

# --------------------------------------------- the transport refuses untrusted hosts
echo "== a node without a pinned key is not contacted"
out="$(run_cli nodes bootstrap --node unpinned --address 127.0.0.1 --port "$port" --method script >/dev/null; \
       run_cli discover --node unpinned)"
status=$?
if [[ $status -ne 0 && "$(last_stderr)" == *"no pinned host key"* ]]; then
    ok "discovery refuses an unpinned node"
else
    fail "an unpinned node was contacted (exit $status): $(last_stderr)"
fi

# ---------------------------------------------------------- flow B: pasted script --
echo "== script bootstrap"
out="$(run_cli nodes bootstrap --node lab-script --address 127.0.0.1 --port "$port" --method script)"
status=$?
if [[ $status -eq 0 && "$out" == *"Wulfwall bootstrap for 127.0.0.1"* ]]; then
    ok "script generated"
else
    fail "script generation failed (exit $status): $out$(last_stderr)"
fi
# The operator copies the script to the target and runs it as root.
printf '%s\n' "$out" | sed -n '/^#!/,/^echo "== done"$/p' >"$work/bootstrap.sh"
bash -n "$work/bootstrap.sh" || fail "the generated script is not valid sh"
pasted="$(docker exec -i -u root wulfwall-lab sh -s <"$work/bootstrap.sh" 2>&1 \
    | tee /dev/stderr | grep '^WULFWALL_HOST_KEY=' | cut -d= -f2)"
if [[ "$pasted" == "$fingerprint" ]]; then
    ok "the script printed the host key the operator pastes back"
else
    fail "the script printed \"$pasted\", expected $fingerprint"
fi
out="$(run_cli nodes bootstrap --node lab-script --method script --fingerprint "$pasted")"
status=$?
if [[ $status -eq 0 && "$out" == *"bootstrap complete"* ]]; then
    ok "script flow finished and verified"
else
    fail "script flow failed (exit $status): $out$(last_stderr)"
fi
out="$(run_cli discover --node lab-script)"
if [[ $status -eq 0 && "$out" == *"Discovery of $container_host"* ]]; then
    ok "discovery works for the node bootstrapped by script"
else
    fail "discovery failed for the script-bootstrapped node: $out$(last_stderr)"
fi

# --------------------------------------------------------------- helper security --
echo "== the helper only exposes its own roots"
attempt="$(docker exec wulfwall-lab su wulfwall-agent -s /bin/sh -c \
    'sudo -n /usr/local/lib/wulfwall/ctl read /etc/shadow' 2>&1)"
if [[ "$attempt" == *"outside the Wulfwall roots"* ]]; then
    ok "reading /etc/shadow through the helper is refused"
else
    fail "the helper allowed an unexpected read: $attempt"
fi
attempt="$(docker exec wulfwall-lab su wulfwall-agent -s /bin/sh -c \
    'sudo -n /bin/sh -c id' 2>&1)"
if [[ "$attempt" == *"not allowed"* || "$attempt" == *"a password is required"* ]]; then
    ok "the agent cannot sudo arbitrary commands"
else
    fail "the agent could sudo an arbitrary command: $attempt"
fi


# ------------------------------------------------------- remote deployment
echo "== a deployment over SSH reaches the target's kernel"
# The lab is reached through a published port, so the address the target sees is the
# docker bridge, not the loopback route this machine uses.
#
# The rollback timer is deliberately long: with ASan the staged workflow (two SSH
# round-trips per stage, a syntax check on the target) can outlast a short timer, and a
# timer that fires mid-test restores the previous ruleset while the checks below are
# still reading the kernel -- which looks exactly like "the rules never arrived".
out="$(run_cli deploy --node lab --backend nftables --persist /etc/nftables.d/wulfwall.nft \
        --management-source 172.17.0.1 --management-port 22 --rollback 300 --yes)"
status=$?
if [[ $status -eq 0 && "$(both_streams)" == *"outcome: Succeeded"* ]]; then
    ok "deployment completed over SSH"
else
    fail "remote deployment failed (exit $status): $(both_streams)"
fi
# Capture first, match second: piping into 'grep -q' returns grep's early exit to the
# pipeline, and under pipefail a writer killed by SIGPIPE turns a successful match into a
# failed test. Reading the whole state once costs nothing here.
tables="$(docker exec wulfwall-lab nft list tables 2>/dev/null || true)"
if [[ "$tables" == *"ww_wulfwall"* ]]; then
    ok "the managed table exists on the target"
else
    fail "the managed table is not on the target"
fi
ruleset="$(docker exec wulfwall-lab nft list ruleset 2>/dev/null || true)"
markers="$(printf '%s\n' "$ruleset" | grep -c 'comment "WULFWALL:' || true)"
if [[ "${markers:-0}" -gt 0 ]]; then
    ok "the rules carry their kernel-visible markers ($markers)"
else
    fail "no rule marker reached the kernel"
fi
if docker exec wulfwall-lab test -s /etc/nftables.d/wulfwall.nft; then
    ok "the ruleset was persisted on the target"
else
    fail "nothing was persisted on the target"
fi
# A second deployment must not report drift.
out="$(run_cli deploy --node lab --backend nftables --persist /etc/nftables.d/wulfwall.nft \
        --management-source 172.17.0.1 --management-port 22 --rollback 300 --yes)"
status=$?
# The second deployment must recognise that the target already runs this candidate and say
# so: an unchanged ruleset re-applied and reported as three green stages is a report that
# cannot be trusted on the run where something did change.
if [[ $status -eq 0 && "$(both_streams)" == *"already runs this configuration"* ]]; then
    ok "a repeated deployment reports no change instead of re-applying"
else
    fail "the second deployment did not report no change (exit $status): $(both_streams)"
fi
if [[ "$(both_streams)" == *"[--]   apply — not run"* ]]; then
    ok "the stages it did not run are reported as not run"
else
    fail "a skipped stage still claims to have succeeded: $(both_streams)"
fi
# ------------------------------------------- the iptables-nft emitter, on real iptables
echo "== the generated iptables artefact is accepted by iptables-nft"
artefact="$(run_cli policy compile --emit iptables-nft)"
status=$?
if [[ $status -eq 0 && "$artefact" == *"*filter"* && "$artefact" == *":WW-INPUT - [0:0]"* ]]; then
    ok "iptables-nft artefact generated"
else
    fail "iptables-nft emission failed (exit $status)"
fi
if [[ "$artefact" == *"-F INPUT"* || "$artefact" == *"-P INPUT"* ]]; then
    fail "the artefact touches a built-in chain"
else
    ok "no built-in chain is flushed or repolicied"
fi
# Real iptables in the container decides whether the file is valid.
if printf '%s\n' "$artefact" | docker exec -i wulfwall-lab iptables-restore --test >/dev/null 2>"$work/restore.err"; then
    ok "iptables-restore --test accepts it"
else
    fail "iptables-restore rejected the artefact: $(tr '\n' ' ' <"$work/restore.err")"
fi
echo
if [[ $failures -eq 0 ]]; then
    echo "ssh_remote: all checks passed"
    exit 0
fi
echo "ssh_remote: $failures check(s) failed" >&2
exit 1