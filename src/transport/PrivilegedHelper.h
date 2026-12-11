// Wulfwall — the privileged helper installed on a managed node.
//
// The agent user is in the sudo group, but a firewall manager that can run any
// command as root is just a root shell with extra steps. Bootstrap therefore
// installs one tiny root-owned helper and grants passwordless sudo for that helper
// plus the tool binaries Wulfwall actually runs — not for a general shell.
//
//   ctl read  <path>       read a file under the allowed roots
//   ctl read  --list <dir> list a directory under the allowed roots
//   ctl write <path> <mode> atomically replace a file, content on stdin
//   ctl run   <tool> [args...] run one whitelisted tool
//
// The allowed roots and the tool list are inside the helper, so a compromised
// Wulfwall process cannot widen them by asking differently.
// SPDX-License-Identifier: MIT
#pragma once

#include <QString>
#include <QStringList>

namespace ww::transport::privileged {

/// Absolute path of the helper on the target.
inline QString ctlPath() { return QStringLiteral("/usr/local/lib/wulfwall/ctl"); }
/// Directory the helper lives in.
inline QString libDir() { return QStringLiteral("/usr/local/lib/wulfwall"); }
/// sudoers drop-in created by bootstrap.
inline QString sudoersPath() { return QStringLiteral("/etc/sudoers.d/wulfwall-agent"); }
/// Agent user created by bootstrap.
inline QString agentUser() { return QStringLiteral("wulfwall-agent"); }
/// Path used to store the persisted ruleset on the target.
inline QString persistDir() { return QStringLiteral("/var/lib/wulfwall"); }

/// Roots the helper accepts. Anything else is refused by the helper itself.
[[nodiscard]] inline QStringList allowedRoots()
{
    return {QStringLiteral("/etc/nftables"),
            QStringLiteral("/etc/nftables.conf"),
            QStringLiteral("/etc/wulfwall"),
            QStringLiteral("/etc/nginx"),
            QStringLiteral("/etc/apache2"),
            QStringLiteral("/etc/caddy"),
            QStringLiteral("/etc/docker"),
            QStringLiteral("/etc/wireguard"),
            QStringLiteral("/etc/os-release"),
            QStringLiteral("/usr/lib/os-release"),
            QStringLiteral("/etc/sysctl.d"),
            QStringLiteral("/var/lib/wulfwall"),
            QStringLiteral("/run/wulfwall"),
            QStringLiteral("/usr/local/lib/wulfwall")};
}

/// Tools the helper may run as root. Resolved to absolute paths by bootstrap; the
/// helper refuses anything not on this list.
[[nodiscard]] inline QStringList tools()
{
    return {QStringLiteral("nft"),          QStringLiteral("iptables"),
            QStringLiteral("iptables-save"), QStringLiteral("iptables-restore"),
            QStringLiteral("ip6tables"),     QStringLiteral("ip6tables-save"),
            QStringLiteral("ip"),            QStringLiteral("ss"),
            QStringLiteral("wg"),            QStringLiteral("docker"),
            QStringLiteral("systemctl"),     QStringLiteral("nginx"),
            QStringLiteral("apache2ctl"),    QStringLiteral("caddy"),
            QStringLiteral("sysctl"),        QStringLiteral("ufw")};
}

/// The helper. POSIX sh, no bashisms: it may run on a minimal server.
[[nodiscard]] inline QString ctlScript(const QStringList &toolPaths)
{
    QString toolList;
    for (const QString &tool : toolPaths)
        toolList += QStringLiteral("  %1) tool=%1 ;;\n").arg(tool);
    QString script = QStringLiteral(R"SHELL(#!/bin/sh
# Wulfwall privileged helper. Installed by "wulfwall nodes bootstrap" as root.
# Every subcommand validates its own arguments: this is the only thing the agent
# user can run as root.
set -eu

roots="/etc/nftables /etc/nftables.conf /etc/wulfwall /etc/nginx /etc/apache2 /etc/caddy /etc/docker /etc/wireguard /etc/os-release /usr/lib/os-release /etc/sysctl.d /var/lib/wulfwall /run/wulfwall /usr/local/lib/wulfwall"

in_roots() {
    target=$1
    case $target in *..*) return 1 ;; esac
    for root in $roots; do
        case $target in
            "$root"|"$root"/*) return 0 ;;
        esac
    done
    return 1
}

usage() {
    echo "usage: ctl read <path> | ctl read --list <dir> | ctl write <path> <mode> | ctl run <tool> [args]" >&2
    exit 64
}

[ "$#" -ge 2 ] || usage
action=$1
shift

case $action in
read)
    if [ "$1" = "--list" ]; then
        [ "$#" -eq 2 ] || usage
        dir=$(readlink -f -- "$2" 2>/dev/null) || { echo "missing: $2" >&2; exit 66; }
        in_roots "$dir" || { echo "refused: $2 resolves outside the Wulfwall roots" >&2; exit 65; }
        [ -d "$dir" ] || { echo "missing: $dir" >&2; exit 66; }
        exec find "$dir" -maxdepth 1 -mindepth 1 -type f -printf '%f\n'
    fi
    [ "$#" -eq 1 ] || usage
    # Symlinks are resolved and then validated: /etc/os-release and
    # /etc/apache2/sites-enabled/* are symlinks on every normal distribution, and the
    # thing that must stay inside the roots is where they point.
    target=$(readlink -f -- "$1" 2>/dev/null) || { echo "missing: $1" >&2; exit 66; }
    in_roots "$target" || { echo "refused: $1 resolves outside the Wulfwall roots" >&2; exit 65; }
    [ -f "$target" ] || { echo "missing: $1" >&2; exit 66; }
    exec cat -- "$target"
    ;;
write)
    [ "$#" -eq 2 ] || usage
    target=$1
    mode=$2
    in_roots "$target" || { echo "refused: $target is outside the Wulfwall roots" >&2; exit 65; }
    case $mode in ''|*[!0-7]*) echo "refused: mode must be octal" >&2; exit 65 ;; esac
    dir=$(dirname -- "$target")
    mkdir -p -- "$dir"
    tmp=$(mktemp "$dir/.wulfwall.XXXXXX")
    trap 'rm -f -- "$tmp"' EXIT
    cat > "$tmp"
    chmod "$mode" -- "$tmp"
    mv -f -- "$tmp" "$target"
    trap - EXIT
    ;;
run)
    tool_name=$1
    shift
    case $tool_name in
)SHELL");
    script += toolList;
    script += QStringLiteral(R"SHELL(        *) echo "refused: $tool_name is not a Wulfwall tool" >&2; exit 65 ;;
    esac
    exec "$tool" "$@"
    ;;
*)
    usage
    ;;
esac
)SHELL");
    return script;
}

} // namespace ww::transport::privileged
