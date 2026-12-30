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

#include "transport/ApacheManagementHelper.h"
#include "transport/Channel.h"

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
/// Where a deployment records the ruleset that should come back at boot.
inline QString persistedRulesetPath() { return QStringLiteral("/etc/wulfwall/wulfwall.nft"); }
/// Boot hook: the small root-owned script that applies that file, and the unit that runs it.
inline QString bootHookPath() { return QStringLiteral("/usr/local/lib/wulfwall/apply-persisted"); }
inline QString bootUnitPath() { return QStringLiteral("/etc/systemd/system/wulfwall-firewall.service"); }
inline QString bootUnitName() { return QStringLiteral("wulfwall-firewall.service"); }
inline QString agentVersion() { return QStringLiteral(WULFWALL_VERSION " (agent revision 1)"); }

/// The boot hook. Deliberately dependent on one file: no deployment, nothing to do.
/// It deletes only Wulfwall's own tables first, because the artefact assumes they are
/// absent -- loading it on top of them appends the whole ruleset a second time.
[[nodiscard]] inline QString applyPersistedScript()
{
    return QStringLiteral(R"SHELL(#!/bin/sh
# Wulfwall: apply the last deployed ruleset at boot. Installed by "wulfwall nodes
# bootstrap". Deletes only the tables Wulfwall owns, then loads the file; a file that
# does not pass the syntax check is left alone and reported.
set -eu
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
file=/etc/wulfwall/wulfwall.nft
[ -r "$file" ] || exit 0
if ! nft -c -f "$file" >/dev/null 2>&1; then
    echo "wulfwall: $file failed the syntax check; nothing was applied" >&2
    exit 1
fi
for pair in "inet ww_wulfwall" "ip ww_nat" "ip6 ww_nat6"; do
    family=${pair%% *}
    name=${pair##* }
    if nft list table "$family" "$name" >/dev/null 2>&1; then
        nft delete table "$family" "$name"
    fi
done
nft -f "$file"
)SHELL");
}

/// The unit that runs the boot hook. It orders itself after a host's own firewall
/// service and before Docker, and does nothing at all until a deployment writes the file.
[[nodiscard]] inline QString bootUnit()
{
    return QStringLiteral(R"UNIT([Unit]
Description=Wulfwall managed firewall tables
Documentation=man:nft(8)
ConditionPathExists=/etc/wulfwall/wulfwall.nft
After=network-pre.target
Wants=network-pre.target
Before=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/lib/wulfwall/apply-persisted

[Install]
WantedBy=multi-user.target
)UNIT");
}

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
# A non-login shell on Debian and Ubuntu has no /usr/sbin, and every tool this helper
# runs lives there. Set the path explicitly instead of trusting the caller's.
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

roots="/etc/nftables /etc/nftables.d /etc/nftables.conf /etc/wulfwall /etc/nginx /etc/apache2 /etc/caddy /etc/docker /etc/wireguard /etc/os-release /usr/lib/os-release /etc/sysctl.d /var/lib/wulfwall /run/wulfwall /usr/local/lib/wulfwall"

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
    echo "usage: ctl read <path> | ctl read --list <dir> | ctl write <path> <mode> | ctl run <tool> [args] | ctl arm <seconds> <restore> | ctl disarm" >&2
    exit 64
}

[ "$#" -ge 1 ] || usage
action=$1
shift

case $action in
version)
    [ "$#" -eq 0 ] || usage
    printf '%s\n' '__WULFWALL_AGENT_VERSION__'
    ;;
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
arm)
    # Arm the rollback watchdog for a remote deployment: the restore file is one
    # Wulfwall wrote under /var/lib/wulfwall, and the watchdog runs nft on it after a
    # delay unless a disarm removes the marker first. Detached, so it survives the
    # session that armed it.
    [ "$#" -eq 2 ] || usage
    seconds=$1
    restore=$2
    case $seconds in ''|*[!0-9]*) echo "refused: seconds must be a number" >&2; exit 65 ;; esac
    [ "$seconds" -ge 10 ] && [ "$seconds" -le 3600 ] \
        || { echo "refused: seconds must be between 10 and 3600" >&2; exit 65; }
    in_roots "$restore" || { echo "refused: $restore is outside the Wulfwall roots" >&2; exit 65; }
    [ -f "$restore" ] || { echo "missing: $restore" >&2; exit 66; }
    marker=/var/lib/wulfwall/rollback.armed
    mkdir -p /var/lib/wulfwall
    token=$(cat /proc/sys/kernel/random/uuid)
    tmp=$(mktemp /var/lib/wulfwall/.rollback.XXXXXX)
    trap 'rm -f -- "$tmp"' EXIT
    printf '%s\n' "$token" > "$tmp"
    mv -f -- "$tmp" "$marker"
    trap - EXIT
    # The restore only re-adds what was running before. When the deployment is what
    # blocked this session, that is not enough: the tables Wulfwall created have to be
    # removed first, exactly like the local watchdog does. Found the hard way by
    # deploying a deny-by-default policy to a test VM and losing SSH until a reboot.
    # The watchdog is a file, not an inline "sh -c" string: the loop below has to
    # expand ${t%% *} and friends at *watchdog* time, and any nested quoting would
    # expand them here instead. That mistake silently disarmed the rollback once.
    cat > /var/lib/wulfwall/rollback.sh <<'WULFWALL_ROLLBACK_EOF'
#!/bin/sh
# Wulfwall rollback watchdog: remove the tables Wulfwall owns, then re-add whatever
# was running before. Runs as root, detached from the session that armed it.
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
sleep "$1" || exit 0
grep -qxF -- "$4" "$2" 2>/dev/null || exit 0
rm -f "$2"
for t in "inet ww_wulfwall" "ip ww_nat" "ip6 ww_nat6"; do
    family=${t%% *}
    name=${t#* }
    nft list table "$family" "$name" >/dev/null 2>&1 && nft delete table "$family" "$name"
done
[ -s "$3" ] && nft -f "$3"
exit 0
WULFWALL_ROLLBACK_EOF
    chmod 0700 /var/lib/wulfwall/rollback.sh
    setsid /var/lib/wulfwall/rollback.sh "$seconds" "$marker" "$restore" "$token" </dev/null >/dev/null 2>&1 &
    ;;
disarm)
    [ "$#" -eq 0 ] || usage
    rm -f /var/lib/wulfwall/rollback.armed
    ;;
run)
    tool_name=$1
    shift
    case $tool_name in
        wulfwall-apache)
            [ "$#" -eq 0 ] || usage
            exec /usr/local/lib/wulfwall/apache-manage
            ;;
)SHELL");
    script += toolList;
    script += QStringLiteral(R"SHELL(        *) echo "refused: $tool_name is not a Wulfwall tool" >&2; exit 65 ;;
    esac
    command -v "$tool" >/dev/null 2>&1 || { echo "missing: $tool_name is not installed" >&2; exit 66; }
    exec "$tool" "$@"
    ;;
*)
    usage
    ;;
esac
)SHELL");
    script.replace(QStringLiteral("__WULFWALL_AGENT_VERSION__"), agentVersion());
    return script;
}

enum class AgentInstallMode { Update, Reinstall };

// shellAgent is a quoted argument or a shell variable containing the provisioned account.
[[nodiscard]] QString signedUpdateEnrollment(const QString &shellAgent);

[[nodiscard]] inline QString agentUpdateInstaller(AgentInstallMode mode = AgentInstallMode::Update,
                                                  const QString &agent = {})
{
    const auto ctl = ctlScript(tools());
    const auto apache = apacheHelperScript();
    const bool reinstall = mode == AgentInstallMode::Reinstall;
    const auto releaseHeader = reinstall ? QStringLiteral("# Wulfwall agent reinstall %1")
                                         : QStringLiteral("# Wulfwall agent release %1");
    const auto prerequisite = reinstall ? QStringLiteral(R"SH([ -f /etc/sudoers.d/wulfwall-agent ] || {
    echo "Bootstrap the Wulfwall agent before reinstalling its helpers." >&2
    exit 66
}
[ -d "$dir" ] || install -d -m 0755 "$dir"
)SH") : QStringLiteral(R"SH([ -f "$dir/ctl" ] || {
    echo "Bootstrap a Wulfwall agent on this node before updating it." >&2
    exit 66
}
)SH");
    return QStringLiteral(R"SH(#!/bin/sh
%3
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
[ "$(id -u)" -eq 0 ] || { echo "Run this installer as root." >&2; exit 64; }
dir=/usr/local/lib/wulfwall
umask 077
exec 9>/run/wulfwall-agent-update.lock
flock -n 9 || { echo "A Wulfwall agent update is already running." >&2; exit 75; }
[ ! -L "$dir" ] && [ ! -L "$dir/ctl" ] && [ ! -L "$dir/apache-manage" ] || {
    echo "The agent directory or helper is a symbolic link. Check the installation on the node." >&2
    exit 65
}
%4
stage=$(mktemp -d "$dir/.update.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT

cat > "$stage/ctl" <<'WW_CTL'
%1
WW_CTL
cat > "$stage/apache-manage" <<'WW_APACHE'
%2
WW_APACHE
sh -n "$stage/ctl"
if command -v python3 >/dev/null 2>&1; then
    python3 -I -c 'import sys; compile(open(sys.argv[1], "rb").read(), sys.argv[1], "exec")' "$stage/apache-manage"
fi

install -d -m 0700 /var/lib/wulfwall-agent-updates
backup=$(mktemp -d /var/lib/wulfwall-agent-updates/backup.XXXXXXXX)
if [ -f "$dir/ctl" ]; then
    cp -p -- "$dir/ctl" "$backup/ctl"
fi
if [ -f "$dir/apache-manage" ]; then
    cp -p -- "$dir/apache-manage" "$backup/apache-manage"
fi
chmod 0755 "$stage/ctl" "$stage/apache-manage"
mv -f -- "$stage/apache-manage" "$dir/apache-manage"
if ! mv -f -- "$stage/ctl" "$dir/ctl"; then
    if [ -f "$backup/apache-manage" ]; then
        cp -p -- "$backup/apache-manage" "$stage/apache-manage"
        mv -f -- "$stage/apache-manage" "$dir/apache-manage"
    else
        rm -f -- "$dir/apache-manage"
    fi
    exit 1
fi
printf 'Wulfwall agent %5 %s\nBackup: %s\n' "$("$dir/ctl" version)" "$backup"
%6
)SH").arg(ctl.trimmed(), apache.trimmed(), releaseHeader.arg(QStringLiteral(WULFWALL_VERSION)),
           prerequisite.trimmed(), reinstall ? QStringLiteral("reinstalled at") : QStringLiteral("updated to"),
           agent.isEmpty() ? QString() : signedUpdateEnrollment(shellQuote(agent)));
}

} // namespace ww::transport::privileged
