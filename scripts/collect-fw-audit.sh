#!/usr/bin/env bash
# Wulfwall firewall audit collector.
#
# READ-ONLY. Every privileged call is a listing verb: nft list, ip/ip6tables-save,
# ufw status/show, docker ps/network ls/inspect of network settings only, ss,
# sysctl, systemctl is-active. Nothing is written, flushed, reloaded or
# restarted, and no private key material or container environment is printed.
#
# Run on the target host, straight over SSH:
#     ssh aleks@runon.mywire.org 'sudo bash -s' < scripts/collect-fw-audit.sh > runon-fw-audit.txt 2>&1
# or copy it over and:
#     sudo bash collect-fw-audit.sh > fw-audit.txt 2>&1
#
# Exit codes: 0 collected, 2 no root, 3 no firewall tooling found.

set -uo pipefail

if [ "$(id -u)" -ne 0 ]; then
    if ! command -v sudo >/dev/null 2>&1; then
        echo "collect-fw-audit: not root and sudo is missing" >&2
        exit 2
    fi
    if ! sudo -v; then
        echo "collect-fw-audit: root is required for nft, iptables, ufw, ss -p and docker" >&2
        exit 2
    fi
    R=(sudo)
else
    R=()
fi

have() { command -v "$1" >/dev/null 2>&1; }
section() { printf '\n\n===== SECTION: %s =====\n' "$1"; }
sub() { printf '\n--- %s ---\n' "$1"; }

# run <label> <command...>: echoes the command, its output and its exit code, so
# a missing tool shows up as data instead of vanishing.
run() {
    local label=$1
    shift
    local out rc
    printf '\n$ %s\n' "$*"
    out=$("$@" 2>&1)
    rc=$?
    if [ -n "$out" ]; then printf '%s\n' "$out"; fi
    if [ "$rc" -ne 0 ]; then printf '(exit %d)\n' "$rc"; fi
    return 0
}

if ! have nft && ! have iptables && ! have ufw; then
    echo "collect-fw-audit: none of nft, iptables, ufw found" >&2
    exit 3
fi

printf 'WULFWALL FIREWALL AUDIT\n'
printf 'generated ....... %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
printf 'host ............ %s\n' "$(uname -n)"
printf 'kernel .......... %s\n' "$(uname -r)"
printf 'uid ............. %s\n' "$(id -u)"
printf 'mode ............ read-only listings, no reload/flush/restart\n'

section "01 TOOL VERSIONS"
for tool in nft iptables ip6tables ip6tables-legacy iptables-legacy ufw docker ss; do
    if have "$tool"; then run "$tool" "$tool" --version; else printf '\n$ %s --version\n(missing)\n' "$tool"; fi
done
if have ip; then run "ip -V" ip -V; else printf '\n$ ip -V\n(missing)\n'; fi
sub "resolved paths"
for tool in nft iptables ip6tables ufw docker; do
    if have "$tool"; then printf '%-16s %s\n' "$tool" "$(command -v "$tool")"; fi
done

section "02 PACKAGES AND SERVICES"
if have dpkg-query; then
    sub "firewall packages"
    dpkg-query -W -f='${Package} ${Version}\n' 2>/dev/null \
        | grep -E '^(nftables|iptables|ufw|firewalld|docker-ce|docker.io|iptables-persistent|netfilter-persistent|libvirt)' \
        || printf 'none matched\n'
fi
sub "unit state"
if have systemctl; then
    for unit in nftables firewalld ufw docker libvirtd; do
        a=$(systemctl is-active "$unit" 2>&1 | tr -d '\n')
        e=$(systemctl is-enabled "$unit" 2>&1 | tr -d '\n')
        printf '%-12s active=%-10s enabled=%s\n' "$unit" "${a:-unknown}" "${e:-unknown}"
    done
fi

section "03 NFTABLES RULESET (stateless)"
nft_stateless=""
if have nft; then
    nft_stateless=$("${R[@]}" nft -s list ruleset 2>&1)
    printf '\n$ nft -s list ruleset\n%s\n' "$nft_stateless"
    sub "tables"
    run "nft list tables" "${R[@]}" nft list tables
    sub "with live counters"
    run "nft list ruleset" "${R[@]}" nft list ruleset
else
    printf '(nft not installed)\n'
fi

section "04 BASE CHAINS AND HOOKS (derived)"
printf '\nTwo base chains on the same hook with the same priority are both\n'
printf 'traversed; a drop anywhere in either wins. Empty output means no base chain.\n\n'
if [ -n "$nft_stateless" ]; then
    printf '%s\n' "$nft_stateless" | awk '
        BEGIN { found = 0 }
        /^table / { t = $2 " " $3; sub(/ *{$/, "", t) }
        /(^|[ \t])type [a-z]+ hook [a-z]/ {
            hook = ""; prio = ""; pol = ""; typ = ""
            line = $0
            gsub(/[;{}]/, " ", line)
            n = split(line, f, /[ \t]+/)
            for (i = 1; i <= n; i++) {
                if (f[i] == "type") typ = f[i + 1]
                if (f[i] == "hook") hook = f[i + 1]
                if (f[i] == "priority") prio = f[i + 1]
                if (f[i] == "policy") pol = f[i + 1]
            }
            found = 1
            printf "%-28s hook=%-9s type=%-7s priority=%-10s policy=%s\n", t, hook, typ, prio, pol
        }
        END { if (!found) printf "(no base chain: this host filters nothing itself)\n" }'
else
    printf '(no ruleset captured)\n'
fi

section "05 IPTABLES"
if have iptables-save; then run "iptables-save" "${R[@]}" iptables-save; else printf '(iptables-save missing)\n'; fi
if have ip6tables-save; then run "ip6tables-save" "${R[@]}" ip6tables-save; fi
sub "legacy backend"
if have iptables-legacy-save; then
    run "iptables-legacy-save" "${R[@]}" iptables-legacy-save
    printf '\nAn empty legacy set means iptables here IS iptables-nft: one kernel\n'
    printf 'owner layer shared with nft list ruleset, not two competing ones.\n'
else
    printf '(iptables-legacy-save not installed)\n'
fi

section "06 UFW"
if have ufw; then
    run "ufw status verbose" "${R[@]}" ufw status verbose
    run "ufw show raw" "${R[@]}" ufw show raw
    run "ufw show added" "${R[@]}" ufw show added
else
    printf '(ufw not installed)\n'
fi

section "07 PERSISTENCE FILES"
for path in /etc/nftables.conf /etc/nftables.d /etc/iptables/rules.v4 /etc/iptables/rules.v6 \
            /etc/ufw/ufw.conf /etc/ufw/before.rules /etc/ufw/user.rules \
            /etc/docker/daemon.json; do
    if [ -d "$path" ]; then
        printf '\n--- %s/ ---\n' "$path"
        "${R[@]}" ls -la "$path" 2>&1
        for inner in "$path"/*; do
            [ -f "$inner" ] || continue
            printf '\n--- %s ---\n' "$inner"
            "${R[@]}" head -n 120 "$inner" 2>&1
        done
    elif [ -f "$path" ]; then
        printf '\n--- %s ---\n' "$path"
        "${R[@]}" head -n 120 "$path" 2>&1
    fi
done
printf '\nWhat is listed here is what reloads on boot. Anything absent means the\n'
printf 'running ruleset is not reproducible after a reboot.\n'

section "08 DOCKER"
if have docker; then
    run "docker ps" "${R[@]}" docker ps --format 'table {{.Names}}\t{{.Ports}}\t{{.Networks}}\t{{.Status}}'
    run "docker network ls" "${R[@]}" docker network ls
    sub "published ports and networks per container"
    "${R[@]}" docker ps -q 2>/dev/null | while read -r id; do
        [ -n "$id" ] || continue
        "${R[@]}" docker inspect --format '{{.Name}} nets={{range $k, $v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}ports={{json .NetworkSettings.Ports}}' "$id" 2>&1
    done
else
    printf '(docker not installed)\n'
fi

section "09 INTERFACES"
run "ip -o addr show" ip -o addr show
run "ip -o link show" ip -o link show
sub "bridges"
ip -o link show type bridge 2>/dev/null | awk -F': ' '{ print "  " $2 }'
printf 'veth count: %s\n' "$(ip -o link show type veth 2>/dev/null | wc -l)"

section "10 ROUTES"
run "ip route show table all" ip route show table all
run "ip -6 route show table all" ip -6 route show table all

section "11 LISTENING SOCKETS"
if have ss; then
    run "ss -tulp (listeners)" ss -tulp
    run "ss -tulpn (listeners + process)" ss -tulpn
else
    printf '(ss missing)\n'
fi

section "12 KERNEL SWITCHES"
for key in net.ipv4.ip_forward net.ipv6.conf.all.forwarding \
           net.bridge.bridge-nf-call-iptables net.bridge.bridge-nf-call-ip6tables \
           net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter \
           net.netfilter.nf_conntrack_count net.netfilter.nf_conntrack_max; do
    printf '%-42s %s\n' "$key" "$(sysctl -n "$key" 2>&1 | tr -d '\n')"
done

section "13 REVERSE PROXIES"
for dir in /etc/nginx/sites-enabled /etc/apache2/sites-enabled /etc/caddy; do
    if [ -d "$dir" ]; then
        printf '\n--- %s ---\n' "$dir"
        "${R[@]}" ls -la "$dir" 2>&1
    fi
done
for cfg in /etc/apache2/ports.conf /etc/nginx/nginx.conf; do
    if [ -r "$cfg" ]; then run "$cfg listen lines" grep -nE 'Listen|listen' "$cfg"; fi
done

section "14 WIREGUARD"
if have wg; then
    run "wg show interfaces" wg show interfaces
    run "wireguard links" ip -o link show type wireguard
    printf '\n(private keys are deliberately never printed)\n'
else
    printf '(wg not installed)\n'
fi

printf '\n\n===== END OF AUDIT =====\n'
