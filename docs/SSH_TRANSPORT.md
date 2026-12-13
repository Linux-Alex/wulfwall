# SSH transport, onboarding and remote discovery

**Status: implemented and tested against a real host.** wulfwall discover --node <remote>
now reads a remote system over OpenSSH, and wulfwall nodes bootstrap onboards it in one of
two ways. The integration test drives the real CLI against a disposable Ubuntu container
over real SSH (`tests/integration/ssh_remote.sh`).

## The shape of it

| Component | What it does |
| --- | --- |
| `transport::Channel` | The abstraction every remote-capable subsystem uses: `run`, `runWithInput`, `readTextFile`, `writeFile`, `pathKind`, `listFiles`, `hasTool`. A local and an SSH implementation exist; nothing above cares which it has. |
| `transport::LocalChannel` | This machine. `privileged` is a request it cannot honour, so the command runs with Wulfwall's own privileges and discovery reports what it could not read. |
| `transport::SshChannel` | OpenSSH as a child process, argument vector only, no shell of our own, pinned host key, batch mode. |
| `transport::HostKeyScanner` | `ssh-keyscan` plus `ssh-keygen -lf`: a host's identity as one `SHA256:` fingerprint, in exactly the form an operator sees. |
| `discovery::SystemDiscovery` | The collectors, unchanged in behaviour, running every command through a channel. The parsers are the same code for local and remote. |
| `application::NodeBootstrap` | The two onboarding flows below, plus key, known_hosts and helper installation. |
| `Workspace::channelForNode` | Picks the channel for a node and refuses a remote node that has not been bootstrapped. |

## Host keys: pinned, never trusted on first use

Connections are made with:

    ssh -F /dev/null
        -o BatchMode=yes                        (yes for key auth, no for the bootstrap)
        -o StrictHostKeyChecking=yes
        -o GlobalKnownHostsFile=/dev/null
        -o UserKnownHostsFile=<state>/ssh/<node>.known_hosts
        -o IdentitiesOnly=yes
        -o PreferredAuthentications=publickey
        -o LogLevel=ERROR
        -i <state>/ssh/<node>.key
        -p <port> -- <user>@<host> <quoted command>

`~/.ssh/config` is ignored (`-F /dev/null`) so the operator's own SSH settings
cannot quietly change the security properties, and the global known_hosts is disabled so
the pin is the only source of truth. The pinned file contains exactly one line, written by
Wulfwall:

    [10.0.0.5]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...

A host that presents anything else fails the connection; ssh reports it and the transport
maps it to `ErrorCode::HostKeyFailure`, which `isCritical()`. A node whose key is
not pinned is never contacted: `discover` says so and stops.

First contact is a two-step decision, because a fingerprint nobody looked at is not
evidence:

1. the first `nodes bootstrap` scans the host, records the key in
   `...known_hosts.pending`, prints the fingerprint and exits `6` with instructions;
2. the operator compares it with the machine's console and re-runs with
   `--fingerprint SHA256:...`; the recorded key is compared with what was confirmed and
   then promoted to the real pin.

No second scan happens between the two steps. That is deliberate: a re-scan is a second
chance for somebody else to answer, and OpenSSH 9.8+ penalises repeated unauthenticated
connections (`PerSourcePenalties`), which is exactly what a scan looks like.

Confirmation is a one-time act, and afterwards only a *change* is news. Running
`nodes bootstrap` again on a node whose key is already pinned compares the offered key
against the pin and continues without asking: an operator who is interrogated on every run
learns to answer without looking, which is worse than not asking. If the offered key
differs, the run stops with

    the host key of <host> changed: pinned SHA256:…, the host now offers SHA256:…

and nothing is bootstrapped.

## The agent account

Wulfwall never uses the operator's own login. Bootstrap creates a dedicated account —
`wulfwall-agent` by default — with:

| Piece | Why |
| --- | --- |
| A generated Ed25519 key pair, private half at `state/ssh/<node>.key`, mode 0600 | No passwords are stored anywhere; a world-readable key is refused rather than used |
| `usermod -aG sudo` | The operator asked for a sudo-grouped account |
| `usermod -p '*'` | `useradd` leaves the account locked, and sshd refuses a locked account even for key logins; `*` means "no password may ever authenticate this", which is what we want |
| `/usr/local/lib/wulfwall/ctl`, root-owned 0755 | The only program the agent may run as root |
| `/etc/sudoers.d/wulfwall-agent`, `NOPASSWD: /usr/local/lib/wulfwall/ctl`, validated with `visudo -c` | Passwordless automation without handing out a root shell |
| `/usr/local/lib/wulfwall/apply-persisted` + `wulfwall-firewall.service`, enabled | The deployed ruleset has to come back after a reboot. Installing a systemd unit needs real root, and bootstrap is the one moment the operator grants it; the unit runs the hook, which deletes only Wulfwall's own tables and then loads `/etc/wulfwall/wulfwall.nft` |

The helper is the privilege boundary. It accepts four subcommands and validates its own
arguments, so a compromised Wulfwall process cannot widen them by asking differently:

    ctl read  <path>        read a file under the allowed roots (symlinks resolved first)
    ctl read  --list <dir>  list a directory under the allowed roots
    ctl write <path> <mode> atomically replace a file, content on stdin
    ctl run   <tool> [args] run one whitelisted tool: nft, iptables, ip, ss, wg,
                            docker, systemctl, nginx, apache2ctl, caddy, sysctl, ufw

Allowed roots include `/etc/nftables*`, `/etc/nginx`, `/etc/apache2`,
`/etc/caddy`, `/etc/docker`, `/etc/wireguard`, `/etc/sysctl.d`,
`/var/lib/wulfwall`, `/etc/os-release` and `/usr/lib/os-release`. The
integration test asserts the boundary: reading `/etc/shadow` through the helper is
**refused**, and `sudo -n /bin/sh -c id` as the agent is **denied**. Writes go through
`mktemp` + `mv` in the destination directory, so a half-written ruleset cannot
appear.

The unit is ordered `Before=docker.service` (so container plumbing sees a finished input chain)
and it is
conditional on `/etc/wulfwall/wulfwall.nft`: on a host where Wulfwall has never deployed,
it does nothing. `wulfwall deploy --persist <path>` warns when the target has no such hook,
because a file nothing loads is persistence in appearance only.

## Flow A — sudo credentials once

    wulfwall nodes bootstrap --node edge-gw --address 10.0.0.5 \
        --admin-user admin --method password --fingerprint SHA256:...

1. Scan and confirm the host key (see above), pin it.
2. Generate the key pair locally if it does not exist.
3. Log in as the **admin account** with the password: it is written to a 0600 file inside a
   0700 directory, ssh reads it through an `SSH_ASKPASS` helper, and both files are
   overwritten and removed when the session ends. The password is never in argv, never in
   the database and never in a log; the CLI reads it from **stdin**.
4. Upload the installer script and run it once with `sudo -S sh <script>` — one
   privileged step, so nothing secret appears in an argument list.
5. Prove the result: log in as the agent with the key, check `id -un`, and read
   `/etc/os-release` through the helper via `sudo -n`. Only then is the node row
   updated.

The command is idempotent: the account, key, helper and sudoers entry are all replaced in
place, so re-running it is a repair rather than a duplicate.

## Flow B — a script the operator pastes

    wulfwall nodes bootstrap --node edge-gw --address 10.0.0.5 --method script

Wulfwall generates the key pair and prints a self-contained POSIX `sh` script. The
operator runs it on the target as root; it creates the same account, helper and sudoers
entry, installs the same public key, and prints

    WULFWALL_HOST_KEY=SHA256:...

which the operator pastes back:

    wulfwall nodes bootstrap --node edge-gw --method script --fingerprint SHA256:...

That pins the key and proves the login. The script contains no secret (it is designed to be
copied around) and the unit test validates it with `sh -n` before it can be printed.

## Remote discovery

    wulfwall discover --node edge-gw

The collectors run unchanged, with each command routed through the channel:

| Collector | Privileged? | When the agent cannot read it |
| --- | --- | --- |
| `uname -r -m`, `uname -n` | no | — |
| `/etc/os-release` | no | warning; distribution unknown |
| `ip -j addr`, `ip -j route` | no | warning |
| `sysctl -n net.ipv4.ip_forward` | yes | forwarding unknown |
| `nft -j list ruleset`, `iptables-save`, `ufw status` | yes | backend classification degrades, ownership noted |
| `docker ps` / `inspect`, `wg show`, `ss -tulpn` | yes | warning; an empty list is never invented |
| nginx, Apache2 and Caddy configuration | yes (helper lookup and read) | proxy inventory empty, with a warning |
| `systemctl list-units` | no | warning |

Every warning names the target, because "nft is not installed" is useless when several
nodes are in play. The snapshot is stored per node exactly as for local discovery, so the
node page, the topology view and the capability flags behave the same way.

## Remote deployment

`deployment::NftablesBackend` runs over a `transport::Channel`: the same backend, the
same stages and the same verification drive `nft` on this machine (local channel) or on a
bootstrapped host (SSH channel). `wulfwall deploy --node edge-gw --backend nftables
--persist /etc/nftables.d/wulfwall.nft` therefore deploys *to the target*: the candidate is
written to `/var/lib/wulfwall/candidate.nft` through the helper, validated there with
`nft -c -f`, applied with `nft -f`, and verified by reading `nft list ruleset` back.

Arming is the interesting part. On a remote target the watchdog is a detached root script
(`/var/lib/wulfwall/rollback.sh`, written by `ctl arm`) that sleeps, removes the tables
Wulfwall owns and then re-adds whatever was running before. It lives on the target, so it
survives the session that armed it — which is the case it exists for.

That case is not hypothetical. Deploying a deny-by-default policy to the test VM dropped
the SSH session that was doing the deploy: `verify` could no longer reach the host, the
in-process rollback could not either, and the *armed watchdog* was what brought the host
back 30 seconds later. Two bugs came out of that run and are fixed: the watchdog must
delete the owned tables before restoring (a restore file that only re-adds the previous
configuration cannot undo a lockout), and it must be a file rather than an inline
`sh -c` string, because nested quoting expanded `${...}` in the wrong shell.

### What the first real deployment to a VM taught

Deploying to the lab VM surfaced five defects that no container or unit test had:

1. **The two input chains were not family-disjoint.** Both hook `input` in the same `inet`
   table, so unqualified rules in the IPv6 chain also matched IPv4 and dropped the SSH
   session. Each chain now starts with `meta nfproto <other> return`.
2. **A policy could cut the manager off.** The artefact now *starts* with a rule that
   keeps the management path open, built from the address the routing table says this
   machine reaches the target from and the target's SSH port. It is visible in the review
   diff, and its counter proves it is in the packet path.
3. **File comments do not survive into the kernel.** Verification had been comparing
   `#`-lines that nft never stores. Every rule now carries `comment "WULFWALL:<suffix>:<n>"`
   *after* its verdict (nft rejects it anywhere else), and verification looks for those.
4. **`sudo` resolves the host name on every call.** On a host whose own name is missing
   from `/etc/hosts`, a firewall that denies DNS makes every `sudo` hang until it times
   out — which looked exactly like the deployment locking itself out. Bootstrap now maps
   the host name in `/etc/hosts` when it is missing.
5. **Diffing text is not diffing configuration.** nft re-renders counters, set order and
   comments, so a byte comparison reported drift after every successful deployment.
   Drift is now decided by markers, with the normalised text as a fallback.

## Auditing the current firewall before drafting anything

`scripts/collect-fw-audit.sh` reads a host's present state and prints a single report.
It is the input to drafting a policy for a host that already runs something: you cannot
safely write rules for a machine whose rules you have not read.

It is strictly read-only — `nft list`, `ip6tables-save`, `ufw status`/`show`, `docker ps`,
`network ls` and an inspect of network settings only, `ss`, `sysctl`, `systemctl is-active`.
Nothing is flushed, reloaded or restarted, and it never prints a WireGuard private key or a
container environment. It exits 2 without root, 3 when the host has no nft/iptables/ufw.

```
scp scripts/collect-fw-audit.sh <admin-user>@<host>:/tmp/
ssh -t <admin-user>@<host> 'sudo bash /tmp/collect-fw-audit.sh > /tmp/fw-audit.txt 2>&1'
scp <admin-user>@<host>:/tmp/fw-audit.txt .
```

`ssh -t` is not decoration: `sudo` needs a terminal to ask for the password, and piping the
script into `sudo bash -s` would feed the password prompt from the same stream as the code.

Section 04 is the one to read first. Both nftables and iptables-nft base chains are collected
and rendered as `table / hook / priority / policy`, because two base chains on the same hook
at the same priority are both traversed and either one's drop wins. That is why the discovery
warning "both nftables and iptables report rules" matters on a Docker host: it is one owner
layer (`iptables` *is* iptables-nft there), but it is an owner layer Wulfwall does not manage.
`iptables-legacy-save` exits 65 on such a host; the report says so in as many words.

Section 07 is the second one: whatever is listed there is what comes back after a reboot.
Nothing listed means the running ruleset is not reproducible, and a deployment would be the
first thing in that host's history that survives a restart.

## The KVM lab

`tests/remote/vm-lab.sh` builds a disposable Ubuntu VM on the machine's own KVM/libvirt and
is the fixture for anything a container cannot test: a reboot, systemd, a boot-time
ruleset. It downloads the Ubuntu minimal cloud image once into `/var/tmp` (the
`libvirt-qemu` user cannot read `$HOME`), creates a copy-on-write overlay, provisions `lab`
with a password through cloud-init, and prints the guest address and host key. It shows up
in virt-manager on the QEMU/KVM connection.

## What is still missing

| Gap | Consequence |
| --- | --- |
| Drift detection is marker-based | "Did anything change since the last deployment?" is answered by checking that every rule marker recorded in the artefact is still in the running ruleset. A rule that somebody *added* by hand to one of our tables is not detected by that check. |
| No managed credentials store | Only the generated key and the operator's one-time password are handled. No vault, no agent forwarding, no MFA. |
| One jump hop | `ProxyJump` is stored and passed through, but a multi-hop chain is untested. |
| `ssh-keyscan` itself | The fingerprint is only as good as the operator's confirmation; the two-step flow and the out-of-band fingerprint make a careless confirmation visible rather than silent. |
| Connection reuse is per host | `ControlMaster=auto` / `ControlPersist=30s` on a short hash socket under the runtime directory keeps one connection open for a whole run, so a discovery costs one handshake instead of a dozen. It is a single shared connection, not a pool, and it expires after 30 idle seconds. |
