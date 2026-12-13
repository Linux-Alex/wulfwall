# Known limitations

This document is the authoritative list of what Wulfwall **does not** do in
version 0.1.0. Everything listed here is a deliberate boundary of this build, not
a defect, and nothing here is silently worked around.

## Deployment and enforcement

| Limitation | Consequence |
| --- | --- |
| The default backend is `MockNftablesBackend` | Development never modifies a real firewall. The full staged workflow (lock, drift check, backup, armed rollback, verification) runs against a JSON state file. See `docs/FIREWALL_BACKENDS.md`. |
| The live backend only acts on **this** machine | `--backend nftables` drives the local kernel. Remote discovery works over SSH, but remote *deployment* does not: a remote node can be discovered, its policy compiled and reviewed, and the workflow rehearsed, but the rules are not yet sent to it. |
| Host access has to be granted explicitly | The live backend refuses unless isolation is proven or `--allow-host-namespace` / the Deploy dialog checkbox says so. An unprivileged process cannot read `/proc/1/ns/net`, so "probably fine" is never assumed. See `docs/FIREWALL_BACKENDS.md`. |
| The live rollback watchdog is a detached process, not a systemd unit | It survives the death of Wulfwall but not a reboot, cannot be listed by `systemctl`, and leaves one `sleep` behind per armed deployment until its timeout expires. See `docs/ROLLBACK.md`. |
| Persistence needs the boot hook | `persist()` writes the ruleset to the file the operator names (`--persist`). Loading it at boot is done by `wulfwall-firewall.service`, which **bootstrap installs and enables**; a node bootstrapped before that existed has the file and no loader, which `deploy --persist` now warns about. |
| A no-change deployment still writes the file | The rule stages (arm, apply, verify) are skipped and reported as not run, but `persist` still rewrites `/etc/wulfwall/wulfwall.nft`, so the recorded copy keeps matching the database. |
| No iptables-nft compiler | Hosts that only expose iptables cannot be managed yet; validation warns when the detected backend is UFW or firewalld. |
| Security zones are not resolved to interfaces | The interface column only matches Interface objects; a zone in that column is ignored by the compiler and flagged by validation. Zone-to-interface mapping is a later milestone. |
| No multi-backend transaction | Nothing claims atomicity across Docker plus nftables. |

## Remote operation

| Limitation | Consequence |
| --- | --- |
| Remote deployment can lock Wulfwall out | Deployment over SSH works and the armed watchdog on the target restores the previous state, but nothing yet *prevents* a policy from dropping the management path: expect up to the rollback timeout without access. An explicit management-allow rule is the next hardening step. See `docs/SSH_TRANSPORT.md`. |
| iptables deployment is local only | The iptables-nft backend applies, verifies and rolls back on this machine; a remote target needs a watchdog that can run `iptables-restore`, which the installed helper does not do |
| No managed credentials store | The onboarding flows handle one password once and then a generated key. There is no vault, no SSH agent forwarding and no MFA. |
| One SSH hop | `ProxyJump` is stored and passed through; a multi-hop chain is untested. |
| No connection reuse | Every command opens its own SSH connection, so a discovery run costs a dozen handshakes. |

## Policy features

| Limitation | Consequence |
| --- | --- |
| Approval is single-role | Revisions can be approved or rejected with an audited actor, and production deployments require an approved revision. There is no role separation (the same OS user can approve their own revision) and no cryptographic signature. |
| No dynamic-object refresh scheduler | Dynamic objects carry a resolution and a refresh interval, but no timer re-resolves them. |
| Schedule objects are validated, not compiled | The compiler ignores `scheduleId`; validation does not warn about it yet. |
| Hit counters are stored, never populated | `rules.hit_count` exists and the editor shows it, but no counter collector runs. |
| No traffic simulation | Not implemented. |

## Discovery

| Limitation | Consequence |
| --- | --- |
| Read-only | Wulfwall never changes the discovered configuration. |
| Privilege dependent | `nft list ruleset`, `iptables-save`, `ufw status` and `wg show` usually need root. Without privileges the run records explicit warnings instead of guessing. |
| Proxy parsing is textual | nginx, Apache2 and Caddy files are scanned for `server_name`, `listen`, `proxy_pass` and TLS hints; includes and templates are not expanded. |
| Docker addresses are collected for at most 64 containers | Remaining containers are listed without addresses. |
| No packet-path proof | Topology is drawn from discovered evidence only and never invents a link. |

## Frontends and delivery

| Limitation | Consequence |
| --- | --- |
| No TUI build | The `tui` target is optional and FTXUI is not installed on the reference system; `wulfwall tui` reports exactly that. |
| Only a Debian package | `./scripts/build-deb.sh` produces a verified `.deb`; there is no AppImage, RPM or signed repository, and no systemd unit for the rollback arming |
| No multi-monitor profile management | Window geometry and dock state persist, but there is no per-setup profile switch. |

## Data

| Limitation | Consequence |
| --- | --- |
| Single SQLite file, single writer | WAL plus `BEGIN IMMEDIATE` serialises writers. Concurrent GUI/CLI use is safe, but there is no server mode. |
| Import is additive only | `import` reads the `export` document in one transaction but never overwrites: a name that already exists is refused, so merging two workspaces still means renaming by hand. `nodes` sections are ignored by design. |

## What has actually been tested

- 14 automated tests (see `docs/TESTING.md`) pass in Debug, in Release with
  `-Werror` and under AddressSanitizer + UndefinedBehaviorSanitizer.
- Read-only discovery has been exercised against the reference workstation.
- The GUI has been rendered offscreen for all 16 navigation pages in both themes.
- The live nftables backend has been exercised end to end — probe, arm, apply,
  verify, rollback, persist, plus a bystander table surviving both — on a real
  kernel, inside a throw-away `unshare -rn` network namespace created for the test.
- **No deployment has ever touched the host firewall**, local or remote, and no
  remote system has been contacted. The live backend has not been run against the
  host namespace at all, and its guard refuses to.