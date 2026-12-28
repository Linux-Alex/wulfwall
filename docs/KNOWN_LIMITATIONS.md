# Known limitations

This document describes the limits of the current Wulfwall development build.

## Deployment and enforcement

| Limitation | Consequence |
| --- | --- |
| The default backend is `MockNftablesBackend` | Development never modifies a real firewall. The full staged workflow (lock, drift check, backup, armed rollback, verification) runs against a JSON state file. See `docs/FIREWALL_BACKENDS.md`. |
| Remote nftables requires the privileged helper | Bootstrap installs the helper and pins the target's SSH host key. Existing targets need the helper from 0.1.1 to get deployment-specific rollback tokens. |
| Live remote desktop deployments use nftables | A pinned agent, installed persistence hook and a reviewed, node-specific revision are required. |
| Local host access has to be granted explicitly | The live local backend requires a verified isolated namespace or explicit host access through `--allow-host-namespace` or the Deploy dialog. See `docs/FIREWALL_BACKENDS.md`. |
| The live rollback watchdog is a detached process, not a systemd unit | It survives the death of Wulfwall but not a reboot, cannot be listed by `systemctl`, and leaves one `sleep` behind per armed deployment until its timeout expires. See `docs/ROLLBACK.md`. |
| Persistence needs the boot hook | `persist()` writes the ruleset to the file the operator names (`--persist`). Loading it at boot is done by `wulfwall-firewall.service`, which **bootstrap installs and enables**; a node bootstrapped before that existed has the file and no loader, which `deploy --persist` now warns about. |
| A no-change deployment still writes the file | The rule stages (arm, apply, verify) are skipped and reported as not run, but `persist` still rewrites `/etc/wulfwall/wulfwall.nft`, so the recorded copy keeps matching the database. |
| Security zones are not resolved to interfaces | The interface column only matches Interface objects; a zone in that column is ignored by the compiler and flagged by validation. Zone-to-interface mapping is a later milestone. |
| No multi-backend transaction | Nothing claims atomicity across Docker plus nftables. |

## Remote operation

| Limitation | Consequence |
| --- | --- |
| Remote deployment can lock Wulfwall out | Check that the generated management allow uses the source address the target sees. An armed watchdog on the target restores the previous rules if an unconfirmed deployment interrupts access. See `docs/SSH_TRANSPORT.md`. |
| iptables deployment is local only | The iptables-nft backend applies, verifies and rolls back on this machine; a remote target needs a watchdog that can run `iptables-restore`, which the installed helper does not do |
| No managed credentials store | Bootstrap uses a generated key for routine access. The agent updater opens an administrator SSH session for interactive credentials, including MFA prompts. |
| One SSH hop | `ProxyJump` is stored and passed through; a multi-hop chain is untested. |

## Policy features

| Limitation | Consequence |
| --- | --- |
| Approval is single-role | Revisions can be approved or rejected with an audited actor, and production deployments require an approved revision. There is no role separation (the same OS user can approve their own revision) and no cryptographic signature. |
| No dynamic-object refresh scheduler | Dynamic objects carry a resolution and a refresh interval, but no timer re-resolves them. |
| Schedule objects are saved but unenforced | Validation warns that a scheduled rule is active at all times. |
| Hit counters are stored, never populated | `rules.hit_count` exists and the editor shows it, but no counter collector runs. |
| No traffic simulation | Not implemented. |

## Discovery

| Limitation | Consequence |
| --- | --- |
| Read-only scans | Apache changes use a separate management flow that requires administrator opt-in. |
| Privilege dependent | `nft list ruleset`, `iptables-save`, `ufw status` and `wg show` usually need root. Without privileges the run records explicit warnings instead of guessing. |
| Proxy discovery reads configuration files | Apache reports individual virtual hosts from enabled files. Apache includes and templates are outside the collector. nginx uses a summary collector. Caddy adapts host or container files, including supported file imports. Scoped write operations are available for Apache. |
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

- The test suite includes separate optional live nftables and SSH integrations.
  See `docs/TESTING.md` for their environment requirements.
- Read-only discovery has been exercised against the reference workstation.
- The GUI has been rendered offscreen for all 16 navigation pages in both themes.
- The live nftables backend has been exercised end to end — probe, arm, apply,
  verify, rollback, persist, plus a bystander table surviving both — on a real
  kernel, inside a throw-away `unshare -rn` network namespace created for the test.
