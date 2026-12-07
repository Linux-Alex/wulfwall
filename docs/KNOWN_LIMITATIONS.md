# Known limitations

This document is the authoritative list of what Wulfwall **does not** do in
version 0.1.0. Everything listed here is a deliberate boundary of this build, not
a defect, and nothing here is silently worked around.

## Deployment and enforcement

| Limitation | Consequence |
| --- | --- |
| The only firewall backend is `MockNftablesBackend` | The host firewall is never modified. The full staged workflow (lock, drift check, backup, armed rollback, verification) runs, but against a JSON state file. See `docs/FIREWALL_BACKENDS.md`. |
| No systemd rollback unit is installed | Rollback survives a crash of *this* process (the marker file persists) but not a reboot on a real target. See `docs/ROLLBACK.md`. |
| No iptables-nft compiler | Hosts that only expose iptables cannot be managed yet; validation warns when the detected backend is UFW or firewalld. |
| Security zones are not resolved to interfaces | The interface column only matches Interface objects; a zone in that column is ignored by the compiler and flagged by validation. Zone-to-interface mapping is a later milestone. |
| No multi-backend transaction | Nothing claims atomicity across Docker plus nftables. |

## Remote operation

| Limitation | Consequence |
| --- | --- |
| No SSH transport | Discovery and deployment work on the local system only. `docs/SSH_TRANSPORT.md` describes the intended design. |
| No remote discovery | The node list can describe remote systems, but the Discover action reports that remote discovery is not enabled. |
| No credential handling | Nothing stores passwords or MFA codes, because no authentication is implemented yet. |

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
| No packaging | No `.deb`, AppImage or systemd unit is produced; see `packaging/README.md`. |
| No multi-monitor profile management | Window geometry and dock state persist, but there is no per-setup profile switch. |

## Data

| Limitation | Consequence |
| --- | --- |
| Single SQLite file, single writer | WAL plus `BEGIN IMMEDIATE` serialises writers. Concurrent GUI/CLI use is safe, but there is no server mode. |
| No configuration import yet | Export exists; import is validated but deliberately not enabled (it returns `Unsupported`) because an importer must first be written with archive-attack defences. |

## What has actually been tested

- 9 automated suites (see `docs/TESTING.md`) pass in Debug, in Release with
  `-Werror` and under AddressSanitizer + UndefinedBehaviorSanitizer.
- Read-only discovery has been exercised against the reference workstation.
- The GUI has been rendered offscreen for all 16 navigation pages in both themes.
- **No deployment has ever touched a real firewall**, local or remote, and no
  remote system has been contacted.