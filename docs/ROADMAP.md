# Roadmap

Ten phases. For each one this document states what exists in the tree today, what
is missing, and which document describes the detail.

Status vocabulary: **done** — implemented and usable in this build;
**partial** — implemented with a known gap; **next** — planned, not started.

## Phase summary

| Phase | Theme | Status |
| --- | --- | --- |
| 0 | Foundations (build, errors, logging, paths, identifiers, IP types) | Done |
| 1 | Domain model (objects, groups, policies, revisions) | Done |
| 2 | Persistence (SQLite schema v1, repositories, audit) | Done |
| 3 | Application layer (workspace facade, commands, seed data) | Done |
| 4 | Validation engine | Done |
| 5 | nftables compiler and configuration diff | Done (access policies) |
| 6 | Deployment safety (backend interface, staged engine, rollback) | Done: simulated and live nftables backends |
| 7 | Discovery (parsers, local collection, asynchronous runner) | Partial — local only |
| 8 | Frontends (desktop GUI, CLI) | Done (GUI and CLI); TUI not built |
| 9 | Hardening, documentation, packaging | Partial |

## Phase 0 — Foundations

**Done.** `core/Error` (`Status`/`Result`/`ErrorCode`/`Error`),
`core/Logging` (ten `QLoggingCategory` channels plus the `LogBus` ring buffer),
`core/Ids` (`QUuid` helpers), `core/Ip` (`IpAddress`, `Cidr`, `IpRange`,
`AddressExpression`), `core/Paths` (XDG locations, `0700` directories, `0600`
files, symlink refusal), and the CMake build with warning and sanitizer modules.

## Phase 1 — Domain model

**Done.** 23 object types including the built-in `Any` wildcard, static and
dynamic groups, `ObjectIndex` with recursive flattening, cycle detection and a
depth limit of 32, `ServiceSpec` normalisation, policies with ordered sections and
rules, `NatTranslation` fields, immutable `Revision` snapshots, node and
capability model, discovery and audit value types.

## Phase 2 — Persistence

**Done.** Schema version 1 with 17 application tables, append-only migrations
recorded in `schema_meta`, WAL journalling, `foreign_keys=ON`, prepared statements,
and six repositories. Details: `DATABASE.md`.

## Phase 3 — Application layer

**Done.** `Workspace` as the single facade (repositories, cached read model,
`mutate()`, validation, compile preview), eight reversible commands over a bounded
stack, and a deterministic demonstration environment built from RFC 5737 and RFC
3849 ranges. Details: `ARCHITECTURE.md`.

## Phase 4 — Validation

**Done.** Twenty stable finding codes are declared in
`validation/ValidationReport.h`; seventeen are emitted by `PolicyValidator` today
(object integrity, structural rule checks, duplicates, shadowing, unreachable
tails, address-family mismatch, SSH exposure and lockout ordering, public
exposure, Docker published-port bypass, unsupported backends).
`rule.disabled_in_sequence`, `rule.no_addresses` and `nat.conflict` are declared
but not yet produced.

## Phase 5 — Compiler

**Done for access policies.** `NftablesCompiler` emits a scoped
`table inet ww_wulfwall` with family-aware `input_v4`/`input_v6` chains,
traceable comments, counters and `WULFWALL:wulfwall:<n>` log prefixes.
`ConfigDiff` produces a unified diff from an LCS table.

**Next:** NAT compilation (see below), and `iptables-nft` emission
(`FIREWALL_BACKENDS.md`).

## Phase 6 — Deployment safety

**Done for both backends.** The `FirewallBackend` interface (probe, syntax
check, arm, apply, verify, rollback, persist, disarm), `MockNftablesBackend`, the
live `NftablesBackend` and the twenty-one-stage `DeploymentEngine` with drift
detection, backups, production confirmation and automatic rollback.

The live backend owns exactly `inet ww_wulfwall`, `ip ww_nat` and `ip6 ww_nat6`,
validates every candidate with `nft -c` before applying it, arms a detached
rollback watchdog before the first change, and refuses to act at all unless
isolation is proven or host access is granted explicitly. It is exercised end to
end in a throw-away `unshare -rn` network namespace. Details:
`DEPLOYMENT_SAFETY.md`, `ROLLBACK.md`, `FIREWALL_BACKENDS.md`.

**Next:** the same arming as a systemd unit, and the SSH transport that would let
this backend reach a *remote* target instead of only the local machine.

## Phase 7 — Discovery

**Partial.** Pure parsers for `ip -j`, `ss`, `nft -j`, `iptables-save`,
`ufw status`, `docker ps`/`docker inspect`, `wg show`, nginx/Apache2/Caddy
configuration and `systemctl` are unit tested. `LocalDiscovery` collects from the
local system through `ProcessRunner`, and `DiscoveryRunner` runs it off the GUI
thread.

**Next:** remote discovery, which requires the SSH transport.

## Phase 8 — Frontends

**Done:** desktop GUI (theme system, sixteen pages, four docks, policy editor with
object chips, drag and drop, undo/redo) and the CLI.

**Not built:** the FTXUI terminal frontend. `WULFWALL_BUILD_TUI=ON` currently
fails at configure time because `src/frontends/tui` does not exist.
Details: `GUI_DESIGN.md`, `TUI_DESIGN.md`, `CLI_REFERENCE.md`.

## Phase 9 — Hardening and release

**Partial.** Fourteen CTest entries pass — thirteen Qt Test executables plus the
network-namespace integration script — an ASan/UBSan preset exists, `-Werror` is
wired into the release preset, and the documentation set in `docs/` is written.

**Next:**

- SSH transport (`SSH_TRANSPORT.md`) — the single largest remaining item.
- Rollback arming as a systemd unit instead of a detached process, so it survives
  a reboot and can be listed and cancelled (`ROLLBACK.md`).
- Package builds: `.deb` and AppImage targets, desktop file and icon
  installation, and a documented upgrade path for schema v2.
- Wire the GUI filter field to a proxy model; make GUI deployment asynchronous.

## What comes next, in order

| # | Item | Blocked by | Detail |
| --- | --- | --- | --- |
| 1 | SSH transport over OpenSSH with host key pinning | — | `SSH_TRANSPORT.md` |
| 2 | Remote discovery using that transport | 1 | `THREAT_MODEL.md` (threat 21) |
| 3 | Deploy the live backend to a remote target through that transport | 1, 2 | `FIREWALL_BACKENDS.md` |
| 4 | Rollback arming as a systemd unit instead of a detached process | — | `ROLLBACK.md` |
| 5 | Dynamic-object refresh scheduler | — | `DATABASE.md` (dynamic columns) |
| 6 | Reverse-proxy write support (nginx/Apache/Caddy) | 1, 3 | `DOCKER_INTEGRATION.md` (read-only today) |
| 7 | `iptables-nft` emission and generator detection | 3 | `FIREWALL_BACKENDS.md` |
| 8 | Packaging: AppImage and a signed repository (the `.deb` exists) and schema v2 migration | 3 | `packaging/README.md` |

Done and no longer pending: the live nftables backend, the NAT compiler and editor
page, and the revision capture/compare/approve workflow.

## Explicitly out of scope

Wulfwall will not grow a datapath, a kernel module, an agent, a hosted control
plane or its own VPN implementation. The product boundary is management of
existing tooling; see `README.md` and `THREAT_MODEL.md` (non-goals).