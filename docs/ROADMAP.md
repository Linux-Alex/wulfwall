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

**Persistence is installed, not just written.** Bootstrap installs and enables
`wulfwall-firewall.service`, which reloads `/etc/wulfwall/wulfwall.nft` at boot after
deleting only the tables Wulfwall owns. `deploy --persist` warns when a target has no such
hook, and `--volatile` deploys without one and says so. A deployment that changes nothing
skips arm/apply/verify and reports those stages as not run.

**Next:** the same arming as a systemd unit, and the SSH transport that would let
this backend reach a *remote* target instead of only the local machine.

## Phase 7 — Discovery

**Done, local and remote.** Pure parsers for `ip -j`, `ss`, `nft -j`, `iptables-save`,
`ufw status`, `docker ps`/`docker inspect`, `wg show`, nginx/Apache2/Caddy
configuration and `systemctl` are unit tested. `SystemDiscovery` collects through a
`transport::Channel`, so the same collectors run against this machine or a
bootstrapped host over SSH, and `DiscoveryRunner` runs them off the GUI thread. Read
only: every privileged call is a listing verb through the agent helper.

**Next:** turning what discovery finds into objects and a draft policy, which is the
step between "I can see the host" and "I can manage it" and is still manual.

## Phase 8 — Frontends

**Done:** desktop GUI (theme system, seventeen pages, four docks, policy editor with
object chips, drag and drop, undo/redo) and the CLI — including `import`/`export`,
`nodes set`, bootstrap in two flavours, discovery, deployment, revisions and the
audit trail.

**Not built:** the FTXUI terminal frontend. `WULFWALL_BUILD_TUI=ON` currently
fails at configure time because `src/frontends/tui` does not exist.
Details: `GUI_DESIGN.md`, `TUI_DESIGN.md`, `CLI_REFERENCE.md`.

## Phase 9 — Hardening and release

**Partial.** Eighteen CTest entries pass — sixteen Qt Test executables plus the
network-namespace and SSH integration scripts — and the same suites pass under the
ASan/UBSan preset; `-Werror` is wired into the release preset and the release build
is warning-free. The documentation set in `docs/` is written, and a `.deb` is built
and verified by installing it into a clean `ubuntu:26.04`.

**Done since the last revision:** the SSH transport, remote discovery, remote
deployment, the bootstrap that creates the agent account and the boot hook, the
configuration importer, the iptables-nft emitter and backend, and the read-only
firewall audit collector.

**Next:**

- The forward path: Wulfwall emits input chains only. A host that filters forwarded
  traffic (the common shape: one DNAT allowlist for the ports Docker publishes) has
  to keep that policy in its own tooling, because there is no `hook forward` emitter
  and no `ct status dnat` matching.
- Multi-port service objects: one object holds one port or one range, so a
  twelve-port host policy becomes twelve objects and a group.
- Reverse-proxy write support (nginx, Apache, Caddy): discovery reads those
  configurations, nothing generates them.
- `ct state invalid drop` and per-rule log rate limiting.
- Rollback arming as a systemd unit instead of a detached process, so it survives a
  reboot and can be listed and cancelled (`ROLLBACK.md`).
- An adopt step: turn a discovered host into objects and a draft policy instead of
  typing it.
- AppImage/RPM targets, a signed repository, and a documented schema v2 migration
  path.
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