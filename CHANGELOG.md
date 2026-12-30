# Changelog

All notable changes to Wulfwall are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.3] - 2026-12-30

### Fixed

- Agent onboarding and administrator SSH updates now set up signed updates
  for the provisioned agent account using the bundled release public key.
  Existing signer configurations are preserved.
- The signed update setup menu opens the Wulfwall website documentation.

## [0.2.2] - 2026-12-30

### Added

- The desktop checks for updates at startup by default. Settings can install a verified
  Debian update through the system administrator prompt and reopen the same workspace.
- The SSH identities library shows routine management and agent update identities by
  node and login. Agent updates can reuse a saved administrator identity.
- After one-time administrator setup, signed agent releases can be installed over the
  existing agent SSH connection with server-side signature and version checks. The release
  ships a signed agent bundle and a setup archive with the release public key.
- Browse and refresh IPv4 and IPv6 prefixes for countries and continents. Geographic
  objects can be used in nftables access policy drafts.
- Reinstall the bundled agent helpers on a selected server through administrator SSH.

### Changed

- Settings groups appearance, updates and workspace maintenance using Wulfwall's shared tabs.
- The geographic object browser shows saved regions, IP family counts, and whether
  IPdeny has newer data. Select several regions to add them together.
- Topology opens with a grid of firewall nodes. Open a node to inspect its interfaces
  and containers in separate columns.

### Fixed

- The Europe continent preview includes its member countries and territories, including
  Slovenia. The separate Europe-wide registry allocation entry shows ranges tagged `EU`.

## [0.2.1] - 2026-12-29

### Added

- Add and edit firewall nodes from the desktop. Browse remote paths to connect Caddy
  and WireGuard installations, including Docker bind mounts and custom locations.
- Discover Caddy sites by hostname and group them by proxy instance. Add, edit, or
  remove sites in a draft Caddyfile, then validate and export the draft.
- Monitor node resources and processes with sortable columns, a process tree, full
  command lines, and guarded terminate and kill actions. Browse system and user
  systemd units, view terminal-style status, and manage services through an
  authenticated terminal session.
- Read the systemd journal and connected server log files in the desktop.
- Customize interface text size and table font size, alternating rows, and grid lines.
  The Help menu opens the online documentation.

### Changed

- Review live nftables rules and deployment results in the desktop. Deployment checks
  that the running rules still match the reviewed state before applying changes.
- Import and export workspaces from the desktop with a preview of ignored node records
  and missing policy bindings. Deleting an access policy table requires explicit
  confirmation and creates a local backup.
- Access policy toolbars expose undo and redo. Object group editing makes members easier
  to find and shows which groups reference the selected object. Network object categories
  can be expanded or collapsed together.
- Revision actions have their own toolbar. Remote requests show activity while they run.
  The demo workspace has more complete policy, discovery, and deployment examples.

### Fixed

- Double-clicking a rule name opens Rule Properties without starting a second inline
  name editor. Rule Properties shows comments saved by older versions.
- Systemd inventory handles whitespace-delimited output, and WireGuard peer metrics
  stay associated with the interface that reported them.
- Checkbox ticks render clearly, and policy object chips honor table row colors.

## [0.2.0] - 2026-12-28

### Added

- Firewall node selection for access and NAT policies, revisions, deployment history,
  and discovery. Objects can be shared or owned by one node, with scope filters and
  validation for references to another node's objects.
- Apache virtual-host discovery follows enabled-site symlinks and reports each virtual
  host with aliases, listeners, configuration path, and upstreams. The desktop can
  edit supported upstreams, create and enable sites on the host or a registered
  Debian-style container, and enable supported host modules. The agent checks the
  configuration and restores the previous state when validation or reload fails.
- Settings reports desktop and agent versions, downloads verified desktop release
  packages, and updates existing agents over an authenticated administrator SSH session.
- The topology supports zoom, panning, touchpad gestures, and details for selected
  discovery items.

### Changed

- The dashboard is the first page for new workspaces. The app remembers the last page
  and selected node. The dashboard, light theme, navigation, and object panel have been
  refreshed.
- Access Policies has one row for firewall and policy selection and one for rule editing.
  Double-click an object to edit it or use the action, logging, and schedule cell menus.
  The object filter is visible and dismissible. History views show readable revision or
  deployment details with JSON and diffs in separate tabs.

### Fixed

- Policy chips stay inside their cells and keep their full labels when space permits.
  Discovery and history tables have resizable columns, and the sidebar stays in place
  when the firewall selector appears.
- Remote desktop deployment previews are rehearsal-only. Validation warns when a saved
  schedule cannot be enforced by the firewall backend.

### Upgrade

- Existing agents can be upgraded from **Settings → Updates**. Apache writes also
  require administrator opt-in on the node. See
  [agent updates](docs/UPDATES.md) and [Apache management](docs/APACHE_MANAGEMENT.md).

## [0.1.1] - 2026-12-26

### Fixed

- nftables applies default verdicts independently of log rate limits. Connection-only
  logging also leaves the verdict's match conditions intact.
- Access policies compile mixed service groups as alternatives by protocol. Empty service
  groups contribute no rule. ICMP types and codes, and numeric IP protocols, retain their
  match conditions in the applicable IPv4 and IPv6 chains.
- NAT preserves the address family of source and destination selectors, emits both TCP and
  UDP alternatives, and formats IPv6 translation targets with ports correctly.
- Each nftables rollback watchdog checks its own deployment token before restoring rules.
  Existing remote nodes need the updated privileged helper to get this fix.
- Post-deployment verification checks the exact rule comments and their occurrence counts
  in Wulfwall-owned tables.

### Changed

- Updated the project README and included its illustrations in the Debian package.
- Set the Debian package's minimum Qt runtime to the version used to build it.

## [0.1.0] - 2026-12-13

### Added

- **`wulfwall import <file>`** reads back the document `wulfwall export` writes, in one
  transaction: the whole file parses and validates or nothing is written, duplicate names are
  refused rather than merged, the `nodes` section is reported as ignored (host keys come from
  bootstrap, not from a file) and a policy bound to a node this workspace does not have keeps
  its rules and loses the binding, per policy. Round-trip tested.
- **Boot persistence is installed by bootstrap**: `/usr/local/lib/wulfwall/apply-persisted` plus
  `wulfwall-firewall.service`, enabled. The hook deletes only the tables Wulfwall owns before
  `nft -f /etc/wulfwall/wulfwall.nft`, because the artefact assumes they are absent -- loading
  it twice appends the whole ruleset (measured: 12 rules, then 24). Verified on a production
  host: `systemctl restart wulfwall-firewall.service` leaves exactly one copy running.
  `deploy --persist` warns when the target has no hook, and `--volatile` says out loud that
  nothing was recorded.
- **`nodes set --node <name> [--name] [--environment] [--address] [--port]`** edits a node in
  place, which is how a node leaves `Testing` and starts requiring approved revisions.
- **`--default-action allow|deny`** on `policy compile`/`diff`/`validate`/`deploy`: the implicit
  verdict of a ruleset was a hard-coded `deny` with no way to choose it, which is wrong for a
  host that already has its own policy scoped to one interface.
- **`--management-source` is honoured by `policy compile` and `policy validate`**, not only by
  `deploy`. The artefact a reviewer reads and the artefact that is applied now come from the
  same context, and the lockout analysis describes the file instead of guessing.
- **`scripts/collect-fw-audit.sh`**: read-only audit of a host's firewall (nftables, iptables
  and legacy, ufw, Docker, persistence files, interfaces, routes, listeners, kernel switches,
  reverse proxies, WireGuard interface names). Fourteen sections, no writes, no reload, no
  secrets.

### Fixed

- **The IPv6 chain accepted everything.** Port matches were emitted only into `input_v4`,
  leaving every port-scoped rule in `input_v6` as `iifname "eth0" counter accept` -- an
  unconditional accept for the whole family, on a dual-stack host. Ports are layer 4 and now
  appear in both chains, with an invariant test: no accept without a match.
- **Loopback and return traffic were not accepted by construction.** A deny default dropped the
  replies to every connection the host opened (DNS, updates, live SSH) and every `127.0.0.1`
  service. Both rules are now the chain prelude, after the family guard, and both are marked.
- **The validator described the draft, not the artefact**: it reported a false *critical*
  lockout because it did not know the compiler prepends a management allow; it read an ICMP
  service as "every port" and reported ICMP rules exposing MySQL and Redis; it claimed an
  any/any deny was "fully covered" by a narrow one (an empty column means *any*, and was
  compared as a subset); and it reviewed the entire object library, so demo objects nothing
  referenced could block a deployment.
- **The iptables emitter produced files iptables refused**: a group of 18 ports hit multiport's
  15-entry limit and `iptables-restore` rejected the whole file. Rules are now split, and the
  split is kernel-checked.
- **Drift and the review diff compared two renderings of the same ruleset.** nft returns
  counters, one-element sets without braces and its own element order, so every no-op
  deployment showed a total rewrite. Both sides are normalised (counters, set braces, element
  order, indentation), a no-change deployment now skips apply/verify/arm, and stages it did
  not run are reported as `[--]   <stage> -- not run: <reason>` instead of a green `[ok]`.
- **`persist` no longer claims success when nothing was written** (`--volatile`, or no path),
  for the same reason.
- **The host key was demanded on every bootstrap.** Confirmation is now a one-time act: a node
  whose key is already pinned compares the offered key and continues; a *different* key stops
  the run with both fingerprints. `wulfwall nodes bootstrap` also prompts for the admin
  password and reads it with the echo off -- it used to wait silently for stdin, which looked
  like a hang.
- **The integration test could not fail.** It asserted a phrase the CLI never printed
  (`deployment complete`) behind a fallback that accepted any exit code of zero, and matched
  kernel state with `nft list ruleset | grep -q` under `pipefail`, where SIGPIPE turns a
  successful match into a red test. That was the intermittent failure.
- **Debian package** (`./scripts/build-deb.sh`): a `.deb` built with CPack from the release
  preset — the two frontends, the icon set (rendered from the emblem, named `wulfwall.png`
  per hicolor rules), the desktop entry, AppStream metadata and the documentation.
  Dependencies accept both Qt spellings (`libqt6gui6t64 | libqt6gui6`) so one package
  installs across releases. Verified by installing it into a clean `ubuntu:26.04` container
  and running the CLI, a local discovery and the GUI page capture there. No service, no
  timer, no firewall rule and no listener is installed.
- **`--backend iptables-nft`** now deploys: the backend owns a chain and one jump rule,
  validates with `iptables-restore --test`, applies with `--noflush`, relies on the
  chain flush in the artefact for idempotence, verifies rule comments in `iptables-save`
  and rolls back locally. Verified twice in a container (the second run reports no drift).
  Remote iptables deployment says so plainly: unsupported until the target-side watchdog
  can run `iptables-restore`.
- **SSH connection multiplexing** (`ControlMaster=auto`, `ControlPersist=30s` on a socket
  beside the pinned known_hosts), so a deployment does not pay a handshake per stage.
- **Drift detection is backend-agnostic and two-directional**: a marker missing from the
  running ruleset, or one present that the artefact never declared, is drift.
- `--version` and `--help` work on a packaged binary (QCommandLineParser only
  handles them in `process()`, which this CLI does not use).
- **Remote deployment.** The live nftables backend runs over a `transport::Channel`, so
  `wulfwall deploy --node <remote> --backend nftables --persist <path>` compiles locally and
  applies, verifies and persists *on the target*: candidate written to
  `/var/lib/wulfwall/candidate.nft` through the agent helper, validated there with
  `nft -c -f`, applied with `nft -f`, verified by reading the ruleset back. Rollback is
  armed as a detached root watchdog on the target (`ctl arm` / `ctl disarm`).
- **Remote lockout survived and fixed.** Deploying a deny-by-default policy to a test VM
  dropped the deploying session; the watchdog on the target brought it back after its
  timeout. Two bugs found: the watchdog restored without deleting the tables Wulfwall
  owns (a restore cannot undo a lockout), and it was an inline `sh -c` string whose
  `${...}` expanded in the wrong shell. Both fixed.
- **Remote deployment verified on a real machine.** `wulfwall deploy --node <vm> --backend nftables`
  now runs the whole staged workflow against a KVM guest: apply, verify, persist
  (`/etc/nftables.d/wulfwall.nft`), confirm, disarm. Five defects fell out of doing it
  for real — the input chains were not family-disjoint (the IPv6 chain dropped IPv4
  traffic, killing the deploying session), a policy could cut the manager off (the
  artefact now opens with a management-allow rule for the address the routing table uses),
  verification relied on file comments that the kernel never stores (every rule now
  carries a `comment "WULFWALL:..."` after its verdict), `sudo` resolving the host name over DNS
  on every call looked exactly like a self-lockout (bootstrap now maps the name in
  `/etc/hosts`), and text-based drift detection false-positived on nft's own rendering
  (drift is decided by rule markers).
- **KVM lab** (`tests/remote/vm-lab.sh`): a disposable Ubuntu VM on the machine's own
  libvirt/KVM — copy-on-write overlay over a cached cloud image, cloud-init user with a
  password, appearing in virt-manager — for everything a container cannot test (reboot,
  systemd, boot-time persistence).
- **PATH fix**: the agent helper and the tool probe set `/usr/sbin:/usr/bin:/sbin:/bin`,
  because a non-login shell on Debian/Ubuntu has no `/usr/sbin` and `nft` lives there
  (remote discovery reported "nft is not installed" on a host that had it).
- **SSH transport.** `transport::Channel` abstracts the target, with a local and an SSH
  implementation; discovery runs the same collectors and parsers through either. Host keys
  are pinned per node in a private known_hosts with `StrictHostKeyChecking=yes`, no global
  known_hosts and `-F /dev/null`; a changed key is `HostKeyFailure` (critical) and an
  unpinned node is never contacted.
- **Two onboarding flows** (`nodes bootstrap`). *password once* uses an existing sudo
  account a single time to create `wulfwall-agent`, install a generated Ed25519 key, a
  root-owned privileged helper (`/usr/local/lib/wulfwall/ctl`) and a
  `NOPASSWD: <helper>` sudoers entry, then proves the result with a key login and a
  privileged read. *script* prints a self-contained POSIX script the operator runs, and
  finishes with the host-key fingerprint pasted back. The password is read from stdin,
  kept in a 0600 file for one connection and shredded; nothing secret is stored or logged.
- **Remote discovery**: `wulfwall discover --node <remote>` and the node page's Discover
  action read the target over SSH, with every warning naming the target it came from.
- **iptables-nft emitter** (`compiler/IptablesCompiler`): an access policy compiles to
  `iptables-restore` input that owns one chain (`WW-INPUT`) plus one jump rule, flushes only
  that chain, never touches a built-in chain or its policy, turns a logged rule into a LOG
  line plus a verdict line (one target per rule in iptables), expands address lists with a
  documented cap, and *skips* IPv6-only rules with a warning instead of widening them.
  `wulfwall policy compile --emit iptables-nft` prints it, and the integration test pipes
  it into real `iptables-restore --test` in the lab container. The backend that applies it
  is still missing.
- **Test lab and integration test**: `tests/remote/Dockerfile` + `lab.sh` run a disposable
  Ubuntu host, and `tests/integration/ssh_remote.sh` drives the real CLI against its real
  sshd — 19 checks including the refusals. `tst_ssh_transport` covers the offline parts.


- **Live nftables backend** (`deployment/NftablesBackend`): the real implementation of the
  `FirewallBackend` contract, driving `nft` through argv vectors only. It owns exactly
  `inet ww_wulfwall`, `ip ww_nat` and `ip6 ww_nat6`; it deletes only tables that exist
  (a blind `delete` aborts the whole script), validates every candidate with `nft -c`
  before applying it, and verifies after applying that every table and every generated
  rule comment is actually present in the kernel. Foreign tables are untouched — the
  integration test proves it for both apply and rollback.
- **Fail-closed host-namespace guard.** The backend refuses to act unless it can prove
  it runs in an isolated network namespace. An unprivileged process cannot read
  `/proc/1/ns/net` at all, so isolation must be declared and is then verified against
  `/proc/self/ns/net`; "cannot tell" is a refusal, not a permission.
- **Independent rollback arming on a real kernel.** `armRollback()` writes the previous
  configuration and a marker, then starts a *detached* `sh -c` watchdog whose body is a
  compile-time constant with paths and timeout passed as positional parameters. Removal
  is presence-checked per table, and disarming is the removal of the marker.
- `--backend mock|nftables`, `--persist <path>` and `--allow-host-namespace` on
  `wulfwall deploy`; the Deploy dialog gains a *Backend* group (simulated / live), a
  persist path and a consent checkbox that must be ticked before *Deploy* is enabled.
  A live deployment without `--persist` is refused before the first stage runs.
- `tst_nftables_backend` (guards, plus the full lifecycle when a namespace is declared)
  and `tests/integration/nftables_namespace.sh`, registered in CTest as
  `integration_nftables_namespace`, which runs the lifecycle on a real kernel inside a
  throw-away `unshare -rn` namespace and reports a skip (exit 77) where unprivileged
  namespaces are unavailable.

### Changed

- The detailed emblem is shown larger where it is used: 192 px centred at the top of the
  dashboard with the page title underneath, and 144 px in the About dialog (both were
  96 px).
- `logo-wulfwall-icon.svg` is cropped to its own ink bounds (`viewBox="3.8 3.8 40.4
  40.4"` instead of `0 0 48 48`), so the small mark fills the tile it is drawn into
  instead of sitting inside a 17 % transparent margin: ink coverage went from 53 % to
  75-82 % of the canvas at the same displayed size.
- Two brand marks instead of one. The detailed traced emblem is used where there is
  room for it (the dashboard banner and the About dialog, 96 px); everything small —
  sidebar header, window and task-bar icon — uses `logo-wulfwall-icon.svg`, the
  hand-simplified 48-unit artwork supplied with the icon set (1.3 kB, own gradients,
  pale rim so it reads on both themes). The detailed emblem was unreadable at 34 px.
  `IconProvider` now has `brandPixmap()`/`brandIcon()` (small mark) and
  `emblemPixmap()`/`emblemIcon()` (detailed, plate-aware).
- The application mark is now the operator's own emblem: a crenellated shield with the
  wolf and the keep inside a rounded badge, traced from the supplied artwork with
  potrace (42 paths, 8 tones, 2.9 % mean error against the source). It replaces the
  hand-drawn `logo-wulfwall.svg` / `logo-wulfwall-dark.svg` pair in the sidebar header,
  the window icon and the About dialog. The mark carries its own palette and a dark rim,
  so one file serves both themes; `brandPixmap()`/`brandIcon()` lost the `darkSurface`
  argument with it. The bare-shield variant is installed as
  `logo-wulfwall-emblem-shield.svg` for a one-line swap. In the dark theme the emblem
  renders on a pale rounded plate (`IconProvider::emblemPlateColour()`), because dark
  navy artwork on the dark sidebar had no contrast; the light theme needs no plate.
  `tst_gui_shell::brandMarkIsRendered` asserts the mark has its palette *and* that it
  stands out from the surface where it is actually drawn.
### Fixed

- `--capture-pages` silently skipped four pages: `selectPageForCapture()` compared a
  *navigation* index (headers included) with the page count, so every entry past that
  count — dashboard, monitoring, logs, settings — was never selected and its capture
  showed whichever page had been shown before. `docs/screenshots/dashboard-dark.png`
  and `settings-light.png` were therefore pictures of the wrong pages. The helper now
  resolves the navigation entry instead, and `tst_gui_shell::brandMarkIsRendered`
  asserts that selecting the dashboard really brings its page up.
- Collapsing a policy section hid the *next* section's name. The click toggled the model,
  the model reset dropped the column spans, and without its span a header is a 52 px cell
  whose name elides away. The page now owns the toggle and rebuilds spans and row heights
  on every structural change (collapse, filter, undo, drag reorder). Covered by
  `tst_gui_shell::collapsingASectionKeepsHeadersReadable`.
- The *Set action* and *Set logging* combo boxes went blank after applying one: the
  handler set the index to -1. Both controls now keep a permanent label row and return to
  it, so the text is always visible.
- The panel close button was the platform's dock glyph — small, framed, with an inner
  margin. The docks now use their own title bar with a plain ⨯ (and a detach glyph) in a
  24 px target, tinted per theme, with no frame.
- A rehearsal applied an identical candidate: the dry-run early return was guarded by
  `!diff.identical()`, so when the target already ran the candidate the run continued
  into backup, arm, apply, verify and persist. Harmless against the simulation, wrong
  against a kernel. `tst_deployment::dryRunWithIdenticalCandidateChangesNothing` now
  asserts that the simulated target is byte-identical afterwards.
- A rollback could fail halfway: the restore script began with unconditional
  `delete table` lines for all three owned tables, and `nft -f` aborts at the first
  error, so a rollback on a target without `ip ww_nat` reported
  *"Could not process rule: No such file or directory"* and restored nothing. Caught by
  the live integration test on its first run.
- `verify-backend` reported "the backend reports itself unavailable" and dropped the
  reason; the probe's notes (privileges, namespace guard, missing `nft`) are now
  attached as error details.
### First functional development build

### Added

- NAT compilation: a NAT policy (destination NAT, source NAT, masquerade, with
  optional port translation) compiles into `table ip ww_nat` / `table ip6 ww_nat6`
  with the same ownership and no-flush rules as the access compiler. `compileArtifact`
  combines the access and NAT documents for a node into the single file that is
  deployed, so one staged deployment covers both.
- NAT validation: missing translation target, masquerade with port translation,
  destination NAT to a subnet, cross-family translation and conflicting rules are all
  reported; an unresolved SecurityZone in the interface column is a warning instead of
  a silently inactive rule.
- NAT editor page: translation rule table with New/Edit/Duplicate/Delete/Enable/
  Disable/Preview and a dedicated rule dialog; the seed data gains an example NAT
  policy (publish HTTPS, masquerade the VPN pool, source-NAT internal egress).
- `policy compile` in the CLI prints the artefact a deployment would apply.

- Approval gate in the revision lifecycle: `revisions approve` / `revisions reject`
  (CLI and Revisions page) with an audited actor and reason. A production target only
  accepts an approved revision; the check runs before compilation or transfer. A
  revision captured with blocking findings is stored as `draft` and cannot be
  approved. Development and testing targets still deploy a freshly captured revision.

- **Shared core (C++23, Qt 6)** with no dependency on Qt Widgets:
  structured errors through `std::expected` and a stable `ErrorCode` set; IP value
  types (`IpAddress`, `Cidr`, `IpRange`, `AddressExpression`) with IPv6 compression,
  IPv4-mapped normalisation and family-safe containment; enum tables storing stable
  lower-case keys instead of integers; logging through `QLoggingCategory` plus a
  bounded in-process `LogBus`.
- **Domain model**: 23 object types including a built-in `Any` wildcard, nodes with
  discovered capabilities, policies with sections and rules, NAT translation fields,
  immutable revisions, audit events and discovery snapshots.
- **Object index** with nested group flattening, cycle detection, a nesting depth
  limit, and address/service resolution that treats an unresolved dynamic object as
  empty rather than as everything.
- **SQLite persistence**: schema version 1 (18 application tables plus `schema_meta`),
  forward-only migrations, WAL, `BEGIN IMMEDIATE` transactions, foreign keys,
  prepared statements, and `VACUUM INTO` backups with `0600` permissions.
- **Validation engine** with stable finding codes: invalid values, empty groups,
  cycles, missing references, wrong-field objects, duplicate/shadowed/unreachable
  rules, address-family mismatches, order-aware SSH lockout analysis, public
  exposure, Docker published-port bypass and unsupported backends.
- **nftables compiler** producing a scoped `table inet ww_wulfwall` with
  family-aware rules, traceable log prefixes and a hard refusal to emit a global
  flush; plus an LCS unified diff for review.
- **Deployment engine**: staged state machine (lock, refresh, drift, backend,
  compile, diff, validate, management check, backup, transfer, syntax check, arm
  rollback, apply, verify, persist, confirm, disarm), automatic rollback when apply
  or verification fails, and a production confirmation gate.
- **Read-only discovery**: system, interfaces, addresses, routes, listening
  sockets, nftables/iptables/ufw state with ownership classification, Docker
  containers and networks, WireGuard interfaces and peers (never private keys), and
  nginx/Apache2/Caddy virtual hosts, built on pure unit-tested parsers.
- **Qt Widgets GUI**: dark and light themes generated from design tokens, compact
  and comfortable density, 83 monochrome SVG icons tinted at runtime, dockable
  object library / validation / inspector / log panels and persistent geometry.
  The Forcepoint-style policy editor has 14 columns, object chips, drag and drop of
  objects into columns, drag reordering, Ctrl+D duplication, collapsible sections,
  search, bulk edits, inline rename, a validation column and undo/redo through
  `QUndoStack`. Further pages: dashboard, nodes, object library, topology,
  interfaces, routing, Docker, VPN, proxies, monitoring, logs, revisions,
  deployments and settings.
- **CLI** with human and JSON output, documented exit codes, `--dry-run`, `--yes`,
  node selection, discovery, validation, diff preview, deployment, audit log,
  export and database backup/integrity checks.
- **Tests**: 9 Qt Test suites covering address arithmetic, group resolution and
  cycles, schema and migrations, compilation, discovery parsers, the deployment
  state machine, undo/redo, validation and GUI model consistency.
- **Documentation** under `docs/`, MIT licence, CMake presets, sanitizer support and
  a `scripts/verify-build.sh` end-to-end check.

### Added

- The application mark: the operator's wolf-shield logo is now the window icon and
  the sidebar brand header, with a dark-surface variant (`logo-wulfwall-dark.svg`).
  Thirteen further logo concepts live in `ideas/` with a README describing each.
- Right-click menus on policy rows and cells (insert above/below, duplicate, delete,
  move up/down, enable/disable, properties, remove object, where used) and on object
  library entries (new, duplicate, edit, where used, add to group, delete).
- The object editor explains the selected type: what it matches, how the value is
  written, an example, and which rule columns accept it, with live value validation.
- Disabled rules are struck through and dimmed (Forcepoint convention).
- Object columns size themselves to their chips, and *Fit columns to content* is in
  the context menu, so object names are written out instead of being cut to
  `HTTPS (tc...`.

### Added

- Revision lifecycle: capture the draft as an immutable revision (`revisions capture`,
  or the Capture button on the Revisions page), compare two revisions by the
  configuration they compile to, restore a revision into the draft, and deploy a
  revision. A deployment now always names a revision: the revision becomes
  `deployed` and the node records its number.
- `revisions` CLI command (list, capture, compare, restore) and `deploy --revision`;
  every sub-command flag is registered globally, so no option is silently dropped.

### Changed

- The policy table no longer has an "On" column: a disabled rule is shown by the
  continuous strike line, and is toggled from the context menu.
- Policy cells always show every object: chips wrap onto additional lines and rows
  grow to fit, so no object name is elided. Row heights follow the current column
  width.
- A disabled rule is marked with one continuous strike line across the whole row,
  replacing the per-word font decoration.
- Double-clicking a rule opens its properties; choosing replacement objects is an
  explicit action in the context menu and in that dialog.
- Right-clicking a chip acts on that single object (edit, remove, show rules); dragging
  a chip moves that object instead of the whole row.
- "Show in policy table" filters the editor down to the rules that use an object while
  keeping every section header visible; the tool bar shows a removable filter badge.
- Ten further logo concepts in the wolf-plus-wall direction live in `ideas/`.

### Fixed

- The "Any" chip (and any chip with a port) was clipped at the end: the layout
  measured the bare object name while the paint step drew "name value", and the text
  rectangle consumed its own right padding. Layout and painting now share one
  measurement.

- Navigation labels were only assigned when the theme changed, so a first start in
  dark theme drew them in the background colour, and light theme kept the previous
  palette's icon tint. Labels and icons are now set before the first paint and
  re-tinted on every theme change, with explicit foreground colours instead of
  relying on the stylesheet.
- Dock title close/float buttons had the style's default hit area of a few pixels;
  they now have a 20x20 target and a hover state.
- Dropping a network object into a policy cell did nothing: a view delivers an item
  drop with row and column set to -1 and the target cell in `parent`, which the
  model ignored. Object drops work again, and dropping onto a section header
  creates a rule.
- The action column drew its label twice (once by the default delegate, once
  overpainted), which looked blurry; it is now painted in a single pass.
- The window crashed on exit because page models painted through the theme and icon
  providers, which were destroyed before the child widgets. The widget tree is now
  torn down first.

### Changed

- The default database path is resolved from the generic XDG data directory plus a
  fixed `wulfwall` component, so the GUI, CLI and TUI agree on one file regardless
  of their `applicationName()`.
- The navigation is grouped (Policy, Objects, Infrastructure, Operations, System)
  and opens on **Access policies**; the object library dock moved to the right so
  the navigation stays at the window edge.
- A fresh database receives the starter catalogue of common services, protocols,
  address ranges and service groups.
- Runtime state (logs, deployment artefacts, backups) follows a redirected
  `WULFWALL_DATA_DIR`, keeping tests and temporary workspaces isolated.

### Notes

- **No production deployment has been performed** and no remote system has been
  contacted. The only backend is simulated; the host firewall is never modified.
- Incomplete areas are listed in `docs/KNOWN_LIMITATIONS.md`.
