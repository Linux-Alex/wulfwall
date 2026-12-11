# Wulfwall

**Unified Network Security Management for Linux.**

Wulfwall is a desktop and command line application that manages *existing* Linux
network-security infrastructure — nftables, iptables, Docker, WireGuard and
reverse proxies — through a single reusable-object policy model. It stores
objects, policies, revisions, discovery snapshots and deployment history in a
local SQLite database, compiles a policy into a reviewable ruleset file, and
executes deployments as a staged, rollback-protected workflow.

Version 0.1.0. Licence: MIT (see `LICENSE`).

## What Wulfwall is

- A management layer over firewall tooling that already exists on the host. It
  writes configuration for those tools; it does not replace them.
- Built around **reusable network objects** addressed by UUID. A rule references
  an object definition, never a copy of its address, so editing an object changes
  every rule that uses it.
- An application that **reports what it can and cannot verify**. Policies are
  validated before they can be deployed, and deployment is refused when blocking
  findings exist.
- A single C++ core with three intended frontends: a Qt Widgets desktop
  application (`wulfwall-gui`), a scriptable command line tool (`wulfwall`),
  and an optional terminal interface.

## What Wulfwall is not

- **Not a packet filter.** It contains no datapath, no kernel module and no
  packet-processing code. Enforcement is always performed by nftables, iptables,
  Docker or the reverse proxy on the target system.
- **Not a Docker replacement, VPN server or reverse proxy.** Those components are
  discovered, modelled and reasoned about, not implemented.
- **Not a configuration that silently rewrites your host.** In this build the only
  backend is a simulated one; see [Safety stance](#safety-stance).
- **Not a hosted service.** There is no network listener, no agent and no
  telemetry.

## Status

| Area | State in this build |
| --- | --- |
| Domain model (objects, groups, policies, rules, revisions) | Implemented |
| SQLite persistence, schema v1, WAL, migrations | Implemented |
| Object library, group flattening, cycle detection, depth limit | Implemented |
| Policy editor (chips, drag and drop, undo/redo, sections) | Implemented (GUI) |
| Validation engine with stable finding codes | Implemented |
| nftables compiler (scoped table, family aware) | Implemented for access policies |
| NAT policy compiler | Not implemented (model and schema exist) |
| Config diff (LCS unified diff) | Implemented |
| Deployment engine with staged workflow and rollback | Implemented |
| Firewall backends | Simulated backend only |
| Local read-only discovery | Implemented (local system) |
| Remote discovery over SSH | Not implemented |
| SSH transport | Not implemented (design in `docs/SSH_TRANSPORT.md`) |
| Revision capture / approval workflow | Schema and repositories implemented, no frontend action |
| Dynamic object refresh scheduler | Not implemented |
| CLI | Implemented (see `docs/CLI_REFERENCE.md`) |
| TUI (FTXUI) | Optional CMake target, not buildable in this build |
| Packaging (.deb, AppImage) | Not produced |

The authoritative list of gaps is `docs/KNOWN_LIMITATIONS.md`.

## Quick start

Requirements: a C++23 compiler, CMake 3.24 or newer, Ninja, and Qt 6.5 or newer
with the Core, Network, Sql, Concurrent, Test, Gui, Widgets, Svg and SvgWidgets
modules. The verified toolchain is documented in `docs/BUILD.md`.

```bash
# Configure, build and test a development tree
cmake --preset debug
cmake --build --preset debug
ctest --preset debug

# Run the desktop application
./build/debug/src/frontends/gui/wulfwall-gui

# Run the command line tool
./build/debug/src/frontends/cli/wulfwall status
./build/debug/src/frontends/cli/wulfwall nodes list
./build/debug/src/frontends/cli/wulfwall policy validate
./build/debug/src/frontends/cli/wulfwall deploy --node lab-gw-01 --dry-run
```

A fresh database is seeded with a small demonstration environment built from
documentation address ranges (RFC 5737 and RFC 3849) — no real infrastructure is
implied. See `docs/BUILD.md` for the other presets (`release`, `asan`,
`headless`) and `docs/CLI_REFERENCE.md` for every command.

## Safety stance

- **The default backend is simulated.** `wulfwall deploy` runs the complete
  staged workflow — lock, drift detection, compile, diff, validation, backup,
  transfer, syntax check, arm rollback, apply, verify, persist, confirm, disarm —
  but the "firewall" is a JSON document under
  `~/.local/state/wulfwall/artifacts/deployments/`. No nftables, iptables or
  Docker command is executed with intent to modify the host.
- **The live backend has to be asked for, twice.** `--backend nftables` (or the
  *Backend* group of the Deploy dialog) selects it, and it still refuses unless it
  can prove it runs in an isolated network namespace — otherwise
  `--allow-host-namespace` / the dialog checkbox has to state that this machine is
  the target. It owns three tables (`inet ww_wulfwall`, `ip ww_nat`, `ip6 ww_nat6`),
  validates every candidate with `nft -c` first, and arms a detached rollback
  before the first change. See `docs/FIREWALL_BACKENDS.md`.
- **Remote access is a pinned key, not a password.** Onboarding creates a dedicated
  `wulfwall-agent` account with a generated key and a single privileged helper; the
  operator's password is used once (from stdin) and destroyed. Host keys are pinned per
  node, a changed key is a hard failure, and an unpinned node is never contacted.
- **Nothing flushes a global ruleset.** The compiler emits a scoped
  `table inet ww_wulfwall` and the simulated backend rejects any ruleset that
  contains `flush ruleset`.
- **Rollback is armed before anything is applied**; the backend refuses to apply
  without it (see `docs/ROLLBACK.md`).
- **Production nodes require typing the node name** to confirm, and the CLI
  additionally refuses a production target without `--yes`.
- **The compiler never guesses.** A payload that a backend cannot express is a
  validation error, not a silent approximation.

## Screenshots

All images are rendered from this build with `wulfwall-gui --capture-pages`
(offscreen), so they show the real widget output rather than a mock-up.

| Dark theme | Light theme |
| --- | --- |
| ![Policy editor](docs/screenshots/policy-editor-dark.png) | ![Policy editor, light](docs/screenshots/policy-editor-light.png) |
| ![Dashboard](docs/screenshots/dashboard-dark.png) | ![Settings](docs/screenshots/settings-light.png) |
| ![Object library](docs/screenshots/object-library-dark.png) | ![Topology](docs/screenshots/topology-dark.png) |

## Where the data lives

| Purpose | Location |
| --- | --- |
| Configuration database | `~/.local/share/wulfwall/wulfwall.wwdb` |
| UI state and preferences | `~/.config/wulfwall/wulfwall.ini` |
| Deployment artefacts, backups | `~/.local/state/wulfwall/artifacts/` |
| Structured logs | `~/.local/state/wulfwall/logs/` |

The path is derived from the generic XDG directories plus a fixed `wulfwall`
component, so the GUI and the CLI open the *same* file. It can be overridden with
`--db <path>` or `WULFWALL_DATA_DIR`; state follows a redirected data directory,
and `WULFWALL_STATE_DIR` overrides it on its own. Files that matter are created
with mode `0700`/`0600`. `docs/DATABASE.md` describes the schema and the
concurrency contract.

## Tests

```bash
ctest --preset debug          # or: cd build/debug && ctest --output-on-failure
```

Nine Qt Test executables cover value types, the object index, persistence, the
compiler, discovery parsers, the deployment state machine, reversible commands,
the validation engine and GUI model consistency (chips data, drag payloads,
section collapsing, undo through `QUndoStack`). They pass in Debug, in Release
with `-Werror`, and under AddressSanitizer + UndefinedBehaviorSanitizer.
`docs/TESTING.md` explains what each suite proves and what is deliberately not
tested.

## Documentation

| Document | Contents |
| --- | --- |
| `docs/ARCHITECTURE.md` | Layering, dependency rule, threading, command model |
| `docs/THREAT_MODEL.md` | Assets, trust boundaries, threats and mitigations |
| `docs/ROADMAP.md` | Phases, what is done, what comes next |
| `docs/BUILD.md` | Verified build commands, options, sanitizers, troubleshooting |
| `docs/TESTING.md` | Test suites, fixtures policy, how to add a test |
| `docs/DATABASE.md` | Full schema, migrations, WAL contract, backups |
| `docs/FIREWALL_BACKENDS.md` | Backend interface, compiler output, ownership model |
| `docs/DOCKER_INTEGRATION.md` | Docker discovery and the published-port bypass |
| `docs/SSH_TRANSPORT.md` | Intended OpenSSH transport (design, not implemented) |
| `docs/DEPLOYMENT_SAFETY.md` | The staged deployment workflow in detail |
| `docs/ROLLBACK.md` | Arming, disarming and automatic rollback |
| `docs/GUI_DESIGN.md` | Information architecture, theme, editor interaction |
| `docs/TUI_DESIGN.md` | Terminal frontend evaluation and plan |
| `docs/CLI_REFERENCE.md` | Every command, option, exit code and output shape |
| `docs/KNOWN_LIMITATIONS.md` | Everything that is deliberately unfinished |
| `CHANGELOG.md` | Release notes |

## Licence

MIT. See `LICENSE`. The SVG icon set in `resources/icons` is original work
released under the same licence; its technical contract is documented in
`resources/icons/README.md`.