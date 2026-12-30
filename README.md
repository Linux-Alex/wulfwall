<p align="center">
  <img src="docs/images/hero.png" alt="Wulfwall — unified network security management" width="100%">
</p>

<h1 align="center">Wulfwall</h1>

<p align="center">
  <strong>Unified Network Security Management for Linux.</strong><br>
  One object model, one policy workflow, and a reviewable artefact — for the firewall tooling
  your hosts already run.
</p>

<p align="center">
  <a href="https://wulfwall.marinic.eu/">Website</a> ·
  <a href="https://wulfwall.marinic.eu/docs/">Documentation</a>
</p>

<p align="center">
  <img alt="licence: MIT" src="https://img.shields.io/badge/licence-MIT-blue.svg">
  <img alt="C++23" src="https://img.shields.io/badge/C%2B%2B-23-00599C.svg">
  <img alt="Qt 6" src="https://img.shields.io/badge/Qt-6-41CD52.svg">
  <img alt="platform: Linux" src="https://img.shields.io/badge/platform-Linux-lightgrey.svg">
  <img alt="no telemetry" src="https://img.shields.io/badge/telemetry-none-success.svg">
</p>

---

Wulfwall manages *existing* Linux network-security infrastructure — nftables, iptables,
Docker, WireGuard and reverse proxies — through a single reusable-object policy model.
Objects, policies, revisions, discovery snapshots and deployment history live in a local
SQLite database; a policy compiles into a ruleset file you can read; deployments run as a
staged, rollback-protected workflow that verifies itself against the kernel afterwards.

<table>
<tr>
<td width="150" align="center" valign="middle">
  <img src="docs/images/logo-badge.png" width="110" alt="Wulfwall emblem">
</td>
<td valign="middle">

**What it is.** A management layer over the firewall tooling that already exists on your
hosts. Reusable objects addressed by UUID, so editing an object changes every rule that
references it. Validation before deployment, a diff before every change, and a rollback
armed before the first packet is touched.

**How it runs.** The desktop and CLI run locally. Remote management uses a dedicated SSH
account and the helper installed during bootstrap. The target's own firewall and proxy
tools enforce the rules.

</td>
</tr>
</table>

## Highlights

| | |
| --- | --- |
| **Objects, not copies** | Hosts, networks, services, groups, interfaces, Docker objects and VPN peers. A rule references an object; the compiler flattens groups and emits the addresses |
| **A policy you can review** | Compiled access rules carry kernel-visible markers (`comment "WULFWALL:…"`) that deployment checks in the running tables |
| **Staged deployment** | Eighteen stages: lock, refresh, drift, compile, diff, validate, management check, backup, transfer, syntax check, arm rollback, apply, verify, persist, confirm, disarm |
| **Rollback before risk** | The backend refuses to apply without an armed rollback; a failed apply or verify restores the previous ruleset by itself |
| **Remote by default** | A pinned-key SSH channel drives the same code against another machine: bootstrap, discovery, deployment, verification |
| **Honest reports** | A no-change deployment says so and skips the work; a stage that did not run prints as `[--] not run`, never as a green tick |
| **Two frontends, one core** | A Qt 6 desktop application and a scriptable CLI over the same `wulfwall_core`; the core does not link Qt Widgets |

## Status

| Area | State in this build |
| --- | --- |
| Domain model, SQLite schema v1 (WAL, migrations), audit trail | Implemented |
| Object library, group flattening, cycle detection, depth limit | Implemented |
| Policy editor (chips, drag and drop, undo/redo, sections) | Implemented (GUI) |
| Validation engine with stable finding codes | Implemented |
| nftables compiler (scoped table, family-disjoint chains) | Implemented for access policies |
| iptables-nft emitter and backend | Implemented (multiport-safe, kernel-checked) |
| NAT policy compiler | Source NAT, destination NAT and masquerade for nftables |
| Deployment engine, drift detection, diff, rollback | Implemented — simulated and live backends |
| Local and remote discovery over SSH | Implemented |
| SSH transport, bootstrap of a privileged agent account | Implemented |
| Boot persistence (`wulfwall-firewall.service`) | Installed by bootstrap, verified on a live host |
| Revision capture / approval workflow | Implemented (GUI and CLI) |
| Configuration import / export | Implemented (one transaction, no silent merges) |
| CLI reference, automated test suites, `.deb` package | Implemented |
| TUI (FTXUI) | Optional CMake target, not buildable in this build |

The authoritative list of gaps is [`docs/KNOWN_LIMITATIONS.md`](docs/KNOWN_LIMITATIONS.md);
the plan is [`docs/ROADMAP.md`](docs/ROADMAP.md).

## Quick start

Requirements: a C++23 compiler, CMake 3.24+, Ninja, and Qt 6.5+ with Core, Network, Sql,
Concurrent, Test, Gui, Widgets, Svg and SvgWidgets. Desktop builds also require libarchive. The verified toolchain is in
[`docs/BUILD.md`](docs/BUILD.md).

```bash
cmake --preset debug          # configure
cmake --build --preset debug  # both frontends and the suites
ctest --preset debug          # automated tests

./build/debug/src/frontends/gui/wulfwall-gui           # desktop application
./build/debug/src/frontends/cli/wulfwall status        # command line

bash scripts/build-deb.sh     # ./build/release/wulfwall_0.2.2_amd64.deb
```

A fresh database is seeded with a demonstration environment built from documentation
address ranges (RFC 5737, RFC 3849) — no real infrastructure is implied.

### Managing a real host

```bash
# 1. onboard: creates the wulfwall-agent account, installs the helper and the boot hook,
#    pins the host key. Your sudo password is used once, from stdin, and then destroyed.
wulfwall nodes bootstrap --node edge-gw --address edge-gw.example.net --admin-user ops

# 2. read what the host actually runs (read-only: every call is a listing verb)
wulfwall discover --node edge-gw
wulfwall nodes inspect --node edge-gw

# 3. review the artefact, and let the host parse it without applying it
wulfwall --policy "Edge WAN input" policy compile --emit nftables > edge.nft
ssh -t ops@edge-gw.example.net 'sudo nft -c -f -' < edge.nft

# 4. deploy with an armed rollback, keeping a copy for the next boot
wulfwall deploy --node edge-gw --backend nftables --persist /etc/wulfwall/wulfwall.nft \
    --management-source 203.0.113.9 --rollback 120
```

## Screenshots

Captured at 1461 × 938 using a demo workspace.

| | |
| --- | --- |
| ![Dashboard with node status and recent activity](docs/screenshots/dashboard-dark.png)<br>**Dashboard** | ![Access policies with node and policy selectors](docs/screenshots/policy-editor-dark.png)<br>**Access policies** |
| ![Network object library in light theme](docs/screenshots/object-library-light.png)<br>**Network objects** | ![NAT policy table](docs/screenshots/nat-policy-dark.png)<br>**NAT policies** |
| ![Docker containers with their images, addresses, and published ports](docs/screenshots/docker-dark.png)<br>**Docker** | ![Apache virtual hosts with listeners, configuration paths, and upstreams](docs/screenshots/reverse-proxies-dark.png)<br>**Reverse proxies** |
| ![Revision history with a policy overview](docs/screenshots/revisions-dark.png)<br>**Revisions** | ![Deployment history with a rehearsal selected](docs/screenshots/deployments-dark.png)<br>**Deployments** |
| ![Topology canvas with discovered interfaces and a container](docs/screenshots/topology-dark.png)<br>**Topology** | ![Deployment preview with a configuration diff](docs/screenshots/deploy-dialog.png)<br>**Deployment preview** |

## Safety stance

- **The live backend has to be asked for, twice.** `--backend nftables` selects it, and it
  still refuses unless it can prove it runs in an isolated network namespace — otherwise
  `--allow-host-namespace` (or the dialog checkbox) has to state that this machine is the
  target. It owns three tables (`inet ww_wulfwall`, `ip ww_nat`, `ip6 ww_nat6`), validates
  every candidate with `nft -c` first, and arms a detached rollback before the first change.
- **Remote access is a pinned key, not a password.** Onboarding creates a dedicated
  `wulfwall-agent` account with a generated key and one privileged helper whose allowed
  paths and tools are compiled into it. Host keys are pinned per node, a changed key is a
  hard failure, and an unpinned node is never contacted.
- **Nothing flushes a global ruleset.** The compiler emits a scoped table, and the simulated
  backend rejects any candidate containing `flush ruleset`.
- **Rollback is armed before anything is applied**; the backend refuses to apply without it.
  See [`docs/ROLLBACK.md`](docs/ROLLBACK.md).
- **Production nodes require typing the node name**, and the CLI additionally refuses a
  production target without `--yes`.
- **The compiler never guesses.** A payload a backend cannot express is a validation error,
  not a silent approximation.

## Documentation

Read the [Wulfwall documentation online](https://wulfwall.marinic.eu/docs/).
The guides below are available in this repository.

| Document | Contents |
| --- | --- |
| [`ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Layers, ownership, the workspace facade, commands |
| [`BUILD.md`](docs/BUILD.md) | Presets, toolchain, packaging |
| [`CLI_REFERENCE.md`](docs/CLI_REFERENCE.md) | Every command and flag |
| [`DATABASE.md`](docs/DATABASE.md) | Schema, migrations, concurrency |
| [`DEPLOYMENT_SAFETY.md`](docs/DEPLOYMENT_SAFETY.md) | The eighteen stages, in order, with failure modes |
| [`FIREWALL_BACKENDS.md`](docs/FIREWALL_BACKENDS.md) | nftables and iptables-nft artefacts, line by line |
| [`SSH_TRANSPORT.md`](docs/SSH_TRANSPORT.md) | Host pins, the agent account, remote deployment, the labs |
| [`UPDATES.md`](docs/UPDATES.md) | Desktop release checks and server agent updates |
| [`APACHE_MANAGEMENT.md`](docs/APACHE_MANAGEMENT.md) | Apache site discovery, configuration and module management |
| [`ROLLBACK.md`](docs/ROLLBACK.md) · [`THREAT_MODEL.md`](docs/THREAT_MODEL.md) | Recovery, and what is trusted |
| [`TESTING.md`](docs/TESTING.md) · [`KNOWN_LIMITATIONS.md`](docs/KNOWN_LIMITATIONS.md) | How it is verified, and what it cannot do |

## Licence

MIT — see [`LICENSE`](LICENSE). The icon set in `resources/icons` is original work under the
same licence; its technical contract is documented in `resources/icons/README.md`.
