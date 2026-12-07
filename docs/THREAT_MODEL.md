# Threat model

This document states what Wulfwall protects, where the trust boundaries are, who
the plausible adversaries are, and which code implements each mitigation. It also
states, without hedging, what is **not** yet protected because the relevant
feature does not exist in this build.

Scope: Wulfwall 0.1.0 as shipped in this repository — SQLite-backed configuration
management, local read-only discovery, the nftables compiler, and the staged
deployment engine running against a **simulated** backend.

## Assets

| Asset | Where it lives | Why it matters |
| --- | --- | --- |
| Policy intent (objects, rules, sections) | `network_objects`, `policies`, `policy_sections`, `rules`, `rule_object_refs` | Losing or silently altering it changes what the network allows |
| Revision content | `revisions.content` (JSON) | Historical record of what was intended |
| Deployment history and diffs | `deployments` | Evidence of what was applied and when |
| Generated rulesets and pre-deploy backups | `~/.local/state/wulfwall/artifacts/` | Recovery material; also reveals topology |
| Discovery snapshots (addresses, containers, peers, proxy config) | `discovery_runs`, `discovered_interfaces`, `discovered_containers` | A map of the estate; useful to an attacker |
| Audit trail | `audit_events` | Accountability; also attacker-relevant to erase |
| Node definitions (addresses, SSH user, key *path*, host key fingerprint) | `nodes` | Positions of management entry points |
| WireGuard private keys, passwords, sudo credentials | **nowhere** — deliberately absent | Never collected, therefore never leaked |

## Trust boundaries

```
 [ operator ] ──GUI/CLI──▶ [ Wulfwall process ] ──ProcessRunner──▶ [ local tooling ]
                                    │                          ip, ss, nft, docker, wg,
                                    │                          iptables-save, ufw,
                                    ▼                          systemctl, uname
                          [ SQLite database + artefacts ]
                                    │
                                    ▼
                          [ FirewallBackend ]   (simulated in this build)
                                    │
                              ─ ─ ─ ┼ ─ ─ ─      ← boundary that is NOT crossed yet:
                                    ▼             remote host over SSH (not implemented)
                            [ managed Linux node ]
```

Five boundaries are crossed by real code:

1. **Frontend → core.** Same process, same user. A frontend cannot bypass
   validation; `DeploymentEngine` re-validates independently of any UI.
2. **Core → external tool output.** Untrusted text: tool output is parsed by
   `discovery::DiscoveryParsers`, which assumes hostile input.
3. **Core → file system.** Private directories and files are created with
   restrictive modes; private files are refused when they are symlinks or
   group/other-writable.
4. **Core → SQLite.** All statements are prepared with bound values; foreign keys
   are enforced; every write runs inside `BEGIN IMMEDIATE`.
5. **Core → firewall backend.** The only implementation is simulated. The
   boundary that matters — reaching a remote host — is not crossed in this build.

## Adversaries

| Adversary | Capability assumed |
| --- | --- |
| Malicious remote output | Can return arbitrary bytes from a tool Wulfwall runs (compromised `docker`, spoofed JSON, truncated documents, enormous documents) |
| Malicious configuration import | Can hand the operator a crafted export file or a crafted SQLite database |
| Compromised target | Controls everything the target reports about itself: hostname, distribution, ruleset, capabilities, peer list |
| Careless administrator | Legitimate access, but rushes: deploys on a Friday, edits a live rule, never reads the diff |
| Local unprivileged user | Can read files the operator's umask left readable; can place symlinks in paths the operator will write to |
| Network attacker | Can interfere with a future SSH session (relevant only once `SSH_TRANSPORT.md` is implemented) |

Wulfwall is not designed against a **root-level attacker on the machine running
Wulfwall**: root can read the database, the artefacts and the audit trail, and can
replace the binary. It is also not designed against an attacker who already
controls the managed target's kernel.

## Mitigations mapped to code

### Shell-free execution — `src/transport/ProcessRunner.cpp`

- `QProcess` with `setProgram()` and `setArguments()`; the argument list is a
  `QStringList`, never a shell string. No `sh -c` appears anywhere in the tree.
- `setStandardInputFile(QProcess::nullDevice())` — a tool cannot block waiting for
  input, and nothing typed can be fed to it.
- A per-call deadline (default 8000 ms, 3000–6000 ms in discovery) with
  `kill()` and a bounded second wait, so a hung tool cannot hang Wulfwall.
- Output caps per stream (default 4 MiB; 4096 bytes for `sysctl`) with a
  `truncated` flag rather than unbounded growth.
- Executables are resolved through `QStandardPaths::findExecutable()`; an
  absolute path is accepted only when it is executable.

### Defensive parsing — `src/discovery/DiscoveryParsers.cpp`

- Parsers are pure: no I/O, no process involvement, no exceptions. Every one
  returns `Result<...>` and reports `ParseFailure` instead of throwing.
- Hard caps: 512 interfaces, 64 addresses per interface, 4096 routes, 4096
  sockets, 1024 containers, 1024 WireGuard peers, 20000 iptables rules.
- Malformed JSON is a failure, not a partial guess. Malformed *lines* inside a
  line-oriented document (for example one broken `docker ps` record) are skipped
  so one bad record cannot abort the whole parse.
- Container inspection is capped at 64 `docker inspect` calls per run so a host
  with hundreds of containers cannot stall discovery.

### Private keys are never read

- Discovery runs `wg show` (human-readable) and the machine-readable selectors
  `latest-handshakes` and `transfer`. It deliberately never uses the `dump`
  format, which contains private keys (`DiscoveryParsers.h`, `LocalDiscovery.cpp`).
- `parseWgShow()` explicitly discards `private key` and `preshared key` lines.
- `DiscoveredVpnPeer` carries a public key, endpoint, allowed IPs and counters —
  no secret material.

### No credentials in the database

- `nodes` stores `identity_file` (a *path*), `host_key_fingerprint` (a
  fingerprint) and `auth_method` (an enum key). No column stores a key, a
  passphrase or a password.
- `AuthMethod::Password` and `AuthMethod::KeyboardInteractive` exist as enum
  values because the SSH design needs them; nothing in this build stores or
  prompts for such a credential.
- `core::Error` "never carries credentials" is a stated invariant of the type and
  `db::queryError()` deliberately excludes bound parameter values from messages.

### File-system hygiene — `src/core/Paths.cpp`

- `ensurePrivateDir()` creates directories with `0700`, refuses to trust a
  symlink, refuses a non-directory, and fails when `chmod` does not take effect.
- `writePrivateFile()` writes through `QSaveFile` (temporary file plus atomic
  rename in the destination directory) and then applies `0600`.
- `verifyPrivateFile()` refuses symlinks, non-regular files, and any file that is
  group- or other-writable. It is applied to `wulfwall import` input.
- `Database::backupTo()` creates the target directory privately, refuses to
  overwrite an existing file, and restricts the backup to owner read/write.

### Database integrity — `src/database/Database.cpp`

- `PRAGMA foreign_keys=ON` per connection (SQLite defaults it off).
- 18 foreign key relationships; `rule_object_refs.object_id` and
  `group_members.member_id` use `ON DELETE RESTRICT`, so a referenced object
  cannot be deleted out from under a policy.
- Every statement is prepared with named binds; the only values interpolated into
  SQL are an integer `busy_timeout` (clamped to 100..600000) and a
  single-quote-escaped backup path for `VACUUM INTO`.
- `PRAGMA journal_mode=WAL`, `synchronous=NORMAL`, `temp_store=MEMORY`,
  `busy_timeout` (default 5000 ms).
- All writes use `BEGIN IMMEDIATE` so two writers cannot both decide a change is
  safe and then conflict at commit time.
- `PRAGMA integrity_check` is available as `wulfwall database check` and from the
  Tools menu.

### Never flushing the global ruleset

- The compiler emits exactly one table, `table inet ww_wulfwall`, with two chains
  (`input_v4`, `input_v6`). It never emits `flush ruleset`.
- `MockNftablesBackend::syntaxCheck()` fails a candidate that contains
  `flush ruleset`, that has unbalanced braces, or that declares no table. This is
  a structural stand-in for `nft --check` that also encodes the ownership rule.
- `NftablesBackend` never generates a script of its own from a template: it applies
  the compiled artefact and deletes only the three tables it owns, after checking
  that each exists. Native validation (`nft -c -f`) runs on a 0600 file before the
  apply step, so a candidate the kernel would reject never reaches it.
- `tst_compiler::neverFlushesTheGlobalRuleset` and `scopesItsOwnTable` assert both
  properties.

### Ownership boundaries

- `domain::RuleOwnership` names five owners: Wulfwall, Docker, system, third
  party, unmanaged. Wulfwall claims only the first.
- Discovery records "Docker-managed tables or chains detected; Wulfwall will not
  modify them" and a mixed nftables/iptables warning instead of normalising the
  host silently.
- `discovery_runs.payload` keeps raw `nft -j list ruleset` and `iptables-save`
  output verbatim, so unsupported configuration survives as evidence.

### Validation before deployment

- `validation::PolicyValidator` produces stable finding codes; errors and critical
  findings set `blocksDeployment()`, and `DeploymentEngine` refuses to continue
  past the `validate` stage when that is true, attaching each blocking message as
  an error detail.
- `security.ssh_lockout` is `Critical`: a deny that covers the management port
  before any allow would lock the operator out.

### Armed rollback

- The engine arms rollback before `apply` and disarms it only after `persist` and
  `confirm`. Both backends refuse with `Locked` when no marker exists, so the
  ordering cannot be skipped by a buggy caller.
- The live backend arms a watchdog that is a **separate process**, so it still
  fires when Wulfwall is killed, frozen or locked out by the rules it just applied.
  The restore script is generated with compile-time table names only; every path,
  the timeout and the `nft` binary are positional parameters, never interpolated.
- `tst_deployment::applyRefusesWithoutArmedRollback` and
  `tst_nftables_backend::applyRefusesWithoutArmedRollback` prove it, the latter
  with an empty command journal.

### Production guard

- `DeploymentEngine` refuses a non-dry-run deployment to a node whose environment
  is `production` unless `confirmationPhrase` equals the node display name.
- The CLI additionally refuses a production target without `--yes`, and the GUI
  disables the Deploy button until the name is typed.

### Concurrency and locking

- One `QLockFile` per node (`<artifacts>/deployments/<nodeUuid>/deployment.lock`,
  stale threshold 120 s, 2 s acquisition timeout) prevents two deployments to the
  same node from overlapping.
- Drift detection refuses a deployment when the running configuration no longer
  matches the last successful artefact, unless drift is explicitly allowed.

## Threat table

Status vocabulary: **mitigated** — implemented and testable in this tree;
**partial** — implemented with a stated gap; **not implemented** — the feature it
would protect does not exist yet.

| # | Threat | Mitigation | Status |
| --- | --- | --- | --- |
| 1 | Command injection through a crafted argument | Argument vectors, no shell, fixed command lines (`ProcessRunner`) | Mitigated |
| 2 | Denial of service via hostile or enormous tool output | Timeouts, per-stream caps, parser cardinality caps, 64-container inspect cap | Mitigated |
| 3 | Parser crash or memory corruption on malformed input | `std::expected` returns, no exceptions in parsers, line-level skipping | Mitigated |
| 4 | WireGuard private key disclosure | `wg show` only (never `dump`); parser discards private/preshared keys | Mitigated |
| 5 | Credential theft from the configuration database | No credential column exists; key *paths* only | Mitigated |
| 6 | SQL injection | Prepared statements with named binds; no string-built SQL with user data | Mitigated |
| 7 | Dangling references after object deletion | `foreign_keys=ON`, `ON DELETE RESTRICT`, `object.missing` finding | Mitigated |
| 8 | Accidental wipe of Docker or system rules | Scoped `table inet ww_wulfwall`, no `flush ruleset`, backend rejects a flush | Mitigated |
| 9 | Deploying a policy that cannot be expressed | Validation gate plus backend capability warnings | Mitigated |
| 10 | Locking the operator out via SSH deny ordering | `security.ssh_lockout` is critical and blocks deployment | Partial — static analysis only, no live connectivity probe |
| 11 | Two processes corrupting the configuration | WAL, `busy_timeout`, `BEGIN IMMEDIATE`, per-node lock file | Mitigated |
| 12 | Deployment without a recovery path | Rollback armed before apply; backend refuses otherwise | Mitigated |
| 13 | Silent overwrite of concurrent changes | Drift detection against the last artefact | Mitigated |
| 14 | Accidental production change | Node-name confirmation, `--yes`, dry-run | Mitigated |
| 15 | Symlink attack on a private file | `refusing to trust symbolic link`, `QSaveFile` temp+rename | Mitigated |
| 16 | Local disclosure of the database | Data directory `0700`, artefacts and backups `0600` | Partial — the SQLite file itself is created with the process umask (0644 under umask 022); protection comes from the `0700` directory |
| 17 | Local disclosure via artefact paths | Leaf artefact directories `0700`, files `0600` | Partial — intermediate directories such as `artifacts/backups` are created by `mkpath` before the mode is applied and keep the umask default |
| 18 | Tampering with the audit trail | Append-only table, no update or delete helper | Partial — no signature chain, no hash anchoring; anyone with write access to the file can edit it |
| 19 | Malicious configuration import | Import is validated with `verifyPrivateFile()` and then refused | Partial — disabled, so it cannot be abused yet; also means it is untested |
| 20 | Docker published-port bypass of host rules | Validation emits `docker.published_port_bypass` | Partial — detected and explained, not prevented |
| 21 | Host key substitution / man-in-the-middle | `ErrorCode::HostKeyFailure`, `host_key_fingerprint` column, design in `SSH_TRANSPORT.md` | **Not implemented** — no SSH transport exists in this build |
| 22 | Credential prompt interception (MFA, keyboard-interactive) | Design in `SSH_TRANSPORT.md` | **Not implemented** |
| 23 | Compromised target reporting false state | Nothing can detect this: discovery trusts the target's own output | **Not implemented** — recorded in `KNOWN_LIMITATIONS.md` |
| 24 | Unprivileged discovery silently returning partial data | Every gap becomes a `warnings` entry (`nftables ruleset is not readable as an unprivileged user`, `WireGuard state requires privileges`) | Mitigated — reported, not hidden |
| 25 | Privilege escalation from Wulfwall itself | No `setuid`, no `sudo`, no capability change: only `ProcessRunner` runs, as the invoking user | Mitigated by construction |

## Explicit non-goals

- Wulfwall does not defend the host from an attacker who is already root there.
- Wulfwall does not encrypt the database; full-disk or home-directory encryption is
  assumed if that is required.
- Wulfwall does not attempt to prove that a *deployed* policy is what the target is
  running beyond the backend's `verify()` step, and in this build that step reads
  the simulated state, not a kernel.
- Wulfwall does not sandbox discovery tools; they run as the invoking user with
  whatever privileges that user has.

## Related reading

- `SSH_TRANSPORT.md` — the transport that threat 21 and 22 depend on.
- `DEPLOYMENT_SAFETY.md` and `ROLLBACK.md` — the safety machinery in detail.
- `DATABASE.md` — schema, foreign keys and what is never stored.
- `KNOWN_LIMITATIONS.md` — the plain list of gaps.
