# CLI reference

`wulfwall` is the scriptable frontend. It shares the database, domain model,
validator, compiler and deployment engine with the graphical application.

## Invocation

```text
wulfwall [options] <command> [command arguments]
```

## Global options

| Option | Meaning |
| --- | --- |
| `--db <path>` | Configuration database (default `$XDG_DATA_HOME/wulfwall/wulfwall.wwdb`) |
| `--json` | Machine-readable output on stdout; errors become `{"ok": false, "error": {...}}` |
| `--verbose` | Extra diagnostics on stderr, including audit events as they are written |
| `--quiet` | Suppress informational output (errors still go to stderr) |
| `--dry-run` | Plan only; change nothing |
| `--yes` | Confirm dangerous operations non-interactively |
| `--no-seed` | Do not create the demonstration environment on a fresh database |
| `--node <name>` | Target node name or UUID (also accepted as `--node=<name>` after a command) |
| `--actor <name>` | Identity recorded in the audit trail (defaults to `$USER`) |
| `-h`, `--help`, `-v`, `--version` | Standard help and version |

## Exit codes

| Code | Name | When |
| --- | --- | --- |
| `0` | Success | The command completed |
| `1` | Failure | Generic failure (I/O, database, deployment) |
| `2` | Usage | Unknown command or missing required argument |
| `3` | Validation failed | The policy has blocking findings |
| `4` | Not found | No such node, object or policy |
| `5` | Conflict | Lock held, drift detected, unique constraint |
| `6` | Refused | Permission denied, host key failure, production confirmation missing |

## Commands

### `status`

Summary of the workspace. With `--json`, a document with `database`, `objects`,
`nodes`, `policies`, `auditEvents`, `selectedPolicy` and `validation`.

```text
$ wulfwall status
Wulfwall 0.2.1
Database ........ /home/user/.local/share/wulfwall/wulfwall.wwdb
Objects ......... 22
Nodes ........... 3
Policies ........ 2
Audit events .... 1
Active policy ... Edge access policy
Validation ...... 0 critical, 0 error(s), 3 warning(s), 0 note(s)
```

### `nodes list` / `nodes inspect` / `nodes add` / `nodes set`

`nodes list` prints a table; `--json` emits the full node documents.
`nodes inspect --node <name>` adds capabilities, kernel, backend and timestamps.
`nodes add --name=<name> [--address=<ip>] [--user=<user>] [--environment=<env>]`
creates a node (honouring `--dry-run`).

`nodes set --node <name> [--name=<new name>] [--environment=<env>] [--address=<ip>]`
`[--port=<n>]` edits an existing node in place: renaming it, retagging it
`development`/`testing`/`staging`/`production`, or repointing the address and SSH
port. At least one field is required, a name colliding with another node is refused,
and the environment matters beyond bookkeeping: a production node will not deploy an
unapproved revision and will not deploy at all without `--yes`.

```text
$ wulfwall nodes set --node edge-gw --name edge-gw-01 --environment production
node edge-gw: edge-gw-01 wulfwall-agent@edge-gw-01.example.net:22 [Production]
```

### `discover --node <name>`

Runs the read-only discovery engine, prints a summary (or the full snapshot with
`--json`) and stores the run, the interface and container tables, plus refreshed
node capabilities. With `--dry-run` nothing is stored.

The node's channel decides local or remote: a remote node is read over SSH as the
`wulfwall-agent` account, using the pinned host key. A node that has not been
bootstrapped is refused:

```text
error: workspace: edge-gw has no pinned host key; run 'wulfwall nodes bootstrap'
       before Wulfwall connects to it
```

### `nodes bootstrap --node <name> --method password|script`

Onboards a target for passwordless management (`docs/SSH_TRANSPORT.md`).

| Flag | Meaning |
| --- | --- |
| `--method password` | Use an existing sudo account once to create the agent account |
| `--method script` | Print a script to run on the target, then finish with the pasted fingerprint |
| `--admin-user <name>` | The existing sudo account (password flow) |
| `--fingerprint SHA256:...` | The host key the operator confirmed; without it, the first run only prints it and exits 6 |
| `--address <ip>` `--port <n>` `--name <node>` | Create the node first if it does not exist |

The password is read from **standard input**, never from an argument:

```bash
printf '%s\n' "$ADMIN_PASS" | wulfwall nodes bootstrap --node edge-gw \
    --admin-user admin --method password --fingerprint SHA256:...
```

On a terminal the same command prompts — `admin password for <user>@<host> (used once,
never stored):` — and hides the echo while it reads, so typing it works and nothing is left
on screen or in the scrollback. From a pipe no prompt is printed, because a prompt written
into a pipe corrupts whatever is parsing the output.

The fingerprint is only asked for once per node. Once a key is pinned, a later run compares
the offered key with the pin and continues without asking; a *different* key stops the run.

Both flows are idempotent and end by proving the key: a key login as the agent plus a
privileged read through the installed helper. Bootstrap also installs the boot hook
(`wulfwall-firewall.service`) that reloads the last deployed ruleset after a reboot.

### `objects list` / `groups list`

`objects list` prints type, name and value for every object. `groups list` prints
each group with its members, one level indented, which is enough to review nesting
without a GUI.

### `policy list` / `policy validate` / `policy diff`

| Sub-command | Behaviour |
| --- | --- |
| `policy list` | Name, target node, rule count and state |
| `policy validate [--policy <name>]` | Prints every finding; exits `3` when deployment is blocked |
| `policy diff [--policy <name>]` | Compiles the draft and diffs it against the last deployed artefact |
| `policy compile [--policy <name>] [--emit iptables-nft]` | Prints the artefact a deployment would apply: access tables plus the NAT policy assigned to the same node. `--emit iptables-nft` prints the `iptables-restore` form instead |

Two flags apply to `validate`, `diff` and `compile`, and both describe the file that
will actually be applied rather than the draft:

| Flag | Effect |
| --- | --- |
| `--default-action allow\|deny` | The verdict for traffic no rule matched. Deny is the default. Allow is the right choice when the host already has its own policy: the implicit verdict covers every interface, while the existing policy may be scoped to one |
| `--management-source <ip> [--management-port <n>]` | The address Wulfwall deploys from. It is compiled in as an allow above every policy rule, and the lockout analysis then describes that artefact instead of guessing |

```text
$ wulfwall --policy "Edge WAN input" policy validate --management-source 203.0.113.9
Policy: Edge WAN input
0 critical, 0 error(s), 2 warning(s), 0 note(s)
  [Warning ] rule 3 ("WAN native TCP") allows port 22 from any source
  [Warning ] rule 3 ("WAN native TCP") allows port 5432 from any source
```

Only objects the policy references are reviewed, so a warning about an unrelated
library object cannot block a deployment.

### `deploy --node <name>`

Runs the staged deployment workflow and prints every stage, the diff and the
outcome.

- **Production targets require an approved revision.** Without `--revision` the CLI
  captures the draft, prints the new revision number and exits `6`, telling you to
  approve it; approve with `revisions approve <n>` and re-run with `--revision <n>`.
  Development and testing nodes deploy the freshly captured revision directly.
- `--revision <number|uuid>` deploys that immutable snapshot; without it the current
  draft is captured first, so every deployment names a revision. On success the
  revision becomes `deployed` and the node records the revision number.
- A node classified as production requires `--yes`; without it the command exits
  `6` before doing anything.
- `--rollback` accepts 30–3600 seconds (default 120).
- A verification failure restores the previous configuration and exits `1` with
  `rolled back` in the stage log.
- Drift since the last deployment is refused with exit code `5`.
- `--backend mock` (the default) rehearses against the simulated backend.
- `--backend iptables-nft` deploys the iptables artefact instead: it owns `WW-INPUT` plus
  one jump rule, validates with `iptables-restore --test`, applies with `--noflush`, and
  verifies rule comments in `iptables-save`. Local targets only for now.
- `--management-source <ip>` / `--management-port <n>` state the address and port the
  *target* sees Wulfwall on, when that differs from the local route (NAT, port forwarding).
  The values go into the artefact as the management-allow rule, so a policy cannot cut the
  deployment off.
  `--backend nftables` deploys to the local kernel and needs two more flags:
  `--allow-host-namespace` (the explicit consent to change this machine's
  firewall) and `--persist <path>` (where the ruleset is written so it survives a
  reboot). With neither, the backend refuses:

```text
$ wulfwall deploy --node lab-gw-01 --backend nftables --dry-run
backend: nftables (live kernel) — only the tables inet ww_wulfwall, ip ww_nat and ip6 ww_nat6 are touched
[ok]   acquire-lock — Acquire the per-node deployment lock
[ok]   refresh-target — Read the target's current configuration
[ok]   detect-drift — Compare against the last deployed revision
[FAIL] verify-backend — Verify the backend can express the policy
error: Deployment: the backend reports itself unavailable
  - probe refused: cannot prove that this process runs in an isolated network namespace.
    An unprivileged caller only sees /proc/self/ns/net, so the namespace has to be declared
    (and is then verified) or host access has to be granted explicitly
```

  A `--dry-run` with the live backend is read-only: it probes, diffs and stops before
  the apply stage. Inside an isolated namespace the identity can instead be declared
  with `WULFWALL_NFT_NS_ID=net:[...]`.

### `revisions list | capture | compare | restore | approve | reject`

`list` shows number, state, actor, timestamp and summary. `capture --note <text>`
freezes the draft. `compare` diffs two revisions, `restore` rewrites the draft from
one. `approve <n>` / `reject <n> --note <text>` move a revision through the
lifecycle and record the actor; a revision with blocking findings cannot be
approved.

### `logs`

Prints the most recent audit events (`--json` for the document form).

### `export` / `import`

`export` writes a JSON document containing `format`, `version`, `exportedAt`,
`objects`, `policies` and `nodes`.

`import <file>` reads that document back. It is one transaction: the whole document
has to parse and validate or nothing is written, and it never overwrites — an object
or policy name that already exists is a refusal that names the collision, because a
silent merge is how two different objects end up sharing one set of rules.
`--dry-run` reports the counts without touching the database.

Two things are deliberately not imported. The `nodes` section is reported as
ignored: node identity carries the pinned host key and the `wulfwall-agent`
account, and that is established by `nodes bootstrap` on the target itself. A policy
bound to a node this workspace does not have keeps its rules and loses the binding,
which is reported per policy rather than failing the whole document.

```text
$ wulfwall import ~/contabo.json
imported 46 object(s), 1 policy/policies, 9 rule(s) from /home/aleks/contabo.json
```

### `database backup` / `database check` / `database reset-demo`

| Sub-command | Behaviour |
| --- | --- |
| `backup` | `VACUUM INTO` a timestamped file under the state directory, mode `0600` |
| `check` | `PRAGMA integrity_check` plus the schema version |
| `reset-demo` | Deletes the demonstration objects, nodes and policies, keeping the `Any` object |

### `gui` / `tui`

`gui` launches `wulfwall-gui` from `PATH` with the same `--db`. `tui` reports that
the terminal frontend is not built in this configuration (exit `6`).

## Shell completion

Not implemented. The command grammar is deliberately flat so completion can be
generated from a single table later; that table does not exist yet, and shipping a
hand-written completion script that drifts from the code would be worse than none.
