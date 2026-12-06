# Database

Wulfwall keeps all configuration in one SQLite file accessed through QtSql
(`QSQLITE`). This document describes the schema, the migration mechanism, the
concurrency contract, and what is deliberately never written to disk.

- Default path: `~/.local/share/wulfwall/wulfwall.wwdb`
  (`$XDG_DATA_HOME/wulfwall/wulfwall.wwdb`)
- Override: `--db <path>` on both frontends, or `WULFWALL_DATA_DIR` for the
  data directory. State (logs, deployment artefacts, backups) follows a
  redirected data directory; `WULFWALL_STATE_DIR` overrides it on its own.
- All three frontends resolve the *same* default path: `Paths` derives from the
  generic XDG locations plus a fixed `wulfwall` component, never from
  `QCoreApplication::applicationName()`.
- Schema version in this build: **1**.

## Conventions

| Convention | Rule |
| --- | --- |
| Identity | Every entity is keyed by `TEXT` holding a lower-case 8-4-4-4-12 UUID. Row ids are never used as references. |
| Enumerations | Stored as the stable lower-case key from `domain/Enums.h` (`'agent'`, `'iptables_nft'`, `'rolled_back'`), never as an integer. |
| Booleans | `INTEGER` with `CHECK (x IN (0,1))`. |
| List columns | Compact JSON arrays (`'[]'` default), encoded and decoded only through `db/RowMapping.h`. |
| Object maps | Compact JSON objects (`'{}'` for example `nodes.capabilities`). |
| Timestamps | ISO-8601 text in UTC (`encodeDateTime`). An empty value decodes to an invalid `QDateTime`, so "never happened" is distinguishable from "epoch". |
| Names | Unique indexes are `COLLATE NOCASE`, so `HTTPS` and `https` cannot both exist. |

## Tables

Seventeen application tables plus `schema_meta`, which the migration machinery
creates for itself.

### `schema_meta`

| Column | Type | Notes |
| --- | --- | --- |
| `key` | TEXT | Primary key; the only row used is `'version'` |
| `value` | TEXT | Textual schema version |

Created by `Migrations.cpp` with `CREATE TABLE IF NOT EXISTS`, not by a migration
step, so it exists before anything else.

### `settings`

| Column | Type | Notes |
| --- | --- | --- |
| `key` | TEXT | Primary key |
| `value` | TEXT | Not null |
| `modified_at` | TEXT | Not null |

Used in this build only for the seed marker `seed.demo.v1`. Application
preferences live in `QSettings`, not here.

### `nodes`

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT | Primary key |
| `display_name` | TEXT | Unique, case-insensitive |
| `hostname`, `address`, `ssh_user`, `ssh_alias`, `proxy_jump` | TEXT | Connection description; `ssh_alias` and `proxy_jump` are for the OpenSSH transport |
| `ssh_port` | INTEGER | Default 22 |
| `auth_method` | TEXT | `agent` (default), `keyfile`, `password`, `keyboard_interactive` |
| `identity_file` | TEXT | **Path** to a key file, never the key |
| `host_key_fingerprint` | TEXT | `SHA256:...` recorded for verification |
| `environment` | TEXT | `development` (default), `testing`, `staging`, `production` |
| `tags` | TEXT | JSON array |
| `distribution`, `os_version`, `kernel_version`, `architecture` | TEXT | Filled by discovery |
| `backend` | TEXT | `unknown` (default) or a `FirewallBackendKind` key |
| `capabilities` | TEXT | JSON object of `NodeCapabilities` |
| `is_local`, `enabled` | INTEGER | Booleans with `CHECK` |
| `connection_state` | TEXT | `unknown` (default), `reachable`, `degraded`, `unreachable` |
| `notes` | TEXT | Free text |
| `deployed_revision_id` | TEXT | Foreign key to `revisions(id)`, `ON DELETE SET NULL` |
| `deployed_revision_number` | INTEGER | Default 0 |
| `created_at`, `modified_at` | TEXT | Not null |
| `last_discovery_at`, `last_deployment_at`, `last_seen_at` | TEXT | Nullable |

Indexes: `ux_nodes_display_name` (unique, NOCASE), `ix_nodes_environment`.

### `node_groups` and `node_group_members`

`node_groups`: `id` (primary key), `name` (unique, NOCASE), `description`,
`tags` (JSON), `created_at`, `modified_at`.

`node_group_members`: `group_id` → `node_groups(id)` `CASCADE`, `node_id` →
`nodes(id)` `CASCADE`, `position`, primary key `(group_id, node_id)`.
`NodeRepository::insertGroup()` writes both, assigning positions in order.

### `network_objects`

The object library: every reusable address, service, schedule and group.

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT | Primary key |
| `type` | TEXT | `ObjectType` key (`ipv4_subnet`, `tcp_service`, `group_static`, ...) |
| `name` | TEXT | Unique per scope and node |
| `description`, `value`, `color` | TEXT | `value` holds the payload validated by `validateObjectValue()` |
| `tags` | TEXT | JSON array |
| `scope` | TEXT | `global` (default) or `node` |
| `node_id` | TEXT | Foreign key to `nodes(id)`, `ON DELETE CASCADE`; null for global objects |
| `dynamic_mode` | TEXT | `none` (default), `dns`, `docker_label`, `docker_network` |
| `refresh_seconds` | INTEGER | Default 3600; consumed by the (unimplemented) refresh scheduler |
| `allow_unresolved` | INTEGER | Boolean, default 1; downgrades an unresolved dynamic object to a warning |
| `resolution_resolved` | INTEGER | Boolean |
| `resolution_at` | TEXT | When the resolution was captured |
| `resolution_values` | TEXT | JSON array of resolved values |
| `resolution_error` | TEXT | Why resolution failed |
| `created_at`, `modified_at` | TEXT | Not null |

Indexes: `ux_objects_name` on `(scope, IFNULL(node_id, ''), name COLLATE NOCASE)`,
which is what makes "one global name" and "one name per node" both expressible;
`ix_objects_type`.

The built-in `Any` object is a real row with a fixed identifier from
`domain::anyObjectId()`; it is created on first open and cannot be deleted.

### `group_members`

| Column | Type | Notes |
| --- | --- | --- |
| `group_id` | TEXT | → `network_objects(id)` `ON DELETE CASCADE` |
| `member_id` | TEXT | → `network_objects(id)` **`ON DELETE RESTRICT`** |
| `position` | INTEGER | Declaration order, preserved by `ObjectIndex::flatten()` |

Primary key `(group_id, member_id)` — a member cannot appear twice in one group.
Index `ix_group_members_member` makes "which groups contain this object" cheap.

### `policies`

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT | Primary key |
| `name` | TEXT | Unique, NOCASE |
| `description` | TEXT | |
| `kind` | TEXT | `access` (default) or `nat` |
| `node_id` | TEXT | → `nodes(id)` `ON DELETE SET NULL`; null means "unassigned template" |
| `state` | TEXT | `draft` (default), `validated`, `approved`, `deployed`, `superseded`, `rejected` |
| `revision_number` | INTEGER | Default 0 |
| `created_by`, `modified_by` | TEXT | Actor names |
| `created_at`, `modified_at` | TEXT | Not null |

### `policy_sections`

`id`, `policy_id` → `policies(id)` `CASCADE`, `name`, `description`,
`position`, `collapsed` (boolean, default 0). Index
`ix_sections_policy(policy_id, position)`. The collapsed flag is persisted so the
editor reopens the way it was left.

### `rules`

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT | Primary key |
| `section_id` | TEXT | → `policy_sections(id)` `CASCADE` |
| `position` | INTEGER | 1-based, kept dense by the repository |
| `enabled` | INTEGER | Boolean, default 1 |
| `name`, `description`, `comment` | TEXT | |
| `tags` | TEXT | JSON array |
| `action` | TEXT | `allow` (default), `deny`, `reject` |
| `logging` | TEXT | `none` (default), `connections`, `packets`, `both` |
| `schedule_id` | TEXT | → `network_objects(id)` `ON DELETE SET NULL` |
| `nat_kind` | TEXT | `none` (default), `snat`, `dnat`, `masquerade` |
| `hit_count` | INTEGER | Default 0; informational only |
| `created_at`, `modified_at` | TEXT | Not null |

Index `ix_rules_section(section_id, position)`.

### `rule_object_refs`

This table is what makes "Where used" a single indexed query.

| Column | Type | Notes |
| --- | --- | --- |
| `rule_id` | TEXT | → `rules(id)` `CASCADE` |
| `field` | TEXT | `CHECK` against `source`, `destination`, `service`, `zone`, `nat_source`, `nat_destination`, `nat_service` |
| `position` | INTEGER | Order inside the column |
| `object_id` | TEXT | → `network_objects(id)` **`ON DELETE RESTRICT`** |

Primary key `(rule_id, field, object_id)`; index `ix_refs_object(object_id)`.
The `nat_*` field values exist in the schema for the NAT milestone; the current
compiler ignores them because no NAT compiler exists yet.

### `revisions`

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT | Primary key |
| `policy_id` | TEXT | → `policies(id)` `CASCADE` |
| `number` | INTEGER | Unique per policy |
| `state` | TEXT | `draft` (default) or another `RevisionState` key |
| `summary`, `note`, `created_by` | TEXT | |
| `content` | TEXT | Serialised `Policy` document (JSON), `'{}'` default |
| `created_at` | TEXT | Not null |

Unique index `ux_revisions_number(policy_id, number)`.

**Immutability contract.** A revision is never updated after insertion: the
repository offers `insertRevision()`, `loadRevision()`, `latestRevision()`,
`listRevisions()` and `setRevisionState()`. Only the state may change (draft →
validated → approved → deployed → superseded), because that is a lifecycle fact,
not policy content. `Revision::capture()` produces the snapshot, and
`tst_policy_database::revisionCaptureRoundTrip` proves the JSON reproduces the
policy.

In this build no frontend action calls `insertRevision()`; the table, the domain
type and the repository are in place and tested, but the capture/approve workflow
is not exposed. See `KNOWN_LIMITATIONS.md`.

### `deployments`

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT | Primary key; equals the `DeploymentReport::deploymentId` |
| `node_id` | TEXT | → `nodes(id)` `CASCADE` |
| `revision_id` | TEXT | → `revisions(id)` `ON DELETE SET NULL` |
| `revision_number` | INTEGER | Default 0 |
| `outcome` | TEXT | `pending`, `running`, `succeeded`, `failed`, `rolled_back`, `aborted` |
| `stage` | TEXT | Last stage name reached |
| `dry_run`, `rollback_armed` | INTEGER | Booleans with `CHECK` |
| `rollback_timeout_seconds` | INTEGER | Default 120 |
| `diff` | TEXT | The unified diff shown to the operator |
| `message`, `artifact_path`, `actor` | TEXT | `artifact_path` points at the candidate under `~/.local/state/wulfwall/artifacts/` |
| `started_at`, `finished_at` | TEXT | |

Index `ix_deployments_node(node_id, started_at)`.
`DeploymentRepository::lastSuccessful()` returns the most recent
`succeeded` row, whose `artifact_path` is what drift detection compares against.

### `discovery_runs`

`id`, `node_id` → `nodes(id)` `CASCADE`, `started_at`, `finished_at`,
`success` (boolean), `error`, `summary` (JSON object), `payload` (the complete
`DiscoverySnapshot` as JSON). Index `ix_discovery_node(node_id, started_at)`.

The payload is kept verbatim so an operator can compare "what we saw then" with
"what is running now", and so unsupported configuration survives as evidence
rather than being dropped.

### `discovered_interfaces` and `discovered_containers`

Denormalised copies of the latest snapshot, for fast UI queries.

- `discovered_interfaces`: `node_id` (→ `nodes` `CASCADE`), `name`, `kind`,
  `mac`, `mtu`, `admin_state`, `addresses` (JSON), `master`, `is_docker`,
  `is_vpn`, primary key `(node_id, name)`.
- `discovered_containers`: `node_id`, `container_id`, `name`, `image`,
  `state`, `published_ports` (JSON), `addresses` (JSON), `labels` (JSON object),
  `compose_project`, primary key `(node_id, container_id)`.

Both are replaced wholesale per run (`replaceInterfaces()`,
`replaceContainers()`), which keeps them a snapshot rather than an accumulating
log.

### `audit_events`

| Column | Type | Notes |
| --- | --- | --- |
| `id` | INTEGER | Primary key, `AUTOINCREMENT` |
| `timestamp` | TEXT | Not null |
| `actor` | TEXT | OS user, `--actor` value, or `system` |
| `category` | TEXT | `policy`, `object`, `node`, `deployment`, `discovery`, `auth`, `database` |
| `action` | TEXT | Dotted verb, e.g. `rule.create`, `deployment.succeeded` |
| `target` | TEXT | Human-readable subject |
| `outcome` | TEXT | `ok` (default), `failed`, `denied` |
| `detail` | TEXT | Free text; never credentials |

Indexes `ix_audit_timestamp`, `ix_audit_action`. There is no update or delete
helper: the repository can append and query only. Note that this is a convention
enforced by the code, not by the database — see `THREAT_MODEL.md` threat 18.

Every `Workspace::mutate()` writes exactly one event: success with outcome
`ok`, or failure with outcome `failed` and the error text as detail. Discovery
and deployment write their own events.

### `snapshots`

`id`, `created_at`, `path`, `kind` (`database` by default), `note`,
`size_bytes`.

This table is part of schema v1 but **no code in this build writes or reads it**.
Backups are currently produced by `Database::backupTo()` and recorded only in the
CLI output and the audit trail. Reserving the table avoids a migration when the
backup catalogue is implemented.

## Migrations

- `db::migrations::all()` returns the ordered list of steps. In this build it
  contains one entry: version 1, `"baseline schema"`.
- The list is **append-only**: an existing step's statements are never edited,
  because some database has already executed them.
- Version bookkeeping lives in `schema_meta('version')`.
- `Database::open()` migrates automatically unless the connection is read-only or
  `Options::migrate` is false.
- Each step runs inside its own `BEGIN IMMEDIATE` transaction together with its
  version write, so an interrupted upgrade leaves the previous version intact and
  usable.
- A read-only connection that finds an older schema refuses to open:
  `database schema is version N but M is required; open it read-write once to migrate`.
- A connection that finds a *newer* schema than the binary understands refuses as
  well, rather than guessing at unknown columns.

## Concurrency contract

| Aspect | Contract |
| --- | --- |
| Connections | One `Database` object owns exactly one Qt SQL connection, named `wulfwall-<file>-<8 hex>`. GUI, CLI and TUI each open their own |
| Journal mode | `WAL` — readers do not block the single writer |
| Synchronisation | `PRAGMA synchronous=NORMAL` |
| Busy handling | `PRAGMA busy_timeout` (default 5000 ms, clamped 100..600000) |
| Write locking | `BEGIN IMMEDIATE` for every write transaction, so two writers cannot both decide a change is safe and then conflict at commit |
| Foreign keys | `PRAGMA foreign_keys=ON` on every connection (SQLite defaults it off) |
| Temp storage | `PRAGMA temp_store=MEMORY` |
| Read-only mode | `QSQLITE_OPEN_READONLY`; migrations are refused, writes fail with `PermissionDenied` in `Workspace::mutate()` |
| Multiple deployments | Prevented per node by a `QLockFile`, not by the database |

Practical consequence: several processes may read, and one at a time may write;
a second writer waits up to the busy timeout and then fails with a
`DatabaseFailure` that maps to CLI exit code 1.

## JSON columns

Encoded and decoded exclusively through `db/RowMapping.h`:
`encodeStringList()`/`decodeStringList()`, `encodeUuidList()`/`decodeUuidList()`,
`encodeJson()`/`decodeJsonObject()`, `encodeDateTime()`/`decodeDateTime()`,
`encodeBool()`/`decodeBool()`. `SqlRow` reads by column *name*, so adding a
column in a future migration cannot shift the mapping.

The format cannot drift between writers because no repository formats these
columns by hand.

## Backup and restore

**Backup.** Two ways, both using SQLite's online backup:

```bash
wulfwall database backup                    # writes into the artefacts directory
wulfwall database backup --dry-run          # prints the target and does nothing
```

...or File → "Back up database…" in the GUI.

`Database::backupTo()`:

1. creates the target directory with mode `0700` (`refusing to trust symbolic link`
   if it is a symlink),
2. refuses to overwrite an existing file (`AlreadyExists`),
3. runs `VACUUM INTO '<path>'` with single quotes escaped, producing a consistent
   copy without blocking readers,
4. restricts the result to owner read/write (`0600`).

The pre-deployment backup taken by the deployment engine is a different artefact:
it is the *running firewall configuration text*, written with `0600` into
`~/.local/state/wulfwall/artifacts/backups/<nodeUuid>/<timestamp>-pre-deploy.nft`
(see `DEPLOYMENT_SAFETY.md`).

**Verify.** `wulfwall database check` runs `PRAGMA integrity_check` and prints the
schema version. The same check is available from the Tools menu.

**Restore.** There is no restore command in this build. The procedure is manual:
stop both frontends, move the current `.wwdb` (plus any `-wal` and `-shm` files)
aside, copy the backup into place, and start again; a backup taken with
`VACUUM INTO` is a complete standalone database and needs no journal files.

## What is never stored

| Data | Where it would have been | Why it is absent |
| --- | --- | --- |
| SSH private keys, passphrases | `nodes` | Only `identity_file` (a path) and `host_key_fingerprint` exist |
| Passwords for SSH or sudo | `nodes` | The `password` auth method is an enum value with no storage |
| WireGuard private and preshared keys | `discovery_runs.payload` | Discovery never uses `wg show dump` and the parser discards those lines |
| TLS private keys of reverse proxies | `discovery_runs.payload` | Only `ssl_certificate` *presence* is detected, never file content |
| Docker registry credentials | `discovered_containers` | Only image names are recorded |
| Generated firewall files | — | They live on disk under `artifacts/`, referenced by path from `deployments.artifact_path` |

The database contains configuration and evidence, not secrets. Protect it with
file permissions and, if required, full-disk encryption. Relational integrity is
protected by the foreign keys listed above and by the validation engine, not by
the database alone.

## Related reading

- `ARCHITECTURE.md` — where repositories sit and how `mutate()` uses transactions.
- `DEPLOYMENT_SAFETY.md` — how deployment rows are written.
- `THREAT_MODEL.md` — the security reading of these choices.
- `FIREWALL_BACKENDS.md` — what the stored policy compiles into.
