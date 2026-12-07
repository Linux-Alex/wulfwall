# Architecture

Wulfwall is one C++ core library with three frontends. This document describes
the layering, the dependency rules the build actually enforces, and the runtime
contracts (threading, error propagation, undo) that every frontend relies on.

## Layering

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ frontends                    wulfwall-gui    wulfwall (CLI)    [TUI: planned]│
│                              Qt Widgets      QCoreApplication                 │
└───────────────┬────────────────────┬───────────────────────────┬─────────────┘
                │                    │                           │
┌───────────────▼────────────────────▼───────────────────────────▼─────────────┐
│ application   Workspace (facade)   Command / CommandStack   SeedData          │
│               repositories · cached read model · validation · compile         │
└──┬──────────────┬───────────────┬────────────────┬──────────────┬────────────┘
   │              │               │                │              │
┌──▼───────┐ ┌────▼──────┐ ┌──────▼──────┐ ┌───────▼──────┐ ┌─────▼──────────┐
│database  │ │domain     │ │validation   │ │compiler      │ │deployment      │
│Database  │ │Enums      │ │PolicyValid. │ │NftablesComp. │ │DeploymentEngine│
│Migrations│ │ObjectType │ │ValidationR. │ │CompiledRules.│ │FirewallBackend │
│*Repository││NetworkObj │ │             │ │ConfigDiff    │ │MockNftablesB.  │
│RowMapping│ │ObjectIndex│ │             │ │              │ │                │
└──┬───────┘ │Policy     │ └──────┬──────┘ └───────┬──────┘ └─────┬──────────┘
   │         │Revision   │        │                │              │
   │         │Node       │        │                │              │
   │         │Discovery  │        │                │              │
   │         │Audit      │        │                │              │
   │         └────▲──────┘        │                │              │
   │              │               │                │              │
┌──▼──────────────▲───────────────▲────────────────▲──────────────▲───────────┐
│ core          Error (Status/Result)   Logging (QLoggingCategory + LogBus)    │
│               Ip (IpAddress/Cidr/IpRange/AddressExpression)   Ids (QUuid)    │
│               Paths (XDG, 0700/0600, symlink refusal)                        │
└──────────────────────────────────────────────────────────────────────────────┘
┌──────────────────────────────────────────────────────────────────────────────┐
│ discovery     LocalDiscovery · DiscoveryRunner · DiscoveryParsers (pure)     │
│ transport     ProcessRunner (QProcess, argument vectors, no shell)           │
└──────────────────────────────────────────────────────────────────────────────┘
```

Directories, as globbed by `src/CMakeLists.txt`:

| Directory | Contents |
| --- | --- |
| `src/core` | `Error`, `Ids`, `Ip`, `Logging`, `Paths` |
| `src/domain` | `Enums`, `ObjectType`, `NetworkObject`, `Node`, `Policy`, `Revision`, `ObjectIndex`, `ServiceSpec`, `Discovery`, `Audit`, `BuiltinObjects` |
| `src/database` | `Database`, `Migrations`, `MigrationsV1`, `RowMapping` and six repositories |
| `src/application` | `Command`, `Commands`, `Workspace`, `SeedData` |
| `src/validation` | `ValidationReport`, `PolicyValidator` |
| `src/compiler` | `CompiledRuleset`, `NftablesCompiler`, `ConfigDiff` |
| `src/deployment` | `FirewallBackend`, `MockNftablesBackend`, `NftablesBackend`, `DeploymentEngine` |
| `src/discovery` | `DiscoveryParsers`, `LocalDiscovery` |
| `src/transport` | `ProcessRunner` |

`src/CMakeLists.txt` also lists `backends`, `monitoring` and `security` in its
glob list. Those directories do not exist yet; the glob simply yields nothing,
which is why the build reports the number of core source files it actually finds
rather than an error.

## Three frontends, one core

Every frontend links the same static library, `wulfwall_core`:

```cmake
add_library(wulfwall_core STATIC ${WULFWALL_CORE_SOURCES})
target_link_libraries(wulfwall_core PUBLIC Qt6::Core Qt6::Network Qt6::Sql Qt6::Concurrent)
```

- `wulfwall-gui` adds `Qt6::Widgets Qt6::Gui Qt6::Svg Qt6::SvgWidgets`.
- `wulfwall` (CLI) adds nothing beyond the core.
- The TUI target is declared but its source directory is absent in this build
  (see `TUI_DESIGN.md`).

Because the core is a library rather than a set of copies, a behaviour change
lands in all frontends at once and the test suites exercise the same objects the
frontends use.

## Dependency rule: core never depends on Qt Widgets

The rule is enforced by the build graph, not by discipline:

- `wulfwall_core` links only `Qt6::Core`, `Qt6::Network`, `Qt6::Sql` and
  `Qt6::Concurrent`.
- No header under `src/core`, `src/domain`, `src/database`, `src/application`,
  `src/validation`, `src/compiler`, `src/deployment`, `src/discovery` or
  `src/transport` includes a `QtWidgets` header.
- The single place where Qt's undo framework meets a core command is
  `src/frontends/gui/UndoBridge.cpp`, which adapts `application::ICommand` to
  `QUndoStack`.

Consequences worth stating explicitly:

1. The CLI needs a `QCoreApplication`, not a `QApplication`; it can run on a
   headless server.
2. A future TUI can reuse the whole core without pulling in X11/Wayland or a
   windowing system.
3. The GUI-model test target, when it is configured, links the model sources together
   with `Qt6::Widgets` explicitly, because the models are GUI code by design.

## Why references are UUIDs, not copied addresses

`core::Uuid` is a `QUuid`, rendered as 8-4-4-4-12 lower case without braces
(`core/Ids.h`). Every persisted entity is keyed by it: objects, policies,
sections, rules, revisions, deployments, discovery runs, nodes and node groups.

A rule stores four lists of object references — sources, destinations, services
and zones — and nothing else about an object's content. The consequences:

| Property | Why it matters |
| --- | --- |
| Editing an object updates every rule | A rule cannot carry a stale copy of an address. |
| Export/import survives | Identifiers are stable across databases, so an exported policy re-imports onto the same object graph. |
| Row identity is independent of order | Reordering rules or renaming objects never rewrites references. |
| Referential integrity is checkable | `rule_object_refs.object_id` is a foreign key to `network_objects(id)` with `ON DELETE RESTRICT`, so a referenced object cannot be deleted (verified by `tst_policy_database::deleteReferencedObjectIsRejected`). |
| "Where used" is one indexed query | `ObjectRepository::usages()` reads `rule_object_refs` plus `group_members`. |

The cost of the design is that resolving a rule requires an index lookup; that is
what `domain::ObjectIndex` provides.

## The enum + EnumTable pattern

`domain/Enums.h` defines each enum with an explicit underlying value and a
`constexpr EnumTable` next to it:

```cpp
enum class RuleAction : int { Allow = 0, Deny = 1, Reject = 2 };
inline constexpr EnumTable ruleActionTable(std::array<EnumEntry, 3>{{
    {"allow", 0, QT_TRANSLATE_NOOP("Wulfwall", "Allow")},
    {"deny", 1, QT_TRANSLATE_NOOP("Wulfwall", "Deny")},
    {"reject", 2, QT_TRANSLATE_NOOP("Wulfwall", "Reject")},
}});
```

Each entry carries three things: the **storage key** (lower case, stable), the
numeric value and a translatable label. The table offers `keyOf()`, `labelOf()`,
`valueOf()`, `contains()` and `values()`.

Rules that follow from this:

- **SQLite stores keys, never integers.** Column defaults read
  `DEFAULT 'agent'`, `DEFAULT 'draft'`, `DEFAULT 'iptables_nft'`. Re-ordering
  enumerators therefore cannot corrupt a database, and a database stays readable
  with the `sqlite3` shell.
- **JSON uses the same keys**, so `--json` output, exports and CLI errors share
  one vocabulary.
- **`valueOf()` always takes a fallback**, so parsing untrusted text cannot
  produce an out-of-range enum value.
- **Labels are the only translated text**; keys are never translated.

Enums covered: `ObjectScope`, `ObjectCategory`, `DynamicMode`,
`NodeEnvironment`, `ConnectionState`, `AuthMethod`, `FirewallBackendKind`,
`RuleOwnership`, `RuleAction`, `LogMode`, `PolicyKind`, `NatKind`,
`RevisionState`, `DeploymentOutcome`, `Severity`.

`domain::ObjectType` uses the same idea in table form: a `constexpr` array of
`TypeInfo` records with key, label, description, category, `ValueKind` and icon
name, plus a lookup that falls back to the first entry.

## Error propagation: Status and Result

Every fallible function returns `std::expected`:

```cpp
template <typename T> using Result = std::expected<T, core::Error>;
using Status = std::expected<void, core::Error>;
```

`core::Error` carries:

| Field | Meaning |
| --- | --- |
| `ErrorCode code` | Machine-readable classification (21 values, `Ok`..`Internal`) |
| `QString message` | Human sentence, safe to display |
| `QString context` | "what was being attempted", e.g. `policy "Edge access policy"` |
| `QStringList details` | Optional per-item diagnostics (one line per failed rule) |

`errorCodeName()` maps each code onto a stable lower-case string
(`validation_failure`, `host_key_failure`, ...) used in JSON and in the CLI.
`isCritical()` marks `RollbackFailure`, `DeploymentFailure` and `HostKeyFailure`
as requiring immediate operator attention.

Helper builders keep call sites readable: `fail(code, message, context)`,
`okStatus()`, `recontextualise(error, context)`, plus `Error::withDetail()`,
`inContext()` and `withContext()`.

Properties this buys:

- **No exceptions in the data path.** Parsers return `ParseFailure` rather than
  throwing on hostile input.
- **Frontends never parse prose.** The CLI maps codes onto exit codes
  (`CliRunner::failure()`): `NotFound`→4, `ValidationFailure`/`InvalidArgument`→3,
  `Conflict`/`Locked`/`AlreadyExists`→5, `PermissionDenied`/`HostKeyFailure`→6,
  everything else→1.
- **Errors survive re-wrapping.** `recontextualise()` adds "which group / rule
  failed" without losing the original code, so a nested failure can still be
  classified at the boundary.
- **Transactions are RAII.** `db::Transaction` rolls back in its destructor
  unless `commit()` succeeded, so an early `return` cannot leave a half-written
  policy behind.

## Threading model

| Work | Thread | Mechanism |
| --- | --- | --- |
| GUI event loop, all widget updates | main | `QApplication` |
| Policy editing, validation, compile preview | main | synchronous; a draft policy is small by construction |
| Discovery (`wulfwall` GUI action) | worker | `DiscoveryRunner` runs `LocalDiscovery::collect()` through `QtConcurrent::run` and delivers the snapshot via `QFutureWatcher` |
| Discovery (CLI) | main | synchronous; the process is short-lived |
| Deployment | caller's thread | `DeploymentEngine::run()` is synchronous and reports stages through a callback |
| External commands | caller's thread | `ProcessRunner::run()` blocks with an enforced timeout |

`LocalDiscovery` is documented as "call from a worker thread, never from the GUI
thread" and `DiscoveryRunner` is the wrapper that honours that. The GUI's
"Run local discovery" action uses the runner, so the window stays responsive
while `ip`, `ss`, `nft`, `docker` and `wg` are queried.

Deployment is **not** asynchronous in this build: `DeployPreviewDialog` runs the
engine directly on the GUI thread. That is tolerable only because the shipped
backend is simulated and every stage returns immediately; a real backend must
move onto a worker thread first (recorded in `KNOWN_LIMITATIONS.md`).

Bounded execution is a core rule: `ProcessRunner` enforces a timeout
(default 8 s, per-call in discovery), caps retained output per stream
(default 4 MiB), kills the process on expiry, and never uses a shell. See
`THREAT_MODEL.md` for the security reading of the same mechanism.

## The command / undo model

`application::ICommand` has three virtuals:

```cpp
QString text() const;          // "Add rule", shown in menus
Status  redo();                // perform
Status  undo();                // restore exactly
Status  validate() const;      // cheap pre-flight check
```

`CommandStack` (default limit 200, constructed as
`CommandStack(200, this)` by `Workspace`) validates, executes and pushes; a
rejected command is never recorded, so a failed edit cannot pollute the history.
Undo pops into a redo stack; `clear()` is called when the selected policy
changes because a command captured against the old draft is meaningless.

Concrete commands in `application/Commands.h`:

| Command | Records enough to undo |
| --- | --- |
| `ObjectCommand` (Create/Update/Remove) | the whole object before and after |
| `GroupMembersCommand` | before and after member lists |
| `InsertRulesCommand` | section, rule, position for each entry |
| `DeleteRulesCommand` | the deleted rules including position and identity |
| `UpdateRuleCommand` | the rule before and after |
| `MoveRulesCommand` | source section/position and target section/position |
| `SectionCommand` (Create/Update/Remove) | the section before and after |
| `PolicyMetaCommand` | the policy document before and after |

Undo never reloads a snapshot: an inserted rule is deleted by id, a deleted rule
is re-inserted with its original identity and position. `tst_commands` asserts
each of these round trips.

In the GUI, `UndoBridge` implements `CommandSink` and forwards to a
`QUndoStack`, which supplies the menu actions, enablement and history text. When
an undo or redo fails, the bridge emits `commandFailed(Error)` so the window can
resynchronise from the database instead of trusting stale model state.

## Signals used for invalidation

Views refresh through `Workspace::changed(WorkspaceChange)` rather than polling:

| Value | Emitted when |
| --- | --- |
| `Objects` | the object library changed |
| `Nodes` | the node list changed |
| `PolicyList` | policy summaries changed |
| `PolicyContent` | the selected policy document changed |
| `Revisions` | revision list changed |
| `Deployments` | deployment history changed |
| `Discovery` | a discovery snapshot was stored |
| `Audit` | audit events were appended |

`Workspace::mutate()` is the single write path that combines a transaction, an
audit event, a read-model reload and exactly one `changed()` emission:

```cpp
Status mutate(const QString &auditAction, const QString &target,
              const std::function<Status()> &mutation, WorkspaceChange change);
```

It refuses to run on a read-only workspace (`PermissionDenied`), rolls back and
audits a failure when the mutation fails, commits and audits success otherwise,
then reloads the affected read-model slice and the selected policy.

Other signals in the system:

| Signal | Producer | Consumer |
| --- | --- | --- |
| `Workspace::failed(Error)` | workspace | main window error dialog |
| `Workspace::auditRecorded(AuditEvent)` | workspace | dashboard activity list, CLI `--verbose` |
| `CommandStack::changed()/failure(Error)` | undo stack | menu enablement, error dialog |
| `UndoBridge::commandApplied()/commandFailed(Error)` | GUI bridge | status bar, error dialog |
| `ThemeManager::themeChanged()` | theme | main window re-ticks icons and repaints |
| `LogBus::entryLogged(LogEntry)` | message handler | activity log dock, log page |
| `DiscoveryRunner::started/progress/finished/failed` | discovery | nodes page, status bar |

## Related reading

- `DATABASE.md` — schema and the concurrency contract behind `Database`.
- `FIREWALL_BACKENDS.md` — what the compiler emits and who owns which rules.
- `DEPLOYMENT_SAFETY.md` — the state machine that runs on top of all of this.
- `GUI_DESIGN.md` — how the widget layer consumes roles, commands and signals.
