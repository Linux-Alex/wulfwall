# Deployment safety

Deployment is the only part of Wulfwall that can change how a network behaves, so
it is implemented as an explicit state machine with a recovery path that exists
*before* anything is applied. This document describes the workflow as implemented
in `src/deployment/DeploymentEngine.cpp`, what each stage does, what it refuses,
and — importantly — what is simulated in this build.

## Entry points

| Frontend | Action | Notes |
| --- | --- | --- |
| CLI | `wulfwall deploy --node <name> [--dry-run] [--yes]` | Refuses a production node without `--yes` (exit code 6); deploys the *currently selected* policy |
| GUI | "Deploy" toolbar/menu action → deployment dialog | Shows the candidate diff and validation summary before running; the Deploy button stays disabled on a production node until the node name is typed |

The CLI selects the node by display name or UUID; the policy is
`Workspace::policyId()`, i.e. the policy currently selected in the workspace. There
is no `--policy` switch in this build (`KNOWN_LIMITATIONS.md`).

### Request

```cpp
struct DeploymentRequest {
    core::Uuid nodeId;
    core::Uuid policyId;
    bool dryRun{false};
    bool allowDrift{false};
    int rollbackTimeoutSeconds{120};
    QString confirmationPhrase;
    bool skipConfirmation{false};
};
```

### Report

```cpp
struct DeploymentReport {
    core::Uuid deploymentId;      // equals the deployments row id
    domain::DeploymentOutcome outcome;
    DeploymentStage finalStage;
    QStringList stages;           // "[ok]  <stage> — <description>" per line
    QString diff;
    QString candidatePath;
    QString backupPath;
    bool rollbackArmed;
    bool dryRun;
    core::Uuid revisionId;        // not populated in this build
    int revisionNumber{0};        // not populated in this build
    core::Error error;
};
```

## The workflow

Twenty-one stage values exist; a successful non-dry run passes through all of them
in this order.

| # | Stage | What it does | Fails with |
| --- | --- | --- | --- |
| 1 | `acquire-lock` | Creates `<artifacts>/deployments/<nodeUuid>` (mode 0700) and takes a `QLockFile` (stale after 120 s, 2 s acquisition timeout) | `Locked` — *another deployment for this node is in progress* |
| 2 | `refresh-target` | `backend.probe()` reads the current configuration | The probe's error; `NotFound` when the node id does not exist |
| 3 | `detect-drift` | Compares the stored artefact of the last successful deployment with the probed configuration, by rule markers first and by normalised text second | `Conflict` unless drift is explicitly allowed |
| 4 | `verify-backend` | Requires `BackendState::available` | `Unsupported` — *the backend reports itself unavailable* |
| 5 | `compile` | Selects the requested policy, then `Workspace::compileDraft()` | The compiler's error (`Unsupported` for NAT policies, `ValidationFailure` for a malformed policy) |
| 6 | `build-diff` | `ConfigDiff::unified(running, candidate)` over **normalised** text — LCS unified diff, 3 lines of context, 4000-line cap. `nft` renders a ruleset differently from the file that produced it (counters, `{ 22 }` back as `22`, its own indentation), so diffing the raw renderings showed a total rewrite on every no-op deployment | Cannot fail; the diff is carried in the report |
| 7 | `validate` | `PolicyValidator` with the target node's capabilities. Also the stage that reports a missing production confirmation | `ValidationFailure` with every blocking finding attached as a detail; `PermissionDenied` when the production confirmation phrase is wrong |
| 8 | `check-management` | Re-runs the validator and refuses if blocking findings exist that are attached to the policy rather than a rule | `ValidationFailure` — *management access would be lost*, with each `security.ssh_lockout` message as a detail |
| 9 | `backup` | Writes the **current** configuration text to `backups/<nodeUuid>/<yyyyMMdd-HHmmss>-pre-deploy.nft` (0600) | Directory or write errors |
| 10 | `transfer` | Writes the candidate to `deployments/<nodeUuid>/candidate-<timestamp>.nft` (0600) | Write errors |
| 11 | `syntax-validate` | `backend.syntaxCheck(candidate)` — the simulated backend's structural check refuses `flush ruleset`; the live backend runs `nft -c -f` on a 0600 candidate file | `BackendFailure` |
| 12 | `arm-rollback` | `backend.armRollback(previousState, timeoutSeconds)` writes `rollback.nft` and `rollback.armed` | `IoFailure` |
| 13 | `apply` | `backend.apply(candidate)`. On failure the engine **immediately calls `rollback()`** | On apply failure plus a successful rollback: outcome `RolledBack`. If the rollback also fails: outcome `Failed` with the detail *rollback also failed* |
| 14 | `verify` | `backend.verify(candidate)` — did the target end up running the candidate? Failure triggers the same automatic rollback | As above |
| 15 | `persist` | `backend.persist(candidate)` — write the configuration somewhere that survives a reboot (`persisted.nft` in the simulation, the operator's `--persist` path in the live backend) | `IoFailure`, `Unsupported` when no persistence path is configured |
| 16 | `confirm` | Inserts the `deployments` row with outcome `succeeded` **and `rollback_armed = 1`** | `DatabaseFailure` |
| 17 | `disarm-rollback` | `backend.disarmRollback()` removes the marker; the row is then updated to `rollback_armed = 0` | `IoFailure` |
| 18 | `done` | Terminal success; audit event `deployment.succeeded` | — |
| — | `rolled-back` | Terminal "our change failed, the previous configuration is back" | — |
| — | `failed` | Terminal failure, including a failed rollback | — |
| 0 | `idle` | Not used by `run()`; exists for completeness | — |

Two details of the ordering are deliberate:

- **`confirm` precedes `disarm-rollback`.** A crash between the two leaves a row
  saying "succeeded, rollback still armed", which is exactly the state an operator
  needs to see. The reverse order would leave a disarmed rollback with no record.
- **`persist` happens before `confirm`.** A configuration that cannot survive a
  reboot is not reported as a success.

### Real output

```text
[ok]   acquire-lock — Acquire the per-node deployment lock
[ok]   refresh-target — Read the target's current configuration
[ok]   detect-drift — Compare against the last deployed revision
[ok]   verify-backend — Verify the backend can express the policy
[ok]   compile — Compile the candidate policy
[ok]   build-diff — Generate a readable configuration diff
[ok]   validate — Static and semantic validation
[ok]   check-management — Check that management access survives the change
[ok]   backup — Create a protected configuration backup
[ok]   transfer — Transfer the candidate to a protected location
[ok]   syntax-validate — Native syntax validation
[ok]   arm-rollback — Arm the independent rollback mechanism
[ok]   apply — Apply the candidate policy
[ok]   verify — Verify connectivity and health
[ok]   persist — Persist the configuration
[ok]   confirm — Record the successful deployment
[ok]   disarm-rollback — Disarm the rollback mechanism
[ok]   done — Deployment complete

outcome: Succeeded (stage done)
```

## Drift detection

Semantics, exactly as coded:

1. `DeploymentRepository::lastSuccessful(nodeId)` returns the most recent row with
   outcome `succeeded`.
2. If that row has a non-empty `artifact_path` and the file exists, its **text** is
   read.
3. It is compared, with whitespace trimmed at both ends, against
   `BackendState::runningConfig` from the probe.
4. A mismatch fails the stage with `Conflict`:
   *"the target configuration changed since the last deployment; review the diff and
   retry with drift explicitly allowed"*.
5. `allowDrift` skips the comparison. The CLI has no switch that sets it; the field
   exists for the deployment dialog and for future frontends.
6. If no successful deployment exists, or the artefact is missing or empty, the
   stage passes.

The comparison is textual on purpose: it detects *any* out-of-band change to the
managed configuration, not just changes Wulfwall can parse. It is deliberately
line-ending and whitespace tolerant at the edges and intolerant in the middle.

## Backups

Two distinct things are called "backup" in Wulfwall, and they serve different
purposes:

| Artefact | Produced by | Content | Mode |
| --- | --- | --- | --- |
| Pre-deploy configuration | `backup` stage | The previous running configuration, verbatim | 0600, in `artifacts/backups/<nodeUuid>/` |
| Database backup | `wulfwall database backup` or File → "Back up database…" | A `VACUUM INTO` copy of the whole SQLite database | 0600, in `artifacts/` |

Both live under `~/.local/state/wulfwall/artifacts/`. Neither is pruned
automatically: the directory grows by one file per deployment.

## Production confirmation

Two independent guards, because "it only ran in staging so far" is not a safety
property of a shared configuration store:

| Layer | Mechanism |
| --- | --- |
| Engine | Refuses a non-dry-run deployment to a `production` node unless `confirmationPhrase` equals the node display name exactly (trimmed). Failure is classified `PermissionDenied` and reported at the `validate` stage |
| CLI | Refuses before the engine is called when the node is production and neither `--yes` nor `--dry-run` was given, printing *"target ... is classified as production. Re-run with --yes to confirm, or use --dry-run to preview."* and exiting 6 |
| GUI | The Deploy button is disabled until the typed text matches the node display name |

`--yes` maps to `skipConfirmation`, which bypasses the engine guard. It therefore
means "I confirm deliberately", not "make the prompt go away"; using it in a script
is an explicit statement of intent.

## Dry-run semantics

`--dry-run` runs the workflow up to and including `validate` and then stops, if —
and only if — the candidate differs from the running configuration:

```cpp
if (!diff.identical() && request.dryRun) {
    reportStage(callback, DeploymentStage::Validate, true, report.stages);
    report.outcome = domain::DeploymentOutcome::Succeeded;
    report.finalStage = DeploymentStage::Done;
    reportStage(callback, DeploymentStage::Done, true, report.stages);
    return report;
}
```

What a dry run *does*: acquires and releases the lock, probes the target, checks
drift, compiles, builds the diff, validates, prints the diff, and records nothing
in `deployments`. What it does *not* do: write a backup, transfer a file, arm a
rollback, apply, verify or persist.

Two consequences must be stated plainly:

1. **A dry run with an identical candidate still stops.** A non-empty diff here
   means the target is already running the candidate: the run ends at `validate`
   with outcome `succeeded` and nothing is written, transferred, armed or applied.
   (This was a real defect — the check was inverted — and it mattered: the live
   backend would have re-applied an identical ruleset and bumped counters.)
2. A dry run against a production node skips the confirmation requirement, which is
   intended: it cannot change anything.

The differential dry run is still useful and is what the CLI prints: it shows the
exact `nft` lines that would be written.

## What is simulated, and what is not

| Component | Real in this build? |
| --- | --- |
| Stage state machine, ordering, failure classification | Real |
| Lock file, artefact directories, file modes | Real |
| Compilation, diff, validation | Real |
| Pre-deploy backup file | Real (a real file with real previous content) |
| `deployments` rows and audit events | Real (in the local database) |
| Reaching a target host | **Simulated** — no command leaves the process. (The live backend also only reaches *this* machine: there is no SSH transport yet) |
| Applying a ruleset to a kernel | **Simulated** by default (`MockNftablesBackend` rewrites a JSON document). `--backend nftables` applies it for real with `nft -f`, inside an isolated namespace or with explicit host consent |
| Verifying the running configuration | **Simulated** (JSON compared with the candidate) or **real**: the live backend checks that every declared table exists and every emitted rule comment is present in `nft list ruleset` |
| Persisting across reboot | **Simulated** — `persisted.nft` is written to disk. The live backend writes the operator's `--persist` path; making it load at boot is the operator's include |

## Failure classification

| Failure | `ErrorCode` | CLI exit code | Critical |
| --- | --- | --- | --- |
| Lock held | `Locked` | 5 | no |
| Drift detected | `Conflict` | 5 | no |
| Blocking validation finding | `ValidationFailure` | 3 | no |
| Production confirmation missing | `PermissionDenied` | 6 | no |
| Backend rejects or cannot apply | `BackendFailure` | 1 | no |
| Rollback also failed | error code of the original failure, plus a detail; outcome `Failed` | 1 | yes |
| Automatic rollback succeeded | outcome `RolledBack`; CLI prints *"deployment failed and the previous configuration was restored"* | 1 | — |

The last two are the ones that matter operationally: a rollback that succeeded is a
recoverable event, a rollback that failed is not.

## Known gaps in this workflow

| Gap | Consequence | Reference |
| --- | --- | --- |
| `check-management` cannot currently fire | The earlier `validate` stage refuses the same report, so this defensive guard is unreachable | This document |
| Deployment runs on the GUI thread | Long enough to freeze the window; the live backend's `nft` calls happen there too | `ARCHITECTURE.md` |
| No `--policy` selection in the CLI | The currently selected policy is deployed | `CLI_REFERENCE.md` |
| The live backend cannot reach a remote target | Deployment is local-only until the SSH transport exists | `SSH_TRANSPORT.md`, `KNOWN_LIMITATIONS.md` |
| Rollback arming is a detached process, not a unit | It does not survive a reboot and cannot be listed or cancelled with `systemctl` | `ROLLBACK.md` |
| `allowDrift` has no CLI switch | Drift can only be overridden by code | This document |

## Related reading

- `ROLLBACK.md` — the mechanism the whole workflow depends on.
- `FIREWALL_BACKENDS.md` — what the backend contract requires.
- `DATABASE.md` — where the deployment record lives.
- `THREAT_MODEL.md` — the safety properties expressed as threats and mitigations.