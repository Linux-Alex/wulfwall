# Rollback

Rollback is the safety net that makes a staged deployment acceptable: if the new
configuration is wrong, or if it locks the operator out, the previous
configuration must return without anyone logging in to fix it.

Everything in this document describes the mechanism **as implemented** for both
backends: the simulated one that every development action uses, and the live
nftables backend, whose arming is a separate process rather than an in-memory
marker. The last sections record what is still missing.

## The contract

1. A rollback must be **armed before** anything is applied.
2. A backend must **refuse to apply** while no rollback is armed.
3. A failure during apply or verification must trigger the rollback
   **automatically**, without operator action.
4. Rollback must be **disarmed only after** the deployment is persisted and
   recorded.
5. A failed rollback must be reported as a critical failure, never as a warning.

Points 1–5 are all visible in code: `DeploymentEngine::run()` and
`MockNftablesBackend::apply()`.

## Arming

`armRollback(previous, timeoutSeconds)` does two things:

| File | Content | Mode |
| --- | --- | --- |
| `rollback.nft` | The previous running configuration, verbatim | 0600 |
| `rollback.armed` | `armed_at=<ISO-8601 UTC>` newline `timeout_seconds=<n>` | 0600 |

Both are written with `core::Paths::writePrivateFile()`, so the directory is
created `0700`, the write is atomic (temporary file plus rename) and the mode is
applied afterwards. `rollbackArmed()` is simply "does the marker file exist".

The previous configuration comes from `BackendState::runningConfig`, which the
engine obtained in the `refresh-target` stage — i.e. what the target was running
*before* this deployment, not what Wulfwall thinks it should have been.

## Why the engine refuses to apply without an armed rollback

`MockNftablesBackend::apply()` starts with:

```cpp
if (!rollbackArmed()) {
    return core::fail(core::ErrorCode::Locked,
                      QStringLiteral("refusing to apply without an armed rollback"), kCtx);
}
```

The check lives in the backend rather than only in the engine for a specific
reason: the engine is one caller today, but a real backend will have several (the
staged workflow, a retry path, an integration test). Putting the invariant where
the change happens means no future caller can skip it by forgetting a step. The
same rule is asserted by `tst_deployment::applyRefusesWithoutArmedRollback`.

## Automatic rollback

After arming, two stages can fail:

```cpp
if (auto applyStatus = m_backend.apply(*compiled); !applyStatus) {
    if (const auto restoreStatus = m_backend.rollback(); !restoreStatus) {
        // critical: the rollback itself failed
        report.outcome = domain::DeploymentOutcome::Failed;
        return fail(report, DeploymentStage::Apply, error, callback);
    }
    report.outcome = domain::DeploymentOutcome::RolledBack;
    report.finalStage = DeploymentStage::RolledBack;
    reportStage(callback, DeploymentStage::RolledBack, true, report.stages);
    report.error = applyStatus.error();
    return report;
}
```

The verification stage does the same. The outcomes are distinct on purpose:

| Situation | Outcome | Stage | CLI |
| --- | --- | --- | --- |
| Apply/verify failed, rollback succeeded | `rolled_back` | `rolled-back` | prints the stages, then *"deployment failed and the previous configuration was restored"*, exit 1 |
| Apply/verify failed, rollback failed | `failed` | `apply` or `verify` | prints the error with the detail *"rollback also failed: ..."*, exit 1 |
| Persist failed after a successful apply | `failed` | `persist` | Exit 1. The rollback is still armed: the engine returns without disarming, which leaves the evidence visible and the recovery path intact |

The third row is a deliberate asymmetry: a configuration that applied but cannot
be persisted is not rolled back automatically, because the running state is
arguably better than a half-reverted one; the armed marker records that the
decision is still open.

## Disarming

`disarmRollback()` removes the marker first and the content file second. It
succeeds when no marker exists, which makes it idempotent and safe to call from a
cleanup path. If the marker cannot be removed the engine fails the deployment at
`disarm-rollback` — an armed rollback that cannot be disarmed is a condition the
operator has to see.

Ordering in `run()`:

1. `confirm` — insert the `deployments` row with outcome `succeeded` and
   `rollback_armed = 1`.
2. `disarm-rollback` — remove the marker.
3. Update the same row to `rollback_armed = 0`.

A crash between 1 and 2 therefore leaves a row that says "succeeded, rollback still
armed". That is the state that needs attention, and it is the state the database
records.

## What the simulation does *not* do

The simulated marker contains `timeout_seconds`, but **nothing enforces it**. There
is no timer, no watchdog thread and no scheduled task: if the process dies right
after `apply`, the simulated firewall simply keeps the new JSON document. Only the
live backend arms a real timer.

That is acceptable for a simulated backend (there is no kernel to lock anyone out
of), and it is the main reason a real backend cannot be a drop-in replacement. The
enforcement must live on the target, outside the process that applied the change.

## The live backend's watchdog (implemented)

`NftablesBackend::armRollback()` turns the same contract into something that
survives this process:

| File | Content | Mode |
| --- | --- | --- |
| `rollback-restore.nft` | The previous Wulfwall-owned configuration, verbatim, or empty when nothing was running | 0600 |
| `rollback.armed` | `armed_at=<ISO-8601 UTC>`, `timeout_seconds=<n>`, `pid=<n>` | 0600 |

It then starts a detached `sh -c` watchdog. The script body is assembled from
compile-time constants; the marker path, the restore path, the timeout and the
`nft` binary are passed as positional parameters, so no runtime value is ever
interpolated into shell code. The body is, in effect:

```sh
sleep "$3"
if [ -f "$1" ]; then
  rm -f "$1"
  "$4" list table inet ww_wulfwall >/dev/null 2>&1 && "$4" delete table inet ww_wulfwall
  # ... the same for ip ww_nat and ip6 ww_nat6
  [ -s "$2" ] && "$4" -f "$2"
fi
```

Three properties are worth naming, because each one was a bug first:

1. **Presence-checked deletes.** `nft -f` aborts a script at its first error. An
   unconditional `delete table ip ww_nat` when that table does not exist made the
   whole rollback fail with *"Could not process rule: No such file or directory"*,
   which the live integration test caught on the first run. Removal therefore
   probes each table and deletes only what is there.
2. **The restore file holds only the previous configuration.** It is no longer
   prefixed with the deletions, so the same file is valid whether or not Wulfwall
   tables exist.
3. **Disarming is removing the marker.** The watchdog checks for the file *after*
   it wakes, so a normal `disarmRollback()` makes the timer a no-op. Nothing has to
   be able to reach the watchdog process — which matters, because the case rollback
   exists for is the one where this process is gone or unreachable.

`rollback()` called directly (by the engine after a failed apply or verify) does
the same work in-process: presence-checked removal, then the restore file when it
is non-empty, then disarm. A failure anywhere in it is reported as
`ErrorCode::RollbackFailure`, never as a warning.

Honest limits of this mechanism: it survives the death of Wulfwall, but not a
reboot, and it is a plain process rather than a service manager unit, so nothing
outside Wulfwall can list or cancel it. The systemd design below is what a
production install should use; the interface does not change.
## The intended service-manager mechanism (design, not implemented)

The classic commit-confirm pattern, adapted to a Linux host with systemd:

```text
1. Upload   /var/lib/wulfwall/candidate.nft   (0600, root)
2. Upload   /var/lib/wulfwall/rollback.nft    (previous configuration)
3. Arm      systemd-run --unit=wulfwall-rollback \
                --on-active=<timeout>s \
                /usr/lib/wulfwall/apply-rollback.sh
4. Verify   systemctl is-active wulfwall-rollback.timer   -> must be "active"
5. Apply    nft -f /var/lib/wulfwall/candidate.nft
6. Verify   nft -j list ruleset  -> compare with the candidate
7. Persist  install candidate.nft as the boot configuration
8. Disarm   systemctl stop wulfwall-rollback.timer
9. Clean    remove rollback.nft and the unit
```

`apply-rollback.sh` would be a two-line script: `nft -f
/var/lib/wulfwall/rollback.nft` followed by an audit log line. Properties this
buys:

| Property | Why it matters |
| --- | --- |
| Independent of the session | If the new ruleset blocks SSH, the timer still fires. A rollback executed *from the SSH session that just lost connectivity* is worthless |
| Independent of Wulfwall | The GUI or CLI process may be gone, crashed or suspended |
| Verified before applying | Step 4 exists because arming that silently fails is worse than not arming |
| Idempotent disarm | `systemctl stop` of an inactive unit is a no-op |

Alternatives considered and rejected for the real implementation:

- **A second SSH session as the watchdog** — collapses exactly when the network
  path is broken, which is the case rollback exists for.
- **`at` or a user cron entry** — less predictable, weaker accounting, and often
  unavailable or disabled on servers.
- **Keeping the old ruleset in memory in the Wulfwall process** — dies with the
  process.
- **Trusting the operator to run the restore manually** — not a mechanism.

The `FirewallBackend` interface already accommodates this: `armRollback` receives
the previous `BackendState` and a timeout, and `rollback()` is a separate call, so
a real backend can implement arming as "start a systemd timer", disarming as "stop
it", and rolling back as "wait for the timer or apply the file now".

## Manual recovery today

There is no `wulfwall rollback` command in this build. To inspect or restore the
simulated state by hand:

```bash
NODE=<node uuid>
ls -l  ~/.local/state/wulfwall/artifacts/deployments/$NODE/
cat    ~/.local/state/wulfwall/artifacts/deployments/$NODE/simulated-firewall.json
cat    ~/.local/state/wulfwall/artifacts/backups/$NODE/*-pre-deploy.nft
```

The pre-deploy backup and `rollback.nft` hold the same previous configuration in
that order of convenience; `simulated-firewall.json` shows what the simulated
target currently believes it is running.

## Testing

| Case | What it proves |
| --- | --- |
| `tst_deployment::applyArmsAndDisarmsRollback` | The marker exists during apply and is gone after a successful run |
| `tst_deployment::verificationFailureRollsBack` | A failing `verify()` restores the previous configuration, removes the marker and reports `RolledBack` |
| `tst_deployment::applyRefusesWithoutArmedRollback` | The backend refuses to apply with no marker |
| `tst_deployment::stagesAreReportedInOrder` | `arm-rollback` precedes `apply`, which precedes `disarm-rollback` |
| `tst_nftables_backend::applyRefusesWithoutArmedRollback` | The live backend refuses with `Locked` and runs no command at all |
| `tst_nftables_backend::unsafeTimeoutsAreRejected` | A rollback timeout below 10 s or above 3600 s is refused before anything is written |
| `liveApplyVerifiesAndRollsBack` (namespace) | arm → apply → verify → rollback on a real kernel, then a second arm/apply cycle: no leftover state is required |
| `liveRollbackRefusesWithoutScript` (namespace) | After a disarm the restore file is gone, and `rollback()` refuses with `RollbackFailure` instead of guessing |
| `liveForeignTablesSurvive` (namespace) | A table Wulfwall does not own is untouched by both apply and rollback |

## Known gaps

| Gap | Reference |
| --- | --- |
| No timeout enforcement in the simulated backend (by design: there is no kernel to lock anyone out of) | This document |
| No manual rollback command; recovery means `rollback()` from the engine or the restore file by hand | `CLI_REFERENCE.md` |
| The live watchdog is a detached process, not a systemd unit: it does not survive a reboot and cannot be listed | This document |
| The engine's `persist` failure leaves the deployment applied with the rollback still armed; the record says so | `DEPLOYMENT_SAFETY.md` |

## Related reading

- `DEPLOYMENT_SAFETY.md` — the full stage table.
- `FIREWALL_BACKENDS.md` — the `armRollback`/`disarmRollback`/`rollback` contract.
- `SSH_TRANSPORT.md` — why the arming step must not depend on the session.
- `THREAT_MODEL.md` — threat 12, "deployment without a recovery path".
- `FIREWALL_BACKENDS.md` — the live backend's arming and verification steps.
