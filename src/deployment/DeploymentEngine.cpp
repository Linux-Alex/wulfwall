// Wulfwall — staged, rollback-protected deployment.
// SPDX-License-Identifier: MIT
#include "deployment/DeploymentEngine.h"
#include <QCryptographicHash>
#include "deployment/NftablesBackend.h"

#include "core/Logging.h"
#include "core/Paths.h"
#include "compiler/ConfigDiff.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonObject>
#include <QLockFile>

namespace ww::deployment {
namespace {

const QString kCtx = QStringLiteral("Deployment");

QString artifactDirFor(const core::Uuid &nodeId)
{
    return core::Paths::artifactsDir() + QStringLiteral("/deployments/") + core::uuidToString(nodeId);
}

/// Report a stage that ran.
void reportStage(const DeploymentEngine::StageCallback &callback, DeploymentStage stage, bool ok,
                 QStringList &log)
{
    const QString line = QStringLiteral("%1 %2 — %3")
                             .arg(ok ? QStringLiteral("[ok]  ") : QStringLiteral("[FAIL]"),
                                  stageName(stage), stageDescription(stage));
    log.append(line);
    if (callback)
        callback(stage, stageDescription(stage), ok);
}

/// Report a stage that deliberately did nothing, and say why. A list of eighteen "[ok]"
/// lines in which three stages were never run is a report that lies by omission.
void reportStageNotNeeded(const DeploymentEngine::StageCallback &callback, DeploymentStage stage,
                          const QString &reason, QStringList &log)
{
    const QString line = QStringLiteral("[--]   %1 — not run: %2").arg(stageName(stage), reason);
    log.append(line);
    if (callback)
        callback(stage, reason, true);
}

} // namespace

QJsonObject DeploymentReport::toJson() const
{
    QJsonArray stageArray;
    for (const QString &line : stages)
        stageArray.append(line);
    QJsonObject obj{
        {QStringLiteral("deploymentId"), core::uuidToString(deploymentId)},
        {QStringLiteral("outcome"),
         domain::deploymentOutcomeTable.keyOf(static_cast<int>(outcome))},
        {QStringLiteral("finalStage"), stageName(finalStage)},
        {QStringLiteral("dryRun"), dryRun},
        {QStringLiteral("rollbackArmed"), rollbackArmed},
        {QStringLiteral("revisionNumber"), revisionNumber},
        {QStringLiteral("stages"), stageArray},
        {QStringLiteral("diff"), diff},
    };
    if (!error.message().isEmpty())
        obj.insert(QStringLiteral("error"), error.toJson());
    return obj;
}

DeploymentEngine::DeploymentEngine(application::Workspace &workspace, FirewallBackend &backend)
    : m_workspace(workspace), m_backend(backend)
{
}


QString stageName(DeploymentStage stage)
{
    switch (stage) {
    case DeploymentStage::Idle: return QStringLiteral("idle");
    case DeploymentStage::AcquireLock: return QStringLiteral("acquire-lock");
    case DeploymentStage::RefreshTarget: return QStringLiteral("refresh-target");
    case DeploymentStage::DetectDrift: return QStringLiteral("detect-drift");
    case DeploymentStage::VerifyBackend: return QStringLiteral("verify-backend");
    case DeploymentStage::Compile: return QStringLiteral("compile");
    case DeploymentStage::BuildDiff: return QStringLiteral("build-diff");
    case DeploymentStage::Validate: return QStringLiteral("validate");
    case DeploymentStage::CheckManagementConnectivity: return QStringLiteral("check-management");
    case DeploymentStage::Backup: return QStringLiteral("backup");
    case DeploymentStage::Transfer: return QStringLiteral("transfer");
    case DeploymentStage::SyntaxValidate: return QStringLiteral("syntax-validate");
    case DeploymentStage::ArmRollback: return QStringLiteral("arm-rollback");
    case DeploymentStage::Apply: return QStringLiteral("apply");
    case DeploymentStage::VerifyConnectivity: return QStringLiteral("verify");
    case DeploymentStage::Persist: return QStringLiteral("persist");
    case DeploymentStage::Confirm: return QStringLiteral("confirm");
    case DeploymentStage::DisarmRollback: return QStringLiteral("disarm-rollback");
    case DeploymentStage::Done: return QStringLiteral("done");
    case DeploymentStage::RolledBack: return QStringLiteral("rolled-back");
    case DeploymentStage::Failed: return QStringLiteral("failed");
    }
    return QStringLiteral("unknown");
}

QString stageDescription(DeploymentStage stage)
{
    switch (stage) {
    case DeploymentStage::Idle: return QStringLiteral("Nothing to do");
    case DeploymentStage::AcquireLock: return QStringLiteral("Acquire the per-node deployment lock");
    case DeploymentStage::RefreshTarget: return QStringLiteral("Read the target's current configuration");
    case DeploymentStage::DetectDrift: return QStringLiteral("Compare against the last deployed revision");
    case DeploymentStage::VerifyBackend: return QStringLiteral("Verify the backend can express the policy");
    case DeploymentStage::Compile: return QStringLiteral("Compile the candidate policy");
    case DeploymentStage::BuildDiff: return QStringLiteral("Generate a readable configuration diff");
    case DeploymentStage::Validate: return QStringLiteral("Static and semantic validation");
    case DeploymentStage::CheckManagementConnectivity:
        return QStringLiteral("Check that management access survives the change");
    case DeploymentStage::Backup: return QStringLiteral("Create a protected configuration backup");
    case DeploymentStage::Transfer: return QStringLiteral("Transfer the candidate to a protected location");
    case DeploymentStage::SyntaxValidate: return QStringLiteral("Native syntax validation");
    case DeploymentStage::ArmRollback: return QStringLiteral("Arm the independent rollback mechanism");
    case DeploymentStage::Apply: return QStringLiteral("Apply the candidate policy");
    case DeploymentStage::VerifyConnectivity: return QStringLiteral("Verify connectivity and health");
    case DeploymentStage::Persist: return QStringLiteral("Persist the configuration");
    case DeploymentStage::Confirm: return QStringLiteral("Record the successful deployment");
    case DeploymentStage::DisarmRollback: return QStringLiteral("Disarm the rollback mechanism");
    case DeploymentStage::Done: return QStringLiteral("Deployment complete");
    case DeploymentStage::RolledBack: return QStringLiteral("Previous configuration restored");
    case DeploymentStage::Failed: return QStringLiteral("Deployment failed");
    }
    return QString();
}

DeploymentReport DeploymentEngine::fail(DeploymentReport report, DeploymentStage stage,
                                        const core::Error &error, const StageCallback &callback)
{
    report.finalStage = stage;
    report.error = error;
    reportStage(callback, stage, false, report.stages);
    qCWarning(lcDeployment) << "deployment failed at" << stageName(stage) << ":"
                            << error.toString();
    return report;
}

DeploymentReport DeploymentEngine::run(const DeploymentRequest &request, const StageCallback &callback)
{
    DeploymentReport report;
    report.deploymentId = core::newUuid();
    report.dryRun = request.dryRun;
    report.outcome = domain::DeploymentOutcome::Running;

    const domain::Node *node = m_workspace.findNode(request.nodeId);
    if (node == nullptr) {
        return fail(report, DeploymentStage::RefreshTarget,
                    core::Error(core::ErrorCode::NotFound, QStringLiteral("node does not exist"), kCtx),
                    callback);
    }

    // ------------------------------------------------------------- lock -----
    const QString dir = artifactDirFor(node->id);
    const auto dirStatus = core::Paths::ensurePrivateDir(dir, QStringLiteral("deployment workspace"));
    if (!dirStatus)
        return fail(report, DeploymentStage::AcquireLock, dirStatus.error(), callback);
    QLockFile lock(dir + QStringLiteral("/deployment.lock"));
    lock.setStaleLockTime(120000);
    if (!lock.tryLock(2000)) {
        return fail(report, DeploymentStage::AcquireLock,
                    core::Error(core::ErrorCode::Locked,
                                QStringLiteral("another deployment for this node is in progress"),
                                kCtx),
                    callback);
    }
    reportStage(callback, DeploymentStage::AcquireLock, true, report.stages);

    // ------------------------------------------------------- confirmation ---
    if (node->isProduction() && !request.dryRun && !request.skipConfirmation) {
        const QString expected = node->displayName;
        if (request.confirmationPhrase.trimmed() != expected) {
            return fail(report, DeploymentStage::Validate,
                        core::Error(core::ErrorCode::PermissionDenied,
                                    QStringLiteral("production deployment requires typing the node "
                                                   "name \"%1\" to confirm")
                                        .arg(expected),
                                    kCtx),
                        callback);
        }
    }

    // ------------------------------------------------------------ refresh ---
    auto backendState = m_backend.probe();
    if (!backendState) {
        return fail(report, DeploymentStage::RefreshTarget, backendState.error(), callback);
    }
    reportStage(callback, DeploymentStage::RefreshTarget, true, report.stages);

    // -------------------------------------------------------------- drift ---
    db::DeploymentRepository deployments(m_workspace.database());
    auto previous = deployments.lastSuccessful(node->id);
    if (previous && !previous->artifactPath.isEmpty()) {
        // Drift = the running configuration no longer matches what Wulfwall
        // recorded as deployed. Refusing by default protects concurrent changes.
        const QFileInfo artifact(previous->artifactPath);
        if (artifact.isFile()) {
            QFile file(previous->artifactPath);
            if (file.open(QIODevice::ReadOnly)) {
                QString recorded = QString::fromUtf8(file.readAll());
                QString running = backendState->runningConfig;
                // Compare what actually runs with what was recorded, not two renderings of
                // the same ruleset: nft rewrites counters and sets on the way out.
                bool sameConfiguration = false;
                if (!backendState->runningConfig.trimmed().isEmpty()) {
                    // Markers are stable across nft's re-rendering, so "all of my rules are
                    // still running" answers the drift question without comparing text that
                    // nft rewrites (counters, set order, comments).
                    sameConfiguration = NftablesBackend::recordedRulesAreRunning(recorded, running);
                    if (!sameConfiguration) {
                        sameConfiguration = NftablesBackend::normaliseRulesetText(recorded)
                            == NftablesBackend::normaliseRulesetText(running);
                    }
                }
                if (!recorded.trimmed().isEmpty() && !sameConfiguration && !request.allowDrift) {
                    return fail(report, DeploymentStage::DetectDrift,
                                core::Error(core::ErrorCode::Conflict,
                                            QStringLiteral("the target configuration changed since "
                                                           "the last deployment; review the diff and "
                                                           "retry with drift explicitly allowed"),
                                            kCtx),
                                callback);
                }
            }
        }
    }
    reportStage(callback, DeploymentStage::DetectDrift, true, report.stages);

    // ------------------------------------------------------------ backend ---
    if (!backendState->available) {
        // The backend's own notes say *why* it refused (missing privileges, the host
        // namespace guard, an unreachable kernel): pass them on instead of a generic line.
        core::Error error(core::ErrorCode::Unsupported,
                          QStringLiteral("the backend reports itself unavailable"), kCtx);
        for (const QString &note : backendState->notes)
            error.withDetail(note);
        return fail(report, DeploymentStage::VerifyBackend, error, callback);
    }
    reportStage(callback, DeploymentStage::VerifyBackend, true, report.stages);

    // ---------------------------------------------------------- approval ---
    // The approval gate is checked before anything is compiled or transferred, so a
    // refused deployment never leaves a candidate on the target.
    if (request.requireApproval) {
        if (request.revisionId.isNull()) {
            return fail(report, DeploymentStage::Validate,
                        core::Error(core::ErrorCode::PermissionDenied,
                                    QStringLiteral("this target requires an approved revision; "
                                                   "capture and approve a revision first"),
                                    kCtx),
                        callback);
        }
        const auto revision = m_workspace.policies().loadRevision(request.revisionId);
        if (!revision)
            return fail(report, DeploymentStage::Validate, revision.error(), callback);
        if (revision->state != domain::RevisionState::Approved
            && revision->state != domain::RevisionState::Deployed) {
            auto error = core::Error(
                core::ErrorCode::PermissionDenied,
                QStringLiteral("revision %1 is %2, not approved; a production target requires an "
                               "approved revision")
                    .arg(revision->number)
                    .arg(domain::revisionStateTable.labelOf(static_cast<int>(revision->state))),
                kCtx);
            error.withDetail(QStringLiteral("Approve it with 'wulfwall revisions approve %1' or "
                                            "the Approve button on the Revisions page")
                                 .arg(revision->number));
            return fail(report, DeploymentStage::Validate, error, callback);
        }
        report.revisionId = revision->id;
        report.revisionNumber = revision->number;
    }

    // ----------------------------------------------------------- compile ---
    // Keep the management path open in everything compiled for this node.
    m_workspace.setManagementPath(request.managementSources, request.managementPort);
    if (m_workspace.policyId() != request.policyId) {
        const auto selectStatus = m_workspace.selectPolicy(request.policyId);
        if (!selectStatus)
            return fail(report, DeploymentStage::Compile, selectStatus.error(), callback);
    }
    // Deploy the captured revision when one is given: the compiled artefact then
    // corresponds exactly to what the operator reviewed.
    // The artefact is the node's complete Wulfwall-managed configuration: the access
    // rules plus the NAT policy assigned to the same node, in one file.
    core::Result<compiler::CompiledRuleset> compiled =
        request.revisionId.isNull()
        ? m_workspace.compileDeploymentArtifact(request.emitBackend)
        : m_workspace.compileRevisionArtifact(request.revisionId, request.emitBackend);
    if (!compiled)
        return fail(report, DeploymentStage::Compile, compiled.error(), callback);
    if (!request.revisionId.isNull()) {
        const auto revision = m_workspace.policies().loadRevision(request.revisionId);
        if (!revision) {
            return fail(report, DeploymentStage::Compile, revision.error(), callback);
        }
        report.revisionId = revision->id;
        report.revisionNumber = revision->number;
    }
    reportStage(callback, DeploymentStage::Compile, true, report.stages);

    // -------------------------------------------------------------- diff ---
    // Both sides are normalised before they are compared and displayed. `nft` renders the
    // running ruleset differently from the file that produced it -- counters, one-element
    // sets without braces, its own indentation -- and diffing the two renderings showed a
    // total rewrite every time the configuration had not changed at all.
    const auto running = NftablesBackend::normaliseRulesetText(backendState->runningConfig);
    const auto candidate = NftablesBackend::normaliseRulesetText(compiled->content);
    QCryptographicHash reviewed(QCryptographicHash::Sha256);
    reviewed.addData(running.toUtf8());
    reviewed.addData(QByteArrayView("\0", 1));
    reviewed.addData(candidate.toUtf8());
    report.reviewConfiguration = reviewed.result();
    const compiler::DiffResult diff = compiler::ConfigDiff::unified(running, candidate);
    report.diff = diff.text;
    if (!request.reviewedConfiguration.isEmpty() && request.reviewedConfiguration != report.reviewConfiguration) {
        return fail(report, DeploymentStage::BuildDiff,
                    core::Error(core::ErrorCode::Conflict,
                                QStringLiteral("The running rules or candidate changed after review. Preview again."),
                                kCtx), callback);
    }
    // Nothing to apply when the target already runs exactly this candidate. The workflow
    // below is idempotent either way, but re-applying is work, and reporting stages that
    // were skipped as "[ok]" would be a worse habit than doing it.
    const bool nothingToApply = diff.text.trimmed().isEmpty();
    reportStage(callback, DeploymentStage::BuildDiff, true, report.stages);

    // ---------------------------------------------------------- validate ---
    domain::Policy policyUnderTest = m_workspace.policy();
    if (!request.revisionId.isNull()) {
        const auto revision = m_workspace.policies().loadRevision(request.revisionId);
        if (revision) {
            const auto parsed = revision->policy();
            if (parsed)
                policyUnderTest = *parsed;
        }
    }
    const auto validation =
        validation::PolicyValidator::validate(policyUnderTest, m_workspace.objectIndex(),
                                              m_workspace.validatorOptions());
    if (validation.blocksDeployment()) {
        auto error = core::Error(core::ErrorCode::ValidationFailure,
                                 QStringLiteral("the policy has blocking validation findings (%1)")
                                     .arg(validation.summaryLine()),
                                 kCtx);
        for (const validation::ValidationIssue &issue : validation.issues()) {
            if (issue.severity == domain::Severity::Error
                || issue.severity == domain::Severity::Critical) {
                error.withDetail(issue.message);
            }
        }
        return fail(report, DeploymentStage::Validate, error, callback);
    }
    reportStage(callback, DeploymentStage::Validate, true, report.stages);
    // A rehearsal never touches the target, whether or not there is anything to do.
    // Stopping only when the diff was non-empty would have applied an identical
    // candidate — harmless for the simulation, wrong for a real kernel.
    if (request.dryRun) {
        report.outcome = domain::DeploymentOutcome::Succeeded;
        report.finalStage = DeploymentStage::Done;
        reportStage(callback, DeploymentStage::Done, true, report.stages);
        return report;
    }

    // ------------------------------------------------- management exposure --
    const validation::PolicyValidator::Options options = m_workspace.validatorOptions();
    if (!options.managementPorts.isEmpty()) {
        const validation::ValidationReport lockout =
            validation::PolicyValidator::validate(m_workspace.policy(), m_workspace.objectIndex(),
                                                  options);
        if (!lockout.forRule(core::Uuid{}).isEmpty() && lockout.blocksDeployment()) {
            // Blocking findings already refused above; this is a second, explicit
            // guard specifically for management reachability.
            auto error = core::Error(core::ErrorCode::ValidationFailure,
                                     QStringLiteral("management access would be lost"), kCtx);
            for (const validation::ValidationIssue &issue : lockout.issues()) {
                if (issue.code == QString::fromLatin1(validation::codes::SshLockout))
                    error.withDetail(issue.message);
            }
            return fail(report, DeploymentStage::CheckManagementConnectivity, error, callback);
        }
    }
    reportStage(callback, DeploymentStage::CheckManagementConnectivity, true, report.stages);

    // ------------------------------------------------------------ backup ---
    const QString backupDir = core::Paths::artifactsDir() + QStringLiteral("/backups/")
        + core::uuidToString(node->id);
    const auto backupDirStatus = core::Paths::ensurePrivateDir(backupDir, QStringLiteral("deployment backup"));
    if (!backupDirStatus)
        return fail(report, DeploymentStage::Backup, backupDirStatus.error(), callback);
    const QString stamp = QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss"));
    const QString backupPath = QStringLiteral("%1/%2-pre-deploy.nft").arg(backupDir, stamp);
    const auto backupStatus = core::Paths::writePrivateFile(backupPath,
                                                            backendState->runningConfig.toUtf8(),
                                                            QStringLiteral("deployment backup"));
    if (!backupStatus)
        return fail(report, DeploymentStage::Backup, backupStatus.error(), callback);
    report.backupPath = backupPath;
    reportStage(callback, DeploymentStage::Backup, true, report.stages);

    // ---------------------------------------------------------- transfer ---
    const QString candidatePath = QStringLiteral("%1/candidate-%2.nft").arg(dir, stamp);
    const auto transferStatus = core::Paths::writePrivateFile(candidatePath,
                                                              compiled->content.toUtf8(),
                                                              QStringLiteral("candidate ruleset"));
    if (!transferStatus)
        return fail(report, DeploymentStage::Transfer, transferStatus.error(), callback);
    report.candidatePath = candidatePath;
    reportStage(callback, DeploymentStage::Transfer, true, report.stages);

    // -------------------------------------------------- syntax validation ---
    if (auto syntaxStatus = m_backend.syntaxCheck(*compiled); !syntaxStatus)
        return fail(report, DeploymentStage::SyntaxValidate, syntaxStatus.error(), callback);
    reportStage(callback, DeploymentStage::SyntaxValidate, true, report.stages);

    if (nothingToApply) {
        // The candidate is already running. Arming a rollback, deleting and reloading the
        // same rules and verifying them again would all succeed and all be pointless; what
        // matters is that the report says so instead of showing a green stage nobody ran.
        const QString reason = QStringLiteral("the target already runs this configuration");
        reportStageNotNeeded(callback, DeploymentStage::ArmRollback, reason, report.stages);
        reportStageNotNeeded(callback, DeploymentStage::Apply, reason, report.stages);
        reportStageNotNeeded(callback, DeploymentStage::VerifyConnectivity, reason, report.stages);
    }

    // ----------------------------------------------------- arm rollback ----
    if (!nothingToApply) {
    if (auto armStatus = m_backend.armRollback(*backendState, request.rollbackTimeoutSeconds);
        !armStatus) {
        return fail(report, DeploymentStage::ArmRollback, armStatus.error(), callback);
    }
    report.rollbackArmed = true;
    reportStage(callback, DeploymentStage::ArmRollback, true, report.stages);

    // -------------------------------------------------------------- apply --
    if (auto applyStatus = m_backend.apply(*compiled); !applyStatus) {
        // Attempt the restore; report a critical failure if even that fails.
        if (const auto restoreStatus = m_backend.rollback(); !restoreStatus) {
            auto error = applyStatus.error();
            error.withDetail(QStringLiteral("rollback also failed: ") + restoreStatus.error().toString());
            report.outcome = domain::DeploymentOutcome::Failed;
            return fail(report, DeploymentStage::Apply, error, callback);
        }
        report.outcome = domain::DeploymentOutcome::RolledBack;
        report.finalStage = DeploymentStage::RolledBack;
        reportStage(callback, DeploymentStage::RolledBack, true, report.stages);
        report.error = applyStatus.error();
        return report;
    }
    reportStage(callback, DeploymentStage::Apply, true, report.stages);

    // ------------------------------------------------------------- verify --
    if (auto verifyStatus = m_backend.verify(*compiled); !verifyStatus) {
        if (const auto restoreStatus = m_backend.rollback(); !restoreStatus) {
            auto error = verifyStatus.error();
            error.withDetail(QStringLiteral("rollback also failed: ") + restoreStatus.error().toString());
            report.outcome = domain::DeploymentOutcome::Failed;
            return fail(report, DeploymentStage::VerifyConnectivity, error, callback);
        }
        report.outcome = domain::DeploymentOutcome::RolledBack;
        report.finalStage = DeploymentStage::RolledBack;
        reportStage(callback, DeploymentStage::RolledBack, true, report.stages);
        report.error = verifyStatus.error();
        return report;
    }
    reportStage(callback, DeploymentStage::VerifyConnectivity, true, report.stages);
    }

    // ------------------------------------------------------------ persist --
    if (!m_backend.persistsConfiguration()) {
        // Succeeding without writing anything is not the same as persisting, and a stage
        // list that says "[ok] persist" when no file was written teaches operators to
        // distrust every other line in it.
        reportStageNotNeeded(callback, DeploymentStage::Persist,
                             QStringLiteral("no persistence path: the rules are live but not "
                                            "recorded on the target"),
                             report.stages);
    } else {
        if (auto persistStatus = m_backend.persist(*compiled); !persistStatus)
            return fail(report, DeploymentStage::Persist, persistStatus.error(), callback);
        reportStage(callback, DeploymentStage::Persist, true, report.stages);
    }

    // ------------------------------------------------------------ confirm --
    // Record the deployment before disarming, so that a crash between the two
    // leaves evidence that the rollback is still armed.
    db::DeploymentRecord record;
    record.id = report.deploymentId;
    record.nodeId = node->id;
    record.revisionId = report.revisionId;
    record.revisionNumber = report.revisionNumber;
    record.outcome = domain::DeploymentOutcome::Succeeded;
    record.stage = stageName(DeploymentStage::Confirm);
    record.dryRun = request.dryRun;
    record.rollbackArmed = !nothingToApply;
    record.rollbackTimeoutSeconds = request.rollbackTimeoutSeconds;
    record.diff = diff.text;
    record.message = nothingToApply
        ? QStringLiteral("no change: the target already runs this configuration")
        : QStringLiteral("applied %1 rule(s)").arg(compiled->emittedRuleCount);
    record.artifactPath = candidatePath;
    record.actor = m_workspace.actor();
    record.startedAt = QDateTime::currentDateTimeUtc();
    record.finishedAt = record.startedAt;
    if (auto insertStatus = deployments.insert(record); !insertStatus)
        return fail(report, DeploymentStage::Confirm, insertStatus.error(), callback);
    reportStage(callback, DeploymentStage::Confirm, true, report.stages);

    // ----------------------------------------------------- disarm rollback -
    if (!nothingToApply) {
        if (auto disarmStatus = m_backend.disarmRollback(); !disarmStatus)
            return fail(report, DeploymentStage::DisarmRollback, disarmStatus.error(), callback);
    }
    if (!request.revisionId.isNull()) {
        if (const auto markStatus = m_workspace.markRevisionDeployed(request.revisionId, node->id);
            !markStatus) {
            qCWarning(lcDeployment) << "cannot mark revision deployed:"
                                    << markStatus.error().toString();
        }
    }
    report.rollbackArmed = false;
    if (auto updateStatus = deployments.updateOutcome(
            report.deploymentId, domain::DeploymentOutcome::Succeeded,
            stageName(DeploymentStage::Done), record.message,
            QDateTime::currentDateTimeUtc(), false);
        !updateStatus) {
        qCWarning(lcDeployment) << "cannot finalise deployment record:" << updateStatus.error().toString();
    }
    if (nothingToApply) {
        reportStageNotNeeded(callback, DeploymentStage::DisarmRollback,
                             QStringLiteral("no rollback was armed"), report.stages);
    } else {
        reportStage(callback, DeploymentStage::DisarmRollback, true, report.stages);
    }

    report.outcome = domain::DeploymentOutcome::Succeeded;
    report.finalStage = DeploymentStage::Done;
    reportStage(callback, DeploymentStage::Done, true, report.stages);

    m_workspace.recordAudit(QStringLiteral("deployment"), QStringLiteral("deployment.succeeded"),
                            node->displayName, QString::fromLatin1(domain::audit::OutcomeOk),
                            QStringLiteral("%1 rule(s), rollback %2")
                                .arg(compiled->emittedRuleCount)
                                .arg(report.rollbackArmed ? QStringLiteral("armed")
                                                          : QStringLiteral("disarmed")));
    return report;
}

} // namespace ww::deployment
