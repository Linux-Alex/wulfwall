// Wulfwall — staged, rollback-protected deployment.
//
// The engine implements the safety workflow as an explicit state machine. Every
// stage is reported, every failure is classified, and any failure after the
// rollback is armed triggers an automatic restore.
// SPDX-License-Identifier: MIT
#pragma once

#include "application/Workspace.h"
#include "core/Error.h"
#include "database/DeploymentRepository.h"
#include "deployment/FirewallBackend.h"

#include <functional>

namespace ww::deployment {

enum class DeploymentStage : int {
    Idle = 0,
    AcquireLock,
    RefreshTarget,
    DetectDrift,
    VerifyBackend,
    Compile,
    BuildDiff,
    Validate,
    CheckManagementConnectivity,
    Backup,
    Transfer,
    SyntaxValidate,
    ArmRollback,
    Apply,
    VerifyConnectivity,
    Persist,
    Confirm,
    DisarmRollback,
    Done,
    RolledBack,
    Failed,
};

[[nodiscard]] QString stageName(DeploymentStage stage);
[[nodiscard]] QString stageDescription(DeploymentStage stage);

struct DeploymentRequest {
    core::Uuid nodeId;
    core::Uuid policyId;
    bool dryRun{false};
    bool allowDrift{false};
    /// Which emitter produces the artefact. The backend and the emitter have to agree:
    /// an iptables backend cannot apply an nftables file.
    domain::FirewallBackendKind emitBackend{domain::FirewallBackendKind::Nftables};
    /// The path Wulfwall uses to manage the target (its own address as the target sees it,
    /// and the management port). When set, the compiled artefact keeps that path open, so
    /// a deployment cannot lock out the session that performs it.
    QStringList managementSources;
    int managementPort{0};
    int rollbackTimeoutSeconds{120};
    /// Revision to deploy. When set, that immutable snapshot is compiled and
    /// validated instead of the editable draft, so what was reviewed is what runs.
    core::Uuid revisionId;
    /// Require the revision to be approved before it may be applied. Set for
    /// production targets; a validated-but-unapproved revision is refused.
    bool requireApproval{false};
    QString confirmationPhrase;
    bool skipConfirmation{false};
    /// A desktop review can bind the execution to the exact preview it displayed.
    QByteArray reviewedConfiguration;
};

struct DeploymentReport {
    core::Uuid deploymentId;
    domain::DeploymentOutcome outcome{domain::DeploymentOutcome::Pending};
    DeploymentStage finalStage{DeploymentStage::Idle};
    QStringList stages;
    QString diff;
    QByteArray reviewConfiguration;
    QString candidatePath;
    QString backupPath;
    bool rollbackArmed{false};
    bool dryRun{false};
    core::Uuid revisionId;
    int revisionNumber{0};
    core::Error error;

    [[nodiscard]] bool succeeded() const
    {
        return outcome == domain::DeploymentOutcome::Succeeded;
    }
    [[nodiscard]] QJsonObject toJson() const;
};

class DeploymentEngine {
public:
    using StageCallback = std::function<void(DeploymentStage, const QString &, bool)>;

    DeploymentEngine(application::Workspace &workspace, FirewallBackend &backend);

    [[nodiscard]] DeploymentReport run(const DeploymentRequest &request,
                                       const StageCallback &callback = {});

private:
    [[nodiscard]] DeploymentReport fail(DeploymentReport report, DeploymentStage stage,
                                        const core::Error &error, const StageCallback &callback);

    application::Workspace &m_workspace;
    FirewallBackend &m_backend;
};

} // namespace ww::deployment
