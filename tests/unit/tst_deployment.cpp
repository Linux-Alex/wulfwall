// Wulfwall — deployment state machine, rollback arming and failure recovery.
// SPDX-License-Identifier: MIT
#include "TestSupport.h"

#include "database/DeploymentRepository.h"
#include "deployment/DeploymentEngine.h"
#include "deployment/MockNftablesBackend.h"

#include <QTest>

using namespace ww;

namespace {

core::Uuid localNodeId(application::Workspace &workspace)
{
    for (const domain::Node &node : workspace.nodeList()) {
        if (node.isLocal)
            return node.id;
    }
    return {};
}

deployment::DeploymentRequest makeRequest(const core::Uuid &nodeId, const core::Uuid &policyId,
                                          bool dryRun)
{
    deployment::DeploymentRequest request;
    request.nodeId = nodeId;
    request.policyId = policyId;
    request.dryRun = dryRun;
    request.rollbackTimeoutSeconds = 120;
    return request;
}

} // namespace

class TestDeployment : public QObject {
    Q_OBJECT

private slots:
    void dryRunLeavesTargetUntouched();
    void dryRunWithIdenticalCandidateChangesNothing();
    void applyArmsAndDisarmsRollback();
    void staleReviewStopsBeforeApply();
    void verificationFailureRollsBack();
    void applyRefusesWithoutArmedRollback();
    void productionRequiresConfirmation();
    void deploymentIsRecorded();
    void stagesAreReportedInOrder();
};

void TestDeployment::dryRunLeavesTargetUntouched()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const core::Uuid nodeId = localNodeId(*workspace);
    const auto probeBefore = [&] {
        deployment::MockNftablesBackend backend(core::Paths::artifactsDir()
                                               + QStringLiteral("/deployments/")
                                               + core::uuidToString(nodeId));
        return backend.probe();
    }();
    QVERIFY(probeBefore.has_value());

    deployment::MockNftablesBackend backend(core::Paths::artifactsDir()
                                           + QStringLiteral("/deployments/")
                                           + core::uuidToString(nodeId));
    deployment::DeploymentEngine engine(*workspace, backend);
    const auto report = engine.run(makeRequest(nodeId, workspace->policyId(), /*dryRun=*/true));
    QVERIFY(report.dryRun);
    QVERIFY(!report.rollbackArmed);
    QVERIFY(!backend.rollbackArmed());
}

void TestDeployment::applyArmsAndDisarmsRollback()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const core::Uuid nodeId = localNodeId(*workspace);
    deployment::MockNftablesBackend backend(core::Paths::artifactsDir()
                                           + QStringLiteral("/deployments/")
                                           + core::uuidToString(nodeId));
    deployment::DeploymentEngine engine(*workspace, backend);
    const auto report = engine.run(makeRequest(nodeId, workspace->policyId(), false));
    QCOMPARE(report.outcome, domain::DeploymentOutcome::Succeeded);
    QCOMPARE(report.finalStage, deployment::DeploymentStage::Done);
    // After a successful deployment the rollback must be disarmed, otherwise the
    // next boot would restore the old rules.
    QVERIFY(!backend.rollbackArmed());
}

void TestDeployment::dryRunWithIdenticalCandidateChangesNothing()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const core::Uuid nodeId = localNodeId(*workspace);
    const QString workDir = core::Paths::artifactsDir() + QStringLiteral("/deployments/")
        + core::uuidToString(nodeId);

    {
        deployment::MockNftablesBackend backend(workDir);
        deployment::DeploymentEngine engine(*workspace, backend);
        const auto applied = engine.run(makeRequest(nodeId, workspace->policyId(), false));
        QCOMPARE(applied.outcome, domain::DeploymentOutcome::Succeeded);
    }
    QFile state(workDir + QStringLiteral("/simulated-firewall.json"));
    QVERIFY(state.open(QIODevice::ReadOnly));
    const QByteArray before = state.readAll();
    state.close();

    // The target now runs exactly the candidate, so a rehearsal has nothing to do.
    // It must still stop before the apply stage instead of re-applying.
    deployment::MockNftablesBackend backend(workDir);
    deployment::DeploymentEngine engine(*workspace, backend);
    const auto rehearsed = engine.run(makeRequest(nodeId, workspace->policyId(), /*dryRun=*/true));
    QVERIFY(rehearsed.dryRun);
    QCOMPARE(rehearsed.outcome, domain::DeploymentOutcome::Succeeded);
    QCOMPARE(rehearsed.finalStage, deployment::DeploymentStage::Done);
    QVERIFY(rehearsed.diff.isEmpty());
    QVERIFY(!backend.rollbackArmed());

    QVERIFY(state.open(QIODevice::ReadOnly));
    const QByteArray after = state.readAll();
    state.close();
    QCOMPARE(after, before);
}

void TestDeployment::staleReviewStopsBeforeApply()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const auto nodeId = localNodeId(*workspace);
    deployment::MockNftablesBackend backend(core::Paths::artifactsDir()
                                           + QStringLiteral("/deployments/")
                                           + core::uuidToString(nodeId));
    deployment::DeploymentEngine engine(*workspace, backend);
    auto request = makeRequest(nodeId, workspace->policyId(), false);
    request.reviewedConfiguration = QByteArrayLiteral("stale review");
    const auto before = backend.probe();
    QVERIFY(before);
    const auto report = engine.run(request);
    QCOMPARE(report.finalStage, deployment::DeploymentStage::BuildDiff);
    QCOMPARE(report.error.code(), core::ErrorCode::Conflict);
    QVERIFY(report.backupPath.isEmpty());
    QVERIFY(!backend.rollbackArmed());
    const auto after = backend.probe();
    QVERIFY(after);
    QCOMPARE(after->runningConfig, before->runningConfig);
}

void TestDeployment::verificationFailureRollsBack()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const core::Uuid nodeId = localNodeId(*workspace);
    deployment::MockNftablesBackend backend(core::Paths::artifactsDir()
                                           + QStringLiteral("/deployments/")
                                           + core::uuidToString(nodeId));
    deployment::DeploymentEngine engine(*workspace, backend);
    backend.failNextVerify(QStringLiteral("simulated health check failure"));
    const auto report = engine.run(makeRequest(nodeId, workspace->policyId(), false));
    QCOMPARE(report.outcome, domain::DeploymentOutcome::RolledBack);
    QCOMPARE(report.finalStage, deployment::DeploymentStage::RolledBack);
    QVERIFY(!backend.rollbackArmed());
}

void TestDeployment::applyRefusesWithoutArmedRollback()
{
    ww::test::TempWorkspace fixture(true);
    const core::Uuid nodeId = localNodeId(*fixture.workspace());
    deployment::MockNftablesBackend backend(core::Paths::artifactsDir()
                                           + QStringLiteral("/deployments/")
                                           + core::uuidToString(nodeId));
    compiler::CompiledRuleset ruleset;
    ruleset.content = QStringLiteral("table inet ww_wulfwall {\n}\n");
    QVERIFY(!backend.apply(ruleset).has_value());
}

void TestDeployment::productionRequiresConfirmation()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    core::Uuid productionNode;
    for (const domain::Node &node : workspace->nodeList()) {
        if (node.environment == domain::NodeEnvironment::Production) {
            productionNode = node.id;
            break;
        }
    }
    QVERIFY(!productionNode.isNull());

    deployment::MockNftablesBackend backend(core::Paths::artifactsDir()
                                           + QStringLiteral("/deployments/")
                                           + core::uuidToString(productionNode));
    deployment::DeploymentEngine engine(*workspace, backend);
    const auto refused = engine.run(makeRequest(productionNode, workspace->policyId(), false));
    QVERIFY(!refused.succeeded());
    QCOMPARE(refused.error.code(), core::ErrorCode::PermissionDenied);
}

void TestDeployment::deploymentIsRecorded()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const core::Uuid nodeId = localNodeId(*workspace);
    deployment::MockNftablesBackend backend(core::Paths::artifactsDir()
                                           + QStringLiteral("/deployments/")
                                           + core::uuidToString(nodeId));
    deployment::DeploymentEngine engine(*workspace, backend);
    const auto report = engine.run(makeRequest(nodeId, workspace->policyId(), false));
    QVERIFY(report.succeeded());

    db::DeploymentRepository repository(workspace->database());
    const auto records = repository.recent(nodeId, 10);
    QVERIFY(records.has_value());
    QVERIFY(!records->isEmpty());
    QCOMPARE(records->first().outcome, domain::DeploymentOutcome::Succeeded);
    QVERIFY(records->first().rollbackArmed == false);
    QVERIFY(!records->first().artifactPath.isEmpty());
}

void TestDeployment::stagesAreReportedInOrder()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const core::Uuid nodeId = localNodeId(*workspace);
    deployment::MockNftablesBackend backend(core::Paths::artifactsDir()
                                           + QStringLiteral("/deployments/")
                                           + core::uuidToString(nodeId));
    deployment::DeploymentEngine engine(*workspace, backend);
    QStringList stages;
    const auto report = engine.run(makeRequest(nodeId, workspace->policyId(), false),
                                  [&stages](deployment::DeploymentStage stage, const QString &,
                                            bool ok) {
                                      Q_UNUSED(ok);
                                      stages.append(deployment::stageName(stage));
                                  });
    QVERIFY(report.succeeded());
    QVERIFY(stages.first() == QStringLiteral("acquire-lock"));
    QVERIFY(stages.contains(QStringLiteral("arm-rollback")));
    QVERIFY(stages.contains(QStringLiteral("apply")));
    QVERIFY(stages.contains(QStringLiteral("verify")));
    QVERIFY(stages.contains(QStringLiteral("disarm-rollback")));
    QCOMPARE(stages.last(), QStringLiteral("done"));
    // Arm must come before apply, and disarm after verify.
    QVERIFY(stages.indexOf(QStringLiteral("arm-rollback")) < stages.indexOf(QStringLiteral("apply")));
    QVERIFY(stages.indexOf(QStringLiteral("verify"))
            < stages.indexOf(QStringLiteral("disarm-rollback")));
}

QTEST_MAIN(TestDeployment)
#include "tst_deployment.moc"
