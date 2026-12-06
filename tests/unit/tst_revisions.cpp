// Wulfwall — revision lifecycle: capture, compare, restore, deploy.
// SPDX-License-Identifier: MIT
#include "TestSupport.h"

#include "application/Commands.h"
#include "compiler/NftablesCompiler.h"
#include "database/DeploymentRepository.h"
#include "deployment/DeploymentEngine.h"
#include "deployment/MockNftablesBackend.h"

#include <QTest>

using namespace ww;

class TestRevisions : public QObject {
    Q_OBJECT

private slots:
    void captureAdvancesNumberAndStoresSnapshot();
    void capturedRevisionSurvivesPolicyEdits();
    void compareDetectsChanges();
    void restoreReplacesDraft();
    void deployedRevisionIsMarkedAndRecordedOnNode();
    void deploymentRejectsUnknownRevision();

private:
    [[nodiscard]] static core::Uuid localNode(application::Workspace &workspace);
};

core::Uuid TestRevisions::localNode(application::Workspace &workspace)
{
    for (const domain::Node &node : workspace.nodeList()) {
        if (node.isLocal)
            return node.id;
    }
    return {};
}

void TestRevisions::captureAdvancesNumberAndStoresSnapshot()
{
    test::TempWorkspace fixture(true);
    QVERIFY(fixture.isValid());
    auto *workspace = fixture.workspace();

    const int before = workspace->policy().revisionNumber;
    const auto first = workspace->captureRevision(QStringLiteral("baseline"));
    QVERIFY(first.has_value());
    QCOMPARE(first->number, before + 1);
    QCOMPARE(workspace->policy().revisionNumber, before + 1);
    QVERIFY(!first->content.isEmpty());
    // A clean policy is captured as validated, not as a bare draft.
    QCOMPARE(first->state, domain::RevisionState::Validated);

    const auto second = workspace->captureRevision(QStringLiteral("again"));
    QVERIFY(second.has_value());
    QCOMPARE(second->number, first->number + 1);
}

void TestRevisions::capturedRevisionSurvivesPolicyEdits()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const auto captured = workspace->captureRevision(QStringLiteral("before edit"));
    QVERIFY(captured.has_value());
    const int rulesAtCapture = workspace->policy().ruleCount();

    // Delete a rule from the draft.
    const domain::Rule victim = workspace->policy().sections.first().rules.first();
    db::Transaction transaction(workspace->database());
    QVERIFY(transaction.startedSuccessfully());
    QVERIFY(workspace->policies().deleteRule(victim.id).has_value());
    QVERIFY(transaction.commit().has_value());
    QVERIFY(workspace->reloadPolicy().has_value());
    QCOMPARE(workspace->policy().ruleCount(), rulesAtCapture - 1);

    // The revision still holds the original document, byte for byte.
    const auto loaded = workspace->policies().loadRevision(captured->id);
    QVERIFY(loaded.has_value());
    const auto restored = loaded->policy();
    QVERIFY(restored.has_value());
    QCOMPARE(restored->ruleCount(), rulesAtCapture);
    QVERIFY(restored->findRule(victim.id) != nullptr);
}

void TestRevisions::compareDetectsChanges()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const auto first = workspace->captureRevision(QStringLiteral("one"));
    QVERIFY(first.has_value());

    // Change an action so the compiled output differs.
    const domain::Rule rule = workspace->policy().sections.first().rules.first();
    domain::Rule changed = rule;
    changed.action = domain::RuleAction::Reject;
    application::UpdateRuleCommand command(*workspace, rule, changed);
    QVERIFY(command.redo().has_value());

    const auto second = workspace->captureRevision(QStringLiteral("two"));
    QVERIFY(second.has_value());

    const auto diff = workspace->compareRevisions(first->id, second->id);
    QVERIFY(diff.has_value());
    QVERIFY2(!diff->identical(), "the compiled configuration should differ after an edit");
    QVERIFY(diff->text.contains(QStringLiteral("+")));

    // Comparing a revision with itself is empty.
    const auto same = workspace->compareRevisions(first->id, first->id);
    QVERIFY(same.has_value());
    QVERIFY(same->identical());
}

void TestRevisions::restoreReplacesDraft()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const auto captured = workspace->captureRevision(QStringLiteral("keep me"));
    QVERIFY(captured.has_value());
    const int ruleCount = workspace->policy().ruleCount();
    const domain::Rule kept = workspace->policy().sections.first().rules.first();

    {
        db::Transaction transaction(workspace->database());
        QVERIFY(transaction.startedSuccessfully());
        QVERIFY(workspace->policies().deleteRule(kept.id).has_value());
        QVERIFY(transaction.commit().has_value());
    }
    QVERIFY(workspace->reloadPolicy().has_value());
    QCOMPARE(workspace->policy().ruleCount(), ruleCount - 1);

    QVERIFY(workspace->restoreRevision(captured->id).has_value());
    QCOMPARE(workspace->policy().ruleCount(), ruleCount);
    QVERIFY(workspace->policy().findRule(kept.id) != nullptr);
    // Rule order is restored, not just the rule set.
    QCOMPARE(workspace->policy().sections.first().rules.first().id, kept.id);
}

void TestRevisions::deployedRevisionIsMarkedAndRecordedOnNode()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const core::Uuid nodeId = localNode(*workspace);
    QVERIFY(!nodeId.isNull());

    const auto captured = workspace->captureRevision(QStringLiteral("deploy me"));
    QVERIFY(captured.has_value());

    deployment::MockNftablesBackend backend(core::Paths::artifactsDir()
                                           + QStringLiteral("/deployments/")
                                           + core::uuidToString(nodeId));
    deployment::DeploymentEngine engine(*workspace, backend);
    deployment::DeploymentRequest request;
    request.nodeId = nodeId;
    request.policyId = workspace->policyId();
    request.revisionId = captured->id;

    const auto report = engine.run(request);
    QVERIFY2(report.succeeded(), qPrintable(report.error.toString()));
    QCOMPARE(report.revisionNumber, captured->number);

    // The revision is marked deployed and the node records it.
    const auto revision = workspace->policies().loadRevision(captured->id);
    QVERIFY(revision.has_value());
    QCOMPARE(revision->state, domain::RevisionState::Deployed);

    const auto nodes = workspace->nodes().loadAll();
    QVERIFY(nodes.has_value());
    bool recorded = false;
    for (const domain::Node &node : *nodes) {
        if (node.id == nodeId) {
            QCOMPARE(node.deployedRevisionNumber, captured->number);
            recorded = true;
        }
    }
    QVERIFY(recorded);
}

void TestRevisions::deploymentRejectsUnknownRevision()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const core::Uuid nodeId = localNode(*workspace);
    deployment::MockNftablesBackend backend(core::Paths::artifactsDir()
                                           + QStringLiteral("/deployments/")
                                           + core::uuidToString(nodeId));
    deployment::DeploymentEngine engine(*workspace, backend);
    deployment::DeploymentRequest request;
    request.nodeId = nodeId;
    request.policyId = workspace->policyId();
    request.revisionId = core::newUuid(); // does not exist

    const auto report = engine.run(request);
    QVERIFY(!report.succeeded());
    QCOMPARE(report.error.code(), core::ErrorCode::NotFound);
}

QTEST_MAIN(TestRevisions)
#include "tst_revisions.moc"