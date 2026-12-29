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
    void approvalRequiresValidatedRevision();
    void rejectedRevisionCannotBeApproved();
    void productionRequiresApprovedRevision();
    void approvedRevisionDeploysToProduction();
    void approvalIsAudited();
    void changedGeographicRangesRequireNewRevision();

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

void TestRevisions::changedGeographicRangesRequireNewRevision()
{
    test::TempWorkspace fixture(true);
    QVERIFY(fixture.isValid());
    auto *workspace = fixture.workspace();
    domain::NetworkObject country;
    country.id = core::newUuid();
    country.name = QStringLiteral("Slovenia (SI)");
    country.type = domain::ObjectType::GeoCountry;
    country.value = QStringLiteral("SI\n192.0.2.0/24");
    QVERIFY(workspace->mutate(QStringLiteral("test.geo.add"), country.name,
        [&] { return workspace->objects().insert(country); }, application::WorkspaceChange::Objects));
    const auto original = workspace->policy().sections.first().rules.first();
    auto changed = original;
    changed.sources.append(country.id);
    application::UpdateRuleCommand edit(*workspace, original, changed);
    QVERIFY(edit.redo());
    const auto revision = workspace->captureRevision(QStringLiteral("initial geographic snapshot"));
    QVERIFY(revision);
    QVERIFY(workspace->approveRevision(revision->id, QString()));
    QVERIFY(workspace->compileRevisionArtifact(revision->id, domain::FirewallBackendKind::Nftables));

    country.value = QStringLiteral("SI\n198.51.100.0/24");
    QVERIFY(workspace->mutate(QStringLiteral("test.geo.refresh"), country.name,
        [&] { return workspace->objects().update(country); }, application::WorkspaceChange::Objects));
    const auto stale = workspace->compileRevisionArtifact(revision->id, domain::FirewallBackendKind::Nftables);
    QVERIFY(!stale);
    QCOMPARE(stale.error().code(), core::ErrorCode::Conflict);
    QVERIFY(!workspace->approveRevision(revision->id, QString()));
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

void TestRevisions::approvalRequiresValidatedRevision()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const auto revision = workspace->captureRevision(QStringLiteral("candidate"));
    QVERIFY(revision.has_value());
    QCOMPARE(revision->state, domain::RevisionState::Validated);

    QVERIFY(workspace->approveRevision(revision->id).has_value());
    const auto approved = workspace->policies().loadRevision(revision->id);
    QVERIFY(approved.has_value());
    QCOMPARE(approved->state, domain::RevisionState::Approved);

    // Approving a revision that was captured with blocking findings is refused.
    domain::Rule denyAll;
    denyAll.id = core::newUuid();
    denyAll.name = QStringLiteral("Blanket deny first");
    denyAll.action = domain::RuleAction::Deny;
    denyAll.sources = {domain::anyObjectId()};
    denyAll.destinations = {domain::anyObjectId()};
    denyAll.services = {domain::anyObjectId()};
    {
        db::Transaction transaction(workspace->database());
        QVERIFY(transaction.startedSuccessfully());
        QVERIFY(workspace->policies()
                    .insertRule(workspace->policy().sections.first().id, denyAll, 1)
                    .has_value());
        QVERIFY(transaction.commit().has_value());
    }
    QVERIFY(workspace->reloadPolicy().has_value());
    const auto broken = workspace->captureRevision(QStringLiteral("has findings"));
    QVERIFY(broken.has_value());
    QCOMPARE(broken->state, domain::RevisionState::Draft);
    const auto refused = workspace->approveRevision(broken->id);
    QVERIFY2(!refused.has_value(), "a revision with blocking findings must not be approvable");
    QCOMPARE(refused.error().code(), core::ErrorCode::ValidationFailure);
}

void TestRevisions::rejectedRevisionCannotBeApproved()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const auto revision = workspace->captureRevision(QStringLiteral("candidate"));
    QVERIFY(revision.has_value());
    QVERIFY(workspace->rejectRevision(revision->id, QStringLiteral("wrong direction")).has_value());
    const auto rejected = workspace->policies().loadRevision(revision->id);
    QVERIFY(rejected.has_value());
    QCOMPARE(rejected->state, domain::RevisionState::Rejected);

    const auto refused = workspace->approveRevision(revision->id);
    QVERIFY(!refused.has_value());
    QCOMPARE(refused.error().code(), core::ErrorCode::Conflict);
}

void TestRevisions::productionRequiresApprovedRevision()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    core::Uuid productionNode;
    for (const domain::Node &node : workspace->nodeList()) {
        if (node.environment == domain::NodeEnvironment::Production)
            productionNode = node.id;
    }
    QVERIFY(!productionNode.isNull());

    const auto revision = workspace->captureRevision(QStringLiteral("candidate"));
    QVERIFY(revision.has_value());
    QCOMPARE(revision->state, domain::RevisionState::Validated);

    deployment::MockNftablesBackend backend(core::Paths::artifactsDir()
                                           + QStringLiteral("/deployments/")
                                           + core::uuidToString(productionNode));
    deployment::DeploymentEngine engine(*workspace, backend);
    deployment::DeploymentRequest request;
    request.nodeId = productionNode;
    request.policyId = workspace->policyId();
    request.revisionId = revision->id;
    request.requireApproval = true;
    request.confirmationPhrase = QStringLiteral("edge-gw-01");
    request.skipConfirmation = true;

    const auto report = engine.run(request);
    QVERIFY2(!report.succeeded(), "an unapproved revision must not deploy to production");
    QCOMPARE(report.error.code(), core::ErrorCode::PermissionDenied);
    QVERIFY2(report.error.toString().contains(QStringLiteral("approve")),
             "the refusal must tell the operator what to do next");
}

void TestRevisions::approvedRevisionDeploysToProduction()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    core::Uuid productionNode;
    for (const domain::Node &node : workspace->nodeList()) {
        if (node.environment == domain::NodeEnvironment::Production)
            productionNode = node.id;
    }
    QVERIFY(!productionNode.isNull());

    const auto revision = workspace->captureRevision(QStringLiteral("candidate"));
    QVERIFY(revision.has_value());
    QVERIFY(workspace->approveRevision(revision->id, QStringLiteral("reviewed")).has_value());

    deployment::MockNftablesBackend backend(core::Paths::artifactsDir()
                                           + QStringLiteral("/deployments/")
                                           + core::uuidToString(productionNode));
    deployment::DeploymentEngine engine(*workspace, backend);
    deployment::DeploymentRequest request;
    request.nodeId = productionNode;
    request.policyId = workspace->policyId();
    request.revisionId = revision->id;
    request.requireApproval = true;
    request.skipConfirmation = true;

    const auto report = engine.run(request);
    QVERIFY2(report.succeeded(), qPrintable(report.error.toString()));
    const auto deployed = workspace->policies().loadRevision(revision->id);
    QVERIFY(deployed.has_value());
    QCOMPARE(deployed->state, domain::RevisionState::Deployed);
}

void TestRevisions::approvalIsAudited()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const auto revision = workspace->captureRevision(QStringLiteral("candidate"));
    QVERIFY(revision.has_value());
    QVERIFY(workspace->approveRevision(revision->id, QStringLiteral("peer reviewed")).has_value());
    QVERIFY(workspace->rejectRevision(revision->id, QStringLiteral("later revoked")).has_value());

    db::AuditQuery filter;
    filter.limit = 50;
    const auto events = workspace->audit().query(filter);
    QVERIFY(events.has_value());
    bool approved = false;
    bool rejected = false;
    for (const domain::AuditEvent &event : *events) {
        if (event.action == QStringLiteral("revision.approve")) {
            approved = true;
            QVERIFY(event.detail.contains(QStringLiteral("by test")));
        }
        if (event.action == QStringLiteral("revision.reject")) {
            rejected = true;
            QCOMPARE(event.outcome, QStringLiteral("denied"));
        }
    }
    QVERIFY2(approved, "approval must be recorded in the audit trail");
    QVERIFY2(rejected, "rejection must be recorded in the audit trail");
}

QTEST_MAIN(TestRevisions)
#include "tst_revisions.moc"
