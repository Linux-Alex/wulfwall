// Wulfwall — database, migrations, policy persistence and revision history.
// SPDX-License-Identifier: MIT
#include "TestSupport.h"

#include "database/DeploymentRepository.h"
#include "database/ObjectRepository.h"
#include "database/PolicyRepository.h"
#include "database/RowMapping.h"
#include "domain/BuiltinObjects.h"

#include <QSqlQuery>
#include <QTest>
#include <algorithm>

using namespace ww;

class TestPolicyDatabase : public QObject {
    Q_OBJECT

private slots:
    void initTestCase();
    void migrationsAreIdempotent();
    void schemaVersionIsRecorded();
    void foreignKeysAreEnforced();
    void seededEnvironmentIsComplete();
    void expandedDemoIncludesScopedHistoryAndDiscovery();
    void rulesSurviveRoundTrip();
    void ruleOrderIsDense();
    void deleteClosesGap();
    void objectReferencesAreUuids();
    void deleteReferencedObjectIsRejected();
    void revisionCaptureRoundTrip();
    void auditTrailRecordsChanges();
    void usagesFindRulesAndGroups();
    void databaseBackupIsReadable();
    void integrityCheckPasses();

private:
    std::unique_ptr<ww::test::TempWorkspace> m_fixture;
};

void TestPolicyDatabase::initTestCase()
{
    m_fixture = std::make_unique<ww::test::TempWorkspace>(true);
    QVERIFY2(m_fixture->isValid(), qPrintable(m_fixture->error().toString()));
}

void TestPolicyDatabase::expandedDemoIncludesScopedHistoryAndDiscovery()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    application::Workspace::Options options;
    options.databasePath = directory.filePath(QStringLiteral("expanded.wwdb"));
    options.expandedDemo = true;
    auto opened = application::Workspace::open(options);
    QVERIFY2(opened, qPrintable(opened ? QString() : opened.error().toString()));
    auto &workspace = **opened;
    const auto &policy = workspace.policy();
    QCOMPARE(policy.ruleCount(), 20);
    QVERIFY(!workspace.validation().blocksDeployment());
    QVERIFY(workspace.compileDeploymentArtifact().has_value());
    const auto accessHistory = workspace.policies().listRevisions(policy.id);
    QVERIFY(accessHistory);
    QCOMPARE(accessHistory->size(), 7);
    const auto latest = workspace.policies().loadRevision(accessHistory->first().id);
    const auto oldest = workspace.policies().loadRevision(accessHistory->last().id);
    QVERIFY(latest && oldest);
    const auto latestPolicy = latest->policy();
    const auto oldestPolicy = oldest->policy();
    QVERIFY(latestPolicy && oldestPolicy);
    QVERIFY(latestPolicy->ruleCount() > oldestPolicy->ruleCount());

    const auto nodes = workspace.nodeList().size();
    const auto &summaries = workspace.policySummaries();
    const auto natSummary = std::find_if(summaries.cbegin(), summaries.cend(), [](const auto &summary) {
        return summary.kind == domain::PolicyKind::Nat;
    });
    QVERIFY(natSummary != summaries.cend());
    const auto nat = workspace.policies().load(natSummary->id);
    QVERIFY(nat);
    QCOMPARE(nat->ruleCount(), 10);
    const auto natHistory = workspace.policies().listRevisions(nat->id);
    QVERIFY(natHistory);
    QCOMPARE(natHistory->size(), 4);

    db::DeploymentRepository deployments(workspace.database());
    const auto records = deployments.recent(policy.nodeId);
    QVERIFY(records);
    QCOMPARE(records->size(), 7);
    for (const auto &record : *records) {
        QVERIFY(record.dryRun);
        QVERIFY(!record.diff.isEmpty());
    }
    QVERIFY(!deployments.lastSuccessful(policy.nodeId));
    const auto containers = workspace.discovery().containers(policy.nodeId);
    QVERIFY(containers);
    QCOMPARE(containers->size(), 9);
    const auto discovery = workspace.discovery().recentRuns(policy.nodeId, 1);
    QVERIFY(discovery && discovery->size() == 1);
    const auto payload = workspace.discovery().loadRunPayload(discovery->first().id);
    QVERIFY(payload);
    const auto snapshot = domain::DiscoverySnapshot::fromJson(*payload);
    QCOMPARE(snapshot.proxies.size(), 9);
    QCOMPARE(snapshot.routes.size(), 3);
    QCOMPARE(snapshot.vpnInterfaces.size(), 1);
    QVERIFY(snapshot.vpnInterfaces.first().insideContainer);

    opened->reset();
    options.expandedDemo = false;
    const auto reopened = application::Workspace::open(options);
    QVERIFY(reopened);
    QCOMPARE((*reopened)->nodeList().size(), nodes);
    QCOMPARE((*reopened)->policy().ruleCount(), 20);
}

void TestPolicyDatabase::migrationsAreIdempotent()
{
    auto &database = m_fixture->workspace()->database();
    const int version = database.schemaVersion();
    QVERIFY(version >= 1);
    // Re-running migrations must be a no-op, not an error.
    QVERIFY(database.migrate().has_value());
    QCOMPARE(database.schemaVersion(), version);
    QVERIFY(!database.migrationsPending());
}

void TestPolicyDatabase::schemaVersionIsRecorded()
{
    QSqlQuery query(m_fixture->workspace()->database().handle());
    QVERIFY(query.exec(QStringLiteral("SELECT value FROM schema_meta WHERE key = 'version'")));
    QVERIFY(query.next());
    QCOMPARE(query.value(0).toInt(), m_fixture->workspace()->database().schemaVersion());
}

void TestPolicyDatabase::foreignKeysAreEnforced()
{
    auto &database = m_fixture->workspace()->database();
    // Inserting a rule that points at a non-existent section must fail.
    QSqlQuery query(database.handle());
    query.prepare(QStringLiteral(
        "INSERT INTO rules (id, section_id, position, created_at, modified_at)"
        " VALUES ('00000000-0000-4000-8000-000000000001', 'missing-section', 1, 'now', 'now')"));
    QVERIFY(!query.exec());
}

void TestPolicyDatabase::seededEnvironmentIsComplete()
{
    auto *workspace = m_fixture->workspace();
    QVERIFY(workspace->objectList().size() >= 15);
    QVERIFY(workspace->nodeList().size() >= 2);
    // Two access policies plus the NAT policy assigned to the production node.
    QCOMPARE(workspace->policySummaries().size(), 3);
    int accessPolicies = 0;
    int natPolicies = 0;
    for (const db::PolicySummary &summary : workspace->policySummaries()) {
        if (summary.kind == domain::PolicyKind::Access)
            ++accessPolicies;
        if (summary.kind == domain::PolicyKind::Nat)
            ++natPolicies;
    }
    QCOMPARE(accessPolicies, 2);
    QCOMPARE(natPolicies, 1);
    QVERIFY(workspace->hasPolicy());
    QVERIFY(workspace->policy().ruleCount() >= 5);
    QVERIFY(workspace->findObject(domain::anyObjectId()) != nullptr);
}

void TestPolicyDatabase::rulesSurviveRoundTrip()
{
    auto *workspace = m_fixture->workspace();
    const domain::Policy original = workspace->policy();
    const auto reloaded = workspace->policies().load(original.id);
    QVERIFY(reloaded.has_value());
    QCOMPARE(reloaded->name, original.name);
    QCOMPARE(reloaded->ruleCount(), original.ruleCount());
    QCOMPARE(reloaded->sections.size(), original.sections.size());

    const domain::Rule *rule = &reloaded->sections.first().rules.first();
    QVERIFY(rule != nullptr);
    QVERIFY(!rule->sources.isEmpty());
    QVERIFY(!rule->services.isEmpty());
    QCOMPARE(rule->logging, original.sections.first().rules.first().logging);
}

void TestPolicyDatabase::ruleOrderIsDense()
{
    auto *workspace = m_fixture->workspace();
    auto &policies = workspace->policies();
    for (const domain::PolicySection &section : workspace->policy().sections) {
        int expected = 1;
        for (const domain::Rule &rule : section.rules) {
            QCOMPARE(rule.order, expected);
            ++expected;
        }
    }
    Q_UNUSED(policies);
}

void TestPolicyDatabase::deleteClosesGap()
{
    auto *workspace = m_fixture->workspace();
    auto &policies = workspace->policies();
    const domain::Policy policy = workspace->policy();
    const domain::PolicySection section = policy.sections.first();
    QVERIFY(section.rules.size() >= 2);

    const core::Uuid removed = section.rules.first().id;
    db::Transaction transaction(workspace->database());
    QVERIFY(transaction.startedSuccessfully());
    QVERIFY(policies.deleteRule(removed).has_value());
    QVERIFY(transaction.commit().has_value());

    const auto reloaded = policies.load(policy.id);
    QVERIFY(reloaded.has_value());
    const domain::PolicySection &after = reloaded->sections.first();
    QVERIFY(after.findRule(removed) == nullptr);
    int expected = 1;
    for (const domain::Rule &rule : after.rules) {
        QCOMPARE(rule.order, expected);
        ++expected;
    }
    // Restore for the remaining tests.
    db::Transaction restore(workspace->database());
    QVERIFY(policies.insertRule(section.id, section.rules.first(), 1).has_value());
    QVERIFY(restore.commit().has_value());
    QVERIFY(workspace->reloadAll().has_value());
}

void TestPolicyDatabase::objectReferencesAreUuids()
{
    auto *workspace = m_fixture->workspace();
    const domain::Rule *rule = &workspace->policy().sections.first().rules.first();
    QVERIFY(rule != nullptr);
    for (const core::Uuid &ref : rule->sources) {
        QVERIFY(!ref.isNull());
        // A reference is resolvable to an object, never inline address text.
        QVERIFY(workspace->findObject(ref) != nullptr);
    }
}

void TestPolicyDatabase::deleteReferencedObjectIsRejected()
{
    auto *workspace = m_fixture->workspace();
    db::ObjectRepository objects(workspace->database());
    const domain::NetworkObject *used = nullptr;
    for (const domain::NetworkObject &object : workspace->objectList()) {
        if (object.name == QStringLiteral("SSH"))
            used = &object;
    }
    QVERIFY(used != nullptr);
    db::Transaction transaction(workspace->database());
    QVERIFY(transaction.startedSuccessfully());
    const auto status = objects.remove(used->id);
    transaction.rollback();
    QVERIFY(!status.has_value());
}

void TestPolicyDatabase::revisionCaptureRoundTrip()
{
    auto *workspace = m_fixture->workspace();
    auto &policies = workspace->policies();
    const domain::Policy policy = workspace->policy();
    domain::Revision revision = domain::Revision::capture(policy, 1, QStringLiteral("initial"),
                                                          QStringLiteral("test"));
    db::Transaction transaction(workspace->database());
    QVERIFY(transaction.startedSuccessfully());
    QVERIFY(policies.insertRevision(revision).has_value());
    QVERIFY(transaction.commit().has_value());

    const auto summaries = policies.listRevisions(policy.id);
    QVERIFY(summaries.has_value());
    QVERIFY(!summaries->isEmpty());
    const auto loaded = policies.loadRevision(summaries->first().id);
    QVERIFY(loaded.has_value());
    const auto restored = loaded->policy();
    QVERIFY(restored.has_value());
    QCOMPARE(restored->ruleCount(), policy.ruleCount());
    QCOMPARE(restored->name, policy.name);
}

void TestPolicyDatabase::auditTrailRecordsChanges()
{
    auto *workspace = m_fixture->workspace();
    db::AuditQuery query;
    const auto before = workspace->audit().query(query);
    QVERIFY(before.has_value());

    workspace->recordAudit(QStringLiteral("object"), QStringLiteral("object.create"),
                           QStringLiteral("Test object"),
                           QString::fromLatin1(domain::audit::OutcomeOk));
    const auto after = workspace->audit().query(query);
    QVERIFY(after.has_value());
    QCOMPARE(after->size(), before->size() + 1);
    QCOMPARE(after->first().action, QStringLiteral("object.create"));
    QCOMPARE(after->first().actor, QStringLiteral("test"));
}

void TestPolicyDatabase::usagesFindRulesAndGroups()
{
    auto *workspace = m_fixture->workspace();
    db::ObjectRepository objects(workspace->database());
    const domain::NetworkObject *office = nullptr;
    for (const domain::NetworkObject &object : workspace->objectList()) {
        if (object.name == QStringLiteral("Office LAN"))
            office = &object;
    }
    QVERIFY(office != nullptr);
    const auto usages = objects.usages(office->id);
    QVERIFY(usages.has_value());
    QVERIFY(!usages->isEmpty());
    bool foundGroup = false;
    bool foundRule = false;
    for (const db::ObjectUsage &usage : *usages) {
        if (usage.kind == db::ObjectUsage::Kind::Group)
            foundGroup = true;
        else
            foundRule = true;
    }
    QVERIFY(foundRule);
    QVERIFY(foundGroup);
}

void TestPolicyDatabase::databaseBackupIsReadable()
{
    auto *workspace = m_fixture->workspace();
    const QString target = QDir(QFileInfo(m_fixture->path()).absolutePath())
                               .filePath(QStringLiteral("backup.wwdb"));
    QVERIFY(workspace->database().backupTo(target).has_value());
    QVERIFY(QFileInfo::exists(target));

    auto reopened = db::Database::open(db::Database::Options{target, /*readOnly=*/true, false, 5000, false});
    QVERIFY(reopened.has_value());
    QCOMPARE((*reopened)->schemaVersion(), workspace->database().schemaVersion());
}

void TestPolicyDatabase::integrityCheckPasses()
{
    QVERIFY(m_fixture->workspace()->database().integrityCheck().has_value());
}

QTEST_MAIN(TestPolicyDatabase)
#include "tst_policy_database.moc"
