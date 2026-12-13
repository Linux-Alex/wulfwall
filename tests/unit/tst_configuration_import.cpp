// Wulfwall — configuration import: the format export writes must load back.
// SPDX-License-Identifier: MIT
#include "TestSupport.h"

#include "application/ConfigurationImport.h"
#include "application/Workspace.h"
#include "domain/Policy.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTest>

using namespace ww;

namespace {

/// Exactly the document "wulfwall export" writes, built from a live workspace.
QByteArray exportDocument(application::Workspace &workspace)
{
    QJsonArray objects;
    for (const domain::NetworkObject &object : workspace.objectList())
        objects.append(object.toJson());
    QJsonArray policies;
    for (const db::PolicySummary &summary : workspace.policySummaries()) {
        const auto policy = workspace.policies().load(summary.id);
        if (policy)
            policies.append(policy->toJson());
    }
    const QJsonObject root{
        {QStringLiteral("format"), QStringLiteral("wulfwall-configuration")},
        {QStringLiteral("version"), 1},
        {QStringLiteral("objects"), objects},
        {QStringLiteral("policies"), policies},
    };
    return QJsonDocument(root).toJson(QJsonDocument::Indented);
}

} // namespace

class TestConfigurationImport : public QObject {
    Q_OBJECT

private slots:
    void roundTripRestoresObjectsAndPolicies();
    void refusesDuplicateObjectNames();
    void refusesForeignFormat();
    void refusesUnsupportedVersion();
    void dryRunWritesNothing();
};

void TestConfigurationImport::roundTripRestoresObjectsAndPolicies()
{
    // What export writes must be what import reads: a backup nobody can restore is not a
    // backup.
    ww::test::TempWorkspace source(true);
    const QByteArray document = exportDocument(*source.workspace());
    const int objectCount = static_cast<int>(source.workspace()->objectList().size());
    const int policyCount = static_cast<int>(source.workspace()->policySummaries().size());
    QVERIFY(objectCount > 0);

    ww::test::TempWorkspace destination(false);
    application::ConfigurationImport importer(*destination.workspace());
    const auto summary = importer.run(document, /*dryRun=*/false);
    if (!summary)
        QFAIL(qPrintable(summary.error().toString()));

    QCOMPARE(summary->objects, objectCount);
    QCOMPARE(summary->policies, policyCount);
    QCOMPARE(static_cast<int>(destination.workspace()->objectList().size()), objectCount);
    QCOMPARE(static_cast<int>(destination.workspace()->policySummaries().size()), policyCount);

    // The imported policy keeps its rules and its ordering.
    QVERIFY(!destination.workspace()->policySummaries().isEmpty());
    const db::PolicySummary first = destination.workspace()->policySummaries().first();
    const auto policy = destination.workspace()->policies().load(first.id);
    QVERIFY(policy.has_value());
    QVERIFY(policy->ruleCount() > 0);
    // Order is per section and dense after the round trip, which is what the editor and
    // the compiler both assume.
    for (const domain::PolicySection &section : policy->sections) {
        int position = 0;
        for (const domain::Rule &rule : section.rules)
            QCOMPARE(rule.order, ++position);
    }
}

void TestConfigurationImport::refusesDuplicateObjectNames()
{
    // A silent merge is how two different objects end up sharing one set of rules.
    ww::test::TempWorkspace source(true);
    const QByteArray document = exportDocument(*source.workspace());
    ww::test::TempWorkspace destination(false);
    application::ConfigurationImport importer(*destination.workspace());
    const auto first = importer.run(document, false);
    if (!first)
        QFAIL(qPrintable(first.error().toString()));
    const auto second = importer.run(document, false);
    QVERIFY(!second.has_value());
    QCOMPARE(second.error().code(), core::ErrorCode::InvalidArgument);
    QVERIFY2(second.error().message().contains(QStringLiteral("already exists")),
             qPrintable(second.error().message()));
}

void TestConfigurationImport::refusesForeignFormat()
{
    ww::test::TempWorkspace destination(false);
    application::ConfigurationImport importer(*destination.workspace());
    const QByteArray document = R"({"format": "someone-elses-backup", "version": 1})";
    const auto summary = importer.run(document, false);
    QVERIFY(!summary.has_value());
    QCOMPARE(summary.error().code(), core::ErrorCode::InvalidArgument);
}

void TestConfigurationImport::refusesUnsupportedVersion()
{
    ww::test::TempWorkspace destination(false);
    application::ConfigurationImport importer(*destination.workspace());
    const QByteArray document = R"({"format": "wulfwall-configuration", "version": 99})";
    const auto summary = importer.run(document, false);
    QVERIFY(!summary.has_value());
    QCOMPARE(summary.error().code(), core::ErrorCode::Unsupported);
}

void TestConfigurationImport::dryRunWritesNothing()
{
    ww::test::TempWorkspace source(true);
    const QByteArray document = exportDocument(*source.workspace());
    ww::test::TempWorkspace destination(false);
    application::ConfigurationImport importer(*destination.workspace());
    const auto summary = importer.run(document, /*dryRun=*/true);
    if (!summary)
        QFAIL(qPrintable(summary.error().toString()));
    QVERIFY(summary->objects > 0);
    QCOMPARE(static_cast<int>(destination.workspace()->objectList().size()), 0);
    QVERIFY(destination.workspace()->policySummaries().isEmpty());
}

QTEST_MAIN(TestConfigurationImport)
#include "tst_configuration_import.moc"
