// Wulfwall — nftables compilation, family handling and diffing.
// SPDX-License-Identifier: MIT
#include "TestSupport.h"

#include "compiler/ConfigDiff.h"
#include "compiler/NftablesCompiler.h"
#include "domain/ObjectIndex.h"

#include <QTest>

using namespace ww;

class TestCompiler : public QObject {
    Q_OBJECT

private slots:
    void compilesSeededPolicy();
    void neverFlushesTheGlobalRuleset();
    void scopesItsOwnTable();
    void emitsOnlyManagedRules();
    void ipv4OnlyRuleIsNotEmittedForIpv6();
    void disabledRuleIsOmitted();
    void logsWithTraceablePrefix();
    void diffDetectsChanges();
    void diffIsEmptyForIdenticalText();
};

void TestCompiler::compilesSeededPolicy()
{
    ww::test::TempWorkspace fixture(true);
    QVERIFY(fixture.isValid());
    const auto compiled = compiler::NftablesCompiler::compile(
        fixture.workspace()->policy(), fixture.workspace()->objectIndex(),
        fixture.workspace()->compileContext());
    QVERIFY(compiled.has_value());
    QVERIFY(!compiled->content.isEmpty());
    QVERIFY(compiled->emittedRuleCount >= 4);
    QCOMPARE(compiled->backend, domain::FirewallBackendKind::Nftables);
}

void TestCompiler::neverFlushesTheGlobalRuleset()
{
    ww::test::TempWorkspace fixture(true);
    const auto compiled = compiler::NftablesCompiler::compile(
        fixture.workspace()->policy(), fixture.workspace()->objectIndex(),
        fixture.workspace()->compileContext());
    QVERIFY(compiled.has_value());
    QVERIFY(!compiled->content.contains(QStringLiteral("flush ruleset")));
    QVERIFY(compiled->scopedOnly);
}

void TestCompiler::scopesItsOwnTable()
{
    ww::test::TempWorkspace fixture(true);
    const auto compiled = compiler::NftablesCompiler::compile(
        fixture.workspace()->policy(), fixture.workspace()->objectIndex(),
        fixture.workspace()->compileContext());
    QVERIFY(compiled.has_value());
    QVERIFY(compiled->content.contains(QStringLiteral("table inet ww_wulfwall")));
    QVERIFY(compiled->content.contains(QStringLiteral("chain input_v4")));
}

void TestCompiler::emitsOnlyManagedRules()
{
    ww::test::TempWorkspace fixture(true);
    const auto compiled = compiler::NftablesCompiler::compile(
        fixture.workspace()->policy(), fixture.workspace()->objectIndex(),
        fixture.workspace()->compileContext());
    QVERIFY(compiled.has_value());
    // Every emitted rule id must exist in the policy.
    for (const core::Uuid &id : compiled->emittedRuleIds)
        QVERIFY(fixture.workspace()->policy().findRule(id) != nullptr);
}

void TestCompiler::ipv4OnlyRuleIsNotEmittedForIpv6()
{
    ww::test::TempWorkspace fixture(true);
    const auto compiled = compiler::NftablesCompiler::compile(
        fixture.workspace()->policy(), fixture.workspace()->objectIndex(),
        fixture.workspace()->compileContext());
    QVERIFY(compiled.has_value());

    const QString content = compiled->content;
    const int v6Start = content.indexOf(QStringLiteral("chain input_v6"));
    QVERIFY(v6Start > 0);
    const QString ipv6Section = content.mid(v6Start);
    // "Public web traffic to the proxy" has an IPv4-only destination: emitting it
    // in the IPv6 chain would drop the destination match and allow everything.
    QVERIFY(!ipv6Section.contains(QStringLiteral("Public web traffic to the proxy")));
    // The any-to-any deny must still be present for IPv6.
    QVERIFY(ipv6Section.contains(QStringLiteral("Drop SSH from anywhere else")));
}

void TestCompiler::disabledRuleIsOmitted()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const domain::Rule *rule = &workspace->policy().sections.first().rules.first();
    QVERIFY(rule != nullptr);
    const QString ruleName = rule->name;
    db::Transaction transaction(workspace->database());
    QVERIFY(workspace->policies().setRuleEnabled(rule->id, false).has_value());
    QVERIFY(transaction.commit().has_value());
    QVERIFY(workspace->reloadPolicy().has_value());

    const auto compiled = compiler::NftablesCompiler::compile(
        workspace->policy(), workspace->objectIndex(), workspace->compileContext());
    QVERIFY(compiled.has_value());
    QVERIFY(!compiled->content.contains(ruleName));
}

void TestCompiler::logsWithTraceablePrefix()
{
    ww::test::TempWorkspace fixture(true);
    const auto compiled = compiler::NftablesCompiler::compile(
        fixture.workspace()->policy(), fixture.workspace()->objectIndex(),
        fixture.workspace()->compileContext());
    QVERIFY(compiled.has_value());
    QVERIFY(compiled->content.contains(QStringLiteral("log prefix \"WULFWALL:wulfwall:")));
}

void TestCompiler::diffDetectsChanges()
{
    const compiler::DiffResult diff = compiler::ConfigDiff::unified(
        QStringLiteral("a\nb\nc\n"), QStringLiteral("a\nB\nc\n"));
    QVERIFY(!diff.identical());
    QCOMPARE(diff.addedLines, 1);
    QCOMPARE(diff.removedLines, 1);
    QVERIFY(diff.text.contains(QStringLiteral("-b")));
    QVERIFY(diff.text.contains(QStringLiteral("+B")));
}

void TestCompiler::diffIsEmptyForIdenticalText()
{
    const compiler::DiffResult diff =
        compiler::ConfigDiff::unified(QStringLiteral("same\n"), QStringLiteral("same\n"));
    QVERIFY(diff.identical());
    QVERIFY(diff.text.isEmpty());
}

QTEST_MAIN(TestCompiler)
#include "tst_compiler.moc"
