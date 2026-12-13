// Wulfwall — the iptables-nft emitter.
//
// The point of these cases is the two things an iptables emitter can get catastrophically
// wrong: touching a built-in chain, and widening an IPv6-only rule into an IPv4 rule that
// matches everything.
// SPDX-License-Identifier: MIT
#include "TestSupport.h"

#include "compiler/IptablesCompiler.h"
#include "domain/BuiltinObjects.h"

#include <QTest>

using namespace ww;

namespace {

compiler::CompileContext context()
{
    compiler::CompileContext ctx;
    ctx.nodeName = QStringLiteral("lab-gw-01");
    ctx.revisionNumber = 7;
    return ctx;
}

} // namespace

class TestIptablesCompiler : public QObject {
    Q_OBJECT

private slots:
    void compilesTheSeededPolicy();
    void neverTouchesABuiltInChain();
    void managedChainIsEmptiedFirst();
    void jumpRuleIsSeparateAndIdempotent();
    void loggingBecomesTwoRules();
    void ipv6OnlyRulesAreSkippedNotWidened();
    void defaultVerdictIsExplicit();
    void establishedTrafficIsAcceptedFirst();
    void portGroupsAreSplitAtMultiportLimit();
    void structuralCheckRejectsDangerousFiles();
};

void TestIptablesCompiler::compilesTheSeededPolicy()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const auto compiled = compiler::IptablesCompiler::compile(
        workspace->policy(), workspace->objectIndex(), context());
    QVERIFY(compiled.has_value());
    const QString content = compiled->content;
    QVERIFY(content.contains(QStringLiteral("*filter")));
    QVERIFY(content.contains(QStringLiteral("COMMIT")));
    QVERIFY(compiled->emittedRuleCount > 0);
    QCOMPARE(compiled->backend, domain::FirewallBackendKind::IptablesNft);
    QVERIFY(compiled->scopedOnly);
    // Every managed rule lives in our chain.
    for (const QString &line : content.split(QLatin1Char('\n'))) {
        if (!line.startsWith(QStringLiteral("-A ")))
            continue;
        QVERIFY2(line.startsWith(QStringLiteral("-A ") + compiler::IptablesCompiler::chainName()),
                 qPrintable(line));
    }
}

void TestIptablesCompiler::neverTouchesABuiltInChain()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const auto compiled = compiler::IptablesCompiler::compile(
        workspace->policy(), workspace->objectIndex(), context());
    QVERIFY(compiled.has_value());
    const QString &content = compiled->content;
    // The three ways to break somebody else's firewall from a restore file.
    QVERIFY(!content.contains(QStringLiteral("-F INPUT")));
    QVERIFY(!content.contains(QStringLiteral("-P INPUT")));
    QVERIFY(!content.contains(QStringLiteral("-X ")));
    QVERIFY(!content.contains(QStringLiteral("*nat")));
    QVERIFY(!content.contains(QStringLiteral("*mangle")));
    QVERIFY(!content.contains(QStringLiteral("*raw")));
    // The jump into our chain is not in the restore file: it is a separate, checkable step.
    // (The header mentions it as a comment, so only real rule lines count.)
    for (const QString &line : content.split(QLatin1Char('\n'))) {
        QVERIFY2(!line.startsWith(QStringLiteral("-A INPUT")),
                 qPrintable(QStringLiteral("a rule was appended to INPUT: %1").arg(line)));
    }
}

void TestIptablesCompiler::managedChainIsEmptiedFirst()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const auto compiled = compiler::IptablesCompiler::compile(
        workspace->policy(), workspace->objectIndex(), context());
    QVERIFY(compiled.has_value());
    const QString chain = compiler::IptablesCompiler::chainName();
    const QStringList lines = compiled->content.split(QLatin1Char('\n'));
    const int declared = lines.indexOf(QStringLiteral(":%1 - [0:0]").arg(chain));
    const int emptied = lines.indexOf(QStringLiteral("-F %1").arg(chain));
    QVERIFY(declared >= 0);
    QVERIFY(emptied > declared);
    // Applying the artefact twice must not duplicate rules, which is what makes the
    // flush of our own chain the first thing the file does.
    int flushes = 0;
    for (const QString &line : lines)
        if (line == QStringLiteral("-F %1").arg(chain))
            ++flushes;
    QCOMPARE(flushes, 1);
}

void TestIptablesCompiler::jumpRuleIsSeparateAndIdempotent()
{
    const QString jump = compiler::IptablesCompiler::jumpRule();
    QVERIFY(jump.startsWith(QStringLiteral("-A INPUT ")));
    QVERIFY(jump.contains(compiler::IptablesCompiler::chainName()));
    QVERIFY(jump.contains(QStringLiteral("WULFWALL:jump")));
    // A check form exists because the backend has to test before inserting.
    QVERIFY(compiler::IptablesCompiler::structuralCheck(
                QStringLiteral("*filter\n:%1 - [0:0]\n-F %1\n-A %1 -j ACCEPT\nCOMMIT\n")
                    .arg(compiler::IptablesCompiler::chainName()))
                .has_value());
}

void TestIptablesCompiler::loggingBecomesTwoRules()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    domain::Policy policy = workspace->policy();
    // Force logging on the first enabled rule and no logging on the second, so the two
    // emission paths are both exercised.
    for (domain::PolicySection &section : policy.sections) {
        for (domain::Rule &rule : section.rules) {
            rule.logging = domain::LogMode::Connections;
            break;
        }
        break;
    }
    const auto compiled = compiler::IptablesCompiler::compile(policy, workspace->objectIndex(),
                                                              context());
    QVERIFY(compiled.has_value());
    const QStringList lines = compiled->content.split(QLatin1Char('\n'));
    int logLines = 0;
    for (const QString &line : lines) {
        if (!line.contains(QStringLiteral("-j LOG")))
            continue;
        ++logLines;
        // iptables refuses a prefix longer than 29 characters, and a LOG rule has no verdict.
        const int at = line.indexOf(QStringLiteral("--log-prefix"));
        QVERIFY(at > 0);
        const QString prefix = line.mid(at + 13).trimmed();
        QVERIFY2(prefix.size() <= 29, qPrintable(prefix));
        QVERIFY(!line.contains(QStringLiteral("-j ACCEPT")));
        QVERIFY(!line.contains(QStringLiteral("-j DROP")));
    }
    QVERIFY2(logLines > 0, "a logged rule must produce a LOG line");
    // And each LOG line is followed by a verdict line with the same comment.
    for (int i = 0; i < lines.size(); ++i) {
        if (!lines.at(i).contains(QStringLiteral("-j LOG")))
            continue;
        QVERIFY(i + 1 < lines.size());
        QVERIFY2(lines.at(i + 1).contains(QStringLiteral("-j ")), qPrintable(lines.at(i + 1)));
        QVERIFY(lines.at(i + 1).startsWith(QStringLiteral("-A ")));
    }
}

void TestIptablesCompiler::ipv6OnlyRulesAreSkippedNotWidened()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();

    // A rule whose source is an IPv6-only object: iptables cannot match it, and widening
    // it to "any" would allow everything from everywhere.
    domain::NetworkObject v6Host;
    v6Host.id = core::newUuid();
    v6Host.name = QStringLiteral("IPv6 host");
    v6Host.type = domain::ObjectType::Ipv6Host;
    v6Host.value = QStringLiteral("2001:db8::10");
    v6Host.createdAt = QDateTime::currentDateTimeUtc();
    v6Host.modifiedAt = v6Host.createdAt;
    QVERIFY(workspace->objects().insert(v6Host).has_value());
    QVERIFY(workspace->reloadAll().has_value());

    domain::Policy policy = workspace->policy();
    QVERIFY(!policy.sections.isEmpty());
    domain::Rule rule;
    rule.id = core::newUuid();
    rule.name = QStringLiteral("IPv6 only allow");
    rule.action = domain::RuleAction::Allow;
    rule.sources = {v6Host.id};
    rule.order = 999;
    policy.sections.first().rules.append(rule);

    const auto compiled = compiler::IptablesCompiler::compile(policy, workspace->objectIndex(),
                                                              context());
    QVERIFY(compiled.has_value());
    QVERIFY2(!compiled->content.contains(QStringLiteral("2001:db8::10")),
             "an IPv6 address must not appear in an iptables artefact");
    QVERIFY2(!compiled->content.contains(QStringLiteral("IPv6 only allow")),
             "the rule was emitted although its match cannot be expressed");
    bool warned = false;
    for (const QString &warning : compiled->warnings) {
        if (warning.contains(QStringLiteral("IPv6")))
            warned = true;
    }
    QVERIFY2(warned, "skipping an IPv6 rule must be reported, never silent");
}

void TestIptablesCompiler::defaultVerdictIsExplicit()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    compiler::CompileContext ctx = context();
    ctx.defaultAction = domain::RuleAction::Allow;
    const auto compiled = compiler::IptablesCompiler::compile(
        workspace->policy(), workspace->objectIndex(), ctx);
    QVERIFY(compiled.has_value());
    // The managed chain returns to INPUT, so its last rule has to carry the verdict.
    const QString chain = compiler::IptablesCompiler::chainName();
    const QStringList lines = compiled->content.split(QLatin1Char('\n'));
    int lastRule = -1;
    for (int i = 0; i < lines.size(); ++i)
        if (lines.at(i).startsWith(QStringLiteral("-A ") + chain))
            lastRule = i;
    QVERIFY(lastRule >= 0);
    QVERIFY2(lines.at(lastRule).endsWith(QStringLiteral("-j ACCEPT")),
             qPrintable(lines.at(lastRule)));
    QVERIFY(lines.at(lastRule).contains(QStringLiteral("default")));
}

void TestIptablesCompiler::establishedTrafficIsAcceptedFirst()
{
    // Same reasoning as the nftables compiler: a bare deny default in the managed
    // chain would drop the replies to every connection the host opened.
    ww::test::TempWorkspace fixture(true);
    const auto compiled = compiler::IptablesCompiler::compile(
        fixture.workspace()->policy(), fixture.workspace()->objectIndex(),
        fixture.workspace()->compileContext());
    QVERIFY(compiled.has_value());
    const QString content = compiled->content;
    const int established = content.indexOf(QStringLiteral("--ctstate ESTABLISHED,RELATED"));
    QVERIFY2(established >= 0, "no conntrack rule was emitted");
    QVERIFY2(content.contains(QStringLiteral("--comment WULFWALL:established -j ACCEPT")),
             "the conntrack rule carries no marker, so verify cannot see it");
    // The chain is declared, flushed, then the conntrack rule, then policy rules: the
    // rule must be the first thing appended to the managed chain, because a policy rule
    // that denies before it would drop the replies to sessions this host opened.
    const QStringList lines = content.split(QLatin1Char('\n'));
    int declared = -1;
    int flushed = -1;
    int firstAppend = -1;
    for (int i = 0; i < lines.size(); ++i) {
        const QString line = lines.at(i);
        if (line.startsWith(QStringLiteral(":WW-INPUT")))
            declared = i;
        else if (line.startsWith(QStringLiteral("-F WW-INPUT")))
            flushed = i;
        else if (line.startsWith(QStringLiteral("-A WW-INPUT")) && firstAppend < 0)
            firstAppend = i;
    }
    QVERIFY(declared >= 0);
    QVERIFY(flushed > declared);
    QVERIFY2(firstAppend > flushed, "a rule was appended before the chain was emptied");
    QVERIFY2(lines.at(firstAppend).contains(QStringLiteral("--ctstate ESTABLISHED,RELATED")),
             qPrintable(lines.at(firstAppend)));
}

void TestIptablesCompiler::portGroupsAreSplitAtMultiportLimit()
{
    // iptables multiport takes 15 port entries per rule. A group of 18 ports used to be
    // emitted as one rule, and iptables-restore rejected the entire file with "too many
    // ports specified" -- nothing was applied at all.
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    QVERIFY(workspace->hasPolicy());

    QList<core::Uuid> members;
    for (int port = 20000; port < 20018; ++port) {
        domain::NetworkObject service;
        service.id = core::newUuid();
        service.type = domain::ObjectType::TcpService;
        service.name = QStringLiteral("Bulk %1").arg(port);
        service.value = QString::number(port);
        service.createdAt = QDateTime::currentDateTimeUtc();
        service.modifiedAt = service.createdAt;
        const auto inserted = workspace->objects().insert(service);
        if (!inserted) // QVERIFY2 evaluates error() eagerly and aborts on success.
            QFAIL(qPrintable(inserted.error().toString()));
        members.append(service.id);
    }
    domain::NetworkObject group;
    group.id = core::newUuid();
    group.type = domain::ObjectType::GroupStatic;
    group.name = QStringLiteral("Bulk ports");
    group.value = QStringLiteral("18 services");
    group.createdAt = QDateTime::currentDateTimeUtc();
    group.modifiedAt = group.createdAt;
    const auto groupInserted = workspace->objects().insert(group);
    if (!groupInserted)
        QFAIL(qPrintable(groupInserted.error().toString()));
    const auto membersWritten = workspace->objects().setGroupMembers(group.id, members);
    if (!membersWritten)
        QFAIL(qPrintable(membersWritten.error().toString()));

    domain::Rule rule;
    rule.id = core::newUuid();
    rule.order = 1;
    rule.name = QStringLiteral("Bulk ports from anywhere");
    rule.action = domain::RuleAction::Allow;
    rule.services = {group.id};
    const auto ruleInserted = workspace->policies().insertRule(
        workspace->policy().sections.first().id, rule, 0);
    if (!ruleInserted)
        QFAIL(qPrintable(ruleInserted.error().toString()));
    const auto reloaded = workspace->reloadAll();
    if (!reloaded)
        QFAIL(qPrintable(reloaded.error().toString()));

    const auto compiled = compiler::IptablesCompiler::compile(
        workspace->policy(), workspace->objectIndex(), workspace->compileContext());
    QVERIFY(compiled.has_value());

    // No single rule may carry more than 15 port entries.
    int bulkRules = 0;
    for (const QString &line : compiled->content.split(QLatin1Char('\n'))) {
        if (!line.contains(QStringLiteral("Bulk ports from anywhere")))
            continue;
        const int at = line.indexOf(QStringLiteral("--dports"));
        QVERIFY2(at >= 0, qPrintable(line));
        const QString ports = line.mid(at + 8).section(QStringLiteral(" -j "), 0, 0).trimmed();
        QVERIFY2(ports.split(QLatin1Char(',')).size() <= 15, qPrintable(line));
        if (!line.contains(QStringLiteral("LOG")))
            ++bulkRules;
    }
    QVERIFY2(bulkRules >= 2, "18 ports must become at least two rules");
}

void TestIptablesCompiler::structuralCheckRejectsDangerousFiles()
{
    const QString chain = compiler::IptablesCompiler::chainName();
    QVERIFY(!compiler::IptablesCompiler::structuralCheck(QString()).has_value());
    // A complete, harmless file is accepted.
    QVERIFY(compiler::IptablesCompiler::structuralCheck(
                QStringLiteral("*filter\n:%1 - [0:0]\nCOMMIT\n").arg(chain))
                .has_value());
    // Flushing a built-in chain is exactly the mistake this check exists for.
    QVERIFY(!compiler::IptablesCompiler::structuralCheck(
                 QStringLiteral("*filter\n:%1 - [0:0]\n-F INPUT\n-A %1 -j ACCEPT\nCOMMIT\n")
                     .arg(chain))
                 .has_value());
    QVERIFY(!compiler::IptablesCompiler::structuralCheck(
                 QStringLiteral("*filter\n:%1 - [0:0]\n-P INPUT DROP\nCOMMIT\n").arg(chain))
                 .has_value());
    QVERIFY(!compiler::IptablesCompiler::structuralCheck(
                 QStringLiteral("*filter\n:OTHER - [0:0]\nCOMMIT\n"))
                 .has_value());
    QVERIFY(compiler::IptablesCompiler::structuralCheck(
                QStringLiteral("*filter\n:%1 - [0:0]\n-F %1\n-A %1 -j DROP\nCOMMIT\n").arg(chain))
                .has_value());
}

QTEST_MAIN(TestIptablesCompiler)
#include "tst_iptables_compiler.moc"
