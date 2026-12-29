// Wulfwall — nftables compilation, family handling and diffing.
// SPDX-License-Identifier: MIT
#include "TestSupport.h"

#include "compiler/ConfigDiff.h"
#include "compiler/IptablesCompiler.h"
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
    void geographicObjectsBuildNamedDualStackSets();
    void serviceAlternativesKeepTheirProtocols();
    void emptyServiceGroupProducesNoRule();
    void disabledRuleIsOmitted();
    void logsWithTraceablePrefix();
    void rulesCarryKernelVisibleMarkers();
    void chainsAreFamilyDisjoint();
    void managementPathIsKeptOpenFirst();
    void establishedTrafficIsAcceptedFirst();
    void defaultActionIsHonoured();
    void noAcceptWithoutAMatch();
    void defaultDenyLogIsThrottled();
    void connectionLoggingDoesNotRestrictVerdict();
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

void TestCompiler::geographicObjectsBuildNamedDualStackSets()
{
    test::TempWorkspace fixture(true);
    QVERIFY(fixture.isValid());
    auto *workspace = fixture.workspace();
    domain::NetworkObject country;
    country.id = core::newUuid();
    country.name = QStringLiteral("Slovenia (SI)");
    country.type = domain::ObjectType::GeoCountry;
    country.value = QStringLiteral("SI\n192.0.2.0/24\n2001:db8::/32");
    QVERIFY(country.validate());
    auto continent = country;
    continent.type = domain::ObjectType::GeoContinent;
    continent.value = QStringLiteral("EU");
    for (int host = 0; host < 256; ++host)
        continent.value += QStringLiteral("\n198.51.100.%1/32").arg(host);
    QVERIFY(continent.validate());
    QCOMPARE(continent.ownAddresses().size(), 256);
    auto invalidCountry = country;
    invalidCountry.value.append(QStringLiteral("\n0.0.0.0/0"));
    QVERIFY(!invalidCountry.validate());
    QVERIFY(!invalidCountry.ownAddresses().isEmpty());
    auto objects = workspace->objectIndex().all();
    objects.append(country);
    auto policy = workspace->policy();
    auto &rule = policy.sections.first().rules.first();
    rule.sources = {country.id};
    rule.destinations.clear();
    const domain::ObjectIndex index(objects);
    const auto compiled = compiler::NftablesCompiler::compile(policy, index, workspace->compileContext());
    QVERIFY(compiled);
    QVERIFY(compiled->content.contains(QStringLiteral("type ipv4_addr; flags interval; auto-merge; elements = { 192.0.2.0/24 }")));
    QVERIFY(compiled->content.contains(QStringLiteral("type ipv6_addr; flags interval; auto-merge; elements = { 2001:db8::/32 }")));
    QVERIFY(compiled->content.contains(QStringLiteral("ip saddr @geo_")));
    QVERIFY(compiled->content.contains(QStringLiteral("ip6 saddr @geo_")));
    QVERIFY(!compiler::IptablesCompiler::compile(policy, index, workspace->compileContext()));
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

void TestCompiler::serviceAlternativesKeepTheirProtocols()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    domain::Policy policy = workspace->policy();
    domain::Rule &rule = policy.sections.first().rules.first();
    rule.sources.clear();
    rule.destinations.clear();
    rule.zones.clear();
    rule.logging = domain::LogMode::None;

    QList<domain::NetworkObject> objects = workspace->objectIndex().all();
    const auto add = [&objects](domain::ObjectType type, const QString &value) {
        domain::NetworkObject object;
        object.id = core::newUuid();
        object.type = type;
        object.value = value;
        objects.append(object);
        return object.id;
    };
    rule.services = {add(domain::ObjectType::TcpService, QStringLiteral("443")),
                     add(domain::ObjectType::UdpService, QStringLiteral("53")),
                     add(domain::ObjectType::IcmpService, QStringLiteral("3/1")),
                     add(domain::ObjectType::Protocol, QStringLiteral("47"))};
    const domain::ObjectIndex index(objects);
    const auto compiled = compiler::NftablesCompiler::compile(policy, index, workspace->compileContext());
    QVERIFY(compiled.has_value());

    const QString marker = QStringLiteral(" comment \"WULFWALL:wulfwall:1\"");
    QStringList alternatives;
    for (const QString &line : compiled->content.split(QLatin1Char('\n'))) {
        if (line.endsWith(marker))
            alternatives.append(line.section(QStringLiteral(" counter "), 0, 0).trimmed());
    }
    const QStringList expected{QStringLiteral("tcp dport { 443 }"), QStringLiteral("udp dport { 53 }"),
                               QStringLiteral("icmp type 3 icmp code 1"), QStringLiteral("meta l4proto { 47 }"),
                               QStringLiteral("tcp dport { 443 }"), QStringLiteral("udp dport { 53 }"),
                               QStringLiteral("icmpv6 type 3 icmpv6 code 1"), QStringLiteral("meta l4proto { 47 }")};
    QCOMPARE(alternatives, expected);
}

void TestCompiler::emptyServiceGroupProducesNoRule()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    domain::Policy policy = workspace->policy();
    domain::Rule &rule = policy.sections.first().rules.first();
    domain::NetworkObject empty;
    empty.id = core::newUuid();
    empty.type = domain::ObjectType::GroupStatic;
    rule.services = {empty.id};
    auto objects = workspace->objectIndex().all();
    objects.append(empty);

    const auto compiled = compiler::NftablesCompiler::compile(
        policy, domain::ObjectIndex(objects), workspace->compileContext());
    QVERIFY(compiled.has_value());
    QVERIFY(!compiled->emittedRuleIds.contains(rule.id));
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

void TestCompiler::rulesCarryKernelVisibleMarkers()
{
    // A file comment does not survive into the kernel; a rule comment does. The marker is
    // what lets verify() prove that the rules which were reviewed are the rules running.
    ww::test::TempWorkspace fixture(true);
    const auto compiled = compiler::NftablesCompiler::compile(
        fixture.workspace()->policy(), fixture.workspace()->objectIndex(),
        fixture.workspace()->compileContext());
    QVERIFY(compiled.has_value());
    QVERIFY2(compiled->content.contains(QStringLiteral("comment \"WULFWALL:wulfwall:")),
             "no rule carries a kernel-visible marker");
    // nftables requires the comment to be the last thing on the line, after the verdict.
    for (const QString &line : compiled->content.split(QLatin1Char('\n'))) {
        const int commentAt = line.indexOf(QStringLiteral("comment \"WULFWALL:"));
        if (commentAt < 0)
            continue;
        QVERIFY2(line.trimmed().endsWith(QLatin1Char('"')),
                 qPrintable(QStringLiteral("a marker is not last on its line: %1").arg(line)));
    }
}

void TestCompiler::chainsAreFamilyDisjoint()
{
    // Both chains hook the same point in one "inet" table, so without a family guard an
    // unqualified rule in the IPv6 chain also matches IPv4 traffic -- which dropped a live
    // SSH session on a test VM.
    ww::test::TempWorkspace fixture(true);
    const auto compiled = compiler::NftablesCompiler::compile(
        fixture.workspace()->policy(), fixture.workspace()->objectIndex(),
        fixture.workspace()->compileContext());
    QVERIFY(compiled.has_value());
    const QStringList lines = compiled->content.split(QLatin1Char('\n'));
    const int v4 = lines.indexOf(QStringLiteral("    chain input_v4 {"));
    const int v6 = lines.indexOf(QStringLiteral("    chain input_v6 {"));
    QVERIFY(v4 >= 0);
    QVERIFY(v6 > v4);
    QVERIFY2(lines.mid(v4, 8).join(QLatin1Char('\n')).contains(
                 QStringLiteral("meta nfproto ipv6 return")),
             "the IPv4 chain does not return for IPv6 traffic");
    QVERIFY2(lines.mid(v6, 8).join(QLatin1Char('\n')).contains(
                 QStringLiteral("meta nfproto ipv4 return")),
             "the IPv6 chain does not return for IPv4 traffic");
}

void TestCompiler::managementPathIsKeptOpenFirst()
{
    ww::test::TempWorkspace fixture(true);
    auto context = fixture.workspace()->compileContext();
    context.managementSources = {QStringLiteral("192.0.2.44")};
    context.managementPort = 22;
    const auto compiled = compiler::NftablesCompiler::compile(
        fixture.workspace()->policy(), fixture.workspace()->objectIndex(), context);
    QVERIFY(compiled.has_value());
    const QStringList lines = compiled->content.split(QLatin1Char('\n'));
    const int v4 = lines.indexOf(QStringLiteral("    chain input_v4 {"));
    QVERIFY(v4 >= 0);
    // The management rule is the first real rule of the chain: nothing a policy says can
    // come before it and cut the manager off.
    int firstRule = -1;
    for (int i = v4; i < lines.size() && i < v4 + 12; ++i) {
        const QString trimmed = lines.at(i).trimmed();
        if (trimmed.isEmpty() || trimmed.startsWith(QLatin1Char('#')) || trimmed.endsWith(QLatin1Char('{')))
            continue;
        if (trimmed.startsWith(QStringLiteral("type ")) || trimmed.startsWith(QStringLiteral("meta ")))
            continue;
        if (trimmed.startsWith(QStringLiteral("ct state established,related")))
            continue;
        if (trimmed.startsWith(QStringLiteral("iifname \"lo\"")))
            continue;
        firstRule = i;
        break;
    }
    QVERIFY(firstRule > v4);
    QVERIFY2(lines.at(firstRule).contains(QStringLiteral("192.0.2.44")),
             qPrintable(lines.at(firstRule)));
    QVERIFY(lines.at(firstRule).contains(QStringLiteral("tcp dport")));
    QVERIFY(lines.at(firstRule).contains(QStringLiteral("accept")));

    // Without a management path nothing changes.
    const auto plain = compiler::NftablesCompiler::compile(
        fixture.workspace()->policy(), fixture.workspace()->objectIndex(),
        fixture.workspace()->compileContext());
    QVERIFY(plain.has_value());
    QVERIFY(!plain->content.contains(QStringLiteral("192.0.2.44")));
}

void TestCompiler::establishedTrafficIsAcceptedFirst()
{
    // A deny default drops the replies to every connection this host opened, so the
    // conntrack rule has to be the first thing the input chain does -- above even the
    // management rule, which is only another rule.
    ww::test::TempWorkspace fixture(true);
    auto context = fixture.workspace()->compileContext();
    context.managementSources = {QStringLiteral("192.0.2.44")};
    context.managementPort = 22;
    const auto compiled = compiler::NftablesCompiler::compile(
        fixture.workspace()->policy(), fixture.workspace()->objectIndex(), context);
    QVERIFY(compiled.has_value());
    const QString content = compiled->content;
    const int established = content.indexOf(QStringLiteral("ct state established,related counter accept"));
    const int management = content.indexOf(QStringLiteral("192.0.2.44"));
    QVERIFY2(established >= 0, "no conntrack rule was emitted");
    QVERIFY2(management > established, "the management rule comes before the conntrack rule");
    QVERIFY2(content.contains(QStringLiteral("comment \"WULFWALL:wulfwall:established\"")),
             "the conntrack rule carries no marker, so verify cannot see it");
    // Both chains on a dual-stack host, or IPv6 replies keep being dropped.
    QCOMPARE(content.count(QStringLiteral("ct state established,related")), 2);

    // Loopback is the other half of "do not break a working host": every 127.0.0.1:port
    // service on the box talks to itself through the input hook.
    const int loopback = content.indexOf(QStringLiteral("iifname \"lo\" counter accept"));
    QVERIFY2(loopback >= 0, "traffic over loopback is not accepted by construction");
    QVERIFY2(loopback < management, "the loopback rule comes after the management rule");
    QVERIFY(content.contains(QStringLiteral("comment \"WULFWALL:wulfwall:loopback\"")));
    QCOMPARE(content.count(QStringLiteral("iifname \"lo\" counter accept")), 2);
}

void TestCompiler::defaultActionIsHonoured()
{
    // Deny is the default and the safe choice when the policy is complete. Allow exists
    // for a host that already has its own policy: the implicit verdict covers every
    // interface, not only the one the policy describes.
    ww::test::TempWorkspace fixture(true);
    auto context = fixture.workspace()->compileContext();
    QCOMPARE(context.defaultAction, domain::RuleAction::Deny);
    const auto deny = compiler::NftablesCompiler::compile(
        fixture.workspace()->policy(), fixture.workspace()->objectIndex(), context);
    QVERIFY(deny.has_value());
    QVERIFY(deny->content.contains(QStringLiteral("counter drop comment \"WULFWALL:wulfwall:default\"")));

    context.defaultAction = domain::RuleAction::Allow;
    const auto allow = compiler::NftablesCompiler::compile(
        fixture.workspace()->policy(), fixture.workspace()->objectIndex(), context);
    QVERIFY(allow.has_value());
    QVERIFY(allow->content.contains(QStringLiteral("counter accept comment \"WULFWALL:wulfwall:default\"")));
    QVERIFY(!allow->content.contains(QStringLiteral("accept accept")));
}

void TestCompiler::noAcceptWithoutAMatch()
{
    // A port match was emitted only into the IPv4 chain once, which left every
    // port-scoped rule in the IPv6 chain as `iifname "eth0" counter accept` -- an
    // unconditional accept for the whole family. On a dual-stack host that is a wide
    // open door, so the invariant is checked directly: an accept must say what it accepts.
    ww::test::TempWorkspace fixture(true);
    const auto compiled = compiler::NftablesCompiler::compile(
        fixture.workspace()->policy(), fixture.workspace()->objectIndex(),
        fixture.workspace()->compileContext());
    QVERIFY(compiled.has_value());
    const QStringList lines = compiled->content.split(QLatin1Char('\n'));
    int checked = 0;
    for (const QString &line : lines) {
        const QString trimmed = line.trimmed();
        if (!trimmed.endsWith(QStringLiteral("accept")) && !trimmed.contains(QStringLiteral("accept")))
            continue;
        if (trimmed.startsWith(QLatin1Char('#')) || trimmed.startsWith(QStringLiteral("type ")))
            continue;
        if (trimmed.contains(QStringLiteral(":established"))
            || trimmed.contains(QStringLiteral(":loopback"))
            || trimmed.contains(QStringLiteral("management access"))) {
            continue;
        }
        ++checked;
        const bool hasMatch =
            trimmed.contains(QStringLiteral("dport"))
            || trimmed.contains(QStringLiteral("saddr"))
            || trimmed.contains(QStringLiteral("daddr"))
            || trimmed.contains(QStringLiteral("icmp"))
            || trimmed.contains(QStringLiteral("l4proto"))
            || trimmed.contains(QStringLiteral("ip protocol"));
        QVERIFY2(hasMatch, qPrintable(QStringLiteral("an accept with no match: %1").arg(trimmed)));
    }
    QVERIFY2(checked > 0, "no accept rule was inspected");
}

void TestCompiler::defaultDenyLogIsThrottled()
{
    // An unthrottled log on a default deny fills the journal within minutes on a
    // host that faces the internet.
    ww::test::TempWorkspace fixture(true);
    const auto compiled = compiler::NftablesCompiler::compile(
        fixture.workspace()->policy(), fixture.workspace()->objectIndex(),
        fixture.workspace()->compileContext());
    QVERIFY(compiled.has_value());
    int defaultLogs = 0;
    int defaultVerdicts = 0;
    for (const QString &line : compiled->content.split(QLatin1Char('\n'))) {
        if (line.contains(QStringLiteral("log prefix \"WULFWALL:wulfwall:default \""))) {
            QCOMPARE(line.trimmed(),
                     QStringLiteral("limit rate 5/second burst 10 packets "
                                    "log prefix \"WULFWALL:wulfwall:default \""));
            ++defaultLogs;
        }
        if (line.contains(QStringLiteral("comment \"WULFWALL:wulfwall:default\""))) {
            QCOMPARE(line.trimmed(), QStringLiteral("counter drop comment \"WULFWALL:wulfwall:default\""));
            ++defaultVerdicts;
        }
    }
    QCOMPARE(defaultLogs, 2);
    QCOMPARE(defaultVerdicts, 2);
}

void TestCompiler::connectionLoggingDoesNotRestrictVerdict()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    domain::Policy policy = workspace->policy();
    auto &rule = policy.sections.first().rules.first();
    rule.logging = domain::LogMode::Connections;
    const auto compiled = compiler::NftablesCompiler::compile(
        policy, workspace->objectIndex(), workspace->compileContext());
    QVERIFY(compiled.has_value());

    const QStringList lines = compiled->content.split(QLatin1Char('\n'));
    const QString logging = QStringLiteral(" ct state new log prefix \"WULFWALL:wulfwall:1 new \"");
    const QString marker = QStringLiteral(" comment \"WULFWALL:wulfwall:1\"");
    int verdicts = 0;
    for (qsizetype i = 1; i < lines.size(); ++i) {
        if (!lines.at(i).endsWith(marker))
            continue;
        const QString verdict = lines.at(i);
        const qsizetype counter = verdict.indexOf(QStringLiteral(" counter "));
        QVERIFY(counter > 0);
        QCOMPARE(lines.at(i - 1), verdict.left(counter) + logging);
        ++verdicts;
    }
    QVERIFY(verdicts > 0);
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
