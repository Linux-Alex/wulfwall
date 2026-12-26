// Wulfwall — NAT compilation and validation.
// SPDX-License-Identifier: MIT
#include "TestSupport.h"

#include "compiler/CompiledArtifact.h"
#include "compiler/NatCompiler.h"
#include "validation/PolicyValidator.h"

#include <QTest>

using namespace ww;

namespace {

/// Create a NAT policy with the given rules on the seeded production node.
domain::Policy makeNatPolicy(application::Workspace &workspace, const QList<domain::Rule> &rules)
{
    core::Uuid nodeId;
    for (const domain::Node &node : workspace.nodeList()) {
        if (node.environment == domain::NodeEnvironment::Production)
            nodeId = node.id;
    }
    domain::Policy policy;
    policy.id = core::newUuid();
    policy.name = QStringLiteral("Test NAT %1").arg(core::uuidToString(policy.id).left(6));
    policy.kind = domain::PolicyKind::Nat;
    policy.nodeId = nodeId;
    policy.createdBy = QStringLiteral("test");
    policy.createdAt = QDateTime::currentDateTimeUtc();
    policy.modifiedAt = policy.createdAt;
    domain::PolicySection section;
    section.id = core::newUuid();
    section.name = QStringLiteral("Translation");
    section.order = 1;
    int order = 1;
    for (domain::Rule rule : rules) {
        rule.order = order++;
        section.rules.append(rule);
    }
    policy.sections = {section};
    return policy;
}

core::Uuid objectByName(application::Workspace &workspace, const QString &name)
{
    for (const domain::NetworkObject &object : workspace.objectList()) {
        if (object.name == name)
            return object.id;
    }
    return {};
}

domain::Rule makeRule(const QString &name, domain::NatKind kind,
                      const QList<core::Uuid> &sources, const QList<core::Uuid> &destinations,
                      const QList<core::Uuid> &services, const QList<core::Uuid> &translated)
{
    domain::Rule rule;
    rule.id = core::newUuid();
    rule.name = name;
    rule.action = domain::RuleAction::Allow;
    rule.sources = sources;
    rule.destinations = destinations;
    rule.services = services;
    rule.nat.kind = kind;
    if (kind == domain::NatKind::DestinationNat)
        rule.nat.translatedDestinations = translated;
    else if (kind == domain::NatKind::SourceNat)
        rule.nat.translatedSources = translated;
    return rule;
}

} // namespace

class TestNat : public QObject {
    Q_OBJECT

private slots:
    void destinationNatCompilesToPrerouting();
    void destinationNatTranslatesPort();
    void sourceNatCompilesToPostrouting();
    void masqueradeNeedsNoTarget();
    void masqueradeRejectsPortTranslation();
    void ipv6RuleGoesIntoItsOwnTable();
    void translationRequiresMatchingAddressFamily();
    void artifactCombinesAccessAndNat();
    void validationRequiresTranslationTarget();
    void validationRejectsSubnetAsDnatTarget();
    void validationWarnsOnConflictingRules();
};

void TestNat::destinationNatCompilesToPrerouting()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const core::Uuid https = objectByName(*workspace, QStringLiteral("HTTPS"));
    const core::Uuid proxy = objectByName(*workspace, QStringLiteral("Reverse proxy host"));
    QVERIFY(!https.isNull());
    QVERIFY(!proxy.isNull());

    const domain::Policy policy = makeNatPolicy(
        *workspace,
        {makeRule(QStringLiteral("Publish HTTPS"), domain::NatKind::DestinationNat, {}, {},
                  {https}, {proxy})});
    const auto compiled =
        compiler::NatCompiler::compile(policy, workspace->objectIndex(), workspace->compileContext());
    QVERIFY(compiled.has_value());
    const QString content = compiled->content;
    QVERIFY(content.contains(QStringLiteral("table ip ww_nat")));
    QVERIFY(content.contains(QStringLiteral("chain prerouting")));
    QVERIFY(content.contains(QStringLiteral("type nat hook prerouting priority dstnat")));
    QVERIFY(content.contains(QStringLiteral("dnat to 198.51.100.10")));
    QVERIFY2(!content.contains(QStringLiteral("flush ruleset")),
             "a generated NAT ruleset must never flush");
    QVERIFY(!content.contains(QStringLiteral("chain postrouting")));
}

void TestNat::destinationNatTranslatesPort()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const core::Uuid https = objectByName(*workspace, QStringLiteral("HTTPS"));
    const core::Uuid proxy = objectByName(*workspace, QStringLiteral("Reverse proxy host"));
    const core::Uuid altPort = objectByName(*workspace, QStringLiteral("HTTPS (alt)"));

    domain::Rule rule = makeRule(QStringLiteral("Publish HTTPS on 8443"),
                                 domain::NatKind::DestinationNat, {}, {}, {https}, {proxy});
    rule.nat.translatedServices = {altPort};
    const domain::Policy policy = makeNatPolicy(*workspace, {rule});
    const auto compiled =
        compiler::NatCompiler::compile(policy, workspace->objectIndex(), workspace->compileContext());
    QVERIFY(compiled.has_value());
    QVERIFY2(compiled->content.contains(QStringLiteral("dnat to 198.51.100.10:8443")),
             qPrintable(compiled->content));
}

void TestNat::sourceNatCompilesToPostrouting()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const core::Uuid internal = objectByName(*workspace, QStringLiteral("Internal application network"));
    const core::Uuid egress = objectByName(*workspace, QStringLiteral("Public egress address"));
    QVERIFY(!internal.isNull());
    QVERIFY(!egress.isNull());

    const domain::Policy policy = makeNatPolicy(
        *workspace, {makeRule(QStringLiteral("Egress"), domain::NatKind::SourceNat, {internal}, {},
                              {}, {egress})});
    const auto compiled =
        compiler::NatCompiler::compile(policy, workspace->objectIndex(), workspace->compileContext());
    QVERIFY(compiled.has_value());
    QVERIFY(compiled->content.contains(QStringLiteral("chain postrouting")));
    QVERIFY(compiled->content.contains(QStringLiteral("snat to 203.0.113.10")));
    QVERIFY(compiled->content.contains(QStringLiteral("ip saddr { 10.20.30.0/24 }")));
}

void TestNat::masqueradeNeedsNoTarget()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const core::Uuid pool = objectByName(*workspace, QStringLiteral("VPN client pool"));
    QVERIFY(!pool.isNull());

    const domain::Policy policy = makeNatPolicy(
        *workspace, {makeRule(QStringLiteral("Masquerade VPN"), domain::NatKind::Masquerade,
                              {pool}, {}, {}, {})});
    const auto compiled =
        compiler::NatCompiler::compile(policy, workspace->objectIndex(), workspace->compileContext());
    QVERIFY(compiled.has_value());
    QVERIFY2(compiled->content.contains(QStringLiteral("masquerade")),
             qPrintable(compiled->content));
    QVERIFY(compiled->content.contains(QStringLiteral("ip saddr { 10.90.0.0/24 } masquerade")));
}

void TestNat::masqueradeRejectsPortTranslation()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const core::Uuid pool = objectByName(*workspace, QStringLiteral("VPN client pool"));
    const core::Uuid https = objectByName(*workspace, QStringLiteral("HTTPS"));

    domain::Rule rule = makeRule(QStringLiteral("Bad masquerade"), domain::NatKind::Masquerade,
                                 {pool}, {}, {}, {});
    rule.nat.translatedServices = {https};
    const domain::Policy policy = makeNatPolicy(*workspace, {rule});

    const auto report = validation::PolicyValidator::validate(
        policy, workspace->objectIndex(), workspace->validatorOptions());
    QVERIFY(report.blocksDeployment());
    bool found = false;
    for (const validation::ValidationIssue &issue : report.issues()) {
        if (issue.code == QString::fromLatin1(validation::codes::NatConflict)
            && issue.message.contains(QStringLiteral("masquerade"))) {
            found = true;
        }
    }
    QVERIFY(found);

    const auto compiled =
        compiler::NatCompiler::compile(policy, workspace->objectIndex(), workspace->compileContext());
    QVERIFY(compiled.has_value());
    QVERIFY2(!compiled->content.contains(QStringLiteral("masquerade")),
             "a masquerade rule with port translation must not be emitted");
}

void TestNat::ipv6RuleGoesIntoItsOwnTable()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const core::Uuid officeV6 = objectByName(*workspace, QStringLiteral("Office IPv6"));
    const core::Uuid https = objectByName(*workspace, QStringLiteral("HTTPS"));
    const core::Uuid dns = objectByName(*workspace, QStringLiteral("DNS"));
    const core::Uuid altPort = objectByName(*workspace, QStringLiteral("HTTPS (alt)"));
    domain::NetworkObject target;
    target.id = core::newUuid();
    target.type = domain::ObjectType::Ipv6Host;
    target.value = QStringLiteral("2001:db8:20::42");
    auto objects = workspace->objectIndex().all();
    objects.append(target);

    domain::Rule rule = makeRule(QStringLiteral("Publish dual transport"), domain::NatKind::DestinationNat,
                                 {officeV6}, {}, {https, dns}, {target.id});
    rule.nat.translatedServices = {altPort};
    const auto compiled = compiler::NatCompiler::compile(makeNatPolicy(*workspace, {rule}),
                                                          domain::ObjectIndex(objects),
                                                          workspace->compileContext());
    QVERIFY(compiled.has_value());
    QVERIFY(compiled->content.contains(QStringLiteral("table ip6 ww_nat6")));
    QVERIFY(!compiled->content.contains(QStringLiteral("table ip ww_nat")));
    QVERIFY(compiled->content.contains(
        QStringLiteral("ip6 saddr { 2001:db8:20::/64 } tcp dport { 443 } dnat to [2001:db8:20::42]:8443")));
    QVERIFY(compiled->content.contains(
        QStringLiteral("ip6 saddr { 2001:db8:20::/64 } udp dport { 53 } dnat to [2001:db8:20::42]:8443")));
}

void TestNat::translationRequiresMatchingAddressFamily()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const core::Uuid officeV6 = objectByName(*workspace, QStringLiteral("Office IPv6"));
    const core::Uuid internal = objectByName(*workspace, QStringLiteral("Internal application network"));

    const domain::Rule rule = makeRule(QStringLiteral("Egress v6"), domain::NatKind::SourceNat,
                                       {officeV6}, {}, {}, {internal});
    const domain::Policy policy = makeNatPolicy(*workspace, {rule});
    const auto compiled =
        compiler::NatCompiler::compile(policy, workspace->objectIndex(), workspace->compileContext());
    QVERIFY(compiled.has_value());
    QCOMPARE(compiled->emittedRuleCount, 0);
    QVERIFY(!compiled->content.contains(QStringLiteral("snat to")));
}

void TestNat::artifactCombinesAccessAndNat()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const auto access = workspace->policySummaries();
    QVERIFY(!access.isEmpty());

    // Select the access policy, then compile the deployment artefact: it must contain
    // the access table and the NAT policy assigned to the same node.
    for (const db::PolicySummary &summary : access) {
        if (summary.kind == domain::PolicyKind::Access && !summary.nodeId.isNull()) {
            QVERIFY(workspace->selectPolicy(summary.id).has_value());
            break;
        }
    }
    const auto artifact = workspace->compileDeploymentArtifact();
    // Message must not touch .error() eagerly: it is only valid on failure.
    QVERIFY(artifact.has_value());
    QVERIFY(artifact->content.contains(QStringLiteral("table inet ww_wulfwall")));
    QVERIFY2(artifact->content.contains(QStringLiteral("table ip ww_nat")),
             "the NAT policy assigned to the same node must be part of the artefact");
    // Both halves in one file, and still a file nftables can load in one pass.
    QCOMPARE(artifact->content.count(QLatin1Char('{')), artifact->content.count(QLatin1Char('}')));
    QVERIFY(!artifact->content.contains(QStringLiteral("flush ruleset")));
}

void TestNat::validationRequiresTranslationTarget()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const domain::Policy policy = makeNatPolicy(
        *workspace, {makeRule(QStringLiteral("No target"), domain::NatKind::DestinationNat, {}, {},
                              {}, {})});
    const auto report = validation::PolicyValidator::validate(
        policy, workspace->objectIndex(), workspace->validatorOptions());
    QVERIFY(report.blocksDeployment());
}

void TestNat::validationRejectsSubnetAsDnatTarget()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const core::Uuid https = objectByName(*workspace, QStringLiteral("HTTPS"));
    const core::Uuid subnet = objectByName(*workspace, QStringLiteral("DMZ web tier"));
    QVERIFY(!subnet.isNull());

    const domain::Policy policy = makeNatPolicy(
        *workspace, {makeRule(QStringLiteral("DNAT to a whole subnet"),
                              domain::NatKind::DestinationNat, {}, {}, {https}, {subnet})});
    const auto report = validation::PolicyValidator::validate(
        policy, workspace->objectIndex(), workspace->validatorOptions());
    QVERIFY2(report.blocksDeployment(),
             "translating to a subnet cannot be expressed in nftables and must be an error");
    bool found = false;
    for (const validation::ValidationIssue &issue : report.issues()) {
        if (issue.message.contains(QStringLiteral("not a single address")))
            found = true;
    }
    QVERIFY(found);
}

void TestNat::validationWarnsOnConflictingRules()
{
    test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const core::Uuid https = objectByName(*workspace, QStringLiteral("HTTPS"));
    const core::Uuid proxy = objectByName(*workspace, QStringLiteral("Reverse proxy host"));
    const core::Uuid egress = objectByName(*workspace, QStringLiteral("Public egress address"));

    // Two rules matching the same traffic with different translations.
    const domain::Policy policy = makeNatPolicy(
        *workspace,
        {makeRule(QStringLiteral("First"), domain::NatKind::DestinationNat, {}, {}, {https}, {proxy}),
         makeRule(QStringLiteral("Second"), domain::NatKind::DestinationNat, {}, {}, {https},
                  {egress})});
    const auto report = validation::PolicyValidator::validate(
        policy, workspace->objectIndex(), workspace->validatorOptions());
    bool found = false;
    for (const validation::ValidationIssue &issue : report.issues()) {
        if (issue.code == QString::fromLatin1(validation::codes::NatConflict)
            && issue.message.contains(QStringLiteral("translate differently"))) {
            found = true;
        }
    }
    QVERIFY2(found, "conflicting NAT rules must be reported");
}

QTEST_MAIN(TestNat)
#include "tst_nat.moc"
