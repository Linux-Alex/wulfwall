// Wulfwall — policy validation findings.
// SPDX-License-Identifier: MIT
#include "TestSupport.h"

#include "validation/PolicyValidator.h"

#include <algorithm>
#include <QTest>

using namespace ww;

class TestValidation : public QObject {
    Q_OBJECT

private slots:
    void seededPolicyHasNoErrors();
    void preventsCrossFirewallObjectReferences();
    void emptyGroupIsReported();
    void duplicateRuleIsReported();
    void shadowedRuleIsReported();
    void addressFamilyMismatchIsReported();
    void sshLockoutIsCritical();
    void managementPathPreventsTheLockoutVerdict();
    void icmpRuleDoesNotExposePorts();
    void broadRuleIsNotCoveredByANarrowOne();
    void dockerPresenceWarns();
    void reportJsonIsWellFormed();
};

void TestValidation::seededPolicyHasNoErrors()
{
    ww::test::TempWorkspace fixture(true);
    QVERIFY(fixture.isValid());
    const auto report = validation::PolicyValidator::validate(
        fixture.workspace()->policy(), fixture.workspace()->objectIndex(),
        fixture.workspace()->validatorOptions());
    QCOMPARE(report.errorCount(), 0);
    // The demo environment deliberately contains an unresolved dynamic group, so
    // warnings are expected - but nothing that blocks deployment except that.
    QVERIFY(report.warningCount() > 0);
}

void TestValidation::preventsCrossFirewallObjectReferences()
{
    ww::test::TempWorkspace fixture(true);
    QVERIFY(fixture.isValid());
    auto policy = fixture.workspace()->policy();
    auto objects = fixture.workspace()->objectIndex().all();
    auto &rule = policy.sections.first().rules.first();
    rule.enabled = true;

    domain::NetworkObject wan;
    wan.id = core::newUuid();
    wan.name = QStringLiteral("Other firewall WAN");
    wan.type = domain::ObjectType::Interface;
    wan.value = QStringLiteral("eth0");
    wan.scope = domain::ObjectScope::Node;
    wan.nodeId = core::newUuid();
    objects.append(wan);
    rule.zones = {wan.id};
    const auto validateScope = [&policy, &objects] {
        const auto report = validation::PolicyValidator::validate(policy, domain::ObjectIndex(objects));
        return std::any_of(report.issues().cbegin(), report.issues().cend(), [](const auto &issue) {
            return issue.code == QLatin1StringView(validation::codes::WrongNodeObject);
        });
    };
    QVERIFY(validateScope());
    policy.nodeId = wan.nodeId;
    QVERIFY(!validateScope());

    domain::NetworkObject group;
    group.id = core::newUuid();
    group.name = QStringLiteral("Shared interfaces");
    group.type = domain::ObjectType::GroupStatic;
    group.members = {wan.id};
    objects.append(group);
    rule.zones = {group.id};
    QVERIFY(validateScope());
}

void TestValidation::emptyGroupIsReported()
{
    ww::test::TempWorkspace fixture(true);
    const auto objectsReport =
        validation::PolicyValidator::validateObjects(fixture.workspace()->objectIndex());
    bool emptyGroupFound = false;
    for (const validation::ValidationIssue &issue : objectsReport.issues()) {
        if (issue.code == QString::fromLatin1(validation::codes::EmptyGroup)
            || issue.code == QString::fromLatin1(validation::codes::UnresolvedDynamic)) {
            emptyGroupFound = true;
        }
    }
    QVERIFY(emptyGroupFound);
}

void TestValidation::duplicateRuleIsReported()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const domain::Policy policy = workspace->policy();
    const domain::PolicySection &section = policy.sections.first();
    const domain::Rule original = section.rules.first();

    domain::Rule duplicate = original;
    duplicate.id = core::newUuid();
    db::Transaction transaction(workspace->database());
    QVERIFY(workspace->policies().insertRule(section.id, duplicate, 2).has_value());
    QVERIFY(transaction.commit().has_value());
    QVERIFY(workspace->reloadPolicy().has_value());

    const auto report = validation::PolicyValidator::validate(
        workspace->policy(), workspace->objectIndex(), workspace->validatorOptions());
    bool found = false;
    for (const validation::ValidationIssue &issue : report.issues()) {
        if (issue.code == QString::fromLatin1(validation::codes::DuplicateRule))
            found = true;
    }
    QVERIFY(found);
}

void TestValidation::shadowedRuleIsReported()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const domain::Policy policy = workspace->policy();
    const domain::PolicySection &section = policy.sections.first();

    // A deny-all placed first shadows every later rule.
    domain::Rule denyAll;
    denyAll.id = core::newUuid();
    denyAll.name = QStringLiteral("Blanket deny");
    denyAll.action = domain::RuleAction::Deny;
    denyAll.sources = {domain::anyObjectId()};
    denyAll.destinations = {domain::anyObjectId()};
    denyAll.services = {domain::anyObjectId()};

    db::Transaction transaction(workspace->database());
    QVERIFY(workspace->policies().insertRule(section.id, denyAll, 1).has_value());
    QVERIFY(transaction.commit().has_value());
    QVERIFY(workspace->reloadPolicy().has_value());

    const auto report = validation::PolicyValidator::validate(
        workspace->policy(), workspace->objectIndex(), workspace->validatorOptions());
    bool shadowed = false;
    bool unreachable = false;
    for (const validation::ValidationIssue &issue : report.issues()) {
        if (issue.code == QString::fromLatin1(validation::codes::ShadowedRule))
            shadowed = true;
        if (issue.code == QString::fromLatin1(validation::codes::UnreachableRule))
            unreachable = true;
    }
    QVERIFY(shadowed || unreachable);
}

void TestValidation::addressFamilyMismatchIsReported()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();

    domain::NetworkObject v6Host;
    v6Host.id = core::newUuid();
    v6Host.type = domain::ObjectType::Ipv6Host;
    v6Host.name = QStringLiteral("IPv6 only host");
    v6Host.value = QStringLiteral("2001:db8::99");
    {
        db::Transaction transaction(workspace->database());
        QVERIFY(workspace->objects().insert(v6Host).has_value());
        QVERIFY(transaction.commit().has_value());
    }
    QVERIFY(workspace->reloadAll().has_value());

    const domain::Policy policy = workspace->policy();
    domain::Rule mixed;
    mixed.id = core::newUuid();
    mixed.name = QStringLiteral("Impossible rule");
    mixed.action = domain::RuleAction::Allow;
    mixed.sources = {v6Host.id};                     // IPv6 source
    mixed.destinations = {domain::anyObjectId()};
    mixed.services = {domain::anyObjectId()};

    // Destination restricted to an IPv4 subnet creates a rule that can never fire.
    for (const domain::NetworkObject &object : workspace->objectList()) {
        if (object.name == QStringLiteral("DMZ web tier")) {
            mixed.destinations = {object.id};
            break;
        }
    }
    db::Transaction transaction(workspace->database());
    QVERIFY(workspace->policies().insertRule(policy.sections.first().id, mixed, 1).has_value());
    QVERIFY(transaction.commit().has_value());
    QVERIFY(workspace->reloadPolicy().has_value());

    const auto report = validation::PolicyValidator::validate(
        workspace->policy(), workspace->objectIndex(), workspace->validatorOptions());
    bool found = false;
    for (const validation::ValidationIssue &issue : report.issues()) {
        if (issue.code == QString::fromLatin1(validation::codes::AddressFamilyMismatch))
            found = true;
    }
    QVERIFY(found);
}

void TestValidation::sshLockoutIsCritical()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const domain::Policy policy = workspace->policy();

    domain::Rule denyAll;
    denyAll.id = core::newUuid();
    denyAll.name = QStringLiteral("Deny everything first");
    denyAll.action = domain::RuleAction::Deny;
    denyAll.sources = {domain::anyObjectId()};
    denyAll.destinations = {domain::anyObjectId()};
    denyAll.services = {domain::anyObjectId()};

    db::Transaction transaction(workspace->database());
    QVERIFY(workspace->policies().insertRule(policy.sections.first().id, denyAll, 1).has_value());
    QVERIFY(transaction.commit().has_value());
    QVERIFY(workspace->reloadPolicy().has_value());

    const auto report = validation::PolicyValidator::validate(
        workspace->policy(), workspace->objectIndex(), workspace->validatorOptions());
    bool critical = false;
    for (const validation::ValidationIssue &issue : report.issues()) {
        if (issue.code == QString::fromLatin1(validation::codes::SshLockout))
            critical = issue.severity == domain::Severity::Critical;
    }
    QVERIFY(critical);
    QVERIFY(report.blocksDeployment());
}

void TestValidation::managementPathPreventsTheLockoutVerdict()
{
    // The compiler emits an allow for the management path before every policy rule, so a
    // deny-all below it cannot cut that path. Reporting a lockout anyway is a false
    // critical, and a critical blocks the deployment of a perfectly good policy.
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const domain::Policy policy = workspace->policy();

    domain::Rule denyAll;
    denyAll.id = core::newUuid();
    denyAll.name = QStringLiteral("Deny everything first");
    denyAll.action = domain::RuleAction::Deny;
    denyAll.sources = {domain::anyObjectId()};
    denyAll.destinations = {domain::anyObjectId()};
    denyAll.services = {domain::anyObjectId()};
    db::Transaction transaction(workspace->database());
    QVERIFY(workspace->policies().insertRule(policy.sections.first().id, denyAll, 1).has_value());
    QVERIFY(transaction.commit().has_value());
    QVERIFY(workspace->reloadPolicy().has_value());

    validation::PolicyValidator::Options options = workspace->validatorOptions();
    options.operatorAddresses = {QStringLiteral("203.0.113.9")};
    options.managementPorts = {22};
    const auto report = validation::PolicyValidator::validate(
        workspace->policy(), workspace->objectIndex(), options);
    for (const validation::ValidationIssue &issue : report.issues()) {
        QVERIFY2(issue.code != QString::fromLatin1(validation::codes::SshLockout),
                 qPrintable(issue.message));
    }
    QVERIFY(!report.blocksDeployment());
}

void TestValidation::icmpRuleDoesNotExposePorts()
{
    // An ICMP service has no ports. Reading it as "every port" reported ICMP rules as
    // exposing MySQL, Redis and the rest to the internet.
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const domain::NetworkObject *icmp = nullptr;
    for (const domain::NetworkObject &object : workspace->objectList()) {
        if (object.type == domain::ObjectType::IcmpService)
            icmp = &object;
    }
    QVERIFY(icmp != nullptr);

    domain::Rule ping;
    ping.id = core::newUuid();
    ping.name = QStringLiteral("Ping from anywhere");
    ping.action = domain::RuleAction::Allow;
    ping.services = {icmp->id};
    db::Transaction transaction(workspace->database());
    QVERIFY(workspace->policies()
                .insertRule(workspace->policy().sections.first().id, ping, 1)
                .has_value());
    QVERIFY(transaction.commit().has_value());
    QVERIFY(workspace->reloadPolicy().has_value());

    const auto report = validation::PolicyValidator::validate(
        workspace->policy(), workspace->objectIndex(), workspace->validatorOptions());
    for (const validation::ValidationIssue &issue : report.issues()) {
        if (issue.code != QString::fromLatin1(validation::codes::PublicExposure))
            continue;
        QVERIFY2(!issue.message.contains(QStringLiteral("3306")),
                 qPrintable(issue.message));
    }
}

void TestValidation::broadRuleIsNotCoveredByANarrowOne()
{
    // An empty column means "any". Comparing reference sets alone said a narrow rule
    // covered an any/any rule, because an empty set has no key that could be missing.
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const domain::NetworkObject *host = nullptr;
    for (const domain::NetworkObject &object : workspace->objectList()) {
        if (object.type == domain::ObjectType::Ipv4Host)
            host = &object;
    }
    QVERIFY(host != nullptr);

    domain::Rule narrow;
    narrow.id = core::newUuid();
    narrow.name = QStringLiteral("Narrow deny");
    narrow.action = domain::RuleAction::Deny;
    narrow.sources = {host->id};

    domain::Rule broad;
    broad.id = core::newUuid();
    broad.name = QStringLiteral("Broad deny");
    broad.action = domain::RuleAction::Deny;

    const core::Uuid sectionId = workspace->policy().sections.first().id;
    db::Transaction transaction(workspace->database());
    QVERIFY(workspace->policies().insertRule(sectionId, narrow, 1).has_value());
    QVERIFY(workspace->policies()
                .insertRule(sectionId, broad,
                            static_cast<int>(workspace->policy().ruleCount()) + 1)
                .has_value());
    QVERIFY(transaction.commit().has_value());
    QVERIFY(workspace->reloadPolicy().has_value());

    const auto report = validation::PolicyValidator::validate(
        workspace->policy(), workspace->objectIndex(), workspace->validatorOptions());
    for (const validation::ValidationIssue &issue : report.issues()) {
        if (issue.code != QString::fromLatin1(validation::codes::ShadowedRule))
            continue;
        // The broad rule may legitimately cover later rules; what it must never be is the
        // one reported as covered.
        QVERIFY2(!issue.message.contains(QStringLiteral("(\"Broad deny\") is fully covered")),
                 qPrintable(issue.message));
    }
}

void TestValidation::dockerPresenceWarns()
{
    ww::test::TempWorkspace fixture(true);
    validation::PolicyValidator::Options options = fixture.workspace()->validatorOptions();
    options.dockerPresent = true;
    const auto report = validation::PolicyValidator::validate(
        fixture.workspace()->policy(), fixture.workspace()->objectIndex(), options);
    bool found = false;
    for (const validation::ValidationIssue &issue : report.issues()) {
        if (issue.code == QString::fromLatin1(validation::codes::DockerBypass))
            found = true;
    }
    QVERIFY(found);
}

void TestValidation::reportJsonIsWellFormed()
{
    ww::test::TempWorkspace fixture(true);
    const auto report = validation::PolicyValidator::validate(
        fixture.workspace()->policy(), fixture.workspace()->objectIndex(),
        fixture.workspace()->validatorOptions());
    const QJsonObject json = report.toJson();
    QVERIFY(json.contains(QStringLiteral("issues")));
    QVERIFY(json.value(QStringLiteral("errors")).toInt() >= 0);
    QVERIFY(json.value(QStringLiteral("blocksDeployment")).isBool());
}

QTEST_MAIN(TestValidation)
#include "tst_validation.moc"
