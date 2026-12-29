// Wulfwall — policy analysis.
// SPDX-License-Identifier: MIT
#include "validation/PolicyValidator.h"

#include "domain/BuiltinObjects.h"

#include <QSet>

#include <algorithm>

namespace ww::validation {
namespace {

using domain::Severity;

ValidationIssue makeIssue(Severity severity, QString code, QString message)
{
    ValidationIssue issue;
    issue.severity = severity;
    issue.code = std::move(code);
    issue.message = std::move(message);
    return issue;
}

bool isAnyRef(const QList<core::Uuid> &refs)
{
    return refs.isEmpty() || refs.contains(domain::anyObjectId());
}

/// Object references normalised into a comparable key set. "Any" becomes a
/// wildcard marker so coverage checks stay simple.
QSet<QString> keySet(const QList<core::Uuid> &refs)
{
    QSet<QString> keys;
    for (const core::Uuid &id : refs)
        keys.insert(core::uuidToString(id));
    return keys;
}

bool covers(const QList<core::Uuid> &covering, const QList<core::Uuid> &covered)
{
    if (covering == covered)
        return true;
    // An empty column or an explicit Any means "everything", so it is only covered by
    // another "everything". Comparing key sets alone reported a broad rule as covered by
    // a narrow one, because an empty set contains no key that could be missing.
    if (isAnyRef(covering))
        return true;
    if (isAnyRef(covered))
        return false;
    const QSet<QString> outer = keySet(covering);
    for (const QString &key : keySet(covered)) {
        if (!outer.contains(key))
            return false;
    }
    return true;
}

struct RuleRefs {
    const domain::Rule *rule{nullptr};
    int number{0};
};

/// True when a service spec actually matches this port. An ICMP or bare-protocol spec has
/// no ports at all, and treating it as "every port" reported an ICMP rule as exposing the
/// database and cache ports.
bool specCoversPort(const domain::ServiceSpec &spec, int port)
{
    switch (spec.protocol) {
    case domain::ServiceProtocol::Icmp:
    case domain::ServiceProtocol::Icmpv6:
    case domain::ServiceProtocol::Protocol:
        return false;
    case domain::ServiceProtocol::Tcp:
    case domain::ServiceProtocol::Udp:
    case domain::ServiceProtocol::Any:
        return spec.isPortless() || (spec.firstPort <= port && spec.lastPort >= port);
    }
    return false;
}

QString ruleLabel(int number, const domain::Rule &rule)
{
    const QString name = rule.name.trimmed();
    return name.isEmpty() ? QStringLiteral("rule %1").arg(number)
                          : QStringLiteral("rule %1 (\"%2\")").arg(number).arg(name);
}

} // namespace

ValidationReport PolicyValidator::validateObjects(const domain::ObjectIndex &index,
                                                  const QSet<core::Uuid> &only)
{
    ValidationReport report;
    for (const domain::NetworkObject &object : index.all()) {
        if (!only.isEmpty() && !only.contains(object.id))
            continue;
        const auto status = object.validate();
        if (!status) {
            auto issue = makeIssue(Severity::Error, codes::InvalidObjectValue,
                                   QStringLiteral("\"%1\": %2").arg(object.name, status.error().message()));
            issue.objectId = object.id;
            issue.hint = QStringLiteral("Correct the object value so a backend can express it.");
            report.add(std::move(issue));
        }
        if (object.isGroup()) {
            if (object.members.isEmpty()) {
                auto issue = makeIssue(Severity::Warning, codes::EmptyGroup,
                                       QStringLiteral("group \"%1\" has no members").arg(object.name));
                issue.objectId = object.id;
                issue.hint = QStringLiteral("An empty group matches nothing; add members or delete it.");
                report.add(std::move(issue));
            }
            for (const core::Uuid &memberId : object.members) {
                const domain::NetworkObject *member = index.find(memberId);
                if (member == nullptr) {
                    auto issue = makeIssue(Severity::Error, codes::MissingObject,
                                           QStringLiteral("group \"%1\" references a missing object")
                                               .arg(object.name));
                    issue.objectId = object.id;
                    issue.hint = QStringLiteral("Remove the dangling reference or re-import the object.");
                    report.add(std::move(issue));
                } else if (!member->isAvailableOn(object.isNodeSpecific() ? object.nodeId
                                                                         : core::Uuid{})) {
                    auto issue = makeIssue(Severity::Error, codes::WrongNodeObject,
                                           QStringLiteral("group \"%1\" cannot include \"%2\" from a different scope")
                                               .arg(object.name, member->name));
                    issue.objectId = object.id;
                    issue.hint = QStringLiteral("Use a shared object or an object owned by the group's firewall.");
                    report.add(std::move(issue));
                }
            }
        }
        if (object.isDynamic() && !object.resolution.resolved) {
            auto issue = makeIssue(object.allowUnresolved ? Severity::Warning : Severity::Error,
                                   codes::UnresolvedDynamic,
                                   QStringLiteral("dynamic object \"%1\" has not been resolved")
                                       .arg(object.name));
            issue.objectId = object.id;
            issue.hint = object.resolution.error.isEmpty()
                ? QStringLiteral("Run discovery to resolve it before deploying.")
                : object.resolution.error;
            report.add(std::move(issue));
        }
    }
    for (const core::Uuid &groupId : index.cyclicGroups()) {
        if (!only.isEmpty() && !only.contains(groupId))
            continue;
        const domain::NetworkObject *group = index.find(groupId);
        auto issue = makeIssue(Severity::Error, codes::GroupCycle,
                               QStringLiteral("group \"%1\" is part of a membership cycle")
                                   .arg(group != nullptr ? group->name : core::uuidToString(groupId)));
        issue.objectId = groupId;
        issue.hint = QStringLiteral("Break the cycle; Wulfwall cannot expand it.");
        report.add(std::move(issue));
    }
    return report;
}

ValidationReport PolicyValidator::validate(const domain::Policy &policy,
                                             const domain::ObjectIndex &index)
{
    return validate(policy, index, Options{});
}

ValidationReport PolicyValidator::validate(const domain::Policy &policy,
                                             const domain::ObjectIndex &index,
                                             const Options &options)
{
    const QList<const domain::Rule *> rules = policy.allRules();

    // Only the objects this policy touches are reviewed: a workspace usually holds a
    // library far wider than one policy, and a warning about an object nothing references
    // is noise in a deployment decision.
    QSet<core::Uuid> referenced;
    {
        QList<core::Uuid> queue;
        for (const domain::Rule *rule : rules) {
            queue.append(rule->sources);
            queue.append(rule->destinations);
            queue.append(rule->services);
            queue.append(rule->zones);
            queue.append(rule->scheduleId);
            if (policy.kind == domain::PolicyKind::Nat) {
                queue.append(rule->nat.translatedSources);
                queue.append(rule->nat.translatedDestinations);
                queue.append(rule->nat.translatedServices);
            }
        }
        while (!queue.isEmpty()) {
            const core::Uuid id = queue.takeFirst();
            if (id.isNull() || id == domain::anyObjectId() || referenced.contains(id))
                continue;
            referenced.insert(id);
            if (const domain::NetworkObject *object = index.find(id)) {
                for (const core::Uuid &member : object->members)
                    queue.append(member);
            }
        }
    }
    ValidationReport report = referenced.isEmpty() ? ValidationReport{}
                                                   : validateObjects(index, referenced);
    QList<const domain::Rule *> activeRules;
    for (const domain::Rule *rule : rules) {
        if (rule->enabled)
            activeRules.append(rule);
    }

    // Per-rule structural checks.
    QList<RuleRefs> active;
    int number = 0;
    for (const domain::Rule *rule : rules) {
        ++number;
        if (rule->enabled)
            active.append(RuleRefs{rule, number});

        if (rule->enabled && (policy.kind == domain::PolicyKind::Nat
                              || options.backend == domain::FirewallBackendKind::IptablesNft)
            && (index.hasGeographicAddresses(rule->sources) || index.hasGeographicAddresses(rule->destinations)
                || index.hasGeographicAddresses(rule->nat.translatedSources)
                || index.hasGeographicAddresses(rule->nat.translatedDestinations))) {
            auto issue = makeIssue(Severity::Error, codes::WrongFieldObject,
                                   QStringLiteral("%1 uses geographic objects outside an nftables access policy")
                                       .arg(ruleLabel(number, *rule)));
            issue.ruleId = rule->id;
            issue.ruleNumber = number;
            report.add(std::move(issue));
        }

        const auto checkScope = [&](const domain::NetworkObject &object, const QString &column) {
            if (!rule->enabled || policy.nodeId.isNull() || object.isAvailableOn(policy.nodeId))
                return;
            auto issue = makeIssue(Severity::Error, codes::WrongNodeObject,
                                   QStringLiteral("%1 uses \"%2\" from another firewall in %3")
                                       .arg(ruleLabel(number, *rule), object.name, column));
            issue.ruleId = rule->id;
            issue.ruleNumber = number;
            issue.policyId = policy.id;
            issue.objectId = object.id;
            issue.hint = QStringLiteral("Use a shared object or one owned by this firewall.");
            report.add(std::move(issue));
        };
        const auto checkColumn = [&](const QList<core::Uuid> &refs, const QString &column) {
            for (const core::Uuid &ref : refs) {
                if (ref == domain::anyObjectId())
                    continue;
                const domain::NetworkObject *object = index.find(ref);
                if (object == nullptr) {
                    auto issue = makeIssue(Severity::Error, codes::MissingObject,
                                           QStringLiteral("%1 %2 references an object that no longer exists")
                                               .arg(ruleLabel(number, *rule), column));
                    issue.ruleId = rule->id;
                    issue.ruleNumber = number;
                    issue.policyId = policy.id;
                    issue.hint = QStringLiteral("Re-select the object for this column.");
                    report.add(std::move(issue));
                    continue;
                }
                checkScope(*object, column);
                if (column == QStringLiteral("service")) {
                    if (!domain::ObjectIndex::isServiceFieldCompatible(*object)) {
                        auto issue = makeIssue(Severity::Error, codes::WrongFieldObject,
                                               QStringLiteral("%1 uses \"%2\" (%3) in the service column")
                                                   .arg(ruleLabel(number, *rule), object->name,
                                                        domain::objectTypeLabel(object->type)));
                        issue.ruleId = rule->id;
                        issue.ruleNumber = number;
                        report.add(std::move(issue));
                    }
                } else if (!domain::ObjectIndex::isAddressFieldCompatible(*object)
                           && column != QStringLiteral("zone")) {
                    auto issue = makeIssue(Severity::Error, codes::WrongFieldObject,
                                           QStringLiteral("%1 uses \"%2\" (%3) in the %4 column")
                                               .arg(ruleLabel(number, *rule), object->name,
                                                    domain::objectTypeLabel(object->type), column));
                    issue.ruleId = rule->id;
                    issue.ruleNumber = number;
                    report.add(std::move(issue));
                }
            }
        };
        checkColumn(rule->sources, QStringLiteral("source"));
        checkColumn(rule->destinations, QStringLiteral("destination"));
        checkColumn(rule->services, QStringLiteral("service"));
        checkColumn(rule->zones, QStringLiteral("zone"));
        if (const auto *schedule = index.find(rule->scheduleId))
            checkScope(*schedule, QStringLiteral("schedule"));
        if (rule->enabled && !rule->scheduleId.isNull()) {
            auto issue = makeIssue(Severity::Warning, codes::BackendUnsupported,
                                   QStringLiteral("%1 has a schedule that the firewall backend does not enforce")
                                       .arg(ruleLabel(number, *rule)));
            issue.ruleId = rule->id;
            issue.ruleNumber = number;
            issue.hint = QStringLiteral("The generated rule is active at all times.");
            report.add(std::move(issue));
        }
        if (policy.kind == domain::PolicyKind::Nat) {
            checkColumn(rule->nat.translatedSources, QStringLiteral("translated source"));
            checkColumn(rule->nat.translatedDestinations, QStringLiteral("translated destination"));
            for (const core::Uuid &ref : rule->nat.translatedServices) {
                if (const auto *service = index.find(ref))
                    checkScope(*service, QStringLiteral("translated service"));
            }
        }

        // A SecurityZone is a label, not an interface name: until zone resolution is
        // implemented, a rule that binds to a zone cannot match anything, which must be
        // visible rather than silently ignored.
        for (const core::Uuid &ref : rule->zones) {
            if (ref == domain::anyObjectId())
                continue;
            const domain::NetworkObject *zone = index.find(ref);
            if (zone == nullptr || zone->type != domain::ObjectType::SecurityZone)
                continue;
            auto issue = makeIssue(Severity::Warning, codes::BackendUnsupported,
                                   QStringLiteral("%1 binds to the zone \"%2\", which is not "
                                                  "resolved to interfaces yet")
                                       .arg(ruleLabel(number, *rule), zone->name));
            issue.ruleId = rule->id;
            issue.ruleNumber = number;
            issue.hint = QStringLiteral("Use an Interface object in the zone column, or leave it "
                                        "empty; zone-to-interface mapping is a later milestone.");
            report.add(std::move(issue));
        }

        if (rule->name.trimmed().isEmpty()) {
            auto issue = makeIssue(Severity::Info, codes::UnnamedRule,
                                   QStringLiteral("rule %1 has no name").arg(number));
            issue.ruleId = rule->id;
            issue.ruleNumber = number;
            issue.hint = QStringLiteral("A name makes change review and audit far clearer.");
            report.add(std::move(issue));
        }

        // Address family consistency: a rule whose sources are exclusively IPv4
        // and destinations exclusively IPv6 can never match real traffic.
        const auto familyOf = [&index](const QList<core::Uuid> &refs) -> core::IpFamily {
            if (isAnyRef(refs))
                return core::IpFamily::Invalid;
            core::IpFamily family = core::IpFamily::Invalid;
            for (const core::Uuid &ref : refs) {
                const auto addresses = index.addressesOf(ref);
                if (!addresses)
                    continue;
                for (const core::AddressExpression &expression : *addresses) {
                    if (family == core::IpFamily::Invalid)
                        family = expression.family();
                    else if (family != expression.family())
                        return core::IpFamily::Invalid;
                }
            }
            return family;
        };
        const core::IpFamily sourceFamily = familyOf(rule->sources);
        const core::IpFamily destinationFamily = familyOf(rule->destinations);
        if (sourceFamily != core::IpFamily::Invalid && destinationFamily != core::IpFamily::Invalid
            && sourceFamily != destinationFamily) {
            auto issue = makeIssue(Severity::Error, codes::AddressFamilyMismatch,
                                   QStringLiteral("%1 mixes %2 sources with %3 destinations")
                                       .arg(ruleLabel(number, *rule),
                                            core::ipFamilyName(sourceFamily),
                                            core::ipFamilyName(destinationFamily)));
            issue.ruleId = rule->id;
            issue.ruleNumber = number;
            issue.hint = QStringLiteral("No packet can match this rule; split it per address family.");
            report.add(std::move(issue));
        }
    }

    if (policy.enabledRuleCount() == 0 && policy.ruleCount() > 0) {
        auto issue = makeIssue(Severity::Warning, codes::NoLoggedDeny,
                               QStringLiteral("every rule in this policy is disabled"));
        issue.policyId = policy.id;
        report.add(std::move(issue));
    }

    // NAT-specific checks.
    if (policy.kind == domain::PolicyKind::Nat) {
        for (const domain::Rule *rule : activeRules) {
            const int natRuleNumber = policy.globalRuleNumber(rule->id);
            const QString label = ruleLabel(natRuleNumber, *rule);
            if (rule->nat.kind == domain::NatKind::None) {
                auto issue = makeIssue(Severity::Error, codes::NatConflict,
                                       QStringLiteral("%1 has no translation and would never "
                                                      "translate anything")
                                           .arg(label));
                issue.ruleId = rule->id;
                issue.ruleNumber = natRuleNumber;
                issue.hint = QStringLiteral("Choose source NAT, destination NAT or masquerade.");
                report.add(std::move(issue));
                continue;
            }
            const bool isDestinationNat = rule->nat.kind == domain::NatKind::DestinationNat;
            const bool isSourceNat = rule->nat.kind == domain::NatKind::SourceNat;
            const QList<core::Uuid> &targets =
                isDestinationNat ? rule->nat.translatedDestinations : rule->nat.translatedSources;
            if ((isDestinationNat || isSourceNat) && targets.isEmpty()) {
                auto issue = makeIssue(Severity::Error, codes::NatConflict,
                                       QStringLiteral("%1 does not say what to translate to")
                                           .arg(label));
                issue.ruleId = rule->id;
                issue.ruleNumber = natRuleNumber;
                issue.hint = QStringLiteral("Add a translated %1 address.")
                                 .arg(isDestinationNat ? QStringLiteral("destination")
                                                       : QStringLiteral("source"));
                report.add(std::move(issue));
            }
            if (rule->nat.kind == domain::NatKind::Masquerade
                && !rule->nat.translatedServices.isEmpty()) {
                auto issue = makeIssue(Severity::Error, codes::NatConflict,
                                       QStringLiteral("%1 masquerades but also translates ports")
                                           .arg(label));
                issue.ruleId = rule->id;
                issue.ruleNumber = natRuleNumber;
                issue.hint = QStringLiteral("Masquerade rewrites the source address only; use "
                                            "source NAT for port translation.");
                report.add(std::move(issue));
            }
            // A DNAT target must be a concrete address: nftables cannot translate to
            // a whole subnet, and emitting one would produce a rule that never loads.
            if (isDestinationNat && !targets.isEmpty()) {
                for (const core::Uuid &ref : targets) {
                    if (ref == domain::anyObjectId())
                        continue;
                    const auto addresses = index.addressesOf(ref);
                    if (!addresses)
                        continue;
                    for (const core::AddressExpression &expression : *addresses) {
                        const bool singleHost = expression.kind() == core::AddressExpression::Kind::Host
                            || (expression.kind() == core::AddressExpression::Kind::Cidr
                                && expression.cidr().isHost());
                        if (singleHost)
                            continue;
                        auto issue = makeIssue(
                            Severity::Error, codes::NatConflict,
                            QStringLiteral("%1 translates to %2, which is not a single address")
                                .arg(label, expression.toString()));
                        issue.ruleId = rule->id;
                        issue.ruleNumber = natRuleNumber;
                        issue.hint = QStringLiteral("Destination NAT needs a host or a range of "
                                                    "hosts; create a host object per target.");
                        report.add(std::move(issue));
                    }
                }
            }

            // A destination-NAT target must be expressible in the same family.
            if (isDestinationNat && !targets.isEmpty()) {
                const auto targetFamily = [&index](const QList<core::Uuid> &refs) {
                    for (const core::Uuid &ref : refs) {
                        const auto addresses = index.addressesOf(ref);
                        if (!addresses || addresses->isEmpty())
                            continue;
                        return addresses->first().family();
                    }
                    return core::IpFamily::Invalid;
                };
                const core::IpFamily destinationFamily = targetFamily(rule->destinations);
                const core::IpFamily translatedFamily = targetFamily(targets);
                if (destinationFamily != core::IpFamily::Invalid
                    && translatedFamily != core::IpFamily::Invalid
                    && destinationFamily != translatedFamily) {
                    auto issue =
                        makeIssue(Severity::Error, codes::NatConflict,
                                  QStringLiteral("%1 translates %2 destinations to %3 addresses")
                                      .arg(label, core::ipFamilyName(destinationFamily),
                                           core::ipFamilyName(translatedFamily)));
                    issue.ruleId = rule->id;
                    issue.ruleNumber = natRuleNumber;
                    issue.hint = QStringLiteral("nftables cannot translate across address "
                                                "families; split the rule.");
                    report.add(std::move(issue));
                }
            }
        }

        // Two enabled NAT rules matching the same traffic with different translations
        // are a configuration conflict, not a preference.
        for (qsizetype i = 0; i < activeRules.size(); ++i) {
            for (qsizetype j = i + 1; j < activeRules.size(); ++j) {
                const domain::Rule &first = *activeRules.at(i);
                const domain::Rule &second = *activeRules.at(j);
                if (first.sources != second.sources || first.destinations != second.destinations
                    || first.services != second.services || first.nat.kind != second.nat.kind) {
                    continue;
                }
                if (first.nat.translatedDestinations == second.nat.translatedDestinations
                    && first.nat.translatedSources == second.nat.translatedSources) {
                    continue; // identical duplicate, reported by the duplicate check
                }
                auto issue = makeIssue(
                    Severity::Warning, codes::NatConflict,
                    QStringLiteral("%1 and %2 match the same traffic but translate differently")
                        .arg(ruleLabel(policy.globalRuleNumber(first.id), first),
                             ruleLabel(policy.globalRuleNumber(second.id), second)));
                issue.ruleId = second.id;
                issue.ruleNumber = policy.globalRuleNumber(second.id);
                issue.hint = QStringLiteral("Only the first matching rule applies; remove or "
                                            "narrow one of them.");
                report.add(std::move(issue));
            }
        }
    }

    // Duplicate and shadowed rules among enabled rules.
    for (qsizetype i = 0; i < active.size(); ++i) {
        for (qsizetype j = i + 1; j < active.size(); ++j) {
            const domain::Rule &earlier = *active.at(i).rule;
            const domain::Rule &later = *active.at(j).rule;
            const bool sameAction = earlier.action == later.action;
            if (!sameAction)
                continue;
            if (earlier.signature() == later.signature()) {
                auto issue = makeIssue(Severity::Warning, codes::DuplicateRule,
                                       QStringLiteral("%1 repeats %2 exactly")
                                           .arg(ruleLabel(active.at(j).number, later),
                                                ruleLabel(active.at(i).number, earlier)));
                issue.ruleId = later.id;
                issue.ruleNumber = active.at(j).number;
                issue.hint = QStringLiteral("Delete or merge the duplicate rule.");
                report.add(std::move(issue));
                continue;
            }
            const bool sourcesCover = covers(earlier.sources, later.sources);
            const bool destinationsCover = covers(earlier.destinations, later.destinations);
            const bool servicesCover = covers(earlier.services, later.services);
            if (sourcesCover && destinationsCover && servicesCover) {
                auto issue = makeIssue(Severity::Warning, codes::ShadowedRule,
                                       QStringLiteral("%1 is fully covered by earlier %2")
                                           .arg(ruleLabel(active.at(j).number, later),
                                                ruleLabel(active.at(i).number, earlier)));
                issue.ruleId = later.id;
                issue.ruleNumber = active.at(j).number;
                issue.hint = QStringLiteral("Move the rule above, narrow the earlier rule, or remove it.");
                report.add(std::move(issue));
            }
        }
    }

    // Unreachable tail after a terminal deny/reject of everything.
    bool terminated = false;
    int terminatedAt = 0;
    for (int i = 0; i < static_cast<int>(active.size()); ++i) {
        const domain::Rule &rule = *active.at(i).rule;
        if (terminated) {
            auto issue = makeIssue(Severity::Warning, codes::UnreachableRule,
                                   QStringLiteral("%1 can never match: rule %2 already handles all traffic")
                                       .arg(ruleLabel(active.at(i).number, rule),
                                            QString::number(terminatedAt)));
            issue.ruleId = rule.id;
            issue.ruleNumber = active.at(i).number;
            issue.hint = QStringLiteral("Re-order the rules or narrow the terminal rule.");
            report.add(std::move(issue));
            break;
        }
        if (rule.action != domain::RuleAction::Allow && isAnyRef(rule.sources)
            && isAnyRef(rule.destinations) && isAnyRef(rule.services)) {
            terminated = true;
            terminatedAt = active.at(i).number;
        }
    }

    // Backend capability checks.
    if (options.backend == domain::FirewallBackendKind::Ufw
        || options.backend == domain::FirewallBackendKind::Firewalld) {
        auto issue = makeIssue(Severity::Warning, codes::BackendUnsupported,
                               QStringLiteral("target uses %1, which Wulfwall manages only after "
                                              "converting to a native ruleset")
                                   .arg(domain::firewallBackendTable.labelOf(
                                       static_cast<int>(options.backend))));
        issue.policyId = policy.id;
        issue.hint = QStringLiteral("Deploy through the native nftables backend or disable %1 first.")
                         .arg(domain::firewallBackendTable.labelOf(static_cast<int>(options.backend)));
        report.add(std::move(issue));
    }

    // Docker published-port bypass: a host INPUT rule cannot protect a port that
    // Docker DNATs straight to a container.
    if (options.dockerPresent) {
        auto issue = makeIssue(Severity::Warning, codes::DockerBypass,
                               QStringLiteral("Docker is present on the target: published container "
                                              "ports are DNATed in the FORWARD path and are not "
                                              "governed by host INPUT rules"));
        issue.policyId = policy.id;
        issue.hint = QStringLiteral("Model published ports explicitly, or place the service behind "
                                    "the reverse proxy.");
        report.add(std::move(issue));
    }

    // SSH protection analysis. This is advisory: Wulfwall refuses to deploy an
    // SSH restriction without an armed rollback, so a warning here is a prompt to
    // review, not a silent policy change.
    for (const int port : options.managementPorts) {
        const auto ruleCoversPort = [&index, port](const domain::Rule &rule) {
            if (isAnyRef(rule.services))
                return true;
            for (const core::Uuid &serviceRef : rule.services) {
                const auto services = index.servicesOf(serviceRef);
                if (!services)
                    continue;
                const bool hit = std::any_of(services->cbegin(), services->cend(),
                                             [port](const domain::ServiceSpec &spec) {
                                                 return specCoversPort(spec, port);
                                             });
                if (hit)
                    return true;
            }
            return false;
        };

        // A port is reachable when an earlier enabled allow covers it, whatever its source
        // set: that is what the allow says. The dangerous shape is the opposite one -- a
        // deny covering the port that arrives before any allow does.
        bool portAllowed = false;
        bool terminatedFirst = false;
        for (const domain::Rule *rule : activeRules) {
            if (rule->action == domain::RuleAction::Allow) {
                if (ruleCoversPort(*rule))
                    portAllowed = true;
                continue;
            }
            if (ruleCoversPort(*rule) && isAnyRef(rule->sources) && !portAllowed) {
                terminatedFirst = true;
                break;
            }
        }
        // Every artefact the compiler emits starts with an allow for the management path,
        // before any policy rule, so a known path cannot be cut by a deny below it.
        const bool managementKept =
            !options.operatorAddresses.isEmpty() && options.managementPorts.contains(port);

        if (terminatedFirst && !managementKept) {
            auto issue = makeIssue(Severity::Critical, codes::SshLockout,
                                   QStringLiteral("management port %1 is denied before any rule "
                                                  "allows it; deploying would lock you out")
                                       .arg(port));
            issue.policyId = policy.id;
            issue.hint = QStringLiteral("Move the management allow above the deny, or restrict the "
                                        "deny's sources. Wulfwall also arms a rollback timer.");
            report.add(std::move(issue));
        } else if (!portAllowed && !managementKept) {
            auto issue = makeIssue(Severity::Warning, codes::SshExposure,
                                   QStringLiteral("no enabled rule allows management port %1")
                                       .arg(port));
            issue.policyId = policy.id;
            issue.hint = QStringLiteral("Add an explicit allow for your trusted management sources.");
            report.add(std::move(issue));
        }
    }
    for (const int port : options.sensitivePorts) {
        for (const domain::Rule *rule : activeRules) {
            if (rule->action != domain::RuleAction::Allow || !isAnyRef(rule->sources))
                continue;
            bool exposes = isAnyRef(rule->services);
            for (const core::Uuid &serviceRef : rule->services) {
                if (exposes)
                    break;
                const auto services = index.servicesOf(serviceRef);
                if (!services)
                    continue;
                exposes = std::any_of(services->cbegin(), services->cend(),
                                      [port](const domain::ServiceSpec &spec) {
                                          return specCoversPort(spec, port);
                                      });
            }
            if (!exposes)
                continue;
            auto issue = makeIssue(Severity::Warning, codes::PublicExposure,
                                   QStringLiteral("%1 allows port %2 from any source")
                                       .arg(ruleLabel(policy.globalRuleNumber(rule->id), *rule))
                                       .arg(port));
            issue.ruleId = rule->id;
            issue.ruleNumber = policy.globalRuleNumber(rule->id);
            issue.policyId = policy.id;
            issue.hint = QStringLiteral("If this port is not meant to be public, restrict its sources.");
            report.add(std::move(issue));
        }
    }

    return report;
}

} // namespace ww::validation
