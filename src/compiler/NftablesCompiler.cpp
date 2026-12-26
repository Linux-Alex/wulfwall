// Wulfwall — nftables compiler.
// SPDX-License-Identifier: MIT
#include "compiler/NftablesCompiler.h"

#include "domain/BuiltinObjects.h"

#include <QSet>

#include <algorithm>

namespace ww::compiler {
namespace {

QString quoteName(const QString &text)
{
    // nftables identifiers we generate are already restricted, but service and
    // interface names come from discovery. Escape defensively and never emit a
    // raw quote inside a quoted string.
    QString safe = text;
    safe.replace(QLatin1Char('"'), QLatin1Char('_'));
    safe.replace(QLatin1Char('\\'), QLatin1Char('_'));
    safe.replace(QLatin1Char(' '), QLatin1Char('_'));
    return QLatin1Char('"') + safe + QLatin1Char('"');
}

/// Quote a value for an nftables string literal, preserving spaces (they are
/// legal inside a quoted prefix) while removing anything that could break out.
QString quoteString(const QString &text)
{
    QString safe = text;
    safe.replace(QChar(0x22), QChar(0x27)); // double quote -> single quote
    safe.replace(QChar(0x5c), QChar(0x2f)); // backslash -> slash
    safe.remove(QChar(0x0a));
    safe.remove(QChar(0x0d));
    return QString(QChar(0x22)) + safe + QString(QChar(0x22));
}

QString sanitiseComment(const QString &text, int maxLength = 90)
{
    QString safe = text.simplified();
    safe.replace(QLatin1Char('"'), QLatin1Char('\''));
    if (safe.size() > maxLength)
        safe = safe.left(maxLength - 3) + QStringLiteral("...");
    return safe;
}

/// Address sets are grouped by family because an nftables set has a single type.
struct FamilySets {
    QStringList v4;
    QStringList v6;

    void add(const core::AddressExpression &expression)
    {
        const QString text = expression.toString();
        if (text.isEmpty())
            return;
        switch (expression.family()) {
        case core::IpFamily::V4:
            if (!v4.contains(text))
                v4.append(text);
            break;
        case core::IpFamily::V6:
            if (!v6.contains(text))
                v6.append(text);
            break;
        case core::IpFamily::Invalid:
            break;
        }
    }
    [[nodiscard]] bool empty() const { return v4.isEmpty() && v6.isEmpty(); }
};

/// Port matches grouped by transport protocol.
struct ServiceSets {
    QStringList tcpPorts;
    QStringList udpPorts;
    QStringList icmpTypes;
    QStringList protocols;
    bool anyTcp{false};
    bool anyUdp{false};

    void add(const domain::ServiceSpec &spec)
    {
        switch (spec.protocol) {
        case domain::ServiceProtocol::Any:
            if (spec.isPortless()) {
                anyTcp = true;
                anyUdp = true;
            } else {
                const QString range = spec.singlePort()
                    ? QString::number(spec.firstPort)
                    : QStringLiteral("%1-%2").arg(spec.firstPort).arg(spec.lastPort);
                if (!tcpPorts.contains(range))
                    tcpPorts.append(range);
                if (!udpPorts.contains(range))
                    udpPorts.append(range);
            }
            break;
        case domain::ServiceProtocol::Tcp:
            if (spec.isPortless()) {
                anyTcp = true;
            } else {
                const QString range = spec.singlePort()
                    ? QString::number(spec.firstPort)
                    : QStringLiteral("%1-%2").arg(spec.firstPort).arg(spec.lastPort);
                if (!tcpPorts.contains(range))
                    tcpPorts.append(range);
            }
            break;
        case domain::ServiceProtocol::Udp:
            if (spec.isPortless()) {
                anyUdp = true;
            } else {
                const QString range = spec.singlePort()
                    ? QString::number(spec.firstPort)
                    : QStringLiteral("%1-%2").arg(spec.firstPort).arg(spec.lastPort);
                if (!udpPorts.contains(range))
                    udpPorts.append(range);
            }
            break;
        case domain::ServiceProtocol::Icmp:
        case domain::ServiceProtocol::Icmpv6:
            if (!spec.icmpSpec.isEmpty() && !icmpTypes.contains(spec.icmpSpec))
                icmpTypes.append(spec.icmpSpec);
            break;
        case domain::ServiceProtocol::Protocol:
            if (!spec.protocolName.isEmpty() && !protocols.contains(spec.protocolName))
                protocols.append(spec.protocolName);
            break;
        }
    }

    [[nodiscard]] bool matchesEverything() const
    {
        return tcpPorts.isEmpty() && udpPorts.isEmpty() && icmpTypes.isEmpty()
            && protocols.isEmpty() && (anyTcp || anyUdp);
    }
    [[nodiscard]] bool empty() const
    {
        return tcpPorts.isEmpty() && udpPorts.isEmpty() && icmpTypes.isEmpty()
            && protocols.isEmpty() && !anyTcp && !anyUdp;
    }
};

QString setElementList(const QStringList &elements)
{
    return QStringLiteral("{ ") + elements.join(QStringLiteral(", ")) + QStringLiteral(" }");
}

/// The marker that ties an emitted rule to the policy rule that produced it. It is a
/// rule comment (so it is visible in "nft list ruleset"), not a file comment.
QString ruleMarker(const CompileContext &context, int ruleNumber)
{
    return QStringLiteral("%1:%2:%3").arg(context.logPrefix)
        .arg(context.tableSuffix)
        .arg(ruleNumber);
}

QString verdictFor(domain::RuleAction action)
{
    switch (action) {
    case domain::RuleAction::Allow: return QStringLiteral("accept");
    case domain::RuleAction::Deny: return QStringLiteral("drop");
    case domain::RuleAction::Reject: return QStringLiteral("reject");
    }
    return QStringLiteral("drop");
}

} // namespace

core::Status NftablesCompiler::structuralCheck(const QString &content)
{
    if (content.trimmed().isEmpty()) {
        return core::fail(core::ErrorCode::BackendFailure, QStringLiteral("empty ruleset"),
                          QStringLiteral("nftables compiler"));
    }
    if (!content.contains(QStringLiteral("table "))) {
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("ruleset declares no table"),
                          QStringLiteral("nftables compiler"));
    }
    if (content.count(QLatin1Char('{')) != content.count(QLatin1Char('}'))) {
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("unbalanced braces in generated ruleset"),
                          QStringLiteral("nftables compiler"));
    }
    if (content.contains(QStringLiteral("flush ruleset"))) {
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("generated ruleset must never flush the global ruleset"),
                          QStringLiteral("nftables compiler"));
    }
    return core::okStatus();
}

core::Result<CompiledRuleset> NftablesCompiler::compile(const domain::Policy &policy,
                                                        const domain::ObjectIndex &index,
                                                        const CompileContext &context)
{
    if (policy.kind != domain::PolicyKind::Access) {
        return core::fail(core::ErrorCode::Unsupported,
                          QStringLiteral("only access policies are compiled by this backend yet"),
                          QStringLiteral("nftables compiler"));
    }
    const auto policyStatus = policy.validate();
    if (!policyStatus)
        return std::unexpected(policyStatus.error());

    CompiledRuleset ruleset;
    ruleset.backend = domain::FirewallBackendKind::Nftables;
    ruleset.fileName = QStringLiteral("wulfwall-%1.nft").arg(context.tableSuffix);

    QStringList body;
    int setCounter = 0;
    int emitted = 0;

    QStringList header{
        QStringLiteral("# Wulfwall — generated nftables ruleset"),
        QStringLiteral("#"),
        QStringLiteral("# Node ............. %1").arg(context.nodeName.isEmpty()
                                                          ? QStringLiteral("(unassigned)")
                                                          : context.nodeName),
        QStringLiteral("# Policy ........... %1").arg(policy.name),
        QStringLiteral("# Revision ......... %1").arg(context.revisionNumber),
        QStringLiteral("# Generated ........ %1").arg(QDateTime::currentDateTimeUtc()
                                                            .toString(Qt::ISODate)),
        QStringLiteral("#"),
        QStringLiteral("# This file only creates the tables Wulfwall owns. It never flushes the"),
        QStringLiteral("# global ruleset, so Docker, systemd-networkd and third-party rules keep"),
        QStringLiteral("# working."),
        QStringLiteral("#"),
        QStringLiteral("# It assumes the tables it declares are absent: a deployment deletes them"),
        QStringLiteral("# first, which is what makes a redeployment replace rather than append."),
        QStringLiteral("# Loading the same file twice by hand duplicates every rule, so a boot"),
        QStringLiteral("# hook has to delete the owned tables before it runs \"nft -f\"."),
        QStringLiteral(""),
    };

    const QString tableName = QStringLiteral("ww_%1").arg(context.tableSuffix);
    body.append(QStringLiteral("table inet %1 {").arg(tableName));

    // Work out which family rules are needed. A rule whose sources and
    // destinations are both IPv4-only does not need an IPv6 counterpart.
    bool needV4 = true;
    bool needV6 = context.includeIpv6;
    if (!context.includeIpv6)
        needV6 = false;

    QStringList chainV4;
    QStringList chainV6;

    // Both chains are hooked at `input` in the same `inet` table, so each one sees every
    // packet and the order between them is not defined. Unqualified rules ("drop tcp dport
    // 22") would therefore match IPv4 traffic from the IPv6 chain and kill it. Each chain
    // returns immediately for the other family, which makes the two disjoint.
    chainV4.append(QStringLiteral("        meta nfproto ipv6 return"));
    chainV6.append(QStringLiteral("        meta nfproto ipv4 return"));

    // Two rules come before anything the policy says, and both are about not breaking a
    // working host: replies to connections it opened (a deny default would otherwise stop
    // name resolution, updates and live SSH sessions), and traffic over loopback (every
    // "127.0.0.1:port" service on the box talks to itself that way). They sit after the
    // family guard so neither chain sees the other family's packets.
    const QString establishedMarker = QStringLiteral("%1:%2:established")
                                           .arg(context.logPrefix, context.tableSuffix);
    const QString loopbackMarker = QStringLiteral("%1:%2:loopback")
                                       .arg(context.logPrefix, context.tableSuffix);
    for (QStringList *chain : {&chainV4, &chainV6}) {
        chain->append(QStringLiteral("        # established traffic for sessions this host opened"));
        chain->append(QStringLiteral("        ct state established,related counter accept comment %1")
                          .arg(quoteString(establishedMarker)));
        chain->append(QStringLiteral("        # loopback: the host talking to itself is never filtered"));
        chain->append(QStringLiteral("        iifname \"lo\" counter accept comment %1")
                          .arg(quoteString(loopbackMarker)));
    }

    // Management access comes first, before any policy rule, and it is part of the
    // artefact rather than a hidden default: a policy that denies everything still cannot
    // cut the connection Wulfwall uses to manage the machine.
    if (!context.managementSources.isEmpty() && context.managementPort > 0) {
        QStringList v4;
        QStringList v6;
        for (const QString &source : context.managementSources) {
            const auto parsed = core::IpAddress::parse(source);
            if (parsed && parsed->family() == core::IpFamily::V6)
                v6.append(source);
            else if (parsed)
                v4.append(source);
        }
        const QString note = QStringLiteral(
            "        # management access: Wulfwall's own path, kept open by construction");
        if (!v4.isEmpty()) {
            chainV4.append(note);
            chainV4.append(QStringLiteral("        ip saddr %1 tcp dport { %2 } counter accept")
                               .arg(setElementList(v4))
                               .arg(context.managementPort));
        }
        if (!v6.isEmpty()) {
            chainV6.append(note);
            chainV6.append(QStringLiteral("        ip6 saddr %1 tcp dport { %2 } counter accept")
                               .arg(setElementList(v6))
                               .arg(context.managementPort));
        }
    }

    int ruleNumber = 0;
    for (const domain::PolicySection &section : policy.sections) {
        for (const domain::Rule &rule : section.rules) {
            ++ruleNumber;
            if (!rule.enabled)
                continue;

            // Resolve every column through the index (groups, dynamic content).
            FamilySets sources;
            FamilySets destinations;
            ServiceSets services;
            QStringList zoneNames;

            const auto collectAddresses = [&index](const QList<core::Uuid> &refs,
                                                   FamilySets &target,
                                                   QStringList &problems) {
                for (const core::Uuid &ref : refs) {
                    if (ref == domain::anyObjectId())
                        continue;
                    const auto addresses = index.addressesOf(ref);
                    if (!addresses) {
                        problems.append(addresses.error().toString());
                        continue;
                    }
                    for (const core::AddressExpression &expression : *addresses)
                        target.add(expression);
                }
            };

            QStringList problems;
            collectAddresses(rule.sources, sources, problems);
            collectAddresses(rule.destinations, destinations, problems);
            for (const QString &problem : problems)
                ruleset.warnings.append(problem);

            const bool sourcesAny = rule.sources.isEmpty() || rule.sources.contains(domain::anyObjectId());
            const bool destinationsAny = rule.destinations.isEmpty()
                || rule.destinations.contains(domain::anyObjectId());
            const bool servicesAny = rule.services.isEmpty() || rule.services.contains(domain::anyObjectId());

            if (!servicesAny) {
                for (const core::Uuid &ref : rule.services) {
                    const auto specs = index.servicesOf(ref);
                    if (!specs) {
                        ruleset.warnings.append(specs.error().toString());
                        continue;
                    }
                    for (const domain::ServiceSpec &spec : *specs)
                        services.add(spec);
                }
            } else {
                domain::ServiceSpec anySpec;
                anySpec.protocol = domain::ServiceProtocol::Any;
                services.add(anySpec);
            }

            for (const core::Uuid &ref : rule.zones) {
                if (ref == domain::anyObjectId())
                    continue;
                const auto names = index.interfaceNamesOf(ref);
                if (!names) {
                    ruleset.warnings.append(names.error().toString());
                    continue;
                }
                for (const QString &name : *names) {
                    if (!zoneNames.contains(name))
                        zoneNames.append(name);
                }
            }

            const QString comment = sanitiseComment(
                rule.name.trimmed().isEmpty() ? QStringLiteral("rule %1").arg(ruleNumber)
                                              : QStringLiteral("rule %1: %2").arg(ruleNumber).arg(rule.name));

            // Emit one rule per address family that the rule can match.
            // A rule can only produce traffic for a family when every column that
            // is not "any" has at least one address in that family. Emitting an
            // IPv6 rule for a rule whose destination is IPv4-only would drop the
            // destination match and allow everything: never do that.
            const auto familyPossible = [&](bool ipv6Family) -> bool {
                const bool sourcesOk = sourcesAny
                    || !(ipv6Family ? sources.v6 : sources.v4).isEmpty();
                const bool destinationsOk = destinationsAny
                    || !(ipv6Family ? destinations.v6 : destinations.v4).isEmpty();
                return sourcesOk && destinationsOk;
            };
            const bool emitV4 = needV4 && familyPossible(false);
            const bool emitV6 = needV6 && familyPossible(true);

            const auto emitForFamily = [&](bool ipv6, QStringList &chain) {
                QStringList statements;
                // Traceability comment: its own line, so the rule itself is live.
                chain.append(QStringLiteral("        # %1").arg(comment));
                if (!context.interfaces.isEmpty()) {
                    QStringList quoted;
                    for (const QString &iface : context.interfaces)
                        quoted.append(quoteName(iface));
                    statements.append(QStringLiteral("iifname %1").arg(setElementList(quoted)));
                }
                if (!zoneNames.isEmpty()) {
                    QStringList quoted;
                    for (const QString &zone : zoneNames)
                        quoted.append(quoteName(zone));
                    statements.append(QStringLiteral("iifname %1").arg(setElementList(quoted)));
                }

                const auto emitAddress = [&](const FamilySets &sets, bool any, const QString &keyword4,
                                             const QString &keyword6) {
                    if (any)
                        return;
                    if (ipv6 && !sets.v6.isEmpty())
                        statements.append(QStringLiteral("%1 %2").arg(keyword6, setElementList(sets.v6)));
                    else if (!ipv6 && !sets.v4.isEmpty())
                        statements.append(QStringLiteral("%1 %2").arg(keyword4, setElementList(sets.v4)));
                };
                emitAddress(sources, sourcesAny, QStringLiteral("ip saddr"),
                            QStringLiteral("ip6 saddr"));
                emitAddress(destinations, destinationsAny, QStringLiteral("ip daddr"),
                            QStringLiteral("ip6 daddr"));

                // Ports are a layer-4 match and carry no address family, so they belong in
                // both chains. Emitting them only for IPv4 left every port-scoped rule in the
                // IPv6 chain with no match at all -- an unconditional accept for the whole
                // family, which is how a dual-stack host ends up wide open on v6.
                if (!services.tcpPorts.isEmpty() && !services.anyTcp) {
                    statements.append(QStringLiteral("tcp dport %1")
                                          .arg(setElementList(services.tcpPorts)));
                } else if (!services.anyTcp && services.tcpPorts.isEmpty()
                           && !services.udpPorts.isEmpty() && services.anyUdp) {
                    statements.append(QStringLiteral("tcp dport >= 0"));
                }
                if (!services.udpPorts.isEmpty() && !services.anyUdp) {
                    statements.append(QStringLiteral("udp dport %1")
                                          .arg(setElementList(services.udpPorts)));
                }
                if (!services.icmpTypes.isEmpty()) {
                    const QString keyword = ipv6 ? QStringLiteral("icmpv6 type") : QStringLiteral("icmp type");
                    statements.append(QStringLiteral("%1 %2")
                                          .arg(keyword, setElementList(services.icmpTypes)));
                }
                for (const QString &protocol : services.protocols) {
                    bool numeric = false;
                    const int number = protocol.toInt(&numeric);
                    if (numeric)
                        statements.append(QStringLiteral("ip protocol %1").arg(number));
                    else
                        statements.append(QStringLiteral("meta l4proto %1").arg(protocol));
                }

                const QString prefix = QStringLiteral("%1:%2:%3 ")
                                           .arg(context.logPrefix)
                                           .arg(context.tableSuffix)
                                           .arg(ruleNumber);
                if (rule.logging == domain::LogMode::Connections) {
                    chain.append(QStringLiteral("        %1 ct state new log prefix %2")
                                     .arg(statements.join(QLatin1Char(' ')),
                                          quoteString(prefix + QStringLiteral("new "))));
                }
                statements.append(QStringLiteral("counter"));
                switch (rule.logging) {
                case domain::LogMode::None:
                case domain::LogMode::Connections:
                    break;
                case domain::LogMode::Packets:
                case domain::LogMode::Both:
                    statements.append(QStringLiteral("log prefix %1").arg(quoteString(prefix)));
                    break;
                }
                statements.append(verdictFor(rule.action));
                // A rule comment survives into the kernel, unlike a file comment, so it is
                // what lets the operator and the verify stage find this exact rule in
                // "nft list ruleset". nftables requires the comment to be the last thing on
                // the line, after the verdict.
                statements.append(QStringLiteral("comment %1")
                                      .arg(quoteString(ruleMarker(context, ruleNumber))));
                chain.append(QStringLiteral("        ") + statements.join(QStringLiteral(" ")));
            };

            if (emitV4 || emitV6) {
                if (emitV4)
                    emitForFamily(false, chainV4);
                if (emitV6)
                    emitForFamily(true, chainV6);
                ruleset.emittedRuleIds.append(rule.id);
                ++emitted;
            }
        }
    }

    // Chains. The managed chain policy is accept and the final explicit rule
    // drops, so the default verdict is visible in the file and in the counters.
    const auto emitChain = [&](const QString &name, const QStringList &rules, bool ipv6) {
        body.append(QStringLiteral("    chain %1 {").arg(name));
        body.append(QStringLiteral("        type filter hook input priority filter; policy accept;"));
        // Replies to connections this host opened arrive on the input hook and match no
        // policy rule. Without this line a deny default drops them, which stops DNS,
        // package updates and live SSH sessions the moment the ruleset lands: a lockout
        // dressed up as a policy. The marker makes the line visible to the verify stage.
        body.append(QStringLiteral("        # %1 rules from policy \"%2\"")
                        .arg(ipv6 ? QStringLiteral("IPv6") : QStringLiteral("IPv4"), policy.name));
        for (const QString &line : rules)
            body.append(line);
        const QString defaultVerdict = verdictFor(context.defaultAction);
        const QString defaultMarker = QStringLiteral("%1:%2:default")
                                          .arg(context.logPrefix, context.tableSuffix);
        body.append(QStringLiteral("        # default action for unmatched traffic"));
        body.append(QStringLiteral("        limit rate 5/second burst 10 packets log prefix %1")
                        .arg(quoteString(defaultMarker + QLatin1Char(' '))));
        body.append(QStringLiteral("        counter %1 comment %2")
                        .arg(defaultVerdict, quoteString(defaultMarker)));
        body.append(QStringLiteral("    }"));
    };

    emitChain(QStringLiteral("input_v4"), chainV4, false);
    if (needV6)
        emitChain(QStringLiteral("input_v6"), chainV6, true);
    Q_UNUSED(setCounter);

    body.append(QStringLiteral("}"));

    ruleset.content = header.join(QLatin1Char('\n')) + body.join(QLatin1Char('\n')) + QLatin1Char('\n');
    ruleset.emittedRuleCount = emitted;
    return ruleset;
}

} // namespace ww::compiler
