// Wulfwall — NAT compiler.
// SPDX-License-Identifier: MIT
#include "compiler/NatCompiler.h"

#include "domain/BuiltinObjects.h"

#include <QSet>

#include <algorithm>

namespace ww::compiler {
namespace {

NatCompiler::Stats g_statistics;

QString quoteString(const QString &text)
{
    QString safe = text;
    safe.replace(QChar(0x22), QChar(0x27));
    safe.replace(QChar(0x5c), QChar(0x2f));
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

QString elementList(const QStringList &elements)
{
    return QStringLiteral("{ ") + elements.join(QStringLiteral(", ")) + QStringLiteral(" }");
}

/// Addresses of one family contributed by a reference list.
QStringList addressesOf(const domain::ObjectIndex &index, const QList<core::Uuid> &refs,
                        core::IpFamily family, QStringList &problems)
{
    QStringList out;
    for (const core::Uuid &ref : refs) {
        if (ref == domain::anyObjectId())
            continue;
        const auto addresses = index.addressesOf(ref);
        if (!addresses) {
            problems.append(addresses.error().toString());
            continue;
        }
        for (const core::AddressExpression &expression : *addresses) {
            if (expression.family() != family)
                continue;
            const QString text = expression.toString();
            if (!text.isEmpty() && !out.contains(text))
                out.append(text);
        }
    }
    return out;
}

/// Port (or port range) taken from the first translated service, if any.
QString translatedPort(const domain::ObjectIndex &index, const QList<core::Uuid> &refs)
{
    for (const core::Uuid &ref : refs) {
        const auto specs = index.servicesOf(ref);
        if (!specs || specs->isEmpty())
            continue;
        const domain::ServiceSpec &spec = specs->first();
        if (spec.isPortless())
            continue;
        if (spec.singlePort())
            return QString::number(spec.firstPort);
        return QStringLiteral("%1-%2").arg(spec.firstPort).arg(spec.lastPort);
    }
    return {};
}

QString serviceMatch(const domain::ObjectIndex &index, const QList<core::Uuid> &refs,
                     bool ipv6)
{
    if (refs.isEmpty() || refs.contains(domain::anyObjectId()))
        return {};
    QStringList tcpPorts;
    QStringList udpPorts;
    for (const core::Uuid &ref : refs) {
        const auto specs = index.servicesOf(ref);
        if (!specs)
            continue;
        for (const domain::ServiceSpec &spec : *specs) {
            const QString range = spec.singlePort()
                ? QString::number(spec.firstPort)
                : (spec.isPortless() ? QString()
                                     : QStringLiteral("%1-%2").arg(spec.firstPort).arg(spec.lastPort));
            if (spec.isPortless())
                continue;
            if (spec.protocol == domain::ServiceProtocol::Tcp
                || spec.protocol == domain::ServiceProtocol::Any) {
                if (!tcpPorts.contains(range))
                    tcpPorts.append(range);
            }
            if (spec.protocol == domain::ServiceProtocol::Udp
                || spec.protocol == domain::ServiceProtocol::Any) {
                if (!udpPorts.contains(range))
                    udpPorts.append(range);
            }
        }
    }
    // A NAT rule with both transports keeps them in separate statements only when
    // they differ; a shared range is written once as a protocol-free match.
    if (!tcpPorts.isEmpty() && tcpPorts == udpPorts)
        return QStringLiteral("th dport %1").arg(elementList(tcpPorts));
    if (!tcpPorts.isEmpty() && !udpPorts.isEmpty()) {
        // nftables matches one protocol per rule, so the caller emits two rules.
        return QStringLiteral("tcp dport %1").arg(elementList(tcpPorts));
    }
    if (!tcpPorts.isEmpty())
        return QStringLiteral("tcp dport %1").arg(elementList(tcpPorts));
    if (!udpPorts.isEmpty())
        return QStringLiteral("udp dport %1").arg(elementList(udpPorts));
    Q_UNUSED(ipv6);
    return {};
}

} // namespace

NatCompiler::Stats NatCompiler::statistics()
{
    return g_statistics;
}

core::Result<CompiledRuleset> NatCompiler::compile(const domain::Policy &policy,
                                                   const domain::ObjectIndex &index,
                                                   const CompileContext &context)
{
    if (policy.kind != domain::PolicyKind::Nat) {
        return core::fail(core::ErrorCode::Unsupported,
                          QStringLiteral("not a NAT policy"),
                          QStringLiteral("nat compiler"));
    }
    const auto policyStatus = policy.validate();
    if (!policyStatus)
        return std::unexpected(policyStatus.error());

    g_statistics = Stats{};
    CompiledRuleset ruleset;
    ruleset.backend = domain::FirewallBackendKind::Nftables;
    ruleset.fileName = QStringLiteral("wulfwall-nat.nft");
    ruleset.scopedOnly = true;

    QStringList header{
        QStringLiteral("# Wulfwall — generated NAT ruleset"),
        QStringLiteral("#"),
        QStringLiteral("# Node ............. %1").arg(context.nodeName.isEmpty()
                                                          ? QStringLiteral("(unassigned)")
                                                          : context.nodeName),
        QStringLiteral("# Policy ........... %1").arg(policy.name),
        QStringLiteral("# Revision ......... %1").arg(context.revisionNumber),
        QStringLiteral("# Generated ........ %1").arg(QDateTime::currentDateTimeUtc()
                                                            .toString(Qt::ISODate)),
        QStringLiteral("#"),
        QStringLiteral("# Only the Wulfwall-owned NAT tables are created. No ruleset is"),
        QStringLiteral("# flushed, so Docker's own NAT rules and any other translation"),
        QStringLiteral("# keep working."),
        QStringLiteral(""),
    };

    // Body per family, because a nat table serves one address family.
    QStringList bodyV4;
    QStringList bodyV6;
    QStringList preroutingV4;
    QStringList preroutingV6;
    QStringList postroutingV4;
    QStringList postroutingV6;

    int ruleNumber = 0;
    for (const domain::PolicySection &section : policy.sections) {
        for (const domain::Rule &rule : section.rules) {
            ++ruleNumber;
            if (!rule.enabled)
                continue;
            if (rule.nat.kind == domain::NatKind::None) {
                ++g_statistics.skippedRules;
                ruleset.warnings.append(
                    QStringLiteral("rule %1 \"%2\" has no translation kind and was skipped")
                        .arg(ruleNumber)
                        .arg(rule.name));
                continue;
            }
            if (rule.nat.kind == domain::NatKind::Masquerade
                && !rule.nat.translatedServices.isEmpty()) {
                ++g_statistics.skippedRules;
                ruleset.warnings.append(
                    QStringLiteral("rule %1: masquerade cannot translate ports; use source NAT")
                        .arg(ruleNumber));
                continue;
            }

            QStringList problems;
            const QString comment = sanitiseComment(
                rule.name.isEmpty() ? QStringLiteral("nat rule %1").arg(ruleNumber)
                                    : QStringLiteral("nat rule %1: %2").arg(ruleNumber).arg(rule.name));

            const bool destinationNat = rule.nat.kind == domain::NatKind::DestinationNat;
            const QList<core::Uuid> &targets = destinationNat ? rule.nat.translatedDestinations
                                                              : rule.nat.translatedSources;
            // Masquerade rewrites the source address implicitly, so it is the one
            // kind that needs no explicit target.
            const bool isMasquerade = rule.nat.kind == domain::NatKind::Masquerade;
            if (targets.isEmpty() && !isMasquerade) {
                ++g_statistics.skippedRules;
                ruleset.warnings.append(
                    QStringLiteral("rule %1 has no %2 address to translate to")
                        .arg(ruleNumber)
                        .arg(destinationNat ? QStringLiteral("destination")
                                            : QStringLiteral("source")));
                continue;
            }
            if (isMasquerade && !targets.isEmpty()) {
                ruleset.warnings.append(
                    QStringLiteral("rule %1 masquerades; the translated address is ignored")
                        .arg(ruleNumber));
            }

            // Interface: prerouting sees the ingress interface, postrouting the egress.
            QStringList interfaces;
            for (const core::Uuid &ref : rule.zones) {
                if (ref == domain::anyObjectId())
                    continue;
                const auto names = index.interfaceNamesOf(ref);
                if (!names)
                    continue;
                for (const QString &name : *names) {
                    if (!interfaces.contains(name))
                        interfaces.append(name);
                }
            }
            QStringList quotedInterfaces;
            for (const QString &name : interfaces)
                quotedInterfaces.append(quoteString(name));

            const QString portTranslation = translatedPort(index, rule.nat.translatedServices);
            const QString service = serviceMatch(index, rule.services, false);

            for (const core::IpFamily family : {core::IpFamily::V4, core::IpFamily::V6}) {
                if (family == core::IpFamily::V6 && !context.includeIpv6)
                    continue;
                const bool ipv6 = family == core::IpFamily::V6;
                const QStringList sources = addressesOf(index, rule.sources, family, problems);
                const QStringList destinations =
                    addressesOf(index, rule.destinations, family, problems);
                const QStringList translated = addressesOf(index, targets, family, problems);
                // A masquerade rule matches traffic instead of translating to a fixed
                // address, so it is emitted for every family its match can cover.
                const bool sourcesAnyRule =
                    rule.sources.isEmpty() || rule.sources.contains(domain::anyObjectId());
                const bool destinationsAnyRule = rule.destinations.isEmpty()
                    || rule.destinations.contains(domain::anyObjectId());
                if (isMasquerade) {
                    if (!sourcesAnyRule && sources.isEmpty())
                        continue;
                    if (!destinationsAnyRule && destinations.isEmpty())
                        continue;
                } else if (translated.isEmpty()) {
                    continue; // nothing of this family to translate to
                }

                QStringList statements;
                if (destinationNat && !quotedInterfaces.isEmpty())
                    statements.append(QStringLiteral("iifname %1").arg(elementList(quotedInterfaces)));
                if (!destinationNat && !quotedInterfaces.isEmpty())
                    statements.append(QStringLiteral("oifname %1").arg(elementList(quotedInterfaces)));
                if (!sources.isEmpty())
                    statements.append(QStringLiteral("%1 saddr %2")
                                          .arg(ipv6 ? QStringLiteral("ip6") : QStringLiteral("ip"),
                                               elementList(sources)));
                if (!destinations.isEmpty())
                    statements.append(QStringLiteral("%1 daddr %2")
                                          .arg(ipv6 ? QStringLiteral("ip6") : QStringLiteral("ip"),
                                               elementList(destinations)));
                if (!service.isEmpty())
                    statements.append(service);

                switch (rule.nat.kind) {
                case domain::NatKind::DestinationNat:
                    // One rule per target keeps the behaviour obvious; a set in
                    // "dnat to" would silently load-balance.
                    for (const QString &address : translated) {
                        QString target = address;
                        if (!portTranslation.isEmpty())
                            target += QLatin1Char(':') + portTranslation;
                        QStringList line = statements;
                        line.append(QStringLiteral("dnat to %1").arg(target));
                        (ipv6 ? preroutingV6 : preroutingV4)
                            .append(QStringLiteral("        # %1").arg(comment));
                        (ipv6 ? preroutingV6 : preroutingV4)
                            .append(QStringLiteral("        ") + line.join(QStringLiteral(" ")));
                        ++g_statistics.dnatRules;
                    }
                    break;
                case domain::NatKind::SourceNat:
                    for (const QString &address : translated) {
                        QString target = address;
                        if (!portTranslation.isEmpty())
                            target += QLatin1Char(':') + portTranslation;
                        QStringList line = statements;
                        line.append(QStringLiteral("snat to %1").arg(target));
                        (ipv6 ? postroutingV6 : postroutingV4)
                            .append(QStringLiteral("        # %1").arg(comment));
                        (ipv6 ? postroutingV6 : postroutingV4)
                            .append(QStringLiteral("        ") + line.join(QStringLiteral(" ")));
                        ++g_statistics.snatRules;
                    }
                    break;
                case domain::NatKind::Masquerade: {
                    QStringList line = statements;
                    line.append(QStringLiteral("masquerade"));
                    (ipv6 ? postroutingV6 : postroutingV4)
                        .append(QStringLiteral("        # %1").arg(comment));
                    (ipv6 ? postroutingV6 : postroutingV4)
                        .append(QStringLiteral("        ") + line.join(QStringLiteral(" ")));
                    ++g_statistics.masqueradeRules;
                    break;
                }
                case domain::NatKind::None:
                    break;
                }
                ruleset.emittedRuleIds.append(rule.id);
                ++ruleset.emittedRuleCount;
            }
            for (const QString &problem : problems) {
                if (!ruleset.warnings.contains(problem))
                    ruleset.warnings.append(problem);
            }
        }
    }

    const auto emitFamily = [&bodyV4, &bodyV6](bool ipv6, const QStringList &pre,
                                               const QStringList &post) {
        if (pre.isEmpty() && post.isEmpty())
            return;
        QStringList &body = ipv6 ? bodyV6 : bodyV4;
        body.append(QStringLiteral("table %1 %2 {")
                        .arg(ipv6 ? QStringLiteral("ip6") : QStringLiteral("ip"),
                             ipv6 ? QStringLiteral("ww_nat6") : QStringLiteral("ww_nat")));
        if (!pre.isEmpty()) {
            body.append(QStringLiteral("    chain prerouting {"));
            body.append(QStringLiteral("        type nat hook prerouting priority dstnat; policy accept;"));
            for (const QString &line : pre)
                body.append(line);
            body.append(QStringLiteral("    }"));
        }
        if (!post.isEmpty()) {
            body.append(QStringLiteral("    chain postrouting {"));
            body.append(QStringLiteral("        type nat hook postrouting priority srcnat; policy accept;"));
            for (const QString &line : post)
                body.append(line);
            body.append(QStringLiteral("    }"));
        }
        body.append(QStringLiteral("}"));
    };
    emitFamily(false, preroutingV4, postroutingV4);
    emitFamily(true, preroutingV6, postroutingV6);

    ruleset.content = header.join(QLatin1Char('\n'));
    if (!bodyV4.isEmpty())
        ruleset.content += bodyV4.join(QLatin1Char('\n')) + QLatin1Char('\n');
    if (!bodyV6.isEmpty())
        ruleset.content += bodyV6.join(QLatin1Char('\n')) + QLatin1Char('\n');
    if (ruleset.content.trimmed().isEmpty() || (bodyV4.isEmpty() && bodyV6.isEmpty())) {
        ruleset.content = header.join(QLatin1Char('\n'))
            + QStringLiteral("# No enabled NAT rule produced output.\n");
    }
    return ruleset;
}

} // namespace ww::compiler