// Wulfwall — NAT compiler.
// SPDX-License-Identifier: MIT
#include "compiler/NatCompiler.h"

#include "compiler/NftablesServiceMatch.h"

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
            if (index.hasGeographicAddresses(rule.sources) || index.hasGeographicAddresses(rule.destinations)
                || index.hasGeographicAddresses(rule.nat.translatedSources)
                || index.hasGeographicAddresses(rule.nat.translatedDestinations)) {
                return core::fail(core::ErrorCode::Unsupported,
                                  QStringLiteral("geographic address sets are supported in nftables access policies"));
            }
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
            const bool sourcesAny =
                rule.sources.isEmpty() || rule.sources.contains(domain::anyObjectId());
            const bool destinationsAny =
                rule.destinations.isEmpty() || rule.destinations.contains(domain::anyObjectId());

            for (const core::IpFamily family : {core::IpFamily::V4, core::IpFamily::V6}) {
                if (family == core::IpFamily::V6 && !context.includeIpv6)
                    continue;
                const bool ipv6 = family == core::IpFamily::V6;
                const QStringList sources = sourcesAny
                    ? QStringList{} : addressesOf(index, rule.sources, family, problems);
                const QStringList destinations = destinationsAny
                    ? QStringList{} : addressesOf(index, rule.destinations, family, problems);
                if ((!sourcesAny && sources.isEmpty()) || (!destinationsAny && destinations.isEmpty()))
                    continue;

                const QStringList translated = isMasquerade
                    ? QStringList{QString()} : addressesOf(index, targets, family, problems);
                if (translated.isEmpty())
                    continue;

                const QStringList services = nftablesServiceMatches(index, rule.services, ipv6, problems,
                                                                     !portTranslation.isEmpty());
                if (services.isEmpty())
                    continue;

                QStringList statements;
                if (!quotedInterfaces.isEmpty())
                    statements.append(QStringLiteral("%1 %2")
                                          .arg(destinationNat ? QStringLiteral("iifname")
                                                              : QStringLiteral("oifname"),
                                               elementList(quotedInterfaces)));
                const QString protocol = ipv6 ? QStringLiteral("ip6") : QStringLiteral("ip");
                if (!sources.isEmpty())
                    statements.append(QStringLiteral("%1 saddr %2").arg(protocol, elementList(sources)));
                if (!destinations.isEmpty())
                    statements.append(QStringLiteral("%1 daddr %2").arg(protocol, elementList(destinations)));

                QStringList &chain = destinationNat ? (ipv6 ? preroutingV6 : preroutingV4)
                                                   : (ipv6 ? postroutingV6 : postroutingV4);
                for (QString address : translated) {
                    if (!portTranslation.isEmpty()) {
                        if (ipv6)
                            address = QStringLiteral("[%1]").arg(address);
                        address += QLatin1Char(':') + portTranslation;
                    }
                    const QString translation = isMasquerade ? QStringLiteral("masquerade")
                        : QStringLiteral("%1 to %2")
                              .arg(destinationNat ? QStringLiteral("dnat") : QStringLiteral("snat"),
                                   address);
                    for (const QString &service : services) {
                        QStringList line = statements;
                        if (!service.isEmpty())
                            line.append(service);
                        line.append(translation);
                        chain.append(QStringLiteral("        # %1").arg(comment));
                        chain.append(QStringLiteral("        ") + line.join(QLatin1Char(' ')));
                        if (destinationNat)
                            ++g_statistics.dnatRules;
                        else if (isMasquerade)
                            ++g_statistics.masqueradeRules;
                        else
                            ++g_statistics.snatRules;
                    }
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
