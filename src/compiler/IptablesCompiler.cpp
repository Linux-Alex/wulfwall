// Wulfwall — iptables-nft emitter.
// SPDX-License-Identifier: MIT
#include "compiler/IptablesCompiler.h"

#include "domain/BuiltinObjects.h"

#include <algorithm>

namespace ww::compiler {
namespace {

const QString kContext = QStringLiteral("iptables compiler");

/// One rule per address pair: iptables takes a single -s and a single -d. The cap keeps
/// a policy that references huge address lists from turning into an unreadable artefact;
/// when it is hit the operator is told, rather than the artefact growing silently.
constexpr int kMaxExpandedRules = 512;

/// iptables refuses a log prefix longer than 29 characters (kernel detail), so a prefix
/// is generated inside that budget.
constexpr int kMaxLogPrefix = 29;

QString sanitiseComment(const QString &text, int maxLength = 80)
{
    QString safe = text.simplified();
    safe.replace(QLatin1Char('"'), QLatin1Char('\''));
    if (safe.size() > maxLength)
        safe = safe.left(maxLength - 3) + QStringLiteral("...");
    return safe;
}

struct V4Sets {
    QStringList addresses;
    void add(const core::AddressExpression &expression)
    {
        if (expression.family() != core::IpFamily::V4)
            return;
        const QString text = expression.toString();
        if (!text.isEmpty() && !addresses.contains(text))
            addresses.append(text);
    }
};

struct ServiceSpecs {
    QStringList tcpPorts;
    QStringList udpPorts;
    QStringList icmpTypes;
    QStringList protocols;
    bool any{false};

    void add(const domain::ServiceSpec &spec)
    {
        const QString range = spec.singlePort()
            ? QString::number(spec.firstPort)
            : QStringLiteral("%1:%2").arg(spec.firstPort).arg(spec.lastPort);
        switch (spec.protocol) {
        case domain::ServiceProtocol::Any:
            if (spec.isPortless()) {
                any = true;
            } else {
                if (!tcpPorts.contains(range))
                    tcpPorts.append(range);
                if (!udpPorts.contains(range))
                    udpPorts.append(range);
            }
            break;
        case domain::ServiceProtocol::Tcp:
            if (spec.isPortless())
                any = true;
            else if (!tcpPorts.contains(range))
                tcpPorts.append(range);
            break;
        case domain::ServiceProtocol::Udp:
            if (spec.isPortless())
                any = true;
            else if (!udpPorts.contains(range))
                udpPorts.append(range);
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
    [[nodiscard]] bool empty() const
    {
        return tcpPorts.isEmpty() && udpPorts.isEmpty() && icmpTypes.isEmpty()
            && protocols.isEmpty() && !any;
    }
};

/// iptables multiport accepts at most 15 port-or-range entries per rule. A policy group
/// with more ports than that has to become several rules carrying the same comment, or
/// iptables-restore refuses the whole file with "too many ports specified" and nothing
/// is applied at all.
QList<ServiceSpecs> portChunks(const ServiceSpecs &services)
{
    constexpr int kMaxMultiport = 15;
    if (services.any
        || (services.tcpPorts.size() <= kMaxMultiport
            && services.udpPorts.size() <= kMaxMultiport)) {
        return {services};
    }
    // One variant per chunk and per protocol: mixing a port list with an ICMP type in one
    // rule would and-ed the two matches together, which is not what the policy said.
    QList<ServiceSpecs> chunks;
    for (qsizetype start = 0; start < services.tcpPorts.size(); start += kMaxMultiport) {
        ServiceSpecs chunk;
        chunk.tcpPorts = services.tcpPorts.mid(start, kMaxMultiport);
        chunks.append(chunk);
    }
    for (qsizetype start = 0; start < services.udpPorts.size(); start += kMaxMultiport) {
        ServiceSpecs chunk;
        chunk.udpPorts = services.udpPorts.mid(start, kMaxMultiport);
        chunks.append(chunk);
    }
    if (!services.icmpTypes.isEmpty() || !services.protocols.isEmpty()) {
        ServiceSpecs extra;
        extra.icmpTypes = services.icmpTypes;
        extra.protocols = services.protocols;
        chunks.append(extra);
    }
    if (chunks.isEmpty())
        chunks.append(services);
    return chunks;
}

QString verdictFor(domain::RuleAction action)
{
    switch (action) {
    case domain::RuleAction::Allow: return QStringLiteral("ACCEPT");
    case domain::RuleAction::Deny: return QStringLiteral("DROP");
    case domain::RuleAction::Reject: return QStringLiteral("REJECT");
    }
    return QStringLiteral("DROP");
}

/// The match part of a rule, shared by the LOG line and the verdict line of a logged rule.
QStringList matchParts(const ServiceSpecs &services, const QString &source,
                       const QString &destination, const QStringList &interfaces)
{
    QStringList parts{QStringLiteral("-A %1").arg(IptablesCompiler::chainName())};
    if (!interfaces.isEmpty()) {
        // Ifaces are validated names from discovery; iptables wants a comma separated list.
        parts << QStringLiteral("-i") << interfaces.join(QLatin1Char(','));
    }
    if (!source.isEmpty())
        parts << QStringLiteral("-s") << source;
    if (!destination.isEmpty())
        parts << QStringLiteral("-d") << destination;
    if (!services.tcpPorts.isEmpty()) {
        parts << QStringLiteral("-p") << QStringLiteral("tcp");
        if (services.tcpPorts.size() == 1)
            parts << QStringLiteral("--dport") << services.tcpPorts.first();
        else
            parts << QStringLiteral("-m") << QStringLiteral("multiport") << QStringLiteral("--dports")
                  << services.tcpPorts.join(QLatin1Char(','));
    } else if (!services.udpPorts.isEmpty()) {
        parts << QStringLiteral("-p") << QStringLiteral("udp");
        if (services.udpPorts.size() == 1)
            parts << QStringLiteral("--dport") << services.udpPorts.first();
        else
            parts << QStringLiteral("-m") << QStringLiteral("multiport") << QStringLiteral("--dports")
                  << services.udpPorts.join(QLatin1Char(','));
    }
    if (!services.protocols.isEmpty()) {
        parts << QStringLiteral("-p") << services.protocols.first();
    }
    if (!services.icmpTypes.isEmpty()) {
        parts << QStringLiteral("-p") << QStringLiteral("icmp") << QStringLiteral("--icmp-type")
              << services.icmpTypes.first();
    }
    return parts;
}

} // namespace

QString IptablesCompiler::chainName()
{
    return QStringLiteral("WW-INPUT");
}

QString IptablesCompiler::commentPrefix()
{
    return QStringLiteral("WULFWALL:");
}

QString IptablesCompiler::jumpRule()
{
    return QStringLiteral("-A INPUT -m comment --comment %1jump -j %2")
        .arg(commentPrefix(), chainName());
}

core::Status IptablesCompiler::structuralCheck(const QString &content)
{
    if (content.trimmed().isEmpty()) {
        return core::fail(core::ErrorCode::BackendFailure, QStringLiteral("empty ruleset"), kContext);
    }
    if (!content.contains(QStringLiteral("*filter")))
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("a restore file must open the filter table"), kContext);
    if (!content.contains(QStringLiteral(":%1 - [0:0]").arg(chainName())))
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("the managed chain %1 is not declared").arg(chainName()),
                          kContext);
    if (!content.contains(QStringLiteral("COMMIT")))
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("a restore file must end with COMMIT"), kContext);
    // The two ways to destroy somebody else's firewall from inside a restore file.
    if (content.contains(QStringLiteral("-F INPUT")) || content.contains(QStringLiteral("-X "))
        || content.contains(QStringLiteral("-P INPUT")) || content.contains(QStringLiteral("-F\n"))) {
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("generated rules must never flush or repolicy a built-in "
                                         "chain"),
                          kContext);
    }
    if (content.count(QStringLiteral("*filter")) != 1
        || content.count(QStringLiteral("COMMIT")) != 1) {
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("exactly one table section is expected"), kContext);
    }
    return core::okStatus();
}

core::Result<CompiledRuleset> IptablesCompiler::compile(const domain::Policy &policy,
                                                        const domain::ObjectIndex &index,
                                                        const CompileContext &context)
{
    if (policy.kind != domain::PolicyKind::Access) {
        return core::fail(core::ErrorCode::Unsupported,
                          QStringLiteral("only access policies are compiled by this backend"),
                          kContext);
    }
    const auto policyStatus = policy.validate();
    if (!policyStatus)
        return std::unexpected(policyStatus.error());

    CompiledRuleset ruleset;
    ruleset.backend = domain::FirewallBackendKind::IptablesNft;
    ruleset.fileName = QStringLiteral("wulfwall-%1.rules").arg(context.tableSuffix);

    QStringList body;
    body << QStringLiteral("*filter");
    body << QStringLiteral(":%1 - [0:0]").arg(chainName());
    // Only our own chain is emptied: this line is why the artefact is idempotent.
    body << QStringLiteral("-F %1").arg(chainName());
    // Replies to connections this host opened match no policy rule. Without this
    // line a deny default drops them and the host stops resolving names, fetching
    // updates and keeping its own SSH sessions alive.
    body << QStringLiteral("-A %1 -m conntrack --ctstate ESTABLISHED,RELATED "
                           "-m comment --comment %2established -j ACCEPT")
                .arg(chainName(), commentPrefix());
    // The host talking to itself over loopback: every "127.0.0.1:port" service on the
    // box depends on it, and a deny default would cut it.
    body << QStringLiteral("-A %1 -i lo -m comment --comment %2loopback -j ACCEPT")
                .arg(chainName(), commentPrefix());

    int ruleNumber = 0;
    int emitted = 0;
    int skippedIpv6 = 0;
    int truncated = 0;

    for (const domain::PolicySection &section : policy.sections) {
        for (const domain::Rule &rule : section.rules) {
            ++ruleNumber;
            if (!rule.enabled)
                continue;
            if (index.hasGeographicAddresses(rule.sources) || index.hasGeographicAddresses(rule.destinations)) {
                return core::fail(core::ErrorCode::Unsupported,
                                  QStringLiteral("geographic address sets require the nftables access-policy backend"), kContext);
            }

            V4Sets sources;
            V4Sets destinations;
            ServiceSpecs services;
            QStringList interfaces;
            bool anyV6Only = false;
            QStringList problems;

            const auto collect = [&](const QList<core::Uuid> &refs, V4Sets &target) {
                for (const core::Uuid &ref : refs) {
                    if (ref == domain::anyObjectId())
                        continue;
                    const auto addresses = index.addressesOf(ref);
                    if (!addresses) {
                        problems.append(addresses.error().toString());
                        continue;
                    }
                    for (const core::AddressExpression &expression : *addresses) {
                        if (expression.family() == core::IpFamily::V6)
                            anyV6Only = true;
                        target.add(expression);
                    }
                }
            };
            const bool sourcesAny =
                rule.sources.isEmpty() || rule.sources.contains(domain::anyObjectId());
            const bool destinationsAny =
                rule.destinations.isEmpty() || rule.destinations.contains(domain::anyObjectId());
            const bool servicesAny =
                rule.services.isEmpty() || rule.services.contains(domain::anyObjectId());
            collect(rule.sources, sources);
            collect(rule.destinations, destinations);
            for (const QString &problem : problems)
                ruleset.warnings.append(problem);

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
                    if (!interfaces.contains(name))
                        interfaces.append(name);
                }
            }

            // iptables cannot express an IPv6 rule at all. A rule that only has IPv6
            // addresses is skipped and counted; it is never widened to IPv4.
            if (!sourcesAny && sources.addresses.isEmpty()) {
                ++skippedIpv6;
                continue;
            }
            if (!destinationsAny && destinations.addresses.isEmpty()) {
                ++skippedIpv6;
                continue;
            }

            const QString comment = sanitiseComment(
                rule.name.trimmed().isEmpty()
                    ? QStringLiteral("%1rule %2").arg(commentPrefix()).arg(ruleNumber)
                    : QStringLiteral("%1%2: %3").arg(commentPrefix())
                          .arg(ruleNumber)
                          .arg(rule.name));

            bool ruleEmitted = false;
            const QStringList sourceList = sourcesAny ? QStringList{QString()}
                                                     : sources.addresses;
            const QStringList destinationList = destinationsAny ? QStringList{QString()}
                                                                : destinations.addresses;
            const bool logged = rule.logging != domain::LogMode::None;

            for (const QString &source : sourceList) {
                for (const QString &destination : destinationList) {
                    if (emitted >= kMaxExpandedRules) {
                        ++truncated;
                        continue;
                    }
                    // The comment carries the rule name, so it contains spaces: iptables
                    // needs it quoted, and sanitiseComment() has already removed quotes.
                    const QString quotedComment =
                        QLatin1Char('"') + comment + QLatin1Char('"');
                    for (const ServiceSpecs &chunk : portChunks(services)) {
                        QStringList parts = matchParts(chunk, source, destination, interfaces);
                        parts << QStringLiteral("-m") << QStringLiteral("comment")
                              << QStringLiteral("--comment") << quotedComment;
                        if (logged) {
                            // One target per rule in iptables, so a logged rule is two rules:
                            // the LOG line first, with the same match, then the verdict.
                            QString prefix =
                                QStringLiteral("%1:%2 ").arg(context.logPrefix).arg(ruleNumber);
                            if (prefix.size() > kMaxLogPrefix)
                                prefix = prefix.left(kMaxLogPrefix);
                            QStringList logParts = parts;
                            logParts << QStringLiteral("-j") << QStringLiteral("LOG")
                                     << QStringLiteral("--log-prefix") << prefix.trimmed();
                            body << logParts.join(QLatin1Char(' '));
                        }
                        parts << QStringLiteral("-j") << verdictFor(rule.action);
                        body << parts.join(QLatin1Char(' '));
                        ++emitted;
                        if (!ruleEmitted) {
                            ruleset.emittedRuleIds.append(rule.id);
                            ruleEmitted = true;
                        }
                    }
                }
            }
        }
    }

    // The default verdict is part of the artefact, not hidden in a chain policy: iptables
    // chains return to the caller, so the managed chain has to end with an explicit verdict
    // only when the operator asked for one. Deny is the default and is appended.
    body << QStringLiteral("-A %1 -m comment --comment %1default -j %2")
                .arg(chainName(), verdictFor(context.defaultAction));
    body << QStringLiteral("COMMIT");

    QStringList header{
        QStringLiteral("# Wulfwall — generated iptables-nft rules"),
        QStringLiteral("#"),
        QStringLiteral("# Node ............. %1").arg(context.nodeName.isEmpty()
                                                          ? QStringLiteral("(unassigned)")
                                                          : context.nodeName),
        QStringLiteral("# Policy ........... %1").arg(policy.name),
        QStringLiteral("# Revision ......... %1").arg(context.revisionNumber),
        QStringLiteral("# Generated ........ %1")
            .arg(QDateTime::currentDateTimeUtc().toString(Qt::ISODate)),
        QStringLiteral("#"),
        QStringLiteral("# Apply with: iptables-restore --noflush <this file>"),
        QStringLiteral("# Then make sure the jump exists exactly once:"),
        QStringLiteral("#   %1").arg(jumpRule()),
        QStringLiteral("#"),
        QStringLiteral("# Only the %1 chain is flushed. No built-in chain is touched and no "
                       "policy is")
            .arg(chainName()),
        QStringLiteral("# changed, so Docker rules and third-party rules keep working."),
        QStringLiteral("#"),
        QString(),
    };

    ruleset.content = header.join(QLatin1Char('\n')) + body.join(QLatin1Char('\n')) + QLatin1Char('\n');
    ruleset.emittedRuleCount = emitted;
    ruleset.scopedOnly = true;

    if (skippedIpv6 > 0) {
        ruleset.warnings.append(
            QStringLiteral("iptables cannot express IPv6: %1 rule(s) that only match IPv6 were "
                           "skipped, not widened. Use the nftables backend for dual-stack "
                           "hosts")
                .arg(skippedIpv6));
    }
    if (truncated > 0) {
        ruleset.warnings.append(
            QStringLiteral("%1 expanded rule(s) were dropped at the %2-rule cap; split the policy "
                           "or use the nftables backend")
                .arg(truncated)
                .arg(kMaxExpandedRules));
    }
    if (const auto checked = structuralCheck(ruleset.content); !checked)
        return std::unexpected(checked.error());
    return ruleset;
}

} // namespace ww::compiler
