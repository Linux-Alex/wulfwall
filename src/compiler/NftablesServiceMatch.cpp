// SPDX-License-Identifier: MIT
#include "compiler/NftablesServiceMatch.h"

#include "domain/BuiltinObjects.h"

namespace ww::compiler {
namespace {

QString elementList(const QStringList &values)
{
    return QStringLiteral("{ %1 }").arg(values.join(QStringLiteral(", ")));
}

QString icmpMatch(QString spec, bool ipv6)
{
    if (ipv6) {
        if (spec == QStringLiteral("router-advertisement"))
            spec = QStringLiteral("nd-router-advert");
        else if (spec == QStringLiteral("router-solicitation"))
            spec = QStringLiteral("nd-router-solicit");
        else if (spec == QStringLiteral("redirect"))
            spec = QStringLiteral("nd-redirect");
        else if (spec == QStringLiteral("source-quench") || spec.startsWith(QStringLiteral("timestamp-")))
            return {};
    }
    if (spec == QStringLiteral("neighbour-solicitation")) {
        if (!ipv6)
            return {};
        spec = QStringLiteral("nd-neighbor-solicit");
    } else if (spec == QStringLiteral("neighbour-advertisement")) {
        if (!ipv6)
            return {};
        spec = QStringLiteral("nd-neighbor-advert");
    }

    const QString header = ipv6 ? QStringLiteral("icmpv6") : QStringLiteral("icmp");
    const qsizetype slash = spec.indexOf(QLatin1Char('/'));
    if (slash < 0)
        return QStringLiteral("%1 type %2").arg(header, spec);
    return QStringLiteral("%1 type %2 %1 code %3")
        .arg(header, spec.left(slash), spec.mid(slash + 1));
}

} // namespace

QStringList nftablesServiceMatches(const domain::ObjectIndex &index, const QList<core::Uuid> &refs,
                                   bool ipv6, QStringList &warnings, bool forPortTranslation)
{
    if (refs.isEmpty() || refs.contains(domain::anyObjectId())) {
        if (forPortTranslation)
            return {QStringLiteral("meta l4proto tcp"), QStringLiteral("meta l4proto udp")};
        return {QString()};
    }

    QStringList tcpPorts;
    QStringList udpPorts;
    QStringList icmpMatches;
    QStringList protocols;
    bool anyTcp = false;
    bool anyUdp = false;
    bool anyIcmp = false;
    for (const core::Uuid &ref : refs) {
        const auto specs = index.servicesOf(ref);
        if (!specs) {
            const QString problem = specs.error().toString();
            if (!warnings.contains(problem))
                warnings.append(problem);
            continue;
        }
        for (const domain::ServiceSpec &spec : *specs) {
            switch (spec.protocol) {
            case domain::ServiceProtocol::Any:
            case domain::ServiceProtocol::Tcp:
            case domain::ServiceProtocol::Udp: {
                const QString ports = spec.singlePort()
                    ? QString::number(spec.firstPort)
                    : QStringLiteral("%1-%2").arg(spec.firstPort).arg(spec.lastPort);
                if (spec.protocol != domain::ServiceProtocol::Udp) {
                    if (spec.isPortless())
                        anyTcp = true;
                    else if (!tcpPorts.contains(ports))
                        tcpPorts.append(ports);
                }
                if (spec.protocol != domain::ServiceProtocol::Tcp) {
                    if (spec.isPortless())
                        anyUdp = true;
                    else if (!udpPorts.contains(ports))
                        udpPorts.append(ports);
                }
                break;
            }
            case domain::ServiceProtocol::Icmp:
            case domain::ServiceProtocol::Icmpv6: {
                if (forPortTranslation || (spec.protocol == domain::ServiceProtocol::Icmpv6 && !ipv6))
                    break;
                if (spec.icmpSpec.isEmpty()) {
                    anyIcmp = true;
                    break;
                }
                const QString match = icmpMatch(spec.icmpSpec, ipv6);
                if (!match.isEmpty() && !icmpMatches.contains(match))
                    icmpMatches.append(match);
                break;
            }
            case domain::ServiceProtocol::Protocol: {
                QString protocol = spec.protocolName;
                if (protocol == QStringLiteral("tcp") || protocol == QStringLiteral("6")) {
                    anyTcp = true;
                    break;
                }
                if (protocol == QStringLiteral("udp") || protocol == QStringLiteral("17")) {
                    anyUdp = true;
                    break;
                }
                if (protocol == QStringLiteral("icmpv6"))
                    protocol = QStringLiteral("ipv6-icmp");
                if (!forPortTranslation && !protocol.isEmpty() && !protocols.contains(protocol))
                    protocols.append(protocol);
                break;
            }
            }
        }
    }

    QStringList matches;
    if (anyTcp)
        matches.append(QStringLiteral("meta l4proto tcp"));
    else if (!tcpPorts.isEmpty())
        matches.append(QStringLiteral("tcp dport %1").arg(elementList(tcpPorts)));
    if (anyUdp)
        matches.append(QStringLiteral("meta l4proto udp"));
    else if (!udpPorts.isEmpty())
        matches.append(QStringLiteral("udp dport %1").arg(elementList(udpPorts)));
    if (anyIcmp)
        matches.append(ipv6 ? QStringLiteral("meta l4proto ipv6-icmp") : QStringLiteral("meta l4proto icmp"));
    else
        matches.append(icmpMatches);
    if (!protocols.isEmpty())
        matches.append(QStringLiteral("meta l4proto %1").arg(elementList(protocols)));
    matches.removeDuplicates();
    return matches;
}

} // namespace ww::compiler
