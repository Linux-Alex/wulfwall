// Wulfwall — normalised service representation.
// SPDX-License-Identifier: MIT
#include "domain/ServiceSpec.h"

#include <QStringList>

namespace ww::domain {
namespace {

const char *protocolKey(ServiceProtocol protocol)
{
    switch (protocol) {
    case ServiceProtocol::Any: return "any";
    case ServiceProtocol::Tcp: return "tcp";
    case ServiceProtocol::Udp: return "udp";
    case ServiceProtocol::Icmp: return "icmp";
    case ServiceProtocol::Icmpv6: return "icmpv6";
    case ServiceProtocol::Protocol: return "proto";
    }
    return "any";
}

} // namespace

QString ServiceSpec::toString() const
{
    const QString proto = QString::fromLatin1(protocolKey(protocol));
    switch (protocol) {
    case ServiceProtocol::Icmp:
    case ServiceProtocol::Icmpv6:
        return icmpSpec.isEmpty() ? proto : proto + QLatin1Char('/') + icmpSpec;
    case ServiceProtocol::Protocol:
        return proto + QLatin1Char('/') + protocolName;
    case ServiceProtocol::Any:
    case ServiceProtocol::Tcp:
    case ServiceProtocol::Udp:
        break;
    }
    if (isPortless())
        return proto + QStringLiteral("/any");
    if (singlePort())
        return proto + QLatin1Char('/') + QString::number(firstPort);
    return proto + QLatin1Char('/') + QString::number(firstPort) + QLatin1Char('-')
        + QString::number(lastPort);
}

QString ServiceSpec::displayLabel() const
{
    switch (protocol) {
    case ServiceProtocol::Icmp:
    case ServiceProtocol::Icmpv6:
        return icmpSpec.isEmpty()
            ? QStringLiteral("ICMP any")
            : QStringLiteral("ICMP %1").arg(icmpSpec);
    case ServiceProtocol::Protocol:
        return QStringLiteral("protocol %1").arg(protocolName);
    case ServiceProtocol::Any:
    case ServiceProtocol::Tcp:
    case ServiceProtocol::Udp:
        break;
    }
    const QString proto = protocol == ServiceProtocol::Any ? QString()
        : protocol == ServiceProtocol::Tcp            ? QStringLiteral("TCP ")
                                                      : QStringLiteral("UDP ");
    if (isPortless())
        return proto.isEmpty() ? QStringLiteral("any service") : proto.trimmed() + QStringLiteral(" any");
    if (singlePort())
        return proto + QString::number(firstPort);
    return proto + QStringLiteral("%1-%2").arg(firstPort).arg(lastPort);
}

QStringList describeServiceSpecs(const QList<ServiceSpec> &specs)
{
    QStringList out;
    for (const ServiceSpec &spec : specs)
        out.append(spec.toString());
    return out;
}

} // namespace ww::domain
