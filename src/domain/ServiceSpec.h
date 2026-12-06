// Wulfwall — normalised service representation.
//
// A service object may be a TCP port, a UDP port, a port range, an ICMP type or a
// bare IP protocol. The compiler needs one shape for all of them, and it must be
// possible to say "this object does not constrain ports" as well as "port 0".
// SPDX-License-Identifier: MIT
#pragma once

#include <QString>
#include <QStringList>

namespace ww::domain {

enum class ServiceProtocol : int {
    Any = 0,      ///< Matches tcp and udp (a Forcepoint-style port range).
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Protocol,     ///< A bare IP protocol such as gre.
};

struct ServiceSpec {
    ServiceProtocol protocol{ServiceProtocol::Any};
    /// 0 means "any port"; a single port sets both fields to the same value.
    int firstPort{0};
    int lastPort{0};
    QString icmpSpec;     ///< Empty means all ICMP types.
    QString protocolName; ///< For ServiceProtocol::Protocol ("gre", "47", ...).

    [[nodiscard]] bool isPortless() const { return firstPort == 0 && lastPort == 0; }
    [[nodiscard]] bool singlePort() const { return firstPort != 0 && firstPort == lastPort; }
    /// "tcp/443", "udp/8000-8100", "icmp/echo-request", "proto/gre".
    [[nodiscard]] QString toString() const;
    /// Human label used in the GUI service column tooltip.
    [[nodiscard]] QString displayLabel() const;

    friend bool operator==(const ServiceSpec &a, const ServiceSpec &b)
    {
        return a.protocol == b.protocol && a.firstPort == b.firstPort && a.lastPort == b.lastPort
            && a.icmpSpec == b.icmpSpec && a.protocolName == b.protocolName;
    }
};

/// Parse the textual payload of a service object into normalised specs.
/// Returns an empty list for objects that carry no service semantics.
[[nodiscard]] QStringList describeServiceSpecs(const QList<ServiceSpec> &specs);

} // namespace ww::domain
