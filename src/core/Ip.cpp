// Wulfwall — IP address, CIDR and range value types.
// SPDX-License-Identifier: MIT
#include "core/Ip.h"

#include <algorithm>
#include <cstring>
#include <limits>

namespace ww::core {
namespace {

using Bytes = std::array<std::uint8_t, 16>;

Bytes bytesFromV4(quint32 value)
{
    Bytes out{};
    out[10] = 0xff;
    out[11] = 0xff;
    out[12] = static_cast<std::uint8_t>((value >> 24) & 0xffU);
    out[13] = static_cast<std::uint8_t>((value >> 16) & 0xffU);
    out[14] = static_cast<std::uint8_t>((value >> 8) & 0xffU);
    out[15] = static_cast<std::uint8_t>(value & 0xffU);
    return out;
}

Bytes bytesFromV6(const QHostAddress &address)
{
    const Q_IPV6ADDR raw = address.toIPv6Address();
    Bytes out{};
    std::memcpy(out.data(), raw.c, out.size());
    return out;
}

/// True when both byte arrays agree on the first prefix bits.
bool prefixMatches(const Bytes &a, const Bytes &b, int prefix)
{
    int remaining = prefix;
    for (std::size_t i = 0; i < a.size() && remaining > 0; ++i) {
        const int bits = std::min(remaining, 8);
        const auto mask = static_cast<std::uint8_t>(0xffU << (8 - bits));
        if ((a[i] & mask) != (b[i] & mask))
            return false;
        remaining -= bits;
    }
    return true;
}

} // namespace

QString ipFamilyName(IpFamily family)
{
    switch (family) {
    case IpFamily::V4: return QStringLiteral("ipv4");
    case IpFamily::V6: return QStringLiteral("ipv6");
    case IpFamily::Invalid: break;
    }
    return QStringLiteral("invalid");
}

std::optional<IpAddress> IpAddress::parse(QStringView text, bool allowZone)
{
    QString trimmed = text.trimmed().toString();
    if (trimmed.isEmpty())
        return std::nullopt;
    // QHostAddress accepts forms we must not silently accept here.
    if (trimmed.contains(QLatin1Char('/')) || trimmed.contains(QLatin1Char(' ')))
        return std::nullopt;
    if (!allowZone && trimmed.contains(QLatin1Char('%')))
        return std::nullopt;

    const auto zonePos = trimmed.indexOf(QLatin1Char('%'));
    if (zonePos >= 0)
        trimmed = trimmed.left(zonePos);

    QHostAddress host;
    if (!host.setAddress(trimmed))
        return std::nullopt;

    IpAddress out;
    switch (host.protocol()) {
    case QAbstractSocket::IPv4Protocol:
        out.m_family = IpFamily::V4;
        out.m_bytes = bytesFromV4(host.toIPv4Address());
        return out;
    case QAbstractSocket::IPv6Protocol: {
        const Bytes raw = bytesFromV6(host);
        // ::ffff:a.b.c.d is an IPv4 address expressed in IPv6 form; normalise it
        // so that containment tests never compare a mapped address against a
        // plain IPv4 block (a classic source of silent policy bypasses).
        bool mapped = true;
        for (std::size_t i = 0; i < 10; ++i) {
            if (raw[i] != 0) {
                mapped = false;
                break;
            }
        }
        if (mapped && raw[10] == 0xff && raw[11] == 0xff) {
            out.m_family = IpFamily::V4;
            out.m_bytes = raw;
            return out;
        }
        out.m_family = IpFamily::V6;
        out.m_bytes = raw;
        return out;
    }
    default:
        return std::nullopt;
    }
}

IpAddress IpAddress::fromHostAddress(const QHostAddress &address)
{
    return parse(QStringView{address.toString()}).value_or(IpAddress{});
}

QHostAddress IpAddress::toHostAddress() const
{
    switch (m_family) {
    case IpFamily::V4: {
        const quint32 value = (static_cast<quint32>(m_bytes[12]) << 24)
            | (static_cast<quint32>(m_bytes[13]) << 16)
            | (static_cast<quint32>(m_bytes[14]) << 8)
            | static_cast<quint32>(m_bytes[15]);
        return QHostAddress(value);
    }
    case IpFamily::V6: {
        Q_IPV6ADDR raw{};
        std::memcpy(raw.c, m_bytes.data(), m_bytes.size());
        return QHostAddress(raw);
    }
    case IpFamily::Invalid: break;
    }
    return QHostAddress{};
}

QString IpAddress::toString() const
{
    if (!isValid())
        return {};
    return toHostAddress().toString();
}

bool IpAddress::isLoopback() const
{
    if (m_family == IpFamily::V4)
        return m_bytes[12] == 127;
    if (m_family != IpFamily::V6)
        return false;
    for (std::size_t i = 0; i < 15; ++i) {
        if (m_bytes[i] != 0)
            return false;
    }
    return m_bytes[15] == 1;
}

bool IpAddress::isUnspecified() const
{
    return std::all_of(m_bytes.begin(), m_bytes.end(), [](std::uint8_t b) { return b == 0; });
}

bool IpAddress::isLinkLocal() const
{
    if (m_family == IpFamily::V4)
        return m_bytes[12] == 169 && m_bytes[13] == 254;
    if (m_family == IpFamily::V6)
        return m_bytes[0] == 0xfe && (m_bytes[1] & 0xc0U) == 0x80U;
    return false;
}

bool IpAddress::isPrivate() const
{
    if (m_family == IpFamily::V4) {
        if (m_bytes[12] == 10)
            return true;
        if (m_bytes[12] == 172 && (m_bytes[13] & 0xf0U) == 16)
            return true;
        if (m_bytes[12] == 192 && m_bytes[13] == 168)
            return true;
        if (m_bytes[12] == 100 && (m_bytes[13] & 0xc0U) == 64)
            return true;
        return m_bytes[12] == 127;
    }
    if (m_family == IpFamily::V6)
        return (m_bytes[0] & 0xfeU) == 0xfcU;
    return false;
}

bool operator<(const IpAddress &a, const IpAddress &b)
{
    return compareAddresses(a, b) < 0;
}

int compareAddresses(const IpAddress &a, const IpAddress &b)
{
    if (a.family() != b.family())
        return static_cast<int>(a.family()) - static_cast<int>(b.family());
    if (a.bytes() == b.bytes())
        return 0;
    return a.bytes() < b.bytes() ? -1 : 1;
}

Cidr::Cidr(const IpAddress &network, int prefixLength)
    : m_network(network), m_prefix(prefixLength)
{
    if (!network.isValid())
        return;
    const int maxPrefix = network.family() == IpFamily::V4 ? 32 : 128;
    if (prefixLength < 0 || prefixLength > maxPrefix)
        return;
    m_valid = true;
}

std::optional<Cidr> Cidr::parse(QStringView text)
{
    const QString trimmed = text.trimmed().toString();
    if (trimmed.isEmpty())
        return std::nullopt;

    const auto slash = trimmed.indexOf(QLatin1Char('/'));
    if (slash < 0) {
        const auto host = IpAddress::parse(QStringView{trimmed});
        if (!host)
            return std::nullopt;
        return Cidr(*host, host->family() == IpFamily::V4 ? 32 : 128);
    }

    const auto host = IpAddress::parse(QStringView{trimmed.left(slash)});
    if (!host)
        return std::nullopt;
    bool ok = false;
    const int prefix = trimmed.mid(slash + 1).toInt(&ok);
    if (!ok)
        return std::nullopt;
    Cidr cidr(*host, prefix);
    if (!cidr.isValid())
        return std::nullopt;
    return cidr;
}

QString Cidr::toString() const
{
    if (!isValid())
        return {};
    return m_network.toString() + QLatin1Char('/') + QString::number(m_prefix);
}

bool Cidr::contains(const IpAddress &address) const
{
    if (!isValid() || !address.isValid() || address.family() != m_network.family())
        return false;
    // IPv4 bytes are stored ::ffff-mapped, so the first 96 bits are constant and
    // the prefix length applies to the trailing 32 bits.
    const int offset = family() == IpFamily::V4 ? 96 : 0;
    return prefixMatches(m_network.bytes(), address.bytes(), offset + m_prefix);
}

bool Cidr::overlaps(const Cidr &other) const
{
    if (!isValid() || !other.isValid() || other.family() != family())
        return false;
    // Same ::ffff-mapping offset as contains(): compare only the address bits.
    const int offset = family() == IpFamily::V4 ? 96 : 0;
    return prefixMatches(m_network.bytes(), other.m_network.bytes(),
                         offset + std::min(m_prefix, other.m_prefix));
}

quint64 Cidr::addressCount() const
{
    if (!isValid())
        return 0;
    const int totalBits = family() == IpFamily::V4 ? 32 : 128;
    const int hostBits = totalBits - m_prefix;
    if (hostBits >= 64)
        return std::numeric_limits<quint64>::max();
    return quint64{1} << hostBits;
}

bool Cidr::isHost() const
{
    return isValid() && m_prefix == (family() == IpFamily::V4 ? 32 : 128);
}

IpRange::IpRange(const IpAddress &first, const IpAddress &last)
    : m_first(first), m_last(last)
{
    if (!first.isValid() || !last.isValid() || first.family() != last.family())
        return;
    if (compareAddresses(first, last) > 0)
        return;
    m_valid = true;
}

std::optional<IpRange> IpRange::parse(QStringView text)
{
    const QString trimmed = text.trimmed().toString();
    const auto dash = trimmed.indexOf(QLatin1Char('-'));
    if (dash <= 0 || dash >= trimmed.size() - 1)
        return std::nullopt;
    const auto first = IpAddress::parse(QStringView{trimmed.left(dash)});
    const auto last = IpAddress::parse(QStringView{trimmed.mid(dash + 1)});
    if (!first || !last)
        return std::nullopt;
    IpRange range(*first, *last);
    if (!range.isValid())
        return std::nullopt;
    return range;
}

QString IpRange::toString() const
{
    if (!isValid())
        return {};
    return m_first.toString() + QLatin1Char('-') + m_last.toString();
}

bool IpRange::contains(const IpAddress &address) const
{
    if (!isValid() || !address.isValid() || address.family() != family())
        return false;
    return compareAddresses(address, m_first) >= 0 && compareAddresses(address, m_last) <= 0;
}

std::optional<AddressExpression> AddressExpression::parse(QStringView text)
{
    const QString trimmed = text.trimmed().toString();
    if (trimmed.isEmpty())
        return std::nullopt;

    if (trimmed.contains(QLatin1Char('-'))) {
        const auto range = IpRange::parse(QStringView{trimmed});
        if (!range)
            return std::nullopt;
        AddressExpression out;
        out.m_kind = Kind::Range;
        out.m_range = *range;
        return out;
    }
    if (trimmed.contains(QLatin1Char('/'))) {
        const auto cidr = Cidr::parse(QStringView{trimmed});
        if (!cidr)
            return std::nullopt;
        AddressExpression out;
        out.m_kind = Kind::Cidr;
        out.m_cidr = *cidr;
        return out;
    }
    const auto host = IpAddress::parse(QStringView{trimmed});
    if (!host)
        return std::nullopt;
    AddressExpression out;
    out.m_kind = Kind::Host;
    out.m_host = *host;
    return out;
}

IpFamily AddressExpression::family() const noexcept
{
    switch (m_kind) {
    case Kind::Host: return m_host.family();
    case Kind::Cidr: return m_cidr.family();
    case Kind::Range: return m_range.family();
    case Kind::Invalid: break;
    }
    return IpFamily::Invalid;
}

QString AddressExpression::toString() const
{
    switch (m_kind) {
    case Kind::Host: return m_host.toString();
    case Kind::Cidr: return m_cidr.toString();
    case Kind::Range: return m_range.toString();
    case Kind::Invalid: break;
    }
    return {};
}

bool AddressExpression::contains(const IpAddress &address) const
{
    switch (m_kind) {
    case Kind::Host: return m_host == address;
    case Kind::Cidr: return m_cidr.contains(address);
    case Kind::Range: return m_range.contains(address);
    case Kind::Invalid: break;
    }
    return false;
}

} // namespace ww::core
