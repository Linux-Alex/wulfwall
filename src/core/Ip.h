// Wulfwall — IP address, CIDR and range value types.
//
// All address handling goes through these types so validation, containment tests
// and policy compilation share exactly one implementation of the tricky parts
// (IPv6 compression, prefix masking, IPv4-mapped addresses, range order).
// SPDX-License-Identifier: MIT
#pragma once

#include <QHostAddress>
#include <QString>

#include <array>
#include <cstdint>
#include <optional>

namespace ww::core {

enum class IpFamily : std::uint8_t { Invalid = 0, V4 = 4, V6 = 6 };

[[nodiscard]] QString ipFamilyName(IpFamily family);

/// A single host address. Invalid by default; construct through parse().
class IpAddress {
public:
    IpAddress() = default;

    /// Accepts dotted-quad IPv4 and any RFC 4291 IPv6 textual form.
    /// Rejects zone ids (unless asked), CIDR suffixes and embedded whitespace.
    [[nodiscard]] static std::optional<IpAddress> parse(QStringView text, bool allowZone = false);
    [[nodiscard]] static IpAddress fromHostAddress(const QHostAddress &address);

    [[nodiscard]] bool isValid() const noexcept { return m_family != IpFamily::Invalid; }
    [[nodiscard]] IpFamily family() const noexcept { return m_family; }
    [[nodiscard]] QHostAddress toHostAddress() const;
    [[nodiscard]] QString toString() const;
    /// 16 normalized bytes; IPv4 is stored as ::ffff:a.b.c.d so that a single
    /// comparison routine serves both families.
    [[nodiscard]] const std::array<std::uint8_t, 16> &bytes() const noexcept { return m_bytes; }
    [[nodiscard]] bool isLoopback() const;
    [[nodiscard]] bool isLinkLocal() const;
    [[nodiscard]] bool isPrivate() const;
    [[nodiscard]] bool isUnspecified() const;

    friend bool operator==(const IpAddress &a, const IpAddress &b)
    {
        return a.m_family == b.m_family && a.m_bytes == b.m_bytes;
    }
    friend bool operator<(const IpAddress &a, const IpAddress &b);

private:
    IpFamily m_family{IpFamily::Invalid};
    std::array<std::uint8_t, 16> m_bytes{};
};

/// CIDR notation: a network address plus a prefix length.
class Cidr {
public:
    Cidr() = default;
    Cidr(const IpAddress &network, int prefixLength);

    /// Accepts "10.0.0.1" (implicit /32 or /128) and "10.0.0.0/8".
    [[nodiscard]] static std::optional<Cidr> parse(QStringView text);

    [[nodiscard]] bool isValid() const noexcept { return m_valid; }
    [[nodiscard]] IpFamily family() const noexcept { return m_network.family(); }
    [[nodiscard]] int prefixLength() const noexcept { return m_prefix; }
    [[nodiscard]] const IpAddress &network() const noexcept { return m_network; }
    [[nodiscard]] QString toString() const;
    [[nodiscard]] bool contains(const IpAddress &address) const;
    [[nodiscard]] bool overlaps(const Cidr &other) const;
    /// Number of addresses in the block, saturated at 2^64.
    [[nodiscard]] quint64 addressCount() const;
    [[nodiscard]] bool isHost() const;

    friend bool operator==(const Cidr &a, const Cidr &b)
    {
        return a.m_valid == b.m_valid && a.m_prefix == b.m_prefix && a.m_network == b.m_network;
    }

private:
    IpAddress m_network;
    int m_prefix{0};
    bool m_valid{false};
};

/// Inclusive address range, e.g. "10.0.0.10-10.0.0.20" or "2001:db8::1-2001:db8::ff".
class IpRange {
public:
    IpRange() = default;
    IpRange(const IpAddress &first, const IpAddress &last);

    [[nodiscard]] static std::optional<IpRange> parse(QStringView text);

    [[nodiscard]] bool isValid() const noexcept { return m_valid; }
    [[nodiscard]] IpFamily family() const noexcept { return m_first.family(); }
    [[nodiscard]] const IpAddress &first() const noexcept { return m_first; }
    [[nodiscard]] const IpAddress &last() const noexcept { return m_last; }
    [[nodiscard]] QString toString() const;
    [[nodiscard]] bool contains(const IpAddress &address) const;

private:
    IpAddress m_first;
    IpAddress m_last;
    bool m_valid{false};
};

/// Any address expression: one host, one CIDR block, or one range.
class AddressExpression {
public:
    enum class Kind : std::uint8_t { Invalid, Host, Cidr, Range };

    AddressExpression() = default;

    [[nodiscard]] static std::optional<AddressExpression> parse(QStringView text);

    [[nodiscard]] bool isValid() const noexcept { return m_kind != Kind::Invalid; }
    [[nodiscard]] Kind kind() const noexcept { return m_kind; }
    [[nodiscard]] IpFamily family() const noexcept;
    [[nodiscard]] QString toString() const;
    [[nodiscard]] bool contains(const IpAddress &address) const;

    [[nodiscard]] const IpAddress &host() const noexcept { return m_host; }
    [[nodiscard]] const Cidr &cidr() const noexcept { return m_cidr; }
    [[nodiscard]] const IpRange &range() const noexcept { return m_range; }

    friend bool operator==(const AddressExpression &a, const AddressExpression &b)
    {
        if (a.m_kind != b.m_kind)
            return false;
        switch (a.m_kind) {
        case Kind::Host: return a.m_host == b.m_host;
        case Kind::Cidr: return a.m_cidr == b.m_cidr;
        case Kind::Range:
            return a.m_range.first() == b.m_range.first() && a.m_range.last() == b.m_range.last();
        case Kind::Invalid: return true;
        }
        return false;
    }

private:
    Kind m_kind{Kind::Invalid};
    IpAddress m_host;
    Cidr m_cidr;
    IpRange m_range;
};

/// Compare two addresses for ordering; family first, then bytes.
[[nodiscard]] int compareAddresses(const IpAddress &a, const IpAddress &b);

} // namespace ww::core
