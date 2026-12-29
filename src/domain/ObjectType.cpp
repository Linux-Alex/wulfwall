// Wulfwall — network object type taxonomy.
// SPDX-License-Identifier: MIT
#include "domain/ObjectType.h"

#include "core/Ip.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QRegularExpression>
#include <QStringList>

#include <algorithm>

namespace ww::domain {
namespace {

const char *const kCtx = QT_TRANSLATE_NOOP("Wulfwall", "Object value");

struct TypeInfo {
    ObjectType type;
    const char *key;
    const char *label;
    const char *description;
    ObjectCategory category;
    ValueKind valueKind;
    const char *icon;
};

// Presentation order: addresses, then services, then schedules, then groups.
constexpr TypeInfo kTypes[] = {
    {ObjectType::Ipv4Host, "ipv4_host", QT_TRANSLATE_NOOP("Wulfwall", "IPv4 host"),
     QT_TRANSLATE_NOOP("Wulfwall", "A single IPv4 address, for example 10.20.30.40"),
     ObjectCategory::Address, ValueKind::Ipv4Host, "object-host"},
    {ObjectType::Ipv6Host, "ipv6_host", QT_TRANSLATE_NOOP("Wulfwall", "IPv6 host"),
     QT_TRANSLATE_NOOP("Wulfwall", "A single IPv6 address, for example 2001:db8::10"),
     ObjectCategory::Address, ValueKind::Ipv6Host, "object-host"},
    {ObjectType::Ipv4Subnet, "ipv4_subnet", QT_TRANSLATE_NOOP("Wulfwall", "IPv4 subnet"),
     QT_TRANSLATE_NOOP("Wulfwall", "An IPv4 network in CIDR notation, for example 10.20.30.0/24"),
     ObjectCategory::Address, ValueKind::Cidr, "object-subnet"},
    {ObjectType::Ipv6Subnet, "ipv6_subnet", QT_TRANSLATE_NOOP("Wulfwall", "IPv6 subnet"),
     QT_TRANSLATE_NOOP("Wulfwall", "An IPv6 network in CIDR notation, for example 2001:db8:20::/64"),
     ObjectCategory::Address, ValueKind::Cidr, "object-subnet"},
    {ObjectType::IpRange, "ip_range", QT_TRANSLATE_NOOP("Wulfwall", "IP address range"),
     QT_TRANSLATE_NOOP("Wulfwall", "An inclusive range, for example 10.0.0.10-10.0.0.20"),
     ObjectCategory::Address, ValueKind::Range, "object-range"},
    {ObjectType::Fqdn, "fqdn", QT_TRANSLATE_NOOP("Wulfwall", "FQDN"),
     QT_TRANSLATE_NOOP("Wulfwall", "A DNS name resolved by controlled refresh, never silently"),
     ObjectCategory::Address, ValueKind::Fqdn, "object-fqdn"},
    {ObjectType::MacAddress, "mac_address", QT_TRANSLATE_NOOP("Wulfwall", "MAC address"),
     QT_TRANSLATE_NOOP("Wulfwall", "A hardware address, for example 02:42:ac:11:00:02"),
     ObjectCategory::Address, ValueKind::Mac, "object-mac"},
    {ObjectType::Interface, "interface", QT_TRANSLATE_NOOP("Wulfwall", "Network interface"),
     QT_TRANSLATE_NOOP("Wulfwall", "A local interface name such as eth0, wg0 or br-1a2b3c"),
     ObjectCategory::Address, ValueKind::IfName, "object-interface"},
    {ObjectType::SecurityZone, "security_zone", QT_TRANSLATE_NOOP("Wulfwall", "Security zone"),
     QT_TRANSLATE_NOOP("Wulfwall", "A named zone grouping one or more interfaces or networks"),
     ObjectCategory::Address, ValueKind::ZoneName, "object-zone"},
    {ObjectType::DockerContainer, "docker_container", QT_TRANSLATE_NOOP("Wulfwall", "Docker container"),
     QT_TRANSLATE_NOOP("Wulfwall", "A container reference resolved through discovery"),
     ObjectCategory::Address, ValueKind::Ref, "object-container"},
    {ObjectType::DockerNetwork, "docker_network", QT_TRANSLATE_NOOP("Wulfwall", "Docker network"),
     QT_TRANSLATE_NOOP("Wulfwall", "A Docker network and its subnet as seen by the host"),
     ObjectCategory::Address, ValueKind::Cidr, "object-docker-network"},
    {ObjectType::DockerLabelSelector, "docker_label_selector",
     QT_TRANSLATE_NOOP("Wulfwall", "Docker label selector"),
     QT_TRANSLATE_NOOP("Wulfwall", "Containers matching a label such as com.example.role=web"),
     ObjectCategory::Address, ValueKind::Label, "object-label"},
    {ObjectType::VpnPeer, "vpn_peer", QT_TRANSLATE_NOOP("Wulfwall", "VPN peer"),
     QT_TRANSLATE_NOOP("Wulfwall", "A WireGuard peer identified by its public key or alias"),
     ObjectCategory::Address, ValueKind::Ref, "object-vpn-peer"},
    {ObjectType::VpnNetwork, "vpn_network", QT_TRANSLATE_NOOP("Wulfwall", "VPN network"),
     QT_TRANSLATE_NOOP("Wulfwall", "The address space of a WireGuard interface or peer group"),
     ObjectCategory::Address, ValueKind::Cidr, "object-vpn"},
    {ObjectType::TcpService, "tcp_service", QT_TRANSLATE_NOOP("Wulfwall", "TCP service"),
     QT_TRANSLATE_NOOP("Wulfwall", "A TCP port such as 443"),
     ObjectCategory::Service, ValueKind::Port, "object-service"},
    {ObjectType::UdpService, "udp_service", QT_TRANSLATE_NOOP("Wulfwall", "UDP service"),
     QT_TRANSLATE_NOOP("Wulfwall", "A UDP port such as 51820"),
     ObjectCategory::Service, ValueKind::Port, "object-service"},
    {ObjectType::IcmpService, "icmp_service", QT_TRANSLATE_NOOP("Wulfwall", "ICMP service"),
     QT_TRANSLATE_NOOP("Wulfwall", "An ICMP type (optionally type/code), empty means all"),
     ObjectCategory::Service, ValueKind::IcmpSpec, "object-icmp"},
    {ObjectType::PortRange, "port_range", QT_TRANSLATE_NOOP("Wulfwall", "Port range"),
     QT_TRANSLATE_NOOP("Wulfwall", "A range such as 8000-8100"),
     ObjectCategory::Service, ValueKind::PortRange, "object-range"},
    {ObjectType::Protocol, "protocol", QT_TRANSLATE_NOOP("Wulfwall", "IP protocol"),
     QT_TRANSLATE_NOOP("Wulfwall", "A protocol name such as gre or a number such as 47"),
     ObjectCategory::Service, ValueKind::ProtoName, "object-protocol"},
    {ObjectType::Schedule, "schedule", QT_TRANSLATE_NOOP("Wulfwall", "Schedule"),
     QT_TRANSLATE_NOOP("Wulfwall", "Days and hours during which a rule is active"),
     ObjectCategory::Schedule, ValueKind::ScheduleJson, "object-schedule"},
    {ObjectType::GroupStatic, "group_static", QT_TRANSLATE_NOOP("Wulfwall", "Static group"),
     QT_TRANSLATE_NOOP("Wulfwall", "A nestable group whose members are chosen by hand"),
     ObjectCategory::Group, ValueKind::None, "object-group"},
    {ObjectType::GroupDynamic, "group_dynamic", QT_TRANSLATE_NOOP("Wulfwall", "Dynamic group"),
     QT_TRANSLATE_NOOP("Wulfwall", "A group whose members are resolved from DNS or Docker"),
     ObjectCategory::Group, ValueKind::None, "object-group-dynamic"},
    {ObjectType::Any, "any", QT_TRANSLATE_NOOP("Wulfwall", "Any"),
     QT_TRANSLATE_NOOP("Wulfwall", "Built-in wildcard that matches every address and service"),
     ObjectCategory::Address, ValueKind::None, "object-any"},
    {ObjectType::GeoCountry, "geo_country", QT_TRANSLATE_NOOP("Wulfwall", "Country"),
     QT_TRANSLATE_NOOP("Wulfwall", "IPv4 and IPv6 prefixes registered for a country"),
     ObjectCategory::Geography, ValueKind::GeographicRanges, "object-fqdn"},
    {ObjectType::GeoContinent, "geo_continent", QT_TRANSLATE_NOOP("Wulfwall", "Continent"),
     QT_TRANSLATE_NOOP("Wulfwall", "IPv4 and IPv6 prefixes for countries in a continent"),
     ObjectCategory::Geography, ValueKind::GeographicRanges, "object-fqdn"},
};

constexpr std::size_t kTypeCount = sizeof(kTypes) / sizeof(kTypes[0]);

const TypeInfo &infoFor(ObjectType type)
{
    for (const TypeInfo &info : kTypes) {
        if (info.type == type)
            return info;
    }
    return kTypes[0];
}

} // namespace

QString objectTypeKey(ObjectType type) { return QString::fromUtf8(infoFor(type).key); }

std::optional<ObjectType> objectTypeFromKey(const QString &key)
{
    const QString needle = key.trimmed().toLower();
    for (const TypeInfo &info : kTypes) {
        if (needle == QString::fromUtf8(info.key))
            return info.type;
    }
    return std::nullopt;
}

QString objectTypeLabel(ObjectType type)
{
    return QString::fromUtf8(infoFor(type).label);
}

QString objectTypeDescription(ObjectType type)
{
    return QString::fromUtf8(infoFor(type).description);
}

ObjectCategory objectTypeCategory(ObjectType type) { return infoFor(type).category; }

ValueKind objectTypeValueKind(ObjectType type) { return infoFor(type).valueKind; }

QString objectTypeIconName(ObjectType type) { return QString::fromUtf8(infoFor(type).icon); }

bool isGroupType(ObjectType type) { return objectTypeCategory(type) == ObjectCategory::Group; }

bool isAddressType(ObjectType type)
{
    return objectTypeCategory(type) == ObjectCategory::Address || isGeographicType(type);
}

bool isServiceType(ObjectType type) { return objectTypeCategory(type) == ObjectCategory::Service; }

bool isScheduleType(ObjectType type) { return objectTypeCategory(type) == ObjectCategory::Schedule; }

bool isAllowedInAddressField(ObjectType type)
{
    return type == ObjectType::Any || isAddressType(type) || isGroupType(type);
}

bool isAllowedInServiceField(ObjectType type)
{
    return type == ObjectType::Any || isServiceType(type) || isGroupType(type);
}

bool isAllowedInZoneField(ObjectType type)
{
    switch (type) {
    case ObjectType::Any:
    case ObjectType::Interface:
    case ObjectType::SecurityZone:
    case ObjectType::VpnNetwork:
    case ObjectType::DockerNetwork:
    case ObjectType::GroupStatic:
    case ObjectType::GroupDynamic:
        return true;
    default:
        return false;
    }
}

QList<ObjectType> allObjectTypes()
{
    // Built-in types are excluded: operators never create them by hand.
    QList<ObjectType> out;
    out.reserve(static_cast<qsizetype>(kTypeCount));
    for (const TypeInfo &info : kTypes) {
        if (!isBuiltInObjectType(info.type))
            out.append(info.type);
    }
    return out;
}

QList<ObjectType> objectTypesInCategory(ObjectCategory category)
{
    QList<ObjectType> out;
    for (const TypeInfo &info : kTypes) {
        if (info.category == category)
            out.append(info.type);
    }
    return out;
}

namespace {

constexpr int kMaxValueLength = 512;
constexpr int kMaxFqdnLength = 253;
constexpr int kMaxLabelLength = 63;

bool allDigits(const QString &text)
{
    if (text.isEmpty())
        return false;
    for (const QChar c : text) {
        if (!c.isDigit())
            return false;
    }
    return true;
}

core::Status invalidValue(const QString &message, int type_, const QString &value)
{
    Q_UNUSED(type_);
    return core::fail(core::ErrorCode::ValidationFailure,
                      QStringLiteral("%1 (given: \"%2\")").arg(message, value.left(64)),
                      QString::fromUtf8(kCtx));
}

core::Status validatePortText(const QString &text, bool allowRange)
{
    if (allowRange) {
        const auto dash = text.indexOf(QLatin1Char('-'));
        if (dash > 0) {
            const QString first = text.left(dash);
            const QString last = text.mid(dash + 1);
            if (!allDigits(first) || !allDigits(last))
                return core::fail(core::ErrorCode::ValidationFailure,
                                  QStringLiteral("port range must be written as start-end"));
            bool ok1 = false;
            bool ok2 = false;
            const int start = first.toInt(&ok1);
            const int end = last.toInt(&ok2);
            if (!ok1 || !ok2 || start < 1 || end > 65535 || start > end)
                return core::fail(core::ErrorCode::ValidationFailure,
                                  QStringLiteral("port range must satisfy 1 <= start <= end <= 65535"));
            return core::okStatus();
        }
    }
    if (!allDigits(text))
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("port must be a number between 1 and 65535"));
    bool ok = false;
    const int port = text.toInt(&ok);
    if (!ok || port < 1 || port > 65535)
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("port must be between 1 and 65535"));
    return core::okStatus();
}

core::Status validateFqdn(const QString &text)
{
    if (text.size() > kMaxFqdnLength)
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("name is longer than 253 characters"));
    if (text.endsWith(QLatin1Char('.')))
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("write the name without a trailing dot"));
    const QStringList labels = text.split(QLatin1Char('.'));
    for (const QString &label : labels) {
        if (label.isEmpty())
            return core::fail(core::ErrorCode::ValidationFailure,
                              QStringLiteral("name contains an empty label"));
        if (label.size() > kMaxLabelLength)
            return core::fail(core::ErrorCode::ValidationFailure,
                              QStringLiteral("a label is longer than 63 characters"));
        if (label.startsWith(QLatin1Char('-')) || label.endsWith(QLatin1Char('-')))
            return core::fail(core::ErrorCode::ValidationFailure,
                              QStringLiteral("a label may not start or end with a hyphen"));
        for (const QChar c : label) {
            const bool ok = (c >= QLatin1Char('a') && c <= QLatin1Char('z'))
                || (c >= QLatin1Char('A') && c <= QLatin1Char('Z'))
                || (c >= QLatin1Char('0') && c <= QLatin1Char('9')) || c == QLatin1Char('-');
            if (!ok) {
                return core::fail(core::ErrorCode::ValidationFailure,
                                  QStringLiteral("invalid character \"%1\" in DNS name").arg(c));
            }
        }
    }
    return core::okStatus();
}

core::Status validateMac(const QString &text)
{
    // Colons and hyphens are both accepted; values are canonicalised to colons.
    static const QRegularExpression pattern(
        QStringLiteral("^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$"));
    if (!pattern.match(text).hasMatch()) {
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("MAC address must look like 02:42:ac:11:00:02"));
    }
    return core::okStatus();
}

core::Status validateIfName(const QString &text)
{
    if (text.isEmpty() || text.size() > 15)
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("interface name must be 1 to 15 characters"));
    for (const QChar c : text) {
        const bool ok = c.isLetterOrNumber() || c == QLatin1Char('_') || c == QLatin1Char('.')
            || c == QLatin1Char(':') || c == QLatin1Char('@') || c == QLatin1Char('-');
        if (!ok) {
            return core::fail(core::ErrorCode::ValidationFailure,
                              QStringLiteral("invalid character \"%1\" in interface name").arg(c));
        }
    }
    return core::okStatus();
}

core::Status validateZoneName(const QString &text)
{
    if (text.isEmpty() || text.size() > 64)
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("zone name must be 1 to 64 characters"));
    for (const QChar c : text) {
        const bool ok = c.isLetterOrNumber() || c == QLatin1Char(' ') || c == QLatin1Char('-')
            || c == QLatin1Char('_') || c == QLatin1Char('.') || c == QLatin1Char('/');
        if (!ok) {
            return core::fail(core::ErrorCode::ValidationFailure,
                              QStringLiteral("invalid character \"%1\" in zone name").arg(c));
        }
    }
    return core::okStatus();
}

core::Status validateLabelSelector(const QString &text)
{
    static const QRegularExpression pattern(
        QStringLiteral("^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}(=[A-Za-z0-9._/-]{0,128})?$"));
    if (!pattern.match(text).hasMatch()) {
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("label selector must be \"key\" or \"key=value\""));
    }
    return core::okStatus();
}

core::Status validateRef(const QString &text)
{
    if (text.isEmpty() || text.size() > 200)
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("reference must be 1 to 200 characters"));
    for (const QChar c : text) {
        if (c.isPrint() == false)
            return core::fail(core::ErrorCode::ValidationFailure,
                              QStringLiteral("reference contains a control character"));
    }
    return core::okStatus();
}

const QStringList &icmpTypeNames()
{
    static const QStringList names{
        QStringLiteral("echo-request"), QStringLiteral("echo-reply"),
        QStringLiteral("destination-unreachable"), QStringLiteral("time-exceeded"),
        QStringLiteral("parameter-problem"), QStringLiteral("source-quench"),
        QStringLiteral("timestamp-request"), QStringLiteral("timestamp-reply"),
        QStringLiteral("redirect"), QStringLiteral("router-advertisement"),
        QStringLiteral("router-solicitation"), QStringLiteral("neighbour-solicitation"),
        QStringLiteral("neighbour-advertisement"), QStringLiteral("any"),
    };
    return names;
}

core::Status validateIcmpSpec(const QString &text)
{
    if (text.isEmpty() || text.compare(QStringLiteral("any"), Qt::CaseInsensitive) == 0)
        return core::okStatus();
    const auto numberOk = [](const QString &value) {
        if (!allDigits(value))
            return false;
        bool ok = false;
        const int number = value.toInt(&ok);
        return ok && number >= 0 && number <= 255;
    };
    const auto slash = text.indexOf(QLatin1Char('/'));
    if (slash > 0) {
        if (!numberOk(text.left(slash)) || !numberOk(text.mid(slash + 1)))
            return core::fail(core::ErrorCode::ValidationFailure,
                              QStringLiteral("ICMP specification must be \"type/code\" with values 0 to 255"));
        return core::okStatus();
    }
    if (numberOk(text))
        return core::okStatus();
    if (icmpTypeNames().contains(text.toLower()))
        return core::okStatus();
    return core::fail(core::ErrorCode::ValidationFailure,
                      QStringLiteral("unknown ICMP type; use a number, type/code or a known name"));
}

core::Status validateProtoName(const QString &text)
{
    static const QStringList names{
        QStringLiteral("tcp"), QStringLiteral("udp"), QStringLiteral("icmp"),
        QStringLiteral("icmpv6"), QStringLiteral("gre"), QStringLiteral("esp"),
        QStringLiteral("ah"), QStringLiteral("sctp"), QStringLiteral("ospf"),
        QStringLiteral("igmp"), QStringLiteral("ipip"), QStringLiteral("vrrp"),
    };
    if (names.contains(text.toLower()))
        return core::okStatus();
    if (allDigits(text)) {
        bool ok = false;
        const int number = text.toInt(&ok);
        if (ok && number >= 0 && number <= 255)
            return core::okStatus();
    }
    return core::fail(core::ErrorCode::ValidationFailure,
                      QStringLiteral("protocol must be a known name or a number from 0 to 255"));
}

} // namespace

namespace {

core::Status validateClock(const QString &text)
{
    static const QRegularExpression pattern(QStringLiteral("^([01][0-9]|2[0-3]):[0-5][0-9]$"));
    if (!pattern.match(text).hasMatch())
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("times must use 24-hour HH:MM form"));
    return core::okStatus();
}

core::Status validateScheduleJson(const QString &text)
{
    QJsonParseError parseError{};
    const QJsonDocument doc = QJsonDocument::fromJson(text.toUtf8(), &parseError);
    if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("schedule must be a JSON object"));
    }
    const QJsonObject obj = doc.object();
    if (obj.value(QStringLiteral("always")).toBool(false))
        return core::okStatus();

    const QJsonValue daysValue = obj.value(QStringLiteral("days"));
    if (!daysValue.isArray() || daysValue.toArray().isEmpty()) {
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("schedule needs a non-empty \"days\" array (1=Monday)"));
    }
    for (const QJsonValue &entry : daysValue.toArray()) {
        const int day = entry.toInt(-1);
        if (!entry.isDouble() || day < 1 || day > 7) {
            return core::fail(core::ErrorCode::ValidationFailure,
                              QStringLiteral("schedule days must be integers 1 (Monday) to 7 (Sunday)"));
        }
    }
    const auto startStatus = validateClock(obj.value(QStringLiteral("start")).toString());
    if (!startStatus)
        return startStatus;
    const auto endStatus = validateClock(obj.value(QStringLiteral("end")).toString());
    if (!endStatus)
        return endStatus;
    if (obj.value(QStringLiteral("start")).toString() >= obj.value(QStringLiteral("end")).toString()) {
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("schedule start must be earlier than end"));
    }
    return core::okStatus();
}

} // namespace

core::Status validateObjectValue(ObjectType type, const QString &rawValue)
{
    const QString value = rawValue.trimmed();
    constexpr qsizetype maxGeographicSnapshot = 8 * 1024 * 1024;
    if (isGeographicType(type) && value.size() > maxGeographicSnapshot) {
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("geographic snapshot exceeds 8 million characters"), QString::fromUtf8(kCtx));
    }
    if (!isGeographicType(type) && value.size() > kMaxValueLength) {
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("value exceeds 512 characters"), QString::fromUtf8(kCtx));
    }

    switch (objectTypeValueKind(type)) {
    case ValueKind::None:
        return core::okStatus();
    case ValueKind::Ipv4Host: {
        const auto host = core::IpAddress::parse(QStringView{value});
        if (!host)
            return invalidValue(QStringLiteral("not a valid IPv4 address"), 0, value);
        if (host->family() != core::IpFamily::V4)
            return invalidValue(QStringLiteral("expected an IPv4 address"), 0, value);
        return core::okStatus();
    }
    case ValueKind::Ipv6Host: {
        const auto host = core::IpAddress::parse(QStringView{value});
        if (!host)
            return invalidValue(QStringLiteral("not a valid IPv6 address"), 0, value);
        if (host->family() != core::IpFamily::V6)
            return invalidValue(QStringLiteral("expected an IPv6 address"), 0, value);
        return core::okStatus();
    }
    case ValueKind::Cidr: {
        const auto cidr = core::Cidr::parse(QStringView{value});
        if (!cidr)
            return invalidValue(QStringLiteral("not a valid CIDR block"), 0, value);
        if (type == ObjectType::Ipv4Subnet && cidr->family() != core::IpFamily::V4)
            return invalidValue(QStringLiteral("expected an IPv4 subnet"), 0, value);
        if (type == ObjectType::Ipv6Subnet && cidr->family() != core::IpFamily::V6)
            return invalidValue(QStringLiteral("expected an IPv6 subnet"), 0, value);
        if (type == ObjectType::VpnNetwork) {
            // A VPN network must be a real block, not a single host.
            if (cidr->isHost())
                return invalidValue(QStringLiteral("a VPN network needs a prefix, for example /24"), 0, value);
        }
        return core::okStatus();
    }
    case ValueKind::Range: {
        const auto range = core::IpRange::parse(QStringView{value});
        if (!range)
            return invalidValue(QStringLiteral("not a valid IP range (start-end)"), 0, value);
        return core::okStatus();
    }
    case ValueKind::Fqdn:
        return validateFqdn(value);
    case ValueKind::Mac:
        return validateMac(value);
    case ValueKind::IfName:
        return validateIfName(value);
    case ValueKind::ZoneName:
        return validateZoneName(value);
    case ValueKind::Label:
        return validateLabelSelector(value);
    case ValueKind::Ref:
        return validateRef(value);
    case ValueKind::Port:
        return validatePortText(value, /*allowRange=*/false);
    case ValueKind::PortRange:
        return validatePortText(value, /*allowRange=*/true);
    case ValueKind::IcmpSpec:
        return validateIcmpSpec(value);
    case ValueKind::ProtoName:
        return validateProtoName(value);
    case ValueKind::ScheduleJson:
        return validateScheduleJson(value);
    case ValueKind::GeographicRanges: {
        const auto lines = QStringView(value).split(QLatin1Char('\n'));
        static const QRegularExpression countryCode(QStringLiteral(R"(^[A-Z]{2}$)"));
        if (lines.size() < 2 || !countryCode.matchView(lines.first()).hasMatch())
            return core::fail(core::ErrorCode::InvalidArgument, QStringLiteral("a geographic object needs a two-letter code and a range snapshot"));
        for (qsizetype i = 1; i < lines.size(); ++i) {
            const auto cidr = core::Cidr::parse(lines.at(i));
            if (!lines.at(i).contains(QLatin1Char('/')) || !cidr || cidr->prefixLength() == 0)
                return core::fail(core::ErrorCode::InvalidArgument, QStringLiteral("invalid geographic CIDR at line %1").arg(i + 1));
        }
        return core::okStatus();
    }
    }
    return core::okStatus();
}

QString normaliseObjectValue(ObjectType type, const QString &value)
{
    QString out = value.trimmed();
    switch (objectTypeValueKind(type)) {
    case ValueKind::Mac:
        out = out.toLower().replace(QLatin1Char('-'), QLatin1Char(':'));
        break;
    case ValueKind::Fqdn:
        out = out.toLower();
        break;
    case ValueKind::Ipv4Host:
    case ValueKind::Ipv6Host: {
        if (const auto host = core::IpAddress::parse(QStringView{out}))
            out = host->toString();
        break;
    }
    case ValueKind::Cidr: {
        if (const auto cidr = core::Cidr::parse(QStringView{out}))
            out = cidr->toString();
        break;
    }
    case ValueKind::Range: {
        if (const auto range = core::IpRange::parse(QStringView{out}))
            out = range->toString();
        break;
    }
    case ValueKind::ProtoName:
        out = out.toLower();
        break;
    case ValueKind::ScheduleJson: {
        QJsonParseError parseError{};
        const QJsonDocument doc = QJsonDocument::fromJson(out.toUtf8(), &parseError);
        if (parseError.error == QJsonParseError::NoError && doc.isObject())
            out = QString::fromUtf8(doc.toJson(QJsonDocument::Compact));
        break;
    }
    default:
        break;
    }
    return out;
}

QString objectValuePlaceholder(ObjectType type)
{
    switch (objectTypeValueKind(type)) {
    case ValueKind::None: return QStringLiteral("(members are listed below)");
    case ValueKind::Ipv4Host: return QStringLiteral("10.20.30.40");
    case ValueKind::Ipv6Host: return QStringLiteral("2001:db8::10");
    case ValueKind::Cidr:
        return type == ObjectType::Ipv6Subnet || type == ObjectType::VpnNetwork
            ? QStringLiteral("2001:db8:20::/64")
            : QStringLiteral("10.20.30.0/24");
    case ValueKind::Range: return QStringLiteral("10.0.0.10-10.0.0.20");
    case ValueKind::Fqdn: return QStringLiteral("intranet.example.com");
    case ValueKind::Mac: return QStringLiteral("02:42:ac:11:00:02");
    case ValueKind::IfName: return QStringLiteral("eth0");
    case ValueKind::ZoneName: return QStringLiteral("Office");
    case ValueKind::Label: return QStringLiteral("com.example.role=web");
    case ValueKind::Ref: return QStringLiteral("container-name");
    case ValueKind::Port: return QStringLiteral("443");
    case ValueKind::PortRange: return QStringLiteral("8000-8100");
    case ValueKind::IcmpSpec: return QStringLiteral("echo-request");
    case ValueKind::ProtoName: return QStringLiteral("gre");
    case ValueKind::ScheduleJson: return QStringLiteral("{\"always\":true}");
    case ValueKind::GeographicRanges: return QStringLiteral("SI\n192.0.2.0/24");
    }
    return {};
}

} // namespace ww::domain
