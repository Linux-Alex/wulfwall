// Wulfwall — network object type taxonomy.
//
// The type list is the contract between the object library, the policy editor,
// the validation engine and every firewall backend. Each type declares how its
// textual value must be validated, so an object can never be saved with content
// that a backend cannot express.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"
#include "domain/Enums.h"

#include <QString>

#include <optional>

namespace ww::domain {

enum class ObjectType : int {
    Ipv4Host = 0,
    Ipv6Host,
    Ipv4Subnet,
    Ipv6Subnet,
    IpRange,
    Fqdn,
    MacAddress,
    Interface,
    SecurityZone,
    DockerContainer,
    DockerNetwork,
    DockerLabelSelector,
    VpnPeer,
    VpnNetwork,
    TcpService,
    UdpService,
    IcmpService,
    PortRange,
    Protocol,
    Schedule,
    GroupStatic,
    GroupDynamic,
    /// Built-in wildcard object created once per database. It is the only type
    /// that may appear in every rule column, and it can never be deleted.
    Any,
    GeoCountry,
    GeoContinent,
};

inline constexpr int kObjectTypeCount = static_cast<int>(ObjectType::GeoContinent) + 1;

/// How the textual payload of an object type is interpreted and validated.
enum class ValueKind : int {
    None,        ///< Groups have no payload.
    Ipv4Host,
    Ipv6Host,
    Cidr,        ///< Family follows the object type.
    Range,       ///< Family follows the object type (or either for IpRange).
    Fqdn,
    Mac,
    IfName,
    ZoneName,
    Label,       ///< Docker label selector "key=value" or bare "key".
    Ref,         ///< Free-form reference (container name, network name, peer id).
    Port,        ///< A single TCP/UDP port.
    PortRange,   ///< "start-end".
    IcmpSpec,    ///< Empty, "type", "type/code" or a symbolic ICMP name.
    ProtoName,   ///< /etc/protocols name or a protocol number.
    ScheduleJson,///< {"always":true} or {"days":[1..7],"start":"HH:MM","end":"HH:MM"}.
    GeographicRanges, ///< Geographic code, followed by one IPv4 or IPv6 CIDR per line.
};

/// Stable lower-case key used in SQLite and JSON.
[[nodiscard]] QString objectTypeKey(ObjectType type);
[[nodiscard]] std::optional<ObjectType> objectTypeFromKey(const QString &key);
/// Translatable display label ("IPv4 subnet").
[[nodiscard]] QString objectTypeLabel(ObjectType type);
/// One-line explanation shown in the object editor and tooltips.
[[nodiscard]] QString objectTypeDescription(ObjectType type);
/// Category used to group the library tree and to filter valid drop targets.
[[nodiscard]] ObjectCategory objectTypeCategory(ObjectType type);
[[nodiscard]] ValueKind objectTypeValueKind(ObjectType type);
/// Icon resource name (without extension) used by the GUI icon provider.
[[nodiscard]] QString objectTypeIconName(ObjectType type);

/// True for objects Wulfwall creates itself and that operators cannot edit.
[[nodiscard]] inline bool isBuiltInObjectType(ObjectType type) { return type == ObjectType::Any; }

[[nodiscard]] bool isGroupType(ObjectType type);
[[nodiscard]] bool isAddressType(ObjectType type);
[[nodiscard]] inline bool isGeographicType(ObjectType type)
{
    return type == ObjectType::GeoCountry || type == ObjectType::GeoContinent;
}
[[nodiscard]] bool isServiceType(ObjectType type);
[[nodiscard]] bool isScheduleType(ObjectType type);
/// True when the object can appear in the Source/Destination columns.
[[nodiscard]] bool isAllowedInAddressField(ObjectType type);
/// True when the object can appear in the Service column.
[[nodiscard]] bool isAllowedInServiceField(ObjectType type);
/// True when the object can appear in the Interface/Zone column.
[[nodiscard]] bool isAllowedInZoneField(ObjectType type);

/// Validate the textual payload of an object. The returned error explains
/// exactly what is wrong and is safe to show to an operator.
[[nodiscard]] core::Status validateObjectValue(ObjectType type, const QString &value);

/// Canonicalise a value for a newly created object (trim, lower-case MAC, ...).
[[nodiscard]] QString normaliseObjectValue(ObjectType type, const QString &value);

/// Suggested value for a freshly created object of this type.
[[nodiscard]] QString objectValuePlaceholder(ObjectType type);

/// All object types in presentation order.
[[nodiscard]] QList<ObjectType> allObjectTypes();

/// Types that belong to a category, in presentation order.
[[nodiscard]] QList<ObjectType> objectTypesInCategory(ObjectCategory category);

} // namespace ww::domain
