// Wulfwall — reusable network object.
// SPDX-License-Identifier: MIT
#include "domain/NetworkObject.h"

#include <QJsonArray>
#include <QRegularExpression>

namespace ww::domain {
namespace {

constexpr int kMaxNameLength = 128;

core::Status validateName(const QString &name)
{
    const QString trimmed = name.trimmed();
    if (trimmed.isEmpty())
        return core::fail(core::ErrorCode::ValidationFailure, QStringLiteral("name must not be empty"));
    if (trimmed.size() > kMaxNameLength) {
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("name must not exceed 128 characters"));
    }
    for (const QChar c : trimmed) {
        if (c.isPrint() == false)
            return core::fail(core::ErrorCode::ValidationFailure,
                              QStringLiteral("name contains a control character"));
    }
    return core::okStatus();
}

QStringList stringListFromJson(const QJsonValue &value)
{
    QStringList out;
    for (const QJsonValue &entry : value.toArray()) {
        const QString text = entry.toString();
        if (!text.isEmpty())
            out.append(text);
    }
    return out;
}

QJsonArray toJsonArray(const QStringList &values)
{
    QJsonArray array;
    for (const QString &value : values)
        array.append(value);
    return array;
}

} // namespace

core::Status NetworkObject::validate() const
{
    if (id.isNull())
        return core::fail(core::ErrorCode::InvalidArgument, QStringLiteral("object has no identifier"));
    const auto nameStatus = validateName(name);
    if (!nameStatus)
        return core::recontextualise(nameStatus.error(),
                                     QStringLiteral("Object \"%1\"").arg(name.trimmed()));
    const auto valueStatus = validateObjectValue(type, value);
    if (!valueStatus)
        return valueStatus;
    if (scope == ObjectScope::Node && nodeId.isNull()) {
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("node-specific object requires a node"),
                          objectTypeLabel(type) + QStringLiteral(" \"") + name.trimmed() + QStringLiteral("\""));
    }
    if (isGroup() && dynamicMode != DynamicMode::None && type != ObjectType::GroupDynamic) {
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("a static group cannot be dynamic"));
    }
    if (!isGroup() && dynamicMode != DynamicMode::None && type != ObjectType::Fqdn
        && type != ObjectType::DockerLabelSelector && type != ObjectType::DockerNetwork) {
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("this object type cannot be re-resolved automatically"));
    }
    return core::okStatus();
}

QString NetworkObject::displayValue() const
{
    if (isGroup())
        return QStringLiteral("%1 member(s)").arg(members.size());
    if (isGeographicType(type))
        return QStringLiteral("%1 · %2 prefixes").arg(value.section(QLatin1Char('\n'), 0, 0)).arg(value.count(QLatin1Char('\n')));
    const QString canonical = normalisedValue();
    return canonical.isEmpty() ? QStringLiteral("-") : canonical;
}

QString NetworkObject::displayLabel() const
{
    return QStringLiteral("%1 (%2)").arg(name.trimmed(), displayValue());
}

ObjectRef NetworkObject::toRef() const
{
    return ObjectRef{id, name.trimmed(), type, isGroup() ? QString() : isGeographicType(type) ? displayValue() : normalisedValue(), color};
}

QList<core::AddressExpression> NetworkObject::ownAddresses() const
{
    QList<core::AddressExpression> out;
    const QString text = normalisedValue();
    switch (type) {
    case ObjectType::GeoCountry:
    case ObjectType::GeoContinent: {
        const auto lines = QStringView(text).split(QLatin1Char('\n'));
        out.reserve(lines.size() - 1);
        for (qsizetype i = 1; i < lines.size(); ++i) {
            if (const auto expression = core::AddressExpression::parse(lines.at(i));
                expression && expression->kind() == core::AddressExpression::Kind::Cidr
                && expression->cidr().prefixLength() > 0) {
                out.append(*expression);
            }
        }
        break;
    }
    case ObjectType::Ipv4Host:
    case ObjectType::Ipv6Host:
    case ObjectType::Ipv4Subnet:
    case ObjectType::Ipv6Subnet:
    case ObjectType::IpRange:
    case ObjectType::DockerNetwork:
    case ObjectType::VpnNetwork:
        if (const auto expression = core::AddressExpression::parse(QStringView{text}))
            out.append(*expression);
        break;
    default:
        break;
    }
    return out;
}

QJsonObject NetworkObject::toJson() const
{
    QJsonObject json{
        {QStringLiteral("id"), core::uuidToString(id)},
        {QStringLiteral("type"), objectTypeKey(type)},
        {QStringLiteral("name"), name},
        {QStringLiteral("description"), description},
        {QStringLiteral("value"), value},
        {QStringLiteral("tags"), toJsonArray(tags)},
        {QStringLiteral("color"), color},
        {QStringLiteral("scope"), objectScopeTable.keyOf(static_cast<int>(scope))},
        {QStringLiteral("nodeId"), nodeId.isNull() ? QString() : core::uuidToString(nodeId)},
        {QStringLiteral("createdAt"), createdAt.toUTC().toString(Qt::ISODateWithMs)},
        {QStringLiteral("modifiedAt"), modifiedAt.toUTC().toString(Qt::ISODateWithMs)},
        {QStringLiteral("dynamicMode"), dynamicModeTable.keyOf(static_cast<int>(dynamicMode))},
        {QStringLiteral("refreshSeconds"), refreshSeconds},
        {QStringLiteral("allowUnresolved"), allowUnresolved},
    };
    if (isGroup()) {
        QJsonArray memberArray;
        for (const core::Uuid &memberId : members)
            memberArray.append(core::uuidToString(memberId));
        json.insert(QStringLiteral("members"), memberArray);
    }
    if (isDynamic()) {
        json.insert(QStringLiteral("resolution"),
                    QJsonObject{
                        {QStringLiteral("resolved"), resolution.resolved},
                        {QStringLiteral("resolvedAt"),
                         resolution.resolvedAt.toUTC().toString(Qt::ISODateWithMs)},
                        {QStringLiteral("values"), toJsonArray(resolution.values)},
                        {QStringLiteral("error"), resolution.error},
                    });
    }
    return json;
}

core::Result<NetworkObject> NetworkObject::fromJson(const QJsonObject &json)
{
    NetworkObject object;
    const QString idText = json.value(QStringLiteral("id")).toString();
    const auto id = core::uuidFromString(idText);
    if (!id)
        return core::fail(core::ErrorCode::ParseFailure,
                          QStringLiteral("invalid or missing object identifier \"%1\"").arg(idText));
    object.id = *id;

    const auto type = objectTypeFromKey(json.value(QStringLiteral("type")).toString());
    if (!type)
        return core::fail(core::ErrorCode::ParseFailure, QStringLiteral("unknown object type"));
    object.type = *type;

    object.name = json.value(QStringLiteral("name")).toString();
    object.description = json.value(QStringLiteral("description")).toString();
    object.value = json.value(QStringLiteral("value")).toString();
    object.tags = stringListFromJson(json.value(QStringLiteral("tags")));
    object.color = json.value(QStringLiteral("color")).toString();
    object.scope = static_cast<ObjectScope>(objectScopeTable.valueOf(
        json.value(QStringLiteral("scope")).toString(), static_cast<int>(ObjectScope::Global)));
    object.nodeId = core::uuidFromStringOrNil(json.value(QStringLiteral("nodeId")).toString());
    object.createdAt = QDateTime::fromString(json.value(QStringLiteral("createdAt")).toString(),
                                            Qt::ISODateWithMs);
    object.modifiedAt = QDateTime::fromString(json.value(QStringLiteral("modifiedAt")).toString(),
                                             Qt::ISODateWithMs);
    object.dynamicMode = static_cast<DynamicMode>(dynamicModeTable.valueOf(
        json.value(QStringLiteral("dynamicMode")).toString(), static_cast<int>(DynamicMode::None)));
    object.refreshSeconds = json.value(QStringLiteral("refreshSeconds")).toInt(3600);
    object.allowUnresolved = json.value(QStringLiteral("allowUnresolved")).toBool(true);

    for (const QJsonValue &entry : json.value(QStringLiteral("members")).toArray()) {
        if (const auto memberId = core::uuidFromString(entry.toString()))
            object.members.append(*memberId);
    }
    const QJsonObject resolution = json.value(QStringLiteral("resolution")).toObject();
    if (!resolution.isEmpty()) {
        object.resolution.resolved = resolution.value(QStringLiteral("resolved")).toBool();
        object.resolution.resolvedAt = QDateTime::fromString(
            resolution.value(QStringLiteral("resolvedAt")).toString(), Qt::ISODateWithMs);
        object.resolution.values = stringListFromJson(resolution.value(QStringLiteral("values")));
        object.resolution.error = resolution.value(QStringLiteral("error")).toString();
    }

    const auto status = object.validate();
    if (!status)
        return std::unexpected(status.error());
    return object;
}

QString summariseObjectTypes(const QList<ObjectType> &types)
{
    if (types.isEmpty())
        return QStringLiteral("0 objects");
    if (types.size() == 1)
        return objectTypeLabel(types.first());
    QStringList parts;
    parts.append(objectTypeLabel(types.first()));
    parts.append(QStringLiteral("+%1").arg(types.size() - 1));
    return parts.join(QStringLiteral(" "));
}

} // namespace ww::domain
