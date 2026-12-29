// Wulfwall — in-memory object index with group expansion.
// SPDX-License-Identifier: MIT
#include "domain/ObjectIndex.h"

#include "domain/BuiltinObjects.h"

#include <algorithm>

namespace ww::domain {
namespace {

constexpr int kMaxGroupDepth = 32;

ServiceSpec parsePortSpec(ObjectType type, const QString &value)
{
    ServiceSpec spec;
    switch (type) {
    case ObjectType::TcpService: spec.protocol = ServiceProtocol::Tcp; break;
    case ObjectType::UdpService: spec.protocol = ServiceProtocol::Udp; break;
    case ObjectType::IcmpService:
        spec.protocol = ServiceProtocol::Icmp;
        spec.icmpSpec = value.trimmed().toLower();
        if (spec.icmpSpec == QStringLiteral("any"))
            spec.icmpSpec.clear();
        return spec;
    case ObjectType::Protocol:
        spec.protocol = ServiceProtocol::Protocol;
        spec.protocolName = value.trimmed().toLower();
        return spec;
    case ObjectType::PortRange: spec.protocol = ServiceProtocol::Any; break;
    default: return spec;
    }

    const auto dash = value.indexOf(QLatin1Char('-'));
    if (dash > 0) {
        spec.firstPort = value.left(dash).toInt();
        spec.lastPort = value.mid(dash + 1).toInt();
    } else {
        spec.firstPort = value.toInt();
        spec.lastPort = spec.firstPort;
    }
    return spec;
}

} // namespace

ObjectIndex::ObjectIndex(QList<NetworkObject> objects) : m_objects(std::move(objects))
{
    m_index.reserve(m_objects.size());
    for (qsizetype i = 0; i < m_objects.size(); ++i)
        m_index.insert(m_objects.at(i).id, i);
}

const NetworkObject *ObjectIndex::find(const core::Uuid &id) const
{
    const auto it = m_index.constFind(id);
    if (it == m_index.constEnd())
        return nullptr;
    return &m_objects.at(it.value());
}

core::Status ObjectIndex::flattenInto(const core::Uuid &id, QList<const NetworkObject *> &out,
                                      QSet<core::Uuid> &visited, int depth) const
{
    if (depth > kMaxGroupDepth) {
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("group nesting is deeper than the supported limit")
                              + QStringLiteral("; check for an unintended cycle"));
    }
    const NetworkObject *object = find(id);
    if (object == nullptr) {
        return core::fail(core::ErrorCode::NotFound,
                          QStringLiteral("referenced object does not exist: ")
                              + core::uuidToString(id));
    }
    if (!object->isGroup()) {
        if (!out.contains(object))
            out.append(object);
        return core::okStatus();
    }
    if (visited.contains(id)) {
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("group contains itself: ") + object->name);
    }
    visited.insert(id);
    for (const core::Uuid &memberId : object->members) {
        const auto status = flattenInto(memberId, out, visited, depth + 1);
        if (!status) {
            return core::recontextualise(status.error(),
                                         QStringLiteral("group \"") + object->name
                                             + QStringLiteral("\""));
        }
    }
    visited.remove(id);
    return core::okStatus();
}

core::Result<QList<const NetworkObject *>> ObjectIndex::flatten(const core::Uuid &id) const
{
    QList<const NetworkObject *> out;
    QSet<core::Uuid> visited;
    const auto status = flattenInto(id, out, visited, 0);
    if (!status)
        return std::unexpected(status.error());
    return out;
}

QList<core::Uuid> ObjectIndex::cyclicGroups() const
{
    QList<core::Uuid> cyclic;
    for (const NetworkObject &object : m_objects) {
        if (!object.isGroup())
            continue;
        QList<const NetworkObject *> ignored;
        QSet<core::Uuid> visited;
        if (!flattenInto(object.id, ignored, visited, 0))
            cyclic.append(object.id);
    }
    return cyclic;
}

bool ObjectIndex::wouldCreateCycle(const core::Uuid &groupId, const core::Uuid &candidate) const
{
    if (groupId == candidate)
        return true;
    QSet<core::Uuid> visited;
    QList<core::Uuid> pending{candidate};
    while (!pending.isEmpty()) {
        const core::Uuid current = pending.takeFirst();
        if (visited.contains(current))
            continue;
        visited.insert(current);
        const NetworkObject *object = find(current);
        if (object == nullptr || !object->isGroup())
            continue;
        for (const core::Uuid &memberId : object->members) {
            if (memberId == groupId)
                return true;
            pending.append(memberId);
        }
    }
    return false;
}

core::Result<QList<core::AddressExpression>> ObjectIndex::addressesOf(const core::Uuid &id) const
{
    if (id == anyObjectId())
        return QList<core::AddressExpression>{};
    auto leaves = flatten(id);
    if (!leaves)
        return std::unexpected(leaves.error());

    QList<core::AddressExpression> out;
    QSet<QString> seen;
    for (const NetworkObject *object : *leaves) {
        if (object->isDynamic()) {
            // Dynamic objects contribute exactly what was resolved, so a
            // deployment is always reproducible from the stored resolution.
            for (const QString &value : object->resolution.values) {
                if (const auto expression = core::AddressExpression::parse(QStringView{value})) {
                    out.append(*expression);
                    seen.insert(expression->toString());
                }
            }
            continue;
        }
        for (const core::AddressExpression &expression : object->ownAddresses()) {
            const auto key = expression.toString();
            if (!seen.contains(key)) {
                seen.insert(key);
                out.append(expression);
            }
        }
    }
    return out;
}

bool ObjectIndex::hasGeographicAddresses(const QList<core::Uuid> &ids) const
{
    for (const auto &id : ids) {
        const auto leaves = flatten(id);
        if (leaves && std::ranges::any_of(*leaves, [](const NetworkObject *object) {
                return isGeographicType(object->type);
            }))
            return true;
    }
    return false;
}

core::Result<QList<ServiceSpec>> ObjectIndex::servicesOf(const core::Uuid &id) const
{
    if (id == anyObjectId())
        return QList<ServiceSpec>{};
    auto leaves = flatten(id);
    if (!leaves)
        return std::unexpected(leaves.error());

    QList<ServiceSpec> out;
    for (const NetworkObject *object : *leaves) {
        if (!isServiceType(object->type))
            continue;
        const ServiceSpec spec = parsePortSpec(object->type, object->normalisedValue());
        if (!out.contains(spec))
            out.append(spec);
    }
    return out;
}

core::Result<QStringList> ObjectIndex::zoneNamesOf(const core::Uuid &id) const
{
    if (id == anyObjectId())
        return QStringList{};
    auto leaves = flatten(id);
    if (!leaves)
        return std::unexpected(leaves.error());
    QStringList out;
    for (const NetworkObject *object : *leaves) {
        switch (object->type) {
        case ObjectType::Interface:
        case ObjectType::SecurityZone:
        case ObjectType::DockerNetwork:
        case ObjectType::VpnNetwork:
            if (!out.contains(object->normalisedValue()))
                out.append(object->normalisedValue());
            break;
        default:
            break;
        }
    }
    return out;
}

core::Result<QStringList> ObjectIndex::interfaceNamesOf(const core::Uuid &id) const
{
    if (id == anyObjectId())
        return QStringList{};
    auto leaves = flatten(id);
    if (!leaves)
        return std::unexpected(leaves.error());
    QStringList out;
    for (const NetworkObject *object : *leaves) {
        if (object->type != ObjectType::Interface)
            continue;
        const QString name = object->normalisedValue();
        if (!name.isEmpty() && !out.contains(name))
            out.append(name);
    }
    return out;
}

QList<core::Uuid> ObjectIndex::parentsOf(const core::Uuid &id) const
{
    QList<core::Uuid> parents;
    for (const NetworkObject &object : m_objects) {
        if (object.isGroup() && object.members.contains(id))
            parents.append(object.id);
    }
    return parents;
}

bool ObjectIndex::isAddressFieldCompatible(const NetworkObject &object)
{
    return isAllowedInAddressField(object.type);
}

bool ObjectIndex::isServiceFieldCompatible(const NetworkObject &object)
{
    return isAllowedInServiceField(object.type);
}

QStringList ObjectIndex::namesOf(const QList<core::Uuid> &ids) const
{
    QStringList names;
    for (const core::Uuid &id : ids) {
        if (const NetworkObject *object = find(id))
            names.append(object->name);
        else
            names.append(core::uuidToString(id));
    }
    return names;
}

} // namespace ww::domain
