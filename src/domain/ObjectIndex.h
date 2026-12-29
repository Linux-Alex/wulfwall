// Wulfwall — in-memory object index with group expansion.
//
// This is the single place where group nesting, cycle detection, dynamic
// resolution and service/address normalisation are implemented. The validation
// engine and the policy compiler both consume it, so a rule can never be
// compiled differently from how it is validated.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"
#include "core/Ids.h"
#include "core/Ip.h"
#include "domain/NetworkObject.h"
#include "domain/ServiceSpec.h"

#include <QHash>
#include <QSet>

namespace ww::domain {

class ObjectIndex {
public:
    ObjectIndex() = default;
    /// Takes a snapshot copy of the object set. Cheap enough for a few thousand
    /// objects and immune to concurrent repository reloads.
    explicit ObjectIndex(QList<NetworkObject> objects);

    [[nodiscard]] const QList<NetworkObject> &all() const { return m_objects; }
    [[nodiscard]] const NetworkObject *find(const core::Uuid &id) const;
    [[nodiscard]] bool contains(const core::Uuid &id) const { return find(id) != nullptr; }

    /// Expand an object into its leaf (non-group) members, depth first, keeping
    /// declaration order and dropping duplicates. Detects cycles.
    [[nodiscard]] core::Result<QList<const NetworkObject *>> flatten(const core::Uuid &id) const;

    /// Group ids that take part in a cycle, sorted for stable reporting.
    [[nodiscard]] QList<core::Uuid> cyclicGroups() const;
    /// True when adding candidate to groupId would create a cycle.
    [[nodiscard]] bool wouldCreateCycle(const core::Uuid &groupId, const core::Uuid &candidate) const;

    /// Address expressions contributed by an object (recursively for groups).
    /// Dynamic objects contribute their last resolved values.
    [[nodiscard]] core::Result<QList<core::AddressExpression>> addressesOf(const core::Uuid &id) const;
    [[nodiscard]] bool hasGeographicAddresses(const QList<core::Uuid> &ids) const;

    /// Service specs contributed by an object (recursively for groups).
    [[nodiscard]] core::Result<QList<ServiceSpec>> servicesOf(const core::Uuid &id) const;

    /// Interface names / zone names contributed by an object. Zone names are
    /// informational: only real interface objects can be matched with iifname.
    [[nodiscard]] core::Result<QStringList> zoneNamesOf(const core::Uuid &id) const;

    /// Names of the *interface* objects in a reference list. Zone objects are
    /// excluded because resolving a zone to its member interfaces is not implemented
    /// yet, and matching a zone label as if it were an interface name would silently
    /// match nothing.
    [[nodiscard]] core::Result<QStringList> interfaceNamesOf(const core::Uuid &id) const;

    /// Objects that (transitively) contain a given object.
    [[nodiscard]] QList<core::Uuid> parentsOf(const core::Uuid &id) const;

    /// Objects whose type or content makes them usable in a rule column.
    [[nodiscard]] static bool isAddressFieldCompatible(const NetworkObject &object);
    [[nodiscard]] static bool isServiceFieldCompatible(const NetworkObject &object);

    /// Names of the objects in a reference list, for messages.
    [[nodiscard]] QStringList namesOf(const QList<core::Uuid> &ids) const;

private:
    [[nodiscard]] core::Status flattenInto(const core::Uuid &id, QList<const NetworkObject *> &out,
                                           QSet<core::Uuid> &visited, int depth) const;

    QList<NetworkObject> m_objects;
    QHash<core::Uuid, qsizetype> m_index;
};

} // namespace ww::domain
