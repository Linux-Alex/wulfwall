// Wulfwall — persistence for network objects and group membership.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"
#include "core/Ids.h"
#include "database/Database.h"
#include "domain/BuiltinObjects.h"
#include "domain/NetworkObject.h"

#include <QHash>
#include <QString>

namespace ww::db {

/// One place an object is referenced. Produced by "Where used".
struct ObjectUsage {
    enum class Kind : int { Rule = 0, Group = 1 };

    Kind kind{Kind::Rule};
    /// For rules: the policy and rule identity.
    core::Uuid policyId;
    QString policyName;
    int ruleNumber{0};
    core::Uuid ruleId;
    QString ruleName;
    QString field;   ///< "Source", "Destination", "Service", "Interface / Zone", ...
    /// For groups: the containing group.
    core::Uuid groupId;
    QString groupName;

    [[nodiscard]] QString describe() const;
};

class ObjectRepository {
public:
    explicit ObjectRepository(Database &database) : m_database(database) {}

    /// Load every object, with group membership attached for group types.
    [[nodiscard]] core::Result<QList<domain::NetworkObject>> loadAll();

    [[nodiscard]] core::Result<domain::NetworkObject> findById(const core::Uuid &id);
    [[nodiscard]] core::Result<domain::NetworkObject> findByName(const QString &name);

    /// id -> {name, type, value, color}: what rule cells need to render chips.
    [[nodiscard]] core::Result<QHash<core::Uuid, domain::ObjectRef>> loadRefMap();

    [[nodiscard]] core::Status insert(const domain::NetworkObject &object);
    [[nodiscard]] core::Status update(const domain::NetworkObject &object);
    [[nodiscard]] core::Status remove(const core::Uuid &id);

    /// Replace the ordered member list of a group.
    [[nodiscard]] core::Status setGroupMembers(const core::Uuid &groupId,
                                               const QList<core::Uuid> &members);

    [[nodiscard]] core::Result<QList<ObjectUsage>> usages(const core::Uuid &id);

    /// Persist a fresh dynamic-object resolution.
    [[nodiscard]] core::Status updateResolution(const core::Uuid &id,
                                                const domain::ObjectResolution &resolution);

    /// True when the object is the built-in "Any" wildcard.
    [[nodiscard]] static bool isBuiltIn(const core::Uuid &id) { return id == domain::anyObjectId(); }

private:
    [[nodiscard]] core::Status writeMembers(const core::Uuid &groupId,
                                            const QList<core::Uuid> &members);

    Database &m_database;
};

} // namespace ww::db
