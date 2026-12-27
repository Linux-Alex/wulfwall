// Wulfwall — reusable network object.
//
// An object is addressed by UUID everywhere else in the system (rules, groups,
// compiler, policy diffs). Rules never copy an object's address content, so
// editing an object immediately affects every rule that references it - which is
// exactly the Forcepoint behaviour Wulfwall reproduces.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"
#include "core/Ids.h"
#include "core/Ip.h"
#include "domain/Enums.h"
#include "domain/ObjectType.h"

#include <QDateTime>
#include <QJsonObject>
#include <QString>
#include <QStringList>

namespace ww::domain {

/// Lightweight reference used when rendering rule cells and pickers without
/// loading full objects.
struct ObjectRef {
    core::Uuid id;
    QString name;
    ObjectType type{ObjectType::Ipv4Host};
    QString value;
    QString color;

    [[nodiscard]] bool isValid() const { return !id.isNull(); }
};

/// Resolution state of a dynamic object. The runtime values are stored so that a
/// deployment is always reproducible from what was actually resolved, and so
/// that a resolution failure is visible instead of silently emptying a group.
struct ObjectResolution {
    bool resolved{false};
    QDateTime resolvedAt;
    QStringList values;
    QString error;
    /// Incremented whenever the resolved content changes after a deployment, so
    /// the revision can be marked stale without deploying on its own.
    int generation{0};
};

class NetworkObject {
public:
    core::Uuid id;
    ObjectType type{ObjectType::Ipv4Host};
    QString name;
    QString description;
    QString value;
    QStringList tags;
    QString color;                    ///< Empty means "theme default".
    ObjectScope scope{ObjectScope::Global};
    core::Uuid nodeId;                ///< Set only when scope is Node.
    QDateTime createdAt;
    QDateTime modifiedAt;

    // Dynamic behaviour (FQDN, Docker selectors). Static objects leave these at
    // their defaults and are never re-resolved.
    DynamicMode dynamicMode{DynamicMode::None};
    int refreshSeconds{3600};
    bool allowUnresolved{true};
    ObjectResolution resolution;

    /// Group members, populated by the repository for group types only.
    QList<core::Uuid> members;

    [[nodiscard]] bool isGroup() const { return isGroupType(type); }
    [[nodiscard]] bool isDynamic() const { return dynamicMode != DynamicMode::None; }
    [[nodiscard]] bool isNodeSpecific() const { return scope == ObjectScope::Node; }
    [[nodiscard]] bool isAvailableOn(const core::Uuid &node) const
    {
        return !isNodeSpecific() || (!node.isNull() && nodeId == node);
    }
    [[nodiscard]] ObjectCategory category() const { return objectTypeCategory(type); }

    /// Validate type, name and value. Does not check group membership cycles or
    /// global name uniqueness: those need the repository and live in the
    /// validation engine.
    [[nodiscard]] core::Status validate() const;

    /// Canonicalised value as stored.
    [[nodiscard]] QString normalisedValue() const { return normaliseObjectValue(type, value); }

    /// Short text shown in rule cells and lists.
    [[nodiscard]] QString displayValue() const;
    /// "name (value)" for tooltips and CLI output.
    [[nodiscard]] QString displayLabel() const;

    [[nodiscard]] ObjectRef toRef() const;

    [[nodiscard]] QJsonObject toJson() const;
    [[nodiscard]] static core::Result<NetworkObject> fromJson(const QJsonObject &json);

    /// Address expressions contributed by this object itself (no group walk).
    /// FQDN and Docker objects contribute nothing until resolved.
    [[nodiscard]] QList<core::AddressExpression> ownAddresses() const;
};

/// Human readable summary of an object type list, e.g. "3 hosts, 1 group".
[[nodiscard]] QString summariseObjectTypes(const QList<ObjectType> &types);

} // namespace ww::domain
