// Wulfwall — persistence for network objects and group membership.
// SPDX-License-Identifier: MIT
#include "database/ObjectRepository.h"

#include "core/Logging.h"
#include "database/RowMapping.h"
#include "domain/Policy.h"

#include <QHash>
#include <QSqlError>
#include <QSqlQuery>

namespace ww::db {
namespace {

const QString kCtx = QStringLiteral("Network objects");

domain::NetworkObject objectFromRow(const SqlRow &row)
{
    domain::NetworkObject object;
    object.id = core::uuidFromStringOrNil(row.text("id"));
    object.type = domain::objectTypeFromKey(row.text("type")).value_or(domain::ObjectType::Ipv4Host);
    object.name = row.text("name");
    object.description = row.text("description");
    object.value = row.text("value");
    object.tags = row.stringList("tags");
    object.color = row.text("color");
    object.scope = static_cast<domain::ObjectScope>(
        domain::objectScopeTable.valueOf(row.text("scope"), 0));
    object.nodeId = core::uuidFromStringOrNil(row.text("node_id"));
    object.dynamicMode = static_cast<domain::DynamicMode>(
        domain::dynamicModeTable.valueOf(row.text("dynamic_mode"), 0));
    object.refreshSeconds = row.integer("refresh_seconds", 3600);
    object.allowUnresolved = row.flag("allow_unresolved", true);
    object.resolution.resolved = row.flag("resolution_resolved", false);
    object.resolution.resolvedAt = row.dateTime("resolution_at");
    object.resolution.values = row.stringList("resolution_values");
    object.resolution.error = row.text("resolution_error");
    object.createdAt = row.dateTime("created_at");
    object.modifiedAt = row.dateTime("modified_at");
    return object;
}

const QString kSelectColumns =
    QStringLiteral("id, type, name, description, value, tags, color, scope, node_id, dynamic_mode, "
                   "refresh_seconds, allow_unresolved, resolution_resolved, resolution_at, "
                   "resolution_values, resolution_error, created_at, modified_at");

} // namespace

QString ObjectUsage::describe() const
{
    if (kind == Kind::Group)
        return QStringLiteral("Member of group \"%1\"").arg(groupName);
    return QStringLiteral("%1 of rule %2 \"%3\" in policy \"%4\"")
        .arg(field, QString::number(ruleNumber), ruleName, policyName);
}

core::Result<QList<domain::NetworkObject>> ObjectRepository::loadAll()
{
    auto query = m_database.prepare(QStringLiteral("SELECT %1 FROM network_objects ORDER BY name COLLATE NOCASE")
                                        .arg(kSelectColumns),
                                    kCtx);
    if (!query)
        return std::unexpected(query.error());
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("load objects")));

    QList<domain::NetworkObject> objects;
    QHash<core::Uuid, qsizetype> indexById;
    while ((*query)->next())
        objects.append(objectFromRow(SqlRow(**query)));
    indexById.clear();
    indexById.reserve(objects.size());
    for (qsizetype i = 0; i < objects.size(); ++i)
        indexById.insert(objects.at(i).id, i);

    // Group membership in one pass so the library tree never issues N queries.
    QSqlQuery members(m_database.handle());
    if (!members.exec(QStringLiteral("SELECT group_id, member_id FROM group_members "
                                     "ORDER BY group_id, position"))) {
        return std::unexpected(queryError(members, QStringLiteral("load group members")));
    }
    while (members.next()) {
        const core::Uuid groupId = core::uuidFromStringOrNil(members.value(0).toString());
        const core::Uuid memberId = core::uuidFromStringOrNil(members.value(1).toString());
        const auto it = indexById.constFind(groupId);
        if (it == indexById.constEnd() || memberId.isNull())
            continue;
        objects[it.value()].members.append(memberId);
    }
    return objects;
}

core::Result<domain::NetworkObject> ObjectRepository::findById(const core::Uuid &id)
{
    auto query = m_database.prepare(
        QStringLiteral("SELECT %1 FROM network_objects WHERE id = :id").arg(kSelectColumns), kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(id));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("load object")));
    if (!(*query)->next())
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("object not found"), kCtx);

    domain::NetworkObject object = objectFromRow(SqlRow(**query));
    if (object.isGroup()) {
        QSqlQuery members(m_database.handle());
        members.prepare(QStringLiteral(
            "SELECT member_id FROM group_members WHERE group_id = :id ORDER BY position"));
        members.bindValue(QStringLiteral(":id"), core::uuidToString(id));
        if (!members.exec())
            return std::unexpected(queryError(members, QStringLiteral("load group members")));
        while (members.next()) {
            if (const auto memberId = core::uuidFromString(members.value(0).toString()))
                object.members.append(*memberId);
        }
    }
    return object;
}

core::Result<domain::NetworkObject> ObjectRepository::findByName(const QString &name)
{
    auto query = m_database.prepare(
        QStringLiteral("SELECT %1 FROM network_objects WHERE name = :name COLLATE NOCASE "
                       "AND scope = 'global'")
            .arg(kSelectColumns),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":name"), name.trimmed());
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("load object by name")));
    if (!(*query)->next())
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("object not found"), kCtx);
    return findById(core::uuidFromStringOrNil((*query)->value(0).toString()));
}

core::Result<QHash<core::Uuid, domain::ObjectRef>> ObjectRepository::loadRefMap()
{
    auto query = m_database.prepare(
        QStringLiteral("SELECT id, name, type, value, color FROM network_objects"), kCtx);
    if (!query)
        return std::unexpected(query.error());
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("load object references")));
    QHash<core::Uuid, domain::ObjectRef> refs;
    while ((*query)->next()) {
        domain::ObjectRef ref;
        ref.id = core::uuidFromStringOrNil((*query)->value(0).toString());
        ref.name = (*query)->value(1).toString();
        ref.type = domain::objectTypeFromKey((*query)->value(2).toString())
                       .value_or(domain::ObjectType::Ipv4Host);
        ref.value = (*query)->value(3).toString();
        ref.color = (*query)->value(4).toString();
        if (!ref.id.isNull())
            refs.insert(ref.id, ref);
    }
    return refs;
}

core::Status ObjectRepository::insert(const domain::NetworkObject &object)
{
    // The built-in "Any" object is created by the seeder through this same path;
    // its identifier is fixed, so the primary key already prevents duplicates.
    const auto validated = object.validate();
    if (!validated)
        return validated;

    auto query = m_database.prepare(
        QStringLiteral(
            "INSERT INTO network_objects ("
            " id, type, name, description, value, tags, color, scope, node_id, dynamic_mode,"
            " refresh_seconds, allow_unresolved, resolution_resolved, resolution_at,"
            " resolution_values, resolution_error, created_at, modified_at)"
            " VALUES (:id, :type, :name, :description, :value, :tags, :color, :scope, :node_id,"
            " :dynamic_mode, :refresh_seconds, :allow_unresolved, :resolution_resolved,"
            " :resolution_at, :resolution_values, :resolution_error, :created_at, :modified_at)"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());

    const QDateTime now = QDateTime::currentDateTimeUtc();
    QSqlQuery &q = **query;
    q.bindValue(QStringLiteral(":id"), core::uuidToString(object.id));
    q.bindValue(QStringLiteral(":type"), domain::objectTypeKey(object.type));
    q.bindValue(QStringLiteral(":name"), object.name.trimmed());
    q.bindValue(QStringLiteral(":description"), object.description);
    q.bindValue(QStringLiteral(":value"), object.normalisedValue());
    q.bindValue(QStringLiteral(":tags"), encodeStringList(object.tags));
    q.bindValue(QStringLiteral(":color"), object.color);
    q.bindValue(QStringLiteral(":scope"), domain::objectScopeTable.keyOf(static_cast<int>(object.scope)));
    q.bindValue(QStringLiteral(":node_id"),
                object.nodeId.isNull() ? QVariant() : core::uuidToString(object.nodeId));
    q.bindValue(QStringLiteral(":dynamic_mode"),
                domain::dynamicModeTable.keyOf(static_cast<int>(object.dynamicMode)));
    q.bindValue(QStringLiteral(":refresh_seconds"), object.refreshSeconds);
    q.bindValue(QStringLiteral(":allow_unresolved"), encodeBool(object.allowUnresolved));
    q.bindValue(QStringLiteral(":resolution_resolved"), encodeBool(object.resolution.resolved));
    q.bindValue(QStringLiteral(":resolution_at"), encodeDateTime(object.resolution.resolvedAt));
    q.bindValue(QStringLiteral(":resolution_values"), encodeStringList(object.resolution.values));
    q.bindValue(QStringLiteral(":resolution_error"), object.resolution.error);
    q.bindValue(QStringLiteral(":created_at"),
                encodeDateTime(object.createdAt.isValid() ? object.createdAt : now));
    q.bindValue(QStringLiteral(":modified_at"), encodeDateTime(now));
    if (!q.exec())
        return std::unexpected(queryError(q, kCtx));
    return core::okStatus();
}

core::Status ObjectRepository::update(const domain::NetworkObject &object)
{
    if (isBuiltIn(object.id)) {
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("the built-in Any object cannot be modified"));
    }
    const auto validated = object.validate();
    if (!validated)
        return validated;

    auto query = m_database.prepare(
        QStringLiteral(
            "UPDATE network_objects SET type = :type, name = :name, description = :description,"
            " value = :value, tags = :tags, color = :color, scope = :scope, node_id = :node_id,"
            " dynamic_mode = :dynamic_mode, refresh_seconds = :refresh_seconds,"
            " allow_unresolved = :allow_unresolved, modified_at = :modified_at"
            " WHERE id = :id"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());

    QSqlQuery &q = **query;
    q.bindValue(QStringLiteral(":id"), core::uuidToString(object.id));
    q.bindValue(QStringLiteral(":type"), domain::objectTypeKey(object.type));
    q.bindValue(QStringLiteral(":name"), object.name.trimmed());
    q.bindValue(QStringLiteral(":description"), object.description);
    q.bindValue(QStringLiteral(":value"), object.normalisedValue());
    q.bindValue(QStringLiteral(":tags"), encodeStringList(object.tags));
    q.bindValue(QStringLiteral(":color"), object.color);
    q.bindValue(QStringLiteral(":scope"), domain::objectScopeTable.keyOf(static_cast<int>(object.scope)));
    q.bindValue(QStringLiteral(":node_id"),
                object.nodeId.isNull() ? QVariant() : core::uuidToString(object.nodeId));
    q.bindValue(QStringLiteral(":dynamic_mode"),
                domain::dynamicModeTable.keyOf(static_cast<int>(object.dynamicMode)));
    q.bindValue(QStringLiteral(":refresh_seconds"), object.refreshSeconds);
    q.bindValue(QStringLiteral(":allow_unresolved"), encodeBool(object.allowUnresolved));
    q.bindValue(QStringLiteral(":modified_at"), encodeDateTime(QDateTime::currentDateTimeUtc()));
    if (!q.exec())
        return std::unexpected(queryError(q, kCtx));
    if (q.numRowsAffected() == 0)
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("object not found"), kCtx);
    return core::okStatus();
}

core::Status ObjectRepository::remove(const core::Uuid &id)
{
    if (isBuiltIn(id)) {
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("the built-in Any object cannot be deleted"));
    }
    auto query = m_database.prepare(QStringLiteral("DELETE FROM network_objects WHERE id = :id"), kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(id));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("delete object")));
    if ((*query)->numRowsAffected() == 0)
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("object not found"), kCtx);
    return core::okStatus();
}

core::Status ObjectRepository::writeMembers(const core::Uuid &groupId,
                                            const QList<core::Uuid> &members)
{
    const QString groupText = core::uuidToString(groupId);
    auto remove = m_database.prepare(QStringLiteral("DELETE FROM group_members WHERE group_id = :id"),
                                    kCtx);
    if (!remove)
        return std::unexpected(remove.error());
    (*remove)->bindValue(QStringLiteral(":id"), groupText);
    if (!(*remove)->exec())
        return std::unexpected(queryError(**remove, QStringLiteral("clear group members")));

    auto insert = m_database.prepare(
        QStringLiteral("INSERT INTO group_members (group_id, member_id, position)"
                       " VALUES (:group, :member, :position)"),
        kCtx);
    if (!insert)
        return std::unexpected(insert.error());
    int position = 0;
    for (const core::Uuid &memberId : members) {
        QSqlQuery &q = **insert;
        q.bindValue(QStringLiteral(":group"), groupText);
        q.bindValue(QStringLiteral(":member"), core::uuidToString(memberId));
        q.bindValue(QStringLiteral(":position"), position++);
        if (!q.exec())
            return std::unexpected(queryError(q, QStringLiteral("add group member")));
    }
    return core::okStatus();
}

core::Status ObjectRepository::setGroupMembers(const core::Uuid &groupId,
                                               const QList<core::Uuid> &members)
{
    return writeMembers(groupId, members);
}

core::Result<QList<ObjectUsage>> ObjectRepository::usages(const core::Uuid &id)
{
    QList<ObjectUsage> out;
    const QString idText = core::uuidToString(id);

    // Rule references, joined up to the policy so the operator sees a location
    // they recognise rather than a UUID.
    auto rules = m_database.prepare(
        QStringLiteral("SELECT r.field, p.id, p.name, ru.id, ru.name, ru.position, s.position,"
                       " s.id"
                       " FROM rule_object_refs r"
                       " JOIN rules ru ON ru.id = r.rule_id"
                       " JOIN policy_sections s ON s.id = ru.section_id"
                       " JOIN policies p ON p.id = s.policy_id"
                       " WHERE r.object_id = :id"
                       " ORDER BY p.name COLLATE NOCASE, s.position, ru.position"),
        kCtx);
    if (!rules)
        return std::unexpected(rules.error());
    (*rules)->bindValue(QStringLiteral(":id"), idText);
    if (!(*rules)->exec())
        return std::unexpected(queryError(**rules, QStringLiteral("find object usages")));

    // Global rule numbers are a property of the whole policy, so resolve them
    // once per policy instead of with a correlated subquery per row.
    QHash<QString, QHash<QString, int>> numberCache;
    const auto ruleNumber = [this, &numberCache](const QString &policyId,
                                                const QString &ruleId) -> int {
        auto it = numberCache.find(policyId);
        if (it == numberCache.end()) {
            QHash<QString, int> numbers;
            auto query = m_database.prepare(
                QStringLiteral("SELECT ru.id FROM rules ru"
                               " JOIN policy_sections s ON s.id = ru.section_id"
                               " WHERE s.policy_id = :policy"
                               " ORDER BY s.position, ru.position"),
                kCtx);
            if (query) {
                (*query)->bindValue(QStringLiteral(":policy"), policyId);
                if ((*query)->exec()) {
                    int number = 0;
                    while ((*query)->next())
                        numbers.insert((*query)->value(0).toString(), ++number);
                }
            }
            it = numberCache.insert(policyId, numbers);
        }
        return it.value().value(ruleId, 0);
    };

    while ((*rules)->next()) {
        ObjectUsage usage;
        usage.kind = ObjectUsage::Kind::Rule;
        const QString field = (*rules)->value(0).toString();
        if (field.startsWith(QStringLiteral("nat_"))) {
            usage.field = QStringLiteral("NAT ") + field.mid(4);
        } else if (field == QStringLiteral("zone")) {
            usage.field = QStringLiteral("Interface / Zone");
        } else {
            usage.field = domain::ruleFieldLabel(
                field == QStringLiteral("source") ? domain::RuleField::Source
                : field == QStringLiteral("destination") ? domain::RuleField::Destination
                                                         : domain::RuleField::Service);
        }
        usage.policyId = core::uuidFromStringOrNil((*rules)->value(1).toString());
        usage.policyName = (*rules)->value(2).toString();
        usage.ruleId = core::uuidFromStringOrNil((*rules)->value(3).toString());
        usage.ruleName = (*rules)->value(4).toString();
        usage.ruleNumber = ruleNumber(core::uuidToString(usage.policyId), core::uuidToString(usage.ruleId));
        if (usage.ruleName.trimmed().isEmpty())
            usage.ruleName = QStringLiteral("(unnamed)");
        out.append(usage);
    }

    auto groups = m_database.prepare(
        QStringLiteral("SELECT g.id, g.name FROM group_members m"
                       " JOIN network_objects g ON g.id = m.group_id"
                       " WHERE m.member_id = :id ORDER BY g.name COLLATE NOCASE"),
        kCtx);
    if (!groups)
        return std::unexpected(groups.error());
    (*groups)->bindValue(QStringLiteral(":id"), idText);
    if (!(*groups)->exec())
        return std::unexpected(queryError(**groups, QStringLiteral("find group usages")));
    while ((*groups)->next()) {
        ObjectUsage usage;
        usage.kind = ObjectUsage::Kind::Group;
        usage.groupId = core::uuidFromStringOrNil((*groups)->value(0).toString());
        usage.groupName = (*groups)->value(1).toString();
        out.append(usage);
    }
    return out;
}

core::Status ObjectRepository::updateResolution(const core::Uuid &id,
                                                const domain::ObjectResolution &resolution)
{
    auto query = m_database.prepare(
        QStringLiteral("UPDATE network_objects SET resolution_resolved = :resolved,"
                       " resolution_at = :at, resolution_values = :values,"
                       " resolution_error = :error WHERE id = :id"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    QSqlQuery &q = **query;
    q.bindValue(QStringLiteral(":id"), core::uuidToString(id));
    q.bindValue(QStringLiteral(":resolved"), encodeBool(resolution.resolved));
    q.bindValue(QStringLiteral(":at"), encodeDateTime(resolution.resolvedAt));
    q.bindValue(QStringLiteral(":values"), encodeStringList(resolution.values));
    q.bindValue(QStringLiteral(":error"), resolution.error);
    if (!q.exec())
        return std::unexpected(queryError(q, QStringLiteral("update object resolution")));
    return core::okStatus();
}

} // namespace ww::db
