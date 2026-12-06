// Wulfwall — persistence for policies, sections, rules and revisions.
// SPDX-License-Identifier: MIT
#include "database/PolicyRepository.h"

#include "database/RowMapping.h"

#include <QSqlError>

#include <limits>
#include <memory>

namespace ww::db {
namespace {

const QString kCtx = QStringLiteral("Policy");

QString fieldKey(domain::RuleField field)
{
    return domain::ruleFieldKey(field);
}

void bindRule(QSqlQuery &query, const domain::Rule &rule)
{
    query.bindValue(QStringLiteral(":id"), core::uuidToString(rule.id));
    query.bindValue(QStringLiteral(":enabled"), encodeBool(rule.enabled));
    query.bindValue(QStringLiteral(":name"), rule.name);
    query.bindValue(QStringLiteral(":description"), rule.description);
    query.bindValue(QStringLiteral(":comment"), rule.comment);
    query.bindValue(QStringLiteral(":tags"), encodeStringList(rule.tags));
    query.bindValue(QStringLiteral(":action"),
                    domain::ruleActionTable.keyOf(static_cast<int>(rule.action)));
    query.bindValue(QStringLiteral(":logging"),
                    domain::logModeTable.keyOf(static_cast<int>(rule.logging)));
    query.bindValue(QStringLiteral(":schedule_id"),
                    rule.scheduleId.isNull() ? QVariant() : core::uuidToString(rule.scheduleId));
    query.bindValue(QStringLiteral(":nat_kind"),
                    domain::natKindTable.keyOf(static_cast<int>(rule.nat.kind)));
}

domain::Rule ruleFromRow(const SqlRow &row)
{
    domain::Rule rule;
    rule.id = core::uuidFromStringOrNil(row.text("id"));
    rule.order = row.integer("position", 0);
    rule.enabled = row.flag("enabled", true);
    rule.name = row.text("name");
    rule.description = row.text("description");
    rule.comment = row.text("comment");
    rule.tags = row.stringList("tags");
    rule.action = static_cast<domain::RuleAction>(domain::ruleActionTable.valueOf(row.text("action"), 0));
    rule.logging = static_cast<domain::LogMode>(domain::logModeTable.valueOf(row.text("logging"), 0));
    rule.scheduleId = core::uuidFromStringOrNil(row.text("schedule_id"));
    rule.nat.kind = static_cast<domain::NatKind>(domain::natKindTable.valueOf(row.text("nat_kind"), 0));
    rule.hitCount = row.u64("hit_count", 0);
    return rule;
}

} // namespace

core::Result<QList<PolicySummary>> PolicyRepository::listSummaries()
{
    auto query = m_database.prepare(
        QStringLiteral("SELECT p.id, p.name, p.description, p.kind, p.node_id, N.display_name,"
                       " p.state, p.revision_number, p.modified_at,"
                       " (SELECT COUNT(*) FROM rules ru JOIN policy_sections s ON s.id = ru.section_id"
                       "   WHERE s.policy_id = p.id)"
                       " FROM policies p LEFT JOIN nodes N ON N.id = p.node_id"
                       " ORDER BY p.name COLLATE NOCASE"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("list policies")));
    QList<PolicySummary> summaries;
    while ((*query)->next()) {
        PolicySummary summary;
        summary.id = core::uuidFromStringOrNil((*query)->value(0).toString());
        summary.name = (*query)->value(1).toString();
        summary.description = (*query)->value(2).toString();
        summary.kind = static_cast<domain::PolicyKind>(
            domain::policyKindTable.valueOf((*query)->value(3).toString(), 0));
        summary.nodeId = core::uuidFromStringOrNil((*query)->value(4).toString());
        summary.nodeName = (*query)->value(5).toString();
        summary.state = static_cast<domain::RevisionState>(
            domain::revisionStateTable.valueOf((*query)->value(6).toString(), 0));
        summary.revisionNumber = (*query)->value(7).toInt();
        summary.modifiedAt = decodeDateTime((*query)->value(8).toString());
        summary.ruleCount = (*query)->value(9).toInt();
        summaries.append(summary);
    }
    return summaries;
}

core::Result<domain::Policy> PolicyRepository::load(const core::Uuid &policyId)
{
    const QString idText = core::uuidToString(policyId);
    auto header = m_database.prepare(
        QStringLiteral("SELECT id, name, description, kind, node_id, state, revision_number,"
                       " created_by, modified_by, created_at, modified_at"
                       " FROM policies WHERE id = :id"),
        kCtx);
    if (!header)
        return std::unexpected(header.error());
    (*header)->bindValue(QStringLiteral(":id"), idText);
    if (!(*header)->exec())
        return std::unexpected(queryError(**header, QStringLiteral("load policy")));
    if (!(*header)->next())
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("policy not found"), kCtx);

    const SqlRow row(**header);
    domain::Policy policy;
    policy.id = core::uuidFromStringOrNil(row.text("id"));
    policy.name = row.text("name");
    policy.description = row.text("description");
    policy.kind = static_cast<domain::PolicyKind>(
        domain::policyKindTable.valueOf(row.text("kind"), 0));
    policy.nodeId = core::uuidFromStringOrNil(row.text("node_id"));
    policy.state = static_cast<domain::RevisionState>(
        domain::revisionStateTable.valueOf(row.text("state"), 0));
    policy.revisionNumber = row.integer("revision_number", 0);
    policy.createdBy = row.text("created_by");
    policy.modifiedBy = row.text("modified_by");
    policy.createdAt = row.dateTime("created_at");
    policy.modifiedAt = row.dateTime("modified_at");

    auto sections = m_database.prepare(
        QStringLiteral("SELECT id, name, description, position, collapsed FROM policy_sections"
                       " WHERE policy_id = :id ORDER BY position"),
        kCtx);
    if (!sections)
        return std::unexpected(sections.error());
    (*sections)->bindValue(QStringLiteral(":id"), idText);
    if (!(*sections)->exec())
        return std::unexpected(queryError(**sections, QStringLiteral("load policy sections")));
    while ((*sections)->next()) {
        domain::PolicySection section;
        section.id = core::uuidFromStringOrNil((*sections)->value(0).toString());
        section.name = (*sections)->value(1).toString();
        section.description = (*sections)->value(2).toString();
        section.order = (*sections)->value(3).toInt();
        section.collapsed = decodeBool((*sections)->value(4).toInt());
        policy.sections.append(section);
    }

    auto rules = m_database.prepare(
        QStringLiteral("SELECT ru.id, ru.section_id, ru.position, ru.enabled, ru.name,"
                       " ru.description, ru.comment, ru.tags, ru.action, ru.logging,"
                       " ru.schedule_id, ru.nat_kind, ru.hit_count"
                       " FROM rules ru JOIN policy_sections s ON s.id = ru.section_id"
                       " WHERE s.policy_id = :id ORDER BY ru.position"),
        kCtx);
    if (!rules)
        return std::unexpected(rules.error());
    (*rules)->bindValue(QStringLiteral(":id"), idText);
    if (!(*rules)->exec())
        return std::unexpected(queryError(**rules, QStringLiteral("load policy rules")));

    QHash<QString, qsizetype> sectionIndex;
    for (qsizetype i = 0; i < policy.sections.size(); ++i)
        sectionIndex.insert(core::uuidToString(policy.sections.at(i).id), i);
    QHash<QString, QPair<qsizetype, qsizetype>> rulePositions;

    while ((*rules)->next()) {
        const QString sectionId = (*rules)->value(1).toString();
        const auto it = sectionIndex.constFind(sectionId);
        if (it == sectionIndex.constEnd())
            continue;
        const domain::Rule rule = ruleFromRow(SqlRow(**rules));
        auto &section = policy.sections[it.value()];
        section.rules.append(rule);
        rulePositions.insert(core::uuidToString(rule.id),
                             {it.value(), section.rules.size() - 1});
    }

    auto refs = m_database.prepare(
        QStringLiteral("SELECT ref.rule_id, ref.field, ref.object_id FROM rule_object_refs ref"
                       " JOIN rules ru ON ru.id = ref.rule_id"
                       " JOIN policy_sections s ON s.id = ru.section_id"
                       " WHERE s.policy_id = :id ORDER BY ref.position"),
        kCtx);
    if (!refs)
        return std::unexpected(refs.error());
    (*refs)->bindValue(QStringLiteral(":id"), idText);
    if (!(*refs)->exec())
        return std::unexpected(queryError(**refs, QStringLiteral("load rule references")));
    while ((*refs)->next()) {
        const auto it = rulePositions.constFind((*refs)->value(0).toString());
        if (it == rulePositions.constEnd())
            continue;
        const core::Uuid objectId = core::uuidFromStringOrNil((*refs)->value(2).toString());
        if (objectId.isNull())
            continue;
        domain::Rule &rule = policy.sections[it.value().first].rules[it.value().second];
        const QString field = (*refs)->value(1).toString();
        if (field == QStringLiteral("source"))
            rule.sources.append(objectId);
        else if (field == QStringLiteral("destination"))
            rule.destinations.append(objectId);
        else if (field == QStringLiteral("service"))
            rule.services.append(objectId);
        else if (field == QStringLiteral("zone"))
            rule.zones.append(objectId);
        else if (field == QStringLiteral("nat_source"))
            rule.nat.translatedSources.append(objectId);
        else if (field == QStringLiteral("nat_destination"))
            rule.nat.translatedDestinations.append(objectId);
        else if (field == QStringLiteral("nat_service"))
            rule.nat.translatedServices.append(objectId);
    }
    return policy;
}

core::Result<domain::Policy> PolicyRepository::findByName(const QString &name)
{
    auto query = m_database.prepare(
        QStringLiteral("SELECT id FROM policies WHERE name = :name COLLATE NOCASE"), kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":name"), name.trimmed());
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("find policy")));
    if (!(*query)->next())
        return core::fail(core::ErrorCode::NotFound,
                          QStringLiteral("no policy named \"%1\"").arg(name), kCtx);
    return load(core::uuidFromStringOrNil((*query)->value(0).toString()));
}

core::Status PolicyRepository::insertPolicy(const domain::Policy &policy)
{
    const auto validated = policy.validate();
    if (!validated)
        return validated;
    auto query = m_database.prepare(
        QStringLiteral("INSERT INTO policies (id, name, description, kind, node_id, state,"
                       " revision_number, created_by, modified_by, created_at, modified_at)"
                       " VALUES (:id, :name, :description, :kind, :node_id, :state,"
                       " :revision_number, :created_by, :modified_by, :created_at, :modified_at)"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    const QDateTime now = QDateTime::currentDateTimeUtc();
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(policy.id));
    (*query)->bindValue(QStringLiteral(":name"), policy.name.trimmed());
    (*query)->bindValue(QStringLiteral(":description"), policy.description);
    (*query)->bindValue(QStringLiteral(":kind"),
                        domain::policyKindTable.keyOf(static_cast<int>(policy.kind)));
    (*query)->bindValue(QStringLiteral(":node_id"),
                        policy.nodeId.isNull() ? QVariant() : core::uuidToString(policy.nodeId));
    (*query)->bindValue(QStringLiteral(":state"),
                        domain::revisionStateTable.keyOf(static_cast<int>(policy.state)));
    (*query)->bindValue(QStringLiteral(":revision_number"), policy.revisionNumber);
    (*query)->bindValue(QStringLiteral(":created_by"), policy.createdBy);
    (*query)->bindValue(QStringLiteral(":modified_by"), policy.modifiedBy);
    (*query)->bindValue(QStringLiteral(":created_at"),
                        encodeDateTime(policy.createdAt.isValid() ? policy.createdAt : now));
    (*query)->bindValue(QStringLiteral(":modified_at"), encodeDateTime(now));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("create policy")));
    return core::okStatus();
}

core::Status PolicyRepository::updatePolicyMeta(const domain::Policy &policy)
{
    auto query = m_database.prepare(
        QStringLiteral("UPDATE policies SET name = :name, description = :description,"
                       " node_id = :node_id, state = :state, revision_number = :revision_number,"
                       " modified_by = :modified_by, modified_at = :modified_at WHERE id = :id"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(policy.id));
    (*query)->bindValue(QStringLiteral(":name"), policy.name.trimmed());
    (*query)->bindValue(QStringLiteral(":description"), policy.description);
    (*query)->bindValue(QStringLiteral(":node_id"),
                        policy.nodeId.isNull() ? QVariant() : core::uuidToString(policy.nodeId));
    (*query)->bindValue(QStringLiteral(":state"),
                        domain::revisionStateTable.keyOf(static_cast<int>(policy.state)));
    (*query)->bindValue(QStringLiteral(":revision_number"), policy.revisionNumber);
    (*query)->bindValue(QStringLiteral(":modified_by"), policy.modifiedBy);
    (*query)->bindValue(QStringLiteral(":modified_at"), encodeDateTime(QDateTime::currentDateTimeUtc()));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("update policy")));
    if ((*query)->numRowsAffected() == 0)
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("policy not found"), kCtx);
    return core::okStatus();
}

core::Status PolicyRepository::deletePolicy(const core::Uuid &policyId)
{
    auto query = m_database.prepare(QStringLiteral("DELETE FROM policies WHERE id = :id"), kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(policyId));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("delete policy")));
    if ((*query)->numRowsAffected() == 0)
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("policy not found"), kCtx);
    return core::okStatus();
}

core::Status PolicyRepository::insertSection(const core::Uuid &policyId,
                                             const domain::PolicySection &section)
{
    auto next = std::make_unique<QSqlQuery>(m_database.handle());
    next->prepare(QStringLiteral("SELECT COALESCE(MAX(position), 0) + 1 FROM policy_sections"
                                 " WHERE policy_id = :policy"));
    next->bindValue(QStringLiteral(":policy"), core::uuidToString(policyId));
    if (!next->exec() || !next->next())
        return std::unexpected(queryError(*next, QStringLiteral("next section position")));
    const int position = section.order > 0 ? section.order : next->value(0).toInt();

    auto query = m_database.prepare(
        QStringLiteral("INSERT INTO policy_sections (id, policy_id, name, description, position,"
                       " collapsed) VALUES (:id, :policy, :name, :description, :position,"
                       " :collapsed)"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(section.id));
    (*query)->bindValue(QStringLiteral(":policy"), core::uuidToString(policyId));
    (*query)->bindValue(QStringLiteral(":name"), section.name.trimmed());
    (*query)->bindValue(QStringLiteral(":description"), section.description);
    (*query)->bindValue(QStringLiteral(":position"), position);
    (*query)->bindValue(QStringLiteral(":collapsed"), encodeBool(section.collapsed));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("create policy section")));
    return core::okStatus();
}

core::Status PolicyRepository::updateSection(const domain::PolicySection &section)
{
    auto query = m_database.prepare(
        QStringLiteral("UPDATE policy_sections SET name = :name, description = :description,"
                       " collapsed = :collapsed WHERE id = :id"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(section.id));
    (*query)->bindValue(QStringLiteral(":name"), section.name.trimmed());
    (*query)->bindValue(QStringLiteral(":description"), section.description);
    (*query)->bindValue(QStringLiteral(":collapsed"), encodeBool(section.collapsed));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("update policy section")));
    return core::okStatus();
}

core::Status PolicyRepository::deleteSection(const core::Uuid &sectionId)
{
    auto query = m_database.prepare(QStringLiteral("DELETE FROM policy_sections WHERE id = :id"), kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(sectionId));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("delete policy section")));
    return core::okStatus();
}

core::Status PolicyRepository::insertRule(const core::Uuid &sectionId, const domain::Rule &rule,
                                          int position)
{
    const auto validated = rule.validate();
    if (!validated)
        return validated;

    int targetPosition = position;
    if (targetPosition <= 0) {
        // Append: find the current maximum position in this section.
        auto maxQuery = m_database.prepare(
            QStringLiteral("SELECT COALESCE(MAX(position), 0) + 1 FROM rules WHERE section_id = :section"),
            kCtx);
        if (!maxQuery)
            return std::unexpected(maxQuery.error());
        (*maxQuery)->bindValue(QStringLiteral(":section"), core::uuidToString(sectionId));
        if (!(*maxQuery)->exec())
            return std::unexpected(queryError(**maxQuery, QStringLiteral("next rule position")));
        targetPosition = (*maxQuery)->next() ? (*maxQuery)->value(0).toInt() : 1;
    }

    // Make room: everything at or after the insertion point moves down one slot.
    auto shift = m_database.prepare(
        QStringLiteral("UPDATE rules SET position = position + 1 WHERE section_id = :section"
                       " AND position >= :position"),
        kCtx);
    if (!shift)
        return std::unexpected(shift.error());
    (*shift)->bindValue(QStringLiteral(":section"), core::uuidToString(sectionId));
    (*shift)->bindValue(QStringLiteral(":position"), targetPosition);
    if (!(*shift)->exec())
        return std::unexpected(queryError(**shift, QStringLiteral("make room for rule")));

    auto query = m_database.prepare(
        QStringLiteral("INSERT INTO rules (id, section_id, position, enabled, name, description,"
                       " comment, tags, action, logging, schedule_id, nat_kind, hit_count,"
                       " created_at, modified_at)"
                       " VALUES (:id, :section, :position, :enabled, :name, :description, :comment,"
                       " :tags, :action, :logging, :schedule_id, :nat_kind, 0, :now, :now)"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    const QDateTime now = QDateTime::currentDateTimeUtc();
    (*query)->bindValue(QStringLiteral(":section"), core::uuidToString(sectionId));
    (*query)->bindValue(QStringLiteral(":position"), targetPosition);
    bindRule(**query, rule);
    (*query)->bindValue(QStringLiteral(":now"), encodeDateTime(now));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("create rule")));

    if (auto status = writeRefs(rule.id, QStringLiteral("source"), rule.sources); !status)
        return status;
    if (auto status = writeRefs(rule.id, QStringLiteral("destination"), rule.destinations); !status)
        return status;
    if (auto status = writeRefs(rule.id, QStringLiteral("service"), rule.services); !status)
        return status;
    if (auto status = writeRefs(rule.id, QStringLiteral("zone"), rule.zones); !status)
        return status;
    if (auto status = writeRefs(rule.id, QStringLiteral("nat_source"), rule.nat.translatedSources); !status)
        return status;
    if (auto status = writeRefs(rule.id, QStringLiteral("nat_destination"), rule.nat.translatedDestinations); !status)
        return status;
    return writeRefs(rule.id, QStringLiteral("nat_service"), rule.nat.translatedServices);
}

core::Status PolicyRepository::updateRule(const domain::Rule &rule)
{
    const auto validated = rule.validate();
    if (!validated)
        return validated;
    auto query = m_database.prepare(
        QStringLiteral("UPDATE rules SET enabled = :enabled, name = :name, description = :description,"
                       " comment = :comment, tags = :tags, action = :action, logging = :logging,"
                       " schedule_id = :schedule_id, nat_kind = :nat_kind, modified_at = :modified"
                       " WHERE id = :id"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    bindRule(**query, rule);
    (*query)->bindValue(QStringLiteral(":modified"), encodeDateTime(QDateTime::currentDateTimeUtc()));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("update rule")));
    if ((*query)->numRowsAffected() == 0)
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("rule not found"), kCtx);

    if (auto status = writeRefs(rule.id, QStringLiteral("source"), rule.sources); !status)
        return status;
    if (auto status = writeRefs(rule.id, QStringLiteral("destination"), rule.destinations); !status)
        return status;
    if (auto status = writeRefs(rule.id, QStringLiteral("service"), rule.services); !status)
        return status;
    if (auto status = writeRefs(rule.id, QStringLiteral("zone"), rule.zones); !status)
        return status;
    if (auto status = writeRefs(rule.id, QStringLiteral("nat_source"), rule.nat.translatedSources); !status)
        return status;
    if (auto status = writeRefs(rule.id, QStringLiteral("nat_destination"), rule.nat.translatedDestinations); !status)
        return status;
    return writeRefs(rule.id, QStringLiteral("nat_service"), rule.nat.translatedServices);
}

core::Status PolicyRepository::deleteRule(const core::Uuid &ruleId)
{
    auto query = m_database.prepare(
        QStringLiteral("DELETE FROM rules WHERE id = :id RETURNING section_id, position"), kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(ruleId));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("delete rule")));
    if (!(*query)->next())
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("rule not found"), kCtx);
    const QString sectionId = (*query)->value(0).toString();
    const int position = (*query)->value(1).toInt();

    auto close = m_database.prepare(
        QStringLiteral("UPDATE rules SET position = position - 1 WHERE section_id = :section"
                       " AND position > :position"),
        kCtx);
    if (!close)
        return std::unexpected(close.error());
    (*close)->bindValue(QStringLiteral(":section"), sectionId);
    (*close)->bindValue(QStringLiteral(":position"), position);
    if (!(*close)->exec())
        return std::unexpected(queryError(**close, QStringLiteral("close rule gap")));
    return core::okStatus();
}

core::Status PolicyRepository::writeRefs(const core::Uuid &ruleId, const QString &field,
                                         const QList<core::Uuid> &objectIds)
{
    auto remove = m_database.prepare(
        QStringLiteral("DELETE FROM rule_object_refs WHERE rule_id = :rule AND field = :field"), kCtx);
    if (!remove)
        return std::unexpected(remove.error());
    (*remove)->bindValue(QStringLiteral(":rule"), core::uuidToString(ruleId));
    (*remove)->bindValue(QStringLiteral(":field"), field);
    if (!(*remove)->exec())
        return std::unexpected(queryError(**remove, QStringLiteral("clear rule references")));

    if (objectIds.isEmpty())
        return core::okStatus();

    auto insert = m_database.prepare(
        QStringLiteral("INSERT INTO rule_object_refs (rule_id, field, position, object_id)"
                       " VALUES (:rule, :field, :position, :object)"),
        kCtx);
    if (!insert)
        return std::unexpected(insert.error());
    int position = 0;
    for (const core::Uuid &objectId : objectIds) {
        (*insert)->bindValue(QStringLiteral(":rule"), core::uuidToString(ruleId));
        (*insert)->bindValue(QStringLiteral(":field"), field);
        (*insert)->bindValue(QStringLiteral(":position"), position++);
        (*insert)->bindValue(QStringLiteral(":object"), core::uuidToString(objectId));
        if (!(*insert)->exec())
            return std::unexpected(queryError(**insert, QStringLiteral("write rule reference")));
    }
    return core::okStatus();
}

core::Status PolicyRepository::setRuleField(const core::Uuid &ruleId, domain::RuleField field,
                                            const QList<core::Uuid> &objectIds)
{
    return writeRefs(ruleId, fieldKey(field), objectIds);
}

core::Status PolicyRepository::setRuleEnabled(const core::Uuid &ruleId, bool enabled)
{
    auto query = m_database.prepare(
        QStringLiteral("UPDATE rules SET enabled = :enabled, modified_at = :modified WHERE id = :id"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(ruleId));
    (*query)->bindValue(QStringLiteral(":enabled"), encodeBool(enabled));
    (*query)->bindValue(QStringLiteral(":modified"), encodeDateTime(QDateTime::currentDateTimeUtc()));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("toggle rule")));
    return core::okStatus();
}

core::Status PolicyRepository::setRuleNat(const core::Uuid &ruleId, const domain::NatTranslation &nat)
{
    auto query = m_database.prepare(
        QStringLiteral("UPDATE rules SET nat_kind = :kind, modified_at = :modified WHERE id = :id"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(ruleId));
    (*query)->bindValue(QStringLiteral(":kind"),
                        domain::natKindTable.keyOf(static_cast<int>(nat.kind)));
    (*query)->bindValue(QStringLiteral(":modified"), encodeDateTime(QDateTime::currentDateTimeUtc()));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("update rule NAT")));
    if (auto status = writeRefs(ruleId, QStringLiteral("nat_source"), nat.translatedSources); !status)
        return status;
    if (auto status = writeRefs(ruleId, QStringLiteral("nat_destination"), nat.translatedDestinations); !status)
        return status;
    return writeRefs(ruleId, QStringLiteral("nat_service"), nat.translatedServices);
}

core::Status PolicyRepository::renumberRules(const core::Uuid &sectionId,
                                             const QList<core::Uuid> &orderedRuleIds)
{
    auto query = m_database.prepare(
        QStringLiteral("UPDATE rules SET position = :position WHERE id = :id AND section_id = :section"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    int position = 1;
    for (const core::Uuid &ruleId : orderedRuleIds) {
        (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(ruleId));
        (*query)->bindValue(QStringLiteral(":section"), core::uuidToString(sectionId));
        (*query)->bindValue(QStringLiteral(":position"), position++);
        if (!(*query)->exec())
            return std::unexpected(queryError(**query, QStringLiteral("reorder rules")));
    }
    return core::okStatus();
}

core::Result<QList<domain::RevisionSummary>> PolicyRepository::listRevisions(
    const core::Uuid &policyId)
{
    auto query = m_database.prepare(
        QStringLiteral("SELECT r.id, r.policy_id, p.name, r.number, r.state, r.summary, r.created_by,"
                       " r.created_at, r.note FROM revisions r JOIN policies p ON p.id = r.policy_id"
                       " WHERE r.policy_id = :policy ORDER BY r.number DESC"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":policy"), core::uuidToString(policyId));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("list revisions")));
    QList<domain::RevisionSummary> revisions;
    while ((*query)->next()) {
        domain::RevisionSummary summary;
        summary.id = core::uuidFromStringOrNil((*query)->value(0).toString());
        summary.policyId = core::uuidFromStringOrNil((*query)->value(1).toString());
        summary.policyName = (*query)->value(2).toString();
        summary.number = (*query)->value(3).toInt();
        summary.state = static_cast<domain::RevisionState>(
            domain::revisionStateTable.valueOf((*query)->value(4).toString(), 0));
        summary.summary = (*query)->value(5).toString();
        summary.createdBy = (*query)->value(6).toString();
        summary.createdAt = decodeDateTime((*query)->value(7).toString());
        summary.note = (*query)->value(8).toString();
        revisions.append(summary);
    }
    return revisions;
}

core::Result<domain::Revision> PolicyRepository::loadRevision(const core::Uuid &revisionId)
{
    auto query = m_database.prepare(
        QStringLiteral("SELECT id, policy_id, number, state, summary, created_by, created_at, note,"
                       " content FROM revisions WHERE id = :id"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(revisionId));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("load revision")));
    if (!(*query)->next())
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("revision not found"), kCtx);
    domain::Revision revision;
    revision.id = core::uuidFromStringOrNil((*query)->value(0).toString());
    revision.policyId = core::uuidFromStringOrNil((*query)->value(1).toString());
    revision.number = (*query)->value(2).toInt();
    revision.state = static_cast<domain::RevisionState>(
        domain::revisionStateTable.valueOf((*query)->value(3).toString(), 0));
    revision.summary = (*query)->value(4).toString();
    revision.createdBy = (*query)->value(5).toString();
    revision.createdAt = decodeDateTime((*query)->value(6).toString());
    revision.note = (*query)->value(7).toString();
    revision.content = (*query)->value(8).toString();
    return revision;
}

core::Result<domain::Revision> PolicyRepository::latestRevision(const core::Uuid &policyId)
{
    auto query = m_database.prepare(
        QStringLiteral("SELECT id FROM revisions WHERE policy_id = :policy ORDER BY number DESC"
                       " LIMIT 1"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":policy"), core::uuidToString(policyId));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("latest revision")));
    if (!(*query)->next()) {
        return core::fail(core::ErrorCode::NotFound,
                          QStringLiteral("policy has no revisions yet"), kCtx);
    }
    return loadRevision(core::uuidFromStringOrNil((*query)->value(0).toString()));
}

core::Status PolicyRepository::insertRevision(const domain::Revision &revision)
{
    auto next = std::make_unique<QSqlQuery>(m_database.handle());
    next->prepare(QStringLiteral("SELECT COALESCE(MAX(number), 0) + 1 FROM revisions"
                                 " WHERE policy_id = :policy"));
    next->bindValue(QStringLiteral(":policy"), core::uuidToString(revision.policyId));
    if (!next->exec() || !next->next())
        return std::unexpected(queryError(*next, QStringLiteral("next revision number")));
    const int number = revision.number > 0 ? revision.number : next->value(0).toInt();

    auto query = m_database.prepare(
        QStringLiteral("INSERT INTO revisions (id, policy_id, number, state, summary, content,"
                       " created_by, created_at, note)"
                       " VALUES (:id, :policy, :number, :state, :summary, :content, :created_by,"
                       " :created_at, :note)"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(revision.id));
    (*query)->bindValue(QStringLiteral(":policy"), core::uuidToString(revision.policyId));
    (*query)->bindValue(QStringLiteral(":number"), number);
    (*query)->bindValue(QStringLiteral(":state"),
                        domain::revisionStateTable.keyOf(static_cast<int>(revision.state)));
    (*query)->bindValue(QStringLiteral(":summary"), revision.summary);
    (*query)->bindValue(QStringLiteral(":content"), revision.content);
    (*query)->bindValue(QStringLiteral(":created_by"), revision.createdBy);
    (*query)->bindValue(QStringLiteral(":created_at"),
                        encodeDateTime(revision.createdAt.isValid()
                                           ? revision.createdAt
                                           : QDateTime::currentDateTimeUtc()));
    (*query)->bindValue(QStringLiteral(":note"), revision.note);
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("store revision")));
    return core::okStatus();
}

core::Status PolicyRepository::setRevisionState(const core::Uuid &revisionId,
                                                domain::RevisionState state)
{
    auto query = m_database.prepare(
        QStringLiteral("UPDATE revisions SET state = :state WHERE id = :id"), kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(revisionId));
    (*query)->bindValue(QStringLiteral(":state"),
                        domain::revisionStateTable.keyOf(static_cast<int>(state)));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("update revision state")));
    return core::okStatus();
}

core::Result<int> PolicyRepository::ruleCountForObject(const core::Uuid &objectId)
{
    auto query = m_database.prepare(
        QStringLiteral("SELECT COUNT(*) FROM rule_object_refs WHERE object_id = :id"), kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(objectId));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("count object usages")));
    if (!(*query)->next())
        return 0;
    return (*query)->value(0).toInt();
}

} // namespace ww::db
