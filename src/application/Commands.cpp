// Wulfwall — concrete reversible commands.
// SPDX-License-Identifier: MIT
#include "application/Commands.h"

#include "core/Logging.h"

namespace ww::application {

// ----------------------------------------------------------------- objects ---

ObjectCommand::ObjectCommand(Workspace &workspace, Mode mode, domain::NetworkObject before,
                             domain::NetworkObject after)
    : m_workspace(workspace), m_mode(mode), m_before(std::move(before)), m_after(std::move(after))
{
}

QString ObjectCommand::text() const
{
    switch (m_mode) {
    case Mode::Create: return QStringLiteral("Create object \"%1\"").arg(m_after.name);
    case Mode::Update: return QStringLiteral("Edit object \"%1\"").arg(m_after.name);
    case Mode::Remove: return QStringLiteral("Delete object \"%1\"").arg(m_before.name);
    }
    return QStringLiteral("Object change");
}

core::Status ObjectCommand::validate() const
{
    if (m_mode == Mode::Remove) {
        // Refuse to delete an object that rules still reference: the foreign key
        // would reject it anyway, but the message must be helpful.
        const auto usages = const_cast<Workspace &>(m_workspace).objects().usages(m_before.id);
        if (usages && !usages->isEmpty()) {
            QStringList locations;
            for (const db::ObjectUsage &usage : *usages)
                locations.append(usage.describe());
            auto error = core::Error(core::ErrorCode::Conflict,
                                     QStringLiteral("\"%1\" is still in use and cannot be deleted")
                                         .arg(m_before.name),
                                     QStringLiteral("Delete object"));
            error.withDetail(locations.join(QStringLiteral("; ")));
            return std::unexpected(std::move(error));
        }
        return core::okStatus();
    }
    if (const auto status = m_after.validate(); !status)
        return status;
    if (m_after.isGroup()) {
        for (const auto &id : m_after.members) {
            const auto *member = m_workspace.findObject(id);
            if (!member || !member->isAvailableOn(m_after.nodeId)) {
                return core::fail(core::ErrorCode::ValidationFailure,
                                  QStringLiteral("Remove unavailable member “%1” or change the group scope.")
                                      .arg(m_workspace.objectName(id)));
            }
            if (m_workspace.objectIndex().wouldCreateCycle(m_after.id, id)) {
                return core::fail(core::ErrorCode::ValidationFailure,
                                  QStringLiteral("Adding “%1” would create a membership cycle.")
                                      .arg(member->name));
            }
        }
    }
    return core::okStatus();
}

core::Status ObjectCommand::redo()
{
    if (m_mode == Mode::Create) {
        return m_workspace.mutate(QStringLiteral("object.create"), m_after.name,
                                  [this] {
                                      auto &objects = m_workspace.objects();
                                      const auto inserted = objects.insert(m_after);
                                      if (!inserted || !m_after.isGroup() || m_after.members.isEmpty())
                                          return inserted;
                                      return objects.setGroupMembers(m_after.id, m_after.members);
                                  },
                                  WorkspaceChange::Objects);
    }
    if (m_mode == Mode::Update) {
        return m_workspace.mutate(QStringLiteral("object.update"), m_after.name,
                                  [this] { return update(m_before, m_after); },
                                  WorkspaceChange::Objects);
    }
    return m_workspace.mutate(QStringLiteral("object.delete"), m_before.name,
                              [this] { return m_workspace.objects().remove(m_before.id); },
                              WorkspaceChange::Objects);
}

core::Status ObjectCommand::undo()
{
    if (m_mode == Mode::Create) {
        return m_workspace.mutate(QStringLiteral("object.delete"), m_after.name,
                                  [this] { return m_workspace.objects().remove(m_after.id); },
                                  WorkspaceChange::Objects);
    }
    if (m_mode == Mode::Update) {
        return m_workspace.mutate(QStringLiteral("object.update"), m_before.name,
                                  [this] { return update(m_after, m_before); },
                                  WorkspaceChange::Objects);
    }
    return m_workspace.mutate(QStringLiteral("object.restore"), m_before.name,
                              [this] {
                                  const auto inserted = m_workspace.objects().insert(m_before);
                                  if (!inserted || !m_before.isGroup())
                                      return inserted;
                                  return m_workspace.objects().setGroupMembers(m_before.id,
                                                                              m_before.members);
                              },
                              WorkspaceChange::Objects);
}

core::Status ObjectCommand::update(const domain::NetworkObject &previous,
                                   const domain::NetworkObject &next)
{
    auto &objects = m_workspace.objects();
    const auto updated = objects.update(next);
    if (!updated || previous.members == next.members)
        return updated;
    return objects.setGroupMembers(next.id, next.members);
}

// ------------------------------------------------------------------ groups ---

GroupMembersCommand::GroupMembersCommand(Workspace &workspace, core::Uuid groupId,
                                         QList<core::Uuid> before, QList<core::Uuid> after)
    : m_workspace(workspace),
      m_groupId(std::move(groupId)),
      m_before(std::move(before)),
      m_after(std::move(after))
{
}

QString GroupMembersCommand::text() const
{
    return QStringLiteral("Change group membership");
}

core::Status GroupMembersCommand::validate() const
{
    const domain::NetworkObject *group = m_workspace.findObject(m_groupId);
    if (group == nullptr)
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("group no longer exists"));
    for (const core::Uuid &memberId : m_after) {
        if (memberId == m_groupId) {
            return core::fail(core::ErrorCode::ValidationFailure,
                              QStringLiteral("a group cannot contain itself"));
        }
        if (m_workspace.objectIndex().wouldCreateCycle(m_groupId, memberId)) {
            return core::fail(core::ErrorCode::ValidationFailure,
                              QStringLiteral("adding \"%1\" would create a membership cycle")
                                  .arg(m_workspace.objectName(memberId)));
        }
    }
    return core::okStatus();
}

core::Status GroupMembersCommand::apply(const QList<core::Uuid> &members)
{
    return m_workspace.mutate(QStringLiteral("group.members"), m_workspace.objectName(m_groupId),
                              [this, &members] {
                                  return m_workspace.objects().setGroupMembers(m_groupId, members);
                              },
                              WorkspaceChange::Objects);
}

core::Status GroupMembersCommand::redo() { return apply(m_after); }

core::Status GroupMembersCommand::undo() { return apply(m_before); }

// ------------------------------------------------------------------- rules ---

InsertRulesCommand::InsertRulesCommand(Workspace &workspace, QList<Entry> entries, QString text)
    : m_workspace(workspace), m_entries(std::move(entries)), m_text(std::move(text))
{
}

core::Status InsertRulesCommand::redo()
{
    // Insert from the lowest position upwards so earlier insertions do not shift
    // the later ones within the same section.
    QList<Entry> ordered = m_entries;
    std::stable_sort(ordered.begin(), ordered.end(), [](const Entry &a, const Entry &b) {
        const QString aKey = core::uuidToString(a.sectionId);
        const QString bKey = core::uuidToString(b.sectionId);
        if (aKey != bKey)
            return aKey < bKey;
        return a.position < b.position;
    });
    for (const Entry &entry : ordered) {
        const auto status = m_workspace.mutate(
            QStringLiteral("rule.create"), entry.rule.name,
            [this, &entry] {
                return m_workspace.policies().insertRule(entry.sectionId, entry.rule,
                                                         entry.position);
            },
            WorkspaceChange::PolicyContent);
        if (!status)
            return status;
    }
    return core::okStatus();
}

core::Status InsertRulesCommand::undo()
{
    for (const Entry &entry : m_entries) {
        const auto status = m_workspace.mutate(
            QStringLiteral("rule.delete"), entry.rule.name,
            [this, &entry] { return m_workspace.policies().deleteRule(entry.rule.id); },
            WorkspaceChange::PolicyContent);
        if (!status)
            return status;
    }
    return core::okStatus();
}

DeleteRulesCommand::DeleteRulesCommand(Workspace &workspace, QList<Entry> entries)
    : m_workspace(workspace), m_entries(std::move(entries))
{
}

QString DeleteRulesCommand::text() const
{
    if (m_entries.size() == 1)
        return QStringLiteral("Delete rule %1").arg(m_entries.first().rule.order);
    return QStringLiteral("Delete %1 rules").arg(m_entries.size());
}

core::Status DeleteRulesCommand::redo()
{
    for (const Entry &entry : m_entries) {
        const auto status = m_workspace.mutate(
            QStringLiteral("rule.delete"), entry.rule.name,
            [this, &entry] { return m_workspace.policies().deleteRule(entry.rule.id); },
            WorkspaceChange::PolicyContent);
        if (!status)
            return status;
    }
    return core::okStatus();
}

core::Status DeleteRulesCommand::undo()
{
    // Restore in ascending original position so numbering comes back identical.
    QList<Entry> ordered = m_entries;
    std::stable_sort(ordered.begin(), ordered.end(), [](const Entry &a, const Entry &b) {
        return a.rule.order < b.rule.order;
    });
    for (const Entry &entry : ordered) {
        const auto status = m_workspace.mutate(
            QStringLiteral("rule.restore"), entry.rule.name,
            [this, &entry] {
                return m_workspace.policies().insertRule(entry.sectionId, entry.rule,
                                                         entry.rule.order);
            },
            WorkspaceChange::PolicyContent);
        if (!status)
            return status;
    }
    return core::okStatus();
}

UpdateRuleCommand::UpdateRuleCommand(Workspace &workspace, domain::Rule before, domain::Rule after)
    : m_workspace(workspace), m_before(std::move(before)), m_after(std::move(after))
{
}

QString UpdateRuleCommand::text() const
{
    const QString name = m_after.name.trimmed().isEmpty()
        ? QStringLiteral("rule %1").arg(m_after.order)
        : QStringLiteral("\"%1\"").arg(m_after.name.trimmed());
    return QStringLiteral("Edit %1").arg(name);
}

core::Status UpdateRuleCommand::validate() const
{
    return m_after.validate();
}

core::Status UpdateRuleCommand::apply(const domain::Rule &rule)
{
    return m_workspace.mutate(QStringLiteral("rule.update"), rule.name,
                              [this, &rule] { return m_workspace.policies().updateRule(rule); },
                              WorkspaceChange::PolicyContent);
}

core::Status UpdateRuleCommand::redo() { return apply(m_after); }

core::Status UpdateRuleCommand::undo() { return apply(m_before); }

// ------------------------------------------------------------------- moves ---

MoveRulesCommand::MoveRulesCommand(Workspace &workspace, QList<Entry> entries, QString text)
    : m_workspace(workspace), m_entries(std::move(entries)), m_text(std::move(text))
{
}

core::Status MoveRulesCommand::moveOnce(const Entry &entry, bool forward)
{
    const core::Uuid targetSection = forward ? entry.targetSectionId : entry.sourceSectionId;
    const int targetPosition = forward ? entry.targetPosition : entry.sourcePosition;

    // Rebuild the destination section order explicitly: reading the section,
    // removing the rule and re-inserting it at the requested index keeps the
    // numbering dense and deterministic.
    const auto policy = m_workspace.policies().load(m_workspace.policyId());
    if (!policy)
        return std::unexpected(policy.error());

    domain::PolicySection *section = nullptr;
    for (domain::PolicySection &candidate : const_cast<domain::Policy &>(*policy).sections) {
        if (candidate.id == targetSection) {
            section = &candidate;
            break;
        }
    }
    if (section == nullptr)
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("target section no longer exists"));

    QList<core::Uuid> order;
    order.reserve(section->rules.size());
    for (const domain::Rule &rule : section->rules)
        order.append(rule.id);
    order.removeAll(entry.ruleId);
    int insertAt = targetPosition - 1;
    if (!forward)
        insertAt = entry.sourcePosition - 1;
    insertAt = std::clamp(insertAt, 0, static_cast<int>(order.size()));
    order.insert(insertAt, entry.ruleId);

    return m_workspace.mutate(QStringLiteral("rule.move"), entry.ruleId.toString(),
                              [this, &targetSection, &order] {
                                  return m_workspace.policies().renumberRules(targetSection, order);
                              },
                              WorkspaceChange::PolicyContent);
}

core::Status MoveRulesCommand::redo()
{
    for (const Entry &entry : m_entries) {
        const auto status = moveOnce(entry, true);
        if (!status)
            return status;
    }
    return core::okStatus();
}

core::Status MoveRulesCommand::undo()
{
    for (auto it = m_entries.crbegin(); it != m_entries.crend(); ++it) {
        const auto status = moveOnce(*it, false);
        if (!status)
            return status;
    }
    return core::okStatus();
}

// ---------------------------------------------------------------- sections ---

SectionCommand::SectionCommand(Workspace &workspace, Mode mode, core::Uuid policyId,
                               domain::PolicySection before, domain::PolicySection after)
    : m_workspace(workspace),
      m_mode(mode),
      m_policyId(std::move(policyId)),
      m_before(std::move(before)),
      m_after(std::move(after))
{
}

QString SectionCommand::text() const
{
    switch (m_mode) {
    case Mode::Create: return QStringLiteral("Add section \"%1\"").arg(m_after.name);
    case Mode::Update: return QStringLiteral("Edit section \"%1\"").arg(m_after.name);
    case Mode::Remove: return QStringLiteral("Delete section \"%1\"").arg(m_before.name);
    }
    return QStringLiteral("Section change");
}

core::Status SectionCommand::redo()
{
    if (m_mode == Mode::Create) {
        return m_workspace.mutate(QStringLiteral("section.create"), m_after.name,
                                  [this] {
                                      return m_workspace.policies().insertSection(m_policyId, m_after);
                                  },
                                  WorkspaceChange::PolicyContent);
    }
    if (m_mode == Mode::Update) {
        return m_workspace.mutate(QStringLiteral("section.update"), m_after.name,
                                  [this] { return m_workspace.policies().updateSection(m_after); },
                                  WorkspaceChange::PolicyContent);
    }
    return m_workspace.mutate(QStringLiteral("section.delete"), m_before.name,
                              [this] { return m_workspace.policies().deleteSection(m_before.id); },
                              WorkspaceChange::PolicyContent);
}

core::Status SectionCommand::undo()
{
    if (m_mode == Mode::Create) {
        return m_workspace.mutate(QStringLiteral("section.delete"), m_after.name,
                                  [this] { return m_workspace.policies().deleteSection(m_after.id); },
                                  WorkspaceChange::PolicyContent);
    }
    if (m_mode == Mode::Update) {
        return m_workspace.mutate(QStringLiteral("section.update"), m_before.name,
                                  [this] { return m_workspace.policies().updateSection(m_before); },
                                  WorkspaceChange::PolicyContent);
    }
    return m_workspace.mutate(QStringLiteral("section.restore"), m_before.name,
                              [this] {
                                  const auto inserted =
                                      m_workspace.policies().insertSection(m_policyId, m_before);
                                  if (!inserted)
                                      return inserted;
                                  for (const domain::Rule &rule : m_before.rules) {
                                      const auto ruleStatus = m_workspace.policies().insertRule(
                                          m_before.id, rule, rule.order);
                                      if (!ruleStatus)
                                          return ruleStatus;
                                  }
                                  return core::okStatus();
                              },
                              WorkspaceChange::PolicyContent);
}

// ------------------------------------------------------------------ policy ---

PolicyMetaCommand::PolicyMetaCommand(Workspace &workspace, domain::Policy before,
                                     domain::Policy after)
    : m_workspace(workspace), m_before(std::move(before)), m_after(std::move(after))
{
}

QString PolicyMetaCommand::text() const
{
    return QStringLiteral("Edit policy \"%1\"").arg(m_after.name);
}

core::Status PolicyMetaCommand::validate() const
{
    if (m_after.name.trimmed().isEmpty())
        return core::fail(core::ErrorCode::ValidationFailure, QStringLiteral("policy name is required"));
    return core::okStatus();
}

core::Status PolicyMetaCommand::apply(const domain::Policy &policy)
{
    return m_workspace.mutate(QStringLiteral("policy.update"), policy.name,
                              [this, &policy] {
                                  return m_workspace.policies().updatePolicyMeta(policy);
                              },
                              WorkspaceChange::PolicyList);
}

core::Status PolicyMetaCommand::redo() { return apply(m_after); }

core::Status PolicyMetaCommand::undo() { return apply(m_before); }

} // namespace ww::application
