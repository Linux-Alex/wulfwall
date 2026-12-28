// Wulfwall — concrete reversible commands.
//
// Each command records exactly what it needs to undo itself, so undo never has to
// reload a full snapshot: an inserted rule is removed, a removed rule is
// re-inserted with its original identity and position.
// SPDX-License-Identifier: MIT
#pragma once

#include "application/Command.h"
#include "application/Workspace.h"
#include "domain/NetworkObject.h"
#include "domain/Policy.h"

#include <QList>

namespace ww::application {

/// Create, modify or delete a network object.
class ObjectCommand : public ICommand {
public:
    enum class Mode : int { Create, Update, Remove };

    ObjectCommand(Workspace &workspace, Mode mode, domain::NetworkObject before,
                  domain::NetworkObject after);

    [[nodiscard]] QString text() const override;
    [[nodiscard]] core::Status validate() const override;
    [[nodiscard]] core::Status redo() override;
    [[nodiscard]] core::Status undo() override;

private:
    [[nodiscard]] core::Status update(const domain::NetworkObject &previous,
                                      const domain::NetworkObject &next);

    Workspace &m_workspace;
    Mode m_mode;
    domain::NetworkObject m_before;
    domain::NetworkObject m_after;
};

/// Replace the member list of a group.
class GroupMembersCommand : public ICommand {
public:
    GroupMembersCommand(Workspace &workspace, core::Uuid groupId, QList<core::Uuid> before,
                        QList<core::Uuid> after);

    [[nodiscard]] QString text() const override;
    [[nodiscard]] core::Status validate() const override;
    [[nodiscard]] core::Status redo() override;
    [[nodiscard]] core::Status undo() override;

private:
    [[nodiscard]] core::Status apply(const QList<core::Uuid> &members);

    Workspace &m_workspace;
    core::Uuid m_groupId;
    QList<core::Uuid> m_before;
    QList<core::Uuid> m_after;
};

/// Insert one or more rules at a position inside a section.
class InsertRulesCommand : public ICommand {
public:
    struct Entry {
        core::Uuid sectionId;
        domain::Rule rule;
        int position{0};
    };

    InsertRulesCommand(Workspace &workspace, QList<Entry> entries, QString text);

    [[nodiscard]] QString text() const override { return m_text; }
    [[nodiscard]] core::Status redo() override;
    [[nodiscard]] core::Status undo() override;

private:
    Workspace &m_workspace;
    QList<Entry> m_entries;
    QString m_text;
};

/// Delete one or more rules, remembering where they were.
class DeleteRulesCommand : public ICommand {
public:
    struct Entry {
        core::Uuid sectionId;
        domain::Rule rule;
    };

    DeleteRulesCommand(Workspace &workspace, QList<Entry> entries);

    [[nodiscard]] QString text() const override;
    [[nodiscard]] core::Status redo() override;
    [[nodiscard]] core::Status undo() override;

private:
    Workspace &m_workspace;
    QList<Entry> m_entries;
};

/// Change the content of a rule (name, action, logging, columns, ...).
class UpdateRuleCommand : public ICommand {
public:
    UpdateRuleCommand(Workspace &workspace, domain::Rule before, domain::Rule after);

    [[nodiscard]] QString text() const override;
    [[nodiscard]] core::Status validate() const override;
    [[nodiscard]] core::Status redo() override;
    [[nodiscard]] core::Status undo() override;

private:
    [[nodiscard]] core::Status apply(const domain::Rule &rule);

    Workspace &m_workspace;
    domain::Rule m_before;
    domain::Rule m_after;
};

/// Move rules to a different position and/or section.
class MoveRulesCommand : public ICommand {
public:
    struct Entry {
        core::Uuid ruleId;
        core::Uuid sourceSectionId;
        int sourcePosition{0};
        core::Uuid targetSectionId;
        int targetPosition{0};
    };

    MoveRulesCommand(Workspace &workspace, QList<Entry> entries, QString text);

    [[nodiscard]] QString text() const override { return m_text; }
    [[nodiscard]] core::Status redo() override;
    [[nodiscard]] core::Status undo() override;

private:
    [[nodiscard]] core::Status moveOnce(const Entry &entry, bool forward);

    Workspace &m_workspace;
    QList<Entry> m_entries;
    QString m_text;
};

/// Create, rename or delete a policy section.
class SectionCommand : public ICommand {
public:
    enum class Mode : int { Create, Update, Remove };

    SectionCommand(Workspace &workspace, Mode mode, core::Uuid policyId,
                   domain::PolicySection before, domain::PolicySection after);

    [[nodiscard]] QString text() const override;
    [[nodiscard]] core::Status redo() override;
    [[nodiscard]] core::Status undo() override;

private:
    Workspace &m_workspace;
    Mode m_mode;
    core::Uuid m_policyId;
    domain::PolicySection m_before;
    domain::PolicySection m_after;
};

/// Change policy-level metadata (name, description, assigned node).
class PolicyMetaCommand : public ICommand {
public:
    PolicyMetaCommand(Workspace &workspace, domain::Policy before, domain::Policy after);

    [[nodiscard]] QString text() const override;
    [[nodiscard]] core::Status validate() const override;
    [[nodiscard]] core::Status redo() override;
    [[nodiscard]] core::Status undo() override;

private:
    [[nodiscard]] core::Status apply(const domain::Policy &policy);

    Workspace &m_workspace;
    domain::Policy m_before;
    domain::Policy m_after;
};

} // namespace ww::application
