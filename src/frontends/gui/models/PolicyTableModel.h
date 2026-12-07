// Wulfwall — policy editor model.
//
// A flat table whose row list interleaves collapsible section headers with rules.
// Object references are exposed as chips through a custom role, and drag/drop
// carries object UUIDs (never copied address text) or rule identifiers.
// SPDX-License-Identifier: MIT
#pragma once

#include "application/Workspace.h"
#include "domain/NetworkObject.h"
#include "domain/Policy.h"
#include "gui/UndoBridge.h"

#include <QAbstractTableModel>
#include <QMimeData>

Q_DECLARE_METATYPE(QList<ww::domain::ObjectRef>)

namespace ww::gui {

class PolicyTableModel : public QAbstractTableModel {
    Q_OBJECT

public:
    enum Column : int {
        RuleNumber = 0,
        Name,
        Source,
        Destination,
        Service,
        Action,
        Logging,
        Schedule,
        Zones,
        Target,
        Comment,
        Validation,
        Hits,
        ColumnCount,
    };

    enum Role : int {
        RuleIdRole = Qt::UserRole + 1,
        SectionIdRole,
        ObjectRefsRole,
        FilterRole,
        IsSectionRowRole,
        SeverityRole,
        RuleNumberRole,
        /// True when the rule is disabled. The view paints one continuous strike
        /// line across the whole row instead of striking each word separately.
        DisabledRole,
    };

    static const char *const ObjectMimeType; ///< "application/x-wulfwall-object"
    static const char *const RuleMimeType;   ///< "application/x-wulfwall-rule"

    PolicyTableModel(application::Workspace &workspace, CommandSink &sink, QObject *parent = nullptr);

    // QAbstractItemModel
    [[nodiscard]] int rowCount(const QModelIndex &parent = {}) const override;
    [[nodiscard]] int columnCount(const QModelIndex &parent = {}) const override;
    [[nodiscard]] QVariant data(const QModelIndex &index, int role) const override;
    [[nodiscard]] QVariant headerData(int section, Qt::Orientation orientation,
                                      int role) const override;
    [[nodiscard]] Qt::ItemFlags flags(const QModelIndex &index) const override;
    [[nodiscard]] bool setData(const QModelIndex &index, const QVariant &value, int role) override;
    [[nodiscard]] Qt::DropActions supportedDropActions() const override;
    [[nodiscard]] Qt::DropActions supportedDragActions() const override;
    [[nodiscard]] QStringList mimeTypes() const override;
    [[nodiscard]] QMimeData *mimeData(const QModelIndexList &indexes) const override;
    [[nodiscard]] bool canDropMimeData(const QMimeData *data, Qt::DropAction action, int row,
                                       int column, const QModelIndex &parent) const override;
    [[nodiscard]] bool dropMimeData(const QMimeData *data, Qt::DropAction action, int row,
                                    int column, const QModelIndex &parent) override;

    // Structure queries
    [[nodiscard]] bool isSectionRow(int row) const;
    [[nodiscard]] int rowForRule(const core::Uuid &ruleId) const;
    [[nodiscard]] const domain::Rule *ruleAt(int row) const;
    [[nodiscard]] const domain::PolicySection *sectionAt(int row) const;
    [[nodiscard]] core::Uuid sectionIdAt(int row) const;
    [[nodiscard]] int ruleNumberAt(int row) const;
    [[nodiscard]] QList<int> ruleRows() const;
    [[nodiscard]] const QList<domain::ObjectRef> objectsFor(int row, Column column) const;

    /// Rebuild the row index from the workspace (call after any change).
    void refresh();
    /// Filter rules by a text needle (name, address names, action, comment).
    /// Section headers stay visible while the section still has matching rules.
    void setFilterText(const QString &text);
    [[nodiscard]] QString filterText() const { return m_filter; }
    /// Toggle a section header's collapsed state (persisted).
    void toggleSectionCollapsed(int row);
    void setSectionsCollapsed(const QList<core::Uuid> &sectionIds, bool collapsed);
    /// True when the section of that row is collapsed.
    [[nodiscard]] bool isSectionCollapsed(int row) const;

    // Editing operations (all routed through the undo stack)
    [[nodiscard]] bool insertRule(const core::Uuid &sectionId, int beforeRow);
    [[nodiscard]] bool insertRuleFromTemplate(int beforeRow, const domain::Rule &templated);
    [[nodiscard]] bool duplicateRules(const QList<int> &rows);
    [[nodiscard]] bool deleteRules(const QList<int> &rows);
    [[nodiscard]] bool setRulesEnabled(const QList<int> &rows, bool enabled);
    [[nodiscard]] bool setRulesAction(const QList<int> &rows, domain::RuleAction action);
    [[nodiscard]] bool setRulesLogging(const QList<int> &rows, domain::LogMode logging);
    [[nodiscard]] bool dropObjectsIntoRule(int row, Column column, const QList<core::Uuid> &objectIds,
                                          bool keepExisting);
    [[nodiscard]] bool removeObjectFromRule(int row, Column column, const core::Uuid &objectId);
    [[nodiscard]] bool moveRules(const QList<int> &rows, int targetRow);
    [[nodiscard]] bool duplicateRulesAt(const QList<core::Uuid> &ruleIds, int targetRow);
    [[nodiscard]] bool updateRule(const domain::Rule &before, const domain::Rule &after);

    [[nodiscard]] domain::RuleField fieldForColumn(Column column) const;
    [[nodiscard]] bool columnAcceptsObjects(Column column) const;
    [[nodiscard]] QString objectSummary(const QList<core::Uuid> &ids) const;

    /// Restrict the editor to rules that reference one object, keeping every
    /// section header visible (the Forcepoint behaviour for "where used").
    void setObjectFilter(const core::Uuid &objectId);
    [[nodiscard]] core::Uuid objectFilter() const { return m_objectFilter; }
    /// True when the rule references the object being filtered on.
    [[nodiscard]] bool ruleUsesObject(const domain::Rule &rule) const;

private:
    struct RowEntry {
        bool section{false};
        core::Uuid sectionId;
        core::Uuid ruleId;
        int ruleNumber{0};
    };

    [[nodiscard]] QString cellText(int row, int column) const;
    [[nodiscard]] domain::Severity severityFor(const core::Uuid &ruleId) const;
    [[nodiscard]] QList<core::Uuid> refsFor(const domain::Rule &rule, Column column) const;
    [[nodiscard]] domain::Rule currentRule(int row) const;

    application::Workspace &m_workspace;
    CommandSink &m_sink;
    QList<RowEntry> m_rows;
    QSet<core::Uuid> m_collapsedSections;
    QString m_filter;
    core::Uuid m_objectFilter;
    [[nodiscard]] bool matchesFilter(const domain::Rule &rule) const;
};

} // namespace ww::gui