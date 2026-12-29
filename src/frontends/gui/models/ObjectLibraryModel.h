// Wulfwall — network object library model.
//
// A tree: categories on top, objects below, and each group expandable into its
// members (recursively). Groups are expanded lazily and a repeated object is
// never visited twice, so a malformed membership graph cannot hang the view.
// SPDX-License-Identifier: MIT
#pragma once

#include "application/Workspace.h"
#include "domain/NetworkObject.h"
#include "gui/IconProvider.h"
#include "gui/Theme.h"

#include <QAbstractItemModel>
#include <QSet>

#include <memory>
#include <vector>

namespace ww::gui {

class ObjectLibraryModel : public QAbstractItemModel {
    Q_OBJECT

public:
    enum class ScopeFilter { CurrentWorkspace, AllNodes, Shared, CurrentNode };

    enum Role : int {
        ObjectIdRole = Qt::UserRole + 1,
        ObjectTypeRole,
        IsGroupRole,
        UsageCountRole,
        FilterRole,
        CategoryRole,
    };

    static const char *const ObjectMimeType;

    /// The icon provider and theme are optional: without them the tree renders
    /// without icons, which is what the pure-model unit test relies on.
    explicit ObjectLibraryModel(application::Workspace &workspace,
                                const IconProvider *icons = nullptr,
                                const ThemeManager *theme = nullptr, QObject *parent = nullptr);
    ~ObjectLibraryModel() override;

    void refresh();
    /// Object ids for the given indexes (used by drag and drop and the editor).
    [[nodiscard]] QList<core::Uuid> objectIdsFor(const QModelIndexList &indexes) const;
    /// Find the index of an object anywhere in the tree.
    [[nodiscard]] QModelIndex indexForObject(const core::Uuid &id) const;
    void setFilterText(const QString &text);
    void setNodeScope(const core::Uuid &nodeId);
    void setScopeFilter(ScopeFilter filter);

    // QAbstractItemModel
    [[nodiscard]] QModelIndex index(int row, int column,
                                    const QModelIndex &parent = {}) const override;
    [[nodiscard]] QModelIndex parent(const QModelIndex &child) const override;
    [[nodiscard]] int rowCount(const QModelIndex &parent = {}) const override;
    [[nodiscard]] int columnCount(const QModelIndex &parent = {}) const override;
    [[nodiscard]] QVariant data(const QModelIndex &index, int role) const override;
    [[nodiscard]] QVariant headerData(int section, Qt::Orientation orientation,
                                      int role) const override;
    [[nodiscard]] Qt::ItemFlags flags(const QModelIndex &index) const override;
    [[nodiscard]] QStringList mimeTypes() const override;
    [[nodiscard]] QMimeData *mimeData(const QModelIndexList &indexes) const override;
    [[nodiscard]] bool hasChildren(const QModelIndex &parent = {}) const override;

private:
    struct Entry {
        bool category{false};
        domain::ObjectCategory categoryId{domain::ObjectCategory::Address};
        core::Uuid objectId;
        Entry *parent{nullptr};
        std::vector<std::unique_ptr<Entry>> children;
        bool expanded{false};

    };

    void rebuild();
    void buildCategory(Entry &category, domain::ObjectCategory id);
    void expandEntry(Entry *entry, QSet<core::Uuid> &visited, int depth);
    [[nodiscard]] Entry *entryFromIndex(const QModelIndex &index) const;
    [[nodiscard]] int rowOf(const Entry *entry) const;
    [[nodiscard]] const domain::NetworkObject *objectFor(const Entry *entry) const;
    [[nodiscard]] bool matchesScope(const domain::NetworkObject &object) const;

    application::Workspace &m_workspace;
    const IconProvider *m_icons{nullptr};
    const ThemeManager *m_theme{nullptr};
    std::unique_ptr<Entry> m_root;
    QString m_filter;
    core::Uuid m_nodeId;
    bool m_scoped{false};
    ScopeFilter m_scopeFilter{ScopeFilter::CurrentWorkspace};
};

} // namespace ww::gui
