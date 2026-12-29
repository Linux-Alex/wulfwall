// Wulfwall — network object library model.
// SPDX-License-Identifier: MIT
#include "models/ObjectLibraryModel.h"

#include "domain/BuiltinObjects.h"
#include "domain/ObjectType.h"

#include <QFont>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMimeData>

#include <functional>

namespace ww::gui {

const char *const ObjectLibraryModel::ObjectMimeType = "application/x-wulfwall-object";

namespace {
constexpr int kMaxGroupDepth = 12;
}

ObjectLibraryModel::ObjectLibraryModel(application::Workspace &workspace,
                                       const IconProvider *icons, const ThemeManager *theme,
                                       QObject *parent)
    : QAbstractItemModel(parent), m_workspace(workspace), m_icons(icons), m_theme(theme)
{
    m_root = std::make_unique<Entry>();
    m_root->category = false;
    rebuild();
}

ObjectLibraryModel::~ObjectLibraryModel() = default;

void ObjectLibraryModel::refresh()
{
    beginResetModel();
    rebuild();
    endResetModel();
}

void ObjectLibraryModel::setFilterText(const QString &text)
{
    if (m_filter == text)
        return;
    beginResetModel();
    m_filter = text.trimmed();
    rebuild();
    endResetModel();
}

void ObjectLibraryModel::setNodeScope(const core::Uuid &nodeId)
{
    if (m_scoped && m_nodeId == nodeId)
        return;
    m_nodeId = nodeId;
    m_scoped = true;
    refresh();
}

void ObjectLibraryModel::setScopeFilter(ScopeFilter filter)
{
    if (m_scopeFilter == filter)
        return;
    m_scopeFilter = filter;
    refresh();
}

bool ObjectLibraryModel::matchesScope(const domain::NetworkObject &object) const
{
    switch (m_scopeFilter) {
    case ScopeFilter::AllNodes: return true;
    case ScopeFilter::Shared: return !object.isNodeSpecific();
    case ScopeFilter::CurrentNode:
        return object.isNodeSpecific() && !m_nodeId.isNull() && object.nodeId == m_nodeId;
    case ScopeFilter::CurrentWorkspace:
        return !m_scoped || object.isAvailableOn(m_nodeId);
    }
    return false;
}

void ObjectLibraryModel::rebuild()
{
    m_root->children.clear();
    if (m_workspace.policy().id.isNull() && m_workspace.objectList().isEmpty())
        return;
    for (const domain::ObjectCategory category : {domain::ObjectCategory::Address,
                                                  domain::ObjectCategory::Geography,
                                                  domain::ObjectCategory::Service,
                                                  domain::ObjectCategory::Schedule,
                                                  domain::ObjectCategory::Group}) {
        auto entry = std::make_unique<Entry>();
        entry->category = true;
        entry->categoryId = category;
        entry->parent = m_root.get();
        buildCategory(*entry, category);
        if (!entry->children.empty() || category == domain::ObjectCategory::Geography)
            m_root->children.push_back(std::move(entry));
    }
}

void ObjectLibraryModel::buildCategory(Entry &category, domain::ObjectCategory categoryId)
{
    for (const domain::NetworkObject &object : m_workspace.objectList()) {
        if (object.category() != categoryId
            || !matchesScope(object))
            continue;
        if (!m_filter.isEmpty()
            && !object.name.contains(m_filter, Qt::CaseInsensitive)
            && !object.displayValue().contains(m_filter, Qt::CaseInsensitive)
            && !object.tags.join(QLatin1Char(' ')).contains(m_filter, Qt::CaseInsensitive)) {
            continue;
        }
        auto entry = std::make_unique<Entry>();
        entry->category = false;
        entry->objectId = object.id;
        entry->parent = &category;
        category.children.push_back(std::move(entry));
    }
    QSet<core::Uuid> visited;
    for (const auto &child : category.children)
        expandEntry(child.get(), visited, 0);
}

void ObjectLibraryModel::expandEntry(Entry *entry, QSet<core::Uuid> &visited, int depth)
{
    if (entry == nullptr || entry->category || depth > kMaxGroupDepth)
        return;
    const domain::NetworkObject *object = objectFor(entry);
    if (object == nullptr || !object->isGroup() || object->members.isEmpty())
        return;
    if (visited.contains(entry->objectId))
        return;
    visited.insert(entry->objectId);
    entry->children.clear();
    for (const core::Uuid &memberId : object->members) {
        const auto *member = m_workspace.findObject(memberId);
        if (member != nullptr && !matchesScope(*member))
            continue;
        auto child = std::make_unique<Entry>();
        child->objectId = memberId;
        child->parent = entry;
        expandEntry(child.get(), visited, depth + 1);
        entry->children.push_back(std::move(child));
    }
    visited.remove(entry->objectId);
}

ObjectLibraryModel::Entry *ObjectLibraryModel::entryFromIndex(const QModelIndex &index) const
{
    if (!index.isValid())
        return m_root.get();
    return static_cast<Entry *>(index.internalPointer());
}

int ObjectLibraryModel::rowOf(const Entry *entry) const
{
    if (entry == nullptr || entry->parent == nullptr)
        return -1;
    const auto &siblings = entry->parent->children;
    for (int i = 0; i < static_cast<int>(siblings.size()); ++i) {
        if (siblings.at(static_cast<std::size_t>(i)).get() == entry)
            return i;
    }
    return -1;
}

const domain::NetworkObject *ObjectLibraryModel::objectFor(const Entry *entry) const
{
    if (entry == nullptr || entry->category)
        return nullptr;
    return m_workspace.findObject(entry->objectId);
}

QModelIndex ObjectLibraryModel::index(int row, int column, const QModelIndex &parent) const
{
    if (!hasIndex(row, column, parent))
        return {};
    Entry *parentEntry = entryFromIndex(parent);
    if (parentEntry == nullptr || row >= static_cast<int>(parentEntry->children.size()))
        return {};
    return createIndex(row, column, parentEntry->children.at(static_cast<std::size_t>(row)).get());
}

QModelIndex ObjectLibraryModel::parent(const QModelIndex &child) const
{
    if (!child.isValid())
        return {};
    Entry *entry = entryFromIndex(child);
    if (entry == nullptr || entry->parent == nullptr || entry->parent == m_root.get())
        return {};
    return createIndex(rowOf(entry->parent), 0, entry->parent);
}

int ObjectLibraryModel::rowCount(const QModelIndex &parent) const
{
    Entry *entry = entryFromIndex(parent);
    if (entry == nullptr)
        return 0;
    return static_cast<int>(entry->children.size());
}

int ObjectLibraryModel::columnCount(const QModelIndex &parent) const
{
    Q_UNUSED(parent);
    return 1;
}

bool ObjectLibraryModel::hasChildren(const QModelIndex &parent) const
{
    Entry *entry = entryFromIndex(parent);
    return entry != nullptr && !entry->children.empty();
}

QVariant ObjectLibraryModel::data(const QModelIndex &index, int role) const
{
    Entry *entry = entryFromIndex(index);
    if (entry == nullptr)
        return {};

    if (entry->category) {
        switch (role) {
        case CategoryRole:
            return static_cast<int>(entry->categoryId);
        case Qt::DecorationRole:
            if (m_icons == nullptr || m_theme == nullptr)
                return {};
            switch (entry->categoryId) {
            case domain::ObjectCategory::Address:
                return m_icons->icon(QStringLiteral("object-subnet"),
                                     m_theme->tokens().textDim, 15);
            case domain::ObjectCategory::Geography:
                return m_icons->icon(QStringLiteral("object-fqdn"), m_theme->tokens().textDim, 15);
            case domain::ObjectCategory::Service:
                return m_icons->icon(QStringLiteral("object-service"),
                                     m_theme->tokens().textDim, 15);
            case domain::ObjectCategory::Schedule:
                return m_icons->icon(QStringLiteral("object-schedule"),
                                     m_theme->tokens().textDim, 15);
            case domain::ObjectCategory::Group:
                return m_icons->icon(QStringLiteral("object-group"),
                                     m_theme->tokens().textDim, 15);
            }
            return {};
        case Qt::DisplayRole: {
            int count = static_cast<int>(entry->children.size());
            return QStringLiteral("%1 (%2)")
                .arg(domain::objectCategoryTable.labelOf(static_cast<int>(entry->categoryId)))
                .arg(count);
        }
        case Qt::FontRole: {
            QFont font;
            font.setBold(true);
            return font;
        }
        case Qt::ForegroundRole:
            return QVariant();
        default:
            return {};
        }
    }

    const domain::NetworkObject *object = objectFor(entry);
    if (object == nullptr) {
        if (role == Qt::DisplayRole)
            return QStringLiteral("(missing object)");
        return {};
    }

    switch (role) {
    case Qt::DecorationRole: {
        if (m_icons == nullptr || m_theme == nullptr)
            return {};
        const ThemeTokens &tokens = m_theme->tokens();
        QColor colour = tokens.textDim;
        if (domain::isGroupType(object->type))
            colour = tokens.accent;
        else if (domain::isServiceType(object->type))
            colour = tokens.info;
        else if (object->isDynamic())
            colour = tokens.warning;
        return m_icons->icon(domain::objectTypeIconName(object->type), colour, 15);
    }
    case Qt::DisplayRole:
        return object->isGroup()
            ? QStringLiteral("%1  (%2)").arg(object->name).arg(object->members.size())
            : QStringLiteral("%1  %2").arg(object->name, object->displayValue());
    case Qt::ToolTipRole:
        return QStringLiteral("%1\n%2\n%3")
            .arg(object->name, domain::objectTypeLabel(object->type), object->description);
    case Qt::UserRole:
        return domain::objectTypeIconName(object->type);
    case ObjectIdRole:
        return core::uuidToString(object->id);
    case ObjectTypeRole:
        return static_cast<int>(object->type);
    case IsGroupRole:
        return object->isGroup();
    case FilterRole:
        return object->name + QLatin1Char(' ') + object->displayValue() + QLatin1Char(' ')
            + object->tags.join(QLatin1Char(' ')) + QLatin1Char(' ')
            + domain::objectTypeLabel(object->type);
    default:
        return {};
    }
}

QVariant ObjectLibraryModel::headerData(int section, Qt::Orientation orientation, int role) const
{
    Q_UNUSED(section);
    Q_UNUSED(orientation);
    Q_UNUSED(role);
    return {};
}

Qt::ItemFlags ObjectLibraryModel::flags(const QModelIndex &index) const
{
    if (!index.isValid())
        return Qt::NoItemFlags;
    Entry *entry = entryFromIndex(index);
    if (entry != nullptr && entry->category)
        return Qt::ItemIsEnabled;
    return Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsDragEnabled;
}

QStringList ObjectLibraryModel::mimeTypes() const
{
    return {QString::fromLatin1(ObjectMimeType)};
}

QMimeData *ObjectLibraryModel::mimeData(const QModelIndexList &indexes) const
{
    auto *mime = new QMimeData;
    QJsonArray ids;
    for (const QModelIndex &index : indexes) {
        Entry *entry = entryFromIndex(index);
        if (entry == nullptr || entry->category)
            continue;
        const QString text = core::uuidToString(entry->objectId);
        if (!ids.contains(QJsonValue(text)))
            ids.append(text);
    }
    mime->setData(QString::fromLatin1(ObjectMimeType),
                  QJsonDocument(ids).toJson(QJsonDocument::Compact));
    return mime;
}

QList<core::Uuid> ObjectLibraryModel::objectIdsFor(const QModelIndexList &indexes) const
{
    QList<core::Uuid> ids;
    for (const QModelIndex &index : indexes) {
        Entry *entry = entryFromIndex(index);
        if (entry == nullptr || entry->category)
            continue;
        if (!ids.contains(entry->objectId))
            ids.append(entry->objectId);
    }
    return ids;
}

QModelIndex ObjectLibraryModel::indexForObject(const core::Uuid &id) const
{
    std::function<QModelIndex(Entry *, int)> walk = [&](Entry *entry, int depth) -> QModelIndex {
        if (entry == nullptr || depth > kMaxGroupDepth)
            return {};
        for (int i = 0; i < static_cast<int>(entry->children.size()); ++i) {
            Entry *child = entry->children.at(static_cast<std::size_t>(i)).get();
            if (!child->category && child->objectId == id)
                return createIndex(i, 0, child);
            const QModelIndex nested = walk(child, depth + 1);
            if (nested.isValid())
                return nested;
        }
        return {};
    };
    return walk(m_root.get(), 0);
}

} // namespace ww::gui
