// Wulfwall — policy editor model.
// SPDX-License-Identifier: MIT
#include "models/PolicyTableModel.h"

#include "application/Commands.h"
#include "core/Logging.h"
#include "domain/BuiltinObjects.h"

#include <QFont>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMimeData>

namespace ww::gui {

const char *const PolicyTableModel::ObjectMimeType = "application/x-wulfwall-object";
const char *const PolicyTableModel::RuleMimeType = "application/x-wulfwall-rule";

PolicyTableModel::PolicyTableModel(application::Workspace &workspace, CommandSink &sink,
                                   QObject *parent)
    : QAbstractTableModel(parent), m_workspace(workspace), m_sink(sink)
{
    refresh();
}

void PolicyTableModel::refresh()
{
    beginResetModel();
    m_rows.clear();
    const domain::Policy &policy = m_workspace.policy();
    int number = 0;
    for (const domain::PolicySection &section : policy.sections) {
        // Every section header is always shown: a filtered policy keeps its
        // structure, which is how the section list stays navigable.
        const bool visible = true;
        if (!visible)
            continue;
        RowEntry header;
        header.section = true;
        header.sectionId = section.id;
        m_rows.append(header);
        if (m_collapsedSections.contains(section.id))
            continue;
        for (const domain::Rule &rule : section.rules) {
            ++number;
            if (!matchesFilter(rule))
                continue;
            RowEntry entry;
            entry.section = false;
            entry.sectionId = section.id;
            entry.ruleId = rule.id;
            entry.ruleNumber = number;
            m_rows.append(entry);
        }
    }
    endResetModel();
}

void PolicyTableModel::setFilterText(const QString &text)
{
    const QString trimmed = text.trimmed();
    if (m_filter == trimmed)
        return;
    m_filter = trimmed;
    refresh();
}

bool PolicyTableModel::ruleUsesObject(const domain::Rule &rule) const
{
    if (m_objectFilter.isNull())
        return true;
    const auto contains = [this](const QList<core::Uuid> &refs) {
        return refs.contains(m_objectFilter);
    };
    return contains(rule.sources) || contains(rule.destinations) || contains(rule.services)
        || contains(rule.zones) || rule.scheduleId == m_objectFilter;
}

void PolicyTableModel::setObjectFilter(const core::Uuid &objectId)
{
    if (m_objectFilter == objectId)
        return;
    m_objectFilter = objectId;
    refresh();
}

bool PolicyTableModel::matchesFilter(const domain::Rule &rule) const
{
    if (!ruleUsesObject(rule))
        return false;
    if (m_filter.isEmpty())
        return true;
    const auto haystack = QStringLiteral("%1 %2 %3 %4 %5 %6")
                              .arg(rule.name, rule.comment,
                                   objectSummary(rule.sources), objectSummary(rule.destinations),
                                   objectSummary(rule.services),
                                   domain::ruleActionTable.labelOf(static_cast<int>(rule.action)));
    return haystack.contains(m_filter, Qt::CaseInsensitive);
}

int PolicyTableModel::rowCount(const QModelIndex &parent) const
{
    if (parent.isValid())
        return 0;
    return static_cast<int>(m_rows.size());
}

int PolicyTableModel::columnCount(const QModelIndex &parent) const
{
    if (parent.isValid())
        return 0;
    return ColumnCount;
}

bool PolicyTableModel::isSectionRow(int row) const
{
    return row >= 0 && row < m_rows.size() && m_rows.at(row).section;
}

int PolicyTableModel::rowForRule(const core::Uuid &ruleId) const
{
    for (int i = 0; i < m_rows.size(); ++i) {
        if (!m_rows.at(i).section && m_rows.at(i).ruleId == ruleId)
            return i;
    }
    return -1;
}

const domain::Rule *PolicyTableModel::ruleAt(int row) const
{
    if (row < 0 || row >= m_rows.size() || m_rows.at(row).section)
        return nullptr;
    return m_workspace.policy().findRule(m_rows.at(row).ruleId);
}

const domain::PolicySection *PolicyTableModel::sectionAt(int row) const
{
    if (row < 0 || row >= m_rows.size())
        return nullptr;
    for (const domain::PolicySection &section : m_workspace.policy().sections) {
        if (section.id == m_rows.at(row).sectionId)
            return &section;
    }
    return nullptr;
}

core::Uuid PolicyTableModel::sectionIdAt(int row) const
{
    if (row < 0 || row >= m_rows.size())
        return {};
    return m_rows.at(row).sectionId;
}

int PolicyTableModel::ruleNumberAt(int row) const
{
    if (row < 0 || row >= m_rows.size())
        return 0;
    return m_rows.at(row).ruleNumber;
}

QList<int> PolicyTableModel::ruleRows() const
{
    QList<int> rows;
    for (int i = 0; i < m_rows.size(); ++i) {
        if (!m_rows.at(i).section)
            rows.append(i);
    }
    return rows;
}

QList<core::Uuid> PolicyTableModel::refsFor(const domain::Rule &rule, Column column) const
{
    switch (column) {
    case Source: return rule.sources;
    case Destination: return rule.destinations;
    case Service: return rule.services;
    case Zones: return rule.zones;
    default: return {};
    }
}

domain::RuleField PolicyTableModel::fieldForColumn(Column column) const
{
    switch (column) {
    case Destination: return domain::RuleField::Destination;
    case Service: return domain::RuleField::Service;
    case Zones: return domain::RuleField::Zone;
    case Source:
    default: return domain::RuleField::Source;
    }
}

bool PolicyTableModel::columnAcceptsObjects(Column column) const
{
    return column == Source || column == Destination || column == Service || column == Zones;
}

QString PolicyTableModel::objectSummary(const QList<core::Uuid> &ids) const
{
    if (ids.isEmpty())
        return QStringLiteral("Any");
    QStringList names;
    names.reserve(ids.size());
    for (const core::Uuid &id : ids) {
        if (id == domain::anyObjectId()) {
            names.append(QStringLiteral("Any"));
            continue;
        }
        const domain::NetworkObject *object = m_workspace.findObject(id);
        names.append(object != nullptr ? object->name : QStringLiteral("(missing)"));
    }
    return names.join(QStringLiteral(", "));
}

const QList<domain::ObjectRef> PolicyTableModel::objectsFor(int row, Column column) const
{
    const domain::Rule *rule = ruleAt(row);
    if (rule == nullptr || !columnAcceptsObjects(column))
        return {};
    const QList<core::Uuid> refs = refsFor(*rule, column);
    if (refs.isEmpty()) {
        // An empty column is "Any" by contract; expose the wildcard chip so the
        // operator sees the same object the compiler will emit.
        const domain::NetworkObject *any = m_workspace.findObject(domain::anyObjectId());
        if (any != nullptr)
            return {any->toRef()};
        domain::ObjectRef ref;
        ref.id = domain::anyObjectId();
        ref.name = QStringLiteral("Any");
        ref.type = domain::ObjectType::Any;
        return {ref};
    }
    QList<domain::ObjectRef> out;
    out.reserve(refs.size());
    for (const core::Uuid &id : refs) {
        if (id == domain::anyObjectId()) {
            if (const domain::NetworkObject *any = m_workspace.findObject(id)) {
                out.append(any->toRef());
                continue;
            }
            domain::ObjectRef ref;
            ref.id = id;
            ref.name = QStringLiteral("Any");
            ref.type = domain::ObjectType::Any;
            out.append(ref);
            continue;
        }
        const domain::NetworkObject *object = m_workspace.findObject(id);
        if (object != nullptr) {
            out.append(object->toRef());
        } else {
            domain::ObjectRef ref;
            ref.id = id;
            ref.name = QStringLiteral("(missing)");
            out.append(ref);
        }
    }
    return out;
}

domain::Severity PolicyTableModel::severityFor(const core::Uuid &ruleId) const
{
    return m_workspace.validation().worstSeverityForRule(ruleId);
}

QString PolicyTableModel::cellText(int row, int column) const
{
    if (row < 0 || row >= m_rows.size())
        return {};
    const RowEntry entry = m_rows.at(row);
    if (entry.section) {
        const domain::PolicySection *section = sectionAt(row);
        return column == RuleNumber && section != nullptr ? section->name : QString();
    }
    const domain::Rule *rule = m_workspace.policy().findRule(entry.ruleId);
    if (rule == nullptr)
        return {};

    switch (column) {
    case RuleNumber: return QString::number(entry.ruleNumber);
    case Name: return rule->name;
    case Source: return objectSummary(rule->sources);
    case Destination: return objectSummary(rule->destinations);
    case Service: return objectSummary(rule->services);
    case Zones: return objectSummary(rule->zones);
    case Schedule:
        return rule->scheduleId.isNull() ? QStringLiteral("Always")
                                         : m_workspace.objectName(rule->scheduleId);
    case Target: {
        const domain::Node *node = m_workspace.findNode(m_workspace.policy().nodeId);
        return node != nullptr ? node->displayName : QStringLiteral("Unassigned");
    }
    case Comment: return rule->comment.isEmpty() ? rule->description : rule->comment;
    case Hits: return rule->hitCount == 0 ? QString() : QString::number(rule->hitCount);
    default: return {};
    }
}

QVariant PolicyTableModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() >= m_rows.size())
        return {};
    const RowEntry &entry = m_rows.at(index.row());
    const int column = index.column();

    if (role == IsSectionRowRole)
        return entry.section;
    if (role == RuleIdRole)
        return entry.section ? QVariant() : QVariant(core::uuidToString(entry.ruleId));
    if (role == SectionIdRole)
        return core::uuidToString(entry.sectionId);
    if (role == RuleNumberRole)
        return entry.ruleNumber;

    if (entry.section) {
        const domain::PolicySection *section = sectionAt(index.row());
        switch (role) {
        case Qt::DisplayRole:
            if (column == RuleNumber && section != nullptr)
                return section->name;
            return {};
        case Qt::ToolTipRole:
            return section != nullptr ? section->description : QString();
        case Qt::DecorationRole:
            if (column == RuleNumber)
                return m_collapsedSections.contains(entry.sectionId)
                    ? QStringLiteral("collapsed")
                    : QStringLiteral("expanded");
            return {};
        case Qt::FontRole: {
            QFont font;
            font.setBold(true);
            return font;
        }
        case Qt::BackgroundRole:
            return m_workspace.validation().issues().isEmpty() ? QVariant() : QVariant();
        case Qt::TextAlignmentRole:
            return QVariant(Qt::AlignLeft | Qt::AlignVCenter);
        default:
            return {};
        }
    }

    const domain::Rule *rule = m_workspace.policy().findRule(entry.ruleId);
    if (rule == nullptr)
        return {};

    switch (role) {
    case Qt::DisplayRole:
        if (column == Action)
            return domain::ruleActionTable.labelOf(static_cast<int>(rule->action));
        if (column == Logging)
            return domain::logModeTable.labelOf(static_cast<int>(rule->logging));
        if (column == Enabled)
            return {};
        if (column == Validation) {
            const auto issues = m_workspace.validation().forRule(rule->id);
            return issues.isEmpty() ? QString() : QString::number(issues.size());
        }
        return cellText(index.row(), column);

    case Qt::CheckStateRole:
        if (column == Enabled)
            return rule->enabled ? Qt::Checked : Qt::Unchecked;
        return {};

    case DisabledRole:
        return !rule->enabled;

    case Qt::FontRole:
        // Deliberately no strike-out decoration here: the delegate draws a single
        // continuous line across the row, because per-word decoration breaks up at
        // chip boundaries and looks nothing like the Forcepoint console.
        return QFont();

    case Qt::ForegroundRole:
        if (!rule->enabled)
            return QVariant();
        return {};

    case Qt::DecorationRole:
        if (column == Validation) {
            const domain::Severity severity = severityFor(rule->id);
            if (m_workspace.validation().forRule(rule->id).isEmpty())
                return {};
            switch (severity) {
            case domain::Severity::Critical:
            case domain::Severity::Error: return QStringLiteral("error");
            case domain::Severity::Warning: return QStringLiteral("warning");
            case domain::Severity::Info: return QStringLiteral("info");
            }
            return {};
        }
        return {};

    case ObjectRefsRole:
        return QVariant::fromValue(objectsFor(index.row(), static_cast<Column>(column)));

    case Qt::ToolTipRole: {
        if (columnAcceptsObjects(static_cast<Column>(column))) {
            const QList<core::Uuid> refs = refsFor(*rule, static_cast<Column>(column));
            if (refs.isEmpty())
                return QStringLiteral("Any — matches everything in this column");
            QStringList lines;
            for (const core::Uuid &id : refs) {
                const domain::NetworkObject *object = m_workspace.findObject(id);
                if (object != nullptr)
                    lines.append(object->displayLabel());
                else if (id == domain::anyObjectId())
                    lines.append(QStringLiteral("Any"));
                else
                    lines.append(QStringLiteral("(missing object)"));
            }
            return lines.join(QLatin1Char('\n'));
        }
        if (column == Validation) {
            QStringList lines;
            for (const validation::ValidationIssue &issue : m_workspace.validation().forRule(rule->id)) {
                lines.append(QStringLiteral("[%1] %2")
                                 .arg(domain::severityTable.labelOf(static_cast<int>(issue.severity)),
                                      issue.message));
            }
            return lines.join(QLatin1Char('\n'));
        }
        return cellText(index.row(), column);
    }

    case FilterRole:
        return QStringLiteral("%1 %2 %3 %4 %5 %6 %7")
            .arg(QString::number(entry.ruleNumber), rule->name, cellText(index.row(), Source),
                 cellText(index.row(), Destination), cellText(index.row(), Service),
                 domain::ruleActionTable.labelOf(static_cast<int>(rule->action)), rule->comment);

    case SeverityRole:
        return static_cast<int>(severityFor(rule->id));

    default:
        return {};
    }
}

QVariant PolicyTableModel::headerData(int section, Qt::Orientation orientation, int role) const
{
    if (role != Qt::DisplayRole || orientation != Qt::Horizontal)
        return {};
    switch (section) {
    case RuleNumber: return QStringLiteral("#");
    case Enabled: return QStringLiteral("On");
    case Name: return QStringLiteral("Rule name");
    case Source: return QStringLiteral("Source");
    case Destination: return QStringLiteral("Destination");
    case Service: return QStringLiteral("Service");
    case Action: return QStringLiteral("Action");
    case Logging: return QStringLiteral("Logging");
    case Schedule: return QStringLiteral("Schedule");
    case Zones: return QStringLiteral("Interface / Zone");
    case Target: return QStringLiteral("Target");
    case Comment: return QStringLiteral("Comment");
    case Validation: return QStringLiteral("Check");
    case Hits: return QStringLiteral("Hits");
    default: return {};
    }
}

Qt::ItemFlags PolicyTableModel::flags(const QModelIndex &index) const
{
    if (!index.isValid())
        return Qt::ItemIsEnabled | Qt::ItemIsDropEnabled;
    const RowEntry &entry = m_rows.at(index.row());
    if (entry.section)
        return Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsDropEnabled;

    Qt::ItemFlags result = Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsDragEnabled
        | Qt::ItemIsDropEnabled;
    if (index.column() == Enabled)
        result |= Qt::ItemIsUserCheckable;
    if (index.column() == Name || index.column() == Comment)
        result |= Qt::ItemIsEditable;
    if (columnAcceptsObjects(static_cast<Column>(index.column())))
        result |= Qt::ItemIsDropEnabled;
    return result;
}

bool PolicyTableModel::setData(const QModelIndex &index, const QVariant &value, int role)
{
    const domain::Rule *rule = ruleAt(index.row());
    if (rule == nullptr)
        return false;

    if (role == Qt::CheckStateRole && index.column() == Enabled) {
        const bool enabled = value.toInt() == Qt::Checked;
        if (enabled == rule->enabled)
            return true;
        return setRulesEnabled({index.row()}, enabled);
    }

    if (role == Qt::EditRole) {
        domain::Rule after = *rule;
        if (index.column() == Name)
            after.name = value.toString().trimmed();
        else if (index.column() == Comment)
            after.comment = value.toString();
        else
            return false;
        if (after.name == rule->name && after.comment == rule->comment)
            return true;
        return updateRule(*rule, after);
    }
    return false;
}

Qt::DropActions PolicyTableModel::supportedDropActions() const
{
    return Qt::CopyAction | Qt::MoveAction;
}

Qt::DropActions PolicyTableModel::supportedDragActions() const
{
    return Qt::CopyAction | Qt::MoveAction;
}

QStringList PolicyTableModel::mimeTypes() const
{
    return {QString::fromLatin1(ObjectMimeType), QString::fromLatin1(RuleMimeType)};
}

QMimeData *PolicyTableModel::mimeData(const QModelIndexList &indexes) const
{
    auto *mime = new QMimeData;
    QJsonArray objectIds;
    QJsonArray ruleIds;
    for (const QModelIndex &index : indexes) {
        if (!index.isValid())
            continue;
        const RowEntry &entry = m_rows.at(index.row());
        if (entry.section)
            continue;
        const QString ruleText = core::uuidToString(entry.ruleId);
        if (!ruleIds.contains(QJsonValue(ruleText)))
            ruleIds.append(ruleText);
    }
    Q_UNUSED(objectIds);
    if (ruleIds.isEmpty())
        return mime;
    mime->setData(QString::fromLatin1(RuleMimeType),
                  QJsonDocument(ruleIds).toJson(QJsonDocument::Compact));
    return mime;
}

bool PolicyTableModel::canDropMimeData(const QMimeData *data, Qt::DropAction action, int row,
                                       int column, const QModelIndex &parent) const
{
    Q_UNUSED(action);
    Q_UNUSED(row);
    if (data == nullptr)
        return false;
    if (data->hasFormat(QString::fromLatin1(ObjectMimeType))) {
        const int resolved = column >= 0 ? column : (parent.isValid() ? parent.column() : -1);
        return columnAcceptsObjects(static_cast<Column>(resolved));
    }
    return data->hasFormat(QString::fromLatin1(RuleMimeType));
}

bool PolicyTableModel::dropMimeData(const QMimeData *data, Qt::DropAction action, int row,
                                    int column, const QModelIndex &parent)
{
    if (data == nullptr)
        return false;
    // A view passes row == -1 and column == -1 when the drop lands *on* an item,
    // with the item carried by parent. Both forms must resolve to the same target
    // cell, otherwise an object drop silently does nothing.
    const int targetRow = row >= 0 ? row : (parent.isValid() ? parent.row() : -1);
    const int targetColumn = column >= 0 ? column : (parent.isValid() ? parent.column() : -1);

    if (data->hasFormat(QString::fromLatin1(ObjectMimeType))) {
        if (targetRow < 0 || targetColumn < 0
            || !columnAcceptsObjects(static_cast<Column>(targetColumn))) {
            return false;
        }
        if (isSectionRow(targetRow)) {
            // Dropping onto a section header creates a new rule in that section
            // with the dropped objects already placed in the matching column.
            const QByteArray payload = data->data(QString::fromLatin1(ObjectMimeType));
            const QJsonArray array = QJsonDocument::fromJson(payload).array();
            QList<core::Uuid> ids;
            for (const QJsonValue &value : array) {
                if (const auto id = core::uuidFromString(value.toString()))
                    ids.append(*id);
            }
            if (ids.isEmpty())
                return false;
            domain::Rule rule;
            rule.id = core::newUuid();
            rule.action = domain::RuleAction::Allow;
            rule.logging = domain::LogMode::Connections;
            rule.sources = {domain::anyObjectId()};
            rule.destinations = {domain::anyObjectId()};
            rule.services = {domain::anyObjectId()};
            rule.zones = {domain::anyObjectId()};
            rule.field(fieldForColumn(static_cast<Column>(targetColumn))) = ids;
            QList<application::InsertRulesCommand::Entry> entries;
            entries.append({m_rows.at(targetRow).sectionId, rule, 0});
            auto command = std::make_unique<application::InsertRulesCommand>(
                m_workspace, entries, QStringLiteral("Insert rule from dropped objects"));
            const bool ok = m_sink.execute(std::move(command));
            if (ok)
                refresh();
            return ok;
        }
        const QByteArray payload = data->data(QString::fromLatin1(ObjectMimeType));
        const QJsonArray array = QJsonDocument::fromJson(payload).array();
        QList<core::Uuid> ids;
        for (const QJsonValue &value : array) {
            if (const auto id = core::uuidFromString(value.toString()))
                ids.append(*id);
        }
        if (ids.isEmpty())
            return false;
        return dropObjectsIntoRule(targetRow, static_cast<Column>(targetColumn), ids,
                                   action != Qt::MoveAction);
    }

    if (data->hasFormat(QString::fromLatin1(RuleMimeType))) {
        const QByteArray payload = data->data(QString::fromLatin1(RuleMimeType));
        const QJsonArray array = QJsonDocument::fromJson(payload).array();
        QList<core::Uuid> ids;
        for (const QJsonValue &value : array) {
            if (const auto id = core::uuidFromString(value.toString()))
                ids.append(*id);
        }
        if (ids.isEmpty())
            return false;
        if (action == Qt::CopyAction)
            return duplicateRulesAt(ids, targetRow);
        QList<int> rows;
        for (const core::Uuid &id : ids) {
            const int found = rowForRule(id);
            if (found >= 0)
                rows.append(found);
        }
        return moveRules(rows, targetRow);
    }
    return false;
}

void PolicyTableModel::toggleSectionCollapsed(int row)
{
    const domain::PolicySection *section = sectionAt(row);
    if (section == nullptr)
        return;
    setSectionsCollapsed({section->id}, !m_collapsedSections.contains(section->id));
}

void PolicyTableModel::setSectionsCollapsed(const QList<core::Uuid> &sectionIds, bool collapsed)
{
    for (const core::Uuid &sectionId : sectionIds) {
        if (collapsed)
            m_collapsedSections.insert(sectionId);
        else
            m_collapsedSections.remove(sectionId);
        domain::PolicySection *section = nullptr;
        for (domain::PolicySection &candidate :
             const_cast<domain::Policy &>(m_workspace.policy()).sections) {
            if (candidate.id == sectionId) {
                section = &candidate;
                break;
            }
        }
        if (section == nullptr)
            continue;
        domain::PolicySection after = *section;
        after.collapsed = collapsed;
        if (auto status = m_workspace.policies().updateSection(after); !status) {
            qCWarning(lcGui) << "cannot persist section state:" << status.error().toString();
        }
    }
    refresh();
}

domain::Rule PolicyTableModel::currentRule(int row) const
{
    const domain::Rule *rule = ruleAt(row);
    return rule != nullptr ? *rule : domain::Rule{};
}

bool PolicyTableModel::insertRule(const core::Uuid &sectionId, int beforeRow)
{
    domain::Rule rule;
    rule.id = core::newUuid();
    rule.name = QString();
    rule.action = domain::RuleAction::Allow;
    rule.logging = domain::LogMode::Connections;
    rule.sources = {domain::anyObjectId()};
    rule.destinations = {domain::anyObjectId()};
    rule.services = {domain::anyObjectId()};

    int position = 1;
    if (beforeRow >= 0 && beforeRow < m_rows.size()) {
        const RowEntry &entry = m_rows.at(beforeRow);
        if (!entry.section && entry.sectionId == sectionId) {
            const domain::Rule *existing = ruleAt(beforeRow);
            position = existing != nullptr ? existing->order : 1;
        }
    }

    QList<application::InsertRulesCommand::Entry> entries;
    entries.append({sectionId, rule, position});
    auto command = std::make_unique<application::InsertRulesCommand>(
        m_workspace, entries, QStringLiteral("Insert rule"));
    const bool ok = m_sink.execute(std::move(command));
    if (ok)
        refresh();
    return ok;
}

bool PolicyTableModel::insertRuleFromTemplate(int beforeRow, const domain::Rule &templated)
{
    const domain::PolicySection *section = sectionAt(beforeRow);
    if (section == nullptr)
        return false;
    domain::Rule rule = templated;
    rule.id = core::newUuid();
    int position = 1;
    if (const domain::Rule *existing = ruleAt(beforeRow))
        position = existing->order;

    QList<application::InsertRulesCommand::Entry> entries;
    entries.append({section->id, rule, position});
    auto command = std::make_unique<application::InsertRulesCommand>(
        m_workspace, entries, QStringLiteral("Insert rule"));
    const bool ok = m_sink.execute(std::move(command));
    if (ok)
        refresh();
    return ok;
}

bool PolicyTableModel::duplicateRules(const QList<int> &rows)
{
    QList<int> sorted = rows;
    std::sort(sorted.begin(), sorted.end());
    QList<application::InsertRulesCommand::Entry> entries;
    // Insert after each source rule, from the highest row down so the recorded
    // positions stay valid while the list grows.
    for (auto it = sorted.crbegin(); it != sorted.crend(); ++it) {
        const domain::Rule *rule = ruleAt(*it);
        if (rule == nullptr)
            continue;
        domain::Rule copy = *rule;
        copy.id = core::newUuid();
        copy.name = rule->name.isEmpty() ? rule->name : rule->name + QStringLiteral(" (copy)");
        application::InsertRulesCommand::Entry entry;
        entry.sectionId = m_rows.at(*it).sectionId;
        entry.rule = copy;
        entry.position = rule->order + 1;
        entries.append(entry);
    }
    if (entries.isEmpty())
        return false;
    auto command = std::make_unique<application::InsertRulesCommand>(
        m_workspace, entries,
        entries.size() == 1 ? QStringLiteral("Duplicate rule")
                            : QStringLiteral("Duplicate %1 rules").arg(entries.size()));
    const bool ok = m_sink.execute(std::move(command));
    if (ok)
        refresh();
    return ok;
}

bool PolicyTableModel::deleteRules(const QList<int> &rows)
{
    QList<application::DeleteRulesCommand::Entry> entries;
    for (const int row : rows) {
        const domain::Rule *rule = ruleAt(row);
        if (rule == nullptr)
            continue;
        entries.append({m_rows.at(row).sectionId, *rule});
    }
    if (entries.isEmpty())
        return false;
    auto command = std::make_unique<application::DeleteRulesCommand>(m_workspace, entries);
    const bool ok = m_sink.execute(std::move(command));
    if (ok)
        refresh();
    return ok;
}

bool PolicyTableModel::setRulesEnabled(const QList<int> &rows, bool enabled)
{
    bool all = true;
    for (const int row : rows) {
        const domain::Rule *rule = ruleAt(row);
        if (rule != nullptr && rule->enabled != enabled) {
            all = false;
            break;
        }
    }
    if (all)
        return true;
    for (const int row : rows) {
        const domain::Rule *rule = ruleAt(row);
        if (rule == nullptr || rule->enabled == enabled)
            continue;
        domain::Rule after = *rule;
        after.enabled = enabled;
        if (!updateRule(*rule, after))
            return false;
    }
    return true;
}

bool PolicyTableModel::setRulesAction(const QList<int> &rows, domain::RuleAction action)
{
    for (const int row : rows) {
        const domain::Rule *rule = ruleAt(row);
        if (rule == nullptr || rule->action == action)
            continue;
        domain::Rule after = *rule;
        after.action = action;
        if (!updateRule(*rule, after))
            return false;
    }
    return true;
}

bool PolicyTableModel::setRulesLogging(const QList<int> &rows, domain::LogMode logging)
{
    for (const int row : rows) {
        const domain::Rule *rule = ruleAt(row);
        if (rule == nullptr || rule->logging == logging)
            continue;
        domain::Rule after = *rule;
        after.logging = logging;
        if (!updateRule(*rule, after))
            return false;
    }
    return true;
}

bool PolicyTableModel::updateRule(const domain::Rule &before, const domain::Rule &after)
{
    auto command = std::make_unique<application::UpdateRuleCommand>(m_workspace, before, after);
    const bool ok = m_sink.execute(std::move(command));
    if (ok)
        refresh();
    return ok;
}

bool PolicyTableModel::dropObjectsIntoRule(int row, Column column, const QList<core::Uuid> &objectIds,
                                          bool keepExisting)
{
    const domain::Rule *rule = ruleAt(row);
    if (rule == nullptr || !columnAcceptsObjects(column) || objectIds.isEmpty())
        return false;

    domain::Rule after = *rule;
    QList<core::Uuid> &field = after.field(fieldForColumn(column));
    if (!keepExisting) {
        field.clear();
    } else {
        // Dropping onto a cell that currently means "Any" replaces the wildcard:
        // appending to "Any" would be meaningless.
        field.removeAll(domain::anyObjectId());
    }
    for (const core::Uuid &id : objectIds) {
        if (!field.contains(id))
            field.append(id);
    }
    if (field.isEmpty())
        field.append(domain::anyObjectId());
    return updateRule(*rule, after);
}

bool PolicyTableModel::removeObjectFromRule(int row, Column column, const core::Uuid &objectId)
{
    const domain::Rule *rule = ruleAt(row);
    if (rule == nullptr || !columnAcceptsObjects(column))
        return false;
    domain::Rule after = *rule;
    QList<core::Uuid> &field = after.field(fieldForColumn(column));
    field.removeAll(objectId);
    if (field.isEmpty())
        field.append(domain::anyObjectId());
    return updateRule(*rule, after);
}

bool PolicyTableModel::moveRules(const QList<int> &rows, int targetRow)
{
    if (rows.isEmpty())
        return false;
    int targetSectionRow = targetRow;
    if (targetSectionRow < 0)
        targetSectionRow = m_rows.size() - 1;
    if (targetSectionRow >= m_rows.size())
        targetSectionRow = m_rows.size() - 1;

    const core::Uuid targetSection = sectionIdAt(targetSectionRow);
    if (targetSection.isNull())
        return false;

    // Target position = rule order that the drop row currently has (or append).
    int targetPosition = 1;
    const domain::Rule *targetRule = ruleAt(targetSectionRow);
    if (targetRule != nullptr && !m_rows.at(targetSectionRow).section)
        targetPosition = targetRule->order;

    QList<application::MoveRulesCommand::Entry> entries;
    for (const int row : rows) {
        const domain::Rule *rule = ruleAt(row);
        if (rule == nullptr)
            continue;
        application::MoveRulesCommand::Entry entry;
        entry.ruleId = rule->id;
        entry.sourceSectionId = m_rows.at(row).sectionId;
        entry.sourcePosition = rule->order;
        entry.targetSectionId = targetSection;
        entry.targetPosition = targetPosition;
        entries.append(entry);
    }
    if (entries.isEmpty())
        return false;
    auto command = std::make_unique<application::MoveRulesCommand>(
        m_workspace, entries,
        entries.size() == 1 ? QStringLiteral("Move rule")
                            : QStringLiteral("Move %1 rules").arg(entries.size()));
    const bool ok = m_sink.execute(std::move(command));
    if (ok)
        refresh();
    return ok;
}

bool PolicyTableModel::duplicateRulesAt(const QList<core::Uuid> &ruleIds, int targetRow)
{
    QList<application::InsertRulesCommand::Entry> entries;
    const core::Uuid sectionId = sectionIdAt(targetRow >= 0 ? targetRow : 0);
    if (sectionId.isNull())
        return false;
    int position = 1;
    if (const domain::Rule *target = ruleAt(targetRow))
        position = target->order;
    for (const core::Uuid &ruleId : ruleIds) {
        const domain::Rule *rule = m_workspace.policy().findRule(ruleId);
        if (rule == nullptr)
            continue;
        domain::Rule copy = *rule;
        copy.id = core::newUuid();
        entries.append({sectionId, copy, position});
        ++position;
    }
    if (entries.isEmpty())
        return false;
    auto command = std::make_unique<application::InsertRulesCommand>(
        m_workspace, entries, QStringLiteral("Copy rule"));
    const bool ok = m_sink.execute(std::move(command));
    if (ok)
        refresh();
    return ok;
}

} // namespace ww::gui