// Wulfwall — Forcepoint-style policy editor.
// SPDX-License-Identifier: MIT
#include "pages/PolicyEditorPage.h"

#include "application/Commands.h"
#include "core/Logging.h"
#include "dialogs/Dialogs.h"
#include "domain/BuiltinObjects.h"

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFontDatabase>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QDrag>
#include <QDragMoveEvent>
#include <QDropEvent>
#include <QFileDialog>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QMimeData>
#include <QPainter>
#include <QScrollBar>
#include <QSortFilterProxyModel>
#include <QStatusBar>
#include <QTimer>
#include <QToolBar>
#include <QVBoxLayout>

namespace ww::gui {
namespace {

QList<domain::ObjectType> allowedTypesFor(PolicyTableModel::Column column)
{
    switch (column) {
    case PolicyTableModel::Service:
        return {domain::ObjectType::TcpService, domain::ObjectType::UdpService,
                domain::ObjectType::IcmpService, domain::ObjectType::PortRange,
                domain::ObjectType::Protocol, domain::ObjectType::GroupStatic,
                domain::ObjectType::GroupDynamic};
    case PolicyTableModel::Zones:
        return {domain::ObjectType::Interface, domain::ObjectType::SecurityZone,
                domain::ObjectType::VpnNetwork, domain::ObjectType::DockerNetwork,
                domain::ObjectType::GroupStatic, domain::ObjectType::GroupDynamic};
    case PolicyTableModel::Source:
    case PolicyTableModel::Destination:
        return {domain::ObjectType::Ipv4Host, domain::ObjectType::Ipv6Host,
                domain::ObjectType::Ipv4Subnet, domain::ObjectType::Ipv6Subnet,
                domain::ObjectType::IpRange, domain::ObjectType::Fqdn,
                domain::ObjectType::MacAddress, domain::ObjectType::Interface,
                domain::ObjectType::SecurityZone, domain::ObjectType::DockerContainer,
                domain::ObjectType::DockerNetwork, domain::ObjectType::DockerLabelSelector,
                domain::ObjectType::VpnPeer, domain::ObjectType::VpnNetwork,
                domain::ObjectType::GroupStatic, domain::ObjectType::GroupDynamic,
                domain::ObjectType::Any};
    default:
        return {};
    }
}

} // namespace

PolicyTableView::PolicyTableView(QWidget *parent) : QTableView(parent)
{
    setSelectionBehavior(QAbstractItemView::SelectRows);
    setSelectionMode(QAbstractItemView::ExtendedSelection);
    setDragEnabled(true);
    setAcceptDrops(true);
    setDropIndicatorShown(false); // custom indicator
    setDragDropMode(QAbstractItemView::DragDrop);
    setDefaultDropAction(Qt::MoveAction);
    setEditTriggers(QAbstractItemView::DoubleClicked | QAbstractItemView::EditKeyPressed
                    | QAbstractItemView::SelectedClicked);
    setWordWrap(false);
    setShowGrid(false);
    setAlternatingRowColors(false);
    setCornerButtonEnabled(false);
    verticalHeader()->setVisible(false);
    verticalHeader()->setSectionResizeMode(QHeaderView::Fixed);
    horizontalHeader()->setHighlightSections(false);
    horizontalHeader()->setStretchLastSection(false);
    setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
    setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
}

void PolicyTableView::dragMoveEvent(QDragMoveEvent *event)
{
    QTableView::dragMoveEvent(event);
    const QModelIndex index = indexAt(event->position().toPoint());
    int row = index.isValid() ? index.row() : (model() != nullptr ? model()->rowCount() : -1);
    // Dropping on the lower half of a row inserts after it.
    if (index.isValid()) {
        const QRect rect = visualRect(index);
        if (event->position().toPoint().y() > rect.center().y())
            ++row;
    }
    m_dropRow = row;
    viewport()->update();
}

void PolicyTableView::dragLeaveEvent(QDragLeaveEvent *event)
{
    m_dropRow = -1;
    viewport()->update();
    QTableView::dragLeaveEvent(event);
}

void PolicyTableView::dropEvent(QDropEvent *event)
{
    m_dropRow = -1;
    viewport()->update();
    QTableView::dropEvent(event);
}

void PolicyTableView::paintEvent(QPaintEvent *event)
{
    QTableView::paintEvent(event);
    if (m_dropRow < 0)
        return;
    QPainter painter(viewport());
    painter.setRenderHint(QPainter::Antialiasing, true);
    const int row = std::min(m_dropRow, model() != nullptr ? model()->rowCount() : 0);
    int y = 0;
    if (model() != nullptr && model()->rowCount() > 0) {
        if (row < model()->rowCount())
            y = rowViewportPosition(row);
        else
            y = rowViewportPosition(model()->rowCount() - 1) + rowHeight(model()->rowCount() - 1);
    }
    QPen pen(QColor(0x4f, 0x9c, 0xf9));
    pen.setWidth(2);
    painter.setPen(pen);
    painter.drawLine(0, y, viewport()->width(), y);
}

void PolicyTableView::keyPressEvent(QKeyEvent *event)
{
    if (event->matches(QKeySequence::Copy) || (event->modifiers() & Qt::ControlModifier
                                               && event->key() == Qt::Key_C)) {
        // Copy the selected rules as portable JSON, so they can be pasted into
        // another policy or another Wulfwall instance.
        auto *policyModel = qobject_cast<PolicyTableModel *>(model());
        if (policyModel == nullptr)
            return;
        QJsonArray rules;
        for (const QModelIndex &index : selectionModel()->selectedRows())
            if (const domain::Rule *rule = policyModel->ruleAt(index.row()))
                rules.append(rule->toJson());
        if (!rules.isEmpty()) {
            auto *mime = new QMimeData;
            mime->setData(QString::fromLatin1(PolicyTableModel::RuleMimeType),
                          QJsonDocument(rules).toJson(QJsonDocument::Compact));
            QApplication::clipboard()->setMimeData(mime);
        }
        return;
    }
    if ((event->modifiers() & Qt::ControlModifier) && event->key() == Qt::Key_D) {
        auto *policyModel = qobject_cast<PolicyTableModel *>(model());
        if (policyModel != nullptr) {
            QList<int> rows;
            for (const QModelIndex &index : selectionModel()->selectedRows())
                rows.append(index.row());
            (void)policyModel->duplicateRules(rows);
            return;
        }
    }
    QTableView::keyPressEvent(event);
}

void PolicyTableView::mouseDoubleClickEvent(QMouseEvent *event)
{
    const QModelIndex index = indexAt(event->position().toPoint());
    if (!index.isValid()) {
        QTableView::mouseDoubleClickEvent(event);
        return;
    }
    auto *policyModel = qobject_cast<PolicyTableModel *>(model());
    const auto column = static_cast<PolicyTableModel::Column>(index.column());
    if (policyModel != nullptr && policyModel->isSectionRow(index.row())) {
        policyModel->toggleSectionCollapsed(index.row());
        return;
    }
    // Double click in an object column opens the object picker, which is much
    // faster than typing comma separated names.
    if (policyModel != nullptr && policyModel->columnAcceptsObjects(column)) {
        emit doubleClicked(index);
        return;
    }
    QTableView::mouseDoubleClickEvent(event);
}

PolicyEditorPage::PolicyEditorPage(application::Workspace &workspace, ThemeManager &theme,
                                         const IconProvider &icons, UndoBridge &undo,
                                         QWidget *parent)
    : QWidget(parent), m_workspace(workspace), m_theme(theme), m_icons(icons), m_undo(undo)
{
    buildUi();
}

void PolicyEditorPage::buildUi()
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);

    m_toolBar = new QToolBar;
    m_toolBar->setObjectName(QStringLiteral("PolicyToolBar"));
    m_toolBar->setMovable(false);
    layout->addWidget(m_toolBar);

    m_model = new PolicyTableModel(m_workspace, m_undo, this);
    m_view = new PolicyTableView;
    m_view->setModel(m_model);
    m_view->setItemDelegate(new ObjectChipsDelegate(m_theme, m_icons, m_view));

    auto *header = m_view->horizontalHeader();
    header->setSectionResizeMode(QHeaderView::Interactive);
    m_view->setColumnWidth(PolicyTableModel::RuleNumber, 52);
    m_view->setColumnWidth(PolicyTableModel::Enabled, 42);
    m_view->setColumnWidth(PolicyTableModel::Name, 260);
    m_view->setColumnWidth(PolicyTableModel::Source, 210);
    m_view->setColumnWidth(PolicyTableModel::Destination, 210);
    m_view->setColumnWidth(PolicyTableModel::Service, 170);
    m_view->setColumnWidth(PolicyTableModel::Action, 88);
    m_view->setColumnWidth(PolicyTableModel::Logging, 130);
    m_view->setColumnWidth(PolicyTableModel::Schedule, 130);
    m_view->setColumnWidth(PolicyTableModel::Zones, 150);
    m_view->setColumnWidth(PolicyTableModel::Target, 140);
    m_view->setColumnWidth(PolicyTableModel::Comment, 260);
    m_view->setColumnWidth(PolicyTableModel::Validation, 64);
    m_view->setColumnWidth(PolicyTableModel::Hits, 70);

    layout->addWidget(m_view, 1);

    m_summary = new QLabel;
    m_summary->setProperty("role", "dim");
    m_summary->setContentsMargins(10, 4, 10, 6);
    layout->addWidget(m_summary);

    connect(m_view, &QTableView::doubleClicked, this, [this](const QModelIndex &index) {
        if (index.column() == PolicyTableModel::Name || index.column() == PolicyTableModel::Comment)
            return; // inline editing handles these
        const auto column = static_cast<PolicyTableModel::Column>(index.column());
        if (!m_model->columnAcceptsObjects(column))
            return;
        const QModelIndex current = m_view->currentIndex();
        Q_UNUSED(current);
        ObjectPickerDialog picker(m_workspace, m_theme, m_icons, allowedTypesFor(column), this);
        if (picker.exec() != QDialog::Accepted)
            return;
        const QList<core::Uuid> selected = picker.selectedObjects();
        if (selected.isEmpty())
            return;
        (void)m_model->dropObjectsIntoRule(index.row(), column, selected,
                                          /*keepExisting=*/false);
    });
    connect(m_view->selectionModel(), &QItemSelectionModel::selectionChanged, this,
            [this] { updateActions(); });
    connect(m_view, &QTableView::clicked, this, [this](const QModelIndex &index) {
        if (m_model->isSectionRow(index.row()))
            m_model->toggleSectionCollapsed(index.row());
    });
    connect(m_view->horizontalHeader(), &QHeaderView::sectionResized, this,
            [this] { updateSectionSpans(); });

    // Right-click anywhere in the table: on a rule, on a cell, or on empty space.
    m_view->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_view, &QTableView::customContextMenuRequested, this,
            [this](const QPoint &position) { showContextMenu(position); });
    // Object columns advertise their contents in a tooltip; the chips are already
    // click-through, so a double click opens the picker and a right click the menu.
    m_view->setToolTip(QStringLiteral("Drag objects here from the object library, or "
                                      "double-click a cell to pick them. Right-click for more."));

    buildToolBar(m_toolBar);
    refresh();
    // Size the columns to the real content once, so object names are visible
    // without the operator having to drag every separator.
    QTimer::singleShot(0, this, [this] {
        fitColumnsToContent();
    });
}

void PolicyEditorPage::buildToolBar(QToolBar *toolBar)
{
    m_toolBar = toolBar;
    const ThemeTokens &tokens = m_theme.tokens();
    const auto add = [this, tokens](const QString &icon, const QString &text, const QString &tip) {
        QAction *action = m_toolBar->addAction(m_icons.icon(icon, tokens.text, 16), text);
        action->setToolTip(tip);
        m_toolBar->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
        m_iconBindings.append({action, icon});
        return action;
    };

    m_policySelector = new QComboBox;
    m_policySelector->setMinimumWidth(220);
    m_policySelector->setToolTip(QStringLiteral("Active policy"));
    m_toolBar->addWidget(m_policySelector);
    connect(m_policySelector, &QComboBox::activated, this, [this](int index) {
        const core::Uuid id = core::uuidFromStringOrNil(m_policySelector->itemData(index).toString());
        if (!id.isNull())
            emit policyActivated(id);
    });
    QAction *newPolicy = m_toolBar->addAction(
        m_icons.icon(QStringLiteral("action-add"), tokens.text, 16), QStringLiteral("New"));
    m_iconBindings.append({newPolicy, QStringLiteral("action-add")});
    newPolicy->setToolTip(QStringLiteral("Create a new policy"));
    connect(newPolicy, &QAction::triggered, this, [this] { emit newPolicyRequested(); });
    m_toolBar->addSeparator();

    QAction *insert = add(QStringLiteral("action-add"), QStringLiteral("Insert rule"),
                          QStringLiteral("Insert a rule above the selection (Ctrl+Shift+N)"));
    insert->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+N")));
    insert->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    connect(insert, &QAction::triggered, this, [this] { insertRuleAtSelection(true); });

    QAction *duplicate = add(QStringLiteral("action-duplicate"), QStringLiteral("Duplicate"),
                             QStringLiteral("Duplicate the selected rules (Ctrl+D)"));
    connect(duplicate, &QAction::triggered, this, [this] {
        QList<int> rows = selectedRows();
        if (!rows.isEmpty())
            (void)m_model->duplicateRules(rows);
    });

    QAction *remove = add(QStringLiteral("action-delete"), QStringLiteral("Delete"),
                          QStringLiteral("Delete the selected rules (Del)"));
    connect(remove, &QAction::triggered, this, [this] {
        const QList<int> rows = selectedRows();
        if (rows.isEmpty())
            return;
        const auto answer = QMessageBox::question(
            this, QStringLiteral("Delete rules"),
            QStringLiteral("Delete %1 selected rule(s)? This can be undone.").arg(rows.size()));
        if (answer == QMessageBox::Yes)
            (void)m_model->deleteRules(rows);
    });

    m_toolBar->addSeparator();

    QAction *enable = add(QStringLiteral("action-shield-check"), QStringLiteral("Enable"),
                          QStringLiteral("Enable the selected rules"));
    connect(enable, &QAction::triggered, this, [this] {
        (void)m_model->setRulesEnabled(selectedRows(), true);
    });
    QAction *disable = add(QStringLiteral("state-disabled"), QStringLiteral("Disable"),
                           QStringLiteral("Disable the selected rules"));
    connect(disable, &QAction::triggered, this, [this] {
        (void)m_model->setRulesEnabled(selectedRows(), false);
    });

    auto *actionCombo = new QComboBox;
    actionCombo->addItem(QStringLiteral("Set action: Allow"), static_cast<int>(domain::RuleAction::Allow));
    actionCombo->addItem(QStringLiteral("Set action: Deny"), static_cast<int>(domain::RuleAction::Deny));
    actionCombo->addItem(QStringLiteral("Set action: Reject"), static_cast<int>(domain::RuleAction::Reject));
    actionCombo->setToolTip(QStringLiteral("Apply an action to every selected rule"));
    connect(actionCombo, &QComboBox::activated, this, [this, actionCombo](int index) {
        const auto action = static_cast<domain::RuleAction>(actionCombo->itemData(index).toInt());
        (void)m_model->setRulesAction(selectedRows(), action);
        actionCombo->setCurrentIndex(-1);
    });
    m_toolBar->addWidget(actionCombo);

    auto *logCombo = new QComboBox;
    for (const int value : domain::logModeTable.values())
        logCombo->addItem(domain::logModeTable.labelOf(value), value);
    logCombo->setToolTip(QStringLiteral("Apply logging to every selected rule"));
    connect(logCombo, &QComboBox::activated, this, [this, logCombo](int index) {
        (void)m_model->setRulesLogging(
            selectedRows(), static_cast<domain::LogMode>(logCombo->itemData(index).toInt()));
        logCombo->setCurrentIndex(-1);
    });
    m_toolBar->addWidget(logCombo);

    m_toolBar->addSeparator();
    QAction *properties = add(QStringLiteral("action-edit"), QStringLiteral("Properties"),
                              QStringLiteral("Edit the selected rule in full"));
    connect(properties, &QAction::triggered, this, [this] {
        const QList<int> rows = selectedRows();
        if (!rows.isEmpty())
            showRuleProperties(rows.first());
    });

    QAction *preview = add(QStringLiteral("action-compare"), QStringLiteral("Preview"),
                           QStringLiteral("Show the generated configuration"));
    connect(preview, &QAction::triggered, this, [this] { exportPreview(); });

    auto *spacer = new QWidget;
    spacer->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    m_toolBar->addWidget(spacer);

    m_filter = new QLineEdit;
    m_filter->setPlaceholderText(QStringLiteral("Filter rules"));
    m_filter->setClearButtonEnabled(true);
    m_filter->setMaximumWidth(240);
    m_filter->setToolTip(QStringLiteral("Filter by rule name, object name, action or comment"));
    m_toolBar->addWidget(m_filter);
    connect(m_filter, &QLineEdit::textChanged, this, [this](const QString &text) {
        m_model->setFilterText(text);
        updateSectionSpans();
        updateActions();
    });
}

void PolicyEditorPage::updateSectionSpans()
{
    // Section headers span every column.
    int row = 0;
    while (row < m_model->rowCount()) {
        if (m_model->isSectionRow(row)) {
            m_view->setSpan(row, 0, 1, PolicyTableModel::ColumnCount);
            ++row;
            continue;
        }
        ++row;
    }
}

void PolicyEditorPage::updateActions()
{
    const QList<int> rows = selectedRows();
    if (m_summary != nullptr) {
        m_summary->setText(QStringLiteral("%1 rule(s) in %2 section(s) · %3 selected · %4")
                               .arg(m_workspace.policy().ruleCount())
                               .arg(m_workspace.policy().sections.size())
                               .arg(rows.size())
                               .arg(m_workspace.validation().summaryLine()));
    }
}

QList<int> PolicyEditorPage::selectedRows() const
{
    QList<int> rows;
    if (m_view->selectionModel() == nullptr)
        return rows;
    for (const QModelIndex &index : m_view->selectionModel()->selectedRows()) {
        if (!m_model->isSectionRow(index.row()))
            rows.append(index.row());
    }
    std::sort(rows.begin(), rows.end());
    return rows;
}

void PolicyEditorPage::refresh()
{
    if (m_policySelector != nullptr) {
        const QSignalBlocker blocker(m_policySelector);
        m_policySelector->clear();
        int active = -1;
        for (const db::PolicySummary &summary : m_workspace.policySummaries()) {
            m_policySelector->addItem(summary.name, core::uuidToString(summary.id));
            if (summary.id == m_workspace.policyId())
                active = m_policySelector->count() - 1;
        }
        m_policySelector->setCurrentIndex(active);
    }
    m_model->refresh();
    updateSectionSpans();
    updateActions();
}

void PolicyEditorPage::refreshIcons()
{
    const ThemeTokens &tokens = m_theme.tokens();
    for (const auto &binding : m_iconBindings)
        binding.first->setIcon(m_icons.icon(binding.second, tokens.text, 16));
}

void PolicyEditorPage::focusFilter()
{
    if (m_filter != nullptr) {
        m_filter->setFocus(Qt::ShortcutFocusReason);
        m_filter->selectAll();
    }
}

void PolicyEditorPage::insertRuleAtSelection(bool above)
{
    const QList<int> rows = selectedRows();
    int targetRow = rows.isEmpty() ? -1 : (above ? rows.first() : rows.last() + 1);
    core::Uuid sectionId;
    if (rows.isEmpty()) {
        // No selection: use the first section.
        if (!m_workspace.policy().sections.isEmpty())
            sectionId = m_workspace.policy().sections.first().id;
    } else {
        sectionId = m_model->sectionIdAt(rows.first());
    }
    if (sectionId.isNull())
        return;
    const bool inserted = m_model->insertRule(sectionId, targetRow);
    if (inserted)
        emit statusMessage(QStringLiteral("Rule inserted"));
}

void PolicyEditorPage::showRuleProperties(int row)
{
    const domain::Rule *rule = m_model->ruleAt(row);
    if (rule == nullptr)
        return;
    RulePropertiesDialog dialog(m_workspace, m_theme, m_icons, *rule, this);
    if (dialog.exec() != QDialog::Accepted)
        return;
    (void)m_model->updateRule(*rule, dialog.result());
}

void PolicyEditorPage::fitColumnsToContent()
{
    m_view->resizeColumnsToContents();
    for (int column = 0; column < PolicyTableModel::ColumnCount; ++column) {
        if (m_view->columnWidth(column) > 460)
            m_view->setColumnWidth(column, 460);
        if (m_view->columnWidth(column) < 46)
            m_view->setColumnWidth(column, 46);
    }
    updateSectionSpans();
}

bool PolicyEditorPage::moveSelectedRules(int delta)
{
    const QList<int> rows = selectedRows();
    if (rows.isEmpty())
        return false;
    // Move one step at a time so the undo history stays comprehensible.
    if (delta < 0) {
        const domain::Rule *rule = m_model->ruleAt(rows.first());
        if (rule == nullptr || rule->order <= 1)
            return false;
        application::MoveRulesCommand::Entry entry;
        entry.ruleId = rule->id;
        entry.sourceSectionId = m_model->sectionIdAt(rows.first());
        entry.sourcePosition = rule->order;
        entry.targetSectionId = entry.sourceSectionId;
        entry.targetPosition = rule->order - 1;
        QList<application::MoveRulesCommand::Entry> entries{entry};
        const bool ok = m_undo.execute(std::make_unique<application::MoveRulesCommand>(
            m_workspace, entries, QStringLiteral("Move rule up")));
        if (ok)
            m_model->refresh();
        return ok;
    }
    const domain::Rule *rule = m_model->ruleAt(rows.last());
    if (rule == nullptr)
        return false;
    QList<application::MoveRulesCommand::Entry> entries;
    application::MoveRulesCommand::Entry entry;
    entry.ruleId = rule->id;
    entry.sourceSectionId = m_model->sectionIdAt(rows.last());
    entry.sourcePosition = rule->order;
    entry.targetSectionId = entry.sourceSectionId;
    entry.targetPosition = rule->order + 2; // insert after the next rule
    entries.append(entry);
    const bool ok = m_undo.execute(std::make_unique<application::MoveRulesCommand>(
        m_workspace, entries, QStringLiteral("Move rule down")));
    if (ok)
        m_model->refresh();
    return ok;
}

void PolicyEditorPage::showContextMenu(const QPoint &position)
{
    const QModelIndex index = m_view->indexAt(position);
    QMenu menu(this);
    const ThemeTokens &tokens = m_theme.tokens();
    Q_UNUSED(tokens);
    if (index.isValid()) {
        if (m_model->isSectionRow(index.row())) {
            QAction *toggle = menu.addAction(QStringLiteral("Collapse or expand section"));
            connect(toggle, &QAction::triggered, this,
                    [this, index] { m_model->toggleSectionCollapsed(index.row()); });
        } else {
            const auto column = static_cast<PolicyTableModel::Column>(index.column());
            if (m_model->columnAcceptsObjects(column)) {
                QAction *pick = menu.addAction(QStringLiteral("Select objects..."));
                connect(pick, &QAction::triggered, this, [this, index, column] {
                    ObjectPickerDialog picker(m_workspace, m_theme, m_icons, allowedTypesFor(column),
                                              this);
                    if (picker.exec() != QDialog::Accepted)
                        return;
                    const QList<core::Uuid> selected = picker.selectedObjects();
                    if (!selected.isEmpty())
                        (void)m_model->dropObjectsIntoRule(index.row(), column, selected, false);
                });
                QMenu *removeMenu = menu.addMenu(QStringLiteral("Remove object"));
                for (const domain::ObjectRef &ref : m_model->objectsFor(index.row(), column)) {
                    QAction *entry = removeMenu->addAction(ref.name);
                    connect(entry, &QAction::triggered, this,
                            [this, index, column, id = ref.id] {
                                (void)m_model->removeObjectFromRule(index.row(), column, id);
                            });
                }
                menu.addSeparator();
            }
            QAction *properties = menu.addAction(QStringLiteral("Rule properties..."));
            connect(properties, &QAction::triggered, this,
                    [this, row = index.row()] { showRuleProperties(row); });
            menu.addSeparator();
            QAction *insertAbove = menu.addAction(QStringLiteral("Insert rule above"));
            insertAbove->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+N")));
            connect(insertAbove, &QAction::triggered, this, [this, row = index.row()] {
                const core::Uuid sectionId = m_model->sectionIdAt(row);
                (void)m_model->insertRule(sectionId, row);
            });
            QAction *insertBelow = menu.addAction(QStringLiteral("Insert rule below"));
            connect(insertBelow, &QAction::triggered, this, [this, row = index.row()] {
                const core::Uuid sectionId = m_model->sectionIdAt(row);
                (void)m_model->insertRule(sectionId, row + 2);
            });
            menu.addSeparator();
            QAction *duplicate = menu.addAction(QStringLiteral("Duplicate"));
            duplicate->setShortcut(QKeySequence(QStringLiteral("Ctrl+D")));
            connect(duplicate, &QAction::triggered, this,
                    [this] { (void)m_model->duplicateRules(selectedRows()); });
            QAction *remove = menu.addAction(QStringLiteral("Delete"));
            remove->setShortcut(QKeySequence::Delete);
            connect(remove, &QAction::triggered, this,
                    [this] { (void)m_model->deleteRules(selectedRows()); });
            menu.addSeparator();
            QAction *moveUp = menu.addAction(QStringLiteral("Move up"));
            connect(moveUp, &QAction::triggered, this, [this] { (void)moveSelectedRules(-1); });
            QAction *moveDown = menu.addAction(QStringLiteral("Move down"));
            connect(moveDown, &QAction::triggered, this, [this] { (void)moveSelectedRules(1); });
            menu.addSeparator();
            QAction *enable = menu.addAction(QStringLiteral("Enable"));
            connect(enable, &QAction::triggered, this,
                    [this] { (void)m_model->setRulesEnabled(selectedRows(), true); });
            QAction *disable = menu.addAction(QStringLiteral("Disable (strike through)"));
            connect(disable, &QAction::triggered, this,
                    [this] { (void)m_model->setRulesEnabled(selectedRows(), false); });
        }
    } else {
        QAction *insert = menu.addAction(QStringLiteral("Insert rule at end"));
        connect(insert, &QAction::triggered, this,
                [this] { insertRuleAtSelection(false); });
        QAction *fit = menu.addAction(QStringLiteral("Fit columns to content"));
        connect(fit, &QAction::triggered, this, [this] { fitColumnsToContent(); });
        menu.addSeparator();
        QAction *selectAll = menu.addAction(QStringLiteral("Select all rules"));
        connect(selectAll, &QAction::triggered, this, [this] { m_view->selectAll(); });
    }
    menu.exec(m_view->viewport()->mapToGlobal(position));
}

void PolicyEditorPage::applyObjectDropFromLibrary() {}

void PolicyEditorPage::exportPreview()
{
    const auto compiled = m_workspace.compileDraft();
    if (!compiled) {
        QMessageBox::warning(this, QStringLiteral("Cannot compile"),
                             compiled.error().toString());
        return;
    }
    QDialog dialog(this);
    dialog.setWindowTitle(QStringLiteral("Generated nftables ruleset"));
    dialog.resize(880, 660);
    auto *layout = new QVBoxLayout(&dialog);
    auto *info = new QLabel(QStringLiteral("%1 rule(s) emitted by policy \"%2\" — this file only "
                                          "manages Wulfwall's own tables.")
                               .arg(compiled->emittedRuleCount)
                               .arg(m_workspace.policy().name));
    info->setProperty("role", "dim");
    info->setWordWrap(true);
    layout->addWidget(info);
    auto *text = new QPlainTextEdit(compiled->content);
    text->setReadOnly(true);
    text->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    layout->addWidget(text, 1);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    auto *copy = buttons->addButton(QStringLiteral("Copy to clipboard"),
                                   QDialogButtonBox::ActionRole);
    connect(copy, &QPushButton::clicked, &dialog,
            [compiled] { QApplication::clipboard()->setText(compiled->content); });
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::accept);
    connect(buttons->button(QDialogButtonBox::Close), &QPushButton::clicked, &dialog,
            &QDialog::accept);
    layout->addWidget(buttons);
    dialog.exec();
}

} // namespace ww::gui