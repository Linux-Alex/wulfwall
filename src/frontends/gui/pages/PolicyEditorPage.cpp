// Wulfwall — Forcepoint-style policy editor.
// SPDX-License-Identifier: MIT
#include "pages/PolicyEditorPage.h"

#include "application/Commands.h"
#include "core/Logging.h"
#include "dialogs/Dialogs.h"
#include "domain/BuiltinObjects.h"

#include <QApplication>
#include <QActionGroup>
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
#include <QFrame>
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
#include <QToolButton>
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
                domain::ObjectType::GeoCountry, domain::ObjectType::GeoContinent,
                domain::ObjectType::GroupStatic, domain::ObjectType::GroupDynamic,
                domain::ObjectType::Any};
    default:
        return {};
    }
}

} // namespace


ChipHit PolicyTableView::chipAt(const QPoint &viewportPos) const
{
    ChipHit hit;
    const QModelIndex index = indexAt(viewportPos);
    if (!index.isValid() || model() == nullptr)
        return hit;
    const QVariant refsValue = index.data(PolicyTableModel::ObjectRefsRole);
    if (!refsValue.isValid())
        return hit;
    const auto *chipsDelegate = qobject_cast<ObjectChipsDelegate *>(itemDelegate());
    if (chipsDelegate == nullptr)
        return hit;

    const auto refs = refsValue.value<QList<domain::ObjectRef>>();
    const QRect cellRect = visualRect(index);
    const auto chips = ObjectChipsDelegate::layoutChips(
        refs, cellRect.width(), font(), cellRect,
        static_cast<PolicyTableModel::Column>(index.column()));
    for (int i = 0; i < chips.size() && i < refs.size(); ++i) {
        if (!chips.at(i).rect.contains(viewportPos))
            continue;
        hit.valid = true;
        hit.index = index;
        hit.objectId = refs.at(i).id;
        hit.rect = chips.at(i).rect;
        return hit;
    }
    return hit;
}

void PolicyTableView::refreshRowHeights()
{
    if (model() == nullptr)
        return;
    // Multi-line cells need real row heights. The required height depends on the
    // *current* column width, which a delegate's sizeHint cannot see, so the view
    // computes it from the same chip layout the delegate paints with.
    const auto *chipsDelegate = qobject_cast<ObjectChipsDelegate *>(itemDelegate());
    if (chipsDelegate == nullptr) {
        resizeRowsToContents();
        return;
    }
    const int columns[] = {PolicyTableModel::Source, PolicyTableModel::Destination,
                           PolicyTableModel::Service, PolicyTableModel::Zones};
    const int lineHeight = QFontMetrics(font()).height() + 5 + 2;
    for (int row = 0; row < model()->rowCount(); ++row) {
        if (!indexModel(row))
            continue;
        int lines = 1;
        for (const int column : columns) {
            const QModelIndex cell = model()->index(row, column);
            const QVariant refsValue = cell.data(PolicyTableModel::ObjectRefsRole);
            if (!refsValue.isValid())
                continue;
            const auto refs = refsValue.value<QList<domain::ObjectRef>>();
            if (refs.isEmpty())
                continue;
            const auto chips = ObjectChipsDelegate::layoutChips(
                refs, columnWidth(column), font(), QRect(0, 0, columnWidth(column), 0),
                static_cast<PolicyTableModel::Column>(column));
            int rowLines = 1;
            for (const ChipRect &chip : chips)
                rowLines = std::max(rowLines, chip.rect.top() / lineHeight + 1);
            lines = std::max(lines, rowLines);
        }
        const int height = indexIsSectionRow(row)
            ? std::max(28, verticalHeader()->defaultSectionSize())
            : lines * lineHeight + 6;
        setRowHeight(row, std::max(height, 22));
    }
}

bool PolicyTableView::indexModel(int row) const { return model() != nullptr && row >= 0; }

bool PolicyTableView::indexIsSectionRow(int row) const
{
    return model() != nullptr && model()->index(row, 0).data(PolicyTableModel::IsSectionRowRole).toBool();
}

PolicyTableView::PolicyTableView(QWidget *parent) : QTableView(parent)
{
    setSelectionBehavior(QAbstractItemView::SelectRows);
    setSelectionMode(QAbstractItemView::ExtendedSelection);
    setDragEnabled(true);
    setAcceptDrops(true);
    setDropIndicatorShown(false); // custom indicator
    setDragDropMode(QAbstractItemView::DragDrop);
    setDefaultDropAction(Qt::MoveAction);
    setEditTriggers(QAbstractItemView::NoEditTriggers);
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

    // One continuous strike line across every column of a disabled rule, drawn
    // over the finished cells so it is not broken by chip or column boundaries.
    if (model() != nullptr) {
        QPainter strikePainter(viewport());
        for (int row = 0; row < model()->rowCount(); ++row) {
            if (!model()->index(row, 0).data(PolicyTableModel::DisabledRole).toBool())
                continue;
            const int y = rowViewportPosition(row) + rowHeight(row) / 2;
            if (y < 0 || y > viewport()->height())
                continue;
            QColor colour = palette().color(QPalette::Text);
            colour.setAlpha(150);
            QPen pen(colour);
            pen.setWidth(1);
            strikePainter.setPen(pen);
            strikePainter.drawLine(0, y, viewport()->width(), y);
        }
    }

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
    if (event->key() == Qt::Key_F2 && currentIndex().isValid()
        && !indexIsSectionRow(currentIndex().row())) {
        emit ruleActivated(currentIndex().row());
        return;
    }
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

void PolicyTableView::mousePressEvent(QMouseEvent *event)
{
    QTableView::mousePressEvent(event);
    m_pressPosition = event->position().toPoint();
    m_pressedChip = event->button() == Qt::LeftButton ? chipAt(m_pressPosition) : ChipHit{};
}

void PolicyTableView::mouseMoveEvent(QMouseEvent *event)
{
    // Dragging out of a chip carries that single object, so one element can be
    // moved between columns without dragging the whole rule.
    if (m_pressedChip.valid && (event->buttons() & Qt::LeftButton) != 0
        && (event->position().toPoint() - m_pressPosition).manhattanLength()
            >= QApplication::startDragDistance()) {
        auto *mime = new QMimeData;
        const QJsonArray ids{core::uuidToString(m_pressedChip.objectId)};
        mime->setData(QString::fromLatin1(PolicyTableModel::ObjectMimeType),
                      QJsonDocument(ids).toJson(QJsonDocument::Compact));
        auto *drag = new QDrag(this);
        drag->setMimeData(mime);
        emit chipDragStarted(m_pressedChip.objectId);
        m_pressedChip = ChipHit{};
        drag->exec(Qt::CopyAction | Qt::MoveAction, Qt::CopyAction);
        return;
    }
    QTableView::mouseMoveEvent(event);
}

void PolicyTableView::mouseDoubleClickEvent(QMouseEvent *event)
{
    const QModelIndex index = indexAt(event->position().toPoint());
    if (!index.isValid()) {
        QTableView::mouseDoubleClickEvent(event);
        return;
    }
    auto *policyModel = qobject_cast<PolicyTableModel *>(model());
    if (policyModel != nullptr && policyModel->isSectionRow(index.row())) {
        // The page performs the toggle: collapsing removes rows, so the column
        // spans and the row heights have to be rebuilt at the same time.
        emit sectionToggleRequested(index.row());
        return;
    }
    if (policyModel != nullptr) {
        const auto column = index.column();
        if (column == PolicyTableModel::Action || column == PolicyTableModel::Logging
            || column == PolicyTableModel::Schedule) {
            emit cellOptionsRequested(index, viewport()->mapToGlobal(visualRect(index).bottomLeft()));
        } else if (const ChipHit hit = chipAt(event->position().toPoint());
                   hit.valid && hit.objectId != domain::anyObjectId()) {
            emit objectActivated(hit.objectId);
        } else {
            emit ruleActivated(index.row());
        }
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

    m_objectFilterChip = new QFrame;
    m_objectFilterChip->setObjectName(QStringLiteral("PolicyObjectFilterBanner"));
    auto *filterBannerLayout = new QHBoxLayout(m_objectFilterChip);
    filterBannerLayout->setContentsMargins(10, 4, 8, 4);
    m_objectFilterLabel = new QLabel;
    m_objectFilterLabel->setTextFormat(Qt::PlainText);
    m_objectFilterLabel->setWordWrap(true);
    auto *clearFilter = new QToolButton;
    clearFilter->setObjectName(QStringLiteral("ClearPolicyObjectFilter"));
    clearFilter->setText(QStringLiteral("×"));
    clearFilter->setAccessibleName(tr("Clear filters and show all rules"));
    clearFilter->setToolTip(clearFilter->accessibleName());
    connect(clearFilter, &QToolButton::clicked, this, [this] {
        m_filter->clear();
        clearObjectFilter();
    });
    filterBannerLayout->addWidget(m_objectFilterLabel, 1);
    filterBannerLayout->addWidget(clearFilter);
    m_objectFilterChip->hide();
    layout->addWidget(m_objectFilterChip);

    m_model = new PolicyTableModel(m_workspace, m_undo, this);
    m_view = new PolicyTableView;
    m_view->setObjectName(QStringLiteral("AccessPolicyTable"));
    m_view->setModel(m_model);
    m_view->setItemDelegate(new ObjectChipsDelegate(m_theme, m_icons, m_view));

    auto *header = m_view->horizontalHeader();
    header->setSectionResizeMode(QHeaderView::Interactive);
    m_view->setColumnWidth(PolicyTableModel::RuleNumber, 52);
    m_view->setColumnWidth(PolicyTableModel::Name, 260);
    m_view->setColumnWidth(PolicyTableModel::Source, 210);
    m_view->setColumnWidth(PolicyTableModel::Destination, 210);
    m_view->setColumnWidth(PolicyTableModel::Service, 215);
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

    // The view resolves whether the pointer hit a chip, a quick-edit cell or the rule.
    connect(m_view, &PolicyTableView::ruleActivated, this,
            [this](int row) { showRuleProperties(row); });
    connect(m_view, &PolicyTableView::objectActivated, this, &PolicyEditorPage::editObject);
    connect(m_view, &PolicyTableView::cellOptionsRequested, this, &PolicyEditorPage::showCellOptions);
    connect(m_view, &PolicyTableView::chipDragStarted, this, [this](const core::Uuid &) {
        emit statusMessage(QStringLiteral("Dragging one object; drop it on a column of a rule"));
    });
    connect(m_view->selectionModel(), &QItemSelectionModel::selectionChanged, this,
            [this] { updateActions(); });
    connect(m_view, &QTableView::clicked, this, [this](const QModelIndex &index) {
        if (m_model->isSectionRow(index.row()))
            toggleSection(index.row());
    });
    connect(m_view, &PolicyTableView::sectionToggleRequested, this,
            [this](int row) { toggleSection(row); });
    // Any structural change (collapse, filter, undo, drag reorder) invalidates both
    // the header spans and the multi-line row heights. A span that is missing turns
    // a section header into a 52 px cell whose name is elided away.
    const auto relayout = [this] { relayoutRows(); };
    connect(m_model, &QAbstractItemModel::modelReset, this, relayout);
    connect(m_model, &QAbstractItemModel::layoutChanged, this, relayout);
    connect(m_model, &QAbstractItemModel::rowsInserted, this, relayout);
    connect(m_model, &QAbstractItemModel::rowsRemoved, this, relayout);
    connect(m_view->horizontalHeader(), &QHeaderView::sectionResized, this,
            [this] {
                updateSectionSpans();
                m_view->refreshRowHeights();
            });

    // Right-click anywhere in the table: on a rule, on a cell, or on empty space.
    m_view->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_view, &QTableView::customContextMenuRequested, this,
            [this](const QPoint &position) { showContextMenu(position); });
    // Object columns advertise their contents in a tooltip; the chips are already
    // click-through, so a double click opens the picker and a right click the menu.
    m_view->setToolTip(QStringLiteral("Double-click an object to edit it or a rule cell to change it. "
                                      "Drag objects from the library to add them."));

    buildToolBar();
    refresh();
    // Size the columns to the real content once, so object names are visible
    // without the operator having to drag every separator.
    QTimer::singleShot(0, this, [this] {
        if (!m_view->property("savedHeader").toBool())
            fitColumnsToContent();
    });
}

void PolicyEditorPage::buildToolBar()
{
    const ThemeTokens &tokens = m_theme.tokens();
    m_policyControls = new QWidget(this);
    auto *controls = new QHBoxLayout(m_policyControls);
    controls->setContentsMargins(0, 0, 0, 0);
    controls->setSpacing(6);
    auto *policyMenu = new QMenu(m_policyControls);
    auto *policyActions = new QToolButton;
    policyActions->setObjectName(QStringLiteral("PolicyActionsMenu"));
    policyActions->setText(tr("Policy actions"));
    policyActions->setPopupMode(QToolButton::InstantPopup);
    policyActions->setMenu(policyMenu);
    const auto add = [this, tokens, policyMenu](const QString &icon, const QString &text,
                                               const QString &tip, bool policyAction = false) {
        QAction *action = policyAction
            ? policyMenu->addAction(m_icons.icon(icon, tokens.text, 16), text)
            : m_toolBar->addAction(m_icons.icon(icon, tokens.text, 16), text);
        action->setToolTip(tip);
        m_iconBindings.append({action, icon});
        return action;
    };

    m_policySelector = new QComboBox;
    m_policySelector->setObjectName(QStringLiteral("AccessPolicySelector"));
    m_policySelector->setMinimumContentsLength(18);
    m_policySelector->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_policySelector->setAccessibleName(tr("Access policy"));
    m_policySelector->setToolTip(QStringLiteral("Active policy"));
    controls->addWidget(m_policySelector);
    controls->addWidget(policyActions);
    connect(m_policySelector, &QComboBox::activated, this, [this](int index) {
        const core::Uuid id = core::uuidFromStringOrNil(m_policySelector->itemData(index).toString());
        if (!id.isNull())
            emit policyActivated(id);
    });
    QAction *newPolicy = add(QStringLiteral("action-add"), tr("New policy…"),
                             tr("Create a new policy"), true);
    connect(newPolicy, &QAction::triggered, this, [this] { emit newPolicyRequested(); });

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

    // Both combos are action menus, not state displays. They keep a permanent label
    // row at index 0 and return to it after applying, so the control never becomes an
    // empty button (setting the index to -1 blanked it).
    auto *actionCombo = new QComboBox;
    actionCombo->setObjectName(QStringLiteral("ActionCombo"));
    actionCombo->addItem(QStringLiteral("Set action: …"), -1);
    actionCombo->addItem(QStringLiteral("Allow"), static_cast<int>(domain::RuleAction::Allow));
    actionCombo->addItem(QStringLiteral("Deny"), static_cast<int>(domain::RuleAction::Deny));
    actionCombo->addItem(QStringLiteral("Reject"), static_cast<int>(domain::RuleAction::Reject));
    actionCombo->setToolTip(QStringLiteral("Apply an action to every selected rule"));
    connect(actionCombo, &QComboBox::activated, this, [this, actionCombo](int index) {
        const int value = actionCombo->itemData(index).toInt();
        actionCombo->setCurrentIndex(0);
        if (value < 0)
            return;
        (void)m_model->setRulesAction(selectedRows(), static_cast<domain::RuleAction>(value));
    });
    m_toolBar->addWidget(actionCombo);

    auto *logCombo = new QComboBox;
    logCombo->setObjectName(QStringLiteral("LogCombo"));
    logCombo->addItem(QStringLiteral("Set logging: …"), -1);
    for (const int value : domain::logModeTable.values())
        logCombo->addItem(domain::logModeTable.labelOf(value), value);
    logCombo->setToolTip(QStringLiteral("Apply logging to every selected rule"));
    connect(logCombo, &QComboBox::activated, this, [this, logCombo](int index) {
        const int value = logCombo->itemData(index).toInt();
        logCombo->setCurrentIndex(0);
        if (value < 0)
            return;
        (void)m_model->setRulesLogging(selectedRows(), static_cast<domain::LogMode>(value));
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
                           QStringLiteral("Show the generated configuration"), true);
    connect(preview, &QAction::triggered, this, [this] { exportPreview(); });

    QAction *assign = add(QStringLiteral("action-edit"), QStringLiteral("Assign node"),
                          QStringLiteral("Choose the firewall node for this policy"), true);
    connect(assign, &QAction::triggered, this, &PolicyEditorPage::assignPolicyRequested);
    QAction *validate = add(QStringLiteral("action-validate"), QStringLiteral("Validate"),
                            QStringLiteral("Validate the active policy"), true);
    connect(validate, &QAction::triggered, this, &PolicyEditorPage::validateRequested);
    QAction *deploy = add(QStringLiteral("action-deploy"), QStringLiteral("Deploy"),
                          QStringLiteral("Review deployment to the assigned node"), true);
    connect(deploy, &QAction::triggered, this, &PolicyEditorPage::deployRequested);

    policyMenu->addSeparator();
    auto *deletePolicy = add(QStringLiteral("action-delete"), tr("Delete access policy…"),
                             tr("Delete the selected policy from this workspace"), true);
    connect(deletePolicy, &QAction::triggered, this, &PolicyEditorPage::deletePolicyRequested);
    m_policyActions = {assign, preview, validate, deploy, deletePolicy};
    for (QAction *action : m_toolBar->actions()) {
        if (!action->isSeparator() && !qobject_cast<QComboBox *>(m_toolBar->widgetForAction(action))) {
            m_policyActions.append(action);
        }
    }

    auto *const anchor = m_toolBar->actions().first();
    for (const auto &[action, icon] : {
             std::pair{m_undo.stack()->createUndoAction(this, tr("Undo")), QStringLiteral("action-undo")},
             std::pair{m_undo.stack()->createRedoAction(this, tr("Redo")), QStringLiteral("action-redo")}}) {
        action->setIcon(m_icons.icon(icon, tokens.text, 16));
        action->setIconText(icon == QStringLiteral("action-undo") ? tr("Undo") : tr("Redo"));
        m_iconBindings.append({action, icon});
        m_toolBar->insertAction(anchor, action);
    }
    m_toolBar->insertSeparator(anchor);

    auto *spacer = new QWidget;
    spacer->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    m_toolBar->addWidget(spacer);

    m_filter = new QLineEdit;
    m_filter->setObjectName(QStringLiteral("AccessRuleFilter"));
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

void PolicyEditorPage::toggleSection(int row)
{
    if (m_model == nullptr || !m_model->isSectionRow(row))
        return;
    m_model->toggleSectionCollapsed(row);
    // The model reset clears the spans, so they have to be rebuilt here; without
    // this the header of the *next* section lost its band and its name.
    relayoutRows();
    updateActions();
    const domain::PolicySection *section = m_model->sectionAt(row);
    emit statusMessage(QStringLiteral("%1 %2")
                           .arg(section != nullptr ? section->name : QStringLiteral("Section"),
                                m_model->isSectionCollapsed(row) ? QStringLiteral("collapsed")
                                                                 : QStringLiteral("expanded")));
}

void PolicyEditorPage::relayoutRows()
{
    updateSectionSpans();
    m_view->refreshRowHeights();
}

void PolicyEditorPage::updateSectionSpans()
{
    // Section headers span every column. Old spans are dropped first: after a model
    // reset they are gone anyway, and a span left on a row that is no longer a
    // header would hide a rule.
    m_view->clearSpans();
    for (int row = 0; row < m_model->rowCount(); ++row) {
        if (m_model->isSectionRow(row))
            m_view->setSpan(row, 0, 1, PolicyTableModel::ColumnCount);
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

void PolicyEditorPage::setNode(const core::Uuid &nodeId)
{
    if (m_nodeId != nodeId) {
        m_nodeId = nodeId;
        clearObjectFilter();
    }
    refresh();
}

void PolicyEditorPage::refresh()
{
    if (m_policySelector != nullptr) {
        const QSignalBlocker blocker(m_policySelector);
        m_policySelector->clear();
        int active = -1;
        for (const db::PolicySummary &summary : m_workspace.policySummaries()) {
            if (summary.kind != domain::PolicyKind::Access || summary.nodeId != m_nodeId)
                continue;
            m_policySelector->addItem(summary.name, core::uuidToString(summary.id));
            if (summary.id == m_workspace.policyId())
                active = m_policySelector->count() - 1;
        }
        m_policySelector->setCurrentIndex(active);
        m_policySelector->setPlaceholderText(QStringLiteral("No access policy"));
        for (QAction *action : m_policyActions)
            action->setEnabled(active >= 0);
    }
    m_model->refresh();
    updateSectionSpans();
    m_view->refreshRowHeights();
    updateActions();
}

void PolicyEditorPage::refreshIcons()
{
    const ThemeTokens &tokens = m_theme.tokens();
    for (const auto &binding : m_iconBindings)
        binding.first->setIcon(m_icons.icon(binding.second, tokens.text, 16));
}

void PolicyEditorPage::filterByObject(const core::Uuid &objectId)
{
    m_model->setObjectFilter(objectId);
    m_view->refreshRowHeights();
    if (m_objectFilterChip != nullptr) {
        m_objectFilterChip->setVisible(!objectId.isNull());
        if (m_objectFilterLabel != nullptr && !objectId.isNull()) {
            m_objectFilterLabel->setText(
                tr("Showing rules that use %1").arg(m_workspace.objectName(objectId)));
        }
    }
    updateSectionSpans();
    updateActions();
    if (!objectId.isNull())
        emit statusMessage(QStringLiteral("Showing rules that use %1")
                               .arg(m_workspace.objectName(objectId)));
}

void PolicyEditorPage::clearObjectFilter()
{
    filterByObject(core::Uuid{});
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
        if (m_view->columnWidth(column) > 360)
            m_view->setColumnWidth(column, 360);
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

void PolicyEditorPage::editObject(const core::Uuid &objectId)
{
    const domain::NetworkObject *target = m_workspace.findObject(objectId);
    if (target == nullptr || target->id == domain::anyObjectId())
        return;
    const auto original = *target;
    ObjectEditorDialog dialog(m_workspace, m_theme, m_icons,
                              ObjectEditorDialog::Mode::Edit, original, this);
    if (dialog.exec() == QDialog::Accepted) {
        (void)m_undo.execute(std::make_unique<application::ObjectCommand>(
            m_workspace, application::ObjectCommand::Mode::Update, original, dialog.result()));
    }
}

void PolicyEditorPage::showCellOptions(const QModelIndex &index, const QPoint &globalPosition)
{
    const domain::Rule *rule = m_model->ruleAt(index.row());
    if (rule == nullptr)
        return;

    const domain::Rule original = *rule;
    QMenu menu(this);
    QActionGroup group(&menu);
    group.setExclusive(true);
    const auto add = [&menu, &group](const QString &label, bool checked, const QVariant &value) {
        QAction *action = menu.addAction(label);
        action->setCheckable(true);
        action->setChecked(checked);
        action->setData(value);
        group.addAction(action);
    };

    if (index.column() == PolicyTableModel::Action) {
        for (const auto action : {domain::RuleAction::Allow, domain::RuleAction::Deny,
                                  domain::RuleAction::Reject}) {
            const int value = static_cast<int>(action);
            add(domain::ruleActionTable.labelOf(value), action == original.action, value);
        }
    } else if (index.column() == PolicyTableModel::Logging) {
        for (const auto logging : {domain::LogMode::None, domain::LogMode::Connections,
                                   domain::LogMode::Packets, domain::LogMode::Both}) {
            const int value = static_cast<int>(logging);
            add(domain::logModeTable.labelOf(value), logging == original.logging, value);
        }
    } else {
        add(QStringLiteral("Always"), original.scheduleId.isNull(), QString());
        for (const domain::NetworkObject &object : m_workspace.objectList()) {
            if (object.type == domain::ObjectType::Schedule
                && object.isAvailableOn(m_nodeId)) {
                add(object.name, original.scheduleId == object.id, core::uuidToString(object.id));
            }
        }
    }

    QAction *action = menu.exec(globalPosition);
    if (action == nullptr)
        return;
    const auto *current = m_workspace.policy().findRule(original.id);
    if (current == nullptr)
        return;
    domain::Rule updated = *current;
    if (index.column() == PolicyTableModel::Action) {
        updated.action = static_cast<domain::RuleAction>(action->data().toInt());
        if (updated.action == current->action)
            return;
    } else if (index.column() == PolicyTableModel::Logging) {
        updated.logging = static_cast<domain::LogMode>(action->data().toInt());
        if (updated.logging == current->logging)
            return;
    } else {
        updated.scheduleId = core::uuidFromStringOrNil(action->data().toString());
        if (updated.scheduleId == current->scheduleId)
            return;
    }
    (void)m_model->updateRule(*current, updated);
}

void PolicyEditorPage::showContextMenu(const QPoint &position)
{
    const QModelIndex index = m_view->indexAt(position);
    // Resolve the individual chip under the cursor, so the menu can act on one
    // element instead of only on the selected rules.
    const ChipHit chip = m_view->chipAt(position);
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
            if (chip.valid) {
                const domain::NetworkObject *object = m_workspace.findObject(chip.objectId);
                QAction *editObject = menu.addAction(
                    QStringLiteral("Edit \"%1\"...")
                        .arg(object != nullptr ? object->name : QStringLiteral("object")));
                connect(editObject, &QAction::triggered, this,
                        [this, chip] { this->editObject(chip.objectId); });
                QAction *removeChip = menu.addAction(QStringLiteral("Remove this object"));
                connect(removeChip, &QAction::triggered, this, [this, chip] {
                    (void)m_model->removeObjectFromRule(chip.index.row(),
                                                       static_cast<PolicyTableModel::Column>(
                                                           chip.index.column()),
                                                       chip.objectId);
                });
                QAction *showRules = menu.addAction(QStringLiteral("Show rules using this object"));
                connect(showRules, &QAction::triggered, this, [this, chip] {
                    filterByObject(chip.objectId);
                });
                menu.addSeparator();
            }
            if (m_model->columnAcceptsObjects(column)) {
                QAction *pick = menu.addAction(QStringLiteral("Choose objects for this column..."));
                connect(pick, &QAction::triggered, this, [this, index, column] {
                    ObjectPickerDialog picker(m_workspace, m_theme, m_icons, allowedTypesFor(column),
                                              this, m_nodeId);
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
