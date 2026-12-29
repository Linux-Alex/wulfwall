// Wulfwall — dashboard and object library pages.
// SPDX-License-Identifier: MIT
#include "pages/Pages.h"
#include "pages/GeographicObjects.h"
#include "gui/ComboIndicator.h"

#include "application/Commands.h"
#include "database/AuditRepository.h"
#include "dialogs/Dialogs.h"
#include "domain/ObjectType.h"
#include "models/PolicyTableModel.h"

#include <algorithm>

#include <QComboBox>
#include <QDialogButtonBox>
#include <QFrame>
#include <QMenu>
#include <QMessageBox>
#include <QPainter>
#include <QPainterPath>
#include <QToolBar>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QSplitter>
#include <QTableWidget>
#include <QTreeView>
#include <QVBoxLayout>

namespace ww::gui {
namespace {

constexpr int kDashboardEmblemSize = 140;

class DashboardHero final : public QWidget {
public:
    using QWidget::QWidget;

protected:
    void paintEvent(QPaintEvent *) override
    {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        painter.setRenderHint(QPainter::SmoothPixmapTransform);
        QPainterPath outline;
        outline.addRoundedRect(QRectF(rect()), 9, 9);
        painter.setClipPath(outline);
        painter.fillRect(rect(), QColor(0x07, 0x11, 0x20));
        if (!m_background.isNull()) {
            const QSizeF cropSize = QSizeF(size()).scaled(m_background.size(), Qt::KeepAspectRatio);
            const QRectF crop((m_background.width() - cropSize.width()) / 2.0,
                              (m_background.height() - cropSize.height()) * 0.43,
                              cropSize.width(), cropSize.height());
            painter.drawPixmap(QRectF(rect()), m_background, crop);
        }
        QLinearGradient scrim(0, 0, width() * 0.78, 0);
        scrim.setColorAt(0, QColor(4, 12, 21, 228));
        scrim.setColorAt(0.65, QColor(4, 12, 21, 150));
        scrim.setColorAt(1, QColor(4, 12, 21, 0));
        painter.fillRect(rect(), scrim);
    }

private:
    QPixmap m_background{QStringLiteral(":/wulfwall/images/dashboard-hero.png")};
};

QString pageLabel(PageId id)
{
    switch (id) {
    case PageId::Dashboard: return QStringLiteral("Dashboard");
    case PageId::Nodes: return QStringLiteral("Firewall nodes");
    case PageId::AccessPolicies: return QStringLiteral("Access policies");
    case PageId::NatPolicies: return QStringLiteral("NAT policies");
    case PageId::Objects: return QStringLiteral("Network objects");
    case PageId::Topology: return QStringLiteral("Network topology");
    case PageId::Interfaces: return QStringLiteral("Interfaces");
    case PageId::Routing: return QStringLiteral("Routing");
    case PageId::Docker: return QStringLiteral("Docker");
    case PageId::Vpn: return QStringLiteral("VPN");
    case PageId::Proxies: return QStringLiteral("Reverse proxies");
    case PageId::Monitoring: return QStringLiteral("Monitoring");
    case PageId::Logs: return QStringLiteral("Logs");
    case PageId::Revisions: return QStringLiteral("Revisions");
    case PageId::Deployments: return QStringLiteral("Deployments");
    case PageId::Settings: return QStringLiteral("Settings");
    }
    return QStringLiteral("Wulfwall");
}

QFrame *makeCard(const ThemeTokens &tokens, const QString &title, const QString &value,
                 const QString &hint, QLabel **valueLabel)
{
    auto *card = new QFrame;
    card->setProperty("role", "card");
    auto *layout = new QVBoxLayout(card);
    layout->setContentsMargins(14, 12, 14, 12);
    layout->setSpacing(4);
    auto *titleLabel = new QLabel(title);
    titleLabel->setProperty("role", "dim");
    auto *valueLabelLocal = new QLabel(value);
    valueLabelLocal->setProperty("role", "metric");
    auto *hintLabel = new QLabel(hint);
    hintLabel->setProperty("role", "dim");
    hintLabel->setWordWrap(true);
    layout->addWidget(titleLabel);
    layout->addWidget(valueLabelLocal);
    layout->addWidget(hintLabel);
    layout->addStretch(1);
    if (valueLabel != nullptr)
        *valueLabel = valueLabelLocal;
    Q_UNUSED(tokens);
    return card;
}

} // namespace

QString pageTitle(PageId id) { return pageLabel(id); }

QString pageSubtitle(PageId id)
{
    switch (id) {
    case PageId::Dashboard:
        return QStringLiteral("Environment health, recent activity and outstanding findings");
    case PageId::Nodes:
        return QStringLiteral("Linux systems Wulfwall manages, and what each of them supports");
    case PageId::AccessPolicies:
        return QStringLiteral("Drag objects into rule columns; every edit is reversible");
    case PageId::NatPolicies:
        return QStringLiteral("Translation rules are a later milestone; the model is ready");
    case PageId::Objects:
        return QStringLiteral("Reusable objects referenced by UUID from every rule");
    case PageId::Topology:
        return QStringLiteral("Discovered infrastructure, drawn from evidence only");
    case PageId::Interfaces:
        return QStringLiteral("Interfaces discovered on the managed system");
    case PageId::Routing:
        return QStringLiteral("Routes and policy routing rules");
    case PageId::Docker:
        return QStringLiteral("Containers, networks and published ports");
    case PageId::Vpn:
        return QStringLiteral("WireGuard interfaces and peers");
    case PageId::Proxies:
        return QStringLiteral("Reverse proxy virtual hosts and their backends");
    case PageId::Monitoring:
        return QStringLiteral("Listeners, services and forward chain visibility");
    case PageId::Logs:
        return QStringLiteral("Application log and the immutable audit trail");
    case PageId::Revisions:
        return QStringLiteral("Immutable snapshots of every policy");
    case PageId::Deployments:
        return QStringLiteral("Every staged deployment, including rehearsals");
    case PageId::Settings:
        return QStringLiteral("Appearance, database and safety configuration");
    }
    return QString();
}

DashboardPage::DashboardPage(application::Workspace &workspace, ThemeManager &theme,
                             const IconProvider &icons, QWidget *parent)
    : QWidget(parent), m_workspace(workspace), m_theme(theme), m_icons(icons)
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(16, 14, 16, 14);
    layout->setSpacing(12);

    auto *hero = new DashboardHero;
    hero->setObjectName(QStringLiteral("DashboardHero"));
    hero->setMinimumHeight(190);
    auto *heroLayout = new QHBoxLayout(hero);
    heroLayout->setContentsMargins(24, 16, 24, 16);
    heroLayout->setSpacing(18);
    m_emblem = new QLabel;
    m_emblem->setObjectName(QStringLiteral("DashboardEmblem"));
    m_emblem->setFixedSize(kDashboardEmblemSize, kDashboardEmblemSize);
    m_emblem->setAlignment(Qt::AlignCenter);
    heroLayout->addWidget(m_emblem, 0, Qt::AlignVCenter);

    auto *copy = new QWidget;
    copy->setObjectName(QStringLiteral("DashboardHeroCopy"));
    copy->setMaximumWidth(360);
    auto *intro = new QVBoxLayout(copy);
    intro->setContentsMargins(16, 12, 16, 12);
    intro->setSpacing(5);
    auto *heading = new QLabel(pageTitle(PageId::Dashboard));
    heading->setObjectName(QStringLiteral("DashboardHeroTitle"));
    QFont headingFont = heading->font();
    headingFont.setPointSize(26);
    headingFont.setBold(true);
    heading->setFont(headingFont);
    intro->addWidget(heading);

    auto *subtitle = new QLabel(QStringLiteral("Firewall nodes, policy status, and recent activity"));
    subtitle->setObjectName(QStringLiteral("DashboardHeroSubtitle"));
    subtitle->setMaximumWidth(360);
    subtitle->setWordWrap(true);
    intro->addWidget(subtitle);
    heroLayout->addWidget(copy, 0, Qt::AlignVCenter);
    heroLayout->addStretch();
    layout->addWidget(hero);
    refreshIcons();

    auto *cards = new QGridLayout;
    cards->setSpacing(10);
    const QList<QPair<QString, QString>> metrics{
        {QStringLiteral("Managed nodes"), QStringLiteral("How many systems Wulfwall tracks")},
        {QStringLiteral("Network objects"), QStringLiteral("Reusable addresses, services, groups")},
        {QStringLiteral("Policies"), QStringLiteral("Draft and deployed policy documents")},
        {QStringLiteral("Rule count"), QStringLiteral("Rules in the active policy")},
    };
    int column = 0;
    for (const auto &metric : metrics) {
        QLabel *value = nullptr;
        cards->addWidget(makeCard(m_theme.tokens(), metric.first, QStringLiteral("-"),
                                  metric.second, &value),
                        0, column++);
        m_metricValues.append(value);
    }
    layout->addLayout(cards);

    m_validation = new QLabel;
    m_validation->setWordWrap(true);
    m_validation->setProperty("role", "badge");
    layout->addWidget(m_validation);

    auto *splitter = new QSplitter(Qt::Horizontal);
    splitter->setObjectName(QStringLiteral("DashboardActivitySplit"));
    splitter->setHandleWidth(10);

    auto *nodesGroup = new QGroupBox(QStringLiteral("Nodes"));
    auto *nodesLayout = new QVBoxLayout(nodesGroup);
    m_nodeTable = new QTableWidget(0, 4);
    m_nodeTable->setObjectName(QStringLiteral("DashboardNodeTable"));
    m_nodeTable->setHorizontalHeaderLabels({QStringLiteral("Node"), QStringLiteral("Environment"),
                                            QStringLiteral("Connection"),
                                            QStringLiteral("Last discovery")});
    m_nodeTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_nodeTable->setColumnWidth(0, 168);
    m_nodeTable->setColumnWidth(1, 120);
    m_nodeTable->setColumnWidth(2, 132);
    m_nodeTable->setColumnWidth(3, 150);
    m_nodeTable->verticalHeader()->hide();
    m_nodeTable->setShowGrid(false);
    m_nodeTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_nodeTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    nodesLayout->addWidget(m_nodeTable);
    splitter->addWidget(nodesGroup);

    auto *activityGroup = new QGroupBox(QStringLiteral("Recent activity"));
    auto *activityLayout = new QVBoxLayout(activityGroup);
    m_activity = new QListWidget;
    m_activity->setObjectName(QStringLiteral("DashboardRecentActivity"));
    activityLayout->addWidget(m_activity);
    splitter->addWidget(activityGroup);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);
    layout->addWidget(splitter, 1);

    refresh();
}

void DashboardPage::refreshIcons()
{
    if (m_emblem == nullptr)
        return;
    QPixmap emblem(QStringLiteral(":/wulfwall/images/dashboard-emblem.png"));
    const qreal scale = devicePixelRatioF();
    const int pixels = qRound(kDashboardEmblemSize * scale);
    emblem = emblem.scaled(pixels, pixels, Qt::KeepAspectRatio, Qt::SmoothTransformation);
    emblem.setDevicePixelRatio(scale);
    m_emblem->setPixmap(emblem);
}

void DashboardPage::refresh()
{
    const ThemeTokens &tokens = m_theme.tokens();
    refreshIcons();
    if (m_metricValues.size() == 4) {
        m_metricValues[0]->setText(QString::number(m_workspace.nodeList().size()));
        m_metricValues[1]->setText(QString::number(m_workspace.objectList().size()));
        m_metricValues[2]->setText(QString::number(m_workspace.policySummaries().size()));
        m_metricValues[3]->setText(QString::number(m_workspace.policy().ruleCount()));
    }

    const auto &validation = m_workspace.validation();
    m_validation->setText(validation.isEmpty()
                              ? QStringLiteral("No validation findings in the active policy")
                              : validation.summaryLine());
    m_validation->setStyleSheet(
        validation.blocksDeployment()
            ? QStringLiteral("color:%1;").arg(tokens.danger.name())
            : validation.warningCount() > 0 ? QStringLiteral("color:%1;").arg(tokens.warning.name())
                                            : QString());

    m_nodeTable->setRowCount(0);
    for (const domain::Node &node : m_workspace.nodeList()) {
        const int row = m_nodeTable->rowCount();
        m_nodeTable->insertRow(row);
        auto *nameItem = new QTableWidgetItem(node.displayName);
        nameItem->setIcon(m_icons.icon(QStringLiteral("nav-nodes"), tokens.textDim, 14));
        m_nodeTable->setItem(row, 0, nameItem);
        m_nodeTable->setItem(row, 1,
                             new QTableWidgetItem(domain::nodeEnvironmentTable.labelOf(
                                 static_cast<int>(node.environment))));
        m_nodeTable->setItem(row, 2,
                             new QTableWidgetItem(domain::connectionStateTable.labelOf(
                                 static_cast<int>(node.connection))));
        m_nodeTable->setItem(row, 3,
                             new QTableWidgetItem(node.lastDiscoveryAt.isValid()
                                                      ? node.lastDiscoveryAt.toString(Qt::ISODate)
                                                      : QStringLiteral("never")));
    }

    m_activity->clear();
    db::AuditQuery filter;
    filter.limit = 40;
    if (const auto events = m_workspace.audit().query(filter)) {
        for (const domain::AuditEvent &event : *events) {
            auto *item = new QListWidgetItem(
                QStringLiteral("%1  %2  %3")
                    .arg(event.timestamp.toLocalTime().toString(QStringLiteral("dd MMM HH:mm")),
                         event.action,
                         event.target.isEmpty() ? event.category : event.target));
            if (event.outcome != QLatin1String("ok"))
                item->setForeground(tokens.danger);
            m_activity->addItem(item);
        }
        if (events->isEmpty())
            m_activity->addItem(QStringLiteral("No audit events yet."));
    }
}

// --------------------------------------------------------- object library ---

ObjectLibraryPage::ObjectLibraryPage(application::Workspace &workspace, ThemeManager &theme,
                                     const IconProvider &icons, UndoBridge &undo, QWidget *parent)
    : QWidget(parent), m_workspace(workspace), m_theme(theme), m_icons(icons), m_undo(undo)
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);

    auto *toolBar = new QToolBar;
    toolBar->setMovable(false);
    const ThemeTokens &tokens = m_theme.tokens();
    const auto addAction = [this, toolBar, tokens](const QString &icon, const QString &text,
                                                   const QString &tip) {
        QAction *action = toolBar->addAction(m_icons.icon(icon, tokens.text, 16), text);
        action->setToolTip(tip);
        m_iconBindings.append({action, icon});
        return action;
    };
    toolBar->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);

    QAction *create = addAction(QStringLiteral("action-add"), QStringLiteral("New object"),
                                QStringLiteral("Create a network object"));
    connect(create, &QAction::triggered, this, [this] { createObject(); });
    QAction *edit = addAction(QStringLiteral("action-edit"), QStringLiteral("Edit"),
                              QStringLiteral("Edit the selected object"));
    connect(edit, &QAction::triggered, this, [this] { editSelected(); });
    QAction *remove = addAction(QStringLiteral("action-delete"), QStringLiteral("Delete"),
                                QStringLiteral("Delete the selected object"));
    connect(remove, &QAction::triggered, this, [this] { deleteSelected(); });
    toolBar->addSeparator();
    QAction *usage = addAction(QStringLiteral("action-search"), QStringLiteral("Where used"),
                               QStringLiteral("Show every rule and group referencing this object"));
    connect(usage, &QAction::triggered, this, [this] { showUsage(); });
    QAction *addMember = addAction(QStringLiteral("object-group"), QStringLiteral("Add to group"),
                                   QStringLiteral("Add the selection to a static group"));
    connect(addMember, &QAction::triggered, this, [this] { addToSelectedGroup(); });
    QAction *geography = addAction(QStringLiteral("object-fqdn"), tr("Countries and continents"),
                                   tr("Browse geographic IP ranges"));
    connect(geography, &QAction::triggered, this, [this] { showGeographicObjects(this, m_workspace); });
    layout->addWidget(toolBar);

    m_model = new ObjectLibraryModel(m_workspace, &m_icons, &m_theme, this);
    m_tree = new QTreeView;
    m_tree->setModel(m_model);
    m_tree->setHeaderHidden(true);
    m_tree->setDragEnabled(true);
    m_tree->setDragDropMode(QAbstractItemView::DragOnly);
    m_tree->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_tree->setUniformRowHeights(true);
    m_tree->setAlternatingRowColors(false);
    m_tree->setAnimated(true);
    m_tree->expandToDepth(1);
    layout->addWidget(m_tree, 1);

    auto *searchRow = new QFrame;
    searchRow->setObjectName(QStringLiteral("ObjectLibraryFilters"));
    auto *searchLayout = new QHBoxLayout(searchRow);
    searchLayout->setContentsMargins(0, 0, 0, 0);
    searchLayout->setSpacing(0);
    using Scope = ObjectLibraryModel::ScopeFilter;
    m_scopeSelector = new QComboBox;
    m_scopeSelector->setObjectName(QStringLiteral("ObjectScopeFilter"));
    m_scopeSelector->setAccessibleName(tr("Object scope"));
    m_scopeSelector->setToolTip(tr("Show shared objects, node-specific objects, or both"));
    m_scopeSelector->addItem(tr("Workspace"), static_cast<int>(Scope::CurrentWorkspace));
    m_scopeSelector->addItem(tr("All nodes"), static_cast<int>(Scope::AllNodes));
    m_scopeSelector->addItem(tr("Shared only"), static_cast<int>(Scope::Shared));
    m_scopeSelector->addItem(tr("This node only"), static_cast<int>(Scope::CurrentNode));
    addComboIndicator(m_scopeSelector);
    searchLayout->addWidget(m_scopeSelector);
    m_search = new QLineEdit;
    m_search->setObjectName(QStringLiteral("ObjectLibrarySearch"));
    m_search->setPlaceholderText(tr("Search objects"));
    m_search->setToolTip(tr("Search objects by name, value or tag"));
    m_search->setClearButtonEnabled(true);
    searchLayout->addWidget(m_search, 1);
    layout->insertWidget(layout->indexOf(m_tree), searchRow);
    connect(m_search, &QLineEdit::textChanged, this, [this](const QString &text) {
        m_model->setFilterText(text);
        m_tree->expandToDepth(1);
    });
    connect(m_scopeSelector, &QComboBox::currentIndexChanged, this, [this](int) {
        m_model->setScopeFilter(static_cast<Scope>(m_scopeSelector->currentData().toInt()));
        m_tree->expandToDepth(1);
    });

    m_details = new QLabel;
    m_details->setWordWrap(true);
    m_details->setProperty("role", "dim");
    m_details->setContentsMargins(10, 6, 10, 8);
    layout->addWidget(m_details);

    m_tree->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_tree, &QTreeView::customContextMenuRequested, this, [this](const QPoint &position) {
        const QModelIndex index = m_tree->indexAt(position);
        if (!index.isValid())
            return;
        m_tree->setCurrentIndex(index);
        QMenu contextMenu(this);
        QAction *newEntry = contextMenu.addAction(QStringLiteral("New object..."));
        connect(newEntry, &QAction::triggered, this, [this] { createObject(); });
        if (!index.parent().isValid()) {
            if (index.data(ObjectLibraryModel::CategoryRole).toInt() == static_cast<int>(domain::ObjectCategory::Geography)) {
                connect(contextMenu.addAction(tr("Browse countries and continents…")), &QAction::triggered,
                        this, [this] { showGeographicObjects(this, m_workspace); });
            }
            contextMenu.addSeparator();
            contextMenu.addAction(tr("Expand all"), m_tree, &QTreeView::expandAll);
            contextMenu.addAction(tr("Collapse all"), m_tree, &QTreeView::collapseAll);
            contextMenu.exec(m_tree->viewport()->mapToGlobal(position));
            return;
        }
        QAction *duplicateEntry = contextMenu.addAction(QStringLiteral("Duplicate"));
        connect(duplicateEntry, &QAction::triggered, this, [this] {
            const auto indexes = m_tree->selectionModel()->selectedIndexes();
            const QList<core::Uuid> ids = m_model->objectIdsFor(indexes);
            if (ids.isEmpty())
                return;
            const domain::NetworkObject *source = m_workspace.findObject(ids.first());
            if (source == nullptr)
                return;
            domain::NetworkObject copy = *source;
            copy.id = core::newUuid();
            copy.name = source->name + QStringLiteral(" (copy)");
            copy.members.clear();
            copy.createdAt = QDateTime::currentDateTimeUtc();
            copy.modifiedAt = copy.createdAt;
            if (m_undo.execute(std::make_unique<application::ObjectCommand>(
                    m_workspace, application::ObjectCommand::Mode::Create,
                    domain::NetworkObject{}, copy))) {
                refresh();
            }
        });
        contextMenu.addSeparator();
        QAction *editEntry = contextMenu.addAction(QStringLiteral("Edit object..."));
        connect(editEntry, &QAction::triggered, this, [this] { editSelected(); });
        QAction *usageEntry = contextMenu.addAction(QStringLiteral("Where used"));
        connect(usageEntry, &QAction::triggered, this, [this] { showUsage(); });
        QAction *inPolicy = contextMenu.addAction(QStringLiteral("Show in policy table"));
        connect(inPolicy, &QAction::triggered, this, [this] {
            const QList<core::Uuid> ids =
                m_model->objectIdsFor(m_tree->selectionModel()->selectedIndexes());
            if (!ids.isEmpty())
                emit showRulesUsing(ids.first());
        });
        QAction *groupEntry = contextMenu.addAction(QStringLiteral("Add to group..."));
        connect(groupEntry, &QAction::triggered, this, [this] { addToSelectedGroup(); });
        contextMenu.addSeparator();
        QAction *deleteEntry = contextMenu.addAction(QStringLiteral("Delete"));
        connect(deleteEntry, &QAction::triggered, this, [this] { deleteSelected(); });
        contextMenu.exec(m_tree->viewport()->mapToGlobal(position));
    });
    connect(m_tree, &QTreeView::doubleClicked, this, [this](const QModelIndex &index) {
        if (!index.parent().isValid()
            && index.data(ObjectLibraryModel::CategoryRole).toInt() == static_cast<int>(domain::ObjectCategory::Geography)) {
            showGeographicObjects(this, m_workspace);
        } else {
            editSelected();
        }
    });
    connect(m_tree->selectionModel(), &QItemSelectionModel::selectionChanged, this, [this] {
        const auto indexes = m_tree->selectionModel()->selectedIndexes();
        if (indexes.isEmpty()) {
            m_details->clear();
            return;
        }
        const QList<core::Uuid> ids = m_model->objectIdsFor(indexes);
        if (ids.isEmpty()) {
            m_details->setText(QStringLiteral("Category — expand to see its objects"));
            return;
        }
        const domain::NetworkObject *object = m_workspace.findObject(ids.first());
        if (object == nullptr) {
            m_details->clear();
            return;
        }
        const auto *owner = object->isNodeSpecific() ? m_workspace.findNode(object->nodeId) : nullptr;
        QStringList details{object->name, domain::objectTypeLabel(object->type),
                            owner ? owner->displayName : object->isNodeSpecific()
                                ? tr("Node-specific") : tr("Shared")};
        if (!object->description.isEmpty())
            details.append(object->description);
        m_details->setText(details.join(QStringLiteral(" · ")));
    });
}

void ObjectLibraryPage::setNode(const core::Uuid &nodeId)
{
    m_nodeId = nodeId;
    m_model->setNodeScope(nodeId);
    m_tree->expandToDepth(0);
}

void ObjectLibraryPage::refresh()
{
    m_model->refresh();
    m_tree->expandToDepth(0);
}

void ObjectLibraryPage::refreshIcons()
{
    const ThemeTokens &tokens = m_theme.tokens();
    for (const auto &binding : m_iconBindings)
        binding.first->setIcon(m_icons.icon(binding.second, tokens.text, 16));
    m_model->refresh();
}

void ObjectLibraryPage::createObject()
{
    domain::NetworkObject object;
    object.id = core::newUuid();
    object.type = domain::ObjectType::Ipv4Subnet;
    if (!m_nodeId.isNull()
        && m_scopeSelector->currentData().toInt() != static_cast<int>(ObjectLibraryModel::ScopeFilter::Shared)) {
        object.scope = domain::ObjectScope::Node;
        object.nodeId = m_nodeId;
    }
    object.createdAt = QDateTime::currentDateTimeUtc();
    object.modifiedAt = object.createdAt;

    ObjectEditorDialog dialog(m_workspace, m_theme, m_icons,
                              ObjectEditorDialog::Mode::Create, object, this);
    if (dialog.exec() != QDialog::Accepted)
        return;
    auto command = std::make_unique<application::ObjectCommand>(
        m_workspace, application::ObjectCommand::Mode::Create, domain::NetworkObject{},
        dialog.result());
    if (m_undo.execute(std::move(command)))
        refresh();
}

void ObjectLibraryPage::editSelected()
{
    const auto indexes = m_tree->selectionModel()->selectedIndexes();
    const QList<core::Uuid> ids = m_model->objectIdsFor(indexes);
    if (ids.isEmpty())
        return;
    const domain::NetworkObject *object = m_workspace.findObject(ids.first());
    if (object == nullptr)
        return;

    ObjectEditorDialog dialog(m_workspace, m_theme, m_icons, ObjectEditorDialog::Mode::Edit,
                              *object, this);
    if (dialog.exec() != QDialog::Accepted)
        return;
    auto command = std::make_unique<application::ObjectCommand>(
        m_workspace, application::ObjectCommand::Mode::Update, *object, dialog.result());
    if (m_undo.execute(std::move(command)))
        refresh();
}

void ObjectLibraryPage::deleteSelected()
{
    const auto indexes = m_tree->selectionModel()->selectedIndexes();
    const QList<core::Uuid> ids = m_model->objectIdsFor(indexes);
    if (ids.isEmpty())
        return;
    const domain::NetworkObject *object = m_workspace.findObject(ids.first());
    if (object == nullptr)
        return;

    auto command = std::make_unique<application::ObjectCommand>(
        m_workspace, application::ObjectCommand::Mode::Remove, *object, domain::NetworkObject{});
    if (const auto status = command->validate(); !status) {
        QMessageBox::warning(this, QStringLiteral("Cannot delete"),
                             status.error().toString() + QLatin1Char('\n')
                                 + status.error().details().join(QLatin1Char('\n')));
        return;
    }
    const auto answer = QMessageBox::question(
        this, QStringLiteral("Delete object"),
        QStringLiteral("Delete \"%1\"? This can be undone.").arg(object->name));
    if (answer != QMessageBox::Yes)
        return;
    if (m_undo.execute(std::move(command)))
        refresh();
}

void ObjectLibraryPage::showUsage()
{
    const auto indexes = m_tree->selectionModel()->selectedIndexes();
    const QList<core::Uuid> ids = m_model->objectIdsFor(indexes);
    if (ids.isEmpty())
        return;
    ObjectUsageDialog dialog(m_workspace, m_theme, m_icons, ids.first(), this);
    dialog.exec();
}

void ObjectLibraryPage::addToSelectedGroup()
{
    const auto indexes = m_tree->selectionModel()->selectedIndexes();
    const QList<core::Uuid> ids = m_model->objectIdsFor(indexes);
    if (ids.isEmpty())
        return;

    QList<domain::NetworkObject> groups;
    for (const domain::NetworkObject &object : m_workspace.objectList()) {
        if (!object.isGroup() || !object.isAvailableOn(m_nodeId))
            continue;
        const core::Uuid groupNode = object.isNodeSpecific() ? object.nodeId : core::Uuid{};
        if (std::all_of(ids.cbegin(), ids.cend(), [this, &groupNode](const core::Uuid &id) {
                const auto *member = m_workspace.findObject(id);
                return member && member->isAvailableOn(groupNode);
            })) {
            groups.append(object);
        }
    }
    if (groups.isEmpty()) {
        QMessageBox::information(this, QStringLiteral("No matching groups"),
                                 QStringLiteral("Create a group in the same scope as the selected objects."));
        return;
    }

    QDialog dialog(this);
    dialog.setWindowTitle(QStringLiteral("Add to group"));
    auto *layout = new QVBoxLayout(&dialog);
    auto *combo = new QComboBox;
    for (const domain::NetworkObject &group : groups)
        combo->addItem(group.name, core::uuidToString(group.id));
    layout->addWidget(new QLabel(QStringLiteral("Target group:")));
    layout->addWidget(combo);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted)
        return;

    const core::Uuid groupId = core::uuidFromStringOrNil(combo->currentData().toString());
    const domain::NetworkObject *group = m_workspace.findObject(groupId);
    if (group == nullptr)
        return;
    QList<core::Uuid> members = group->members;
    for (const core::Uuid &id : ids) {
        if (id == groupId || m_workspace.objectIndex().wouldCreateCycle(groupId, id))
            continue;
        if (!members.contains(id))
            members.append(id);
    }
    auto command = std::make_unique<application::GroupMembersCommand>(
        m_workspace, groupId, group->members, members);
    if (m_undo.execute(std::move(command)))
        refresh();
}

} // namespace ww::gui
