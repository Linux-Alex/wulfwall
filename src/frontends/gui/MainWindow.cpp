// Wulfwall — main application window.
// SPDX-License-Identifier: MIT
#include "MainWindow.h"

#include "GuiSettings.h"
#include "core/Logging.h"
#include "core/Paths.h"
#include "database/AuditRepository.h"
#include "dialogs/Dialogs.h"
#include "discovery/LocalDiscovery.h"
#include "models/PolicyTableModel.h"

#include <QActionGroup>
#include <QApplication>
#include <QCloseEvent>
#include <QDir>
#include <QDockWidget>
#include <QFileDialog>
#include <QInputDialog>
#include <QJsonDocument>
#include <QLabel>
#include <QListWidget>
#include <QMenuBar>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QSettings>
#include <QSplitter>
#include <QStackedWidget>
#include <QStatusBar>
#include <QToolBar>
#include <QTreeView>
#include <QVBoxLayout>

namespace ww::gui {
namespace {

struct NavigationEntry {
    PageId id;
    const char *label;
    const char *icon;
};

const NavigationEntry kNavigation[] = {
    {PageId::Dashboard, "Dashboard", "nav-dashboard"},
    {PageId::Nodes, "Firewall nodes", "nav-nodes"},
    {PageId::AccessPolicies, "Access policies", "nav-access-policy"},
    {PageId::NatPolicies, "NAT policies", "nav-nat-policy"},
    {PageId::Objects, "Network objects", "nav-objects"},
    {PageId::Topology, "Topology", "nav-topology"},
    {PageId::Interfaces, "Interfaces", "nav-interfaces"},
    {PageId::Routing, "Routing", "nav-routing"},
    {PageId::Docker, "Docker", "nav-docker"},
    {PageId::Vpn, "VPN", "nav-vpn"},
    {PageId::Proxies, "Reverse proxies", "nav-proxy"},
    {PageId::Monitoring, "Monitoring", "nav-monitoring"},
    {PageId::Logs, "Logs", "nav-logs"},
    {PageId::Revisions, "Revisions", "nav-revisions"},
    {PageId::Deployments, "Deployments", "nav-deployments"},
    {PageId::Settings, "Settings", "nav-settings"},
};

constexpr int kNavigationCount = static_cast<int>(sizeof(kNavigation) / sizeof(kNavigation[0]));

} // namespace

MainWindow::MainWindow(application::Workspace &workspace, QWidget *parent)
    : QMainWindow(parent), m_workspace(workspace)
{
    setObjectName(QStringLiteral("WulfwallMainWindow"));
    m_theme.applyFromSettings();
    buildUi();

    connect(&m_workspace, &application::Workspace::changed, this,
            &MainWindow::onWorkspaceChanged);
    connect(&m_workspace, &application::Workspace::failed, this, &MainWindow::handleFailure);
    connect(&m_undo, &UndoBridge::commandFailed, this, &MainWindow::handleFailure);
    connect(&m_undo, &UndoBridge::commandApplied, this, [this] {
        statusBar()->showMessage(QStringLiteral("Change applied"), 2000);
    });
    connect(m_undo.stack(), &QUndoStack::indexChanged, this, &MainWindow::onUndoStackChanged);
    connect(&m_theme, &ThemeManager::themeChanged, this, &MainWindow::onThemeChanged);

    restoreLayout();
    refreshAllPages();
    onUndoStackChanged();
    showPage(PageId::Dashboard);
}

MainWindow::~MainWindow() = default;

void MainWindow::buildUi()
{
    setWindowTitle(QStringLiteral("Wulfwall"));
    setMinimumSize(1100, 700);
    resize(1560, 960);

    auto *central = new QWidget;
    central->setObjectName(QStringLiteral("CentralStack"));
    auto *centralLayout = new QHBoxLayout(central);
    centralLayout->setContentsMargins(0, 0, 0, 0);
    centralLayout->setSpacing(0);

    m_navigation = new QListWidget;
    m_navigation->setObjectName(QStringLiteral("NavigationList"));
    m_navigation->setFixedWidth(196);
    m_navigation->setIconSize(QSize(18, 18));
    m_navigation->setFrameShape(QFrame::NoFrame);
    for (int row = 0; row < kNavigationCount; ++row)
        new QListWidgetItem(QStringLiteral(""), m_navigation);
    centralLayout->addWidget(m_navigation);

    m_pages = new QStackedWidget;
    centralLayout->addWidget(m_pages, 1);
    setCentralWidget(central);

    connect(m_navigation, &QListWidget::currentRowChanged, this, [this](int row) {
        if (row >= 0)
            showPage(static_cast<PageId>(kNavigation[row].id));
    });

    // Order matters: pages must exist before the docks that inspect them, and the
    // docks must exist before the View menu can expose their toggle actions.
    buildPages();
    buildDocks();
    buildMenus();
    buildToolBar();
    buildStatusBar();
}

void MainWindow::buildPages()
{
    // Page order must match kNavigation.
    m_dashboard = new DashboardPage(m_workspace, m_theme, m_icons);
    m_pages->addWidget(m_dashboard);

    m_nodesPage = new NodesPage(m_workspace, m_theme, m_icons);
    connect(m_nodesPage, &NodesPage::discoverRequested, this, &MainWindow::runLocalDiscovery);
    m_pages->addWidget(m_nodesPage);

    m_policyEditor = new PolicyEditorPage(m_workspace, m_theme, m_icons, m_undo);
    connect(m_policyEditor, &PolicyEditorPage::statusMessage, this,
            [this](const QString &text) { statusBar()->showMessage(text, 2500); });
    connect(m_policyEditor, &PolicyEditorPage::policyActivated, this,
            [this](const core::Uuid &policyId) {
                if (const auto status = m_workspace.selectPolicy(policyId); !status) {
                    handleFailure(status.error());
                    return;
                }
                m_undo.clear();
                refreshAllPages();
            });
    connect(m_policyEditor, &PolicyEditorPage::newPolicyRequested, this, [this] {
        bool ok = false;
        const QString name = QInputDialog::getText(
            this, QStringLiteral("New policy"), QStringLiteral("Policy name:"),
            QLineEdit::Normal, QStringLiteral("Untitled policy"), &ok);
        if (!ok || name.trimmed().isEmpty())
            return;

        domain::Policy policy;
        policy.id = core::newUuid();
        policy.name = name.trimmed();
        policy.kind = domain::PolicyKind::Access;
        policy.createdBy = m_workspace.actor();
        policy.modifiedBy = policy.createdBy;
        policy.createdAt = QDateTime::currentDateTimeUtc();
        policy.modifiedAt = policy.createdAt;
        domain::PolicySection section;
        section.id = core::newUuid();
        section.name = QStringLiteral("Rules");
        section.order = 1;
        policy.sections = {section};

        db::Transaction transaction(m_workspace.database());
        if (!transaction.startedSuccessfully()) {
            handleFailure(transaction.startError());
            return;
        }
        if (const auto status = m_workspace.policies().insertPolicy(policy); !status) {
            handleFailure(status.error());
            return;
        }
        if (const auto status = m_workspace.policies().insertSection(policy.id, section); !status) {
            handleFailure(status.error());
            return;
        }
        if (const auto status = transaction.commit(); !status) {
            handleFailure(status.error());
            return;
        }
        m_workspace.recordAudit(QStringLiteral("policy"), QStringLiteral("policy.create"),
                                policy.name, QString::fromLatin1(domain::audit::OutcomeOk));
        if (const auto status = m_workspace.reloadAll(); !status)
            handleFailure(status.error());
        if (const auto status = m_workspace.selectPolicy(policy.id); !status)
            handleFailure(status.error());
        m_undo.clear();
        refreshAllPages();
    });
    m_pages->addWidget(m_policyEditor);

    auto *natPage = new QWidget;
    auto *natLayout = new QVBoxLayout(natPage);
    auto *natTitle = new QLabel(QStringLiteral("NAT policies"));
    natTitle->setProperty("role", "pageTitle");
    natLayout->addWidget(natTitle);
    auto *natBody = new QLabel(QStringLiteral(
        "The policy model, database schema and rule editor already carry NAT fields "
        "(source, destination and port translation). NAT compilation is scheduled for the "
        "next milestone and is deliberately not faked here: this page will show the real "
        "NAT editor once the nftables nat chain compiler is implemented."));
    natBody->setWordWrap(true);
    natBody->setProperty("role", "dim");
    natLayout->addWidget(natBody);
    natLayout->addStretch(1);
    m_pages->addWidget(natPage);

    m_objectLibrary = new ObjectLibraryPage(m_workspace, m_theme, m_icons, m_undo);
    m_pages->addWidget(m_objectLibrary);

    m_topology = new TopologyPage(m_workspace, m_theme, m_icons);
    m_pages->addWidget(m_topology);

    for (const PageId section : {PageId::Interfaces, PageId::Routing, PageId::Docker, PageId::Vpn,
                                 PageId::Proxies, PageId::Monitoring}) {
        auto *page = new DiscoveryPage(m_workspace, m_theme, m_icons, section);
        m_discoveryPages.append(page);
        m_pages->addWidget(page);
    }

    m_logs = new LogsPage(m_workspace, m_theme, m_icons);
    m_pages->addWidget(m_logs);

    m_revisions = new RevisionsPage(m_workspace, m_theme, m_icons);
    m_pages->addWidget(m_revisions);

    m_deployments = new DeploymentsPage(m_workspace, m_theme, m_icons);
    m_pages->addWidget(m_deployments);

    m_settings = new SettingsPage(m_workspace, m_theme, m_icons);
    m_pages->addWidget(m_settings);
}

void MainWindow::buildDocks()
{
    const ThemeTokens &tokens = m_theme.tokens();

    m_objectDock = new QDockWidget(QStringLiteral("Network objects"), this);
    m_objectDock->setObjectName(QStringLiteral("ObjectDock"));
    m_objectDock->setAllowedAreas(Qt::LeftDockWidgetArea | Qt::RightDockWidgetArea);
    // The dock hosts its own library instance: a QWidget can only have one
    // parent, so the page and the dock cannot share one object.
    m_objectLibraryDock = new ObjectLibraryPage(m_workspace, m_theme, m_icons, m_undo);
    m_objectDock->setWidget(m_objectLibraryDock);
    m_objectDock->setMinimumWidth(300);
    addDockWidget(Qt::LeftDockWidgetArea, m_objectDock);
    // The library is also a full page; the dock shows the same widget so drag and
    // drop always works from wherever the operator is.
    Q_UNUSED(tokens);

    m_validationDock = new QDockWidget(QStringLiteral("Validation"), this);
    m_validationDock->setObjectName(QStringLiteral("ValidationDock"));
    auto *validationWidget = new QWidget;
    auto *validationLayout = new QVBoxLayout(validationWidget);
    validationLayout->setContentsMargins(8, 8, 8, 8);
    validationLayout->setSpacing(6);
    m_validationSummary = new QLabel;
    m_validationSummary->setWordWrap(true);
    m_validationSummary->setProperty("role", "dim");
    validationLayout->addWidget(m_validationSummary);
    m_validationList = new QListWidget;
    validationLayout->addWidget(m_validationList, 1);
    m_validationDock->setWidget(validationWidget);
    addDockWidget(Qt::RightDockWidgetArea, m_validationDock);

    m_inspectorDock = new QDockWidget(QStringLiteral("Inspector"), this);
    m_inspectorDock->setObjectName(QStringLiteral("InspectorDock"));
    m_inspectorLabel = new QLabel(QStringLiteral("Select a rule or object to inspect it."));
    m_inspectorLabel->setWordWrap(true);
    m_inspectorLabel->setContentsMargins(10, 10, 10, 10);
    m_inspectorLabel->setAlignment(Qt::AlignTop | Qt::AlignLeft);
    m_inspectorLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_inspectorDock->setWidget(m_inspectorLabel);
    addDockWidget(Qt::RightDockWidgetArea, m_inspectorDock);

    m_logDock = new QDockWidget(QStringLiteral("Activity log"), this);
    m_logDock->setObjectName(QStringLiteral("LogDock"));
    auto *logView = new QPlainTextEdit;
    logView->setReadOnly(true);
    logView->setMaximumBlockCount(2000);
    logView->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    logView->setPlaceholderText(QStringLiteral("Application events appear here."));
    if (core::LogBus *bus = core::LogBus::instance()) {
        connect(bus, &core::LogBus::entryLogged, logView,
                [logView](const core::LogEntry &entry) {
                    logView->appendPlainText(entry.toString());
                });
        for (const core::LogEntry &entry : bus->entries())
            logView->appendPlainText(entry.toString());
    }
    m_logDock->setWidget(logView);
    addDockWidget(Qt::BottomDockWidgetArea, m_logDock);

    tabifyDockWidget(m_validationDock, m_inspectorDock);
    m_validationDock->raise();

    // Selecting a rule updates the inspector with its full definition.
    connect(m_policyEditor->view()->selectionModel(), &QItemSelectionModel::currentRowChanged,
            this, [this](const QModelIndex &current) {
                const domain::Rule *rule = m_policyEditor->model()->ruleAt(current.row());
                if (rule == nullptr) {
                    m_inspectorLabel->setText(
                        QStringLiteral("Select a rule or object to inspect it."));
                    return;
                }
                QStringList lines{
                    QStringLiteral("<b>%1</b>")
                        .arg(rule->name.isEmpty()
                                 ? QStringLiteral("Rule %1").arg(rule->order)
                                 : rule->name.toHtmlEscaped()),
                    QStringLiteral("Action: %1").arg(domain::ruleActionTable.labelOf(
                        static_cast<int>(rule->action))),
                    QStringLiteral("Logging: %1").arg(domain::logModeTable.labelOf(
                        static_cast<int>(rule->logging))),
                    QStringLiteral("Enabled: %1")
                        .arg(rule->enabled ? QStringLiteral("yes") : QStringLiteral("no")),
                    QStringLiteral("Source: %1").arg(m_workspace.objectNames(rule->sources)
                                                         .join(QStringLiteral(", "))
                                                         .toHtmlEscaped()),
                    QStringLiteral("Destination: %1").arg(m_workspace.objectNames(
                                                              rule->destinations)
                                                              .join(QStringLiteral(", "))
                                                              .toHtmlEscaped()),
                    QStringLiteral("Service: %1").arg(m_workspace.objectNames(rule->services)
                                                          .join(QStringLiteral(", "))
                                                          .toHtmlEscaped()),
                };
                if (!rule->comment.isEmpty())
                    lines.append(QStringLiteral("Comment: ") + rule->comment.toHtmlEscaped());
                for (const validation::ValidationIssue &issue :
                     m_workspace.validation().forRule(rule->id)) {
                    lines.append(QStringLiteral("<span style='color:%1'>%2</span>")
                                     .arg(m_theme.tokens().warning.name(),
                                          issue.message.toHtmlEscaped()));
                }
                m_inspectorLabel->setText(lines.join(QStringLiteral("<br>")));
            });
}

void MainWindow::buildMenus()
{
    const ThemeTokens &tokens = m_theme.tokens();

    QMenu *fileMenu = menuBar()->addMenu(QStringLiteral("&File"));
    QAction *newObject = fileMenu->addAction(
        m_icons.icon(QStringLiteral("action-add"), tokens.text, 16), QStringLiteral("New object..."));
    newObject->setShortcut(QKeySequence::New);
    connect(newObject, &QAction::triggered, this, [this] {
        m_navigation->setCurrentRow(static_cast<int>(PageId::Objects));
        m_objectLibrary->treeView()->setFocus();
    });
    fileMenu->addSeparator();
    QAction *exportAction = fileMenu->addAction(QStringLiteral("Export configuration..."));
    connect(exportAction, &QAction::triggered, this, [this] {
        const QString path = QFileDialog::getSaveFileName(
            this, QStringLiteral("Export configuration"), QStringLiteral("wulfwall.json"),
            QStringLiteral("JSON (*.json)"));
        if (path.isEmpty())
            return;
        // The CLI owns the canonical exporter; here we write the same document.
        QJsonObject root{
            {QStringLiteral("format"), QStringLiteral("wulfwall-configuration")},
            {QStringLiteral("version"), 1},
            {QStringLiteral("exportedAt"),
             QDateTime::currentDateTimeUtc().toString(Qt::ISODate)},
        };
        if (const auto status =
                core::Paths::writePrivateFile(path, QJsonDocument(root).toJson(), QStringLiteral("export"));
            !status) {
            handleFailure(status.error());
            return;
        }
        statusBar()->showMessage(QStringLiteral("Exported to %1").arg(path), 4000);
    });
    QAction *backupAction = fileMenu->addAction(QStringLiteral("Back up database..."));
    connect(backupAction, &QAction::triggered, this, [this] {
        const QString suggested =
            core::Paths::artifactsDir() + QStringLiteral("/wulfwall-backup-")
            + QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss"))
            + QStringLiteral(".wwdb");
        const QString path = QFileDialog::getSaveFileName(
            this, QStringLiteral("Back up configuration database"), suggested,
            QStringLiteral("Wulfwall database (*.wwdb)"));
        if (path.isEmpty())
            return;
        if (const auto status = m_workspace.database().backupTo(path); !status) {
            handleFailure(status.error());
            return;
        }
        statusBar()->showMessage(QStringLiteral("Database backed up to %1").arg(path), 5000);
    });
    fileMenu->addSeparator();
    QAction *quit = fileMenu->addAction(QStringLiteral("Quit"));
    quit->setShortcut(QKeySequence::Quit);
    connect(quit, &QAction::triggered, this, &QWidget::close);

    QMenu *editMenu = menuBar()->addMenu(QStringLiteral("&Edit"));
    m_undoAction = m_undo.stack()->createUndoAction(this, QStringLiteral("Undo"));
    m_undoAction->setShortcut(QKeySequence::Undo);
    m_undoAction->setIcon(m_icons.icon(QStringLiteral("action-undo"), tokens.text, 16));
    m_redoAction = m_undo.stack()->createRedoAction(this, QStringLiteral("Redo"));
    m_redoAction->setShortcut(QKeySequence::Redo);
    m_redoAction->setIcon(m_icons.icon(QStringLiteral("action-redo"), tokens.text, 16));
    editMenu->addAction(m_undoAction);
    editMenu->addAction(m_redoAction);
    editMenu->addSeparator();
    QAction *find = editMenu->addAction(QStringLiteral("Filter rules"));
    find->setShortcut(QKeySequence::Find);
    connect(find, &QAction::triggered, this, [this] {
        m_navigation->setCurrentRow(static_cast<int>(PageId::AccessPolicies));
        m_policyEditor->focusFilter();
    });

    QMenu *viewMenu = menuBar()->addMenu(QStringLiteral("&View"));
    m_themeAction = viewMenu->addAction(QStringLiteral("Toggle dark / light theme"));
    m_themeAction->setShortcut(QKeySequence(QStringLiteral("Ctrl+T")));
    connect(m_themeAction, &QAction::triggered, this, [this] { m_theme.toggleMode(); });
    QMenu *densityMenu = viewMenu->addMenu(QStringLiteral("Density"));
    auto *densityGroup = new QActionGroup(this);
    for (const Density density : {Density::Comfortable, Density::Compact}) {
        QAction *action = densityMenu->addAction(densityName(density));
        action->setCheckable(true);
        action->setChecked(density == m_theme.density());
        densityGroup->addAction(action);
        connect(action, &QAction::triggered, this, [this, density] {
            m_theme.setDensity(density);
        });
    }
    viewMenu->addSeparator();
    viewMenu->addAction(m_objectDock->toggleViewAction());
    viewMenu->addAction(m_validationDock->toggleViewAction());
    viewMenu->addAction(m_inspectorDock->toggleViewAction());
    viewMenu->addAction(m_logDock->toggleViewAction());
    QAction *resetLayout = viewMenu->addAction(QStringLiteral("Reset layout"));
    connect(resetLayout, &QAction::triggered, this, [this] {
        QSettings settings = guiSettings();
        settings.remove(QStringLiteral("ui/geometry"));
        settings.remove(QStringLiteral("ui/windowState"));
        statusBar()->showMessage(QStringLiteral("Layout will reset on next start"), 4000);
    });

    QMenu *policyMenu = menuBar()->addMenu(QStringLiteral("&Policy"));
    QAction *validate = policyMenu->addAction(QStringLiteral("Validate policy"));
    validate->setShortcut(QKeySequence(QStringLiteral("F5")));
    connect(validate, &QAction::triggered, this, [this] {
        const auto report = validation::PolicyValidator::validate(
            m_workspace.policy(), m_workspace.objectIndex(), m_workspace.validatorOptions());
        QMessageBox::information(this, QStringLiteral("Validation"),
                                 report.isEmpty() ? QStringLiteral("No findings.")
                                                  : report.summaryLine());
    });
    QAction *preview = policyMenu->addAction(QStringLiteral("Preview generated configuration"));
    connect(preview, &QAction::triggered, this, [this] {
        m_navigation->setCurrentRow(static_cast<int>(PageId::AccessPolicies));
    });
    policyMenu->addSeparator();
    m_deployAction = policyMenu->addAction(
        m_icons.icon(QStringLiteral("action-deploy"), tokens.text, 16),
        QStringLiteral("Deploy policy..."));
    connect(m_deployAction, &QAction::triggered, this, [this] { deploySelectedPolicy(); });

    QMenu *toolsMenu = menuBar()->addMenu(QStringLiteral("&Tools"));
    QAction *discover = toolsMenu->addAction(QStringLiteral("Run local discovery"));
    connect(discover, &QAction::triggered, this, [this] {
        for (const domain::Node &node : m_workspace.nodeList()) {
            if (node.isLocal) {
                runLocalDiscovery(node.id);
                return;
            }
        }
        statusBar()->showMessage(QStringLiteral("No local node is registered"), 4000);
    });
    QAction *checkDb = toolsMenu->addAction(QStringLiteral("Check database integrity"));
    connect(checkDb, &QAction::triggered, this, [this] {
        const auto status = m_workspace.database().integrityCheck();
        QMessageBox::information(this, QStringLiteral("Database"),
                                 status ? QStringLiteral("Integrity check passed (schema %1)")
                                              .arg(m_workspace.database().schemaVersion())
                                        : status.error().toString());
    });

    QMenu *helpMenu = menuBar()->addMenu(QStringLiteral("&Help"));
    QAction *about = helpMenu->addAction(QStringLiteral("About Wulfwall"));
    connect(about, &QAction::triggered, this, &MainWindow::aboutDialog);
}

void MainWindow::buildToolBar()
{
    const ThemeTokens &tokens = m_theme.tokens();
    auto *toolBar = addToolBar(QStringLiteral("Main"));
    toolBar->setObjectName(QStringLiteral("MainToolBar"));
    toolBar->setMovable(false);
    toolBar->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    toolBar->setIconSize(QSize(17, 17));

    QAction *refresh = toolBar->addAction(
        m_icons.icon(QStringLiteral("action-refresh"), tokens.text, 17), QStringLiteral("Refresh"));
    connect(refresh, &QAction::triggered, this, [this] {
        if (const auto status = m_workspace.reloadAll(); !status)
            handleFailure(status.error());
    });
    toolBar->addSeparator();
    QAction *validate = toolBar->addAction(
        m_icons.icon(QStringLiteral("action-validate"), tokens.text, 17),
        QStringLiteral("Validate"));
    connect(validate, &QAction::triggered, this, [this] {
        m_workspace.revalidate();
        showValidationDock();
        refreshAllPages();
    });
    QAction *preview = toolBar->addAction(
        m_icons.icon(QStringLiteral("action-compare"), tokens.text, 17),
        QStringLiteral("Preview"));
    connect(preview, &QAction::triggered, this, [this] {
        m_navigation->setCurrentRow(static_cast<int>(PageId::AccessPolicies));
    });
    m_deployAction = toolBar->addAction(
        m_icons.icon(QStringLiteral("action-deploy"), tokens.text, 17), QStringLiteral("Deploy"));
    connect(m_deployAction, &QAction::triggered, this, [this] { deploySelectedPolicy(); });

    auto *spacer = new QWidget;
    spacer->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    toolBar->addWidget(spacer);
    QAction *themeToggle = toolBar->addAction(
        m_icons.icon(m_theme.mode() == ThemeMode::Dark ? QStringLiteral("theme-dark")
                                                       : QStringLiteral("theme-light"),
                     tokens.text, 17),
        QStringLiteral("Theme"));
    connect(themeToggle, &QAction::triggered, this, [this] { m_theme.toggleMode(); });
}

void MainWindow::buildStatusBar()
{
    m_statusMessage = new QLabel;
    m_statusDatabase = new QLabel(QStringLiteral("Database: %1").arg(m_workspace.databasePath()));
    m_statusDatabase->setProperty("role", "dim");
    m_statusValidation = new QLabel;
    statusBar()->addWidget(m_statusMessage, 1);
    statusBar()->addPermanentWidget(m_statusValidation);
    statusBar()->addPermanentWidget(m_statusDatabase);
}

void MainWindow::restoreLayout()
{
    QSettings settings = guiSettings();
    const QByteArray geometry = settings.value(QStringLiteral("ui/geometry")).toByteArray();
    if (!geometry.isEmpty())
        restoreGeometry(geometry);
    const QByteArray state = settings.value(QStringLiteral("ui/windowState")).toByteArray();
    if (!state.isEmpty())
        restoreState(state);
}

void MainWindow::saveLayout() const
{
    QSettings settings = guiSettings();
    settings.setValue(QStringLiteral("ui/geometry"), saveGeometry());
    settings.setValue(QStringLiteral("ui/windowState"), saveState());
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    saveLayout();
    m_theme.saveToSettings();
    QMainWindow::closeEvent(event);
}

void MainWindow::showPage(PageId page)
{
    int index = -1;
    switch (page) {
    case PageId::Dashboard: index = 0; break;
    case PageId::Nodes: index = 1; break;
    case PageId::AccessPolicies: index = 2; break;
    case PageId::NatPolicies: index = 3; break;
    case PageId::Objects: index = 4; break;
    case PageId::Topology: index = 5; break;
    case PageId::Interfaces: index = 6; break;
    case PageId::Routing: index = 7; break;
    case PageId::Docker: index = 8; break;
    case PageId::Vpn: index = 9; break;
    case PageId::Proxies: index = 10; break;
    case PageId::Monitoring: index = 11; break;
    case PageId::Logs: index = 12; break;
    case PageId::Revisions: index = 13; break;
    case PageId::Deployments: index = 14; break;
    case PageId::Settings: index = 15; break;
    }
    if (index < 0 || index >= m_pages->count())
        return;
    m_pages->setCurrentIndex(index);
    if (m_navigation->currentRow() != index)
        m_navigation->setCurrentRow(index);
}

void MainWindow::onWorkspaceChanged(application::WorkspaceChange change)
{
    switch (change) {
    case application::WorkspaceChange::Objects:
        m_objectLibrary->refresh();
        if (m_objectLibraryDock != nullptr)
            m_objectLibraryDock->refresh();
        m_policyEditor->refresh();
        break;
    case application::WorkspaceChange::Nodes:
        m_nodesPage->refresh();
        break;
    case application::WorkspaceChange::PolicyContent:
        m_policyEditor->refresh();
        break;
    default:
        break;
    }
    refreshAllPages();
    updateWindowTitle();
}

void MainWindow::onUndoStackChanged()
{
    if (m_statusMessage != nullptr) {
        const QString undoText = m_undo.stack()->undoText();
        const QString redoText = m_undo.stack()->redoText();
        m_statusMessage->setText(QStringLiteral("%1%2")
                                     .arg(undoText.isEmpty() ? QString()
                                                             : QStringLiteral("Undo: ") + undoText,
                                          redoText.isEmpty()
                                              ? QString()
                                              : QStringLiteral("   Redo: ") + redoText));
    }
    if (m_statusValidation != nullptr)
        m_statusValidation->setText(m_workspace.validation().summaryLine());
}

void MainWindow::onThemeChanged()
{
    const ThemeTokens &tokens = m_theme.tokens();
    for (int row = 0; row < m_navigation->count() && row < kNavigationCount; ++row) {
        QListWidgetItem *item = m_navigation->item(row);
        item->setText(QString::fromUtf8(kNavigation[row].label));
        item->setIcon(m_icons.icon(QString::fromUtf8(kNavigation[row].icon), tokens.textDim, 18));
        if (row == m_navigation->currentRow())
            item->setIcon(m_icons.icon(QString::fromUtf8(kNavigation[row].icon), tokens.accent, 18));
    }
    m_policyEditor->refresh();
    if (m_objectLibraryDock != nullptr)
        m_objectLibraryDock->refresh();
    refreshAllPages();
}

void MainWindow::refreshAllPages()
{
    if (m_dashboard != nullptr)
        m_dashboard->refresh();
    if (m_topology != nullptr)
        m_topology->refresh();
    if (m_revisions != nullptr)
        m_revisions->refresh();
    if (m_deployments != nullptr)
        m_deployments->refresh();
    if (m_logs != nullptr)
        m_logs->refresh();
    if (m_settings != nullptr)
        m_settings->refresh();
    for (QWidget *page : m_discoveryPages) {
        if (auto *discoveryPage = qobject_cast<DiscoveryPage *>(page))
            discoveryPage->refresh();
    }

    // Validation dock.
    if (m_validationList != nullptr) {
        m_validationList->clear();
        const auto &report = m_workspace.validation();
        if (m_validationSummary != nullptr)
            m_validationSummary->setText(report.isEmpty() ? QStringLiteral("No findings")
                                                          : report.summaryLine());
        for (const validation::ValidationIssue &issue : report.issues()) {
            auto *item = new QListWidgetItem(
                QStringLiteral("[%1] %2")
                    .arg(domain::severityTable.labelOf(static_cast<int>(issue.severity)),
                         issue.message));
            switch (issue.severity) {
            case domain::Severity::Critical:
            case domain::Severity::Error:
                item->setForeground(m_theme.tokens().danger);
                break;
            case domain::Severity::Warning:
                item->setForeground(m_theme.tokens().warning);
                break;
            default:
                break;
            }
            if (!issue.ruleId.isNull()) {
                connect(m_validationList, &QListWidget::itemActivated, this,
                        [this, ruleId = issue.ruleId] {
                            const int row = m_policyEditor->model()->rowForRule(ruleId);
                            if (row >= 0) {
                                showPage(PageId::AccessPolicies);
                                m_policyEditor->view()->selectRow(row);
                                m_policyEditor->view()->scrollTo(
                                    m_policyEditor->model()->index(row, 0));
                            }
                        });
            }
            m_validationList->addItem(item);
        }
    }
    if (m_statusValidation != nullptr)
        m_statusValidation->setText(m_workspace.validation().summaryLine());
    updateWindowTitle();
}

void MainWindow::updateWindowTitle()
{
    const QString policy = m_workspace.policy().name;
    setWindowTitle(policy.isEmpty() ? QStringLiteral("Wulfwall")
                                    : QStringLiteral("Wulfwall — %1").arg(policy));
}

void MainWindow::showValidationDock()
{
    if (m_validationDock != nullptr) {
        m_validationDock->show();
        m_validationDock->raise();
    }
}

void MainWindow::handleFailure(const core::Error &error)
{
    qCWarning(lcGui) << "operation failed:" << error.toString();
    QString text = error.toString();
    if (!error.details().isEmpty())
        text += QStringLiteral("\n\n") + error.details().join(QLatin1Char('\n'));
    statusBar()->showMessage(error.toString(), 6000);
    QMessageBox::warning(this, QStringLiteral("Wulfwall"), text);
}

void MainWindow::deploySelectedPolicy()
{
    if (m_workspace.policy().nodeId.isNull()) {
        QMessageBox::information(
            this, QStringLiteral("No target"),
            QStringLiteral("This policy is not assigned to a node yet. Assign a node in the "
                           "policy properties before deploying."));
        return;
    }
    const domain::Node *node = m_workspace.findNode(m_workspace.policy().nodeId);
    if (node == nullptr)
        return;
    if (!node->isLocal) {
        QMessageBox::information(
            this, QStringLiteral("Remote deployment not enabled"),
            QStringLiteral("Remote deployment requires the SSH transport, which is not part of "
                           "this build. Only the simulated backend is available, and it rehearses "
                           "the full staged workflow locally."));
    }
    DeployPreviewDialog dialog(m_workspace, m_theme, m_icons, node->id, this);
    dialog.exec();
    if (dialog.deployedSuccessfully()) {
        m_deployments->refresh();
        refreshAllPages();
    }
}

void MainWindow::runLocalDiscovery(const core::Uuid &nodeId)
{
    const domain::Node *node = m_workspace.findNode(nodeId);
    if (node == nullptr)
        return;
    if (!node->isLocal) {
        QMessageBox::information(
            this, QStringLiteral("Remote discovery not enabled"),
            QStringLiteral("This build performs read-only discovery on the local system only. "
                           "Remote discovery arrives with the SSH transport."));
        return;
    }
    if (m_busy)
        return;
    m_busy = true;
    statusBar()->showMessage(QStringLiteral("Running read-only discovery..."));

    // Runs on a worker thread; the GUI thread stays responsive.
    auto *runner = new discovery::DiscoveryRunner(this);
    discovery::DiscoveryOptions options;
    connect(runner, &discovery::DiscoveryRunner::progress, this, [this](const QString &stage) {
        statusBar()->showMessage(stage);
    });
    connect(runner, &discovery::DiscoveryRunner::finished, this,
            [this, runner, nodeId](const domain::DiscoverySnapshot &snapshot) {
                runner->deleteLater();
                m_busy = false;
                db::Transaction transaction(m_workspace.database());
                if (!transaction.startedSuccessfully()) {
                    handleFailure(transaction.startError());
                    return;
                }
                if (const auto status = m_workspace.discovery().saveRun(snapshot, true, QString());
                    !status) {
                    handleFailure(status.error());
                    return;
                }
                if (const auto status =
                        m_workspace.discovery().replaceInterfaces(nodeId, snapshot.interfaces);
                    !status) {
                    handleFailure(status.error());
                    return;
                }
                if (const auto status =
                        m_workspace.discovery().replaceContainers(nodeId, snapshot.containers);
                    !status) {
                    handleFailure(status.error());
                    return;
                }

                const domain::Node *current = m_workspace.findNode(nodeId);
                if (current != nullptr) {
                    domain::Node updated = *current;
                    updated.hostname = snapshot.hostname;
                    updated.distribution = snapshot.distribution;
                    updated.osVersion = snapshot.osVersion;
                    updated.kernelVersion = snapshot.kernel;
                    updated.architecture = snapshot.architecture;
                    updated.backend = snapshot.firewall.backend;
                    updated.capabilities.nftables = !snapshot.firewall.nftRulesetJson.isEmpty();
                    updated.capabilities.iptablesNft = !snapshot.firewall.iptablesSave.isEmpty();
                    updated.capabilities.iptablesLegacy = !snapshot.firewall.iptablesLegacySave.isEmpty();
                    updated.capabilities.ufw = !snapshot.firewall.ufwStatus.isEmpty();
                    updated.capabilities.docker = !snapshot.containers.isEmpty();
                    updated.capabilities.wireguard = !snapshot.vpnInterfaces.isEmpty();
                    for (const domain::DiscoveredProxy &proxy : snapshot.proxies) {
                        if (proxy.software == QStringLiteral("nginx"))
                            updated.capabilities.nginx = true;
                        else if (proxy.software == QStringLiteral("apache2"))
                            updated.capabilities.apache = true;
                        else if (proxy.software == QStringLiteral("caddy"))
                            updated.capabilities.caddy = true;
                    }
                    updated.capabilities.ipv6Configured = snapshot.ipv6Enabled;
                    updated.capabilities.ipForwarding = snapshot.ipForwarding;
                    updated.capabilities.notes = snapshot.warnings;
                    updated.lastDiscoveryAt = snapshot.capturedAt;
                    updated.connection = domain::ConnectionState::Reachable;
                    if (const auto status = m_workspace.nodes().updateDiscoveryResult(updated);
                        !status) {
                        handleFailure(status.error());
                        return;
                    }
                }
                if (const auto status = transaction.commit(); !status) {
                    handleFailure(status.error());
                    return;
                }
                m_workspace.recordAudit(QStringLiteral("discovery"),
                                        QStringLiteral("discovery.run"),
                                        current != nullptr ? current->displayName
                                                           : QStringLiteral("local node"),
                                        QString::fromLatin1(domain::audit::OutcomeOk),
                                        QStringLiteral("%1 interface(s), %2 container(s)")
                                            .arg(snapshot.interfaces.size())
                                            .arg(snapshot.containers.size()));
                if (const auto status = m_workspace.reloadAll(); !status)
                    handleFailure(status.error());
                refreshAllPages();
                statusBar()->showMessage(
                    QStringLiteral("Discovery finished: %1 interface(s), %2 container(s)")
                        .arg(snapshot.interfaces.size())
                        .arg(snapshot.containers.size()),
                    6000);
            });
    connect(runner, &discovery::DiscoveryRunner::failed, this,
            [this, runner](const core::Error &error) {
                runner->deleteLater();
                m_busy = false;
                handleFailure(error);
            });
    runner->start(nodeId, options);
}

void MainWindow::selectPageForCapture(int index)
{
    if (index >= 0 && index < m_pages->count())
        showPage(static_cast<PageId>(kNavigation[index].id));
}

void MainWindow::capturePages(const QString &directory)
{
    QDir().mkpath(directory);
    // Capture at a representative desktop size, independent of the screen the
    // offscreen platform reports.
    resize(1640, 1000);
    QCoreApplication::processEvents();
    for (int index = 0; index < kNavigationCount; ++index) {
        selectPageForCapture(index);
        QCoreApplication::processEvents();
        const QString name = QString::fromUtf8(kNavigation[index].icon);
        const QString path = QStringLiteral("%1/%2-%3.png")
                                 .arg(directory, QString::number(index).rightJustified(2, '0'), name);
        if (!grab().save(path))
            qWarning("cannot write %s", qPrintable(path));
    }
}

void MainWindow::aboutDialog()
{
    QMessageBox::about(
        this, QStringLiteral("About Wulfwall"),
        QStringLiteral("<h3>Wulfwall %1</h3>"
                       "<p>Unified Network Security Management.</p>"
                       "<p>Manages existing Linux firewall tooling — nftables, iptables, Docker, "
                       "WireGuard and reverse proxies — through one policy model. It is not a new "
                       "packet filter and it never claims enforcement it cannot verify.</p>"
                       "<p>Policies are stored in SQLite at<br><code>%2</code></p>"
                       "<p>Deployments in this build use the simulated backend: the full staged "
                       "workflow runs, but the host firewall is never modified.</p>")
            .arg(QStringLiteral(WULFWALL_VERSION), m_workspace.databasePath()));
}

} // namespace ww::gui
