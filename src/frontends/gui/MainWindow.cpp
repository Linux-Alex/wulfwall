// Wulfwall — main application window.
// SPDX-License-Identifier: MIT
#include "MainWindow.h"
#include "pages/UpdatesPanel.h"
#include "ActivityIndicator.h"
#include "DiscoverySources.h"
#include <QHeaderView>
#include <QTableView>

#include "GuiSettings.h"
#include "application/ConfigurationImport.h"
#include "core/Logging.h"
#include "core/Paths.h"
#include "database/AuditRepository.h"
#include "dialogs/Dialogs.h"
#include "discovery/SystemDiscovery.h"
#include "models/PolicyTableModel.h"

#include <QAbstractButton>
#include <QActionGroup>
#include <QApplication>
#include <QCloseEvent>
#include <QComboBox>
#include <QDir>
#include <QDockWidget>
#include <QDialogButtonBox>
#include <QDesktopServices>
#include <QFile>
#include <QFileDialog>
#include <QInputDialog>
#include <QJsonDocument>
#include <QKeySequence>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QMenuBar>
#include <QMessageBox>
#include <QPainter>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSettings>
#include <QSplitter>
#include <QStackedWidget>
#include <QStatusBar>
#include <QTimer>
#include <QToolBar>
#include <QToolButton>
#include <QTreeView>
#include <QUrl>
#include <QVariantAnimation>
#include <QVBoxLayout>

namespace ww::gui {
namespace {

/// Title bar of a dock: the panel name plus two plain glyph buttons.
///
/// Qt draws its own dock title buttons from the platform style, which on some desktops
/// is a small framed glyph with an inner margin, and a stylesheet cannot replace the
/// shape — only decorate it. Rendering the bar ourselves keeps the close control a
/// single ✕ in a 22 px hit area, tinted with the theme like every other icon.
class DockTitleBar : public QWidget {
public:
    /// Rendered glyph size; the shapes fill about two thirds of it, so the visible
    /// cross is ~13 px inside a 24 px target.
    static constexpr int kGlyphSize = 19;

    DockTitleBar(const QString &title, QWidget *parent) : QWidget(parent)
    {
        setObjectName(QStringLiteral("DockTitleBar"));
        auto *layout = new QHBoxLayout(this);
        layout->setContentsMargins(9, 3, 4, 3);
        layout->setSpacing(2);

        m_title = new QLabel(title, this);
        m_title->setObjectName(QStringLiteral("DockTitleLabel"));
        QFont font = m_title->font();
        font.setBold(true);
        m_title->setFont(font);
        layout->addWidget(m_title, 1);

        m_float = makeButton(QStringLiteral("DockFloatButton"),
                             QStringLiteral("Detach this panel into its own window"));
        m_close = makeButton(QStringLiteral("DockCloseButton"), QStringLiteral("Close this panel"));
        layout->addWidget(m_float);
        layout->addWidget(m_close);
    }

    [[nodiscard]] QToolButton *closeButton() const { return m_close; }
    [[nodiscard]] QToolButton *floatButton() const { return m_float; }

    void setIcons(const IconProvider &icons, const QColor &colour)
    {
        // Dedicated glyphs: the generic action icons are drawn inside a large canvas
        // inset, which turns a 15 px close icon into an 8 px cross — too small to hit
        // or even to see on a title bar.
        m_float->setIcon(icons.icon(QStringLiteral("dock-detach"), colour, kGlyphSize));
        m_close->setIcon(icons.icon(QStringLiteral("dock-close"), colour, kGlyphSize));
    }

    void setTitle(const QString &title) { m_title->setText(title); }

protected:
    // The bar must not swallow mouse events: dragging an undocked or docked panel by
    // its title is handled by QDockWidget, and it only sees the events if they bubble
    // up from here.
    void mousePressEvent(QMouseEvent *event) override { event->ignore(); }
    void mouseMoveEvent(QMouseEvent *event) override { event->ignore(); }
    void mouseReleaseEvent(QMouseEvent *event) override { event->ignore(); }

private:
    QToolButton *makeButton(const QString &objectName, const QString &toolTip)
    {
        auto *button = new QToolButton(this);
        button->setObjectName(objectName);
        button->setAutoRaise(true);
        button->setToolTip(toolTip);
        button->setIconSize(QSize(kGlyphSize, kGlyphSize));
        button->setFixedSize(24, 24);
        button->setFocusPolicy(Qt::NoFocus);
        return button;
    }

    QLabel *m_title{nullptr};
    QToolButton *m_float{nullptr};
    QToolButton *m_close{nullptr};
};

/// One navigation row. Header rows are non-selectable group titles.
struct NavigationEntry {
    bool header{false};
    const char *label{""};
    PageId page{PageId::AccessPolicies};
    const char *icon{nullptr};
};

/// Visual order matters: policy work comes first, because that is what the
/// application is for. Headers keep sixteen destinations scannable.
const NavigationEntry kNavigation[] = {
    {false, "Dashboard", PageId::Dashboard, "nav-dashboard"},

    {true, "POLICY", PageId::AccessPolicies, nullptr},
    {false, "Access policies", PageId::AccessPolicies, "nav-access-policy"},
    {false, "NAT policies", PageId::NatPolicies, "nav-nat-policy"},
    {false, "Revisions", PageId::Revisions, "nav-revisions"},
    {false, "Deployments", PageId::Deployments, "nav-deployments"},

    {true, "OBJECTS", PageId::Objects, nullptr},
    {false, "Network objects", PageId::Objects, "nav-objects"},

    {true, "INFRASTRUCTURE", PageId::Nodes, nullptr},
    {false, "Firewall nodes", PageId::Nodes, "nav-nodes"},
    {false, "Topology", PageId::Topology, "nav-topology"},
    {false, "Interfaces", PageId::Interfaces, "nav-interfaces"},
    {false, "Routing", PageId::Routing, "nav-routing"},
    {false, "Docker", PageId::Docker, "nav-docker"},
    {false, "VPN", PageId::Vpn, "nav-vpn"},
    {false, "Reverse proxies", PageId::Proxies, "nav-proxy"},

    {true, "OPERATIONS", PageId::Monitoring, nullptr},
    {false, "Monitoring", PageId::Monitoring, "nav-monitoring"},
    {false, "Logs", PageId::Logs, "nav-logs"},

    {true, "SYSTEM", PageId::Settings, nullptr},
    {false, "Settings", PageId::Settings, "nav-settings"},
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
    applyTableDisplay();
    refreshNodeSelector();
    refreshAllPages();
    onUndoStackChanged();
    showPage(static_cast<PageId>(guiSettings().value(QStringLiteral("ui/page"),
                                                   static_cast<int>(PageId::Dashboard)).toInt()));
}

MainWindow::~MainWindow()
{
    // The pages, views and item models repaint through m_theme and m_icons, which
    // are *members*: they are destroyed when this destructor body returns, before
    // QObject deletes the child widgets. Tear the widget tree down here, while the
    // providers are still alive, so nothing can paint through a dead provider.
    for (QDockWidget *dock : m_docks) {
        if (dock == nullptr)
            continue;
        dock->setWidget(nullptr);
        removeDockWidget(dock);
        delete dock;
    }
    m_docks.clear();
    m_objectDock = nullptr;
    m_validationDock = nullptr;
    m_inspectorDock = nullptr;
    m_logDock = nullptr;

    if (QWidget *central = takeCentralWidget())
        delete central;

    // Everything below was a child of the widgets deleted above.
    m_navigation = nullptr;
    m_pages = nullptr;
    m_policyEditor = nullptr;
    m_objectLibrary = nullptr;
    m_objectLibraryDock = nullptr;
    m_dashboard = nullptr;
    m_nodesPage = nullptr;
    m_topology = nullptr;
    m_logs = nullptr;
    m_revisions = nullptr;
    m_deployments = nullptr;
    m_settings = nullptr;
    m_validationList = nullptr;
    m_validationSummary = nullptr;
    m_inspectorLabel = nullptr;
    m_discoveryPages.clear();
}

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

    auto *sidebar = new QFrame;
    sidebar->setObjectName(QStringLiteral("Sidebar"));
    sidebar->setFixedWidth(224);
    auto *sidebarLayout = new QVBoxLayout(sidebar);
    sidebarLayout->setContentsMargins(0, 0, 1, 0);
    sidebarLayout->setSpacing(0);

    auto *brand = new QWidget;
    brand->setObjectName(QStringLiteral("BrandHeader"));
    auto *brandLayout = new QHBoxLayout(brand);
    brandLayout->setContentsMargins(12, 11, 10, 11);
    brandLayout->setSpacing(10);
    auto *logo = new QLabel;
    logo->setObjectName(QStringLiteral("BrandLogo"));
    logo->setFixedSize(34, 34);
    logo->setPixmap(m_icons.brandPixmap(34, devicePixelRatioF()));
    logo->setScaledContents(true);
    m_brandLogo = logo;
    brandLayout->addWidget(logo, 0, Qt::AlignVCenter);
    auto *brandText = new QWidget;
    auto *brandTextLayout = new QVBoxLayout(brandText);
    brandTextLayout->setContentsMargins(0, 0, 0, 0);
    brandTextLayout->setSpacing(0);
    auto *brandName = new QLabel(QStringLiteral("Wulfwall"));
    brandName->setObjectName(QStringLiteral("BrandName"));
    auto *brandTagline = new QLabel(QStringLiteral("Unified Network Security"));
    brandTagline->setObjectName(QStringLiteral("BrandTagline"));
    brandTextLayout->addWidget(brandName);
    brandTextLayout->addWidget(brandTagline);
    brandLayout->addWidget(brandText, 1);
    sidebarLayout->addWidget(brand);

    m_navigation = new QListWidget;
    m_navigation->setObjectName(QStringLiteral("NavigationList"));
    m_navigation->setIconSize(QSize(18, 18));
    m_navigation->setFrameShape(QFrame::NoFrame);
    m_navigation->setUniformItemSizes(false);
    for (const NavigationEntry &entry : kNavigation) {
        auto *item = new QListWidgetItem(m_navigation);
        item->setText(QString::fromUtf8(entry.label));
        if (entry.header) {
            // A header is a label, not a destination.
            item->setFlags(Qt::NoItemFlags);
            item->setData(Qt::UserRole, QVariant::fromValue(-1));
        } else {
            item->setData(Qt::UserRole, QVariant::fromValue(static_cast<int>(entry.page)));
        }
    }
    sidebarLayout->addWidget(m_navigation, 1);
    centralLayout->addWidget(sidebar);

    auto *workspacePane = new QWidget;
    auto *workspaceLayout = new QVBoxLayout(workspacePane);
    workspaceLayout->setContentsMargins(0, 0, 0, 0);
    workspaceLayout->setSpacing(0);
    m_pages = new QStackedWidget;
    workspaceLayout->addWidget(m_pages, 1);
    centralLayout->addWidget(workspacePane, 1);
    setCentralWidget(central);

    connect(m_navigation, &QListWidget::currentRowChanged, this, [this](int row) {
        if (row < 0 || row >= kNavigationCount || kNavigation[row].header)
            return;
        refreshNavigation();
        showPage(kNavigation[row].page);
    });

    // Order matters: pages must exist before the docks that inspect them, and the
    // docks must exist before the View menu can expose their toggle actions.
    buildPages();
    buildDocks();
    buildMenus();
    buildNodeBar(*workspaceLayout);
    buildStatusBar();
    refreshNavigation();
    refreshIcons();
    // Window/task-bar icon: the mark is brand-coloured, so it is rendered untinted
    // for both the window and the window manager.
    setWindowIcon(m_icons.brandIcon(64));
}

void MainWindow::buildPages()
{
    // Page order must match kNavigation.
    m_dashboard = new DashboardPage(m_workspace, m_theme, m_icons);
    m_pageIndices.insert(static_cast<int>(PageId::Dashboard), m_pages->addWidget(m_dashboard));

    m_nodesPage = new NodesPage(m_workspace, m_theme, m_icons);
    connect(m_nodesPage, &NodesPage::discoverRequested, this, &MainWindow::runDiscovery);
    m_pageIndices.insert(static_cast<int>(PageId::Nodes), m_pages->addWidget(m_nodesPage));

    m_policyEditor = new PolicyEditorPage(m_workspace, m_theme, m_icons, m_undo);
    connect(m_policyEditor, &PolicyEditorPage::statusMessage, this,
            [this](const QString &text) { statusBar()->showMessage(text, 2500); });
    connect(m_policyEditor, &PolicyEditorPage::policyActivated, this,
            [this](const core::Uuid &policyId) {
                if (const auto status = m_workspace.selectPolicy(policyId); !status) {
                    handleFailure(status.error());
                    return;
                }
                m_accessByNode.insert(m_nodeId, policyId);
                m_undo.clear();
                refreshAllPages();
            });
    connect(m_policyEditor, &PolicyEditorPage::newPolicyRequested, this,
            [this] { createPolicy(domain::PolicyKind::Access); });
    connect(m_policyEditor, &PolicyEditorPage::assignPolicyRequested, this,
            [this] { assignPolicy(m_workspace.policyId()); });
    connect(m_policyEditor, &PolicyEditorPage::validateRequested, this, [this] {
        m_workspace.revalidate();
        showValidationDock();
        refreshAllPages();
    });
    connect(m_policyEditor, &PolicyEditorPage::deployRequested, this, &MainWindow::deploySelectedPolicy);
    connect(m_policyEditor, &PolicyEditorPage::deletePolicyRequested,
            this, &MainWindow::deleteAccessPolicy);
    m_pageIndices.insert(static_cast<int>(PageId::AccessPolicies), m_pages->addWidget(m_policyEditor));

    m_natPage = new NatPage(m_workspace, m_theme, m_icons, m_undo);
    connect(m_natPage, &NatPage::newPolicyRequested, this,
            [this] { createPolicy(domain::PolicyKind::Nat); });
    connect(m_natPage, &NatPage::assignPolicyRequested, this, &MainWindow::assignPolicy);
    connect(m_natPage, &NatPage::statusMessage, this,
            [this](const QString &text) { statusBar()->showMessage(text, 4000); });
    m_pageIndices.insert(static_cast<int>(PageId::NatPolicies), m_pages->addWidget(m_natPage));

    m_objectLibrary = new ObjectLibraryPage(m_workspace, m_theme, m_icons, m_undo);
    connect(m_objectLibrary, &ObjectLibraryPage::showRulesUsing, this,
            &MainWindow::showRulesUsingObject);
    m_pageIndices.insert(static_cast<int>(PageId::Objects), m_pages->addWidget(m_objectLibrary));

    m_topology = new TopologyPage(m_workspace, m_theme, m_icons);
    m_pageIndices.insert(static_cast<int>(PageId::Topology), m_pages->addWidget(m_topology));

    for (const PageId section : {PageId::Interfaces, PageId::Routing, PageId::Docker, PageId::Vpn,
                                 PageId::Proxies, PageId::Monitoring}) {
        auto *page = new DiscoveryPage(m_workspace, m_theme, m_icons, section);
        connect(page, &DiscoveryPage::discoverRequested, this, &MainWindow::runDiscovery);
        m_discoveryPages.append(page);
        m_pageIndices.insert(static_cast<int>(section), m_pages->addWidget(page));
    }

    m_logs = new LogsPage(m_workspace, m_theme, m_icons);
    m_pageIndices.insert(static_cast<int>(PageId::Logs), m_pages->addWidget(m_logs));

    m_revisions = new RevisionsPage(m_workspace, m_theme, m_icons);
    connect(m_revisions, &RevisionsPage::statusMessage, this,
            [this](const QString &text) { statusBar()->showMessage(text, 5000); });
    m_pageIndices.insert(static_cast<int>(PageId::Revisions), m_pages->addWidget(m_revisions));

    m_deployments = new DeploymentsPage(m_workspace, m_theme, m_icons);
    m_pageIndices.insert(static_cast<int>(PageId::Deployments), m_pages->addWidget(m_deployments));

    m_settings = new SettingsPage(m_workspace, m_theme, m_icons);
    m_pageIndices.insert(static_cast<int>(PageId::Settings), m_pages->addWidget(m_settings));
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
    connect(m_objectLibraryDock, &ObjectLibraryPage::showRulesUsing, this,
            &MainWindow::showRulesUsingObject);
    m_objectDock->setWidget(m_objectLibraryDock);
    m_objectDock->setMinimumWidth(290);
    // The library lives on the right: a left dock would push the navigation strip
    // away from the window edge, where operators expect it.
    addDockWidget(Qt::RightDockWidgetArea, m_objectDock);
    // The library is also a full page; the dock shows the same widget so drag and
    // drop always works from wherever the operator is.

    m_validationDock = new QDockWidget(QStringLiteral("Validation"), this);
    m_validationDock->setObjectName(QStringLiteral("ValidationDock"));
    auto *validationWidget = new QWidget;
    auto *validationLayout = new QVBoxLayout(validationWidget);
    validationLayout->setContentsMargins(0, 0, 0, 0);
    validationLayout->setSpacing(0);
    m_validationSummary = new QLabel;
    m_validationSummary->setWordWrap(true);
    m_validationSummary->setProperty("role", "dim");
    m_validationSummary->setContentsMargins(8, 8, 8, 8);
    validationLayout->addWidget(m_validationSummary);
    m_validationList = new QListWidget;
    m_validationList->setObjectName(QStringLiteral("ValidationFindingsList"));
    m_validationList->setFrameShape(QFrame::NoFrame);
    validationLayout->addWidget(m_validationList, 1);
    m_validationDock->setWidget(validationWidget);
    m_validationDock->setMinimumHeight(160);
    splitDockWidget(m_objectDock, m_validationDock, Qt::Vertical);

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
    m_validationDock->hide();
    m_inspectorDock->hide();
    m_logDock->hide();

    // Every panel gets our own title bar, so the close control is a plain ✕ instead
    // of whatever glyph the platform style draws inside a themed frame.
    m_docks = {m_objectDock, m_validationDock, m_inspectorDock, m_logDock};
    for (QDockWidget *dock : m_docks) {
        dock->setFeatures(dock->features() | QDockWidget::DockWidgetClosable
                          | QDockWidget::DockWidgetMovable);
        auto *titleBar = new DockTitleBar(dock->windowTitle(), dock);
        titleBar->setIcons(m_icons, tokens.text);
        connect(titleBar->closeButton(), &QToolButton::clicked, dock, [dock] { dock->close(); });
        connect(titleBar->floatButton(), &QToolButton::clicked, dock, [dock] {
            dock->setFloating(!dock->isFloating());
        });
        dock->setTitleBarWidget(titleBar);
    }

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
        showPage(PageId::Objects);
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
        const auto document = application::exportConfiguration(m_workspace);
        if (!document) {
            handleFailure(document.error());
            return;
        }
        if (const auto status =
                core::Paths::writePrivateFile(path, *document, QStringLiteral("export"));
            !status) {
            handleFailure(status.error());
            return;
        }
        statusBar()->showMessage(QStringLiteral("Exported to %1").arg(path), 4000);
    });
    auto *importAction = fileMenu->addAction(tr("Import configuration…"));
    connect(importAction, &QAction::triggered, this, [this] {
        const auto path = QFileDialog::getOpenFileName(this, tr("Import configuration"), {}, tr("JSON (*.json)"));
        if (path.isEmpty())
            return;
        QFile file(path);
        if (const auto status = core::Paths::verifyPrivateFile(path, tr("configuration import")); !status) {
            handleFailure(status.error());
            return;
        }
        if (!file.open(QIODevice::ReadOnly)) {
            handleFailure(core::Error(core::ErrorCode::IoFailure, file.errorString(), path));
            return;
        }
        const auto document = file.readAll();
        application::ConfigurationImport importer(m_workspace);
        const auto preview = importer.run(document, true);
        if (!preview) {
            handleFailure(preview.error());
            return;
        }
        const auto review = tr("%1\n\nImport into the local workspace?")
            .arg(preview->summaryLine() + QLatin1Char('\n') + preview->ignored.join(QLatin1Char('\n')));
        if (QMessageBox::question(this, tr("Review configuration import"), review,
                                  QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
            return;
        const auto imported = importer.run(document, false);
        if (!imported) {
            handleFailure(imported.error());
            return;
        }
        m_workspace.recordAudit(QStringLiteral("configuration"), QStringLiteral("configuration.import"),
                                path, QStringLiteral("ok"), imported->summaryLine());
        statusBar()->showMessage(imported->summaryLine(), 8000);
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
        showPage(PageId::AccessPolicies);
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
    m_validateAction = validate;
    validate->setShortcut(QKeySequence(QStringLiteral("F5")));
    connect(validate, &QAction::triggered, this, [this] {
        const auto report = validation::PolicyValidator::validate(
            m_workspace.policy(), m_workspace.objectIndex(), m_workspace.validatorOptions());
        QMessageBox::information(this, QStringLiteral("Validation"),
                                 report.isEmpty() ? QStringLiteral("No findings.")
                                                  : report.summaryLine());
    });
    QAction *preview = policyMenu->addAction(QStringLiteral("Preview generated configuration"));
    m_previewAction = preview;
    connect(preview, &QAction::triggered, m_policyEditor, &PolicyEditorPage::exportPreview);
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
                runDiscovery(node.id);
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
    auto *documentation = helpMenu->addAction(tr("Online documentation"));
    documentation->setShortcut(QKeySequence::HelpContents);
    connect(documentation, &QAction::triggered, this, [this] {
        if (!QDesktopServices::openUrl(QUrl(QStringLiteral("https://wulfwall.marinic.eu/docs/"))))
            statusBar()->showMessage(tr("Could not open the documentation in your browser."), 5000);
    });
    helpMenu->addSeparator();
    QAction *about = helpMenu->addAction(QStringLiteral("About Wulfwall"));
    connect(about, &QAction::triggered, this, &MainWindow::aboutDialog);
}

void MainWindow::buildNodeBar(QVBoxLayout &layout)
{
    m_nodeBar = new QToolBar(QStringLiteral("Firewall node"));
    layout.insertWidget(0, m_nodeBar);
    m_nodeBar->setObjectName(QStringLiteral("NodeToolBar"));
    m_nodeBar->setMovable(false);
    m_nodeBar->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    auto *caption = new QLabel(tr("Node"));
    caption->setProperty("role", "dim");
    caption->setContentsMargins(6, 0, 2, 0);
    m_nodeBar->addWidget(caption);
    m_nodeSelector = new QComboBox;
    m_nodeSelector->setObjectName(QStringLiteral("FirewallNodeSelector"));
    m_nodeSelector->setMinimumContentsLength(15);
    m_nodeSelector->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_nodeSelector->setAccessibleName(QStringLiteral("Firewall node"));
    m_nodeBar->addWidget(m_nodeSelector);
    connect(m_nodeSelector, &QComboBox::activated, this, [this](int index) {
        selectNode(core::uuidFromStringOrNil(m_nodeSelector->itemData(index).toString()));
    });
    m_policyContext = m_nodeBar->addWidget(m_policyEditor->policyControls());
    auto *spacer = new QWidget;
    spacer->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    m_nodeBar->addWidget(spacer);
    QAction *refresh = m_nodeBar->addAction(tr("Reload"));
    refresh->setObjectName(QStringLiteral("WorkspaceReloadAction"));
    refresh->setToolTip(tr("Reload the workspace from disk"));
    const auto refreshIcon = QStringLiteral("action-refresh");
    bindIcon(refresh, refreshIcon);
    auto *spin = new QVariantAnimation(refresh);
    spin->setDuration(480);
    spin->setStartValue(0.0);
    spin->setEndValue(360.0);
    spin->setEasingCurve(QEasingCurve::InOutCubic);
    connect(spin, &QVariantAnimation::valueChanged, this, [this, refresh, refreshIcon](const QVariant &angle) {
        const auto source = m_icons.pixmap(refreshIcon, m_theme.tokens().text, 16, devicePixelRatioF());
        QPixmap frame(source.size());
        frame.setDevicePixelRatio(source.devicePixelRatio());
        frame.fill(Qt::transparent);
        const QPointF centre(frame.deviceIndependentSize().width() / 2,
                             frame.deviceIndependentSize().height() / 2);
        {
            QPainter paint(&frame);
            paint.setRenderHint(QPainter::SmoothPixmapTransform);
            paint.translate(centre);
            paint.rotate(angle.toDouble());
            paint.drawPixmap(-centre, source);
        }
        refresh->setIcon(QIcon(frame));
    });
    connect(spin, &QVariantAnimation::finished, this, [this, refresh, refreshIcon] {
        refresh->setIcon(m_icons.icon(refreshIcon, m_theme.tokens().text, 16));
    });
    connect(refresh, &QAction::triggered, this, [this, spin] {
        if (const auto status = m_workspace.reloadAll(); !status) {
            handleFailure(status.error());
            return;
        }
        spin->stop();
        spin->start();
        statusBar()->showMessage(tr("Workspace reloaded"), 2000);
    });
}

void MainWindow::refreshNodeSelector()
{
    const QSignalBlocker blocker(m_nodeSelector);
    m_nodeSelector->clear();
    int localIndex = -1;
    for (const domain::Node &node : m_workspace.nodeList()) {
        if (node.isLocal)
            localIndex = m_nodeSelector->count();
        m_nodeSelector->addItem(m_icons.icon(node.isLocal ? QStringLiteral("action-terminal")
                                                          : QStringLiteral("nav-nodes"),
                                            m_theme.tokens().text, 16),
                                node.displayName, core::uuidToString(node.id));
        m_nodeSelector->setItemData(m_nodeSelector->count() - 1, node.connectionSummary(),
                                    Qt::ToolTipRole);
    }
    m_nodeSelector->addItem(tr("Unassigned"), QString());

    QString desired = core::uuidToString(m_nodeId);
    if (!m_nodeSelectionReady) {
        QSettings settings = guiSettings();
        if (settings.contains(QStringLiteral("ui/node")))
            desired = settings.value(QStringLiteral("ui/node")).toString();
        else if (!m_workspace.policy().nodeId.isNull())
            desired = core::uuidToString(m_workspace.policy().nodeId);
        else if (localIndex >= 0)
            desired = m_nodeSelector->itemData(localIndex).toString();
    }
    int index = m_nodeSelector->findData(desired);
    if (m_nodeId.isNull() && m_nodeSelectionReady)
        index = m_nodeSelector->count() - 1;
    if (index < 0)
        index = localIndex >= 0 ? localIndex : 0;
    m_nodeSelector->setCurrentIndex(index);
    const auto nodeId = core::uuidFromStringOrNil(m_nodeSelector->currentData().toString());
    if (!m_nodeSelectionReady || m_nodeId != nodeId)
        selectNode(nodeId);
}

void MainWindow::selectNode(const core::Uuid &nodeId)
{
    m_nodeId = nodeId;
    m_nodeSelectionReady = true;
    const QSignalBlocker blocker(m_nodeSelector);
    m_nodeSelector->setCurrentIndex(nodeId.isNull() ? m_nodeSelector->count() - 1
                                                  : m_nodeSelector->findData(core::uuidToString(nodeId)));
    m_undo.clear();
    m_policyEditor->setNode(nodeId);
    m_natPage->setNode(nodeId);
    m_revisions->setNode(nodeId);
    m_deployments->setNode(nodeId);
    m_logs->setNode(nodeId);
    m_objectLibrary->setNode(nodeId);
    m_objectLibraryDock->setNode(nodeId);
    for (DiscoveryPage *page : m_discoveryPages)
        page->setNode(nodeId);
    selectAccessPolicyForNode();
    updateWindowTitle();
}

void MainWindow::selectAccessPolicyForNode()
{
    const auto &active = m_workspace.policy();
    if (!active.id.isNull() && active.kind == domain::PolicyKind::Access && active.nodeId == m_nodeId) {
        for (const auto &summary : m_workspace.policySummaries())
            if (summary.id == active.id)
                return;
    }

    core::Uuid id;
    const core::Uuid preferred = m_accessByNode.value(m_nodeId);
    for (const db::PolicySummary &summary : m_workspace.policySummaries()) {
        if (summary.kind != domain::PolicyKind::Access || summary.nodeId != m_nodeId)
            continue;
        if (id.isNull() || summary.id == preferred)
            id = summary.id;
    }
    if (id != m_workspace.policyId()) {
        if (const auto status = m_workspace.selectPolicy(id); !status)
            handleFailure(status.error());
        else
            m_undo.clear();
    }
}

void MainWindow::createPolicy(domain::PolicyKind kind)
{
    bool ok = false;
    const QString name = QInputDialog::getText(
        this, QStringLiteral("New policy"), QStringLiteral("Policy name"),
        QLineEdit::Normal, QString(), &ok).trimmed();
    if (!ok || name.isEmpty())
        return;

    domain::Policy policy;
    policy.id = core::newUuid();
    policy.name = name;
    policy.kind = kind;
    policy.nodeId = m_nodeId;
    policy.createdBy = m_workspace.actor();
    policy.modifiedBy = policy.createdBy;
    domain::PolicySection section;
    section.id = core::newUuid();
    section.name = QStringLiteral("Rules");
    section.order = 1;

    const auto status = m_workspace.mutate(
        QStringLiteral("policy.create"), name, [this, &policy, &section]() -> core::Status {
            if (const auto inserted = m_workspace.policies().insertPolicy(policy); !inserted)
                return inserted;
            return m_workspace.policies().insertSection(policy.id, section);
        }, application::WorkspaceChange::PolicyList);
    if (!status) {
        handleFailure(status.error());
        return;
    }
    if (kind == domain::PolicyKind::Nat) {
        m_natPage->selectPolicy(policy.id);
    } else {
        m_accessByNode.insert(m_nodeId, policy.id);
        if (const auto selected = m_workspace.selectPolicy(policy.id); !selected)
            handleFailure(selected.error());
        m_undo.clear();
    }
}

void MainWindow::deleteAccessPolicy()
{
    const auto policy = m_workspace.policy();
    if (policy.id.isNull() || policy.kind != domain::PolicyKind::Access)
        return;

    QDialog dialog(this);
    dialog.setWindowTitle(tr("Delete access policy"));
    auto *layout = new QVBoxLayout(&dialog);
    auto *notice = new QLabel(tr("Delete “%1” and its local rules and revisions? Wulfwall saves "
                                 "a database backup first. Running firewall rules stay in place.")
                                  .arg(policy.name));
    notice->setTextFormat(Qt::PlainText);
    notice->setWordWrap(true);
    layout->addWidget(notice);
    auto *prompt = new QLabel(tr("Type the policy name to confirm."));
    layout->addWidget(prompt);
    auto *confirmation = new QLineEdit;
    confirmation->setObjectName(QStringLiteral("PolicyDeleteConfirmation"));
    prompt->setBuddy(confirmation);
    layout->addWidget(confirmation);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel);
    auto *remove = buttons->addButton(tr("Delete policy"), QDialogButtonBox::DestructiveRole);
    remove->setObjectName(QStringLiteral("ConfirmAccessPolicyDelete"));
    remove->setAutoDefault(false);
    remove->setEnabled(false);
    layout->addWidget(buttons);
    connect(confirmation, &QLineEdit::textChanged, &dialog, [remove, policy](const QString &text) {
        remove->setEnabled(text == policy.name);
    });
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(remove, &QPushButton::clicked, &dialog, &QDialog::accept);
    if (dialog.exec() != QDialog::Accepted)
        return;

    const auto path = core::Paths::artifactsDir() + QStringLiteral("/before-policy-delete-")
        + core::uuidToString(core::newUuid()) + QStringLiteral(".wwdb");
    if (const auto backup = m_workspace.database().backupTo(path); !backup) {
        handleFailure(backup.error());
        return;
    }
    const auto status = m_workspace.mutate(QStringLiteral("policy.delete"), policy.name,
        [this, &policy] { return m_workspace.policies().deletePolicy(policy.id); },
        application::WorkspaceChange::PolicyList);
    if (!status) {
        handleFailure(status.error());
        return;
    }
    m_undo.clear();
    statusBar()->showMessage(tr("Policy deleted. Backup saved to %1").arg(path), 9000);
}

void MainWindow::assignPolicy(const core::Uuid &policyId)
{
    if (policyId.isNull())
        return;
    auto loaded = m_workspace.policies().load(policyId);
    if (!loaded) {
        handleFailure(loaded.error());
        return;
    }
    domain::Policy policy = std::move(*loaded);
    QDialog dialog(this);
    dialog.setWindowTitle(QStringLiteral("Assign firewall node"));
    auto *layout = new QVBoxLayout(&dialog);
    auto *nodes = new QComboBox;
    nodes->addItem(QStringLiteral("Unassigned"), QString());
    for (const domain::Node &node : m_workspace.nodeList())
        nodes->addItem(node.displayName, core::uuidToString(node.id));
    if (!policy.nodeId.isNull())
        nodes->setCurrentIndex(nodes->findData(core::uuidToString(policy.nodeId)));
    layout->addWidget(nodes);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted)
        return;
    const auto previous = policy.nodeId;
    policy.nodeId = core::uuidFromStringOrNil(nodes->currentData().toString());
    if (policy.nodeId == previous)
        return;
    policy.modifiedBy = m_workspace.actor();
    const auto status = m_workspace.mutate(
        QStringLiteral("policy.assign"), policy.name,
        [this, &policy] { return m_workspace.policies().updatePolicyMeta(policy); },
        application::WorkspaceChange::PolicyList);
    if (!status) {
        handleFailure(status.error());
        return;
    }
    if (policy.kind == domain::PolicyKind::Nat) {
        selectNode(policy.nodeId);
        m_natPage->selectPolicy(policy.id);
        return;
    }
    m_accessByNode.insert(policy.nodeId, policy.id);
    selectNode(policy.nodeId);
    if (m_workspace.policyId() != policy.id) {
        if (const auto selected = m_workspace.selectPolicy(policy.id); !selected)
            handleFailure(selected.error());
    }
}

void MainWindow::buildStatusBar()
{
    m_statusMessage = new QLabel;
    m_statusDatabase = new QLabel(QStringLiteral("Database: %1").arg(m_workspace.databasePath()));
    m_statusDatabase->setProperty("role", "dim");
    m_statusValidation = new QLabel;
    statusBar()->addWidget(m_statusMessage, 1);
    m_discoveryIndicator = new ActivityIndicator;
    m_discoveryIndicator->hide();
    auto *updateButton = new QPushButton;
    updateButton->hide();
    connect(m_settings->updatesPanel(), &UpdatesPanel::desktopUpdateAvailable, updateButton,
            [updateButton](const QString &version) {
        updateButton->setText(tr("Update %1 available").arg(version));
        updateButton->setVisible(!version.isEmpty());
    });
    connect(updateButton, &QPushButton::clicked, this, [this] {
        showPage(PageId::Settings);
        m_settings->showUpdates();
    });
    connect(m_settings->updatesPanel(), &UpdatesPanel::desktopRestartRequested, this, [] {
        QCoreApplication::exit(restartAfterUpdate);
    });
    statusBar()->addPermanentWidget(updateButton);
    statusBar()->addPermanentWidget(m_discoveryIndicator);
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
    else
        resizeDocks({m_objectDock}, {305}, Qt::Horizontal);
    if (!settings.value(QStringLiteral("ui/rightObjectDockDefault"), false).toBool()
        && !m_objectDock->isFloating() && dockWidgetArea(m_objectDock) == Qt::LeftDockWidgetArea) {
        const bool hidden = m_objectDock->isHidden();
        addDockWidget(Qt::RightDockWidgetArea, m_objectDock);
        m_objectDock->setHidden(hidden);
    }
    for (auto *table : m_pages->findChildren<QTableView *>()) {
        const auto key = table->property("layoutKey").toString().isEmpty()
            ? table->objectName() : table->property("layoutKey").toString();
        if (key.isEmpty())
            continue;
        auto *header = table->horizontalHeader();
        const auto saved = settings.value(QStringLiteral("tables/") + key).toByteArray();
        if (!saved.isEmpty() && header->restoreState(saved))
            table->setProperty("savedHeader", true);
        header->setContextMenuPolicy(Qt::CustomContextMenu);
        connect(header, &QHeaderView::customContextMenuRequested, table, [table, header](const QPoint &at) {
            QMenu menu(table);
            for (int column = 0; column < header->count(); ++column) {
                auto *action = menu.addAction(table->model()->headerData(column, Qt::Horizontal).toString());
                action->setCheckable(true);
                action->setChecked(!header->isSectionHidden(column));
                action->setEnabled(header->isSectionHidden(column) || header->hiddenSectionCount() < header->count() - 1);
                QObject::connect(action, &QAction::toggled, header, [header, column](bool shown) {
                    header->setSectionHidden(column, !shown);
                });
            }
            menu.exec(header->mapToGlobal(at));
        });
    }
    for (const auto &name : {QStringLiteral("AccessRuleFilter"), QStringLiteral("ObjectLibrarySearch")}) {
        if (auto *field = m_pages->findChild<QLineEdit *>(name))
            field->setText(settings.value(QStringLiteral("filters/") + name).toString());
    }
    for (const auto &name : {QStringLiteral("DeploymentModeFilter"), QStringLiteral("ObjectScopeFilter")}) {
        if (auto *field = m_pages->findChild<QComboBox *>(name))
            field->setCurrentIndex(qBound(0, settings.value(QStringLiteral("filters/") + name).toInt(),
                                         field->count() - 1));
    }
    const auto *dock = m_objectLibraryDock;
    if (auto *search = dock->findChild<QLineEdit *>(QStringLiteral("ObjectLibrarySearch")))
        search->setText(settings.value(QStringLiteral("filters/dock/ObjectLibrarySearch")).toString());
    if (auto *scope = dock->findChild<QComboBox *>(QStringLiteral("ObjectScopeFilter")))
        scope->setCurrentIndex(qBound(0, settings.value(QStringLiteral("filters/dock/ObjectScopeFilter")).toInt(),
                                      scope->count() - 1));
}

void MainWindow::saveLayout() const
{
    QSettings settings = guiSettings();
    for (auto *table : m_pages->findChildren<QTableView *>()) {
        const auto key = table->property("layoutKey").toString().isEmpty()
            ? table->objectName() : table->property("layoutKey").toString();
        if (!key.isEmpty())
            settings.setValue(QStringLiteral("tables/") + key, table->horizontalHeader()->saveState());
    }
    for (const auto &name : {QStringLiteral("AccessRuleFilter"), QStringLiteral("ObjectLibrarySearch")}) {
        if (auto *field = m_pages->findChild<QLineEdit *>(name))
            settings.setValue(QStringLiteral("filters/") + name, field->text());
    }
    for (const auto &name : {QStringLiteral("DeploymentModeFilter"), QStringLiteral("ObjectScopeFilter")}) {
        if (auto *field = m_pages->findChild<QComboBox *>(name))
            settings.setValue(QStringLiteral("filters/") + name, field->currentIndex());
    }
    const auto *dock = m_objectLibraryDock;
    if (auto *search = dock->findChild<QLineEdit *>(QStringLiteral("ObjectLibrarySearch")))
        settings.setValue(QStringLiteral("filters/dock/ObjectLibrarySearch"), search->text());
    if (auto *scope = dock->findChild<QComboBox *>(QStringLiteral("ObjectScopeFilter")))
        settings.setValue(QStringLiteral("filters/dock/ObjectScopeFilter"), scope->currentIndex());
    settings.setValue(QStringLiteral("ui/geometry"), saveGeometry());
    settings.setValue(QStringLiteral("ui/windowState"), saveState());
    settings.setValue(QStringLiteral("ui/rightObjectDockDefault"), true);
    settings.setValue(QStringLiteral("ui/page"), static_cast<int>(m_currentPage));
    settings.setValue(QStringLiteral("ui/node"), m_nodeId.isNull() ? QString() : core::uuidToString(m_nodeId));
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    if (m_settings->updatesPanel()->isInstallingDesktop()) {
        statusBar()->showMessage(tr("Wait for the desktop update to finish."), 5000);
        event->ignore();
        return;
    }
    saveLayout();
    m_theme.saveToSettings();
    QMainWindow::closeEvent(event);
}

void MainWindow::checkForDesktopUpdateAtStartup()
{
    m_settings->updatesPanel()->checkAtStartup();
}

void MainWindow::showRulesUsingObject(const core::Uuid &objectId)
{
    const auto *object = m_workspace.findObject(objectId);
    if (object && object->isNodeSpecific() && object->nodeId != m_nodeId)
        selectNode(object->nodeId);
    showPage(PageId::AccessPolicies);
    m_policyEditor->filterByObject(objectId);
}

void MainWindow::showPage(PageId page)
{
    if (!m_pageIndices.contains(static_cast<int>(page)))
        page = PageId::Dashboard;
    m_currentPage = page;
    const bool access = page == PageId::AccessPolicies;
    if (access)
        selectAccessPolicyForNode();
    const bool contextual = access || page == PageId::NatPolicies || page == PageId::Objects
        || page == PageId::Revisions || page == PageId::Deployments
        || page == PageId::Interfaces || page == PageId::Routing || page == PageId::Docker
        || page == PageId::Vpn || page == PageId::Proxies || page == PageId::Monitoring
        || page == PageId::Logs;
    m_nodeBar->setVisible(contextual);
    m_policyContext->setVisible(access);
    m_validateAction->setEnabled(access);
    m_previewAction->setEnabled(access);
    m_deployAction->setEnabled(access && !m_busy);
    m_pages->setCurrentIndex(m_pageIndices.value(static_cast<int>(page)));

    // Keep the navigation selection in step without re-entering showPage().
    for (int row = 0; row < kNavigationCount; ++row) {
        if (kNavigation[row].header || kNavigation[row].page != page)
            continue;
        if (m_navigation->currentRow() == row)
            break;
        const QSignalBlocker blocker(m_navigation);
        m_navigation->setCurrentRow(row);
        break;
    }
    refreshNavigation();
}

void MainWindow::bindIcon(QAction *action, const QString &iconName)
{
    if (action == nullptr || iconName.isEmpty())
        return;
    action->setIcon(m_icons.icon(iconName, m_theme.tokens().text, 16));
    // Replace an existing binding for the same action, so repeated calls do not
    // accumulate.
    for (auto &binding : m_iconBindings) {
        if (binding.first == action) {
            binding.second = iconName;
            return;
        }
    }
    m_iconBindings.append({action, iconName});
}

void MainWindow::refreshIcons()
{
    if (m_brandLogo != nullptr) {
        m_brandLogo->setPixmap(
            m_icons.brandPixmap(34, devicePixelRatioF()));
        setWindowIcon(m_icons.brandIcon(64));
    }
    for (const auto &binding : m_iconBindings)
        binding.first->setIcon(m_icons.icon(binding.second, m_theme.tokens().text, 16));
    m_policyEditor->refreshIcons();
    if (m_natPage != nullptr)
        m_natPage->refreshIcons();
    if (m_objectLibrary != nullptr)
        m_objectLibrary->refreshIcons();
    if (m_objectLibraryDock != nullptr)
        m_objectLibraryDock->refreshIcons();
    if (m_nodesPage != nullptr)
        m_nodesPage->refreshIcons();
    if (m_dashboard != nullptr)
        m_dashboard->refreshIcons();
    // The dock title buttons are plain widgets of ours, so they are re-tinted here
    // together with everything else instead of through a stylesheet image.
    const QColor dockInk = m_theme.tokens().text;
    for (QToolButton *button : findChildren<QToolButton *>(QStringLiteral("DockCloseButton")))
        button->setIcon(m_icons.icon(QStringLiteral("dock-close"), dockInk,
                                     DockTitleBar::kGlyphSize));
    for (QToolButton *button : findChildren<QToolButton *>(QStringLiteral("DockFloatButton")))
        button->setIcon(m_icons.icon(QStringLiteral("dock-detach"), dockInk,
                                     DockTitleBar::kGlyphSize));
}

void MainWindow::refreshNavigation()
{
    if (m_navigation == nullptr)
        return;
    const ThemeTokens &tokens = m_theme.tokens();
    for (int row = 0; row < kNavigationCount && row < m_navigation->count(); ++row) {
        QListWidgetItem *item = m_navigation->item(row);
        const NavigationEntry &entry = kNavigation[row];
        item->setText(QString::fromUtf8(entry.label));
        if (entry.header) {
            item->setIcon(QIcon());
            QFont font = m_navigation->font();
            font.setBold(true);
            font.setPointSizeF(std::max(7.0, font.pointSizeF() - 2.0));
            item->setFont(font);
            item->setForeground(tokens.textFaint);
            item->setTextAlignment(Qt::AlignLeft | Qt::AlignBottom);
            continue;
        }
        const bool active = row == m_navigation->currentRow();
        item->setIcon(
            m_icons.icon(QString::fromUtf8(entry.icon), active ? tokens.accent : (tokens.dark ? tokens.textDim : tokens.text), 18));
        // Set the label colour explicitly instead of relying on the stylesheet's
        // ::item colour: item data always wins, so the contrast cannot be lost to
        // a stylesheet/palette interaction (which made the labels unreadable).
        item->setForeground(QBrush(tokens.text));
        QFont font = m_navigation->font();
        font.setBold(active);
        item->setFont(font);
        item->setTextAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    }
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
        refreshNodeSelector();
        m_nodesPage->refresh();
        break;
    case application::WorkspaceChange::PolicyList:
    case application::WorkspaceChange::PolicyContent:
        if (m_nodeSelectionReady && m_currentPage == PageId::AccessPolicies)
            selectAccessPolicyForNode();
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

void MainWindow::applyTableDisplay()
{
    const auto settings = guiSettings();
    const bool alternating = settings.value(QStringLiteral("ui/alternateTableRows"), false).toBool();
    const bool grid = settings.value(QStringLiteral("ui/showTableGrid"), false).toBool();
    for (auto *table : findChildren<QTableView *>()) {
        table->setAlternatingRowColors(alternating);
        table->setShowGrid(grid);
    }
    for (auto *tree : findChildren<QTreeView *>())
        tree->setAlternatingRowColors(alternating);
}

void MainWindow::onThemeChanged()
{
    applyTableDisplay();
    refreshNodeSelector();
    refreshNavigation();
    refreshIcons();
    m_policyEditor->refresh();
    if (m_objectLibraryDock != nullptr)
        m_objectLibraryDock->refresh();
    refreshAllPages();
}

void MainWindow::refreshAllPages()
{
    if (m_natPage != nullptr)
        m_natPage->refresh();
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
    for (DiscoveryPage *page : m_discoveryPages)
        page->refresh();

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
    DeployPreviewDialog dialog(m_workspace, m_theme, m_icons, node->id, this);
    dialog.exec();
    if (dialog.deployedSuccessfully()) {
        m_deployments->refresh();
        refreshAllPages();
    }
}

void MainWindow::runDiscovery(const core::Uuid &nodeId)
{
    const domain::Node *node = m_workspace.findNode(nodeId);
    if (node == nullptr)
        return;
    if (m_busy)
        return;
    auto channel = m_workspace.channelForNode(nodeId);
    if (!channel) {
        handleFailure(channel.error());
        return;
    }
    m_busy = true;
    const auto updateActivity = [this, nodeId, name = node->displayName](const QString &stage) {
        const auto message = stage.isEmpty() ? QString() : tr("%1 · %2").arg(name, stage);
        for (auto *page : m_discoveryPages)
            page->setDiscoveryActivity(nodeId, message);
        m_discoveryIndicator->setVisible(!stage.isEmpty());
        m_discoveryIndicator->setToolTip(message);
        statusBar()->showMessage(message);
    };
    updateActivity(tr("Starting discovery…"));

    auto *runner = new discovery::DiscoveryRunner(this);
    const auto options = discoverySources(nodeId);
    connect(runner, &discovery::DiscoveryRunner::progress, this, updateActivity);
    connect(runner, &discovery::DiscoveryRunner::finished, this,
            [this, runner, nodeId, updateActivity](const domain::DiscoverySnapshot &snapshot) {
                runner->deleteLater();
                m_busy = false;
                updateActivity({});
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
                const QString currentName = current != nullptr ? current->displayName : tr("node");
                if (const auto status = m_workspace.reloadAll(); !status)
                    handleFailure(status.error());
                refreshAllPages();
                statusBar()->showMessage(
                    tr("Discovery complete for %1 · %2 proxy entries · %3 containers")
                        .arg(currentName)
                        .arg(snapshot.proxies.size())
                        .arg(snapshot.containers.size()),
                    6000);
            });
    connect(runner, &discovery::DiscoveryRunner::failed, this,
            [this, runner, updateActivity](const core::Error &error) {
                runner->deleteLater();
                m_busy = false;
                updateActivity({});
                handleFailure(error);
            });
    runner->start(nodeId, *channel, options);
}

void MainWindow::applyTheme(ThemeMode mode, Density density)
{
    m_theme.apply(mode, density);
    // ThemeManager emits themeChanged, which already refreshes navigation, action
    // icons, page contents and the docks; calling the refresh explicitly keeps
    // this correct even if the signal is ever detached.
    refreshNavigation();
    refreshIcons();
}

void MainWindow::selectPageForCapture(int index)
{
    // `index` addresses the navigation list, which contains group headers, so it can be
    // larger than the number of pages. Comparing it with m_pages->count() silently
    // skipped every entry past that count (dashboard, monitoring, logs, settings), and
    // those captures showed whatever page had been selected before.
    if (index < 0 || index >= kNavigationCount || kNavigation[index].header)
        return;
    showPage(static_cast<PageId>(kNavigation[index].page));
}

void MainWindow::capturePages(const QString &directory)
{
    QDir().mkpath(directory);
    // Capture at a representative desktop size, independent of the screen the
    // offscreen platform reports.
    resize(1461, 938);
    QCoreApplication::processEvents();
    int indicesCapture = 0;
    for (int index = 0; index < kNavigationCount; ++index) {
        const NavigationEntry &entry = kNavigation[index];
        if (entry.header)
            continue;
        selectPageForCapture(index);
        QCoreApplication::processEvents();
        const QString name = QString::fromUtf8(entry.icon);
        const QString path = QStringLiteral("%1/%2-%3.png")
                                 .arg(directory, QString::number(indicesCapture++).rightJustified(2, '0'), name);
        if (!grab().save(path))
            qWarning("cannot write %s", qPrintable(path));
    }

    // Use the active demo policy's firewall so the review shows the same target
    // and policy as the captured workspace.
    const auto nodeId = m_workspace.policy().nodeId;
    if (!nodeId.isNull() && m_workspace.findNode(nodeId)) {
        DeployPreviewDialog dialog(m_workspace, m_theme, m_icons, nodeId, this);
        dialog.show();
        QCoreApplication::processEvents();
        const QString dialogPath = QStringLiteral("%1/deploy-dialog.png").arg(directory);
        if (!dialog.grab().save(dialogPath))
            qWarning("cannot write %s", qPrintable(dialogPath));
        dialog.close();
    }
}

QColor MainWindow::brandPlate() const
{
    return m_theme.tokens().dark ? IconProvider::emblemPlateColour() : QColor();
}

void MainWindow::aboutDialog()
{
    QMessageBox box(this);
    box.setWindowTitle(QStringLiteral("About Wulfwall"));
    // The full-detail emblem, not the simplified icon: this dialog is one of the two
    // places with room for it.
    box.setIconPixmap(m_icons.emblemPixmap(144, brandPlate(), devicePixelRatioF()));
    box.setTextFormat(Qt::RichText);
    box.setText(QStringLiteral("<h3>Wulfwall %1</h3>"
                               "<p>Unified Network Security Management.</p>"
                               "<p>Manages existing Linux firewall tooling — nftables, iptables, "
                               "Docker, WireGuard and reverse proxies — through one policy model. "
                               "It is not a new packet filter and it never claims enforcement it "
                               "cannot verify.</p>"
                               "<p>Policies are stored in SQLite at<br><code>%2</code></p>"
                               "<p>Deployments run against a simulated backend by default. The "
                               "live nftables backend has to be chosen explicitly, refuses to act "
                               "unless it can prove it runs in an isolated network namespace, and "
                               "owns only the tables it creates.</p>")
                    .arg(QStringLiteral(WULFWALL_VERSION), m_workspace.databasePath()));
    box.exec();
}

} // namespace ww::gui
