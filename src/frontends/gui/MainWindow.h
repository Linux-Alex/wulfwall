// Wulfwall — main application window.
//
// Owns the theme, the icon provider, the undo bridge and every page. The layout
// is a dock-based shell: navigation on the left, the active page in the centre,
// and object library / validation / log docks that the operator can rearrange.
// Geometry and dock state persist between runs.
// SPDX-License-Identifier: MIT
#pragma once

#include "application/Workspace.h"
#include "gui/IconProvider.h"
#include "gui/Theme.h"
#include "gui/UndoBridge.h"
#include "pages/Pages.h"
#include "pages/PolicyEditorPage.h"

#include <QHash>
#include <QMainWindow>

class QComboBox;
class QDockWidget;
class QToolBar;
class QLabel;
class QListWidget;
class QStackedWidget;
class QVBoxLayout;

namespace ww::gui {

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(application::Workspace &workspace, QWidget *parent = nullptr);
    ~MainWindow() override;
    void checkForDesktopUpdateAtStartup();
    static constexpr int restartAfterUpdate = 75;

protected:
    void closeEvent(QCloseEvent *event) override;

private slots:
    void onWorkspaceChanged(ww::application::WorkspaceChange change);
    void onUndoStackChanged();
    void onThemeChanged();

private:
    void buildUi();
    /// Set (or re-set) navigation labels and icons for the current theme.
    void refreshNavigation();
    /// Re-tint every action icon after a theme change.
    void refreshIcons();
    /// Remember an action so its icon can be re-tinted on a theme change.
    void bindIcon(QAction *action, const QString &iconName);
    void buildMenus();
    void buildNodeBar(QVBoxLayout &layout);
    void refreshNodeSelector();
    void selectNode(const core::Uuid &nodeId);
    void selectAccessPolicyForNode();
    void createPolicy(domain::PolicyKind kind);
    void deleteAccessPolicy();
    void assignPolicy(const core::Uuid &policyId);
    void buildDocks();
    void buildStatusBar();
    void buildPages();
    void applyTableDisplay();
    void restoreLayout();
    void saveLayout() const;
    void showPage(PageId page);
    void showRulesUsingObject(const core::Uuid &objectId);
    void refreshAllPages();
    void updateWindowTitle();
    void handleFailure(const ww::core::Error &error);
    void runDiscovery(const core::Uuid &nodeId);
    void deploySelectedPolicy();
    void aboutDialog();
    void showValidationDock();
    /// Plate behind the brand mark: the emblem is dark navy artwork, so it needs a pale
    /// tile on the dark theme and none at all on the light one.
    [[nodiscard]] QColor brandPlate() const;

public:
    /// Apply a theme and density to the whole window. Also used by tests to
    /// verify that navigation and icons stay legible in both themes.
    void applyTheme(ThemeMode mode, Density density = Density::Comfortable);

    /// Developer helper used by the build verification script: render every page.
    void capturePages(const QString &directory);
    void selectPageForCapture(int index);

private:

    application::Workspace &m_workspace;
    ThemeManager m_theme;
    IconProvider m_icons;
    UndoBridge m_undo;
    bool m_busy{false};

    PageId m_currentPage{PageId::Dashboard};
    core::Uuid m_nodeId;
    bool m_nodeSelectionReady{false};
    QComboBox *m_nodeSelector{nullptr};
    QToolBar *m_nodeBar{nullptr};
    QAction *m_policyContext{nullptr};
    QHash<core::Uuid, core::Uuid> m_accessByNode;
    QListWidget *m_navigation{nullptr};
    QLabel *m_brandLogo{nullptr};
    QHash<int, int> m_pageIndices;                    ///< PageId -> stack index
    QList<QPair<QAction *, QString>> m_iconBindings;  ///< re-tinted on theme change
    QList<QDockWidget *> m_docks;
    QStackedWidget *m_pages{nullptr};
    PolicyEditorPage *m_policyEditor{nullptr};
    NatPage *m_natPage{nullptr};
    ObjectLibraryPage *m_objectLibrary{nullptr};      ///< page instance
    ObjectLibraryPage *m_objectLibraryDock{nullptr};  ///< dock instance
    DashboardPage *m_dashboard{nullptr};
    NodesPage *m_nodesPage{nullptr};
    TopologyPage *m_topology{nullptr};
    LogsPage *m_logs{nullptr};
    RevisionsPage *m_revisions{nullptr};
    DeploymentsPage *m_deployments{nullptr};
    SettingsPage *m_settings{nullptr};
    QList<DiscoveryPage *> m_discoveryPages;

    QDockWidget *m_objectDock{nullptr};
    QDockWidget *m_validationDock{nullptr};
    QDockWidget *m_logDock{nullptr};
    QDockWidget *m_inspectorDock{nullptr};

    QListWidget *m_validationList{nullptr};
    QLabel *m_validationSummary{nullptr};
    QLabel *m_statusDatabase{nullptr};
    QLabel *m_statusValidation{nullptr};
    QWidget *m_discoveryIndicator{nullptr};
    QLabel *m_statusMessage{nullptr};
    QLabel *m_inspectorLabel{nullptr};

    QAction *m_undoAction{nullptr};
    QAction *m_redoAction{nullptr};
    QAction *m_validateAction{nullptr};
    QAction *m_previewAction{nullptr};
    QAction *m_deployAction{nullptr};
    QAction *m_themeAction{nullptr};
};

} // namespace ww::gui
