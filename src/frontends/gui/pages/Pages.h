// Wulfwall — main navigation pages.
// SPDX-License-Identifier: MIT
#pragma once

#include "application/Workspace.h"
#include "core/Logging.h"
#include "gui/IconProvider.h"
#include "gui/Theme.h"
#include "gui/UndoBridge.h"
#include "domain/Policy.h"
#include "models/ObjectLibraryModel.h"

#include <QWidget>

class QFrame;
class QPushButton;
class QGraphicsScene;
class QGraphicsView;
class QLabel;
class QListWidget;
class QPlainTextEdit;
class QComboBox;
class QLineEdit;
class QScrollArea;
class QTableWidget;
class QTabWidget;
class QToolBar;
class QTreeView;

namespace ww::gui {

/// Navigation identifiers, also used to look up icons.
enum class PageId : int {
    Dashboard = 0,
    Nodes = 1,
    AccessPolicies = 2,
    NatPolicies = 3,
    Objects = 4,
    Topology = 5,
    Interfaces = 6,
    Routing = 7,
    Docker = 8,
    Vpn = 9,
    Proxies = 10,
    Monitoring = 11,
    Logs = 12,
    Revisions = 13,
    Deployments = 14,
    Settings = 15,
};

[[nodiscard]] QString pageTitle(PageId id);
[[nodiscard]] QString pageSubtitle(PageId id);

class DashboardPage : public QWidget {
    Q_OBJECT
public:
    DashboardPage(application::Workspace &workspace, ThemeManager &theme,
                  const IconProvider &icons, QWidget *parent = nullptr);
    void refresh();
    /// Re-render the emblem for the current theme (it needs a plate on a dark surface).
    void refreshIcons();

private:
    application::Workspace &m_workspace;
    ThemeManager &m_theme;
    const IconProvider &m_icons;
    QLabel *m_emblem{nullptr};
    QList<QLabel *> m_metricValues;
    QTableWidget *m_nodeTable{nullptr};
    QListWidget *m_activity{nullptr};
    QLabel *m_validation{nullptr};
};

class ObjectLibraryPage : public QWidget {
    Q_OBJECT
public:
    ObjectLibraryPage(application::Workspace &workspace, ThemeManager &theme,
                      const IconProvider &icons, UndoBridge &undo, QWidget *parent = nullptr);
    void refresh();
    void setNode(const core::Uuid &nodeId);
    /// Re-tint the tool bar icons for the current theme.
    void refreshIcons();
    [[nodiscard]] QTreeView *treeView() const { return m_tree; }

signals:
    /// The operator asked to see which rules use an object.
    void showRulesUsing(const core::Uuid &objectId);


private:
    void createObject();
    void editSelected();
    void deleteSelected();
    void showUsage();
    void addToSelectedGroup();

    application::Workspace &m_workspace;
    core::Uuid m_nodeId;
    ThemeManager &m_theme;
    const IconProvider &m_icons;
    UndoBridge &m_undo;
    ObjectLibraryModel *m_model{nullptr};
    QTreeView *m_tree{nullptr};
    QLabel *m_details{nullptr};
    QLineEdit *m_search{nullptr};
    QComboBox *m_scopeSelector{nullptr};
    QList<QPair<QAction *, QString>> m_iconBindings;
};

class NodesPage : public QWidget {
    Q_OBJECT
public:
    NodesPage(application::Workspace &workspace, ThemeManager &theme, const IconProvider &icons,
              QWidget *parent = nullptr);
    void refresh();
    void refreshIcons();

signals:
    void discoverRequested(const core::Uuid &nodeId);

private:
    void updateDetails();
    void addNode();
    void editNode();
    void editNodeDetails(domain::Node node, bool creating);
    void connectAgent();

    application::Workspace &m_workspace;
    ThemeManager &m_theme;
    const IconProvider &m_icons;
    QTableWidget *m_table{nullptr};
    QLabel *m_detail{nullptr};
};

class TopologyPage : public QWidget {
    Q_OBJECT
public:
    TopologyPage(application::Workspace &workspace, ThemeManager &theme,
                 const IconProvider &icons, QWidget *parent = nullptr);
    void refresh();
    void refreshIcons();

private:
    void rebuildScene(bool resetLayout = false);

    application::Workspace &m_workspace;
    ThemeManager &m_theme;
    const IconProvider &m_icons;
    QGraphicsScene *m_scene{nullptr};
    QGraphicsView *m_view{nullptr};
    QComboBox *m_focusNode{nullptr};
    QLabel *m_details{nullptr};
    QToolBar *m_toolBar{nullptr};
    QList<QPair<QAction *, QString>> m_iconBindings;
};

class LogsPage : public QWidget {
    Q_OBJECT
public:
    LogsPage(application::Workspace &workspace, ThemeManager &theme, const IconProvider &icons,
             QWidget *parent = nullptr);
    void refresh();
    void setNode(const core::Uuid &nodeId);

public slots:
    void appendLogEntry(const ww::core::LogEntry &entry);

private:
    application::Workspace &m_workspace;
    QPlainTextEdit *m_output{nullptr};
    QTabWidget *m_tabs{nullptr};
    QWidget *m_serverLogs{nullptr};
    core::Uuid m_logNode;
    QTableWidget *m_audit{nullptr};
    bool m_follow{true};
};

class RevisionsPage : public QWidget {
    Q_OBJECT
public:
    RevisionsPage(application::Workspace &workspace, ThemeManager &theme,
                  const IconProvider &icons, QWidget *parent = nullptr);
    void refresh();
    void setNode(const core::Uuid &nodeId);

signals:
    void statusMessage(const QString &text);

private:
    void captureRevision();
    void compareSelected();
    void restoreSelected();
    void approveSelected();
    void rejectSelected();
    void updateActionState();
    void showRevision();
    [[nodiscard]] core::Uuid selectedPolicyId() const;
    [[nodiscard]] bool activateSelectedPolicy();

    application::Workspace &m_workspace;
    core::Uuid m_nodeId;
    ThemeManager &m_theme;
    const IconProvider &m_icons;
    QComboBox *m_policySelector{nullptr};
    QAction *m_captureAction{nullptr};
    QTableWidget *m_table{nullptr};
    QPlainTextEdit *m_detail{nullptr};
    QPlainTextEdit *m_source{nullptr};
    QPlainTextEdit *m_comparison{nullptr};
    QTabWidget *m_tabs{nullptr};
    QLabel *m_revisionHeading{nullptr};
    QLabel *m_summary{nullptr};
    QAction *m_approveAction{nullptr};
    QAction *m_rejectAction{nullptr};
    QAction *m_restoreAction{nullptr};
    QAction *m_compareAction{nullptr};
};

class DeploymentsPage : public QWidget {
    Q_OBJECT
public:
    DeploymentsPage(application::Workspace &workspace, ThemeManager &theme,
                    const IconProvider &icons, QWidget *parent = nullptr);
    void refresh();
    void setNode(const core::Uuid &nodeId);

private:
    void showDeployment();

    application::Workspace &m_workspace;
    core::Uuid m_nodeId;
    QTableWidget *m_table{nullptr};
    QPlainTextEdit *m_detail{nullptr};
    QLabel *m_deploymentHeading{nullptr};
    QLabel *m_summary{nullptr};
    QComboBox *m_modeFilter{nullptr};
    QLabel *m_deploymentOverview{nullptr};
};

/// NAT policy editor: a table of translation rules with its own policy selector, so
/// the access editor's selection is never disturbed.
class NatPage : public QWidget {
    Q_OBJECT
public:
    NatPage(application::Workspace &workspace, ThemeManager &theme, const IconProvider &icons,
            UndoBridge &undo, QWidget *parent = nullptr);
    void refresh();
    void setNode(const core::Uuid &nodeId);
    void selectPolicy(const core::Uuid &policyId);
    void refreshIcons();

signals:
    void statusMessage(const QString &text);
    void newPolicyRequested();
    void assignPolicyRequested(const core::Uuid &policyId);

private:
    void reloadPolicy();
    void showRow(int row);
    void newRule();
    void editRow(int row);
    void deleteSelected();
    void duplicateSelected();
    void setSelectedEnabled(bool enabled);
    void preview();

    application::Workspace &m_workspace;
    core::Uuid m_nodeId;
    ThemeManager &m_theme;
    const IconProvider &m_icons;
    UndoBridge &m_undo;
    domain::Policy m_policy;
    QHash<core::Uuid, core::Uuid> m_policyByNode;
    QAction *m_assignAction{nullptr};
    QComboBox *m_policySelector{nullptr};
    QTableWidget *m_table{nullptr};
    QLabel *m_summary{nullptr};
    QList<QPair<QAction *, QString>> m_iconBindings;
};

class DiscoveryPage : public QWidget {
    Q_OBJECT
public:
    DiscoveryPage(application::Workspace &workspace, ThemeManager &theme,
                  const IconProvider &icons, PageId section, QWidget *parent = nullptr);
    void refresh();
    void setNode(const core::Uuid &nodeId);
    void setDiscoveryActivity(const core::Uuid &nodeId, const QString &stage);

signals:
    void discoverRequested(const core::Uuid &nodeId);

private:
    void openApacheSite(int row);
    void showProxySource(int row);
    void manageDiscoverySources();
    void manageSelectedProxy();
    void refreshProxyInstances(const domain::DiscoverySnapshot &snapshot);
    void manageApacheSites();
    void manageApacheModules();

    application::Workspace &m_workspace;
    core::Uuid m_nodeId;
    ThemeManager &m_theme;
    const IconProvider &m_icons;
    PageId m_section;
    QTableWidget *m_table{nullptr};
    QLabel *m_hint{nullptr};
    QPushButton *m_scan{nullptr};
    QComboBox *m_proxyInstance{nullptr};
    QPushButton *m_manageProxy{nullptr};
    QPushButton *m_proxyModules{nullptr};
    QFrame *m_activityBar{nullptr};
    QLabel *m_activityLabel{nullptr};
    core::Uuid m_activityNode;
    QString m_activityStage;
};

class UpdatesPanel;

class SettingsPage : public QWidget {
    Q_OBJECT
public:
    SettingsPage(application::Workspace &workspace, ThemeManager &theme,
                 const IconProvider &icons, QWidget *parent = nullptr);
    /// Convenience overload used by MainWindow (icons before parent).
    [[nodiscard]] static SettingsPage *create(application::Workspace &workspace,
                                              ThemeManager &theme, const IconProvider &icons,
                                              QWidget *parent);
    void refresh();
    [[nodiscard]] UpdatesPanel *updatesPanel() const { return m_updates; }
    void showUpdates();

protected:
    void showEvent(QShowEvent *event) override;

private:
    application::Workspace &m_workspace;
    ThemeManager &m_theme;
    QLabel *m_info{nullptr};
    QTabWidget *m_sections{nullptr};
    QScrollArea *m_updatesSection{nullptr};
    UpdatesPanel *m_updates{nullptr};
};

} // namespace ww::gui
