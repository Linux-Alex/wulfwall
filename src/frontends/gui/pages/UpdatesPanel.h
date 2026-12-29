// Wulfwall — desktop releases and node agent versions.
// SPDX-License-Identifier: MIT
#pragma once

#include "application/Workspace.h"

#include <QUrl>
#include <QWidget>

#include <memory>

class QLabel;
class QAction;
class QNetworkAccessManager;
class QPushButton;
class QTableWidget;
class QTemporaryDir;

namespace ww::gui {

class UpdatesPanel : public QWidget {
    Q_OBJECT
public:
    explicit UpdatesPanel(application::Workspace &workspace, QWidget *parent = nullptr);
    void refreshNodes();
    void fetchInitialVersions();
    void checkAtStartup();
    [[nodiscard]] bool isInstallingDesktop() const { return m_installingDesktop; }

signals:
    void desktopUpdateAvailable(const QString &version);
    void desktopRestartRequested();

private:
    void checkRelease();
    void downloadRelease();
    void installRelease(const QString &path, const std::shared_ptr<QTemporaryDir> &directory);
    void setDesktopBusy(bool busy);
    void checkAgents();
    void updateAgent(bool reinstall);
    void updateSignedAgent(bool fromFile);
    void downloadSignedAgentRelease(const QString &nodeName, const std::shared_ptr<const transport::Channel> &channel);
    void sendSignedAgentUpdate(const QString &nodeName, const std::shared_ptr<const transport::Channel> &channel,
                               const QByteArray &bundle);
    void finishSignedAgentUpdate(const QString &message, bool success);
    void saveInstaller();
    void updateAgentButtons();
    [[nodiscard]] const domain::Node *selectedNode() const;

    application::Workspace &m_workspace;
    QNetworkAccessManager *m_network;
    QLabel *m_installed;
    QLabel *m_release;
    QPushButton *m_checkDesktop;
    QPushButton *m_download;
    QWidget *m_desktopActivity;
    QTableWidget *m_agents;
    QPushButton *m_checkAgents;
    QWidget *m_agentActivity;
    QAction *m_updateAgent;
    QPushButton *m_updateSigned;
    QPushButton *m_reinstallAgent;
    QAction *m_updateSignedFromFile;
    QWidget *m_signedActivity;
    QLabel *m_agentUpdateStatus;
    QString m_installedVersion;
    QString m_assetName;
    QString m_releaseVersion;
    QUrl m_assetUrl;
    QByteArray m_digest;
    qint64 m_assetSize{0};
    bool m_checkedAgents{false};
    bool m_startupCheckPending{false};
    bool m_installingDesktop{false};
    bool m_updatingSignedAgent{false};
    bool m_adminAgentBusy{false};
};

} // namespace ww::gui
