// Wulfwall — desktop releases and node agent versions.
// SPDX-License-Identifier: MIT
#pragma once

#include "application/Workspace.h"

#include <QUrl>
#include <QWidget>

class QLabel;
class QNetworkAccessManager;
class QPushButton;
class QTableWidget;

namespace ww::gui {

class UpdatesPanel : public QWidget {
public:
    explicit UpdatesPanel(application::Workspace &workspace, QWidget *parent = nullptr);
    void refreshNodes();
    void fetchInitialVersions();

private:
    void checkRelease();
    void downloadRelease();
    void checkAgents();
    void updateAgent();
    void saveInstaller();
    void updateAgentButtons();
    [[nodiscard]] const domain::Node *selectedNode() const;

    application::Workspace &m_workspace;
    QNetworkAccessManager *m_network;
    QLabel *m_installed;
    QLabel *m_release;
    QPushButton *m_checkDesktop;
    QPushButton *m_download;
    QTableWidget *m_agents;
    QPushButton *m_checkAgents;
    QWidget *m_agentActivity;
    QPushButton *m_updateAgent;
    QString m_installedVersion;
    QString m_assetName;
    QUrl m_assetUrl;
    QByteArray m_digest;
    qint64 m_assetSize{0};
    bool m_checkedAgents{false};
};

} // namespace ww::gui
