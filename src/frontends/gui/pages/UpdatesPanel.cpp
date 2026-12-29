// Wulfwall — desktop releases and node agent versions.
// SPDX-License-Identifier: MIT
#include "pages/UpdatesPanel.h"
#include "pages/GeographicObjects.h"
#include "pages/SshIdentities.h"

#include "application/NodeBootstrap.h"
#include "core/Paths.h"
#include "gui/ActivityIndicator.h"
#include "gui/GuiSettings.h"
#include "transport/PrivilegedHelper.h"
#include "transport/ProcessRunner.h"

#include <QCheckBox>
#include <QAction>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDesktopServices>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QFutureWatcher>
#include <QGroupBox>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QMenu>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSignalBlocker>
#include <QStandardPaths>
#include <QSysInfo>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QVersionNumber>
#include <QVBoxLayout>
#include <QtConcurrentRun>

namespace ww::gui {
namespace {

const QUrl releaseApi(QStringLiteral("https://api.github.com/repos/Linux-Alex/wulfwall/releases/latest"));
const QUrl releasePage(QStringLiteral("https://github.com/Linux-Alex/wulfwall/releases"));
const QUrl agentUpdateGuide(QStringLiteral("https://github.com/Linux-Alex/wulfwall/blob/main/docs/UPDATES.md#agent"));
const auto signedUpdater = QStringLiteral("/usr/local/libexec/wulfwall-agent-updater");
const auto startupCheckKey = QStringLiteral("updates/checkAtStartup");
const auto aptGetPath = QStringLiteral("/usr/bin/apt-get");
const auto pkexecPath = QStringLiteral("/usr/bin/pkexec");
constexpr qint64 maxPackageBytes = 128 * 1024 * 1024;
constexpr qint64 maxAgentBundleBytes = 256 * 1024;

QString debArchitecture()
{
    const auto arch = QSysInfo::currentCpuArchitecture();
    if (arch == QStringLiteral("x86_64"))
        return QStringLiteral("amd64");
    if (arch == QStringLiteral("arm64") || arch == QStringLiteral("aarch64"))
        return QStringLiteral("arm64");
    return arch;
}

QNetworkReply *get(QNetworkAccessManager &network, const QUrl &url)
{
    QNetworkRequest request(url);
    request.setRawHeader("User-Agent", QByteArrayLiteral("Wulfwall/") + WULFWALL_VERSION);
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
                         QNetworkRequest::NoLessSafeRedirectPolicy);
    request.setTransferTimeout(20000);
    return network.get(request);
}

void limitReply(QNetworkReply *reply, qint64 size)
{
    QObject::connect(reply, &QIODevice::readyRead, reply, [reply, size] {
        if (reply->bytesAvailable() > size)
            reply->abort();
    });
}

QString agentLauncher(const domain::Node &node, const QString &user, const QString &identityFile,
                      const QString &directory, const QByteArray &installer)
{
    using transport::shellQuote;
    using transport::shellQuoteCommand;
    QStringList arguments{QStringLiteral("ssh"), QStringLiteral("-F"), QStringLiteral("/dev/null"),
                          QStringLiteral("-p"), QString::number(node.sshPort),
                          QStringLiteral("-o"), QStringLiteral("StrictHostKeyChecking=yes"),
                          QStringLiteral("-o"), QStringLiteral("ConnectTimeout=10"),
                          QStringLiteral("-o"), QStringLiteral("GlobalKnownHostsFile=/dev/null"),
                          QStringLiteral("-o"), QStringLiteral("UpdateHostKeys=no"),
                          QStringLiteral("-o"), QStringLiteral("UserKnownHostsFile=%1")
                              .arg(application::NodeBootstrap::knownHostsPathFor(node.id)),
                          QStringLiteral("-S"), directory + QStringLiteral("/ssh")};
    if (!identityFile.isEmpty())
        arguments << QStringLiteral("-o") << QStringLiteral("IdentitiesOnly=yes")
                  << QStringLiteral("-i") << identityFile;
    if (!node.proxyJump.isEmpty())
        arguments << QStringLiteral("-J") << node.proxyJump;
    const auto destination = shellQuote(user + QLatin1Char('@') + node.address);
    const auto prefix = shellQuoteCommand(arguments);
    const auto sha = QString::fromLatin1(QCryptographicHash::hash(installer, QCryptographicHash::Sha256).toHex());
    return QStringLiteral(R"SH(#!/bin/sh
set -eu
remote=
ssh_to_node() { %1 -- %2 "$@"; }
finish() {
    code=$?
    trap - EXIT
    if [ -n "$remote" ]; then ssh_to_node "rm -f -- '$remote/update.sh'; rmdir -- '$remote'" || true; fi
    %1 -O exit -- %2 >/dev/null 2>&1 || true
    if [ "$code" -ne 0 ]; then
        printf '\nUpdate failed. Press Enter to close this terminal. '
        read -r answer || true
    fi
    exit "$code"
}
trap finish EXIT
printf 'Connect to the node as an administrator. Enter SSH credentials here if prompted.\n'
%1 -o ControlPersist=15 -M -fN -- %2
remote=$(ssh_to_node 'umask 077; mktemp -d /tmp/wulfwall-update.XXXXXXXX')
case "$remote" in /tmp/wulfwall-update.????????) ;; *) remote=; exit 65 ;; esac
case "${remote#/tmp/wulfwall-update.}" in *[!A-Za-z0-9]*) remote=; exit 65 ;; esac
ssh_to_node "umask 077; cat > '$remote/update.sh'" < %3
ssh_to_node "cd '$remote' && printf '%%s  update.sh\n' '%4' | sha256sum -c -"
%1 -tt -- %2 "sudo -- /bin/sh '$remote/update.sh'"
printf '\nPress Enter to close this terminal. '
read -r answer || true
)SH").arg(prefix, destination, shellQuote(directory + QStringLiteral("/agent-update.sh")), sha)
        .replace(QStringLiteral("%%s"), QStringLiteral("%s"));
}

} // namespace

UpdatesPanel::UpdatesPanel(application::Workspace &workspace, QWidget *parent)
    : QWidget(parent), m_workspace(workspace), m_network(new QNetworkAccessManager(this))
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(14);
    auto *desktop = new QGroupBox(tr("Desktop updates"));
    layout->addWidget(desktop);
    auto *form = new QFormLayout(desktop);
    form->setContentsMargins(14, 14, 14, 12);
    form->setVerticalSpacing(9);
    form->addRow(tr("Running desktop"), new QLabel(QCoreApplication::applicationVersion()));
    m_installed = new QLabel(tr("Checking installed package…"));
    form->addRow(tr("Installed package"), m_installed);
    auto *startupCheck = new QCheckBox(tr("Check for desktop updates at startup"));
    startupCheck->setObjectName(QStringLiteral("DesktopUpdateStartupCheck"));
    startupCheck->setChecked(guiSettings().value(startupCheckKey, true).toBool());
    connect(startupCheck, &QCheckBox::toggled, this, [](bool enabled) {
        guiSettings().setValue(startupCheckKey, enabled);
    });
    form->addRow(startupCheck);
    m_release = new QLabel;
    m_release->setWordWrap(true);
    m_release->setTextFormat(Qt::PlainText);
    m_checkDesktop = new QPushButton(tr("Check for desktop update"));
    m_checkDesktop->setEnabled(false);
    m_download = new QPushButton(tr("Install update and restart…"));
    m_download->setEnabled(false);
    auto *releases = new QPushButton(tr("Release notes"));
    auto *desktopRow = new QHBoxLayout;
    desktopRow->setSpacing(8);
    desktopRow->addWidget(m_checkDesktop);
    desktopRow->addWidget(m_download);
    desktopRow->addWidget(releases);
    m_desktopActivity = new ActivityIndicator;
    m_desktopActivity->hide();
    desktopRow->addWidget(m_desktopActivity);
    desktopRow->addStretch();
    form->addRow(desktopRow);
    form->addRow(m_release);
    connect(m_checkDesktop, &QPushButton::clicked, this, &UpdatesPanel::checkRelease);
    connect(m_download, &QPushButton::clicked, this, &UpdatesPanel::downloadRelease);
    connect(releases, &QPushButton::clicked, this, [] { QDesktopServices::openUrl(releasePage); });

    auto *agents = new QGroupBox(tr("Server agents"));
    layout->addWidget(agents);
    auto *agentLayout = new QVBoxLayout(agents);
    agentLayout->setContentsMargins(14, 14, 14, 12);
    agentLayout->setSpacing(9);
    auto *agentVersion = new QLabel(tr("Bundled agent %1").arg(transport::privileged::agentVersion()));
    agentVersion->setProperty("role", "dim");
    agentLayout->addWidget(agentVersion);
    m_agents = new QTableWidget(0, 2);
    m_agents->setObjectName(QStringLiteral("AgentVersions"));
    m_agents->setHorizontalHeaderLabels({tr("Firewall node"), tr("Installed agent")});
    m_agents->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_agents->setColumnWidth(0, 210);
    m_agents->horizontalHeader()->setStretchLastSection(true);
    m_agents->verticalHeader()->hide();
    m_agents->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_agents->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_agents->setSelectionMode(QAbstractItemView::SingleSelection);
    agentLayout->addWidget(m_agents);
    auto *agentRow = new QHBoxLayout;
    agentRow->setSpacing(8);
    m_checkAgents = new QPushButton(tr("Check versions"));
    m_updateSigned = new QPushButton(tr("Update agent"));
    m_updateSigned->setObjectName(QStringLiteral("UpdateSignedAgentButton"));
    m_updateSigned->setProperty("accent", true);
    m_updateSigned->setToolTip(tr("Install the latest signed release using the selected node’s existing agent connection."));
    m_reinstallAgent = new QPushButton(tr("Reinstall agent…"));
    m_reinstallAgent->setObjectName(QStringLiteral("ReinstallAgentButton"));
    m_reinstallAgent->setToolTip(tr("Replace the selected node’s agent helpers with the bundled version."));
    auto *updateOptions = new QPushButton(tr("Agent options…"));
    auto *updateMenu = new QMenu(updateOptions);
    m_updateAgent = updateMenu->addAction(tr("Update through administrator SSH…"));
    m_updateSignedFromFile = updateMenu->addAction(tr("Install a signed bundle from file…"));
    auto *exportAgent = updateMenu->addAction(tr("Save agent installer…"));
    updateMenu->addSeparator();
    auto *identities = updateMenu->addAction(tr("SSH identities…"));
    auto *setup = updateMenu->addAction(tr("One-click setup guide"));
    agentRow->addWidget(m_updateSigned);
    agentRow->addWidget(m_reinstallAgent);
    agentRow->addWidget(updateOptions);
    m_signedActivity = new ActivityIndicator;
    m_signedActivity->hide();
    agentRow->addWidget(m_signedActivity);
    agentRow->addStretch();
    m_agentActivity = new ActivityIndicator;
    m_agentActivity->setToolTip(tr("Checking installed agent versions"));
    m_agentActivity->hide();
    agentRow->addWidget(m_agentActivity);
    agentRow->addWidget(m_checkAgents);
    agentLayout->addLayout(agentRow);
    m_agentUpdateStatus = new QLabel;
    m_agentUpdateStatus->setWordWrap(true);
    m_agentUpdateStatus->setTextFormat(Qt::PlainText);
    agentLayout->addWidget(m_agentUpdateStatus);
    auto *geography = new QGroupBox(tr("Geographic data"));
    layout->addWidget(geography);
    auto *dataLayout = new QHBoxLayout(geography);
    dataLayout->setContentsMargins(14, 14, 14, 12);
    auto *source = new QLabel(tr("Country and continent ranges from IPdeny"));
    source->setWordWrap(true);
    dataLayout->addWidget(source, 1);
    auto *refreshGeography = new QPushButton(tr("Refresh geographic IP ranges…"));
    dataLayout->addWidget(refreshGeography);
    connect(refreshGeography, &QPushButton::clicked, this, [this] {
        showGeographicObjects(this, m_workspace, true);
    });
    connect(m_agents, &QTableWidget::itemSelectionChanged, this, &UpdatesPanel::updateAgentButtons);
    connect(m_checkAgents, &QPushButton::clicked, this, &UpdatesPanel::checkAgents);
    connect(m_updateAgent, &QAction::triggered, this, [this] { updateAgent(false); });
    connect(m_reinstallAgent, &QPushButton::clicked, this, [this] { updateAgent(true); });
    connect(m_updateSigned, &QPushButton::clicked, this, [this] { updateSignedAgent(false); });
    connect(m_updateSignedFromFile, &QAction::triggered, this, [this] { updateSignedAgent(true); });
    connect(updateOptions, &QPushButton::clicked, this, [updateOptions, updateMenu] {
        updateMenu->popup(updateOptions->mapToGlobal(updateOptions->rect().bottomLeft()));
    });
    connect(setup, &QAction::triggered, this, [] { QDesktopServices::openUrl(agentUpdateGuide); });
    connect(identities, &QAction::triggered, this, [this] {
        const auto *selected = selectedNode();
        const auto target = selected ? std::optional(*selected) : std::nullopt;
        const auto nodes = m_workspace.nodeList();
        showSshIdentities(this, nodes, target ? &*target : nullptr);
    });
    connect(exportAgent, &QAction::triggered, this, &UpdatesPanel::saveInstaller);
    refreshNodes();

    auto *installed = new QFutureWatcher<QString>(this);
    connect(installed, &QFutureWatcher<QString>::finished, this, [this, installed] {
        m_installedVersion = installed->result();
        m_installed->setText(m_installedVersion.isEmpty() ? tr("No Debian package detected") : m_installedVersion);
        installed->deleteLater();
        m_checkDesktop->setEnabled(true);
        if (m_startupCheckPending)
            checkAtStartup();
    });
    installed->setFuture(QtConcurrent::run([] {
        const auto result = transport::ProcessRunner::run(QStringLiteral("/usr/bin/dpkg-query"),
            {QStringLiteral("-W"), QStringLiteral("-f=${db:Status-Status} ${Version}"), QStringLiteral("wulfwall")},
            {2500, 4096});
        const auto output = result && result->succeeded() ? result->outputText().trimmed() : QString();
        const auto installedPrefix = QStringLiteral("installed ");
        return output.startsWith(installedPrefix) ? output.sliced(installedPrefix.size()) : QString();
    }));
}

void UpdatesPanel::checkAtStartup()
{
    m_startupCheckPending = false;
    if (!guiSettings().value(startupCheckKey, true).toBool())
        return;
    if (m_checkDesktop->isEnabled())
        checkRelease();
    else
        m_startupCheckPending = true;
}

void UpdatesPanel::setDesktopBusy(bool busy)
{
    m_checkDesktop->setEnabled(!busy);
    m_download->setEnabled(!busy && !m_assetUrl.isEmpty());
    m_desktopActivity->setVisible(busy);
}

void UpdatesPanel::checkRelease()
{
    m_assetUrl.clear();
    emit desktopUpdateAvailable({});
    setDesktopBusy(true);
    m_release->setText(tr("Checking GitHub Releases…"));
    auto *reply = get(*m_network, releaseApi);
    limitReply(reply, 1024 * 1024);
    connect(reply, &QNetworkReply::finished, this, [this, reply] {
        setDesktopBusy(false);
        reply->deleteLater();
        if (reply->error() != QNetworkReply::NoError) {
            m_release->setText(tr("Desktop check failed. %1").arg(reply->errorString()));
            return;
        }
        const auto release = QJsonDocument::fromJson(reply->readAll()).object();
        const auto tag = release.value(QStringLiteral("tag_name")).toString();
        static const QRegularExpression stable(QStringLiteral(R"(^v([0-9]+\.[0-9]+\.[0-9]+)$)"));
        const auto version = stable.match(tag);
        if (!version.hasMatch()) {
            m_release->setText(tr("GitHub did not return a stable release version."));
            return;
        }
        const auto latest = QVersionNumber::fromString(version.captured(1));
        if (latest <= QVersionNumber::fromString(QCoreApplication::applicationVersion())) {
            m_release->setText(tr("Wulfwall is up to date. Latest desktop release is %1.").arg(tag));
            return;
        }
        if (latest <= QVersionNumber::fromString(m_installedVersion.section(QLatin1Char(':'), -1))) {
            m_release->setText(tr("Release %1 is already installed. Open the installed Wulfwall to use it.").arg(tag));
            return;
        }
        const auto name = QStringLiteral("wulfwall_%1_%2.deb").arg(version.captured(1), debArchitecture());
        const auto expectedUrl = releasePage.toString() + QStringLiteral("/download/") + tag
            + QLatin1Char('/') + name;
        static const QRegularExpression sha256(QStringLiteral(R"(^sha256:([a-fA-F0-9]{64})$)"));
        for (const auto &value : release.value(QStringLiteral("assets")).toArray()) {
            const auto asset = value.toObject();
            if (asset.value(QStringLiteral("name")).toString() != name
                || asset.value(QStringLiteral("browser_download_url")).toString() != expectedUrl)
                continue;
            const auto digest = sha256.match(asset.value(QStringLiteral("digest")).toString());
            const auto size = asset.value(QStringLiteral("size")).toInteger();
            if (!digest.hasMatch() || size <= 0 || size > maxPackageBytes)
                continue;
            m_assetName = name;
            m_releaseVersion = version.captured(1);
            m_assetUrl = QUrl(expectedUrl);
            m_assetSize = size;
            m_digest = QByteArray::fromHex(digest.captured(1).toLatin1());
            m_release->setText(tr("Desktop update %1 is available.").arg(tag));
            setDesktopBusy(false);
            emit desktopUpdateAvailable(tag);
            return;
        }
        m_release->setText(tr("Release %1 has no verified Debian installer for %2.")
                               .arg(tag, debArchitecture()));
    });
}

void UpdatesPanel::downloadRelease()
{
    if (!QFileInfo(aptGetPath).isExecutable() || !QFileInfo(pkexecPath).isExecutable()) {
        m_release->setText(tr("In-app installation requires APT and the system administrator prompt (pkexec)."));
        return;
    }
    if (QMessageBox::question(this, tr("Install Wulfwall %1").arg(m_releaseVersion),
            tr("Download and install Wulfwall %1? Your desktop may ask for administrator authentication. "
               "Wulfwall will reopen when installation finishes.").arg(m_releaseVersion),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
        return;
    const auto directory = std::make_shared<QTemporaryDir>(QStringLiteral("/tmp/wulfwall-desktop.XXXXXX"));
    if (!directory->isValid()) {
        m_release->setText(directory->errorString());
        return;
    }
    const auto target = directory->filePath(m_assetName);
    auto file = std::make_shared<QSaveFile>(target);
    if (!file->open(QIODevice::WriteOnly)) {
        m_release->setText(file->errorString());
        return;
    }
    auto hash = std::make_shared<QCryptographicHash>(QCryptographicHash::Sha256);
    auto *reply = get(*m_network, m_assetUrl);
    const auto digest = m_digest;
    const auto size = m_assetSize;
    const auto drain = [reply, file, hash, size] {
        const auto bytes = reply->readAll();
        if (bytes.size() > size - file->pos() || file->write(bytes) != bytes.size()) {
            reply->abort();
            return false;
        }
        hash->addData(bytes);
        return true;
    };
    setDesktopBusy(true);
    m_release->setText(tr("Downloading the desktop installer…"));
    connect(reply, &QIODevice::readyRead, this, [drain] { drain(); });
    connect(reply, &QNetworkReply::finished, this, [=, this] {
        reply->deleteLater();
        if (reply->error() != QNetworkReply::NoError || !drain() || file->pos() != size
            || hash->result() != digest || !file->commit()) {
            setDesktopBusy(false);
            m_release->setText(tr("The installer could not be downloaded and verified."));
            return;
        }
        installRelease(target, directory);
    });
}

void UpdatesPanel::installRelease(const QString &path, const std::shared_ptr<QTemporaryDir> &directory)
{
    auto *installer = new QProcess(this);
    installer->setWorkingDirectory(QStringLiteral("/"));
    installer->setProcessChannelMode(QProcess::MergedChannels);
    m_installingDesktop = true;
    m_release->setText(tr("Installing Wulfwall %1. Approve the administrator prompt if it appears.")
                           .arg(m_releaseVersion));

    const auto output = std::make_shared<QByteArray>();
    const auto readOutput = [installer, output] {
        output->append(installer->readAll());
        constexpr qsizetype maxOutput = 16384;
        if (output->size() > maxOutput)
            output->remove(0, output->size() - maxOutput);
    };
    const auto finish = [this, installer] {
        m_installingDesktop = false;
        setDesktopBusy(false);
        installer->deleteLater();
    };
    connect(installer, &QProcess::readyRead, this, readOutput);
    connect(installer, &QProcess::errorOccurred, this, [this, installer, finish](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            m_release->setText(tr("Could not start the installer. %1").arg(installer->errorString()));
            finish();
        }
    });
    connect(installer, &QProcess::finished, this, [this, directory, output, readOutput, finish]
            (int exitCode, QProcess::ExitStatus exitStatus) {
        readOutput();
        directory->remove();
        finish();
        if (exitStatus == QProcess::NormalExit && exitCode == 0) {
            m_release->setText(tr("Wulfwall %1 installed. Restarting…").arg(m_releaseVersion));
            emit desktopRestartRequested();
            return;
        }
        if (exitStatus == QProcess::NormalExit && exitCode == 126) {
            m_release->setText(tr("Update canceled at the administrator prompt."));
            return;
        }
        const auto message = exitStatus == QProcess::NormalExit && exitCode == 127
            ? tr("Administrator authentication was unavailable or denied.")
            : tr("APT could not install the update.");
        m_release->setText(message);
        QMessageBox details(QMessageBox::Warning, tr("Update failed"), message, QMessageBox::Ok, this);
        details.setDetailedText(QString::fromLocal8Bit(*output).trimmed());
        details.exec();
    });
    installer->start(pkexecPath, {QStringLiteral("--disable-internal-agent"), aptGetPath,
        QStringLiteral("--assume-yes"), QStringLiteral("--no-remove"),
        QStringLiteral("--no-install-recommends"), QStringLiteral("install"), path});
    installer->closeWriteChannel();
}

void UpdatesPanel::refreshNodes()
{
    const auto *selected = selectedNode();
    const auto selectedId = selected ? core::uuidToString(selected->id) : QString();
    QHash<QString, QString> previous;
    for (int row = 0; row < m_agents->rowCount(); ++row) {
        const auto *node = m_agents->item(row, 0);
        previous.insert(node->data(Qt::UserRole).toString(), m_agents->item(row, 1)->text());
    }
    const QSignalBlocker blocker(m_agents);
    m_agents->setRowCount(0);
    for (const auto &node : m_workspace.nodeList()) {
        if (node.isLocal)
            continue;
        const auto id = core::uuidToString(node.id);
        const int row = m_agents->rowCount();
        m_agents->insertRow(row);
        auto *item = new QTableWidgetItem(node.displayName);
        item->setData(Qt::UserRole, id);
        m_agents->setItem(row, 0, item);
        m_agents->setItem(row, 1, new QTableWidgetItem(previous.value(id, tr("Not checked"))));
        if (id == selectedId)
            m_agents->selectRow(row);
    }
    if (m_agents->currentRow() < 0 && m_agents->rowCount() > 0)
        m_agents->selectRow(0);
    const int visibleRows = qBound(2, m_agents->rowCount(), 6);
    m_agents->setFixedHeight(m_agents->horizontalHeader()->sizeHint().height()
                            + visibleRows * m_agents->verticalHeader()->defaultSectionSize() + 4);
    updateAgentButtons();
}

const domain::Node *UpdatesPanel::selectedNode() const
{
    const auto *selected = m_agents->item(m_agents->currentRow(), 0);
    return selected ? m_workspace.findNode(core::uuidFromStringOrNil(selected->data(Qt::UserRole).toString()))
                    : nullptr;
}

void UpdatesPanel::updateAgentButtons()
{
    const auto *node = selectedNode();
    const bool ready = node && !node->address.isEmpty() && !node->hostKeyFingerprint.isEmpty()
        && !m_adminAgentBusy && !m_updatingSignedAgent;
    m_updateAgent->setEnabled(ready);
    m_updateSigned->setEnabled(ready);
    m_reinstallAgent->setEnabled(ready);
    m_updateSignedFromFile->setEnabled(ready);
}

void UpdatesPanel::checkAgents()
{
    if (!m_checkAgents->isEnabled())
        return;
    QList<QPair<core::Uuid, std::shared_ptr<const transport::Channel>>> targets;
    for (int row = 0; row < m_agents->rowCount(); ++row) {
        const auto id = core::uuidFromStringOrNil(m_agents->item(row, 0)->data(Qt::UserRole).toString());
        const auto channel = m_workspace.channelForNode(id);
        if (!channel) {
            m_agents->item(row, 1)->setText(tr("Agent connection unavailable"));
            m_agents->item(row, 1)->setToolTip(channel.error().toString());
            continue;
        }
        m_agents->item(row, 1)->setText(tr("Checking…"));
        targets.append({id, *channel});
    }
    if (targets.isEmpty())
        return;
    using Versions = QHash<core::Uuid, QString>;
    auto *watcher = new QFutureWatcher<Versions>(this);
    m_checkAgents->setEnabled(false);
    m_agentActivity->show();
    connect(watcher, &QFutureWatcher<Versions>::finished, this, [this, watcher] {
        const auto versions = watcher->result();
        for (int row = 0; row < m_agents->rowCount(); ++row) {
            const auto id = core::uuidFromStringOrNil(m_agents->item(row, 0)->data(Qt::UserRole).toString());
            if (versions.contains(id)) {
                auto *cell = m_agents->item(row, 1);
                cell->setText(versions.value(id));
                cell->setToolTip(QString());
            }
        }
        m_checkAgents->setEnabled(true);
        m_agentActivity->hide();
        watcher->deleteLater();
    });
    watcher->setFuture(QtConcurrent::run([targets] {
        Versions versions;
        static const QRegularExpression version(QStringLiteral(R"(^[0-9]+\.[0-9]+\.[0-9]+ \(agent revision [0-9]+\)$)"));
        for (const auto &[id, target] : targets) {
            const auto response = target->run(transport::privileged::ctlPath(),
                {QStringLiteral("version")}, {12000, 4096}, false);
            if (!response) {
                versions.insert(id, QObject::tr("Agent unreachable"));
            } else if (response->succeeded() && version.match(response->outputText().trimmed()).hasMatch()) {
                versions.insert(id, response->outputText().trimmed());
            } else if (response->exitCode == 64) {
                versions.insert(id, QObject::tr("Legacy agent (version unavailable)"));
            } else {
                versions.insert(id, QObject::tr("Agent version unavailable"));
            }
        }
        return versions;
    }));
}

void UpdatesPanel::fetchInitialVersions()
{
    if (!m_checkedAgents && m_agents->rowCount() > 0) {
        m_checkedAgents = true;
        checkAgents();
    }
}

void UpdatesPanel::saveInstaller()
{
    const auto path = QFileDialog::getSaveFileName(this, tr("Save Wulfwall agent installer"),
        QStringLiteral("wulfwall-agent-update.sh"), tr("Shell script (*.sh)"));
    if (path.isEmpty())
        return;
    if (const auto result = core::Paths::writePrivateFile(path,
            transport::privileged::agentUpdateInstaller().toUtf8(), QStringLiteral("agent installer"));
        !result) {
        QMessageBox::warning(this, tr("Save agent installer"), result.error().toString());
        return;
    }
    QMessageBox::information(this, tr("Agent installer saved"),
        tr("Copy the script to a node with an existing agent and run it as an administrator with sudo sh."));
}

void UpdatesPanel::updateSignedAgent(bool fromFile)
{
    const auto *selected = selectedNode();
    if (!selected || m_updatingSignedAgent || m_adminAgentBusy)
        return;
    const auto node = *selected;
    QByteArray bundle;
    if (fromFile) {
        const auto path = QFileDialog::getOpenFileName(this, tr("Select a signed agent update"), {},
                                                       tr("Signed agent bundles (*.signed)"));
        if (path.isEmpty())
            return;
        QFile file(path);
        if (!QFileInfo(path).isFile() || !file.open(QIODevice::ReadOnly)) {
            finishSignedAgentUpdate(tr("Could not read the signed agent bundle."), false);
            return;
        }
        bundle = file.read(maxAgentBundleBytes + 1);
        if (bundle.isEmpty() || bundle.size() > maxAgentBundleBytes) {
            finishSignedAgentUpdate(tr("The signed agent bundle is empty or larger than 256 KiB."), false);
            return;
        }
    }
    const auto channel = m_workspace.channelForNode(node);
    if (!channel || !(*channel)->isRemote()) {
        finishSignedAgentUpdate(channel ? tr("Select a remote agent.") : channel.error().toString(), false);
        return;
    }

    m_updatingSignedAgent = true;
    m_signedActivity->show();
    updateAgentButtons();
    m_agentUpdateStatus->setText(tr("Checking whether %1 is ready for signed updates…").arg(node.displayName));
    using Result = core::Result<transport::ProcessResult>;
    auto *watcher = new QFutureWatcher<Result>(this);
    connect(watcher, &QFutureWatcher<Result>::finished, this,
            [this, watcher, name = node.displayName, target = *channel, bundle] {
        const auto result = watcher->result();
        watcher->deleteLater();
        if (!result) {
            finishSignedAgentUpdate(result.error().toString(), false);
            return;
        }
        if (result->exitCode == 1 && !result->timedOut && result->standardError.isEmpty()) {
            finishSignedAgentUpdate(tr("%1 needs one-time setup for signed updates. Open Agent options for the setup guide or update through administrator SSH.")
                                        .arg(name), false);
            return;
        }
        if (!result->succeeded()) {
            finishSignedAgentUpdate(tr("Could not check signed-update setup on %1. %2")
                                        .arg(name, result->errorText().trimmed().left(650)), false);
            return;
        }
        if (bundle.isEmpty())
            downloadSignedAgentRelease(name, target);
        else
            sendSignedAgentUpdate(name, target, bundle);
    });
    watcher->setFuture(QtConcurrent::run([target = *channel] {
        return target->run(QStringLiteral("test"), {QStringLiteral("-x"), signedUpdater}, {10000, 4096}, false);
    }));
}

void UpdatesPanel::downloadSignedAgentRelease(const QString &nodeName, const std::shared_ptr<const transport::Channel> &channel)
{
    m_agentUpdateStatus->setText(tr("Checking for a signed agent release for %1…").arg(nodeName));
    auto *releaseReply = get(*m_network, releaseApi);
    limitReply(releaseReply, 1024 * 1024);
    connect(releaseReply, &QNetworkReply::finished, this, [this, releaseReply, nodeName, channel] {
        releaseReply->deleteLater();
        if (releaseReply->error() != QNetworkReply::NoError) {
            finishSignedAgentUpdate(tr("Could not check for a signed agent release. %1").arg(releaseReply->errorString()), false);
            return;
        }
        const auto release = QJsonDocument::fromJson(releaseReply->readAll()).object();
        const auto tag = release.value(QStringLiteral("tag_name")).toString();
        static const QRegularExpression stable(QStringLiteral(R"(^v[0-9]+\.[0-9]+\.[0-9]+$)"));
        if (stable.match(tag).hasMatch()) {
            const auto name = QStringLiteral("wulfwall-agent-%1.signed").arg(tag);
            const auto url = releasePage.toString() + QStringLiteral("/download/") + tag + QLatin1Char('/') + name;
            for (const auto &entry : release.value(QStringLiteral("assets")).toArray()) {
                const auto asset = entry.toObject();
                const auto size = asset.value(QStringLiteral("size")).toInteger();
                if (asset.value(QStringLiteral("name")).toString() != name || size <= 0 || size > maxAgentBundleBytes
                    || asset.value(QStringLiteral("browser_download_url")).toString() != url)
                    continue;
                m_agentUpdateStatus->setText(tr("Downloading the signed agent release for %1…").arg(nodeName));
                auto *bundleReply = get(*m_network, QUrl(url));
                limitReply(bundleReply, maxAgentBundleBytes);
                connect(bundleReply, &QNetworkReply::finished, this, [this, bundleReply, nodeName, channel, size] {
                    const auto bundle = bundleReply->readAll();
                    bundleReply->deleteLater();
                    if (bundleReply->error() != QNetworkReply::NoError || bundle.size() != size) {
                        finishSignedAgentUpdate(tr("Could not download the signed agent release."), false);
                        return;
                    }
                    sendSignedAgentUpdate(nodeName, channel, bundle);
                });
                return;
            }
        }
        finishSignedAgentUpdate(tr("The latest release has no signed agent bundle. Open Agent options to update through administrator SSH or install a local signed bundle."), false);
    });
}

void UpdatesPanel::sendSignedAgentUpdate(const QString &nodeName,
                                         const std::shared_ptr<const transport::Channel> &channel,
                                         const QByteArray &bundle)
{
    m_agentUpdateStatus->setText(tr("Verifying and installing the signed update on %1…").arg(nodeName));
    using Result = core::Result<transport::ProcessResult>;
    auto *watcher = new QFutureWatcher<Result>(this);
    connect(watcher, &QFutureWatcher<Result>::finished, this, [this, watcher, nodeName] {
        const auto result = watcher->result();
        watcher->deleteLater();
        if (!result) {
            finishSignedAgentUpdate(result.error().toString(), false);
            return;
        }
        if (!result->succeeded()) {
            const auto detail = result->errorText().trimmed().left(650);
            finishSignedAgentUpdate(tr("Agent update on %1 did not complete. %2").arg(nodeName, detail), false);
            return;
        }
        finishSignedAgentUpdate(tr("Updated the agent on %1. %2").arg(nodeName, result->outputText().simplified().left(500)), true);
    });
    watcher->setFuture(QtConcurrent::run([channel, bundle] {
        return channel->runWithInput(QStringLiteral("sudo"),
            {QStringLiteral("-n"), signedUpdater, QStringLiteral("install")},
            bundle, {60000, 16384}, false);
    }));
}

void UpdatesPanel::finishSignedAgentUpdate(const QString &message, bool success)
{
    m_updatingSignedAgent = false;
    m_signedActivity->hide();
    updateAgentButtons();
    m_agentUpdateStatus->setText(message);
    if (success)
        checkAgents();
}

void UpdatesPanel::updateAgent(bool reinstall)
{
    const auto *selected = selectedNode();
    if (!selected || m_adminAgentBusy || m_updatingSignedAgent)
        return;
    const auto node = *selected;
    const auto title = reinstall ? tr("Reinstall agent") : tr("Update agent");
    const auto knownHosts = application::NodeBootstrap::knownHostsPathFor(node.id);
    if (!QFileInfo(knownHosts).isFile()) {
        QMessageBox::warning(this, title, tr("The selected node has no pinned SSH host key file."));
        return;
    }
    if (reinstall) {
        QMessageBox confirm(QMessageBox::Question, tr("Reinstall agent on %1").arg(node.displayName),
            tr("Back up and replace the agent helpers on %1 with %2? The firewall rules and the agent's SSH setup stay in place.")
                .arg(node.displayName, transport::privileged::agentVersion()), QMessageBox::Cancel, this);
        confirm.setTextFormat(Qt::PlainText);
        auto *reinstallButton = confirm.addButton(tr("Reinstall agent"), QMessageBox::AcceptRole);
        confirm.setDefaultButton(QMessageBox::Cancel);
        confirm.exec();
        if (confirm.clickedButton() != reinstallButton)
            return;
    }
    const auto nodes = m_workspace.nodeList();
    const auto identity = chooseAdministratorSshIdentity(this, nodes, node, true);
    if (!identity)
        return;
    auto terminal = QStandardPaths::findExecutable(QStringLiteral("konsole"));
    QStringList options;
    if (!terminal.isEmpty()) {
        options << QStringLiteral("--separate");
    } else {
        terminal = QStandardPaths::findExecutable(QStringLiteral("x-terminal-emulator"));
    }
    if (terminal.isEmpty()) {
        QMessageBox::warning(this, title, tr("Install a terminal emulator to start the administrator SSH session."));
        return;
    }
    const auto directory = std::make_shared<QTemporaryDir>(QStringLiteral("/tmp/wulfwall-agent.XXXXXX"));
    if (!directory->isValid()) {
        QMessageBox::warning(this, title, directory->errorString());
        return;
    }
    const auto path = directory->path() + QStringLiteral("/update-via-ssh.sh");
    const auto mode = reinstall ? transport::privileged::AgentInstallMode::Reinstall
                                : transport::privileged::AgentInstallMode::Update;
    const auto installer = transport::privileged::agentUpdateInstaller(mode).toUtf8();
    const auto savedInstaller = core::Paths::writePrivateFile(directory->path() + QStringLiteral("/agent-update.sh"),
                                                              installer, QStringLiteral("agent installer"));
    const auto launcher = agentLauncher(node, identity->user, identity->path, directory->path(), installer);
    const auto savedLauncher = core::Paths::writePrivateFile(path, launcher.toUtf8(), QStringLiteral("agent launcher"));
    if (!savedInstaller || !savedLauncher) {
        QMessageBox::warning(this, title, savedInstaller ? savedLauncher.error().toString()
                                                                      : savedInstaller.error().toString());
        return;
    }

    auto *process = new QProcess(this);
    m_adminAgentBusy = true;
    m_signedActivity->show();
    m_agentUpdateStatus->setText(tr("Follow the administrator prompts for %1 in the terminal.").arg(node.displayName));
    updateAgentButtons();
    connect(process, &QProcess::finished, this, [this, process, directory] {
        m_adminAgentBusy = false;
        m_signedActivity->hide();
        m_agentUpdateStatus->setText(tr("Administrator session closed. Checking agent versions."));
        updateAgentButtons();
        checkAgents();
        process->deleteLater();
    });
    connect(process, &QProcess::errorOccurred, this, [this, process, title](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            QMessageBox::warning(this, title, process->errorString());
            m_adminAgentBusy = false;
            m_signedActivity->hide();
            m_agentUpdateStatus->setText(tr("Could not open the administrator terminal."));
            updateAgentButtons();
            process->deleteLater();
        }
    });
    options << QStringLiteral("-e") << QStringLiteral("/bin/sh") << path;
    process->start(terminal, options);
}

} // namespace ww::gui
