// SPDX-License-Identifier: MIT
#include "pages/Pages.h"
#include "GuiTask.h"
#include "application/NodeBootstrap.h"
#include "core/Paths.h"

#include <QComboBox>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QTableWidget>
#include <QVBoxLayout>

namespace ww::gui {

void NodesPage::addNode()
{
    domain::Node node;
    node.id = core::newUuid();
    node.sshUser = QStringLiteral("wulfwall-agent");
    node.environment = domain::NodeEnvironment::Production;
    editNodeDetails(node, true);
}

void NodesPage::editNode()
{
    const auto *selected = m_table->item(m_table->currentRow(), 0);
    if (!selected)
        return;
    if (const auto *node = m_workspace.findNode(core::uuidFromStringOrNil(selected->data(Qt::UserRole).toString())))
        editNodeDetails(*node, false);
}

void NodesPage::editNodeDetails(domain::Node node, bool creating)
{
    QDialog dialog(this);
    dialog.setWindowTitle(creating ? tr("Add firewall") : tr("Edit firewall"));
    auto *layout = new QFormLayout(&dialog);
    auto *name = new QLineEdit(node.displayName);
    auto *address = new QLineEdit(node.address, &dialog);
    auto *port = new QSpinBox(&dialog);
    port->setRange(1, 65535);
    port->setValue(node.sshPort == 0 ? 22 : node.sshPort);
    auto *environment = new QComboBox;
    for (const auto value : domain::nodeEnvironmentTable.values())
        environment->addItem(domain::nodeEnvironmentTable.labelOf(value), value);
    environment->setCurrentIndex(environment->findData(static_cast<int>(node.environment)));
    layout->addRow(tr("Name"), name);
    if (node.isLocal) {
        address->hide();
        port->hide();
    } else {
        layout->addRow(tr("SSH host or IP"), address);
        layout->addRow(tr("SSH port"), port);
    }
    layout->addRow(tr("Environment"), environment);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    layout->addRow(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    const auto original = node;
    connect(buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        node.displayName = name->text().trimmed();
        if (!node.isLocal) {
            node.address = address->text().trimmed();
            node.sshPort = static_cast<quint16>(port->value());
        }
        node.environment = static_cast<domain::NodeEnvironment>(environment->currentData().toInt());
        if (node.displayName.isEmpty() || (!node.isLocal && node.address.isEmpty())) {
            QMessageBox::warning(&dialog, dialog.windowTitle(), tr("Enter a name and a valid target address."));
            return;
        }
        if (!creating && !node.isLocal && (original.address != node.address || original.sshPort != node.sshPort)) {
            if (QMessageBox::question(&dialog, tr("Change SSH endpoint"),
                tr("Reconnect the agent to verify the new endpoint after saving."),
                QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
                return;
            node.hostKeyFingerprint.clear();
            node.connection = domain::ConnectionState::Unknown;
        }
        const auto status = m_workspace.mutate(
            creating ? QStringLiteral("node.add") : QStringLiteral("node.update"), node.displayName,
            [&] { return creating ? m_workspace.nodes().insert(node) : m_workspace.nodes().update(node); },
            application::WorkspaceChange::Nodes);
        if (!status) {
            QMessageBox::warning(&dialog, dialog.windowTitle(), status.error().toString());
            return;
        }
        dialog.accept();
    });
    if (dialog.exec() != QDialog::Accepted)
        return;
    refresh();
    for (int row = 0; row < m_table->rowCount(); ++row) {
        if (m_table->item(row, 0)->data(Qt::UserRole).toString() == core::uuidToString(node.id)) {
            m_table->selectRow(row);
            break;
        }
    }
}

void NodesPage::connectAgent()
{
    const auto *selected = m_table->item(m_table->currentRow(), 0);
    if (!selected)
        return;
    const auto id = core::uuidFromStringOrNil(selected->data(Qt::UserRole).toString());
    const auto *node = m_workspace.findNode(id);
    if (!node || node->isLocal)
        return;
    domain::Node updated = *node;
    application::BootstrapOptions options;
    options.host = node->address;
    options.port = node->sshPort;
    options.agentUser = node->sshUser.isEmpty() ? QStringLiteral("wulfwall-agent") : node->sshUser;
    options.identityPath = node->identityFile.isEmpty()
        ? application::NodeBootstrap::identityPathFor(id) : node->identityFile;
    options.knownHostsPath = application::NodeBootstrap::knownHostsPathFor(id);
    const auto script = application::NodeBootstrap::createScript(options, {}, nullptr);
    if (!script) {
        QMessageBox::warning(this, tr("Connect agent"), script.error().toString());
        return;
    }
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Connect agent on %1").arg(node->displayName));
    dialog.resize(780, 560);
    auto *layout = new QVBoxLayout(&dialog);
    auto *instructions = new QLabel(tr("Run this script as an administrator on the firewall. It installs the agent and sets up signed updates. Then enter the SSH host key fingerprint it prints."));
    instructions->setWordWrap(true);
    layout->addWidget(instructions);
    auto *preview = new QPlainTextEdit(*script);
    preview->setReadOnly(true);
    layout->addWidget(preview, 1);
    auto *fingerprint = new QLineEdit;
    fingerprint->setPlaceholderText(QStringLiteral("SHA256:…"));
    fingerprint->setAccessibleName(tr("SSH host key fingerprint"));
    layout->addWidget(fingerprint);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel);
    auto *save = buttons->addButton(tr("Save bootstrap script…"), QDialogButtonBox::ActionRole);
    auto *verify = buttons->addButton(tr("Verify connection"), QDialogButtonBox::AcceptRole);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(save, &QPushButton::clicked, &dialog, [&] {
        const auto path = QFileDialog::getSaveFileName(&dialog, tr("Save bootstrap script"),
                                                       QStringLiteral("wulfwall-bootstrap.sh"));
        if (!path.isEmpty()) {
            if (const auto result = core::Paths::writePrivateFile(path, script->toUtf8(), tr("bootstrap script"));
                !result)
                QMessageBox::warning(&dialog, tr("Save bootstrap script"), result.error().toString());
        }
    });
    connect(verify, &QPushButton::clicked, &dialog, [&] {
        const auto expected = fingerprint->text().trimmed();
        if (!expected.startsWith(QStringLiteral("SHA256:")))
            return;
        const auto result = runGuiTask(&dialog, tr("Verifying agent connection…"), [options, expected] {
            return application::NodeBootstrap::finishScript(options, expected);
        });
        if (!result) {
            QMessageBox::warning(&dialog, tr("Connect agent"), result.error().toString());
            return;
        }
        application::NodeBootstrap::applyToNode(options, *result, &updated);
        const auto status = m_workspace.mutate(QStringLiteral("node.connect"), updated.displayName,
            [&] { return m_workspace.nodes().update(updated); }, application::WorkspaceChange::Nodes);
        if (!status) {
            QMessageBox::warning(&dialog, tr("Connect agent"), status.error().toString());
            return;
        }
        dialog.accept();
    });
    if (dialog.exec() == QDialog::Accepted)
        emit discoverRequested(id);
}

} // namespace ww::gui
