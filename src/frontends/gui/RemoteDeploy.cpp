// SPDX-License-Identifier: MIT
#include "RemoteDeploy.h"
#include "GuiTask.h"

#include "core/Paths.h"
#include "deployment/DeploymentEngine.h"
#include "deployment/NftablesBackend.h"
#include "transport/PrivilegedHelper.h"
#include "transport/SshChannel.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHostAddress>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QSpinBox>
#include <QVBoxLayout>

namespace ww::gui {
namespace {

struct Review {
    deployment::DeploymentReport report;
    QString sshSource;
    int sshPort{0};
};

core::Result<Review> runRemote(const application::Workspace::Options &options,
                                const domain::Node &target, deployment::DeploymentRequest request,
                                const QString &approvedSource = {}, int approvedPort = 0)
{
    auto workspace = application::Workspace::open(options);
    if (!workspace)
        return std::unexpected(workspace.error());
    const auto *node = (*workspace)->findNode(target.id);
    if (!node || node->isLocal || node->address != target.address || node->sshPort != target.sshPort
        || node->hostKeyFingerprint != target.hostKeyFingerprint || node->proxyJump != target.proxyJump
        || node->sshUser != target.sshUser || node->environment != target.environment)
        return core::fail(core::ErrorCode::Conflict, QStringLiteral("The target definition changed. Reopen deployment review."));
    if (const auto status = (*workspace)->selectPolicy(request.policyId); !status)
        return std::unexpected(status.error());
    if ((*workspace)->policy().nodeId != target.id)
        return core::fail(core::ErrorCode::InvalidArgument, QStringLiteral("This policy is not assigned to the target node."));
    const auto revision = (*workspace)->policies().loadRevision(request.revisionId);
    if (!revision)
        return std::unexpected(revision.error());
    const auto frozen = revision->policy();
    if (revision->policyId != request.policyId || !frozen || frozen->nodeId != target.id)
        return core::fail(core::ErrorCode::InvalidArgument, QStringLiteral("Capture a new revision assigned to this firewall."));
    const auto channel = (*workspace)->channelForNode(target.id);
    if (!channel)
        return std::unexpected(channel.error());
    const auto *ssh = dynamic_cast<const transport::SshChannel *>(channel->get());
    if (!ssh)
        return core::fail(core::ErrorCode::InvalidArgument, QStringLiteral("This deployment requires an SSH channel."));
    // A multiplexed session could keep working even if the new rules blocked fresh logins.
    const auto targetChannel = std::make_shared<transport::SshChannel>(ssh->withoutConnectionReuse());
    if (targetChannel->pathKind(transport::privileged::bootHookPath(), false)
            .value_or(transport::Channel::PathKind::Missing) != transport::Channel::PathKind::File)
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("The target needs the Wulfwall persistence hook."));
    const auto connection = targetChannel->run(QStringLiteral("printenv"), {QStringLiteral("SSH_CONNECTION")},
                                            {10000, 4096}, false);
    if (!connection || !connection->succeeded())
        return core::fail(core::ErrorCode::TransportFailure, QStringLiteral("Could not verify the SSH access path on the target."));
    const auto fields = connection->outputText().trimmed().split(
        QRegularExpression(QStringLiteral("\\s+")), Qt::SkipEmptyParts);
    QHostAddress address(fields.value(0));
    const auto port = fields.value(3).toInt();
    if (fields.size() != 4 || address.isNull() || port < 1 || port > 65535)
        return core::fail(core::ErrorCode::ParseFailure, QStringLiteral("The target did not report a valid SSH peer and port."));
    bool mapped = false;
    const auto ipv4 = address.toIPv4Address(&mapped);
    if (mapped)
        address = QHostAddress(ipv4);
    address.setScopeId(QString());
    const auto source = address.toString();
    if (!request.dryRun && (source != approvedSource || port != approvedPort || request.reviewedConfiguration.isEmpty()))
        return core::fail(core::ErrorCode::Conflict, QStringLiteral("The SSH access path changed. Preview the deployment again."));
    request.managementSources = {source};
    request.managementPort = port;
    deployment::NftablesBackend::Options backendOptions;
    backendOptions.channel = targetChannel;
    backendOptions.persistPath = transport::privileged::persistedRulesetPath();
    backendOptions.workDir = core::Paths::artifactsDir() + QStringLiteral("/deployments/")
        + core::uuidToString(target.id);
    deployment::NftablesBackend backend(std::move(backendOptions));
    deployment::DeploymentEngine engine(**workspace, backend);
    return Review{engine.run(request), source, port};
}

} // namespace

bool reviewRemoteDeployment(application::Workspace &workspace, const domain::Node &target, QWidget *parent)
{
    const auto policies = workspace.policies().listRevisions(workspace.policyId());
    if (!policies) {
        QMessageBox::warning(parent, QObject::tr("Remote deployment"), policies.error().toString());
        return false;
    }
    const auto node = target;
    application::Workspace::Options options;
    options.databasePath = workspace.databasePath();
    options.actor = workspace.actor();
    options.seedDemoData = false;
    deployment::DeploymentRequest request;
    request.nodeId = node.id;
    request.policyId = workspace.policyId();
    request.requireApproval = application::Workspace::approvalRequired(node);
    QDialog dialog(parent);
    dialog.setWindowTitle(QObject::tr("Live deployment to %1").arg(node.displayName));
    dialog.resize(970, 710);
    auto *layout = new QVBoxLayout(&dialog);
    auto *form = new QFormLayout;
    auto *revision = new QComboBox;
    for (const auto &entry : *policies) {
        if (request.requireApproval && entry.state != domain::RevisionState::Approved
            && entry.state != domain::RevisionState::Deployed)
            continue;
        revision->addItem(QObject::tr("Revision %1 · %2").arg(entry.number).arg(
            domain::revisionStateTable.labelOf(static_cast<int>(entry.state))), core::uuidToString(entry.id));
    }
    form->addRow(QObject::tr("Revision"), revision);
    auto *timeout = new QSpinBox;
    timeout->setRange(30, 3600);
    timeout->setValue(120);
    timeout->setSuffix(QObject::tr(" seconds"));
    form->addRow(QObject::tr("Rollback timer"), timeout);
    auto *drift = new QCheckBox(QObject::tr("Allow drift from the last recorded deployment"));
    form->addRow(drift);
    auto *confirm = new QLineEdit;
    confirm->setPlaceholderText(node.displayName);
    form->addRow(QObject::tr("Type the firewall name to confirm"), confirm);
    layout->addLayout(form);
    auto *status = new QLabel(revision->count() == 0
        ? QObject::tr("Capture a revision on the Revisions page and approve it for a production firewall.")
        : QObject::tr("Preview reads the firewall and checks the SSH access path. Applying saves a backup and arms rollback."));
    status->setTextFormat(Qt::PlainText);
    status->setWordWrap(true);
    layout->addWidget(status);
    auto *output = new QPlainTextEdit;
    output->setReadOnly(true);
    output->setLineWrapMode(QPlainTextEdit::NoWrap);
    layout->addWidget(output, 1);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    auto *preview = buttons->addButton(QObject::tr("Preview live diff"), QDialogButtonBox::ActionRole);
    auto *apply = buttons->addButton(QObject::tr("Apply to firewall"), QDialogButtonBox::ActionRole);
    layout->addWidget(buttons);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    preview->setEnabled(revision->count() > 0);
    std::optional<Review> approved;
    bool changed = false;
    const auto refresh = [&] {
        apply->setEnabled(approved.has_value() && confirm->text().trimmed() == node.displayName);
    };
    const auto invalidate = [&] {
        if (approved) {
            approved.reset();
            output->clear();
            status->setText(QObject::tr("Preview the current selection before applying."));
        }
        refresh();
    };
    refresh();
    QObject::connect(confirm, &QLineEdit::textChanged, &dialog, refresh);
    QObject::connect(revision, &QComboBox::currentIndexChanged, &dialog, invalidate);
    QObject::connect(timeout, &QSpinBox::valueChanged, &dialog, invalidate);
    QObject::connect(drift, &QCheckBox::toggled, &dialog, invalidate);
    QObject::connect(preview, &QPushButton::clicked, &dialog, [&] {
        invalidate();
        request.dryRun = true;
        request.revisionId = core::uuidFromStringOrNil(revision->currentData().toString());
        request.allowDrift = drift->isChecked();
        request.rollbackTimeoutSeconds = timeout->value();
        request.reviewedConfiguration.clear();
        const auto result = runGuiTask(&dialog, QObject::tr("Reading and validating the deployment preview…"),
            [options, node, request] { return runRemote(options, node, request); });
        if (!result || !result->report.succeeded()) {
            status->setText(result ? result->report.error.toString() : result.error().toString());
            return;
        }
        status->setText(QObject::tr("SSH peer %1 · TCP %2 · Rollback after %3 s · Persist to %4")
            .arg(result->sshSource).arg(result->sshPort).arg(request.rollbackTimeoutSeconds)
            .arg(transport::privileged::persistedRulesetPath()));
        output->setPlainText(result->report.diff.isEmpty() ? QObject::tr("No rule changes.") : result->report.diff);
        approved = *result;
        refresh();
    });
    QObject::connect(apply, &QPushButton::clicked, &dialog, [&] {
        if (!approved || confirm->text().trimmed() != node.displayName)
            return;
        request.dryRun = false;
        request.confirmationPhrase = confirm->text().trimmed();
        request.reviewedConfiguration = approved->report.reviewConfiguration;
        const auto source = approved->sshSource;
        const auto port = approved->sshPort;
        invalidate();
        const auto result = runGuiTask(&dialog, QObject::tr("Applying and verifying firewall rules…"),
            [options, node, request, source, port] { return runRemote(options, node, request, source, port); });
        if (!result) {
            status->setText(result.error().toString());
            return;
        }
        changed = true;
        const auto &report = result->report;
        status->setText(report.succeeded() ? QObject::tr("Deployment verified on %1.").arg(node.displayName)
                                          : report.error.toString());
        auto details = report.stages.join(QLatin1Char('\n'));
        if (!report.backupPath.isEmpty())
            details += QObject::tr("\n\nBackup: %1").arg(report.backupPath);
        output->setPlainText(details);
    });
    dialog.exec();
    return changed;
}

} // namespace ww::gui
