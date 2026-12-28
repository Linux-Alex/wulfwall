// SPDX-License-Identifier: MIT
#include "FirewallReview.h"
#include "GuiTask.h"

#include "compiler/CompiledArtifact.h"
#include "compiler/ConfigDiff.h"
#include "database/DeploymentRepository.h"
#include "deployment/NftablesBackend.h"

#include <QDateTime>
#include <QDialogButtonBox>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTabWidget>
#include <QVBoxLayout>

namespace ww::gui {
namespace {

struct RulesetCapture {
    QString text;
    QString managed;
    QString inventory;
    QDateTime readAt;
};

core::Result<RulesetCapture> readRuleset(const transport::Channel &target)
{
    const auto json = target.run(QStringLiteral("nft"),
        {QStringLiteral("-j"), QStringLiteral("list"), QStringLiteral("ruleset")},
        {15000, 8 * 1024 * 1024}, true);
    if (!json || !json->succeeded() || json->truncated)
        return core::fail(core::ErrorCode::IoFailure,
                          QStringLiteral("Cannot read the nftables ruleset. Check access on the selected node."));
    const auto document = QJsonDocument::fromJson(json->standardOutput).object();
    const auto tables = document.value(QStringLiteral("nftables"));
    if (!tables.isArray())
        return core::fail(core::ErrorCode::ParseFailure, QStringLiteral("Invalid nftables inventory."));
    RulesetCapture snapshot;
    snapshot.readAt = QDateTime::currentDateTimeUtc();
    QStringList inventory;
    QStringList managed;
    for (const auto &entry : tables.toArray()) {
        const auto table = entry.toObject().value(QStringLiteral("table")).toObject();
        if (table.isEmpty())
            continue;
        const auto family = table.value(QStringLiteral("family")).toString();
        const auto name = table.value(QStringLiteral("name")).toString();
        const auto key = family + QLatin1Char(' ') + name;
        QString owner = QStringLiteral("Unmanaged / source unknown");
        if (deployment::NftablesBackend::ownedTables().contains(key)) {
            owner = QStringLiteral("Wulfwall");
            const auto body = target.run(QStringLiteral("nft"),
                {QStringLiteral("list"), QStringLiteral("table"), family, name},
                {15000, 4 * 1024 * 1024}, true);
            if (!body || !body->succeeded() || body->truncated)
                return core::fail(core::ErrorCode::IoFailure,
                                  QStringLiteral("Could not read all Wulfwall tables. Retry the snapshot."));
            managed.append(body->outputText().trimmed());
        } else if (name.startsWith(QStringLiteral("docker"), Qt::CaseInsensitive)) {
            owner = QStringLiteral("Docker (table name)");
        } else if (name.startsWith(QStringLiteral("ufw"), Qt::CaseInsensitive)) {
            owner = QStringLiteral("UFW (table name)");
        } else if (name == QStringLiteral("firewalld")) {
            owner = QStringLiteral("firewalld (table name)");
        }
        inventory.append(key + QStringLiteral(" · ") + owner);
    }
    for (const auto &entry : tables.toArray()) {
        const auto chain = entry.toObject().value(QStringLiteral("chain")).toObject();
        const auto name = chain.value(QStringLiteral("name")).toString();
        QString owner;
        if (name.startsWith(QStringLiteral("docker"), Qt::CaseInsensitive))
            owner = QStringLiteral("Docker (chain name)");
        else if (name.startsWith(QStringLiteral("ufw"), Qt::CaseInsensitive))
            owner = QStringLiteral("UFW (chain name)");
        if (!owner.isEmpty())
            inventory.append(QStringLiteral("  %1 %2 / %3 · %4").arg(
                chain.value(QStringLiteral("family")).toString(),
                chain.value(QStringLiteral("table")).toString(), name, owner));
    }
    snapshot.managed = managed.join(QLatin1Char('\n'));
    snapshot.inventory = inventory.join(QLatin1Char('\n'));
    snapshot.text = QString::fromUtf8(QJsonDocument(document).toJson());
    return snapshot;
}

} // namespace

void showFirewallReview(application::Workspace &workspace, const core::Uuid &nodeId, QWidget *parent)
{
    const auto *node = workspace.findNode(nodeId);
    if (!node)
        return;
    const auto nodeName = node->displayName;
    QDialog dialog(parent);
    dialog.setWindowTitle(QObject::tr("Firewall rules on %1").arg(nodeName));
    dialog.resize(1040, 710);
    auto *layout = new QVBoxLayout(&dialog);
    auto *status = new QLabel(QObject::tr("Read the running rules to compare them with this workspace."));
    status->setTextFormat(Qt::PlainText);
    status->setWordWrap(true);
    layout->addWidget(status);
    auto *tabs = new QTabWidget;
    const auto pane = [tabs](const QString &title) {
        auto *text = new QPlainTextEdit;
        text->setReadOnly(true);
        text->setLineWrapMode(QPlainTextEdit::NoWrap);
        tabs->addTab(text, title);
        return text;
    };
    auto *difference = pane(QObject::tr("Draft vs running"));
    auto *deployed = pane(QObject::tr("Last recorded deployment"));
    auto *running = pane(QObject::tr("Running tables"));
    auto *raw = pane(QObject::tr("Running JSON"));
    layout->addWidget(tabs, 1);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    auto *read = buttons->addButton(QObject::tr("Read running rules"), QDialogButtonBox::ActionRole);
    layout->addWidget(buttons);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    QObject::connect(read, &QPushButton::clicked, &dialog, [&] {
        difference->clear();
        deployed->clear();
        running->clear();
        raw->clear();
        const auto target = workspace.channelForNode(nodeId);
        if (!target) {
            status->setText(target.error().toString());
            return;
        }
        const auto snapshot = runGuiTask(&dialog, QObject::tr("Reading running firewall rules…"), [target] {
            return readRuleset(**target);
        });
        if (!snapshot) {
            status->setText(snapshot.error().toString());
            return;
        }
        running->setPlainText(snapshot->inventory);
        raw->setPlainText(snapshot->text);
        QStringList findings{QObject::tr("Snapshot %1").arg(snapshot->readAt.toLocalTime().toString(Qt::ISODate))};
        db::DeploymentRepository repository(workspace.database());
        const auto last = repository.lastSuccessful(nodeId);
        QString artifactText;
        if (last) {
            QFile artifact(last->artifactPath);
            if (artifact.open(QIODevice::ReadOnly) && artifact.size() <= 8 * 1024 * 1024)
                artifactText = QString::fromUtf8(artifact.readAll());
            deployed->setPlainText(QObject::tr("Revision %1 · %2\n%3\n\n%4")
                .arg(last->revisionNumber).arg(last->finishedAt.toLocalTime().toString(Qt::ISODate),
                     last->message, artifactText.isEmpty() ? QObject::tr("Saved artifact unavailable.") : artifactText));
        } else {
            deployed->setPlainText(QObject::tr("No successful deployment is recorded in this workspace."));
        }
        using Backend = deployment::NftablesBackend;
        if (!artifactText.isEmpty()) {
            if (Backend::normaliseRulesetText(artifactText) == Backend::normaliseRulesetText(snapshot->managed))
                findings.append(QObject::tr("Managed tables match the saved artifact."));
            else if (Backend::recordedRulesAreRunning(artifactText, snapshot->managed))
                findings.append(QObject::tr("Rule markers match. Compare the rendered rules for semantic changes."));
            else
                findings.append(QObject::tr("Drift detected in managed rule markers."));
        }
        const domain::Policy *access = workspace.policy().nodeId == nodeId
            && workspace.policy().kind == domain::PolicyKind::Access ? &workspace.policy()
            : workspace.policyForNode(domain::PolicyKind::Access, nodeId);
        const auto *nat = workspace.policyForNode(domain::PolicyKind::Nat, nodeId);
        auto context = workspace.compileContext();
        context.nodeName = nodeName;
        context.revisionNumber = access ? access->revisionNumber : 0;
        context.managementSources.clear();
        context.managementPort = 0;
        const auto draft = compiler::compileArtifact(access, nat, workspace.objectIndex(), context);
        if (draft) {
            const auto diff = compiler::ConfigDiff::unified(Backend::normaliseRulesetText(snapshot->managed),
                                                            Backend::normaliseRulesetText(draft->content));
            difference->setPlainText(diff.text.isEmpty() ? QObject::tr("The draft matches the running managed tables.")
                                                      : diff.text);
        } else {
            difference->setPlainText(draft.error().toString());
        }
        status->setText(findings.join(QStringLiteral(" · ")));
    });
    dialog.exec();
}

} // namespace ww::gui
