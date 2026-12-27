// Wulfwall — Apache virtual host and module management dialogs.
// SPDX-License-Identifier: MIT
#include "pages/Pages.h"

#include "discovery/ApacheConfig.h"
#include "transport/ApacheManagementHelper.h"
#include <QCheckBox>
#include <QCryptographicHash>
#include <QDialogButtonBox>
#include <QEventLoop>
#include <QFormLayout>
#include <QFontDatabase>
#include <QFutureWatcher>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProgressDialog>
#include <QScrollArea>
#include <QTextBlock>
#include <QtConcurrentRun>
#include <QFileInfo>
#include <QLabel>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>

#include <algorithm>
#include <type_traits>

namespace ww::gui {
namespace {

template <typename Work>
auto apacheTask(QWidget *parent, const QString &label, Work work)
{
    using Result = std::invoke_result_t<Work>;
    QProgressDialog progress(label, QString(), 0, 0, parent);
    progress.setCancelButton(nullptr);
    progress.setWindowFlag(Qt::WindowCloseButtonHint, false);
    progress.setWindowModality(Qt::WindowModal);
    progress.setMinimumDuration(0);
    QEventLoop loop;
    QFutureWatcher<Result> watcher;
    QObject::connect(&watcher, &QFutureWatcher<Result>::finished, &loop, &QEventLoop::quit);
    watcher.setFuture(QtConcurrent::run(std::move(work)));
    if (!watcher.isFinished()) {
        progress.show();
        loop.exec();
    }
    return watcher.result();
}

core::Result<QJsonObject> apacheRequest(const transport::Channel &channel, const QJsonObject &request)
{
    const auto program = channel.isRemote() ? QStringLiteral("wulfwall-apache")
                                           : transport::privileged::apacheHelperPath();
    const auto input = QJsonDocument(request).toJson(QJsonDocument::Compact);
    const auto result = channel.runWithInput(program, {}, input, {170000, 32 * 1024}, true);
    if (!result)
        return std::unexpected(result.error());
    if (!result->succeeded()) {
        const auto error = result->errorText().trimmed();
        if (error.contains(QStringLiteral("not a Wulfwall tool"))
            || error.contains(QStringLiteral("apache-manage: not found"))) {
            return core::fail(core::ErrorCode::Unsupported,
                              QStringLiteral("This node's Wulfwall agent needs the Apache helper update."));
        }
        return core::fail(core::ErrorCode::IoFailure,
                          error.isEmpty() ? QStringLiteral("Could not run the Apache helper. Upgrade the node agent.")
                                          : error);
    }
    const auto parsed = QJsonDocument::fromJson(result->standardOutput);
    if (!parsed.isObject())
        return core::fail(core::ErrorCode::ParseFailure, QStringLiteral("Invalid response from the Apache helper"));
    return parsed.object();
}

} // namespace

void DiscoveryPage::openApacheSite(int row)
{
    const auto *site = m_table->item(row, 0);
    if (!site || !m_table->item(row, 1) || m_table->item(row, 1)->text() != QStringLiteral("apache2"))
        return;
    const int line = site->data(Qt::UserRole).toInt();
    const QString path = m_table->item(row, 3)->text();
    const QString name = site->text();
    if (line < 1 || !path.startsWith(QStringLiteral("/etc/apache2/sites-enabled/"))) {
        QMessageBox::information(this, tr("Apache site"), tr("Scan the node to load individual Apache sites."));
        return;
    }

    const auto nodeId = m_nodeId;
    const auto channel = m_workspace.channelForNode(nodeId);
    if (!channel) {
        QMessageBox::warning(this, tr("Open Apache site"), channel.error().toString());
        return;
    }
    const auto source = apacheTask(this, tr("Reading Apache configuration…"), [target = *channel, path] {
        return target->readTextFile(path, 256 * 1024, true);
    });
    if (!source) {
        QMessageBox::warning(this, tr("Open Apache site"), source.error().toString());
        return;
    }
    const auto parsed = discovery::parseApacheSites(path, *source);
    const auto current = std::find_if(parsed.cbegin(), parsed.cend(), [line, &name, &path](const auto &item) {
        return item.sourceLine == line && (item.serverNames.isEmpty()
            ? QFileInfo(path).fileName() : item.serverNames.join(QStringLiteral(", "))) == name;
    });
    if (current == parsed.cend()) {
        QMessageBox::information(this, tr("Apache site changed"),
                                 tr("Scan the node to refresh the virtual host before editing."));
        return;
    }

    QDialog editor(this);
    const auto *node = m_workspace.findNode(nodeId);
    const auto nodeName = node ? node->displayName : (*channel)->describe();
    editor.setWindowTitle(tr("Apache site %1 on %2").arg(name, nodeName));
    editor.resize(820, 650);
    auto *layout = new QVBoxLayout(&editor);
    auto *pathLabel = new QLabel(tr("%1, line %2").arg(path).arg(line));
    pathLabel->setTextFormat(Qt::PlainText);
    pathLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    layout->addWidget(pathLabel);
    auto *original = new QPlainTextEdit(*source);
    original->setReadOnly(true);
    original->setLineWrapMode(QPlainTextEdit::NoWrap);
    original->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    QTextCursor cursor(original->document()->findBlockByNumber(line - 1));
    original->setTextCursor(cursor);
    layout->addWidget(original, 1);
    original->centerCursor();

    const auto upstreams = discovery::editableApacheUpstreams(*source, line);
    auto *fields = new QWidget;
    auto *form = new QFormLayout(fields);
    auto *scroll = new QScrollArea;
    scroll->setWidgetResizable(true);
    scroll->setWidget(fields);
    scroll->setMaximumHeight(210);
    layout->addWidget(scroll);
    QList<QLineEdit *> inputs;
    for (const auto &upstream : upstreams) {
        auto *input = new QLineEdit(upstream.url);
        input->setMaxLength(2048);
        auto *label = new QLabel(tr("%1 %2 (%3)").arg(upstream.directive, upstream.match).arg(upstream.line));
        label->setTextFormat(Qt::PlainText);
        form->addRow(label, input);
        inputs.append(input);
    }
    if (upstreams.isEmpty())
        form->addRow(new QLabel(tr("This virtual host has no editable literal ProxyPass upstreams.")));

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    auto *apply = buttons->addButton(tr("Push and apply…"), QDialogButtonBox::ActionRole);
    apply->setEnabled(false);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &editor, &QDialog::reject);
    for (auto *input : inputs) {
        connect(input, &QLineEdit::textChanged, &editor, [apply, &inputs, &upstreams] {
            bool changed = false;
            for (qsizetype i = 0; i < inputs.size(); ++i)
                changed |= inputs.at(i)->text().trimmed() != upstreams.at(i).url;
            apply->setEnabled(changed);
        });
    }
    connect(apply, &QPushButton::clicked, &editor, [&, target = *channel] {
        QJsonArray edits;
        for (qsizetype i = 0; i < inputs.size(); ++i) {
            const auto &old = upstreams.at(i);
            const auto newUrl = inputs.at(i)->text().trimmed();
            if (newUrl != old.url) {
                edits.append(QJsonObject{{QStringLiteral("line"), old.line},
                                         {QStringLiteral("old"), old.url},
                                         {QStringLiteral("new"), newUrl}});
            }
        }
        if (edits.isEmpty()
            || QMessageBox::question(&editor, tr("Apply Apache changes"),
                tr("Update %1 on %2, validate Apache configuration, and gracefully reload the service?")
                    .arg(path, nodeName), QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel)
                != QMessageBox::Yes)
            return;
        const QJsonObject request{
            {QStringLiteral("action"), QStringLiteral("apply-site")},
            {QStringLiteral("site"), QFileInfo(path).fileName()},
            {QStringLiteral("digest"), QString::fromLatin1(
                 QCryptographicHash::hash(source->toUtf8(), QCryptographicHash::Sha256).toHex())},
            {QStringLiteral("edits"), edits},
        };
        const auto result = apacheTask(&editor, tr("Applying Apache configuration…"), [target, request] {
            return apacheRequest(*target, request);
        });
        if (!result) {
            QMessageBox::warning(&editor, tr("Apache apply failed"), result.error().toString());
            return;
        }
        m_workspace.recordAudit(QStringLiteral("node"), QStringLiteral("apache.site.apply"), nodeName,
                                QStringLiteral("ok"), path);
        QMessageBox::information(&editor, tr("Apache reloaded"),
             tr("Backup on %1\n%2").arg(nodeName, result->value(QStringLiteral("backup")).toString()));
        editor.accept();
        emit discoverRequested(nodeId);
    });
    editor.exec();
}

void DiscoveryPage::manageApacheModules()
{
    const auto nodeId = m_nodeId;
    const auto *node = m_workspace.findNode(nodeId);
    if (!node)
        return;
    const auto nodeName = node->displayName;
    const auto channel = m_workspace.channelForNode(nodeId);
    if (!channel) {
        QMessageBox::warning(this, tr("Apache modules"), channel.error().toString());
        return;
    }
    const auto status = apacheTask(this, tr("Reading Apache modules…"), [target = *channel] {
        return apacheRequest(*target, {{QStringLiteral("action"), QStringLiteral("modules")}});
    });
    if (!status) {
        QMessageBox::warning(this, tr("Apache modules"), status.error().toString());
        return;
    }
    QDialog editor(this);
    editor.setWindowTitle(tr("Apache modules on %1").arg(nodeName));
    auto *layout = new QVBoxLayout(&editor);
    QList<QCheckBox *> choices;
    for (const auto &entry : status->value(QStringLiteral("modules")).toArray()) {
        const auto module = entry.toObject();
        const auto name = module.value(QStringLiteral("name")).toString();
        const bool available = module.value(QStringLiteral("available")).toBool();
        const bool enabled = module.value(QStringLiteral("enabled")).toBool();
        auto *check = new QCheckBox(available ? name : tr("%1 (unavailable)").arg(name));
        check->setChecked(enabled);
        check->setEnabled(available && !enabled);
        layout->addWidget(check);
        choices.append(check);
    }
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    auto *apply = buttons->addButton(tr("Enable and reload…"), QDialogButtonBox::ActionRole);
    apply->setEnabled(false);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &editor, &QDialog::reject);
    for (auto *choice : choices) {
        connect(choice, &QCheckBox::toggled, &editor, [apply, &choices] {
            apply->setEnabled(std::any_of(choices.cbegin(), choices.cend(), [](const auto *check) {
                return check->isEnabled() && check->isChecked();
            }));
        });
    }
    connect(apply, &QPushButton::clicked, &editor, [&, target = *channel] {
        QJsonArray names;
        for (const auto *check : choices) {
            if (check->isEnabled() && check->isChecked())
                names.append(check->text());
        }
        if (names.isEmpty() || QMessageBox::question(&editor, tr("Enable Apache modules"),
                tr("Enable the selected modules on %1, validate configuration, and gracefully reload Apache?")
                    .arg(nodeName), QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel)
                != QMessageBox::Yes)
            return;
        const auto result = apacheTask(&editor, tr("Enabling Apache modules…"), [target, names] {
            return apacheRequest(*target, {{QStringLiteral("action"), QStringLiteral("enable-modules")},
                                          {QStringLiteral("modules"), names}});
        });
        if (!result) {
            QMessageBox::warning(&editor, tr("Apache modules"), result.error().toString());
            return;
        }
        m_workspace.recordAudit(QStringLiteral("node"), QStringLiteral("apache.modules.enable"), nodeName,
                                QStringLiteral("ok"), QString::fromUtf8(QJsonDocument(names).toJson(QJsonDocument::Compact)));
        editor.accept();
        emit discoverRequested(nodeId);
    });
    editor.exec();
}

} // namespace ww::gui
