// Wulfwall — Apache virtual host and module management dialogs.
// SPDX-License-Identifier: MIT
#include "pages/Pages.h"

#include "discovery/ApacheConfig.h"
#include "transport/ApacheManagementHelper.h"
#include <QCheckBox>
#include <QComboBox>
#include <QCryptographicHash>
#include <QDialogButtonBox>
#include <QEventLoop>
#include <QFormLayout>
#include <QFontDatabase>
#include <QFutureWatcher>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProgressDialog>
#include <QScrollArea>
#include <QSignalBlocker>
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

void DiscoveryPage::manageApacheSites()
{
    const auto nodeId = m_nodeId;
    const auto *node = m_workspace.findNode(nodeId);
    if (!node)
        return;
    const auto nodeName = node->displayName;
    const auto channel = m_workspace.channelForNode(nodeId);
    if (!channel) {
        QMessageBox::warning(this, tr("Apache sites"), channel.error().toString());
        return;
    }

    QDialog dialog(this);
    dialog.setWindowTitle(tr("Apache sites on %1").arg(nodeName));
    dialog.resize(780, 485);
    auto *layout = new QVBoxLayout(&dialog);
    auto *instancePicker = new QComboBox;
    instancePicker->setAccessibleName(tr("Apache instance"));
    layout->addWidget(instancePicker);
    auto *status = new QLabel;
    status->setTextFormat(Qt::PlainText);
    status->setWordWrap(true);
    layout->addWidget(status);
    auto *table = new QTableWidget(0, 3);
    table->setHorizontalHeaderLabels({tr("Configuration"), tr("State"), tr("Full path")});
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    table->setColumnWidth(0, 175);
    table->setColumnWidth(1, 120);
    table->setColumnWidth(2, 400);
    table->verticalHeader()->hide();
    layout->addWidget(table, 1);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    auto *create = buttons->addButton(tr("Add configuration…"), QDialogButtonBox::ActionRole);
    auto *toggle = buttons->addButton(tr("Enable"), QDialogButtonBox::ActionRole);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);

    QJsonArray instances;
    const auto updateToggle = [table, toggle] {
        const auto *site = table->item(table->currentRow(), 0);
        toggle->setEnabled(site && site->data(Qt::UserRole).toBool());
        toggle->setText(site && site->data(Qt::UserRole + 1).toBool()
                            ? QObject::tr("Disable…") : QObject::tr("Enable…"));
    };
    const auto selectedInstance = [instancePicker, &instances] {
        const auto index = instancePicker->currentIndex();
        return index >= 0 ? instances.at(index).toObject() : QJsonObject{};
    };
    const auto populate = [=, &instances, this] {
        table->setRowCount(0);
        const auto entry = selectedInstance();
        const auto error = entry.value(QStringLiteral("error")).toString();
        create->setEnabled(!entry.isEmpty() && error.isEmpty());
        status->setText(!error.isEmpty() ? error : instances.isEmpty()
                            ? tr("No managed Apache instances were found on this node.") : QString());
        for (const auto &value : entry.value(QStringLiteral("sites")).toArray()) {
            const auto site = value.toObject();
            const bool available = site.value(QStringLiteral("available")).toBool();
            const bool enabled = site.value(QStringLiteral("enabled")).toBool();
            const int row = table->rowCount();
            table->insertRow(row);
            auto *name = new QTableWidgetItem(site.value(QStringLiteral("name")).toString());
            name->setData(Qt::UserRole, available);
            name->setData(Qt::UserRole + 1, enabled);
            table->setItem(row, 0, name);
            table->setItem(row, 1, new QTableWidgetItem(enabled ? tr("Enabled") : tr("Available only")));
            const auto path = site.value(QStringLiteral("path")).toString();
            auto *pathItem = new QTableWidgetItem(path);
            pathItem->setToolTip(path);
            table->setItem(row, 2, pathItem);
        }
        updateToggle();
    };
    const auto refreshSites = [&, target = *channel] {
        const auto response = apacheTask(&dialog, tr("Reading Apache instances and sites…"), [target] {
            return apacheRequest(*target, {{QStringLiteral("action"), QStringLiteral("sites")}});
        });
        if (!response) {
            QMessageBox::warning(&dialog, tr("Apache sites"), response.error().toString());
            return false;
        }
        const auto previous = instancePicker->currentData();
        const QSignalBlocker blocker(instancePicker);
        instances = response->value(QStringLiteral("instances")).toArray();
        instancePicker->clear();
        for (const auto &value : instances) {
            const auto entry = value.toObject();
            instancePicker->addItem(tr("%1 · %2").arg(entry.value(QStringLiteral("name")).toString(),
                                                       entry.value(QStringLiteral("root")).toString()),
                                    entry.value(QStringLiteral("id")).toString());
        }
        instancePicker->setCurrentIndex(std::max(0, instancePicker->findData(previous)));
        populate();
        return true;
    };
    if (!refreshSites())
        return;
    connect(instancePicker, &QComboBox::currentIndexChanged, &dialog, populate);
    connect(table, &QTableWidget::itemSelectionChanged, &dialog, updateToggle);

    bool changed = false;
    const auto submit = [&, target = *channel](QJsonObject request) {
        request.insert(QStringLiteral("instance"), instancePicker->currentData().toString());
        const auto response = apacheTask(&dialog, tr("Updating Apache site…"), [target, request] {
            return apacheRequest(*target, request);
        });
        if (response) {
            changed = true;
            m_workspace.recordAudit(QStringLiteral("node"),
                                    QStringLiteral("apache.") + request.value(QStringLiteral("action")).toString(),
                                    nodeName, QStringLiteral("ok"),
                                    response->value(QStringLiteral("path")).toString());
        } else {
            QMessageBox::warning(&dialog, tr("Apache site update"), response.error().toString());
        }
        // A failed activation can leave a new, disabled file in sites-available.
        refreshSites();
    };
    connect(create, &QPushButton::clicked, &dialog, [&] {
        QDialog form(&dialog);
        form.setWindowTitle(tr("Add Apache configuration"));
        auto *fields = new QFormLayout(&form);
        auto *where = new QLabel(instancePicker->currentText());
        where->setTextFormat(Qt::PlainText);
        fields->addRow(tr("Instance"), where);
        auto *file = new QLineEdit;
        auto *host = new QLineEdit;
        auto *upstream = new QLineEdit;
        file->setPlaceholderText(QStringLiteral("example.conf"));
        host->setPlaceholderText(QStringLiteral("example.org"));
        upstream->setPlaceholderText(QStringLiteral("http://127.0.0.1:8080/"));
        fields->addRow(tr("Configuration name"), file);
        fields->addRow(tr("Public hostname"), host);
        fields->addRow(tr("Upstream URL"), upstream);
        auto *enabled = new QCheckBox(tr("Enable the site and reload Apache"));
        fields->addRow(QString(), enabled);
        auto *actions = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        auto *save = actions->button(QDialogButtonBox::Ok);
        save->setText(tr("Create site"));
        save->setEnabled(false);
        for (auto *input : {file, host, upstream}) {
            connect(input, &QLineEdit::textChanged, &form, [=] {
                save->setEnabled(!file->text().trimmed().isEmpty() && !host->text().trimmed().isEmpty()
                                 && !upstream->text().trimmed().isEmpty());
            });
        }
        fields->addRow(actions);
        connect(actions, &QDialogButtonBox::accepted, &form, &QDialog::accept);
        connect(actions, &QDialogButtonBox::rejected, &form, &QDialog::reject);
        if (form.exec() != QDialog::Accepted)
            return;
        auto name = file->text().trimmed();
        if (!name.endsWith(QStringLiteral(".conf")))
            name += QStringLiteral(".conf");
        submit({{QStringLiteral("action"), QStringLiteral("create-site")},
                {QStringLiteral("site"), name}, {QStringLiteral("enabled"), enabled->isChecked()},
                {QStringLiteral("hostname"), host->text().trimmed()},
                {QStringLiteral("upstream"), upstream->text().trimmed()}});
    });
    connect(toggle, &QPushButton::clicked, &dialog, [&] {
        const auto *site = table->item(table->currentRow(), 0);
        if (!site || !site->data(Qt::UserRole).toBool())
            return;
        const auto name = site->text();
        const bool enable = !site->data(Qt::UserRole + 1).toBool();
        const auto prompt = enable ? tr("Enable %1 and reload Apache on %2?")
                                   : tr("Disable %1 and reload Apache on %2?");
        if (QMessageBox::question(&dialog, tr("Change Apache site state"), prompt.arg(name, nodeName),
                                  QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel)
            != QMessageBox::Yes)
            return;
        submit({{QStringLiteral("action"), QStringLiteral("site-state")},
                {QStringLiteral("site"), name}, {QStringLiteral("enabled"), enable}});
    });
    dialog.exec();
    if (changed)
        emit discoverRequested(nodeId);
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
