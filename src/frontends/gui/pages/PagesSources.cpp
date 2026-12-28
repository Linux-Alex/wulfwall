// SPDX-License-Identifier: MIT
#include "pages/Pages.h"
#include "pages/CaddyDraft.h"
#include "DiscoverySources.h"
#include "GuiTask.h"

#include <QTimer>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QDir>
#include <QFormLayout>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QTableWidget>
#include <QVBoxLayout>

namespace ww::gui {
namespace {

bool validContainerName(const QString &container)
{
    static const QRegularExpression name(QStringLiteral("^[A-Za-z0-9][A-Za-z0-9_.-]*$"));
    return name.match(container).hasMatch();
}

QString browseConfig(QWidget *parent, const transport::Channel &target,
                     const QString &container, QString path)
{
    QDialog picker(parent);
    picker.setWindowTitle(QObject::tr("Browse configuration files"));
    picker.resize(580, 490);
    auto *layout = new QVBoxLayout(&picker);
    const auto initialDirectory = container.isEmpty() ? QStringLiteral("/srv") : QStringLiteral("/");
    auto *location = new QLineEdit(path.isEmpty() ? initialDirectory : path);
    location->setAccessibleName(QObject::tr("Directory path"));
    layout->addWidget(location);
    auto *entries = new QListWidget;
    layout->addWidget(entries);
    auto *hint = new QLabel;
    hint->setTextFormat(Qt::PlainText);
    hint->setWordWrap(true);
    layout->addWidget(hint);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Open | QDialogButtonBox::Cancel);
    layout->addWidget(buttons);
    QString chosen;
    const auto list = [&] {
        path = QDir::cleanPath(location->text().trimmed());
        entries->clear();
        if (!path.startsWith(QLatin1Char('/'))) {
            hint->setText(QObject::tr("Enter an absolute directory path."));
            return;
        }
        location->setText(path);
        const auto result = runGuiTask(&picker, QObject::tr("Reading directory…"), [&] {
            const auto directoryListing = QStringLiteral(
                "[ -d \"$1\" ] && [ -r \"$1\" ] || exit 1; "
                "for item in \"$1\"/* \"$1\"/.[!.]* \"$1\"/..?*; do "
                "if [ -d \"$item\" ]; then type=d; elif [ -f \"$item\" ]; then type=f; else continue; fi; "
                "printf '%s\\t%s\\n' \"$type\" \"${item##*/}\"; done");
            const QStringList args{QStringLiteral("-c"), directoryListing, QStringLiteral("wulfwall-list"), path};
            return container.isEmpty()
                ? target.run(QStringLiteral("sh"), args, {10000, 256 * 1024}, false)
                : target.run(QStringLiteral("docker"), QStringList{QStringLiteral("exec"),
                    container, QStringLiteral("sh")} + args, {10000, 256 * 1024}, true);
        });
        if (!result || !result->succeeded()) {
            hint->setText(QObject::tr("This directory could not be listed. You can enter a file path directly in the source form."));
            return;
        }
        hint->clear();
        auto *up = new QListWidgetItem(QStringLiteral(".."), entries);
        up->setData(Qt::UserRole, true);
        for (const auto &line : result->outputText().split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
            const QString name = line.mid(2);
            if (name.isEmpty() || name.contains(QLatin1Char('/')))
                continue;
            const bool directory = line.startsWith(QStringLiteral("d\t"));
            if (directory || line.startsWith(QStringLiteral("f\t"))) {
                auto *item = new QListWidgetItem(name, entries);
                item->setData(Qt::UserRole, directory);
            }
        }
        entries->sortItems();
    };
    const auto open = [&](QListWidgetItem *item) {
        if (!item)
            return;
        const auto selected = QDir::cleanPath(path + QLatin1Char('/') + item->text());
        if (item->data(Qt::UserRole).toBool()) {
            location->setText(selected);
            list();
        } else {
            chosen = selected;
            picker.accept();
        }
    };
    QObject::connect(location, &QLineEdit::returnPressed, &picker, list);
    QObject::connect(entries, &QListWidget::itemDoubleClicked, &picker, open);
    QObject::connect(buttons, &QDialogButtonBox::accepted, &picker, [&] { open(entries->currentItem()); });
    QObject::connect(buttons, &QDialogButtonBox::rejected, &picker, &QDialog::reject);
    QTimer::singleShot(0, &picker, list);
    return picker.exec() == QDialog::Accepted ? chosen : QString();
}

} // namespace

void DiscoveryPage::manageDiscoverySources()
{
    const auto nodeId = m_nodeId;
    if (nodeId.isNull())
        return;
    auto options = discoverySources(nodeId);
    QDialog dialog(this);
    auto *layout = new QVBoxLayout(&dialog);
    auto *entries = new QListWidget;
    layout->addWidget(entries);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    auto *add = buttons->addButton(tr("Add…"), QDialogButtonBox::ActionRole);
    auto *remove = buttons->addButton(tr("Remove"), QDialogButtonBox::ActionRole);
    layout->addWidget(buttons);
    const bool vpn = m_section == PageId::Vpn;
    dialog.setWindowTitle(vpn ? tr("WireGuard containers") : tr("Connected proxies"));
    dialog.resize(640, 380);
    const auto update = [&] {
        entries->clear();
        if (vpn) {
            entries->addItems(options.wireGuardContainers);
        } else {
            for (const auto &source : options.proxySources) {
                entries->addItem(tr("%1 · %2").arg(source.name, source.container.isEmpty()
                    ? source.path : source.container + QStringLiteral(":") + source.path));
            }
        }
    };
    const auto edit = [&](int row) {
        QDialog form(&dialog);
        form.setWindowTitle(vpn ? tr("Connect a WireGuard container") : tr("Connect a proxy configuration"));
        auto *fields = new QFormLayout(&form);
        auto *container = new QComboBox;
        container->setEditable(true);
        if (!vpn)
            container->addItem(QString());
        if (const auto discovered = m_workspace.discovery().containers(nodeId)) {
            for (const auto &entry : *discovered)
                container->addItem(entry.name);
        }
        auto *software = new QComboBox;
        software->addItem(tr("Caddy"), QStringLiteral("caddy"));
        software->addItem(tr("Apache"), QStringLiteral("apache2"));
        auto *label = new QLineEdit;
        auto *path = new QLineEdit;
        if (!vpn) {
            auto *browse = new QPushButton(tr("Browse…"));
            auto *pathRow = new QHBoxLayout;
            pathRow->addWidget(path, 1);
            pathRow->addWidget(browse);
            fields->addRow(tr("Software"), software);
            fields->addRow(tr("Instance name"), label);
            fields->addRow(tr("Configuration file"), pathRow);
            connect(browse, &QPushButton::clicked, &form, [this, nodeId, &form, path, container] {
                const auto target = container->currentText().trimmed();
                if (!target.isEmpty() && !validContainerName(target)) {
                    QMessageBox::warning(&form, tr("Browse configuration"), tr("Enter a valid Docker container name."));
                    return;
                }
                const auto channel = m_workspace.channelForNode(nodeId);
                if (!channel) {
                    QMessageBox::warning(&form, tr("Browse configuration"), channel.error().toString());
                    return;
                }
                const auto selected = browseConfig(&form, **channel, target,
                                                   QFileInfo(path->text()).path() == QStringLiteral(".")
                                                       ? QString() : QFileInfo(path->text()).path());
                if (!selected.isEmpty())
                    path->setText(selected);
            });
        }
        fields->addRow(vpn ? tr("Docker container") : tr("Docker container (optional)"), container);
        if (row >= 0) {
            if (vpn) {
                container->setCurrentText(options.wireGuardContainers.at(row));
            } else {
                const auto &previous = options.proxySources.at(row);
                software->setCurrentIndex(software->findData(previous.software));
                label->setText(previous.name);
                path->setText(previous.path);
                container->setCurrentText(previous.container);
            }
        } else {
            container->setCurrentText(QString());
        }
        auto *actions = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
        fields->addRow(actions);
        connect(actions, &QDialogButtonBox::rejected, &form, &QDialog::reject);
        connect(actions, &QDialogButtonBox::accepted, &form, [&] {
            const auto target = container->currentText().trimmed();
            if ((vpn || !target.isEmpty()) && !validContainerName(target)) {
                QMessageBox::warning(&form, tr("Discovery source"), tr("Enter a valid Docker container name."));
                return;
            }
            if (vpn) {
                if (row >= 0)
                    options.wireGuardContainers[row] = target;
                else if (!options.wireGuardContainers.contains(target))
                    options.wireGuardContainers.append(target);
            } else {
                const auto file = path->text().trimmed();
                const auto kind = software->currentData().toString();
                if (!file.startsWith(QLatin1Char('/')) || label->text().trimmed().isEmpty()
                    || (kind == QStringLiteral("apache2") && !target.isEmpty())) {
                    QMessageBox::warning(&form, tr("Discovery source"),
                        tr("Enter a name and absolute configuration file path. Registered Apache files use the host."));
                    return;
                }
                const discovery::ProxySource source{kind, label->text().trimmed(), QDir::cleanPath(file), target};
                if (row >= 0)
                    options.proxySources[row] = source;
                else
                    options.proxySources.append(source);
            }
            form.accept();
        });
        if (form.exec() == QDialog::Accepted)
            update();
    };
    connect(add, &QPushButton::clicked, &dialog, [&] { edit(-1); });
    connect(entries, &QListWidget::itemDoubleClicked, &dialog, [&] { edit(entries->currentRow()); });
    connect(remove, &QPushButton::clicked, &dialog, [&] {
        const int row = entries->currentRow();
        if (row < 0)
            return;
        if (vpn)
            options.wireGuardContainers.removeAt(row);
        else
            options.proxySources.removeAt(row);
        update();
    });
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    update();
    if (dialog.exec() == QDialog::Accepted) {
        saveDiscoverySources(nodeId, options);
        emit discoverRequested(nodeId);
    }
}

void DiscoveryPage::showProxySource(int row)
{
    const auto *site = m_table->item(row, 0);
    if (!site)
        return;
    const auto kind = site->data(Qt::UserRole + 2).toString();
    const auto path = site->data(Qt::UserRole + 3).toString();
    if (kind == QStringLiteral("apache2") && path.startsWith(QStringLiteral("/etc/apache2/sites-enabled/"))) {
        openApacheSite(row);
        return;
    }
    const auto container = site->data(Qt::UserRole + 1).toString();
    if (!container.isEmpty() && !validContainerName(container))
        return;
    const auto channel = m_workspace.channelForNode(m_nodeId);
    if (!channel) {
        QMessageBox::warning(this, tr("Proxy configuration"), channel.error().toString());
        return;
    }
    const auto content = runGuiTask(this, tr("Reading configuration…"), [channel, container, path]()
        -> core::Result<QString> {
        if (container.isEmpty())
            return (*channel)->readTextFile(path, 2 * 1024 * 1024, false);
        const auto result = (*channel)->run(QStringLiteral("docker"),
            {QStringLiteral("exec"), container, QStringLiteral("cat"), QStringLiteral("--"), path},
            {10000, 2 * 1024 * 1024}, true);
        if (!result || !result->succeeded() || result->truncated)
            return core::fail(core::ErrorCode::IoFailure, QStringLiteral("Could not read the file from the container."));
        return result->outputText();
    });
    if (!content) {
        QMessageBox::warning(this, tr("Proxy configuration"), content.error().toString());
        return;
    }
    if (kind == QStringLiteral("caddy") && !path.endsWith(QStringLiteral(".json"), Qt::CaseInsensitive)) {
        editCaddyDraft(this, *channel, path, container, site->data(Qt::UserRole + 4).toStringList(), *content);
        return;
    }
    QDialog dialog(this);
    dialog.setWindowTitle(path);
    dialog.resize(820, 600);
    auto *layout = new QVBoxLayout(&dialog);
    auto *text = new QPlainTextEdit(*content);
    text->setReadOnly(true);
    layout->addWidget(text);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);
    dialog.exec();
}

} // namespace ww::gui
