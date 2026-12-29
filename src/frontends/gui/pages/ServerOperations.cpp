// SPDX-License-Identifier: MIT
#include "pages/ServerOperations.h"

#include "application/NodeBootstrap.h"
#include "gui/GuiSettings.h"
#include "gui/GuiTask.h"

#include <QCheckBox>
#include <QComboBox>
#include <QCoreApplication>
#include <QDialogButtonBox>
#include <QFileInfo>
#include <QFontDatabase>
#include <QFutureWatcher>
#include <QFormLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QSpinBox>
#include <QStandardPaths>
#include <QTimer>
#include <QTextCursor>
#include <QTableWidget>
#include <QVBoxLayout>

namespace ww::gui {
namespace {

using Channel = std::shared_ptr<const transport::Channel>;
QString tr(const char *text)
{
    return QCoreApplication::translate("ServerOperations", text);
}

core::Result<QString> read(const transport::Channel &target, const QString &program,
                           const QStringList &arguments)
{
    const auto result = target.run(program, arguments, {10000, 1024 * 1024}, false);
    if (!result)
        return std::unexpected(result.error());
    if (!result->succeeded()) {
        auto error = result->errorText().trimmed().left(500);
        if (error.isEmpty())
            error = tr("%1 exited with status %2. Check the node and its read permissions.")
                .arg(program).arg(result->exitCode);
        return core::fail(core::ErrorCode::IoFailure, error);
    }
    auto output = QString::fromUtf8(result->standardOutput);
    if (result->truncated)
        output += tr("\n[Output capped at 1 MiB. Narrow the query.]");
    return output;
}

QPlainTextEdit *outputPane()
{
    auto *pane = new QPlainTextEdit;
    pane->setReadOnly(true);
    pane->setLineWrapMode(QPlainTextEdit::NoWrap);
    pane->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    return pane;
}

bool serviceName(const QString &unit)
{
    static const QRegularExpression allowed(QStringLiteral(R"(^[A-Za-z0-9_:][A-Za-z0-9_.:@-]*\.service$)"));
    return allowed.match(unit).hasMatch();
}

void runServiceAction(QWidget *parent, const domain::Node &node, const QString &selectedUnit,
                      bool userScope)
{
    QDialog dialog(parent);
    dialog.setWindowTitle(tr("Manage service on %1").arg(node.displayName));
    auto *layout = new QFormLayout(&dialog);
    auto *unit = new QLineEdit(selectedUnit);
    layout->addRow(tr("Service unit"), unit);
    auto *action = new QComboBox;
    action->addItem(tr("Choose an action"));
    action->addItem(tr("Start"), QStringLiteral("start"));
    action->addItem(tr("Stop"), QStringLiteral("stop"));
    action->addItem(tr("Restart"), QStringLiteral("restart"));
    action->addItem(tr("Reload"), QStringLiteral("reload"));
    action->addItem(tr("Enable at boot"), QStringLiteral("enable"));
    action->addItem(tr("Disable at boot"), QStringLiteral("disable"));
    layout->addRow(tr("Action"), action);
    const auto currentUser = qEnvironmentVariable("USER");
    auto *user = new QLineEdit(currentUser);
    if (!node.isLocal)
        layout->addRow(tr("SSH login"), user);
    auto *userService = new QCheckBox(tr("Use the login account’s user service manager"));
    userService->setChecked(userScope);
    auto *sudo = new QCheckBox(tr("Elevate with sudo as the login account"));
    sudo->setChecked(true);
    sudo->setDisabled(userScope);
    layout->addRow(userService);
    layout->addRow(sudo);
    QObject::connect(userService, &QCheckBox::toggled, sudo, &QCheckBox::setDisabled);
    auto *note = new QLabel(tr("The terminal prompts for your SSH password, one-time code or sudo password as needed."));
    note->setWordWrap(true);
    layout->addRow(note);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel);
    auto *run = buttons->addButton(tr("Review and run…"), QDialogButtonBox::ActionRole);
    layout->addRow(buttons);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    QObject::connect(run, &QPushButton::clicked, &dialog, [&] {
        const auto login = user->text().trimmed();
        const auto targetUnit = unit->text().trimmed();
        const auto verb = action->currentData().toString();
        static const QRegularExpression loginPattern(QStringLiteral(R"(^[A-Za-z_][A-Za-z0-9_.-]*$)"));
        if (!serviceName(targetUnit) || verb.isEmpty()
            || (!node.isLocal && !loginPattern.match(login).hasMatch())) {
            QMessageBox::warning(&dialog, tr("Manage service"), tr("Enter a service unit and login, and choose an action."));
            return;
        }
        QStringList command;
        if (!userService->isChecked() && sudo->isChecked())
            command << QStringLiteral("sudo") << QStringLiteral("--");
        command << QStringLiteral("systemctl") << QStringLiteral("--no-pager");
        if (userService->isChecked())
            command << QStringLiteral("--user");
        command << verb << QStringLiteral("--") << targetUnit;
        if (!node.isLocal) {
            const auto pin = application::NodeBootstrap::knownHostsPathFor(node.id);
            if (node.hostKeyFingerprint.isEmpty() || !QFileInfo(pin).isFile()) {
                QMessageBox::warning(&dialog, tr("Manage service"), tr("Connect the agent to pin this node’s SSH key first."));
                return;
            }
            QStringList ssh{QStringLiteral("ssh"), QStringLiteral("-F"), QStringLiteral("/dev/null"),
                QStringLiteral("-tt"), QStringLiteral("-o"), QStringLiteral("StrictHostKeyChecking=yes"),
                QStringLiteral("-o"), QStringLiteral("GlobalKnownHostsFile=/dev/null"),
                QStringLiteral("-o"), QStringLiteral("UserKnownHostsFile=%1").arg(pin),
                QStringLiteral("-o"), QStringLiteral("UpdateHostKeys=no"),
                QStringLiteral("-p"), QString::number(node.sshPort == 0 ? 22 : node.sshPort)};
            if (!node.proxyJump.isEmpty())
                ssh << QStringLiteral("-J") << node.proxyJump;
            ssh << QStringLiteral("--") << (login + QLatin1Char('@') + node.address)
                << transport::shellQuoteCommand(command);
            command = ssh;
        }
        if (QMessageBox::question(&dialog, tr("Confirm service action"),
                tr("%1 %2 on %3 as %4? This can interrupt services or access to the node.")
                    .arg(action->currentText(), targetUnit, node.displayName, login),
                QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
            return;
        auto terminal = QStandardPaths::findExecutable(QStringLiteral("konsole"));
        QStringList args;
        if (terminal.isEmpty())
            terminal = QStandardPaths::findExecutable(QStringLiteral("x-terminal-emulator"));
        else
            args << QStringLiteral("--separate");
        args << QStringLiteral("-e") << QStringLiteral("/bin/sh") << QStringLiteral("-c")
             << QStringLiteral("\"$@\"; code=$?; printf '\\nExit status %s. Press Enter to close. ' \"$code\"; read -r line; exit \"$code\"")
             << QStringLiteral("wulfwall-service");
        args += command;
        if (terminal.isEmpty() || !QProcess::startDetached(terminal, args)) {
            QMessageBox::warning(&dialog, tr("Manage service"), tr("Could not open a terminal for the authenticated action."));
            return;
        }
        dialog.accept();
    });
    dialog.exec();
}

} // namespace

void showSystemMonitor(application::Workspace &workspace, const core::Uuid &nodeId, QWidget *parent)
{
    const auto node = workspace.findNode(nodeId);
    if (!node)
        return;
    const auto channel = workspace.channelForNode(nodeId);
    if (!channel) {
        QMessageBox::warning(parent, tr("System monitor"), channel.error().toString());
        return;
    }
    QDialog dialog(parent);
    dialog.setWindowTitle(tr("System monitor on %1").arg(node->displayName));
    dialog.resize(780, 600);
    auto *layout = new QVBoxLayout(&dialog);
    auto *summary = new QLabel;
    summary->setTextFormat(Qt::PlainText);
    summary->setWordWrap(true);
    summary->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    auto *summaryRow = new QHBoxLayout;
    auto *activity = new ActivityIndicator;
    activity->hide();
    summaryRow->addWidget(activity, 0, Qt::AlignTop);
    summaryRow->addWidget(summary, 1);
    layout->addLayout(summaryRow);
    auto *processes = new QTableWidget(0, 5);
    processes->setHorizontalHeaderLabels({tr("PID"), tr("User"), tr("CPU %"), tr("Memory %"), tr("Process")});
    processes->horizontalHeader()->setStretchLastSection(true);
    processes->verticalHeader()->hide();
    processes->setEditTriggers(QAbstractItemView::NoEditTriggers);
    processes->setSelectionBehavior(QAbstractItemView::SelectRows);
    layout->addWidget(processes, 1);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    auto *reload = buttons->addButton(tr("Refresh"), QDialogButtonBox::ActionRole);
    layout->addWidget(buttons);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    auto *autoRefresh = new QCheckBox(tr("Refresh every 5 seconds"));
    layout->insertWidget(layout->count() - 1, autoRefresh);
    auto *timer = new QTimer(&dialog);
    timer->setInterval(5000);
    auto *watcher = new QFutureWatcher<core::Result<QString>>(&dialog);
    const auto refresh = [=, target = *channel] {
        if (watcher->isRunning())
            return;
        reload->setEnabled(false);
        activity->show();
        if (summary->text().isEmpty())
            summary->setText(tr("Reading current system activity…"));
        watcher->setFuture(QtConcurrent::run([target] {
            return read(*target, QStringLiteral("sh"), {QStringLiteral("-c"),
                QStringLiteral("LC_ALL=C; export LC_ALL; uptime; free -h; printf '\n--processes--\n'; "
                               "ps -eo pid,user,pcpu,pmem,comm --sort=-pcpu | head -n 101")});
        }));
    };
    QObject::connect(watcher, &QFutureWatcher<core::Result<QString>>::finished, &dialog, [=] {
        reload->setEnabled(true);
        activity->hide();
        const auto data = watcher->result();
        if (!data) {
            summary->setText(data.error().toString());
            processes->setRowCount(0);
            return;
        }
        const auto marker = QStringLiteral("\n--processes--\n");
        const auto split = data->indexOf(marker);
        if (split < 0)
            return;
        summary->setText(data->left(split).trimmed());
        processes->setRowCount(0);
        const auto lines = data->mid(split + marker.size()).split(QLatin1Char('\n'), Qt::SkipEmptyParts);
        static const QRegularExpression spaces(QStringLiteral("\\s+"));
        for (const auto &line : lines.mid(1)) {
            const auto cells = line.trimmed().split(spaces, Qt::SkipEmptyParts);
            if (cells.size() < 5)
                continue;
            const int row = processes->rowCount();
            processes->insertRow(row);
            for (int col = 0; col < 4; ++col)
                processes->setItem(row, col, new QTableWidgetItem(cells.at(col)));
            processes->setItem(row, 4, new QTableWidgetItem(cells.mid(4).join(QLatin1Char(' '))));
        }
    });
    QObject::connect(autoRefresh, &QCheckBox::toggled, &dialog, [=](bool enabled) {
        if (enabled)
            timer->start();
        else
            timer->stop();
    });
    QObject::connect(timer, &QTimer::timeout, &dialog, refresh);
    QObject::connect(reload, &QPushButton::clicked, &dialog, refresh);
    QTimer::singleShot(0, &dialog, refresh);
    dialog.exec();
}

void showServiceManager(application::Workspace &workspace, const core::Uuid &nodeId, QWidget *parent)
{
    const auto *selected = workspace.findNode(nodeId);
    if (!selected)
        return;
    const auto node = *selected;
    const auto channel = workspace.channelForNode(nodeId);
    if (!channel) {
        QMessageBox::warning(parent, tr("Services"), channel.error().toString());
        return;
    }
    QDialog dialog(parent);
    dialog.setWindowTitle(tr("Services on %1").arg(node.displayName));
    dialog.resize(880, 570);
    auto *layout = new QVBoxLayout(&dialog);
    auto *filters = new QHBoxLayout;
    auto *scope = new QComboBox;
    scope->addItem(tr("System services"), false);
    scope->addItem(tr("User services · connected account"), true);
    filters->addWidget(scope);
    auto *filter = new QLineEdit;
    filter->setPlaceholderText(tr("Filter by name, state or description"));
    filters->addWidget(filter, 1);
    layout->addLayout(filters);
    auto *services = new QTableWidget(0, 5);
    services->setHorizontalHeaderLabels({tr("Unit"), tr("Active"), tr("State"), tr("Unit file"), tr("Description")});
    services->horizontalHeader()->setStretchLastSection(true);
    services->setColumnWidth(0, 240);
    services->verticalHeader()->hide();
    services->setEditTriggers(QAbstractItemView::NoEditTriggers);
    services->setSelectionBehavior(QAbstractItemView::SelectRows);
    layout->addWidget(services, 1);
    auto *status = new QLabel;
    status->setTextFormat(Qt::PlainText);
    status->setWordWrap(true);
    layout->addWidget(status);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    auto *reload = buttons->addButton(tr("Refresh"), QDialogButtonBox::ActionRole);
    auto *manage = buttons->addButton(tr("Manage service…"), QDialogButtonBox::ActionRole);
    layout->addWidget(buttons);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    const auto applyFilter = [&] {
        for (int row = 0; row < services->rowCount(); ++row) {
            QString entry;
            for (int col = 0; col < services->columnCount(); ++col)
                entry += services->item(row, col)->text() + QLatin1Char(' ');
            services->setRowHidden(row, !entry.contains(filter->text(), Qt::CaseInsensitive));
        }
    };
    const auto refresh = [&] {
        const auto data = runGuiTask(&dialog, tr("Reading services…"),
            [target = *channel, user = scope->currentData().toBool()] {
                QStringList args{QStringLiteral("--plain"), QStringLiteral("--no-pager"),
                                 QStringLiteral("--no-legend"), QStringLiteral("--type=service")};
                if (user)
                    args.append(QStringLiteral("--user"));
                return std::pair{
                    read(*target, QStringLiteral("systemctl"), args + QStringList{QStringLiteral("list-units"),
                                                                                 QStringLiteral("--all")}),
                    read(*target, QStringLiteral("systemctl"), args + QStringList{QStringLiteral("list-unit-files")})};
            });
        services->setRowCount(0);
        static const QRegularExpression spaces(QStringLiteral(R"(\s+)"));
        QMap<QString, QStringList> rows;
        if (data.second) {
            for (const auto &line : data.second->split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
                const auto cells = line.trimmed().split(spaces, Qt::SkipEmptyParts);
                if (cells.size() >= 2 && serviceName(cells.first()))
                    rows.insert(cells.at(0), {cells.at(0), {}, {}, cells.at(1), {}});
            }
        }
        if (data.first) {
            for (const auto &line : data.first->split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
                const auto cells = line.trimmed().split(spaces, Qt::SkipEmptyParts);
                if (cells.size() < 4 || !serviceName(cells.first()))
                    continue;
                const auto name = cells.first();
                const auto fileState = rows.value(name).value(3);
                rows.insert(name, {name, cells.at(2), cells.at(3), fileState,
                                   cells.mid(4).join(QLatin1Char(' '))});
            }
        }
        for (const auto &cells : std::as_const(rows)) {
            const int row = services->rowCount();
            services->insertRow(row);
            for (int col = 0; col < services->columnCount(); ++col)
                services->setItem(row, col, new QTableWidgetItem(cells.at(col)));
        }
        QStringList notes{tr("Services · %1").arg(services->rowCount())};
        if (!data.first)
            notes.append(data.first.error().toString());
        if (!data.second)
            notes.append(data.second.error().toString());
        status->setText(notes.join(QLatin1Char('\n')));
        applyFilter();
    };
    QObject::connect(filter, &QLineEdit::textChanged, &dialog, applyFilter);
    QObject::connect(scope, &QComboBox::activated, &dialog, refresh);
    QObject::connect(reload, &QPushButton::clicked, &dialog, refresh);
    QObject::connect(manage, &QPushButton::clicked, &dialog, [&] {
        const int row = services->currentRow();
        const auto *item = row >= 0 && !services->isRowHidden(row) ? services->item(row, 0) : nullptr;
        runServiceAction(&dialog, node, item ? item->text() : QString(), scope->currentData().toBool());
    });
    QTimer::singleShot(0, &dialog, refresh);
    dialog.exec();
}

QWidget *createServerLogs(application::Workspace &workspace, const core::Uuid &nodeId, QWidget *parent)
{
    auto *page = new QWidget(parent);
    auto *layout = new QVBoxLayout(page);
    auto *controls = new QHBoxLayout;
    layout->addLayout(controls);
    auto *source = new QComboBox;
    source->setAccessibleName(tr("Log source"));
    controls->addWidget(source, 1);
    auto *add = new QPushButton(tr("Add log file…"));
    controls->addWidget(add);
    auto *remove = new QPushButton(tr("Remove source"));
    controls->addWidget(remove);
    auto *lines = new QSpinBox;
    lines->setRange(25, 3000);
    lines->setValue(200);
    lines->setSuffix(tr(" lines"));
    lines->setAccessibleName(tr("Maximum lines"));
    controls->addWidget(lines);
    auto *reload = new QPushButton(tr("Read logs"));
    controls->addWidget(reload);
    auto *unit = new QLineEdit;
    unit->setPlaceholderText(tr("Journal unit filter, for example apache2.service"));
    layout->addWidget(unit);
    auto *status = new QLabel;
    status->setTextFormat(Qt::PlainText);
    status->setWordWrap(true);
    layout->addWidget(status);
    auto *pane = outputPane();
    layout->addWidget(pane, 1);
    const auto settingsKey = QStringLiteral("serverLogs/") + core::uuidToString(nodeId);
    const auto paths = guiSettings().value(settingsKey).toStringList();
    const auto updateSources = [=](const QStringList &values, const QString &select) {
        source->clear();
        source->addItem(tr("System journal"), QString());
        for (const auto &path : values)
            source->addItem(path, path);
        source->setCurrentIndex(qMax(0, source->findData(select)));
    };
    QObject::connect(source, &QComboBox::currentIndexChanged, page, [=] {
        const bool journal = source->currentData().toString().isEmpty();
        unit->setVisible(journal);
        remove->setEnabled(!journal);
        pane->clear();
        status->clear();
    });
    updateSources(paths, {});
    QObject::connect(add, &QPushButton::clicked, page, [=] {
        bool ok = false;
        const auto path = QInputDialog::getText(page, tr("Add log file"), tr("Absolute path on the selected node"),
                                               QLineEdit::Normal, QStringLiteral("/var/log/"), &ok).trimmed();
        if (!ok)
            return;
        if (!path.startsWith(QLatin1Char('/')) || path.contains(QChar::Null)) {
            QMessageBox::warning(page, tr("Add log file"), tr("Enter an absolute file path."));
            return;
        }
        auto settings = guiSettings();
        auto values = settings.value(settingsKey).toStringList();
        if (!values.contains(path))
            values.append(path);
        settings.setValue(settingsKey, values);
        updateSources(values, path);
    });
    QObject::connect(remove, &QPushButton::clicked, page, [=] {
        auto settings = guiSettings();
        auto values = settings.value(settingsKey).toStringList();
        values.removeAll(source->currentData().toString());
        settings.setValue(settingsKey, values);
        updateSources(values, {});
    });
    QObject::connect(reload, &QPushButton::clicked, page, [=, &workspace] {
        const auto target = workspace.channelForNode(nodeId);
        if (!target) {
            status->setText(target.error().toString());
            return;
        }
        const auto file = source->currentData().toString();
        const auto selectedUnit = unit->text().trimmed();
        if (file.isEmpty() && !selectedUnit.isEmpty() && !serviceName(selectedUnit)) {
            status->setText(tr("Enter one literal service unit such as apache2.service."));
            return;
        }
        const auto count = QString::number(lines->value());
        const auto result = runGuiTask(page, tr("Reading logs…"), [target = *target, file, selectedUnit, count] {
            if (!file.isEmpty()) {
                return read(*target, QStringLiteral("sh"), {QStringLiteral("-c"),
                    QStringLiteral("test -f \"$1\" && test -r \"$1\" || { echo 'Cannot read this regular file' >&2; exit 1; }; exec tail -n \"$2\" -- \"$1\""),
                    QStringLiteral("wulfwall-log"), file, count});
            }
            QStringList args{QStringLiteral("--no-pager"), QStringLiteral("--output=short-iso"),
                             QStringLiteral("--lines"), count};
            if (!selectedUnit.isEmpty())
                args << QStringLiteral("--unit") << selectedUnit;
            return read(*target, QStringLiteral("journalctl"), args);
        });
        if (result) {
            pane->setPlainText(*result);
            pane->moveCursor(QTextCursor::End);
            status->setText(tr("Showing the latest accessible entries."));
        } else {
            pane->clear();
            status->setText(result.error().toString());
        }
    });
    return page;
}

} // namespace ww::gui
