// SPDX-License-Identifier: MIT
#include "pages/ServerOperations.h"

#include "gui/ActivityIndicator.h"
#include "gui/GuiTask.h"

#include <QCheckBox>
#include <QCoreApplication>
#include <QDialogButtonBox>
#include <QFontDatabase>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMessageBox>
#include <QPushButton>
#include <QSet>
#include <QTimer>
#include <QTreeWidget>

namespace ww::gui {
namespace {

QString tr(const char *text)
{
    return QCoreApplication::translate("ProcessMonitor", text);
}

const auto sampleScript = QStringLiteral(R"PY(
import json, os, subprocess, sys
from pathlib import Path

def output(args):
    return subprocess.check_output(args, text=True, errors="replace", timeout=4,
                                   env=dict(os.environ, LC_ALL="C")).strip()

paths = sys.argv[1] == "paths"
rows = []
listing = output(["ps", "-eo", "pid=,user=,pcpu=,pmem=", "--sort=-pcpu"])
for line in listing.splitlines()[:2000]:
    pid, user, cpu, memory = line.split()
    proc = Path("/proc") / pid
    try:
        stat = (proc / "stat").read_text(errors="replace")
        close = stat.rindex(")")
        name = stat[stat.index("(") + 1:close]
        fields = stat[close + 2:].split()
        parent = int(fields[1])
        start = fields[19]
    except (OSError, ValueError, IndexError):
        continue
    executable = ""
    if paths:
        try:
            executable = os.readlink(proc / "exe")
        except OSError:
            pass
    rows.append({"pid": int(pid), "parent": parent, "start": start, "user": user,
                 "cpu": float(cpu), "memory": float(memory), "name": name, "exe": executable})
print(json.dumps({"summary": output(["uptime"]) + "\n" + output(["free", "-h"]),
                  "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                  "processes": rows, "limited": len(listing.splitlines()) > 2000,
                  "pidfd": hasattr(os, "pidfd_open")}, ensure_ascii=True))
)PY");

const auto signalScript = QStringLiteral(R"PY(
import os, signal, sys
from pathlib import Path

pid = int(sys.argv[1])
expected_start, expected_boot, mode = sys.argv[2:5]
if pid <= 1 or mode not in ("TERM", "KILL"):
    sys.exit("Invalid process or signal")
if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
    sys.exit("Process actions need Linux pidfds and Python 3.9 or later")
try:
    descriptor = os.pidfd_open(pid)
    try:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        stat = (Path("/proc") / str(pid) / "stat").read_text(errors="replace")
        if boot != expected_boot or stat[stat.rindex(")") + 2:].split()[19] != expected_start:
            sys.exit("The process changed since it was sampled. Refresh and select it again.")
        signal.pidfd_send_signal(descriptor, getattr(signal, "SIG" + mode))
    finally:
        os.close(descriptor)
except ProcessLookupError:
    sys.exit("The process has already exited")
except PermissionError:
    sys.exit("The connected account cannot signal this process")
except (OSError, IndexError, ValueError) as error:
    sys.exit(str(error))
)PY");

enum ProcessColumn { Name, Pid, Parent, User, Cpu, Memory, Executable, ColumnCount };
enum ProcessRole { IdentityRole = Qt::UserRole, StartRole, BootsRole };

core::Result<QJsonObject> readProcesses(const transport::Channel &target, bool fullPaths)
{
    const auto response = target.run(QStringLiteral("python3"),
        {QStringLiteral("-I"), QStringLiteral("-c"), sampleScript,
         fullPaths ? QStringLiteral("paths") : QStringLiteral("names")},
        {12000, 2 * 1024 * 1024}, false);
    if (!response)
        return std::unexpected(response.error());
    if (!response->succeeded() || response->truncated)
        return core::fail(core::ErrorCode::IoFailure,
                          tr("Could not read the process inventory. %1").arg(response->errorText().trimmed().left(500)));
    const auto inventory = QJsonDocument::fromJson(response->standardOutput).object();
    if (!inventory.value(QStringLiteral("processes")).isArray())
        return core::fail(core::ErrorCode::ParseFailure, tr("The node returned an invalid process inventory."));
    return inventory;
}

} // namespace

void showSystemMonitor(application::Workspace &workspace, const core::Uuid &nodeId, QWidget *parent)
{
    const auto *selected = workspace.findNode(nodeId);
    if (!selected) {
        QMessageBox::information(parent, tr("System monitor"), tr("Choose a firewall node first."));
        return;
    }
    const auto node = *selected;
    const auto channel = workspace.channelForNode(nodeId);
    if (!channel) {
        QMessageBox::warning(parent, tr("System monitor"), channel.error().toString());
        return;
    }

    QDialog dialog(parent);
    dialog.setWindowTitle(tr("System monitor on %1").arg(node.displayName));
    dialog.resize(1040, 660);
    auto *layout = new QVBoxLayout(&dialog);
    auto *heading = new QHBoxLayout;
    auto *indicator = new ActivityIndicator;
    indicator->hide();
    auto *summary = new QLabel;
    summary->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    summary->setTextFormat(Qt::PlainText);
    summary->setWordWrap(true);
    heading->addWidget(indicator, 0, Qt::AlignTop);
    heading->addWidget(summary, 1);
    layout->addLayout(heading);

    auto *viewControls = new QHBoxLayout;
    auto *showTree = new QCheckBox(tr("Process tree"));
    auto *showPaths = new QCheckBox(tr("Executable paths"));
    auto *autoRefresh = new QCheckBox(tr("Refresh every 5 seconds"));
    viewControls->addWidget(showTree);
    viewControls->addWidget(showPaths);
    viewControls->addWidget(autoRefresh);
    viewControls->addStretch();
    layout->addLayout(viewControls);
    auto *processes = new QTreeWidget;
    processes->setColumnCount(ColumnCount);
    processes->setHeaderLabels({tr("Process"), tr("PID"), tr("Parent"), tr("User"), tr("CPU %"),
                                tr("Memory %"), tr("Executable path")});
    processes->setColumnWidth(Name, 260);
    processes->setColumnWidth(Pid, 80);
    processes->setColumnWidth(Parent, 80);
    processes->setColumnWidth(User, 110);
    processes->setColumnWidth(Cpu, 75);
    processes->setColumnWidth(Memory, 90);
    processes->header()->setSectionResizeMode(QHeaderView::Interactive);
    processes->setSortingEnabled(true);
    processes->sortItems(Cpu, Qt::DescendingOrder);
    processes->setUniformRowHeights(true);
    layout->addWidget(processes, 1);
    auto *status = new QLabel;
    status->setWordWrap(true);
    status->setTextFormat(Qt::PlainText);
    layout->addWidget(status);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    auto *reload = buttons->addButton(tr("Refresh"), QDialogButtonBox::ActionRole);
    auto *terminate = buttons->addButton(tr("Terminate…"), QDialogButtonBox::ActionRole);
    auto *kill = buttons->addButton(tr("Force kill…"), QDialogButtonBox::DestructiveRole);
    layout->addWidget(buttons);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);

    auto *watcher = new QFutureWatcher<core::Result<QJsonObject>>(&dialog);
    QJsonObject sample;
    const auto updateActions = [&] {
        const auto *item = processes->currentItem();
        const int selectedPid = item ? item->data(Pid, Qt::DisplayRole).toInt() : 0;
        const bool available = sample.value(QStringLiteral("pidfd")).toBool() && selectedPid > 1
            && (!node.isLocal || selectedPid != QCoreApplication::applicationPid());
        terminate->setEnabled(available);
        kill->setEnabled(available);
    };
    QObject::connect(processes, &QTreeWidget::currentItemChanged, &dialog, updateActions);
    const auto render = [&] {
        const auto *previous = processes->currentItem();
        const auto previousKey = previous ? previous->data(Name, IdentityRole).toString() : QString();
        QSet<QString> collapsed;
        for (QTreeWidgetItemIterator it(processes); *it; ++it) {
            if ((*it)->childCount() > 0 && !(*it)->isExpanded())
                collapsed.insert((*it)->data(Name, IdentityRole).toString());
        }
        const int sortColumn = processes->sortColumn();
        const auto sortOrder = processes->header()->sortIndicatorOrder();
        processes->setSortingEnabled(false);
        processes->clear();
        processes->setRootIsDecorated(showTree->isChecked());
        processes->setColumnHidden(Executable, !showPaths->isChecked());
        QHash<int, QTreeWidgetItem *> byPid;
        QTreeWidgetItem *reselect = nullptr;
        const auto boot = sample.value(QStringLiteral("boot")).toString();
        for (const auto &entry : sample.value(QStringLiteral("processes")).toArray()) {
            const auto row = entry.toObject();
            const int pid = row.value(QStringLiteral("pid")).toInt();
            const auto start = row.value(QStringLiteral("start")).toString();
            auto *item = new QTreeWidgetItem(processes);
            item->setText(Name, row.value(QStringLiteral("name")).toString());
            item->setData(Pid, Qt::DisplayRole, pid);
            item->setData(Parent, Qt::DisplayRole, row.value(QStringLiteral("parent")).toInt());
            item->setText(User, row.value(QStringLiteral("user")).toString());
            item->setData(Cpu, Qt::DisplayRole, row.value(QStringLiteral("cpu")).toDouble());
            item->setData(Memory, Qt::DisplayRole, row.value(QStringLiteral("memory")).toDouble());
            const auto path = row.value(QStringLiteral("exe")).toString();
            item->setText(Executable, path);
            item->setToolTip(Executable, path);
            const auto key = QStringLiteral("%1/%2/%3").arg(boot).arg(pid).arg(start);
            item->setData(Name, IdentityRole, key);
            item->setData(Name, StartRole, start);
            item->setData(Name, BootsRole, boot);
            byPid.insert(pid, item);
            if (key == previousKey)
                reselect = item;
        }
        if (showTree->isChecked()) {
            for (auto *item : std::as_const(byPid)) {
                auto *ancestor = byPid.value(item->data(Parent, Qt::DisplayRole).toInt());
                if (!ancestor)
                    continue;
                auto *cursor = ancestor;
                while (cursor && cursor != item)
                    cursor = cursor->parent();
                if (cursor != item)
                    ancestor->addChild(processes->takeTopLevelItem(processes->indexOfTopLevelItem(item)));
            }
            processes->expandAll();
            for (auto *item : std::as_const(byPid)) {
                if (collapsed.contains(item->data(Name, IdentityRole).toString()))
                    item->setExpanded(false);
            }
        }
        processes->setSortingEnabled(true);
        processes->sortItems(sortColumn, sortOrder);
        if (reselect)
            processes->setCurrentItem(reselect);
        updateActions();
    };
    const auto refresh = [=, target = *channel] {
        if (watcher->isRunning())
            return;
        reload->setEnabled(false);
        indicator->show();
        const bool fullPaths = showPaths->isChecked();
        showPaths->setEnabled(false);
        watcher->setFuture(QtConcurrent::run([target, fullPaths] {
            return readProcesses(*target, fullPaths);
        }));
    };
    QObject::connect(watcher, &QFutureWatcher<core::Result<QJsonObject>>::finished, &dialog, [&] {
        indicator->hide();
        reload->setEnabled(true);
        showPaths->setEnabled(true);
        const auto result = watcher->result();
        if (!result) {
            sample = {};
            summary->setText(result.error().toString());
            render();
            return;
        }
        sample = *result;
        summary->setText(sample.value(QStringLiteral("summary")).toString());
        status->setText(sample.value(QStringLiteral("limited")).toBool()
            ? tr("Showing the 2,000 highest-CPU processes.") : tr("Processes · %1").arg(
                sample.value(QStringLiteral("processes")).toArray().size()));
        render();
    });
    QObject::connect(showTree, &QCheckBox::toggled, &dialog, render);
    QObject::connect(showPaths, &QCheckBox::toggled, &dialog, refresh);
    auto *timer = new QTimer(&dialog);
    timer->setInterval(5000);
    QObject::connect(autoRefresh, &QCheckBox::toggled, &dialog, [timer](bool enabled) {
        if (enabled)
            timer->start();
        else
            timer->stop();
    });
    QObject::connect(timer, &QTimer::timeout, &dialog, refresh);
    QObject::connect(reload, &QPushButton::clicked, &dialog, refresh);

    const auto sendSignal = [&](const QString &mode) {
        const auto *item = processes->currentItem();
        if (!item)
            return;
        const auto pid = item->text(Pid);
        const auto start = item->data(Name, StartRole).toString();
        const auto boot = item->data(Name, BootsRole).toString();
        const auto action = mode == QStringLiteral("TERM") ? tr("Terminate process") : tr("Force kill process");
        const auto choice = QMessageBox::question(&dialog, action,
            tr("Send SIG%1 to %2 (PID %3) on %4?")
                .arg(mode, item->text(Name), pid, node.displayName),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel);
        if (choice != QMessageBox::Yes)
            return;
        const auto result = runGuiTask(&dialog, tr("Sending process signal…"), [target = *channel, pid, start, boot, mode] {
            return target->run(QStringLiteral("python3"),
                {QStringLiteral("-I"), QStringLiteral("-c"), signalScript, pid, start, boot, mode},
                {10000, 16 * 1024}, false);
        });
        if (!result || !result->succeeded()) {
            QMessageBox::warning(&dialog, action, result ? result->errorText().trimmed() : result.error().toString());
            return;
        }
        status->setText(tr("SIG%1 sent to PID %2. Refresh to see its current state.").arg(mode, pid));
    };
    QObject::connect(terminate, &QPushButton::clicked, &dialog, [&] { sendSignal(QStringLiteral("TERM")); });
    QObject::connect(kill, &QPushButton::clicked, &dialog, [&] { sendSignal(QStringLiteral("KILL")); });
    updateActions();
    QTimer::singleShot(0, &dialog, refresh);
    dialog.exec();
}

} // namespace ww::gui
