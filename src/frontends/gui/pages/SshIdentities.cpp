// SPDX-License-Identifier: MIT
#include "pages/SshIdentities.h"

#include "application/NodeBootstrap.h"
#include "gui/GuiSettings.h"

#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QSet>
#include <QTableWidget>
#include <QVBoxLayout>

#include <algorithm>

namespace ww::gui {
namespace {

enum class IdentityUse { Management, Administrator, Unassigned };

struct IdentityEntry {
    IdentityUse use;
    core::Uuid nodeId;
    QString nodeName;
    AdministratorSshIdentity identity;
};

QString settingsGroup(const domain::Node &node)
{
    return QStringLiteral("updates/agent/") + core::uuidToString(node.id);
}

AdministratorSshIdentity savedIdentity(const domain::Node &node)
{
    auto settings = guiSettings();
    settings.beginGroup(settingsGroup(node));
    return {settings.value(QStringLiteral("user")).toString(), settings.value(QStringLiteral("identityFile")).toString()};
}

bool readableIdentity(const QString &path)
{
    const QFileInfo file(path);
    return file.isFile() && file.isReadable();
}

QString identityLocation(const QString &path)
{
    auto absolutePath = path;
    if (absolutePath.startsWith(QStringLiteral("~/")))
        absolutePath = QDir::home().filePath(absolutePath.sliced(2));
    const QFileInfo file(absolutePath);
    const auto canonical = file.canonicalFilePath();
    return canonical.isEmpty() ? file.absoluteFilePath() : canonical;
}

QList<IdentityEntry> identityEntries(const QList<domain::Node> &nodes)
{
    QList<IdentityEntry> entries;
    QSet<QString> assignedPaths;
    for (const auto &node : nodes) {
        if (node.isLocal)
            continue;
        auto routine = node.identityFile;
        const auto generated = application::NodeBootstrap::identityPathFor(node.id);
        if (routine.isEmpty() && QFileInfo::exists(generated))
            routine = generated;
        if (!routine.isEmpty())
            assignedPaths.insert(identityLocation(routine));
        entries.append({IdentityUse::Management, node.id, node.displayName, {node.sshUser, routine}});

        const auto saved = savedIdentity(node);
        if (saved.user.isEmpty() && saved.path.isEmpty())
            continue;
        if (!saved.path.isEmpty())
            assignedPaths.insert(identityLocation(saved.path));
        entries.append({IdentityUse::Administrator, node.id, node.displayName, saved});
    }

    const QDir sshDirectory(QDir::home().filePath(QStringLiteral(".ssh")));
    static const QRegularExpression defaultKey(QStringLiteral(
        R"(^id_(rsa|ecdsa|ecdsa_sk|ed25519|ed25519_sk|mldsa44_ed25519|mldsa87_ed448)$)"));
    for (const auto &file : sshDirectory.entryList(QDir::Files | QDir::Readable, QDir::Name)) {
        const auto path = sshDirectory.filePath(file);
        if (!defaultKey.match(file).hasMatch() && !QFileInfo::exists(path + QStringLiteral(".pub")))
            continue;
        if (!assignedPaths.contains(identityLocation(path)))
            entries.append({IdentityUse::Unassigned, {}, {}, {{}, path}});
    }
    return entries;
}

} // namespace

std::optional<AdministratorSshIdentity> chooseAdministratorSshIdentity(
    QWidget *parent, const QList<domain::Node> &nodes, const domain::Node &target, bool connectAfterSaving)
{
    const auto saved = savedIdentity(target);
    const auto originalUser = saved.user.isEmpty() ? qEnvironmentVariable("USER") : saved.user;
    QDialog dialog(parent);
    dialog.setWindowTitle(QObject::tr("Administrator SSH for %1").arg(target.displayName));
    dialog.setMinimumWidth(530);
    auto *form = new QFormLayout(&dialog);
    auto *login = new QLineEdit(originalUser);
    form->addRow(QObject::tr("SSH administrator"), login);
    auto *identities = new QComboBox;
    identities->setObjectName(QStringLiteral("AdministratorIdentityChoices"));
    identities->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    identities->setMinimumContentsLength(32);
    form->addRow(QObject::tr("SSH identity"), identities);
    const auto addIdentity = [identities](const QString &label, const QString &path) {
        identities->addItem(label, path);
        identities->setItemData(identities->count() - 1, path, Qt::ToolTipRole);
    };
    addIdentity(QObject::tr("Use default keys and SSH agent"), {});
    if (!saved.path.isEmpty()) {
        const auto name = QFileInfo(saved.path).fileName();
        addIdentity(readableIdentity(saved.path) ? QObject::tr("Saved for %1 · %2").arg(target.displayName, name)
                    : QObject::tr("Saved for %1 · %2 (file unavailable)").arg(target.displayName, name), saved.path);
        identities->setCurrentIndex(1);
    }

    QSet<QString> offered;
    if (!saved.path.isEmpty())
        offered.insert(identityLocation(saved.path));
    for (const auto &entry : identityEntries(nodes)) {
        const auto &path = entry.identity.path;
        if (entry.use == IdentityUse::Management || !readableIdentity(path))
            continue;
        const auto location = identityLocation(path);
        if (offered.contains(location))
            continue;
        offered.insert(location);
        const auto name = QFileInfo(path).fileName();
        const auto label = entry.use == IdentityUse::Unassigned
            ? QObject::tr("Unassigned · %1").arg(name)
            : QObject::tr("%1 (%2) · %3").arg(entry.nodeName, entry.identity.user, name);
        addIdentity(label, path);
    }

    auto *add = new QPushButton(QObject::tr("Add key file…"));
    form->addRow(QString(), add);
    QObject::connect(add, &QPushButton::clicked, &dialog, [&] {
        const auto path = QFileDialog::getOpenFileName(&dialog, QObject::tr("Add administrator SSH identity"),
            QDir::home().filePath(QStringLiteral(".ssh")));
        if (path.isEmpty())
            return;
        int index = identities->findData(path);
        if (index < 0) {
            addIdentity(QObject::tr("Unassigned · %1").arg(QFileInfo(path).fileName()), path);
            index = identities->count() - 1;
        }
        identities->setCurrentIndex(index);
    });
    auto *hint = new QLabel(QObject::tr("Choose a key authorized for this administrator account. The terminal handles SSH and sudo prompts."));
    hint->setWordWrap(true);
    form->addRow(hint);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    if (connectAfterSaving)
        buttons->button(QDialogButtonBox::Save)->setText(QObject::tr("Save and connect"));
    form->addRow(buttons);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    AdministratorSshIdentity choice;
    QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        choice = {login->text().trimmed(), identities->currentData().toString()};
        static const QRegularExpression validLogin(QStringLiteral(R"(^[A-Za-z_][A-Za-z0-9_.-]*$)"));
        if (!validLogin.match(choice.user).hasMatch()) {
            QMessageBox::warning(&dialog, dialog.windowTitle(), QObject::tr("Enter a valid SSH login name."));
            return;
        }
        if (!choice.path.isEmpty() && !readableIdentity(choice.path)) {
            QMessageBox::warning(&dialog, dialog.windowTitle(), QObject::tr("Choose a readable SSH identity file."));
            return;
        }
        dialog.accept();
    });
    if (dialog.exec() != QDialog::Accepted)
        return std::nullopt;
    auto settings = guiSettings();
    settings.beginGroup(settingsGroup(target));
    settings.setValue(QStringLiteral("user"), choice.user);
    settings.setValue(QStringLiteral("identityFile"), choice.path);
    return choice;
}

void showSshIdentities(QWidget *parent, const QList<domain::Node> &nodes, const domain::Node *target)
{
    QDialog dialog(parent);
    dialog.setWindowTitle(QObject::tr("SSH identities"));
    dialog.resize(780, 400);
    auto *layout = new QVBoxLayout(&dialog);
    auto *table = new QTableWidget(0, 5);
    table->setObjectName(QStringLiteral("SshIdentityLibrary"));
    table->setHorizontalHeaderLabels({QObject::tr("Firewall node"), QObject::tr("Purpose"), QObject::tr("SSH login"),
                                      QObject::tr("Identity"), QObject::tr("Local file")});
    table->verticalHeader()->hide();
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    table->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
    table->setColumnWidth(0, 150);
    table->setColumnWidth(1, 150);
    table->setColumnWidth(2, 125);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    layout->addWidget(table);
    const auto refresh = [&](const core::Uuid &selectedNodeId) {
        table->setRowCount(0);
        int selectedRow = -1;
        for (const auto &entry : identityEntries(nodes)) {
            const auto &path = entry.identity.path;
            QString purpose;
            switch (entry.use) {
            case IdentityUse::Management: purpose = QObject::tr("Routine management"); break;
            case IdentityUse::Administrator: purpose = QObject::tr("Agent updates"); break;
            case IdentityUse::Unassigned: purpose = QObject::tr("Unassigned"); break;
            }
            const int row = table->rowCount();
            table->insertRow(row);
            auto *node = new QTableWidgetItem(entry.nodeName);
            node->setData(Qt::UserRole, core::uuidToString(entry.nodeId));
            table->setItem(row, 0, node);
            table->setItem(row, 1, new QTableWidgetItem(purpose));
            table->setItem(row, 2, new QTableWidgetItem(entry.identity.user));
            auto *identity = new QTableWidgetItem(path.isEmpty() ? QObject::tr("Default keys and SSH agent")
                                                                 : QFileInfo(path).fileName());
            identity->setToolTip(path);
            table->setItem(row, 3, identity);
            table->setItem(row, 4, new QTableWidgetItem(path.isEmpty() ? QString()
                : readableIdentity(path) ? QObject::tr("Available") : QObject::tr("Unavailable")));
            if (selectedRow < 0 && !selectedNodeId.isNull() && selectedNodeId == entry.nodeId)
                selectedRow = row;
        }
        if (selectedRow >= 0)
            table->selectRow(selectedRow);
    };
    const auto selectedNode = [table, &nodes]() -> const domain::Node * {
        const auto *cell = table->item(table->currentRow(), 0);
        if (!cell)
            return nullptr;
        const auto id = core::uuidFromStringOrNil(cell->data(Qt::UserRole).toString());
        const auto match = std::ranges::find(nodes, id, &domain::Node::id);
        return match == nodes.end() ? nullptr : &*match;
    };
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    auto *assign = buttons->addButton(QObject::tr("Set administrator identity…"), QDialogButtonBox::ActionRole);
    assign->setEnabled(false);
    QObject::connect(table, &QTableWidget::itemSelectionChanged, &dialog, [&] {
        assign->setEnabled(selectedNode() != nullptr);
    });
    QObject::connect(assign, &QPushButton::clicked, &dialog, [&] {
        const auto *node = selectedNode();
        if (node && chooseAdministratorSshIdentity(&dialog, nodes, *node, false))
            refresh(node->id);
    });
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);
    refresh(target ? target->id : core::Uuid{});
    dialog.exec();
}

} // namespace ww::gui
