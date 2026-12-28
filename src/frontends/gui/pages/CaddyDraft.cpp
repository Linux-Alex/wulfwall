// SPDX-License-Identifier: MIT
#include "pages/CaddyDraft.h"

#include "core/Paths.h"
#include "discovery/CaddyfileSites.h"
#include "gui/GuiTask.h"

#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QLabel>
#include <QListWidget>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTabWidget>
#include <QUrl>

namespace ww::gui {

void editCaddyDraft(QWidget *parent, std::shared_ptr<const transport::Channel> target,
                    const QString &path, const QString &container, const QStringList &hosts,
                    const QString &source)
{
    QDialog dialog(parent);
    dialog.setWindowTitle(QObject::tr("Caddy site draft"));
    dialog.resize(870, 630);
    auto *layout = new QVBoxLayout(&dialog);
    auto *location = new QLabel(container.isEmpty() ? path : container + QLatin1Char(':') + path);
    location->setTextFormat(Qt::PlainText);
    location->setProperty("role", "dim");
    layout->addWidget(location);
    auto *tabs = new QTabWidget;
    layout->addWidget(tabs, 1);
    auto *sitesPane = new QWidget;
    auto *sitesLayout = new QVBoxLayout(sitesPane);
    auto *sites = new QListWidget;
    sitesLayout->addWidget(sites, 1);
    auto *actions = new QHBoxLayout;
    auto *add = new QPushButton(QObject::tr("Add site…"));
    auto *edit = new QPushButton(QObject::tr("Edit site…"));
    auto *remove = new QPushButton(QObject::tr("Remove site"));
    actions->addWidget(add);
    actions->addWidget(edit);
    actions->addWidget(remove);
    actions->addStretch();
    sitesLayout->addLayout(actions);
    tabs->addTab(sitesPane, QObject::tr("Site blocks"));
    auto *text = new QPlainTextEdit(source);
    text->setLineWrapMode(QPlainTextEdit::NoWrap);
    tabs->addTab(text, QObject::tr("Caddyfile"));
    auto *status = new QLabel;
    status->setTextFormat(Qt::PlainText);
    status->setWordWrap(true);
    layout->addWidget(status);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    auto *check = buttons->addButton(QObject::tr("Check draft"), QDialogButtonBox::ActionRole);
    auto *save = buttons->addButton(QObject::tr("Export draft…"), QDialogButtonBox::ActionRole);
    layout->addWidget(buttons);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    auto blocks = discovery::caddyfileSites(source);
    const auto selection = [&] {
        edit->setEnabled(sites->currentRow() >= 0);
        remove->setEnabled(sites->currentRow() >= 0);
    };
    const auto refresh = [&] {
        const int row = sites->currentRow();
        blocks = discovery::caddyfileSites(text->toPlainText());
        sites->clear();
        if (blocks) {
            for (const auto &block : *blocks)
                sites->addItem(block.addresses.join(QStringLiteral(", ")));
            if (row >= 0 && row < sites->count())
                sites->setCurrentRow(row);
            status->setText(QObject::tr("Edit a site block or the full Caddyfile, then check and export your draft. "
                                       "Imported files stay in their original locations."));
        } else {
            status->setText(QObject::tr("Use the Caddyfile tab to edit this source. Individual blocks could not be located safely."));
        }
        add->setEnabled(blocks.has_value());
        selection();
    };
    QObject::connect(sites, &QListWidget::currentRowChanged, &dialog, selection);
    QObject::connect(text, &QPlainTextEdit::textChanged, &dialog, refresh);
    refresh();
    if (blocks) {
        for (qsizetype i = 0; i < blocks->size(); ++i) {
            for (const auto &address : blocks->at(i).addresses) {
                const auto url = QUrl(address.contains(QStringLiteral("://")) ? address
                    : QStringLiteral("https://") + address);
                if (hosts.contains(url.host(), Qt::CaseInsensitive)
                    || hosts.contains(address, Qt::CaseInsensitive))
                    sites->setCurrentRow(static_cast<int>(i));
            }
        }
        if (sites->count() == 0)
            tabs->setCurrentWidget(text);
    } else {
        tabs->setCurrentWidget(text);
    }
    const auto editBlock = [&](int row) {
        if (!blocks)
            return;
        const auto original = text->toPlainText();
        const auto block = row < 0 ? discovery::CaddyfileSite{{}, original.size(), original.size()}
                                   : blocks->at(row);
        QDialog editor(&dialog);
        editor.setWindowTitle(row < 0 ? QObject::tr("Add a Caddy site") : QObject::tr("Edit Caddy site block"));
        editor.resize(630, 400);
        auto *editorLayout = new QVBoxLayout(&editor);
        auto *input = new QPlainTextEdit(row < 0
            ? QStringLiteral("example.test {\n    reverse_proxy 127.0.0.1:8080\n}")
            : original.sliced(block.start, block.end - block.start));
        editorLayout->addWidget(input, 1);
        auto *editorActions = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
        editorLayout->addWidget(editorActions);
        QObject::connect(editorActions, &QDialogButtonBox::rejected, &editor, &QDialog::reject);
        QObject::connect(editorActions, &QDialogButtonBox::accepted, &editor, [&] {
            const auto body = input->toPlainText().trimmed();
            const auto parsed = discovery::caddyfileSites(body);
            if (!parsed || parsed->size() != 1 || parsed->first().start != 0
                || parsed->first().end != body.size()) {
                QMessageBox::warning(&editor, QObject::tr("Caddy site"), QObject::tr("Enter one complete site block."));
                return;
            }
            auto draft = original;
            draft.replace(block.start, block.end - block.start,
                          row < 0 ? QStringLiteral("\n\n") + body + QLatin1Char('\n') : body);
            text->setPlainText(draft);
            editor.accept();
        });
        editor.exec();
    };
    QObject::connect(add, &QPushButton::clicked, &dialog, [&] { editBlock(-1); });
    QObject::connect(edit, &QPushButton::clicked, &dialog, [&] { editBlock(sites->currentRow()); });
    QObject::connect(sites, &QListWidget::itemDoubleClicked, &dialog, [&] { editBlock(sites->currentRow()); });
    QObject::connect(remove, &QPushButton::clicked, &dialog, [&] {
        const auto row = sites->currentRow();
        if (!blocks || row < 0)
            return;
        const auto block = blocks->at(row);
        auto draft = text->toPlainText();
        draft.remove(block.start, block.end - block.start);
        text->setPlainText(draft);
    });
    QObject::connect(check, &QPushButton::clicked, &dialog, [&] {
        const auto candidate = text->toPlainText().toUtf8();
        const auto directory = QFileInfo(path).path();
        const auto checked = runGuiTask(&dialog, QObject::tr("Checking the Caddyfile in its proxy environment…"), [&] {
            const QStringList adapt{QStringLiteral("caddy"), QStringLiteral("adapt"), QStringLiteral("--config"),
                QStringLiteral("-"), QStringLiteral("--adapter"), QStringLiteral("caddyfile")};
            if (container.isEmpty())
                return target->runWithInput(QStringLiteral("sh"), QStringList{QStringLiteral("-c"),
                    QStringLiteral("cd -- \"$1\" && shift && exec \"$@\""), QStringLiteral("wulfwall-caddy"),
                    directory} + adapt, candidate, {15000, 4 * 1024 * 1024}, false);
            return target->runWithInput(QStringLiteral("docker"), QStringList{QStringLiteral("exec"),
                QStringLiteral("-i"), QStringLiteral("-w"), directory, container} + adapt,
                candidate, {15000, 4 * 1024 * 1024}, true);
        });
        status->setText(checked && checked->succeeded()
            ? QObject::tr("Caddy parsed the draft successfully.")
            : QObject::tr("Caddy could not parse the draft. %1").arg(
                checked ? checked->errorText().trimmed().left(750) : checked.error().toString()));
    });
    QObject::connect(save, &QPushButton::clicked, &dialog, [&] {
        const auto file = QFileDialog::getSaveFileName(&dialog, QObject::tr("Export Caddyfile draft"),
                                                       QStringLiteral("Caddyfile.draft"));
        if (!file.isEmpty()) {
            if (!target->isRemote() && QFileInfo(file) == QFileInfo(path)) {
                status->setText(QObject::tr("Choose a different file for the draft."));
                return;
            }
            const auto saved = core::Paths::writePrivateFile(file, text->toPlainText().toUtf8(),
                                                             QObject::tr("Caddyfile draft"));
            status->setText(saved ? QObject::tr("Draft exported to %1.").arg(file) : saved.error().toString());
        }
    });
    dialog.exec();
}

} // namespace ww::gui
