// SPDX-License-Identifier: MIT
#pragma once

#include "ActivityIndicator.h"

#include <QDialog>
#include <QEventLoop>
#include <QFutureWatcher>
#include <QHBoxLayout>
#include <QLabel>
#include <QtConcurrentRun>

#include <type_traits>
#include <utility>

namespace ww::gui {

class ActivityDialog final : public QDialog {
public:
    using QDialog::QDialog;
    void reject() override {}
};

template <typename Work>
auto runGuiTask(QWidget *parent, const QString &label, Work work)
{
    using Result = std::invoke_result_t<Work>;
    ActivityDialog progress(parent);
    progress.setWindowTitle(QObject::tr("Wulfwall"));
    progress.setWindowFlag(Qt::WindowCloseButtonHint, false);
    progress.setWindowModality(Qt::WindowModal);
    auto *layout = new QHBoxLayout(&progress);
    layout->setContentsMargins(18, 14, 18, 14);
    layout->addWidget(new ActivityIndicator);
    auto *caption = new QLabel(label);
    caption->setAccessibleName(label);
    caption->setTextFormat(Qt::PlainText);
    layout->addWidget(caption);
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

} // namespace ww::gui
