// SPDX-License-Identifier: MIT
#pragma once

#include "transport/Channel.h"

class QWidget;

namespace ww::gui {

void editCaddyDraft(QWidget *parent, std::shared_ptr<const transport::Channel> target,
                    const QString &path, const QString &container, const QStringList &hosts,
                    const QString &source);

} // namespace ww::gui
