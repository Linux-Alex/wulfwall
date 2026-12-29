// SPDX-License-Identifier: MIT
#pragma once

#include "application/Workspace.h"

#include <QWidget>

namespace ww::gui {

void showSystemMonitor(application::Workspace &workspace, const core::Uuid &nodeId, QWidget *parent);
void showServiceManager(application::Workspace &workspace, const core::Uuid &nodeId, QWidget *parent);
[[nodiscard]] QWidget *createServerLogs(application::Workspace &workspace, const core::Uuid &nodeId,
                                        QWidget *parent = nullptr);

} // namespace ww::gui
