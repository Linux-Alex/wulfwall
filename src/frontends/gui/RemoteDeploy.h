// SPDX-License-Identifier: MIT
#pragma once

#include "application/Workspace.h"

class QWidget;

namespace ww::gui {

[[nodiscard]] bool reviewRemoteDeployment(application::Workspace &workspace, const domain::Node &target,
                                            QWidget *parent);

} // namespace ww::gui
