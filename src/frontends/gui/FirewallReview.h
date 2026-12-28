// SPDX-License-Identifier: MIT
#pragma once

#include "application/Workspace.h"

class QWidget;

namespace ww::gui {

void showFirewallReview(application::Workspace &workspace, const core::Uuid &nodeId, QWidget *parent);

} // namespace ww::gui
