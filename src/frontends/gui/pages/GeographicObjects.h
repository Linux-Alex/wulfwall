// SPDX-License-Identifier: MIT
#pragma once

class QWidget;

namespace ww::application { class Workspace; }

namespace ww::gui {

void showGeographicObjects(QWidget *parent, application::Workspace &workspace, bool refreshOnOpen = false);

} // namespace ww::gui
