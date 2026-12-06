// Wulfwall — GUI preference storage.
//
// QSettings' default location depends on the organisation and application name,
// which differs from the XDG path the rest of Wulfwall uses. Every GUI preference
// therefore goes through this single helper so the file is where
// core::Paths::settingsPath() says it is (documented in docs/BUILD.md).
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Paths.h"

#include <QSettings>

namespace ww::gui {

[[nodiscard]] inline QSettings guiSettings()
{
    return QSettings(core::Paths::settingsPath(), QSettings::IniFormat);
}

} // namespace ww::gui
