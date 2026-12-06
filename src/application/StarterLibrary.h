// Wulfwall — starter catalogue of common services, protocols and networks.
//
// Operators should not have to type "443" before the tool is useful. A fresh
// database receives a catalogue of well-known services, IP protocols and private
// address ranges, plus a few service groups. The catalogue is idempotent: objects
// already present (matched by name and type) are left untouched, so edits and
// deletions an operator makes are never undone by a later start.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"

namespace ww::application {
class Workspace;

namespace seed {

/// Insert any missing catalogue objects. Safe to call on every start.
[[nodiscard]] core::Status ensureStarterLibrary(Workspace &workspace);

} // namespace seed
} // namespace ww::application
