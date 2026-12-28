// Wulfwall — demonstration environment.
//
// A fresh database gets a small, realistic example environment so the application
// is usable and reviewable on first start. It uses only documentation address
// ranges (RFC 5737 / RFC 3849) and placeholder host names: it is never derived
// from the operator's real infrastructure and can be deleted at any time.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"

namespace ww::application {
class Workspace;

namespace seed {

/// Ensure the Any object exists and, on a brand-new database, insert the demo
/// environment. Idempotent: safe to call on every start.
[[nodiscard]] core::Status ensureBaseline(Workspace &workspace, bool expandedDemo = false);

/// Remove the demonstration environment (objects, policies, demo nodes) while
/// keeping operator-created data. Returns an error if demo data is absent.
[[nodiscard]] core::Status removeDemoData(Workspace &workspace);

} // namespace seed
} // namespace ww::application
