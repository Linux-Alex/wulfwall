// Wulfwall — objects the application creates for itself.
//
// The "Any" wildcard is a real object so that rule columns can show a chip
// labelled "Any" instead of an empty cell, and so that a rule which intends to
// match everything is visibly different from a rule that was left incomplete.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Ids.h"
#include "domain/NetworkObject.h"

#include <QDateTime>

namespace ww::domain {

/// Stable identifier of the "Any" object. Constant across databases so exports
/// and policies never break, and so the compiler can special-case it cheaply.
[[nodiscard]] core::Uuid anyObjectId();

/// Build the "Any" object row (used by the seeder and by importers).
[[nodiscard]] NetworkObject makeAnyObject(const QDateTime &now);

} // namespace ww::domain
