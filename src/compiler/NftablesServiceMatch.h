// SPDX-License-Identifier: MIT
#pragma once

#include "domain/ObjectIndex.h"

namespace ww::compiler {

/// One alternative per protocol. An empty alternative is an explicit wildcard;
/// an empty list means the referenced services cannot match this address family.
/// Port translation requires an explicit TCP or UDP match.
[[nodiscard]] QStringList nftablesServiceMatches(const domain::ObjectIndex &index,
                                                const QList<core::Uuid> &refs, bool ipv6,
                                                QStringList &warnings,
                                                bool forPortTranslation = false);

} // namespace ww::compiler
