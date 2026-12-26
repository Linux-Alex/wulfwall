// SPDX-License-Identifier: MIT
#pragma once

#include "domain/ObjectIndex.h"

namespace ww::compiler {

/// One alternative per protocol. An empty alternative is an explicit wildcard;
/// an empty list means the referenced services cannot match this address family.
[[nodiscard]] QStringList nftablesServiceMatches(const domain::ObjectIndex &index,
                                                const QList<core::Uuid> &refs, bool ipv6,
                                                QStringList &warnings);

} // namespace ww::compiler
