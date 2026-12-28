// SPDX-License-Identifier: MIT
#pragma once

#include "domain/Discovery.h"

namespace ww::discovery {

[[nodiscard]] QList<domain::DiscoveredProxy> parseCaddyConfig(const QJsonObject &config,
                                                              const QString &path,
                                                              const QString &instance);

} // namespace ww::discovery
