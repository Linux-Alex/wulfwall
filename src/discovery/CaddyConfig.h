// SPDX-License-Identifier: MIT
#pragma once

#include "domain/Discovery.h"

#include <QJsonArray>

namespace ww::discovery {

[[nodiscard]] QList<domain::DiscoveredProxy> parseCaddyConfig(const QJsonObject &config,
                                                              const QString &path,
                                                              const QString &instance);

/// Resolve an exact bind mount or a file beneath a mounted directory.
[[nodiscard]] QString caddyContainerPath(const QJsonArray &mounts, const QString &hostPath);

} // namespace ww::discovery
