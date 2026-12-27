// Wulfwall — Apache virtual hosts and literal reverse-proxy directives.
// SPDX-License-Identifier: MIT
#pragma once

#include "domain/Discovery.h"

namespace ww::discovery {

struct ApacheUpstream {
    int line;
    QString directive;
    QString match;
    QString url;
};

[[nodiscard]] QList<ApacheUpstream> editableApacheUpstreams(const QString &source,
                                                             int virtualHostLine);
[[nodiscard]] QList<domain::DiscoveredProxy> parseApacheSites(const QString &path,
                                                               const QString &source);

} // namespace ww::discovery
