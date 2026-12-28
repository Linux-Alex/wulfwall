// SPDX-License-Identifier: MIT
#pragma once

#include "GuiSettings.h"
#include "discovery/SystemDiscovery.h"

namespace ww::gui {

inline QString discoverySettingsKey(const core::Uuid &node)
{
    return QStringLiteral("discovery/") + core::uuidToString(node);
}

inline discovery::DiscoveryOptions discoverySources(const core::Uuid &node)
{
    discovery::DiscoveryOptions options;
    auto settings = guiSettings();
    settings.beginGroup(discoverySettingsKey(node));
    for (const auto &entry : settings.value(QStringLiteral("proxies")).toList()) {
        const auto row = entry.toMap();
        options.proxySources.append({row.value(QStringLiteral("software")).toString(),
            row.value(QStringLiteral("name")).toString(), row.value(QStringLiteral("path")).toString(),
            row.value(QStringLiteral("container")).toString()});
    }
    options.wireGuardContainers = settings.value(QStringLiteral("wireguard")).toStringList();
    return options;
}

inline void saveDiscoverySources(const core::Uuid &node, const discovery::DiscoveryOptions &options)
{
    auto settings = guiSettings();
    settings.beginGroup(discoverySettingsKey(node));
    QVariantList sources;
    for (const auto &source : options.proxySources)
        sources.append(QVariantMap{{QStringLiteral("software"), source.software},
            {QStringLiteral("name"), source.name}, {QStringLiteral("path"), source.path},
            {QStringLiteral("container"), source.container}});
    settings.setValue(QStringLiteral("proxies"), sources);
    settings.setValue(QStringLiteral("wireguard"), options.wireGuardContainers);
}

} // namespace ww::gui
