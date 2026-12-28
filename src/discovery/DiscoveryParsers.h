// Wulfwall — pure parsers for discovery tool output.
//
// Every parser takes raw text and returns structured data, with no I/O and no
// process involvement, so the whole discovery surface can be unit tested against
// recorded fixtures. Untrusted input is assumed throughout: parsers never throw,
// never trust indexes and cap their output.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"
#include "domain/Discovery.h"

#include <QByteArray>
#include <QMap>
#include <QString>

namespace ww::discovery {

/// ip -j addr output.
[[nodiscard]] core::Result<QList<domain::DiscoveredInterface>> parseIpJsonAddresses(
    const QByteArray &output);

/// ip -j route output.
[[nodiscard]] core::Result<QList<domain::DiscoveredRoute>> parseIpJsonRoutes(
    const QByteArray &output);

/// ss -tulpn output (numeric, no DNS).
[[nodiscard]] core::Result<QList<domain::DiscoveredListenSocket>> parseSsOutput(
    const QString &output);

/// docker ps -a --format json (one JSON object per line).
[[nodiscard]] core::Result<QList<domain::DiscoveredContainer>> parseDockerPsJson(
    const QByteArray &output);

/// docker inspect --format of NetworkSettings.Networks for one container.
[[nodiscard]] core::Result<QStringList> parseDockerNetworksJson(const QByteArray &output,
                                                              const QString &containerName);

/// wg show all (human readable; deliberately avoids the dump format, which
/// contains private keys). Populates names, public keys, ports, endpoints and
/// allowed IPs only.
[[nodiscard]] core::Result<QList<domain::DiscoveredVpnInterface>> parseWgShow(
    const QString &output);

/// Per-peer metrics harvested from the machine readable selectors
/// (`wg show all latest-handshakes` and `wg show all transfer`), keyed by interface and peer.
struct WgPeerMetrics {
    qint64 latestHandshakeEpoch{0};
    qint64 receiveBytes{0};
    qint64 transmitBytes{0};
};
[[nodiscard]] QHash<QPair<QString, QString>, WgPeerMetrics> parseWgPeerMetrics(const QString &handshakes,
                                                             const QString &transfer);

struct NftablesSummary {
    QStringList tables;
    QStringList chains;
    QStringList sets;
    bool containsWulfwallTables{false};
    bool containsDockerChains{false};
};
[[nodiscard]] core::Result<NftablesSummary> summariseNftablesJson(const QByteArray &output);

struct IptablesSummary {
    QStringList tables;
    QStringList dockerChains;
    QStringList otherChains;
    int ruleLines{0};
};
[[nodiscard]] core::Result<IptablesSummary> summariseIptablesSave(const QString &output);

/// /etc/os-release
[[nodiscard]] core::Result<QMap<QString, QString>> parseOsRelease(const QString &content);

[[nodiscard]] QString summariseUfwStatus(const QString &output);

} // namespace ww::discovery
