// Wulfwall — persistence for discovery snapshots.
//
// Each run is archived verbatim so an operator can compare "what we saw then"
// with "what is running now". Discovered interfaces and containers are also
// denormalised into their own tables for fast UI queries.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"
#include "database/Database.h"
#include "domain/Discovery.h"

namespace ww::db {

struct DiscoveryRunSummary {
    core::Uuid id;
    core::Uuid nodeId;
    QDateTime startedAt;
    QDateTime finishedAt;
    bool success{false};
    QString error;
    QJsonObject summary;
};

class DiscoveryRepository {
public:
    explicit DiscoveryRepository(Database &database) : m_database(database) {}

    /// Store a completed run (snapshot JSON plus denormalised tables).
    [[nodiscard]] core::Status saveRun(const domain::DiscoverySnapshot &snapshot, bool success,
                                       const QString &error);
    [[nodiscard]] core::Result<QList<DiscoveryRunSummary>> recentRuns(const core::Uuid &nodeId,
                                                                     int limit = 20);
    [[nodiscard]] core::Result<QJsonObject> loadRunPayload(const core::Uuid &runId);

    [[nodiscard]] core::Status replaceInterfaces(const core::Uuid &nodeId,
                                                const QList<domain::DiscoveredInterface> &interfaces);
    [[nodiscard]] core::Status replaceContainers(const core::Uuid &nodeId,
                                                const QList<domain::DiscoveredContainer> &containers);

    [[nodiscard]] core::Result<QList<domain::DiscoveredInterface>> interfaces(const core::Uuid &nodeId);
    [[nodiscard]] core::Result<QList<domain::DiscoveredContainer>> containers(const core::Uuid &nodeId);

private:
    Database &m_database;
};

} // namespace ww::db
