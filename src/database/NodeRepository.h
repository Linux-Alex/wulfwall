// Wulfwall — persistence for managed nodes and node groups.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"
#include "database/Database.h"
#include "domain/Node.h"

namespace ww::db {

class NodeRepository {
public:
    explicit NodeRepository(Database &database) : m_database(database) {}

    [[nodiscard]] core::Result<QList<domain::Node>> loadAll();
    [[nodiscard]] core::Result<domain::Node> findById(const core::Uuid &id);
    [[nodiscard]] core::Result<domain::Node> findByName(const QString &displayName);

    [[nodiscard]] core::Status insert(const domain::Node &node);
    [[nodiscard]] core::Status update(const domain::Node &node);
    [[nodiscard]] core::Status remove(const core::Uuid &id);

    /// Persist discovery results (capabilities, OS details, timestamps).
    [[nodiscard]] core::Status updateDiscoveryResult(const domain::Node &node);

    /// Update only the connection state, used by short status probes.
    [[nodiscard]] core::Status setConnectionState(const core::Uuid &id,
                                                  domain::ConnectionState state,
                                                  const QDateTime &seenAt);

    [[nodiscard]] core::Result<QList<domain::NodeGroup>> loadGroups();
    [[nodiscard]] core::Status insertGroup(const domain::NodeGroup &group);
    [[nodiscard]] core::Status removeGroup(const core::Uuid &id);

    /// Record the deployed revision on a node after a successful deployment.
    [[nodiscard]] core::Status setDeployedRevision(const core::Uuid &nodeId,
                                                   const core::Uuid &revisionId,
                                                   int revisionNumber,
                                                   const QDateTime &deployedAt);

private:
    Database &m_database;
};

} // namespace ww::db
