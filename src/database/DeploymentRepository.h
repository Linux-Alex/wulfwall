// Wulfwall — deployment history.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"
#include "core/Ids.h"
#include "database/Database.h"
#include "domain/Enums.h"

#include <QDateTime>
#include <QString>

namespace ww::db {

struct DeploymentRecord {
    core::Uuid id;
    core::Uuid nodeId;
    QString nodeName;
    core::Uuid revisionId;
    int revisionNumber{0};
    domain::DeploymentOutcome outcome{domain::DeploymentOutcome::Pending};
    QString stage;
    bool dryRun{false};
    bool rollbackArmed{false};
    int rollbackTimeoutSeconds{120};
    QString diff;
    QString message;
    QString artifactPath;
    QString actor;
    QDateTime startedAt;
    QDateTime finishedAt;
};

class DeploymentRepository {
public:
    explicit DeploymentRepository(Database &database) : m_database(database) {}

    [[nodiscard]] core::Status insert(const DeploymentRecord &record);
    [[nodiscard]] core::Status updateOutcome(const core::Uuid &id,
                                             domain::DeploymentOutcome outcome,
                                             const QString &stage, const QString &message,
                                             const QDateTime &finishedAt,
                                             bool rollbackArmed);
    [[nodiscard]] core::Result<QList<DeploymentRecord>> recent(const core::Uuid &nodeId, int limit = 50);
    [[nodiscard]] core::Result<DeploymentRecord> lastSuccessful(const core::Uuid &nodeId);

private:
    Database &m_database;
};

} // namespace ww::db
