// Wulfwall — audit trail persistence.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"
#include "database/Database.h"
#include "domain/Audit.h"

namespace ww::db {

struct AuditQuery {
    QString category;
    QString action;
    QString outcome;
    QDateTime from;
    QDateTime to;
    int limit{500};
};

class AuditRepository {
public:
    explicit AuditRepository(Database &database) : m_database(database) {}

    /// Append an event; fills in the timestamp and id on success.
    [[nodiscard]] core::Result<qint64> append(domain::AuditEvent &event);

    [[nodiscard]] core::Result<QList<domain::AuditEvent>> query(const AuditQuery &filter);
    [[nodiscard]] core::Result<int> count();

private:
    Database &m_database;
};

} // namespace ww::db
