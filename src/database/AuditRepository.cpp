// Wulfwall — audit trail persistence.
// SPDX-License-Identifier: MIT
#include "database/AuditRepository.h"

#include "database/RowMapping.h"

namespace ww::db {

core::Result<qint64> AuditRepository::append(domain::AuditEvent &event)
{
    if (event.action.trimmed().isEmpty())
        return core::fail(core::ErrorCode::InvalidArgument, QStringLiteral("audit action is required"));
    if (!event.timestamp.isValid())
        event.timestamp = QDateTime::currentDateTimeUtc();

    auto query = m_database.prepare(
        QStringLiteral("INSERT INTO audit_events (timestamp, actor, category, action, target,"
                       " outcome, detail) VALUES (:timestamp, :actor, :category, :action, :target,"
                       " :outcome, :detail)"),
        QStringLiteral("Audit"));
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":timestamp"), encodeDateTime(event.timestamp));
    (*query)->bindValue(QStringLiteral(":actor"), event.actor);
    (*query)->bindValue(QStringLiteral(":category"), event.category);
    (*query)->bindValue(QStringLiteral(":action"), event.action);
    (*query)->bindValue(QStringLiteral(":target"), event.target);
    (*query)->bindValue(QStringLiteral(":outcome"),
                        event.outcome.isEmpty() ? QString::fromLatin1(domain::audit::OutcomeOk)
                                                : event.outcome);
    (*query)->bindValue(QStringLiteral(":detail"), event.detail);
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("append audit event")));

    event.id = (*query)->lastInsertId().toLongLong();
    return event.id;
}

core::Result<QList<domain::AuditEvent>> AuditRepository::query(const AuditQuery &filter)
{
    QString sql = QStringLiteral("SELECT id, timestamp, actor, category, action, target, outcome,"
                                 " detail FROM audit_events WHERE 1 = 1");
    if (!filter.category.isEmpty())
        sql += QStringLiteral(" AND category = :category");
    if (!filter.action.isEmpty())
        sql += QStringLiteral(" AND action = :action");
    if (!filter.outcome.isEmpty())
        sql += QStringLiteral(" AND outcome = :outcome");
    if (filter.from.isValid())
        sql += QStringLiteral(" AND timestamp >= :from");
    if (filter.to.isValid())
        sql += QStringLiteral(" AND timestamp <= :to");
    sql += QStringLiteral(" ORDER BY id DESC LIMIT :limit");

    auto query = m_database.prepare(sql, QStringLiteral("Audit"));
    if (!query)
        return std::unexpected(query.error());
    if (!filter.category.isEmpty())
        (*query)->bindValue(QStringLiteral(":category"), filter.category);
    if (!filter.action.isEmpty())
        (*query)->bindValue(QStringLiteral(":action"), filter.action);
    if (!filter.outcome.isEmpty())
        (*query)->bindValue(QStringLiteral(":outcome"), filter.outcome);
    if (filter.from.isValid())
        (*query)->bindValue(QStringLiteral(":from"), encodeDateTime(filter.from));
    if (filter.to.isValid())
        (*query)->bindValue(QStringLiteral(":to"), encodeDateTime(filter.to));
    (*query)->bindValue(QStringLiteral(":limit"), filter.limit <= 0 ? 500 : filter.limit);
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("query audit events")));

    QList<domain::AuditEvent> events;
    while ((*query)->next()) {
        domain::AuditEvent event;
        event.id = (*query)->value(0).toLongLong();
        event.timestamp = decodeDateTime((*query)->value(1).toString());
        event.actor = (*query)->value(2).toString();
        event.category = (*query)->value(3).toString();
        event.action = (*query)->value(4).toString();
        event.target = (*query)->value(5).toString();
        event.outcome = (*query)->value(6).toString();
        event.detail = (*query)->value(7).toString();
        events.append(event);
    }
    return events;
}

core::Result<int> AuditRepository::count()
{
    auto query = m_database.prepare(QStringLiteral("SELECT COUNT(*) FROM audit_events"),
                                    QStringLiteral("Audit"));
    if (!query)
        return std::unexpected(query.error());
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("count audit events")));
    if (!(*query)->next())
        return 0;
    return (*query)->value(0).toInt();
}

} // namespace ww::db
