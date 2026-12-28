// Wulfwall — deployment history.
// SPDX-License-Identifier: MIT
#include "database/DeploymentRepository.h"

#include "database/RowMapping.h"

namespace ww::db {
namespace {

const QString kCtx = QStringLiteral("Deployments");

} // namespace

core::Status DeploymentRepository::insert(const DeploymentRecord &record)
{
    auto query = m_database.prepare(
        QStringLiteral("INSERT INTO deployments (id, node_id, revision_id, revision_number,"
                       " outcome, stage, dry_run, rollback_armed, rollback_timeout_seconds, diff,"
                       " message, artifact_path, actor, started_at, finished_at)"
                       " VALUES (:id, :node, :revision, :revision_number, :outcome, :stage,"
                       " :dry_run, :rollback_armed, :timeout, :diff, :message, :artifact, :actor,"
                       " :started, :finished)"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(record.id));
    (*query)->bindValue(QStringLiteral(":node"), core::uuidToString(record.nodeId));
    (*query)->bindValue(QStringLiteral(":revision"),
                        record.revisionId.isNull() ? QVariant()
                                                   : core::uuidToString(record.revisionId));
    (*query)->bindValue(QStringLiteral(":revision_number"), record.revisionNumber);
    (*query)->bindValue(QStringLiteral(":outcome"),
                        domain::deploymentOutcomeTable.keyOf(static_cast<int>(record.outcome)));
    (*query)->bindValue(QStringLiteral(":stage"), record.stage);
    (*query)->bindValue(QStringLiteral(":dry_run"), encodeBool(record.dryRun));
    (*query)->bindValue(QStringLiteral(":rollback_armed"), encodeBool(record.rollbackArmed));
    (*query)->bindValue(QStringLiteral(":timeout"), record.rollbackTimeoutSeconds);
    (*query)->bindValue(QStringLiteral(":diff"), record.diff);
    (*query)->bindValue(QStringLiteral(":message"), record.message);
    (*query)->bindValue(QStringLiteral(":artifact"), record.artifactPath);
    (*query)->bindValue(QStringLiteral(":actor"), record.actor);
    (*query)->bindValue(QStringLiteral(":started"), encodeDateTime(record.startedAt));
    (*query)->bindValue(QStringLiteral(":finished"), encodeDateTime(record.finishedAt));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("record deployment")));
    return core::okStatus();
}

core::Status DeploymentRepository::updateOutcome(const core::Uuid &id,
                                                 domain::DeploymentOutcome outcome,
                                                 const QString &stage, const QString &message,
                                                 const QDateTime &finishedAt, bool rollbackArmed)
{
    auto query = m_database.prepare(
        QStringLiteral("UPDATE deployments SET outcome = :outcome, stage = :stage,"
                       " message = :message, finished_at = :finished,"
                       " rollback_armed = :armed WHERE id = :id"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(id));
    (*query)->bindValue(QStringLiteral(":outcome"),
                        domain::deploymentOutcomeTable.keyOf(static_cast<int>(outcome)));
    (*query)->bindValue(QStringLiteral(":stage"), stage);
    (*query)->bindValue(QStringLiteral(":message"), message);
    (*query)->bindValue(QStringLiteral(":finished"), encodeDateTime(finishedAt));
    (*query)->bindValue(QStringLiteral(":armed"), encodeBool(rollbackArmed));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("update deployment")));
    return core::okStatus();
}

core::Result<QList<DeploymentRecord>> DeploymentRepository::recent(const core::Uuid &nodeId, int limit)
{
    auto query = m_database.prepare(
        QStringLiteral("SELECT d.id, d.node_id, n.display_name, d.revision_id, d.revision_number,"
                       " d.outcome, d.stage, d.dry_run, d.rollback_armed,"
                       " d.rollback_timeout_seconds, d.diff, d.message, d.artifact_path, d.actor,"
                       " d.started_at, d.finished_at FROM deployments d"
                       " LEFT JOIN nodes n ON n.id = d.node_id"
                       " WHERE (:node = '' OR d.node_id = :node)"
                       " ORDER BY d.started_at DESC LIMIT :limit"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":node"),
                        nodeId.isNull() ? QString() : core::uuidToString(nodeId));
    (*query)->bindValue(QStringLiteral(":limit"), limit <= 0 ? 50 : limit);
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("list deployments")));

    QList<DeploymentRecord> records;
    while ((*query)->next()) {
        DeploymentRecord record;
        record.id = core::uuidFromStringOrNil((*query)->value(0).toString());
        record.nodeId = core::uuidFromStringOrNil((*query)->value(1).toString());
        record.nodeName = (*query)->value(2).toString();
        record.revisionId = core::uuidFromStringOrNil((*query)->value(3).toString());
        record.revisionNumber = (*query)->value(4).toInt();
        record.outcome = static_cast<domain::DeploymentOutcome>(
            domain::deploymentOutcomeTable.valueOf((*query)->value(5).toString(), 0));
        record.stage = (*query)->value(6).toString();
        record.dryRun = decodeBool((*query)->value(7).toInt());
        record.rollbackArmed = decodeBool((*query)->value(8).toInt());
        record.rollbackTimeoutSeconds = (*query)->value(9).toInt();
        record.diff = (*query)->value(10).toString();
        record.message = (*query)->value(11).toString();
        record.artifactPath = (*query)->value(12).toString();
        record.actor = (*query)->value(13).toString();
        record.startedAt = decodeDateTime((*query)->value(14).toString());
        record.finishedAt = decodeDateTime((*query)->value(15).toString());
        records.append(record);
    }
    return records;
}

core::Result<DeploymentRecord> DeploymentRepository::lastSuccessful(const core::Uuid &nodeId)
{
    auto records = recent(nodeId, 200);
    if (!records)
        return std::unexpected(records.error());
    for (const DeploymentRecord &record : *records) {
        if (record.outcome == domain::DeploymentOutcome::Succeeded && !record.dryRun)
            return record;
    }
    return core::fail(core::ErrorCode::NotFound,
                      QStringLiteral("no successful deployment recorded for this node"), kCtx);
}

} // namespace ww::db
