// Wulfwall — persistence for discovery snapshots.
// SPDX-License-Identifier: MIT
#include "database/DiscoveryRepository.h"

#include "database/RowMapping.h"

#include <QJsonArray>
#include <QJsonDocument>

namespace ww::db {
namespace {

const QString kCtx = QStringLiteral("Discovery");

QString addressesJson(const QList<domain::DiscoveredAddress> &addresses)
{
    QJsonArray array;
    for (const domain::DiscoveredAddress &address : addresses) {
        array.append(QStringLiteral("%1/%2").arg(address.address, QString::number(address.prefixLength)));
    }
    return QString::fromUtf8(QJsonDocument(array).toJson(QJsonDocument::Compact));
}

QList<domain::DiscoveredAddress> addressesFromJson(const QStringList &values)
{
    QList<domain::DiscoveredAddress> out;
    for (const QString &value : values) {
        domain::DiscoveredAddress address;
        const auto slash = value.indexOf(QLatin1Char('/'));
        address.address = slash > 0 ? value.left(slash) : value;
        address.prefixLength = slash > 0 ? value.mid(slash + 1).toInt() : 0;
        address.family = address.address.contains(QLatin1Char(':')) ? QStringLiteral("ipv6")
                                                                   : QStringLiteral("ipv4");
        if (!address.address.isEmpty())
            out.append(address);
    }
    return out;
}

} // namespace

core::Status DiscoveryRepository::saveRun(const domain::DiscoverySnapshot &snapshot, bool success,
                                          const QString &error)
{
    auto query = m_database.prepare(
        QStringLiteral("INSERT INTO discovery_runs (id, node_id, started_at, finished_at, success,"
                       " error, summary, payload)"
                       " VALUES (:id, :node, :started, :finished, :success, :error, :summary,"
                       " :payload)"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    const QDateTime finished = snapshot.capturedAt.isValid() ? snapshot.capturedAt
                                                             : QDateTime::currentDateTimeUtc();
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(snapshot.runId));
    (*query)->bindValue(QStringLiteral(":node"), core::uuidToString(snapshot.nodeId));
    (*query)->bindValue(QStringLiteral(":started"),
                        encodeDateTime(finished.addMSecs(-snapshot.durationMs)));
    (*query)->bindValue(QStringLiteral(":finished"), encodeDateTime(finished));
    (*query)->bindValue(QStringLiteral(":success"), encodeBool(success));
    (*query)->bindValue(QStringLiteral(":error"), error);
    (*query)->bindValue(QStringLiteral(":summary"), encodeJson(snapshot.summaryJson()));
    (*query)->bindValue(QStringLiteral(":payload"), encodeJson(snapshot.toJson()));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("store discovery run")));
    return core::okStatus();
}

core::Result<QList<DiscoveryRunSummary>> DiscoveryRepository::recentRuns(const core::Uuid &nodeId,
                                                                        int limit)
{
    auto query = m_database.prepare(
        QStringLiteral("SELECT id, node_id, started_at, finished_at, success, error, summary"
                       " FROM discovery_runs WHERE node_id = :node ORDER BY finished_at DESC"
                       " LIMIT :limit"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":node"), core::uuidToString(nodeId));
    (*query)->bindValue(QStringLiteral(":limit"), limit <= 0 ? 20 : limit);
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("list discovery runs")));
    QList<DiscoveryRunSummary> runs;
    while ((*query)->next()) {
        DiscoveryRunSummary run;
        run.id = core::uuidFromStringOrNil((*query)->value(0).toString());
        run.nodeId = core::uuidFromStringOrNil((*query)->value(1).toString());
        run.startedAt = decodeDateTime((*query)->value(2).toString());
        run.finishedAt = decodeDateTime((*query)->value(3).toString());
        run.success = decodeBool((*query)->value(4).toInt());
        run.error = (*query)->value(5).toString();
        run.summary = decodeJsonObject((*query)->value(6).toString());
        runs.append(run);
    }
    return runs;
}

core::Result<QJsonObject> DiscoveryRepository::loadRunPayload(const core::Uuid &runId)
{
    auto query = m_database.prepare(QStringLiteral("SELECT payload FROM discovery_runs WHERE id = :id"),
                                    kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(runId));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("load discovery payload")));
    if (!(*query)->next())
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("discovery run not found"), kCtx);
    return decodeJsonObject((*query)->value(0).toString());
}

core::Status DiscoveryRepository::replaceInterfaces(const core::Uuid &nodeId,
                                                    const QList<domain::DiscoveredInterface> &interfaces)
{
    auto remove = m_database.prepare(QStringLiteral("DELETE FROM discovered_interfaces WHERE node_id = :node"),
                                     kCtx);
    if (!remove)
        return std::unexpected(remove.error());
    (*remove)->bindValue(QStringLiteral(":node"), core::uuidToString(nodeId));
    if (!(*remove)->exec())
        return std::unexpected(queryError(**remove, QStringLiteral("clear interfaces")));

    auto insert = m_database.prepare(
        QStringLiteral("INSERT INTO discovered_interfaces (node_id, name, kind, mac, mtu,"
                       " admin_state, addresses, master, is_docker, is_vpn)"
                       " VALUES (:node, :name, :kind, :mac, :mtu, :state, :addresses, :master,"
                       " :docker, :vpn)"),
        kCtx);
    if (!insert)
        return std::unexpected(insert.error());
    for (const domain::DiscoveredInterface &iface : interfaces) {
        (*insert)->bindValue(QStringLiteral(":node"), core::uuidToString(nodeId));
        (*insert)->bindValue(QStringLiteral(":name"), iface.name);
        (*insert)->bindValue(QStringLiteral(":kind"), iface.kind);
        (*insert)->bindValue(QStringLiteral(":mac"), iface.mac);
        (*insert)->bindValue(QStringLiteral(":mtu"), iface.mtu);
        (*insert)->bindValue(QStringLiteral(":state"), iface.up ? QStringLiteral("up")
                                                               : QStringLiteral("down"));
        (*insert)->bindValue(QStringLiteral(":addresses"), addressesJson(iface.addresses));
        (*insert)->bindValue(QStringLiteral(":master"), iface.master);
        (*insert)->bindValue(QStringLiteral(":docker"), encodeBool(iface.dockerManaged));
        (*insert)->bindValue(QStringLiteral(":vpn"), encodeBool(iface.vpn));
        if (!(*insert)->exec())
            return std::unexpected(queryError(**insert, QStringLiteral("store interface")));
    }
    return core::okStatus();
}

core::Status DiscoveryRepository::replaceContainers(const core::Uuid &nodeId,
                                                    const QList<domain::DiscoveredContainer> &containers)
{
    auto remove = m_database.prepare(QStringLiteral("DELETE FROM discovered_containers WHERE node_id = :node"),
                                     kCtx);
    if (!remove)
        return std::unexpected(remove.error());
    (*remove)->bindValue(QStringLiteral(":node"), core::uuidToString(nodeId));
    if (!(*remove)->exec())
        return std::unexpected(queryError(**remove, QStringLiteral("clear containers")));

    auto insert = m_database.prepare(
        QStringLiteral("INSERT INTO discovered_containers (node_id, container_id, name, image, state,"
                       " published_ports, addresses, labels, compose_project)"
                       " VALUES (:node, :id, :name, :image, :state, :ports, :addresses, :labels,"
                       " :compose)"),
        kCtx);
    if (!insert)
        return std::unexpected(insert.error());
    for (const domain::DiscoveredContainer &container : containers) {
        QJsonObject labels;
        for (auto it = container.labels.constBegin(); it != container.labels.constEnd(); ++it)
            labels.insert(it.key(), it.value());
        QJsonArray ports;
        for (const QString &port : container.publishedPorts)
            ports.append(port);
        (*insert)->bindValue(QStringLiteral(":node"), core::uuidToString(nodeId));
        (*insert)->bindValue(QStringLiteral(":id"), container.containerId);
        (*insert)->bindValue(QStringLiteral(":name"), container.name);
        (*insert)->bindValue(QStringLiteral(":image"), container.image);
        (*insert)->bindValue(QStringLiteral(":state"), container.state);
        (*insert)->bindValue(QStringLiteral(":ports"),
                             QString::fromUtf8(QJsonDocument(ports).toJson(QJsonDocument::Compact)));
        (*insert)->bindValue(QStringLiteral(":addresses"),
                             encodeStringList(container.addresses));
        (*insert)->bindValue(QStringLiteral(":labels"), encodeJson(labels));
        (*insert)->bindValue(QStringLiteral(":compose"), container.composeProject);
        if (!(*insert)->exec())
            return std::unexpected(queryError(**insert, QStringLiteral("store container")));
    }
    return core::okStatus();
}

core::Result<QList<domain::DiscoveredInterface>> DiscoveryRepository::interfaces(const core::Uuid &nodeId)
{
    auto query = m_database.prepare(
        QStringLiteral("SELECT name, kind, mac, mtu, admin_state, addresses, master, is_docker, is_vpn"
                       " FROM discovered_interfaces WHERE node_id = :node ORDER BY name"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":node"), core::uuidToString(nodeId));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("load interfaces")));
    QList<domain::DiscoveredInterface> out;
    while ((*query)->next()) {
        domain::DiscoveredInterface iface;
        iface.name = (*query)->value(0).toString();
        iface.kind = (*query)->value(1).toString();
        iface.mac = (*query)->value(2).toString();
        iface.mtu = (*query)->value(3).toInt();
        iface.up = (*query)->value(4).toString() == QStringLiteral("up");
        iface.addresses = addressesFromJson(decodeStringList((*query)->value(5).toString()));
        iface.master = (*query)->value(6).toString();
        iface.dockerManaged = decodeBool((*query)->value(7).toInt());
        iface.vpn = decodeBool((*query)->value(8).toInt());
        out.append(iface);
    }
    return out;
}

core::Result<QList<domain::DiscoveredContainer>> DiscoveryRepository::containers(const core::Uuid &nodeId)
{
    auto query = m_database.prepare(
        QStringLiteral("SELECT container_id, name, image, state, published_ports, addresses,"
                       " labels, compose_project FROM discovered_containers WHERE node_id = :node"
                       " ORDER BY name"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":node"), core::uuidToString(nodeId));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("load containers")));
    QList<domain::DiscoveredContainer> out;
    while ((*query)->next()) {
        domain::DiscoveredContainer container;
        container.containerId = (*query)->value(0).toString();
        container.name = (*query)->value(1).toString();
        container.image = (*query)->value(2).toString();
        container.state = (*query)->value(3).toString();
        container.publishedPorts = decodeStringList((*query)->value(4).toString());
        container.addresses = decodeStringList((*query)->value(5).toString());
        const QJsonObject labels = decodeJsonObject((*query)->value(6).toString());
        for (auto it = labels.constBegin(); it != labels.constEnd(); ++it)
            container.labels.insert(it.key(), it.value().toString());
        container.composeProject = (*query)->value(7).toString();
        out.append(container);
    }
    return out;
}

} // namespace ww::db
