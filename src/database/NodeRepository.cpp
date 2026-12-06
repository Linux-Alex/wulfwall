// Wulfwall — persistence for managed nodes and node groups.
// SPDX-License-Identifier: MIT
#include "database/NodeRepository.h"

#include "database/RowMapping.h"

namespace ww::db {
namespace {

const QString kCtx = QStringLiteral("Managed nodes");

const QString kSelect =
    QStringLiteral("id, display_name, hostname, address, ssh_port, ssh_user, ssh_alias, proxy_jump,"
                   " auth_method, identity_file, host_key_fingerprint, environment, tags,"
                   " distribution, os_version, kernel_version, architecture, backend, capabilities,"
                   " is_local, enabled, connection_state, notes, deployed_revision_id,"
                   " deployed_revision_number, created_at, modified_at, last_discovery_at,"
                   " last_deployment_at, last_seen_at");

domain::Node nodeFromRow(const SqlRow &row)
{
    domain::Node node;
    node.id = core::uuidFromStringOrNil(row.text("id"));
    node.displayName = row.text("display_name");
    node.hostname = row.text("hostname");
    node.address = row.text("address");
    node.sshPort = static_cast<quint16>(row.integer("ssh_port", 22));
    node.sshUser = row.text("ssh_user");
    node.sshAlias = row.text("ssh_alias");
    node.proxyJump = row.text("proxy_jump");
    node.authMethod = static_cast<domain::AuthMethod>(
        domain::authMethodTable.valueOf(row.text("auth_method"), 0));
    node.identityFile = row.text("identity_file");
    node.hostKeyFingerprint = row.text("host_key_fingerprint");
    node.environment = static_cast<domain::NodeEnvironment>(
        domain::nodeEnvironmentTable.valueOf(row.text("environment"), 0));
    node.tags = row.stringList("tags");
    node.distribution = row.text("distribution");
    node.osVersion = row.text("os_version");
    node.kernelVersion = row.text("kernel_version");
    node.architecture = row.text("architecture");
    node.backend = static_cast<domain::FirewallBackendKind>(
        domain::firewallBackendTable.valueOf(row.text("backend"), 0));
    node.capabilities = domain::NodeCapabilities::fromJson(row.jsonObject("capabilities"));
    node.isLocal = row.flag("is_local", false);
    node.enabled = row.flag("enabled", true);
    node.connection = static_cast<domain::ConnectionState>(
        domain::connectionStateTable.valueOf(row.text("connection_state"), 0));
    node.notes = row.text("notes");
    node.deployedRevisionId = core::uuidFromStringOrNil(row.text("deployed_revision_id"));
    node.deployedRevisionNumber = row.integer("deployed_revision_number", 0);
    node.createdAt = row.dateTime("created_at");
    node.modifiedAt = row.dateTime("modified_at");
    node.lastDiscoveryAt = row.dateTime("last_discovery_at");
    node.lastDeploymentAt = row.dateTime("last_deployment_at");
    node.lastSeenAt = row.dateTime("last_seen_at");
    return node;
}

void bindNode(QSqlQuery &query, const domain::Node &node)
{
    query.bindValue(QStringLiteral(":id"), core::uuidToString(node.id));
    query.bindValue(QStringLiteral(":display_name"), node.displayName.trimmed());
    query.bindValue(QStringLiteral(":hostname"), node.hostname);
    query.bindValue(QStringLiteral(":address"), node.address);
    query.bindValue(QStringLiteral(":ssh_port"), static_cast<int>(node.sshPort));
    query.bindValue(QStringLiteral(":ssh_user"), node.sshUser);
    query.bindValue(QStringLiteral(":ssh_alias"), node.sshAlias);
    query.bindValue(QStringLiteral(":proxy_jump"), node.proxyJump);
    query.bindValue(QStringLiteral(":auth_method"),
                    domain::authMethodTable.keyOf(static_cast<int>(node.authMethod)));
    query.bindValue(QStringLiteral(":identity_file"), node.identityFile);
    query.bindValue(QStringLiteral(":host_key_fingerprint"), node.hostKeyFingerprint);
    query.bindValue(QStringLiteral(":environment"),
                    domain::nodeEnvironmentTable.keyOf(static_cast<int>(node.environment)));
    query.bindValue(QStringLiteral(":tags"), encodeStringList(node.tags));
    query.bindValue(QStringLiteral(":distribution"), node.distribution);
    query.bindValue(QStringLiteral(":os_version"), node.osVersion);
    query.bindValue(QStringLiteral(":kernel_version"), node.kernelVersion);
    query.bindValue(QStringLiteral(":architecture"), node.architecture);
    query.bindValue(QStringLiteral(":backend"),
                    domain::firewallBackendTable.keyOf(static_cast<int>(node.backend)));
    query.bindValue(QStringLiteral(":capabilities"), encodeJson(node.capabilities.toJson()));
    query.bindValue(QStringLiteral(":is_local"), encodeBool(node.isLocal));
    query.bindValue(QStringLiteral(":enabled"), encodeBool(node.enabled));
    query.bindValue(QStringLiteral(":connection_state"),
                    domain::connectionStateTable.keyOf(static_cast<int>(node.connection)));
    query.bindValue(QStringLiteral(":notes"), node.notes);
    query.bindValue(QStringLiteral(":deployed_revision_id"),
                    node.deployedRevisionId.isNull() ? QVariant()
                                                     : core::uuidToString(node.deployedRevisionId));
    query.bindValue(QStringLiteral(":deployed_revision_number"), node.deployedRevisionNumber);
}

} // namespace

core::Result<QList<domain::Node>> NodeRepository::loadAll()
{
    auto query = m_database.prepare(
        QStringLiteral("SELECT %1 FROM nodes ORDER BY environment DESC, display_name COLLATE NOCASE")
            .arg(kSelect),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("load nodes")));
    QList<domain::Node> nodes;
    while ((*query)->next())
        nodes.append(nodeFromRow(SqlRow(**query)));
    return nodes;
}

core::Result<domain::Node> NodeRepository::findById(const core::Uuid &id)
{
    auto query = m_database.prepare(
        QStringLiteral("SELECT %1 FROM nodes WHERE id = :id").arg(kSelect), kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(id));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("load node")));
    if (!(*query)->next())
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("node not found"), kCtx);
    return nodeFromRow(SqlRow(**query));
}

core::Result<domain::Node> NodeRepository::findByName(const QString &displayName)
{
    auto query = m_database.prepare(
        QStringLiteral("SELECT %1 FROM nodes WHERE display_name = :name COLLATE NOCASE").arg(kSelect),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":name"), displayName.trimmed());
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("load node by name")));
    if (!(*query)->next())
        return core::fail(core::ErrorCode::NotFound,
                          QStringLiteral("no node named \"%1\"").arg(displayName), kCtx);
    return nodeFromRow(SqlRow(**query));
}

core::Status NodeRepository::insert(const domain::Node &node)
{
    const auto validated = node.validate();
    if (!validated)
        return validated;
    auto query = m_database.prepare(
        QStringLiteral(
            "INSERT INTO nodes (id, display_name, hostname, address, ssh_port, ssh_user, ssh_alias,"
            " proxy_jump, auth_method, identity_file, host_key_fingerprint, environment, tags,"
            " distribution, os_version, kernel_version, architecture, backend, capabilities,"
            " is_local, enabled, connection_state, notes, deployed_revision_id,"
            " deployed_revision_number, created_at, modified_at, last_discovery_at,"
            " last_deployment_at, last_seen_at)"
            " VALUES (:id, :display_name, :hostname, :address, :ssh_port, :ssh_user, :ssh_alias,"
            " :proxy_jump, :auth_method, :identity_file, :host_key_fingerprint, :environment,"
            " :tags, :distribution, :os_version, :kernel_version, :architecture, :backend,"
            " :capabilities, :is_local, :enabled, :connection_state, :notes,"
            " :deployed_revision_id, :deployed_revision_number, :created_at, :modified_at,"
            " :last_discovery_at, :last_deployment_at, :last_seen_at)"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    const QDateTime now = QDateTime::currentDateTimeUtc();
    bindNode(**query, node);
    (*query)->bindValue(QStringLiteral(":created_at"),
                        encodeDateTime(node.createdAt.isValid() ? node.createdAt : now));
    (*query)->bindValue(QStringLiteral(":modified_at"), encodeDateTime(now));
    (*query)->bindValue(QStringLiteral(":last_discovery_at"), encodeDateTime(node.lastDiscoveryAt));
    (*query)->bindValue(QStringLiteral(":last_deployment_at"), encodeDateTime(node.lastDeploymentAt));
    (*query)->bindValue(QStringLiteral(":last_seen_at"), encodeDateTime(node.lastSeenAt));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("insert node")));
    return core::okStatus();
}

core::Status NodeRepository::update(const domain::Node &node)
{
    const auto validated = node.validate();
    if (!validated)
        return validated;
    auto query = m_database.prepare(
        QStringLiteral(
            "UPDATE nodes SET display_name = :display_name, hostname = :hostname, address = :address,"
            " ssh_port = :ssh_port, ssh_user = :ssh_user, ssh_alias = :ssh_alias,"
            " proxy_jump = :proxy_jump, auth_method = :auth_method, identity_file = :identity_file,"
            " host_key_fingerprint = :host_key_fingerprint, environment = :environment,"
            " tags = :tags, distribution = :distribution, os_version = :os_version,"
            " kernel_version = :kernel_version, architecture = :architecture, backend = :backend,"
            " capabilities = :capabilities, is_local = :is_local, enabled = :enabled,"
            " connection_state = :connection_state, notes = :notes,"
            " deployed_revision_id = :deployed_revision_id,"
            " deployed_revision_number = :deployed_revision_number, modified_at = :modified_at"
            " WHERE id = :id"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    bindNode(**query, node);
    (*query)->bindValue(QStringLiteral(":modified_at"), encodeDateTime(QDateTime::currentDateTimeUtc()));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("update node")));
    if ((*query)->numRowsAffected() == 0)
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("node not found"), kCtx);
    return core::okStatus();
}

core::Status NodeRepository::remove(const core::Uuid &id)
{
    auto query = m_database.prepare(
        QStringLiteral("DELETE FROM nodes WHERE id = :id AND is_local = 0"), kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(id));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("delete node")));
    if ((*query)->numRowsAffected() == 0) {
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("node not found, or it is the local node"), kCtx);
    }
    return core::okStatus();
}

core::Status NodeRepository::updateDiscoveryResult(const domain::Node &node)
{
    auto query = m_database.prepare(
        QStringLiteral("UPDATE nodes SET hostname = :hostname, distribution = :distribution,"
                       " os_version = :os_version, kernel_version = :kernel_version,"
                       " architecture = :architecture, backend = :backend,"
                       " capabilities = :capabilities, last_discovery_at = :discovered_at,"
                       " modified_at = :modified_at WHERE id = :id"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    const QDateTime now = QDateTime::currentDateTimeUtc();
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(node.id));
    (*query)->bindValue(QStringLiteral(":hostname"), node.hostname);
    (*query)->bindValue(QStringLiteral(":distribution"), node.distribution);
    (*query)->bindValue(QStringLiteral(":os_version"), node.osVersion);
    (*query)->bindValue(QStringLiteral(":kernel_version"), node.kernelVersion);
    (*query)->bindValue(QStringLiteral(":architecture"), node.architecture);
    (*query)->bindValue(QStringLiteral(":backend"),
                        domain::firewallBackendTable.keyOf(static_cast<int>(node.backend)));
    (*query)->bindValue(QStringLiteral(":capabilities"), encodeJson(node.capabilities.toJson()));
    (*query)->bindValue(QStringLiteral(":discovered_at"),
                        encodeDateTime(node.lastDiscoveryAt.isValid() ? node.lastDiscoveryAt : now));
    (*query)->bindValue(QStringLiteral(":modified_at"), encodeDateTime(now));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("update discovery result")));
    return core::okStatus();
}

core::Status NodeRepository::setConnectionState(const core::Uuid &id,
                                                domain::ConnectionState state,
                                                const QDateTime &seenAt)
{
    auto query = m_database.prepare(
        QStringLiteral("UPDATE nodes SET connection_state = :state, last_seen_at = :seen,"
                       " modified_at = :modified WHERE id = :id"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(id));
    (*query)->bindValue(QStringLiteral(":state"),
                        domain::connectionStateTable.keyOf(static_cast<int>(state)));
    (*query)->bindValue(QStringLiteral(":seen"), encodeDateTime(seenAt));
    (*query)->bindValue(QStringLiteral(":modified"), encodeDateTime(QDateTime::currentDateTimeUtc()));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("update connection state")));
    return core::okStatus();
}

core::Result<QList<domain::NodeGroup>> NodeRepository::loadGroups()
{
    auto query = m_database.prepare(
        QStringLiteral("SELECT id, name, description, tags FROM node_groups ORDER BY name COLLATE NOCASE"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("load node groups")));
    QList<domain::NodeGroup> groups;
    while ((*query)->next()) {
        domain::NodeGroup group;
        group.id = core::uuidFromStringOrNil((*query)->value(0).toString());
        group.name = (*query)->value(1).toString();
        group.description = (*query)->value(2).toString();
        group.tags = decodeStringList((*query)->value(3).toString());
        groups.append(group);
    }
    for (domain::NodeGroup &group : groups) {
        auto members = m_database.prepare(
            QStringLiteral("SELECT node_id FROM node_group_members WHERE group_id = :id ORDER BY position"),
            kCtx);
        if (!members)
            return std::unexpected(members.error());
        (*members)->bindValue(QStringLiteral(":id"), core::uuidToString(group.id));
        if (!(*members)->exec())
            return std::unexpected(queryError(**members, QStringLiteral("load node group members")));
        while ((*members)->next())
            group.memberIds.append((*members)->value(0).toString());
    }
    return groups;
}

core::Status NodeRepository::insertGroup(const domain::NodeGroup &group)
{
    if (group.id.isNull() || group.name.trimmed().isEmpty())
        return core::fail(core::ErrorCode::InvalidArgument, QStringLiteral("invalid node group"), kCtx);
    auto query = m_database.prepare(
        QStringLiteral("INSERT INTO node_groups (id, name, description, tags, created_at, modified_at)"
                       " VALUES (:id, :name, :description, :tags, :now, :now)"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    const QString now = encodeDateTime(QDateTime::currentDateTimeUtc());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(group.id));
    (*query)->bindValue(QStringLiteral(":name"), group.name.trimmed());
    (*query)->bindValue(QStringLiteral(":description"), group.description);
    (*query)->bindValue(QStringLiteral(":tags"), encodeStringList(group.tags));
    (*query)->bindValue(QStringLiteral(":now"), now);
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("insert node group")));

    auto member = m_database.prepare(
        QStringLiteral("INSERT INTO node_group_members (group_id, node_id, position)"
                       " VALUES (:group, :node, :position)"),
        kCtx);
    if (!member)
        return std::unexpected(member.error());
    int position = 0;
    for (const QString &nodeId : group.memberIds) {
        (*member)->bindValue(QStringLiteral(":group"), core::uuidToString(group.id));
        (*member)->bindValue(QStringLiteral(":node"), nodeId);
        (*member)->bindValue(QStringLiteral(":position"), position++);
        if (!(*member)->exec())
            return std::unexpected(queryError(**member, QStringLiteral("add node to group")));
    }
    return core::okStatus();
}

core::Status NodeRepository::removeGroup(const core::Uuid &id)
{
    auto query = m_database.prepare(QStringLiteral("DELETE FROM node_groups WHERE id = :id"), kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(id));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("delete node group")));
    return core::okStatus();
}

core::Status NodeRepository::setDeployedRevision(const core::Uuid &nodeId,
                                                 const core::Uuid &revisionId,
                                                 int revisionNumber,
                                                 const QDateTime &deployedAt)
{
    auto query = m_database.prepare(
        QStringLiteral("UPDATE nodes SET deployed_revision_id = :revision,"
                       " deployed_revision_number = :number, last_deployment_at = :deployed_at,"
                       " modified_at = :modified WHERE id = :id"),
        kCtx);
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":id"), core::uuidToString(nodeId));
    (*query)->bindValue(QStringLiteral(":revision"),
                        revisionId.isNull() ? QVariant() : core::uuidToString(revisionId));
    (*query)->bindValue(QStringLiteral(":number"), revisionNumber);
    (*query)->bindValue(QStringLiteral(":deployed_at"), encodeDateTime(deployedAt));
    (*query)->bindValue(QStringLiteral(":modified"), encodeDateTime(QDateTime::currentDateTimeUtc()));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("record deployed revision")));
    return core::okStatus();
}

} // namespace ww::db
