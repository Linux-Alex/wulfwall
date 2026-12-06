// Wulfwall — managed firewall node.
// SPDX-License-Identifier: MIT
#include "domain/Node.h"

#include <QJsonArray>

namespace ww::domain {
namespace {

QJsonArray toJsonArray(const QStringList &values)
{
    QJsonArray array;
    for (const QString &value : values)
        array.append(value);
    return array;
}

QStringList stringListFromJson(const QJsonValue &value)
{
    QStringList out;
    for (const QJsonValue &entry : value.toArray()) {
        const QString text = entry.toString();
        if (!text.isEmpty())
            out.append(text);
    }
    return out;
}

} // namespace

QJsonObject NodeCapabilities::toJson() const
{
    return QJsonObject{
        {QStringLiteral("nftables"), nftables},
        {QStringLiteral("iptablesNft"), iptablesNft},
        {QStringLiteral("iptablesLegacy"), iptablesLegacy},
        {QStringLiteral("ip6tables"), ip6tables},
        {QStringLiteral("ufw"), ufw},
        {QStringLiteral("firewalld"), firewalld},
        {QStringLiteral("netfilterPersistent"), netfilterPersistent},
        {QStringLiteral("docker"), docker},
        {QStringLiteral("dockerRootless"), dockerRootless},
        {QStringLiteral("wireguard"), wireguard},
        {QStringLiteral("nginx"), nginx},
        {QStringLiteral("apache"), apache},
        {QStringLiteral("caddy"), caddy},
        {QStringLiteral("systemd"), systemd},
        {QStringLiteral("ipv6Configured"), ipv6Configured},
        {QStringLiteral("ipForwarding"), ipForwarding},
        {QStringLiteral("passwordlessSudo"), passwordlessSudo},
        {QStringLiteral("notes"), toJsonArray(notes)},
    };
}

NodeCapabilities NodeCapabilities::fromJson(const QJsonObject &json)
{
    NodeCapabilities capabilities;
    const auto flag = [&json](const char *key, bool fallback) {
        const QJsonValue value = json.value(QLatin1StringView(key));
        return value.isBool() ? value.toBool() : fallback;
    };
    capabilities.nftables = flag("nftables", false);
    capabilities.iptablesNft = flag("iptablesNft", false);
    capabilities.iptablesLegacy = flag("iptablesLegacy", false);
    capabilities.ip6tables = flag("ip6tables", false);
    capabilities.ufw = flag("ufw", false);
    capabilities.firewalld = flag("firewalld", false);
    capabilities.netfilterPersistent = flag("netfilterPersistent", false);
    capabilities.docker = flag("docker", false);
    capabilities.dockerRootless = flag("dockerRootless", false);
    capabilities.wireguard = flag("wireguard", false);
    capabilities.nginx = flag("nginx", false);
    capabilities.apache = flag("apache", false);
    capabilities.caddy = flag("caddy", false);
    capabilities.systemd = flag("systemd", false);
    capabilities.ipv6Configured = flag("ipv6Configured", false);
    capabilities.ipForwarding = flag("ipForwarding", false);
    capabilities.passwordlessSudo = flag("passwordlessSudo", false);
    capabilities.notes = stringListFromJson(json.value(QStringLiteral("notes")));
    return capabilities;
}

QString Node::connectionSummary() const
{
    if (isLocal)
        return QStringLiteral("local system");
    const QString target = sshAlias.isEmpty() ? address : sshAlias;
    if (target.isEmpty())
        return QStringLiteral("not configured");
    const QString user = sshUser.isEmpty() ? QStringLiteral("root") : sshUser;
    return QStringLiteral("%1@%2:%3").arg(user, target, QString::number(sshPort));
}

core::Status Node::validate() const
{
    if (id.isNull())
        return core::fail(core::ErrorCode::InvalidArgument, QStringLiteral("node has no identifier"));
    const QString trimmedName = displayName.trimmed();
    if (trimmedName.isEmpty())
        return core::fail(core::ErrorCode::ValidationFailure, QStringLiteral("display name is required"));
    if (trimmedName.size() > 128)
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("display name must not exceed 128 characters"));
    if (!isLocal) {
        if (address.trimmed().isEmpty() && sshAlias.trimmed().isEmpty())
            return core::fail(core::ErrorCode::ValidationFailure,
                              QStringLiteral("remote node needs an address or an SSH alias"),
                              trimmedName);
        if (sshPort == 0)
            return core::fail(core::ErrorCode::ValidationFailure,
                              QStringLiteral("SSH port must be between 1 and 65535"), trimmedName);
        const QString user = sshUser.trimmed();
        if (user.isEmpty())
            return core::fail(core::ErrorCode::ValidationFailure,
                              QStringLiteral("SSH user is required for a remote node"), trimmedName);
        if (user.contains(QLatin1Char(' ')) || user.contains(QLatin1Char('@'))
            || user.contains(QLatin1Char(':'))) {
            return core::fail(core::ErrorCode::ValidationFailure,
                              QStringLiteral("SSH user contains characters that are not allowed"),
                              trimmedName);
        }
        if (authMethod == AuthMethod::KeyFile && identityFile.trimmed().isEmpty()) {
            return core::fail(core::ErrorCode::ValidationFailure,
                              QStringLiteral("key authentication needs an identity file path"),
                              trimmedName);
        }
    }
    return core::okStatus();
}

QJsonObject Node::toJson() const
{
    return QJsonObject{
        {QStringLiteral("id"), core::uuidToString(id)},
        {QStringLiteral("displayName"), displayName},
        {QStringLiteral("hostname"), hostname},
        {QStringLiteral("address"), address},
        {QStringLiteral("sshPort"), static_cast<int>(sshPort)},
        {QStringLiteral("sshUser"), sshUser},
        {QStringLiteral("sshAlias"), sshAlias},
        {QStringLiteral("proxyJump"), proxyJump},
        {QStringLiteral("authMethod"), authMethodTable.keyOf(static_cast<int>(authMethod))},
        {QStringLiteral("identityFile"), identityFile},
        {QStringLiteral("hostKeyFingerprint"), hostKeyFingerprint},
        {QStringLiteral("environment"), nodeEnvironmentTable.keyOf(static_cast<int>(environment))},
        {QStringLiteral("tags"), toJsonArray(tags)},
        {QStringLiteral("distribution"), distribution},
        {QStringLiteral("osVersion"), osVersion},
        {QStringLiteral("kernelVersion"), kernelVersion},
        {QStringLiteral("architecture"), architecture},
        {QStringLiteral("backend"), firewallBackendTable.keyOf(static_cast<int>(backend))},
        {QStringLiteral("capabilities"), capabilities.toJson()},
        {QStringLiteral("isLocal"), isLocal},
        {QStringLiteral("enabled"), enabled},
        {QStringLiteral("connection"), connectionStateTable.keyOf(static_cast<int>(connection))},
        {QStringLiteral("createdAt"), createdAt.toUTC().toString(Qt::ISODateWithMs)},
        {QStringLiteral("modifiedAt"), modifiedAt.toUTC().toString(Qt::ISODateWithMs)},
        {QStringLiteral("lastDiscoveryAt"), lastDiscoveryAt.toUTC().toString(Qt::ISODateWithMs)},
        {QStringLiteral("lastDeploymentAt"), lastDeploymentAt.toUTC().toString(Qt::ISODateWithMs)},
        {QStringLiteral("deployedRevisionId"),
         deployedRevisionId.isNull() ? QString() : core::uuidToString(deployedRevisionId)},
        {QStringLiteral("deployedRevisionNumber"), deployedRevisionNumber},
        {QStringLiteral("notes"), notes},
    };
}

core::Result<Node> Node::fromJson(const QJsonObject &json)
{
    Node node;
    const QString idText = json.value(QStringLiteral("id")).toString();
    const auto id = core::uuidFromString(idText);
    if (!id)
        return core::fail(core::ErrorCode::ParseFailure, QStringLiteral("invalid node identifier"));
    node.id = *id;
    node.displayName = json.value(QStringLiteral("displayName")).toString();
    node.hostname = json.value(QStringLiteral("hostname")).toString();
    node.address = json.value(QStringLiteral("address")).toString();
    node.sshPort = static_cast<quint16>(json.value(QStringLiteral("sshPort")).toInt(22));
    node.sshUser = json.value(QStringLiteral("sshUser")).toString();
    node.sshAlias = json.value(QStringLiteral("sshAlias")).toString();
    node.proxyJump = json.value(QStringLiteral("proxyJump")).toString();
    node.authMethod = static_cast<AuthMethod>(authMethodTable.valueOf(
        json.value(QStringLiteral("authMethod")).toString(), static_cast<int>(AuthMethod::Agent)));
    node.identityFile = json.value(QStringLiteral("identityFile")).toString();
    node.hostKeyFingerprint = json.value(QStringLiteral("hostKeyFingerprint")).toString();
    node.environment = static_cast<NodeEnvironment>(nodeEnvironmentTable.valueOf(
        json.value(QStringLiteral("environment")).toString(),
        static_cast<int>(NodeEnvironment::Development)));
    node.tags = stringListFromJson(json.value(QStringLiteral("tags")));
    node.distribution = json.value(QStringLiteral("distribution")).toString();
    node.osVersion = json.value(QStringLiteral("osVersion")).toString();
    node.kernelVersion = json.value(QStringLiteral("kernelVersion")).toString();
    node.architecture = json.value(QStringLiteral("architecture")).toString();
    node.backend = static_cast<FirewallBackendKind>(firewallBackendTable.valueOf(
        json.value(QStringLiteral("backend")).toString(),
        static_cast<int>(FirewallBackendKind::Unknown)));
    node.capabilities = NodeCapabilities::fromJson(json.value(QStringLiteral("capabilities")).toObject());
    node.isLocal = json.value(QStringLiteral("isLocal")).toBool(false);
    node.enabled = json.value(QStringLiteral("enabled")).toBool(true);
    node.connection = static_cast<ConnectionState>(connectionStateTable.valueOf(
        json.value(QStringLiteral("connection")).toString(),
        static_cast<int>(ConnectionState::Unknown)));
    node.notes = json.value(QStringLiteral("notes")).toString();

    const auto status = node.validate();
    if (!status)
        return std::unexpected(status.error());
    return node;
}

} // namespace ww::domain
