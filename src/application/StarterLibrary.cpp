// Wulfwall — starter catalogue of common services, protocols and networks.
// SPDX-License-Identifier: MIT
#include "StarterLibrary.h"

#include "application/Workspace.h"
#include "core/Logging.h"
#include "domain/NetworkObject.h"

#include <QHash>

namespace ww::application::seed {
namespace {

struct Entry {
    domain::ObjectType type;
    const char *name;
    const char *value;
    const char *description;
};

/// Well-known TCP services.
constexpr Entry kTcpServices[] = {
    {domain::ObjectType::TcpService, "FTP", "21", "File transfer (control channel)"},
    {domain::ObjectType::TcpService, "Telnet", "23", "Cleartext remote login; avoid on untrusted networks"},
    {domain::ObjectType::TcpService, "SMTP", "25", "Mail submission between servers"},
    {domain::ObjectType::TcpService, "DNS over TCP", "53", "Resolver, TCP for large answers and zone transfer"},
    {domain::ObjectType::TcpService, "POP3S", "995", "Mail retrieval over TLS"},
    {domain::ObjectType::TcpService, "IMAPS", "993", "Mail access over TLS"},
    {domain::ObjectType::TcpService, "SMTPS", "465", "Mail submission over TLS"},
    {domain::ObjectType::TcpService, "Submission", "587", "Authenticated mail submission"},
    {domain::ObjectType::TcpService, "LDAP", "389", "Directory access"},
    {domain::ObjectType::TcpService, "LDAPS", "636", "Directory access over TLS"},
    {domain::ObjectType::TcpService, "SMB", "445", "Windows file sharing"},
    {domain::ObjectType::TcpService, "NFS", "2049", "Network file system"},
    {domain::ObjectType::TcpService, "HTTPS (alt)", "8443", "Alternative TLS web port"},
    {domain::ObjectType::TcpService, "HTTP (alt)", "8080", "Alternative cleartext web port"},
    {domain::ObjectType::TcpService, "MSSQL", "1433", "Microsoft SQL Server"},
    {domain::ObjectType::TcpService, "MySQL", "3306", "MySQL or MariaDB"},
    {domain::ObjectType::TcpService, "PostgreSQL", "5432", "PostgreSQL"},
    {domain::ObjectType::TcpService, "Redis", "6379", "Redis; must never be public"},
    {domain::ObjectType::TcpService, "MongoDB", "27017", "MongoDB"},
    {domain::ObjectType::TcpService, "Elasticsearch", "9200", "Elasticsearch HTTP API"},
    {domain::ObjectType::TcpService, "RDP", "3389", "Windows remote desktop"},
    {domain::ObjectType::TcpService, "VNC", "5900", "Virtual network computing"},
    {domain::ObjectType::TcpService, "Grafana", "3000", "Grafana dashboards"},
    {domain::ObjectType::TcpService, "Prometheus", "9090", "Prometheus metrics and UI"},
    {domain::ObjectType::TcpService, "Node exporter", "9100", "Prometheus node exporter"},
    {domain::ObjectType::TcpService, "MQTT", "1883", "Message queue telemetry transport"},
    {domain::ObjectType::TcpService, "MQTTS", "8883", "MQTT over TLS"},
    {domain::ObjectType::TcpService, "AMQP", "5672", "AMQP message broker"},
    {domain::ObjectType::TcpService, "Docker registry", "5000", "Container image registry"},
    {domain::ObjectType::TcpService, "Kubernetes API", "6443", "Kubernetes control plane"},
    {domain::ObjectType::TcpService, "Ollama", "11434", "Local model server"},
    {domain::ObjectType::TcpService, "RustDesk relay", "21117", "RustDesk relay port"},
};

/// Well-known UDP services.
constexpr Entry kUdpServices[] = {
    {domain::ObjectType::UdpService, "NTP", "123", "Time synchronisation"},
    {domain::ObjectType::UdpService, "DHCP server", "67", "Address assignment"},
    {domain::ObjectType::UdpService, "DHCP client", "68", "Address request"},
    {domain::ObjectType::UdpService, "TFTP", "69", "Trivial file transfer"},
    {domain::ObjectType::UdpService, "SNMP", "161", "Device monitoring"},
    {domain::ObjectType::UdpService, "Syslog", "514", "Remote logging"},
    {domain::ObjectType::UdpService, "IKE", "500", "IPsec key exchange"},
    {domain::ObjectType::UdpService, "IPsec NAT-T", "4500", "IPsec through NAT"},
    {domain::ObjectType::UdpService, "OpenVPN", "1194", "VPN transport"},
    {domain::ObjectType::UdpService, "mDNS", "5353", "Local service discovery"},
    {domain::ObjectType::UdpService, "WireGuard (alt)", "51821", "Second VPN listener"},
};

/// ICMP types worth naming.
constexpr Entry kIcmpServices[] = {
    {domain::ObjectType::IcmpService, "ICMP echo reply", "echo-reply", "Reply to a ping"},
    {domain::ObjectType::IcmpService, "ICMP destination unreachable", "destination-unreachable",
     "Path problem reporting"},
    {domain::ObjectType::IcmpService, "ICMP time exceeded", "time-exceeded", "TTL expiry reporting"},
};

/// IP protocols as objects, for rules that are not port based.
constexpr Entry kProtocols[] = {
    {domain::ObjectType::Protocol, "TCP protocol", "tcp", "All TCP traffic"},
    {domain::ObjectType::Protocol, "UDP protocol", "udp", "All UDP traffic"},
    {domain::ObjectType::Protocol, "ICMP protocol", "icmp", "All ICMP traffic"},
    {domain::ObjectType::Protocol, "ICMPv6 protocol", "icmpv6", "All ICMPv6 traffic"},
    {domain::ObjectType::Protocol, "GRE", "gre", "Generic routing encapsulation (tunnels)"},
    {domain::ObjectType::Protocol, "ESP", "esp", "IPsec encrypted payload"},
    {domain::ObjectType::Protocol, "AH", "ah", "IPsec authentication header"},
    {domain::ObjectType::Protocol, "SCTP", "sctp", "Stream control transmission"},
    {domain::ObjectType::Protocol, "VRRP", "vrrp", "Router redundancy"},
    {domain::ObjectType::Protocol, "OSPF", "ospf", "Routing protocol"},
};

/// Private address ranges, useful in almost every policy.
constexpr Entry kNetworks[] = {
    {domain::ObjectType::Ipv4Subnet, "Private 10/8", "10.0.0.0/8", "RFC 1918 private range"},
    {domain::ObjectType::Ipv4Subnet, "Private 172.16/12", "172.16.0.0/12", "RFC 1918 private range"},
    {domain::ObjectType::Ipv4Subnet, "Private 192.168/16", "192.168.0.0/16", "RFC 1918 private range"},
    {domain::ObjectType::Ipv4Subnet, "Link local 169.254/16", "169.254.0.0/16", "RFC 3927 link-local"},
    {domain::ObjectType::Ipv6Subnet, "IPv6 unique local", "fc00::/7", "RFC 4193 unique local addresses"},
    {domain::ObjectType::Ipv6Subnet, "IPv6 link local", "fe80::/10", "IPv6 link-local addresses"},
};

/// Groups created when they do not exist yet; members are matched by name.
struct GroupEntry {
    const char *name;
    domain::ObjectType type;
    const char *description;
    const char *members[12];
};

constexpr GroupEntry kGroups[] = {
    {"Web services", domain::ObjectType::GroupStatic, "Ports a public web tier usually needs",
     {"HTTP", "HTTPS", "HTTP (alt)", "HTTPS (alt)", nullptr}},
    {"Management services", domain::ObjectType::GroupStatic, "Administrative access paths",
     {"SSH", "HTTPS", "RDP", "VNC", nullptr}},
    {"Mail services", domain::ObjectType::GroupStatic, "Mail transport ports",
     {"SMTP", "Submission", "SMTPS", "IMAPS", "POP3S", nullptr}},
    {"Database services", domain::ObjectType::GroupStatic,
     "Datastores that must stay private", {"PostgreSQL", "MySQL", "MongoDB", "Redis", nullptr}},
    {"Monitoring services", domain::ObjectType::GroupStatic, "Observability endpoints",
     {"Prometheus", "Grafana", "Node exporter", "SNMP", nullptr}},
    {"VPN services", domain::ObjectType::GroupStatic, "VPN transport and key exchange",
     {"WireGuard", "WireGuard (alt)", "OpenVPN", "IKE", "IPsec NAT-T", nullptr}},
    {"Private networks", domain::ObjectType::GroupStatic, "RFC 1918 plus unique local IPv6",
     {"Private 10/8", "Private 172.16/12", "Private 192.168/16", "IPv6 unique local", nullptr}},
    {"ICMP diagnostics", domain::ObjectType::GroupStatic, "Ping and Path-MTU reporting",
     {"ICMP echo request", "ICMP echo reply", "ICMP destination unreachable",
      "ICMP time exceeded", nullptr}},
};

core::Uuid insertEntry(Workspace &workspace, const Entry &entry, const QDateTime &now)
{
    const auto type = entry.type;
    auto existing = workspace.objects().findByName(QString::fromUtf8(entry.name));
    if (existing && existing->type == type)
        return existing->id;

    domain::NetworkObject object;
    object.id = core::newUuid();
    object.type = type;
    object.name = QString::fromUtf8(entry.name);
    object.value = domain::normaliseObjectValue(type, QString::fromUtf8(entry.value));
    object.description = QString::fromUtf8(entry.description);
    object.tags = {QStringLiteral("catalogue")};
    object.scope = domain::ObjectScope::Global;
    object.createdAt = now;
    object.modifiedAt = now;
    if (const auto status = workspace.objects().insert(object); !status) {
        qCWarning(lcDb) << "cannot add catalogue object" << object.name << ":"
                        << status.error().toString();
        return {};
    }
    return object.id;
}

} // namespace

core::Status ensureStarterLibrary(Workspace &workspace)
{
    // The in-memory read model may be empty (a fresh workspace, or right after
    // seeding), so refresh it before matching names against what is stored.
    if (workspace.objectList().isEmpty()) {
        if (const auto status = workspace.reloadAll(); !status)
            qCWarning(lcDb) << "catalogue: cannot reload objects:" << status.error().toString();
    }

    const QDateTime now = QDateTime::currentDateTimeUtc();
    QHash<QString, core::Uuid> idsByName;
    for (const domain::NetworkObject &object : workspace.objectList())
        idsByName.insert(object.name.toLower(), object.id);

    db::Transaction transaction(workspace.database());
    if (!transaction.startedSuccessfully())
        return std::unexpected(transaction.startError());

    int added = 0;
    const auto addAll = [&](const auto &entries) {
        for (const Entry &entry : entries) {
            const QString key = QString::fromUtf8(entry.name).toLower();
            if (idsByName.contains(key))
                continue;
            const core::Uuid id = insertEntry(workspace, entry, now);
            if (!id.isNull()) {
                idsByName.insert(key, id);
                ++added;
            }
        }
    };
    addAll(kTcpServices);
    addAll(kUdpServices);
    addAll(kIcmpServices);
    addAll(kProtocols);
    addAll(kNetworks);

    for (const GroupEntry &group : kGroups) {
        const QString key = QString::fromUtf8(group.name).toLower();
        if (idsByName.contains(key))
            continue;
        domain::NetworkObject object;
        object.id = core::newUuid();
        object.type = group.type;
        object.name = QString::fromUtf8(group.name);
        object.description = QString::fromUtf8(group.description);
        object.tags = {QStringLiteral("catalogue")};
        object.createdAt = now;
        object.modifiedAt = now;
        if (const auto status = workspace.objects().insert(object); !status) {
            qCWarning(lcDb) << "cannot add catalogue group" << object.name;
            continue;
        }
        QList<core::Uuid> members;
        for (const char *memberName : group.members) {
            if (memberName == nullptr)
                break;
            const auto it = idsByName.constFind(QString::fromUtf8(memberName).toLower());
            if (it != idsByName.constEnd() && !members.contains(it.value()))
                members.append(it.value());
        }
        if (const auto status = workspace.objects().setGroupMembers(object.id, members); !status) {
            qCWarning(lcDb) << "cannot fill catalogue group" << object.name;
        }
        idsByName.insert(key, object.id);
        ++added;
    }

    if (const auto status = transaction.commit(); !status)
        return status;

    if (added > 0) {
        qCInfo(lcDb) << "starter catalogue: added" << added << "objects";
        workspace.recordAudit(QStringLiteral("object"), QStringLiteral("object.catalogue_seed"),
                              QStringLiteral("starter catalogue"),
                              QString::fromLatin1(domain::audit::OutcomeOk),
                              QStringLiteral("%1 objects added").arg(added));
    }
    return core::okStatus();
}

} // namespace ww::application::seed