// Wulfwall — demonstration environment.
// SPDX-License-Identifier: MIT
#include "application/SeedData.h"

#include "application/StarterLibrary.h"
#include "application/Workspace.h"
#include "core/Logging.h"
#include "database/RowMapping.h"
#include "domain/BuiltinObjects.h"

#include <QHostInfo>

namespace ww::application::seed {
namespace {

const QString kSeededSetting = QStringLiteral("seed.demo.v1");

domain::NetworkObject makeObject(domain::ObjectType type, const QString &name, const QString &value,
                                 const QString &description, const QDateTime &now,
                                 const QStringList &tags = {})
{
    domain::NetworkObject object;
    object.id = core::newUuid();
    object.type = type;
    object.name = name;
    object.value = domain::normaliseObjectValue(type, value);
    object.description = description;
    object.tags = tags;
    object.scope = domain::ObjectScope::Global;
    object.createdAt = now;
    object.modifiedAt = now;
    if (type == domain::ObjectType::Fqdn)
        object.dynamicMode = domain::DynamicMode::Dns;
    if (type == domain::ObjectType::DockerLabelSelector)
        object.dynamicMode = domain::DynamicMode::DockerLabel;
    return object;
}

domain::NetworkObject makeGroup(domain::ObjectType type, const QString &name,
                                const QString &description, const QDateTime &now)
{
    domain::NetworkObject object;
    object.id = core::newUuid();
    object.type = type;
    object.name = name;
    object.description = description;
    object.createdAt = now;
    object.modifiedAt = now;
    return object;
}

core::Status fail(const core::Error &error) { return std::unexpected(error); }

} // namespace

core::Status ensureBaseline(Workspace &workspace)
{
    const QDateTime now = QDateTime::currentDateTimeUtc();

    // The "Any" wildcard must exist before any rule can reference it.
    auto existingAny = workspace.objects().findById(domain::anyObjectId());
    if (!existingAny && existingAny.error().code() == core::ErrorCode::NotFound) {
        db::Transaction transaction(workspace.database());
        if (!transaction.startedSuccessfully())
            return std::unexpected(transaction.startError());
        const auto status = workspace.objects().insert(domain::makeAnyObject(now));
        if (!status)
            return status;
        if (auto commitStatus = transaction.commit(); !commitStatus)
            return commitStatus;
    }

    // Seed once only.
    QSqlQuery check(workspace.database().handle());
    check.prepare(QStringLiteral("SELECT value FROM settings WHERE key = :key"));
    check.bindValue(QStringLiteral(":key"), kSeededSetting);
    if (check.exec() && check.next())
        return core::okStatus();

    db::Transaction transaction(workspace.database());
    if (!transaction.startedSuccessfully())
        return std::unexpected(transaction.startError());

    // -------------------------------------------------------------- nodes --
    const QString hostName = QHostInfo::localHostName();

    domain::Node local;
    local.id = core::newUuid();
    local.displayName = QStringLiteral("This workstation");
    local.hostname = hostName;
    local.isLocal = true;
    local.environment = domain::NodeEnvironment::Development;
    local.authMethod = domain::AuthMethod::Agent;
    local.tags = {QStringLiteral("local"), QStringLiteral("lab")};
    local.notes = QStringLiteral("Local system. Firewall changes are restricted to isolated "
                                 "environments.");
    local.createdAt = now;
    local.modifiedAt = now;
    if (auto status = workspace.nodes().insert(local); !status)
        return status;

    domain::Node edge;
    edge.id = core::newUuid();
    edge.displayName = QStringLiteral("edge-gw-01");
    edge.hostname = QStringLiteral("edge-gw-01.example.net");
    edge.address = QStringLiteral("192.0.2.10");
    edge.sshUser = QStringLiteral("admin");
    edge.sshPort = 22;
    edge.environment = domain::NodeEnvironment::Production;
    edge.authMethod = domain::AuthMethod::Agent;
    edge.tags = {QStringLiteral("edge"), QStringLiteral("public")};
    edge.notes = QStringLiteral("Example production gateway. Read-only until explicitly connected.");
    edge.createdAt = now;
    edge.modifiedAt = now;
    if (auto status = workspace.nodes().insert(edge); !status)
        return status;

    domain::Node lab;
    lab.id = core::newUuid();
    lab.displayName = QStringLiteral("lab-gw-01");
    lab.hostname = QStringLiteral("lab-gw-01.example.net");
    lab.address = QStringLiteral("198.51.100.10");
    lab.sshUser = QStringLiteral("lab");
    lab.sshPort = 2222;
    lab.environment = domain::NodeEnvironment::Testing;
    lab.authMethod = domain::AuthMethod::Agent;
    lab.tags = {QStringLiteral("lab")};
    lab.notes = QStringLiteral("Disposable test gateway for deployment rehearsals.");
    lab.createdAt = now;
    lab.modifiedAt = now;
    if (auto status = workspace.nodes().insert(lab); !status)
        return status;

    domain::NodeGroup productionGroup;
    productionGroup.id = core::newUuid();
    productionGroup.name = QStringLiteral("Production gateways");
    productionGroup.description = QStringLiteral("Nodes that carry real traffic");
    productionGroup.memberIds = {core::uuidToString(edge.id)};
    if (auto status = workspace.nodes().insertGroup(productionGroup); !status)
        return status;

    // ------------------------------------------------------------ objects --
    QHash<QString, core::Uuid> objectId;

    const auto addObject = [&](const domain::NetworkObject &object) -> core::Status {
        objectId.insert(object.name, object.id);
        return workspace.objects().insert(object);
    };

    auto status = addObject(makeObject(domain::ObjectType::Ipv4Subnet, QStringLiteral("Office LAN"),
                                      QStringLiteral("192.0.2.0/24"),
                                      QStringLiteral("Head-office network used as a management source"),
                                      now, {QStringLiteral("management")}));
    if (!status)
        return fail(status.error());

    status = addObject(makeObject(domain::ObjectType::Ipv4Host,
                                  QStringLiteral("Admin public IP (home)"),
                                  QStringLiteral("203.0.113.7"),
                                  QStringLiteral("Static address of the on-call administrator"),
                                  now, {QStringLiteral("management"), QStringLiteral("ssh")}));
    if (!status)
        return fail(status.error());

    status = addObject(makeObject(domain::ObjectType::Ipv6Subnet,
                                  QStringLiteral("Office IPv6"),
                                  QStringLiteral("2001:db8:20::/64"),
                                  QStringLiteral("IPv6 counterpart of the office network"), now));
    if (!status)
        return fail(status.error());

    status = addObject(makeObject(domain::ObjectType::Ipv4Subnet, QStringLiteral("DMZ web tier"),
                                  QStringLiteral("198.51.100.0/24"),
                                  QStringLiteral("Reverse-proxy addresses reachable from the internet"),
                                  now, {QStringLiteral("dmz")}));
    if (!status)
        return fail(status.error());

    status = addObject(makeObject(domain::ObjectType::Ipv4Subnet,
                                  QStringLiteral("Internal application network"),
                                  QStringLiteral("10.20.30.0/24"),
                                  QStringLiteral("Application services behind the proxy"), now));
    if (!status)
        return fail(status.error());

    status = addObject(makeObject(domain::ObjectType::VpnNetwork, QStringLiteral("VPN client pool"),
                                  QStringLiteral("10.90.0.0/24"),
                                  QStringLiteral("Address pool handed out by the WireGuard gateway"),
                                  now, {QStringLiteral("vpn")}));
    if (!status)
        return fail(status.error());

    status = addObject(makeObject(domain::ObjectType::Fqdn, QStringLiteral("intranet.example.com"),
                                  QStringLiteral("intranet.example.com"),
                                  QStringLiteral("Dynamic object: resolved by controlled refresh"), now));
    if (!status)
        return fail(status.error());

    // Services.
    const auto addService = [&](domain::ObjectType type, const QString &name, const QString &value,
                                const QString &description) -> core::Status {
        const auto result = addObject(makeObject(type, name, value, description, now,
                                                 {QStringLiteral("service")}));
        return result;
    };
    if (auto s = addService(domain::ObjectType::TcpService, QStringLiteral("HTTPS"), QStringLiteral("443"),
                            QStringLiteral("TLS web service")); !s)
        return fail(s.error());
    if (auto s = addService(domain::ObjectType::TcpService, QStringLiteral("HTTP"), QStringLiteral("80"),
                            QStringLiteral("Cleartext web service")); !s)
        return fail(s.error());
    if (auto s = addService(domain::ObjectType::TcpService, QStringLiteral("SSH"), QStringLiteral("22"),
                            QStringLiteral("Protected management service")); !s)
        return fail(s.error());
    if (auto s = addService(domain::ObjectType::UdpService, QStringLiteral("DNS"), QStringLiteral("53"),
                            QStringLiteral("Resolver")); !s)
        return fail(s.error());
    if (auto s = addService(domain::ObjectType::UdpService, QStringLiteral("WireGuard"),
                            QStringLiteral("51820"),
                            QStringLiteral("VPN transport")); !s)
        return fail(s.error());
    if (auto s = addService(domain::ObjectType::IcmpService, QStringLiteral("ICMP echo request"),
                            QStringLiteral("echo-request"),
                            QStringLiteral("Diagnostics")); !s)
        return fail(s.error());
    if (auto s = addService(domain::ObjectType::PortRange, QStringLiteral("High ports"),
                            QStringLiteral("32768-60999"),
                            QStringLiteral("Ephemeral source ports")); !s)
        return fail(s.error());

    // Schedule.
    const QString businessHours =
        QStringLiteral("{\"days\":[1,2,3,4,5],\"start\":\"08:00\",\"end\":\"18:00\"}");
    if (auto s = addObject(makeObject(domain::ObjectType::Schedule,
                                      QStringLiteral("Business hours"), businessHours,
                                      QStringLiteral("Monday to Friday, 08:00-18:00"), now));
        !s)
        return fail(s.error());

    // Zones.
    if (auto s = addObject(makeObject(domain::ObjectType::SecurityZone, QStringLiteral("Internet-facing"),
                                      QStringLiteral("wan"), QStringLiteral("Public interface"), now));
        !s)
        return fail(s.error());
    if (auto s = addObject(makeObject(domain::ObjectType::SecurityZone, QStringLiteral("Internal"),
                                      QStringLiteral("lan"), QStringLiteral("Private network"), now));
        !s)
        return fail(s.error());

    // Static groups, including a nested group.
    auto trusted = makeGroup(domain::ObjectType::GroupStatic,
                             QStringLiteral("Trusted management sources"),
                             QStringLiteral("Everything allowed to reach SSH"), now);
    if (auto s = workspace.objects().insert(trusted); !s)
        return fail(s.error());
    objectId.insert(trusted.name, trusted.id);

    auto webServices = makeGroup(domain::ObjectType::GroupStatic, QStringLiteral("Public web services"),
                                 QStringLiteral("Ports exposed to the internet"), now);
    if (auto s = workspace.objects().insert(webServices); !s)
        return fail(s.error());
    objectId.insert(webServices.name, webServices.id);

    auto webTier = makeGroup(domain::ObjectType::GroupStatic, QStringLiteral("Public endpoints"),
                             QStringLiteral("Destinations served by the reverse proxy"), now);
    if (auto s = workspace.objects().insert(webTier); !s)
        return fail(s.error());
    objectId.insert(webTier.name, webTier.id);

    auto dynamicGroup = makeGroup(domain::ObjectType::GroupDynamic,
                                  QStringLiteral("Container web tier"),
                                  QStringLiteral("Containers labelled com.example.role=web"), now);
    dynamicGroup.dynamicMode = domain::DynamicMode::DockerLabel;
    dynamicGroup.value = QStringLiteral("com.example.role=web");
    dynamicGroup.allowUnresolved = true;
    if (auto s = workspace.objects().insert(dynamicGroup); !s)
        return fail(s.error());
    objectId.insert(dynamicGroup.name, dynamicGroup.id);

    if (auto s = workspace.objects().setGroupMembers(
            trusted.id, {objectId.value(QStringLiteral("Office LAN")),
                         objectId.value(QStringLiteral("Admin public IP (home)")),
                         objectId.value(QStringLiteral("VPN client pool"))});
        !s)
        return fail(s.error());
    if (auto s = workspace.objects().setGroupMembers(
            webServices.id, {objectId.value(QStringLiteral("HTTPS")),
                             objectId.value(QStringLiteral("HTTP"))});
        !s)
        return fail(s.error());
    if (auto s = workspace.objects().setGroupMembers(
            webTier.id, {objectId.value(QStringLiteral("DMZ web tier")),
                         dynamicGroup.id});
        !s)
        return fail(s.error());

    // Objects the NAT example needs.
    if (auto natObjStatus = addObject(makeObject(domain::ObjectType::Ipv4Host,
                                                QStringLiteral("Reverse proxy host"),
                                                QStringLiteral("198.51.100.10"),
                                                QStringLiteral("Host that terminates TLS in the DMZ"),
                                                now, {QStringLiteral("dmz")}));
        !natObjStatus)
        return fail(natObjStatus.error());
    if (auto egressStatus = addObject(makeObject(domain::ObjectType::Ipv4Host,
                                                QStringLiteral("Public egress address"),
                                                QStringLiteral("203.0.113.10"),
                                                QStringLiteral("Address used for outbound NAT"),
                                                now));
        !egressStatus)
        return fail(egressStatus.error());
    if (auto wgStatus = addObject(makeObject(domain::ObjectType::Interface,
                                            QStringLiteral("wg0"), QStringLiteral("wg0"),
                                            QStringLiteral("WireGuard interface on the gateway"),
                                            now));
        !wgStatus)
        return fail(wgStatus.error());

    // ------------------------------------------------------------- policy --
    domain::Policy policy;
    policy.id = core::newUuid();
    policy.name = QStringLiteral("Edge access policy");
    policy.description = QStringLiteral("Example policy showing management protection, public "
                                        "services and an explicit default deny.");
    policy.kind = domain::PolicyKind::Access;
    policy.nodeId = edge.id;
    policy.state = domain::RevisionState::Draft;
    policy.createdBy = QStringLiteral("seed");
    policy.modifiedBy = QStringLiteral("seed");
    policy.createdAt = now;
    policy.modifiedAt = now;

    domain::PolicySection management;
    management.id = core::newUuid();
    management.name = QStringLiteral("Management access");
    management.description = QStringLiteral("SSH is reachable only from approved sources");
    management.order = 1;

    domain::PolicySection publicServices;
    publicServices.id = core::newUuid();
    publicServices.name = QStringLiteral("Public services");
    publicServices.description = QStringLiteral("Ports the reverse proxy needs");
    publicServices.order = 2;

    domain::PolicySection defaults;
    defaults.id = core::newUuid();
    defaults.name = QStringLiteral("Default");
    defaults.description = QStringLiteral("Everything else is dropped and logged");
    defaults.order = 3;

    const auto addRule = [&](domain::PolicySection &section, const QString &name,
                             domain::RuleAction action, const QList<core::Uuid> &sources,
                             const QList<core::Uuid> &destinations,
                             const QList<core::Uuid> &services, domain::LogMode logging,
                             const QString &comment) {
        domain::Rule rule;
        rule.id = core::newUuid();
        rule.name = name;
        rule.action = action;
        rule.logging = logging;
        rule.sources = sources;
        rule.destinations = destinations;
        rule.services = services;
        rule.comment = comment;
        rule.order = static_cast<int>(section.rules.size()) + 1;
        section.rules.append(rule);
    };

    const core::Uuid anyId = domain::anyObjectId();
    addRule(management, QStringLiteral("Allow SSH from trusted sources"),
            domain::RuleAction::Allow, {trusted.id}, {anyId},
            {objectId.value(QStringLiteral("SSH"))}, domain::LogMode::Connections,
            QStringLiteral("Management access stays available, but only from approved networks."));
    addRule(management, QStringLiteral("Drop SSH from anywhere else"),
            domain::RuleAction::Deny, {anyId}, {anyId},
            {objectId.value(QStringLiteral("SSH"))}, domain::LogMode::Both,
            QStringLiteral("Explicit deny documents intent and produces visible log evidence."));
    addRule(publicServices, QStringLiteral("Public web traffic to the proxy"),
            domain::RuleAction::Allow, {anyId}, {webTier.id}, {webServices.id},
            domain::LogMode::Connections, QStringLiteral("HTTPS/HTTP to the reverse proxy tier."));
    addRule(publicServices, QStringLiteral("WireGuard transport"),
            domain::RuleAction::Allow, {anyId}, {anyId},
            {objectId.value(QStringLiteral("WireGuard"))}, domain::LogMode::Connections,
            QStringLiteral("VPN transport must reach the gateway itself."));
    addRule(defaults, QStringLiteral("Allow diagnostics from the office"),
            domain::RuleAction::Allow, {objectId.value(QStringLiteral("Office LAN"))}, {anyId},
            {objectId.value(QStringLiteral("ICMP echo request"))}, domain::LogMode::None,
            QStringLiteral("Ping is useful for reachability checks."));
    addRule(defaults, QStringLiteral("Default deny"),
            domain::RuleAction::Deny, {anyId}, {anyId}, {anyId}, domain::LogMode::Connections,
            QStringLiteral("Catch-all deny. Every deployment relies on this rule existing."));

    policy.sections = {management, publicServices, defaults};

    if (auto s = workspace.policies().insertPolicy(policy); !s)
        return fail(s.error());
    for (const domain::PolicySection &section : policy.sections) {
        if (auto s = workspace.policies().insertSection(policy.id, section); !s)
            return fail(s.error());
        for (const domain::Rule &rule : section.rules) {
            if (auto s = workspace.policies().insertRule(section.id, rule, rule.order); !s)
                return fail(s.error());
        }
    }

    // NAT policy for the same node: the artefact deployed to edge-gw-01 carries both.
    domain::Policy natPolicy;
    natPolicy.id = core::newUuid();
    natPolicy.name = QStringLiteral("Edge NAT policy");
    natPolicy.description = QStringLiteral("Example translation policy: publish the proxy, "
                                           "masquerade VPN clients, source-NAT outbound.");
    natPolicy.kind = domain::PolicyKind::Nat;
    natPolicy.nodeId = edge.id;
    natPolicy.createdBy = QStringLiteral("seed");
    natPolicy.modifiedBy = QStringLiteral("seed");
    natPolicy.createdAt = now;
    natPolicy.modifiedAt = now;
    domain::PolicySection natSection;
    natSection.id = core::newUuid();
    natSection.name = QStringLiteral("Translation");
    natSection.order = 1;
    natPolicy.sections = {natSection};

    const auto addNatRule = [&natSection](const QString &name, domain::NatKind kind,
                                          const QList<core::Uuid> &sources,
                                          const QList<core::Uuid> &destinations,
                                          const QList<core::Uuid> &services,
                                          const QList<core::Uuid> &translated,
                                          const QString &comment) {
        domain::Rule rule;
        rule.id = core::newUuid();
        rule.name = name;
        rule.action = domain::RuleAction::Allow;
        rule.logging = domain::LogMode::Connections;
        rule.sources = sources;
        rule.destinations = destinations;
        rule.services = services;
        rule.comment = comment;
        rule.order = static_cast<int>(natSection.rules.size()) + 1;
        rule.nat.kind = kind;
        if (kind == domain::NatKind::DestinationNat)
            rule.nat.translatedDestinations = translated;
        else
            rule.nat.translatedSources = translated;
        natSection.rules.append(rule);
    };

    addNatRule(QStringLiteral("Publish HTTPS to the proxy"), domain::NatKind::DestinationNat,
               {anyId}, {anyId}, {objectId.value(QStringLiteral("HTTPS"))},
               {objectId.value(QStringLiteral("Reverse proxy host"))},
               QStringLiteral("DNAT :443 to the proxy; the filter rule in the access policy "
                              "decides who may reach it."));
    addNatRule(QStringLiteral("Masquerade VPN clients"),
               domain::NatKind::Masquerade, {objectId.value(QStringLiteral("VPN client pool"))},
               {anyId}, {anyId}, {},
               QStringLiteral("Traffic from the VPN pool leaves through wg0 as the gateway."));
    addNatRule(QStringLiteral("Source-NAT internal egress"), domain::NatKind::SourceNat,
               {objectId.value(QStringLiteral("Internal application network"))},
               {anyId}, {anyId},
               {objectId.value(QStringLiteral("Public egress address"))},
               QStringLiteral("Application hosts appear as one public address."));

    if (auto s = workspace.policies().insertPolicy(natPolicy); !s)
        return fail(s.error());
    if (auto s = workspace.policies().insertSection(natPolicy.id, natSection); !s)
        return fail(s.error());
    for (const domain::Rule &rule : natSection.rules) {
        if (auto s = workspace.policies().insertRule(natSection.id, rule, rule.order); !s)
            return fail(s.error());
    }

    // A second, empty policy so the policy list is not a single row.
    domain::Policy labPolicy;
    labPolicy.id = core::newUuid();
    labPolicy.name = QStringLiteral("Lab rehearsal policy");
    labPolicy.description = QStringLiteral("Empty draft used to rehearse the editor");
    labPolicy.kind = domain::PolicyKind::Access;
    labPolicy.nodeId = lab.id;
    labPolicy.createdBy = QStringLiteral("seed");
    labPolicy.modifiedBy = QStringLiteral("seed");
    labPolicy.createdAt = now;
    labPolicy.modifiedAt = now;
    domain::PolicySection labSection;
    labSection.id = core::newUuid();
    labSection.name = QStringLiteral("Draft rules");
    labSection.order = 1;
    labPolicy.sections = {labSection};
    if (auto s = workspace.policies().insertPolicy(labPolicy); !s)
        return fail(s.error());
    if (auto s = workspace.policies().insertSection(labPolicy.id, labSection); !s)
        return fail(s.error());

    // Remember that seeding happened.
    auto marker = workspace.database().prepare(
        QStringLiteral("INSERT INTO settings (key, value, modified_at) VALUES (:key, :value, :now)"));
    if (!marker)
        return std::unexpected(marker.error());
    (*marker)->bindValue(QStringLiteral(":key"), kSeededSetting);
    (*marker)->bindValue(QStringLiteral(":value"), QStringLiteral("1"));
    (*marker)->bindValue(QStringLiteral(":now"), db::encodeDateTime(now));
    if (!(*marker)->exec())
        return std::unexpected(db::queryError(**marker, QStringLiteral("record seed marker")));

    const auto commitStatus = transaction.commit();
    if (!commitStatus)
        return commitStatus;

    workspace.recordAudit(QStringLiteral("database"), QStringLiteral("database.seed"),
                          QStringLiteral("demonstration environment"),
                          QString::fromLatin1(domain::audit::OutcomeOk),
                          QStringLiteral("Inserted example objects, nodes and policies"));
    qCInfo(lcDb) << "inserted demonstration environment";
    return core::okStatus();
}

core::Status removeDemoData(Workspace &workspace)
{
    db::Transaction transaction(workspace.database());
    if (!transaction.startedSuccessfully())
        return std::unexpected(transaction.startError());

    // Policies first (cascades to sections, rules and references).
    const auto summaries = workspace.policies().listSummaries();
    if (!summaries)
        return std::unexpected(summaries.error());
    for (const db::PolicySummary &summary : *summaries) {
        if (auto s = workspace.policies().deletePolicy(summary.id); !s)
            return s;
    }

    QSqlQuery nodes(workspace.database().handle());
    if (!nodes.exec(QStringLiteral("DELETE FROM nodes WHERE is_local = 0")))
        return std::unexpected(db::queryError(nodes, QStringLiteral("delete demo nodes")));
    QSqlQuery objects(workspace.database().handle());
    objects.prepare(QStringLiteral("DELETE FROM network_objects WHERE id <> :any"));
    objects.bindValue(QStringLiteral(":any"), core::uuidToString(domain::anyObjectId()));
    if (!objects.exec())
        return std::unexpected(db::queryError(objects, QStringLiteral("delete demo objects")));
    QSqlQuery settings(workspace.database().handle());
    settings.prepare(QStringLiteral("DELETE FROM settings WHERE key = :key"));
    settings.bindValue(QStringLiteral(":key"), kSeededSetting);
    if (!settings.exec())
        return std::unexpected(db::queryError(settings, QStringLiteral("clear seed marker")));

    const auto commitStatus = transaction.commit();
    if (!commitStatus)
        return commitStatus;

    workspace.recordAudit(QStringLiteral("database"), QStringLiteral("database.demo_removed"),
                          QStringLiteral("demonstration environment"),
                          QString::fromLatin1(domain::audit::OutcomeOk));
    const auto reloadStatus = workspace.reloadAll();
    if (!reloadStatus)
        return reloadStatus;
    return core::okStatus();
}

} // namespace ww::application::seed