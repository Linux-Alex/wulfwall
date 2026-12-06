// Wulfwall — pure parsers for discovery tool output.
// SPDX-License-Identifier: MIT
#include "discovery/DiscoveryParsers.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QRegularExpression>
#include <QSet>
#include <QStringList>

#include <functional>

namespace ww::discovery {
namespace {

const QString kCtx = QStringLiteral("Discovery parser");

/// Hard caps so a hostile or broken tool cannot exhaust memory.
constexpr int kMaxInterfaces = 512;
constexpr int kMaxAddressesPerInterface = 64;
constexpr int kMaxRoutes = 4096;
constexpr int kMaxSockets = 4096;
constexpr int kMaxContainers = 1024;
constexpr int kMaxPeers = 1024;

QString interfaceKind(const QString &name, const QString &linkType)
{
    if (name == QStringLiteral("lo"))
        return QStringLiteral("loopback");
    if (name.startsWith(QStringLiteral("veth")))
        return QStringLiteral("veth");
    if (name.startsWith(QStringLiteral("br-")) || name.startsWith(QStringLiteral("docker"))
        || name.startsWith(QStringLiteral("virbr")))
        return QStringLiteral("bridge");
    if (name.startsWith(QStringLiteral("wg")) || name.startsWith(QStringLiteral("tun"))
        || name.startsWith(QStringLiteral("tap")))
        return QStringLiteral("wireguard");
    if (name.contains(QLatin1Char('.')))
        return QStringLiteral("vlan");
    if (linkType == QStringLiteral("bridge"))
        return QStringLiteral("bridge");
    if (linkType == QStringLiteral("ether"))
        return QStringLiteral("ether");
    return linkType.isEmpty() ? QStringLiteral("unknown") : linkType;
}

} // namespace

core::Result<QList<domain::DiscoveredInterface>> parseIpJsonAddresses(const QByteArray &output)
{
    QJsonParseError error{};
    const QJsonDocument doc = QJsonDocument::fromJson(output, &error);
    if (error.error != QJsonParseError::NoError)
        return core::fail(core::ErrorCode::ParseFailure, error.errorString(), kCtx);
    if (!doc.isArray())
        return core::fail(core::ErrorCode::ParseFailure, QStringLiteral("expected a JSON array"), kCtx);

    QList<domain::DiscoveredInterface> interfaces;
    for (const QJsonValue &entry : doc.array()) {
        if (interfaces.size() >= kMaxInterfaces)
            break;
        const QJsonObject item = entry.toObject();
        domain::DiscoveredInterface iface;
        iface.name = item.value(QStringLiteral("ifname")).toString();
        if (iface.name.isEmpty())
            continue;
        iface.mtu = item.value(QStringLiteral("mtu")).toInt(0);
        iface.mac = item.value(QStringLiteral("address")).toString();
        const QString operstate = item.value(QStringLiteral("operstate")).toString();
        iface.up = operstate.compare(QStringLiteral("down"), Qt::CaseInsensitive) != 0
            && operstate.compare(QStringLiteral("lowerlayerdown"), Qt::CaseInsensitive) != 0;
        const QJsonObject linkInfo = item.value(QStringLiteral("linkinfo")).toObject();
        QString linkType = linkInfo.value(QStringLiteral("info_kind")).toString();
        if (linkType.isEmpty())
            linkType = item.value(QStringLiteral("link_type")).toString();
        iface.kind = interfaceKind(iface.name, linkType);
        iface.master = item.value(QStringLiteral("master")).toString();
        iface.dockerManaged = iface.kind == QStringLiteral("veth")
            || iface.name.startsWith(QStringLiteral("br-"))
            || iface.name.startsWith(QStringLiteral("docker"));
        iface.vpn = iface.name.startsWith(QStringLiteral("wg"))
            || iface.kind == QStringLiteral("wireguard");

        int addressCount = 0;
        for (const QJsonValue &addrValue : item.value(QStringLiteral("addr_info")).toArray()) {
            if (addressCount >= kMaxAddressesPerInterface)
                break;
            const QJsonObject addr = addrValue.toObject();
            domain::DiscoveredAddress address;
            address.address = addr.value(QStringLiteral("local")).toString();
            if (address.address.isEmpty())
                continue;
            address.prefixLength = addr.value(QStringLiteral("prefixlen")).toInt(0);
            address.family = addr.value(QStringLiteral("family")).toString();
            address.scope = addr.value(QStringLiteral("scope")).toString();
            iface.addresses.append(address);
            ++addressCount;
        }
        interfaces.append(iface);
    }
    return interfaces;
}

core::Result<QList<domain::DiscoveredRoute>> parseIpJsonRoutes(const QByteArray &output)
{
    QJsonParseError error{};
    const QJsonDocument doc = QJsonDocument::fromJson(output, &error);
    if (error.error != QJsonParseError::NoError)
        return core::fail(core::ErrorCode::ParseFailure, error.errorString(), kCtx);
    if (!doc.isArray())
        return core::fail(core::ErrorCode::ParseFailure, QStringLiteral("expected a JSON array"), kCtx);

    QList<domain::DiscoveredRoute> routes;
    for (const QJsonValue &entry : doc.array()) {
        if (routes.size() >= kMaxRoutes)
            break;
        const QJsonObject item = entry.toObject();
        domain::DiscoveredRoute route;
        route.destination = item.value(QStringLiteral("dst")).toString(QStringLiteral("default"));
        route.gateway = item.value(QStringLiteral("gateway")).toString();
        route.device = item.value(QStringLiteral("dev")).toString();
        route.protocol = item.value(QStringLiteral("protocol")).toString();
        route.metric = item.value(QStringLiteral("metric")).toInt(0);
        const QJsonValue table = item.value(QStringLiteral("table"));
        route.table = table.isString() ? table.toString()
                                       : QString::number(table.toInt(0));
        if (route.table.isEmpty())
            route.table = QStringLiteral("main");
        routes.append(route);
    }
    return routes;
}

core::Result<QList<domain::DiscoveredListenSocket>> parseSsOutput(const QString &output)
{
    QList<domain::DiscoveredListenSocket> sockets;
    const QStringList lines = output.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    for (const QString &rawLine : lines) {
        if (sockets.size() >= kMaxSockets)
            break;
        const QString line = rawLine.trimmed();
        if (line.isEmpty() || line.startsWith(QStringLiteral("Netid"))
            || line.startsWith(QStringLiteral("State"))) {
            continue;
        }
        const QStringList fields = line.split(QRegularExpression(QStringLiteral("\\s+")),
                                             Qt::SkipEmptyParts);
        if (fields.size() < 5)
            continue;
        domain::DiscoveredListenSocket socket;
        socket.protocol = fields.at(0);
        socket.state = fields.at(1);

        // The local endpoint is the first field that ends in ":<port>".
        QString local;
        int localIndex = -1;
        for (int i = 3; i < fields.size(); ++i) {
            const QString &candidate = fields.at(i);
            const auto colon = candidate.lastIndexOf(QLatin1Char(':'));
            if (colon <= 0 || colon == candidate.size() - 1)
                continue;
            bool ok = false;
            const int port = candidate.mid(colon + 1).toInt(&ok);
            if (!ok || port < 0 || port > 65535)
                continue;
            local = candidate;
            localIndex = i;
            socket.port = port;
            break;
        }
        if (localIndex < 0)
            continue;
        const auto colon = local.lastIndexOf(QLatin1Char(':'));
        socket.localAddress = local.left(colon);
        if (socket.localAddress == QStringLiteral("*") || socket.localAddress.isEmpty())
            socket.localAddress = QStringLiteral("0.0.0.0");
        if (localIndex + 1 < fields.size())
            socket.state = socket.state; // peer column intentionally ignored
        // The remaining columns carry the "users:(("name",pid=..))" detail.
        for (int i = localIndex + 2; i < fields.size(); ++i) {
            const QString &field = fields.at(i);
            if (field.contains(QStringLiteral("users:")))
                socket.process = field;
        }
        sockets.append(socket);
    }
    return sockets;
}

core::Result<QList<domain::DiscoveredContainer>> parseDockerPsJson(const QByteArray &output)
{
    QList<domain::DiscoveredContainer> containers;
    const QList<QByteArray> lines = output.split('\n');
    for (const QByteArray &line : lines) {
        if (containers.size() >= kMaxContainers)
            break;
        const QByteArray trimmed = line.trimmed();
        if (trimmed.isEmpty())
            continue;
        QJsonParseError error{};
        const QJsonDocument doc = QJsonDocument::fromJson(trimmed, &error);
        if (error.error != QJsonParseError::NoError || !doc.isObject())
            continue; // partial or hostile line: skip, never abort the whole parse
        const QJsonObject item = doc.object();
        domain::DiscoveredContainer container;
        container.containerId = item.value(QStringLiteral("ID")).toString();
        container.name = item.value(QStringLiteral("Names")).toString();
        container.image = item.value(QStringLiteral("Image")).toString();
        container.state = item.value(QStringLiteral("State")).toString();
        const QString ports = item.value(QStringLiteral("Ports")).toString();
        if (!ports.isEmpty()) {
            for (const QString &port : ports.split(QLatin1Char(','), Qt::SkipEmptyParts))
                container.publishedPorts.append(port.trimmed());
        }
        const QString labels = item.value(QStringLiteral("Labels")).toString();
        if (!labels.isEmpty()) {
            for (const QString &pair : labels.split(QLatin1Char(','), Qt::SkipEmptyParts)) {
                const auto equals = pair.indexOf(QLatin1Char('='));
                if (equals <= 0)
                    continue;
                container.labels.insert(pair.left(equals).trimmed(), pair.mid(equals + 1));
            }
        }
        const QString project = container.labels.value(
            QStringLiteral("com.docker.compose.project"));
        if (!project.isEmpty())
            container.composeProject = project;
        if (!container.containerId.isEmpty())
            containers.append(container);
    }
    return containers;
}

core::Result<QStringList> parseDockerNetworksJson(const QByteArray &output, const QString &containerName)
{
    QJsonParseError error{};
    const QJsonDocument doc = QJsonDocument::fromJson(output.trimmed(), &error);
    if (error.error != QJsonParseError::NoError || !doc.isObject())
        return core::fail(core::ErrorCode::ParseFailure, error.errorString(), kCtx);
    QStringList addresses;
    const QJsonObject networks = doc.object();
    for (auto it = networks.constBegin(); it != networks.constEnd(); ++it) {
        const QJsonObject network = it.value().toObject();
        const QString ipv4 = network.value(QStringLiteral("IPAddress")).toString();
        const QString prefix = network.value(QStringLiteral("IPPrefixLen")).toString();
        if (!ipv4.isEmpty())
            addresses.append(QStringLiteral("%1=%2/%3").arg(it.key(), ipv4, prefix));
        const QString globalIpv6 = network.value(QStringLiteral("GlobalIPv6Address")).toString();
        if (!globalIpv6.isEmpty())
            addresses.append(QStringLiteral("%1=[%2]").arg(it.key(), globalIpv6));
        Q_UNUSED(containerName);
    }
    return addresses;
}

QHash<QString, WgPeerMetrics> parseWgPeerMetrics(const QString &handshakes, const QString &transfer)
{
    QHash<QString, WgPeerMetrics> metrics;
    const auto consume = [&metrics](const QString &output,
                                    const std::function<void(WgPeerMetrics &, const QStringList &)> &apply) {
        const QStringList lines = output.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
        for (const QString &rawLine : lines) {
            const QStringList fields = rawLine.split(QRegularExpression(QStringLiteral("\\s+")),
                                                    Qt::SkipEmptyParts);
            if (fields.size() < 2)
                continue;
            const QString key = fields.at(0);
            if (key.isEmpty())
                continue;
            WgPeerMetrics &entry = metrics[key];
            apply(entry, fields);
        }
    };
    consume(handshakes, [](WgPeerMetrics &entry, const QStringList &fields) {
        bool ok = false;
        const qint64 epoch = fields.at(1).toLongLong(&ok);
        if (ok && epoch >= 0)
            entry.latestHandshakeEpoch = epoch;
    });
    consume(transfer, [](WgPeerMetrics &entry, const QStringList &fields) {
        bool okRx = false;
        bool okTx = false;
        const qint64 rx = fields.at(1).toLongLong(&okRx);
        const qint64 tx = fields.size() > 2 ? fields.at(2).toLongLong(&okTx) : 0;
        if (okRx)
            entry.receiveBytes = rx;
        if (fields.size() > 2)
            entry.transmitBytes = okTx ? tx : 0;
    });
    return metrics;
}

core::Result<QList<domain::DiscoveredVpnInterface>> parseWgShow(const QString &output)
{
    QList<domain::DiscoveredVpnInterface> interfaces;
    const QStringList lines = output.split(QLatin1Char('\n'));
    domain::DiscoveredVpnInterface current;
    bool inPeer = false;
    domain::DiscoveredVpnPeer peer;
    int peerCount = 0;

    const auto flushPeer = [&]() {
        if (inPeer && !peer.publicKey.isEmpty())
            current.peers.append(peer);
        peer = domain::DiscoveredVpnPeer{};
        inPeer = false;
    };
    const auto flushInterface = [&]() {
        flushPeer();
        if (!current.name.isEmpty())
            interfaces.append(current);
        current = domain::DiscoveredVpnInterface{};
        peerCount = 0;
    };

    for (const QString &rawLine : lines) {
        const QString line = rawLine.trimmed();
        if (line.isEmpty())
            continue;
        if (line.startsWith(QStringLiteral("interface:"))) {
            flushInterface();
            current.name = line.mid(10).trimmed();
            continue;
        }
        if (line.startsWith(QStringLiteral("peer:"))) {
            flushPeer();
            inPeer = true;
            peer.publicKey = line.mid(5).trimmed();
            if (++peerCount > kMaxPeers)
                break;
            continue;
        }
        const auto colon = line.indexOf(QLatin1Char(':'));
        if (colon < 0)
            continue;
        const QString key = line.left(colon).trimmed().toLower();
        const QString value = line.mid(colon + 1).trimmed();

        // Private keys are explicitly ignored: they are never stored, never
        // logged and never displayed.
        if (key == QStringLiteral("private key"))
            continue;
        if (key == QStringLiteral("preshared key"))
            continue;

        if (key == QStringLiteral("public key")) {
            if (inPeer)
                peer.publicKey = value;
            else
                current.publicKey = value;
        } else if (key == QStringLiteral("listening port")) {
            current.listenPort = value;
        } else if (key == QStringLiteral("endpoint")) {
            peer.endpoint = value;
        } else if (key == QStringLiteral("allowed ips")) {
            for (const QString &entry : value.split(QLatin1Char(','), Qt::SkipEmptyParts))
                peer.allowedIps.append(entry.trimmed());
        }
        // Handshake timestamps and byte counters are not parsed from this human
        // readable form: their relative phrasing ("1 minute, 20 seconds ago")
        // cannot be turned into a reliable epoch. parseWgPeerMetrics() consumes
        // the machine readable selectors instead.
    }
    flushInterface();
    return interfaces;
}

core::Result<NftablesSummary> summariseNftablesJson(const QByteArray &output)
{
    QJsonParseError error{};
    const QJsonDocument doc = QJsonDocument::fromJson(output, &error);
    if (error.error != QJsonParseError::NoError)
        return core::fail(core::ErrorCode::ParseFailure, error.errorString(), kCtx);
    NftablesSummary summary;
    const QJsonArray entries = doc.object().value(QStringLiteral("nftables")).toArray();
    for (const QJsonValue &entry : entries) {
        const QJsonObject item = entry.toObject();
        if (item.contains(QStringLiteral("table"))) {
            const QJsonObject table = item.value(QStringLiteral("table")).toObject();
            const QString name = table.value(QStringLiteral("name")).toString();
            const QString family = table.value(QStringLiteral("family")).toString();
            if (name.isEmpty())
                continue;
            summary.tables.append(QStringLiteral("%1 %2").arg(family, name));
            if (name.startsWith(QStringLiteral("ww_")) || name.contains(QStringLiteral("wulfwall")))
                summary.containsWulfwallTables = true;
            if (name.endsWith(QStringLiteral("nat")) || name.contains(QStringLiteral("docker")))
                summary.containsDockerChains = true;
        } else if (item.contains(QStringLiteral("chain"))) {
            const QJsonObject chain = item.value(QStringLiteral("chain")).toObject();
            const QString name = chain.value(QStringLiteral("name")).toString();
            if (name.isEmpty())
                continue;
            summary.chains.append(name);
            if (name.startsWith(QStringLiteral("DOCKER")) || name.contains(QStringLiteral("docker")))
                summary.containsDockerChains = true;
        } else if (item.contains(QStringLiteral("set"))) {
            const QString name = item.value(QStringLiteral("set")).toObject()
                                     .value(QStringLiteral("name")).toString();
            if (!name.isEmpty())
                summary.sets.append(name);
        }
        if (summary.tables.size() > 512 || summary.chains.size() > 4096)
            break;
    }
    return summary;
}

core::Result<IptablesSummary> summariseIptablesSave(const QString &output)
{
    IptablesSummary summary;
    const QStringList lines = output.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    for (const QString &rawLine : lines) {
        const QString line = rawLine.trimmed();
        if (line.startsWith(QLatin1Char('*'))) {
            summary.tables.append(line.mid(1));
            continue;
        }
        if (line.startsWith(QLatin1Char(':'))) {
            const auto space = line.indexOf(QLatin1Char(' '));
            const QString chain = space > 1 ? line.mid(1, space - 1) : line.mid(1);
            if (chain.startsWith(QStringLiteral("DOCKER")) || chain.contains(QStringLiteral("docker")))
                summary.dockerChains.append(chain);
            else
                summary.otherChains.append(chain);
            continue;
        }
        if (line.startsWith(QStringLiteral("-A ")))
            ++summary.ruleLines;
        if (summary.ruleLines > 20000)
            break;
    }
    return summary;
}

core::Result<QMap<QString, QString>> parseOsRelease(const QString &content)
{
    QMap<QString, QString> values;
    const QStringList lines = content.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    for (const QString &rawLine : lines) {
        const QString line = rawLine.trimmed();
        if (line.startsWith(QLatin1Char('#')))
            continue;
        const auto equals = line.indexOf(QLatin1Char('='));
        if (equals <= 0)
            continue;
        QString value = line.mid(equals + 1).trimmed();
        if (value.size() >= 2
            && ((value.startsWith(QLatin1Char('"')) && value.endsWith(QLatin1Char('"')))
                || (value.startsWith(QLatin1Char('\'')) && value.endsWith(QLatin1Char('\''))))) {
            value = value.mid(1, value.size() - 2);
        }
        values.insert(line.left(equals).trimmed(), value);
    }
    if (values.isEmpty())
        return core::fail(core::ErrorCode::ParseFailure, QStringLiteral("no KEY=VALUE pairs found"), kCtx);
    return values;
}

QString summariseUfwStatus(const QString &output)
{
    const QStringList lines = output.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    for (const QString &rawLine : lines) {
        const QString line = rawLine.trimmed();
        if (line.startsWith(QStringLiteral("Status:"), Qt::CaseInsensitive)) {
            const QString status = line.mid(7).trimmed();
            int rules = 0;
            for (const QString &candidate : lines) {
                const QString text = candidate.trimmed();
                if (text.contains(QStringLiteral("ALLOW")) || text.contains(QStringLiteral("DENY"))
                    || text.contains(QStringLiteral("REJECT"))) {
                    ++rules;
                }
            }
            return QStringLiteral("ufw is %1 with %2 rule line(s)").arg(status).arg(rules);
        }
    }
    return QStringLiteral("ufw status unavailable");
}

} // namespace ww::discovery
