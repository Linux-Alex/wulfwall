// Wulfwall — read-only discovery results.
// SPDX-License-Identifier: MIT
#include "domain/Discovery.h"

#include <QJsonArray>
#include <QJsonDocument>

namespace ww::domain {
namespace {

QJsonArray toArray(const QStringList &values)
{
    QJsonArray array;
    for (const QString &value : values)
        array.append(value);
    return array;
}

QStringList fromArray(const QJsonValue &value)
{
    QStringList out;
    for (const QJsonValue &entry : value.toArray()) {
        const QString text = entry.toString();
        if (!text.isEmpty())
            out.append(text);
    }
    return out;
}

QJsonObject addressesToJson(const QList<DiscoveredAddress> &addresses)
{
    QJsonArray array;
    for (const DiscoveredAddress &address : addresses) {
        array.append(QJsonObject{
            {QStringLiteral("address"), address.address},
            {QStringLiteral("prefixLength"), address.prefixLength},
            {QStringLiteral("family"), address.family},
            {QStringLiteral("scope"), address.scope},
        });
    }
    return QJsonObject{{QStringLiteral("items"), array}};
}

QList<DiscoveredAddress> addressesFromJson(const QJsonObject &object)
{
    QList<DiscoveredAddress> out;
    for (const QJsonValue &entry : object.value(QStringLiteral("items")).toArray()) {
        const QJsonObject item = entry.toObject();
        DiscoveredAddress address;
        address.address = item.value(QStringLiteral("address")).toString();
        address.prefixLength = item.value(QStringLiteral("prefixLength")).toInt(0);
        address.family = item.value(QStringLiteral("family")).toString();
        address.scope = item.value(QStringLiteral("scope")).toString();
        if (!address.address.isEmpty())
            out.append(address);
    }
    return out;
}

} // namespace

QJsonObject DiscoverySnapshot::summaryJson() const
{
    return QJsonObject{
        {QStringLiteral("hostname"), hostname},
        {QStringLiteral("distribution"), distribution},
        {QStringLiteral("kernel"), kernel},
        {QStringLiteral("interfaces"), static_cast<int>(interfaces.size())},
        {QStringLiteral("routes"), static_cast<int>(routes.size())},
        {QStringLiteral("containers"), static_cast<int>(containers.size())},
        {QStringLiteral("vpnInterfaces"), static_cast<int>(vpnInterfaces.size())},
        {QStringLiteral("listeningSockets"), static_cast<int>(sockets.size())},
        {QStringLiteral("proxies"), static_cast<int>(proxies.size())},
        {QStringLiteral("backend"), firewallBackendTable.keyOf(static_cast<int>(firewall.backend))},
        {QStringLiteral("warnings"), static_cast<int>(warnings.size())},
        {QStringLiteral("capturedAt"), capturedAt.toUTC().toString(Qt::ISODateWithMs)},
        {QStringLiteral("durationMs"), static_cast<double>(durationMs)},
    };
}

QJsonObject DiscoverySnapshot::toJson() const
{
    QJsonArray interfaceArray;
    for (const DiscoveredInterface &iface : interfaces) {
        interfaceArray.append(QJsonObject{
            {QStringLiteral("name"), iface.name},
            {QStringLiteral("kind"), iface.kind},
            {QStringLiteral("mac"), iface.mac},
            {QStringLiteral("mtu"), iface.mtu},
            {QStringLiteral("up"), iface.up},
            {QStringLiteral("master"), iface.master},
            {QStringLiteral("dockerManaged"), iface.dockerManaged},
            {QStringLiteral("vpn"), iface.vpn},
            {QStringLiteral("addresses"), addressesToJson(iface.addresses).value(QStringLiteral("items"))},
        });
    }
    QJsonArray routeArray;
    for (const DiscoveredRoute &route : routes) {
        routeArray.append(QJsonObject{
            {QStringLiteral("destination"), route.destination},
            {QStringLiteral("gateway"), route.gateway},
            {QStringLiteral("device"), route.device},
            {QStringLiteral("table"), route.table},
            {QStringLiteral("protocol"), route.protocol},
            {QStringLiteral("metric"), route.metric},
        });
    }
    QJsonArray containerArray;
    for (const DiscoveredContainer &container : containers) {
        QJsonObject labels;
        for (auto it = container.labels.constBegin(); it != container.labels.constEnd(); ++it)
            labels.insert(it.key(), it.value());
        containerArray.append(QJsonObject{
            {QStringLiteral("id"), container.containerId},
            {QStringLiteral("name"), container.name},
            {QStringLiteral("image"), container.image},
            {QStringLiteral("state"), container.state},
            {QStringLiteral("composeProject"), container.composeProject},
            {QStringLiteral("addresses"), toArray(container.addresses)},
            {QStringLiteral("publishedPorts"), toArray(container.publishedPorts)},
            {QStringLiteral("labels"), labels},
        });
    }
    QJsonArray vpnArray;
    for (const DiscoveredVpnInterface &vpn : vpnInterfaces) {
        QJsonArray peerArray;
        for (const DiscoveredVpnPeer &peer : vpn.peers) {
            peerArray.append(QJsonObject{
                {QStringLiteral("publicKey"), peer.publicKey},
                {QStringLiteral("endpoint"), peer.endpoint},
                {QStringLiteral("allowedIps"), toArray(peer.allowedIps)},
                {QStringLiteral("latestHandshakeEpoch"), static_cast<double>(peer.latestHandshakeEpoch)},
                {QStringLiteral("receiveBytes"), static_cast<double>(peer.receiveBytes)},
                {QStringLiteral("transmitBytes"), static_cast<double>(peer.transmitBytes)},
            });
        }
        vpnArray.append(QJsonObject{
            {QStringLiteral("name"), vpn.name},
            {QStringLiteral("publicKey"), vpn.publicKey},
            {QStringLiteral("listenPort"), vpn.listenPort},
            {QStringLiteral("addresses"), toArray(vpn.addresses)},
            {QStringLiteral("insideContainer"), vpn.insideContainer},
            {QStringLiteral("containerName"), vpn.containerName},
            {QStringLiteral("peers"), peerArray},
        });
    }
    QJsonArray socketArray;
    for (const DiscoveredListenSocket &socket : sockets) {
        socketArray.append(QJsonObject{
            {QStringLiteral("protocol"), socket.protocol},
            {QStringLiteral("localAddress"), socket.localAddress},
            {QStringLiteral("port"), socket.port},
            {QStringLiteral("process"), socket.process},
            {QStringLiteral("state"), socket.state},
        });
    }
    QJsonArray proxyArray;
    for (const DiscoveredProxy &proxy : proxies) {
        proxyArray.append(QJsonObject{
            {QStringLiteral("software"), proxy.software},
            {QStringLiteral("configRoot"), proxy.configRoot},
            {QStringLiteral("serverNames"), toArray(proxy.serverNames)},
            {QStringLiteral("listen"), toArray(proxy.listen)},
            {QStringLiteral("destinations"), toArray(proxy.destinations)},
            {QStringLiteral("tlsTermination"), proxy.tlsTermination},
            {QStringLiteral("sourceLine"), proxy.sourceLine},
            {QStringLiteral("instance"), proxy.instance},
            {QStringLiteral("matchPaths"), toArray(proxy.matchPaths)},
            {QStringLiteral("containerName"), proxy.containerName},
            {QStringLiteral("hostConfigPath"), proxy.hostConfigPath},
            {QStringLiteral("warnings"), toArray(proxy.warnings)},
        });
    }
    QJsonArray serviceArray;
    for (const DiscoveredService &service : services) {
        serviceArray.append(QJsonObject{
            {QStringLiteral("unit"), service.unit},
            {QStringLiteral("state"), service.state},
            {QStringLiteral("description"), service.description},
        });
    }

    return QJsonObject{
        {QStringLiteral("runId"), core::uuidToString(runId)},
        {QStringLiteral("nodeId"), core::uuidToString(nodeId)},
        {QStringLiteral("capturedAt"), capturedAt.toUTC().toString(Qt::ISODateWithMs)},
        {QStringLiteral("durationMs"), static_cast<double>(durationMs)},
        {QStringLiteral("hostname"), hostname},
        {QStringLiteral("distribution"), distribution},
        {QStringLiteral("osVersion"), osVersion},
        {QStringLiteral("kernel"), kernel},
        {QStringLiteral("architecture"), architecture},
        {QStringLiteral("ipv6Enabled"), ipv6Enabled},
        {QStringLiteral("ipForwarding"), ipForwarding},
        {QStringLiteral("interfaces"), interfaceArray},
        {QStringLiteral("routes"), routeArray},
        {QStringLiteral("containers"), containerArray},
        {QStringLiteral("vpnInterfaces"), vpnArray},
        {QStringLiteral("sockets"), socketArray},
        {QStringLiteral("proxies"), proxyArray},
        {QStringLiteral("services"), serviceArray},
        {QStringLiteral("warnings"), toArray(warnings)},
        {QStringLiteral("firewall"),
         QJsonObject{
             {QStringLiteral("backend"),
              firewallBackendTable.keyOf(static_cast<int>(firewall.backend))},
             {QStringLiteral("nftRulesetJson"), firewall.nftRulesetJson},
             {QStringLiteral("iptablesSave"), firewall.iptablesSave},
             {QStringLiteral("ip6tablesSave"), firewall.ip6tablesSave},
             {QStringLiteral("iptablesLegacySave"), firewall.iptablesLegacySave},
             {QStringLiteral("ufwStatus"), firewall.ufwStatus},
             {QStringLiteral("tables"), toArray(firewall.tables)},
             {QStringLiteral("ownershipNotes"), toArray(firewall.ownershipNotes)},
             {QStringLiteral("managedByWulfwall"), firewall.managedByWulfwall},
             {QStringLiteral("truncated"), firewall.truncated},
         }},
    };
}


DiscoverySnapshot DiscoverySnapshot::fromJson(const QJsonObject &json)
{
    DiscoverySnapshot snapshot;
    snapshot.runId = core::uuidFromStringOrNil(json.value(QStringLiteral("runId")).toString());
    snapshot.nodeId = core::uuidFromStringOrNil(json.value(QStringLiteral("nodeId")).toString());
    snapshot.capturedAt = QDateTime::fromString(
        json.value(QStringLiteral("capturedAt")).toString(), Qt::ISODateWithMs);
    snapshot.durationMs = static_cast<qint64>(json.value(QStringLiteral("durationMs")).toDouble(0));
    snapshot.hostname = json.value(QStringLiteral("hostname")).toString();
    snapshot.distribution = json.value(QStringLiteral("distribution")).toString();
    snapshot.osVersion = json.value(QStringLiteral("osVersion")).toString();
    snapshot.kernel = json.value(QStringLiteral("kernel")).toString();
    snapshot.architecture = json.value(QStringLiteral("architecture")).toString();
    snapshot.ipv6Enabled = json.value(QStringLiteral("ipv6Enabled")).toBool(false);
    snapshot.ipForwarding = json.value(QStringLiteral("ipForwarding")).toBool(false);
    snapshot.warnings = fromArray(json.value(QStringLiteral("warnings")));

    for (const QJsonValue &entry : json.value(QStringLiteral("interfaces")).toArray()) {
        const QJsonObject item = entry.toObject();
        DiscoveredInterface iface;
        iface.name = item.value(QStringLiteral("name")).toString();
        iface.kind = item.value(QStringLiteral("kind")).toString();
        iface.mac = item.value(QStringLiteral("mac")).toString();
        iface.mtu = item.value(QStringLiteral("mtu")).toInt(0);
        iface.up = item.value(QStringLiteral("up")).toBool(false);
        iface.master = item.value(QStringLiteral("master")).toString();
        iface.dockerManaged = item.value(QStringLiteral("dockerManaged")).toBool(false);
        iface.vpn = item.value(QStringLiteral("vpn")).toBool(false);
        iface.addresses = addressesFromJson(
            QJsonObject{{QStringLiteral("items"), item.value(QStringLiteral("addresses"))}});
        if (!iface.name.isEmpty())
            snapshot.interfaces.append(iface);
    }
    for (const QJsonValue &entry : json.value(QStringLiteral("routes")).toArray()) {
        const QJsonObject item = entry.toObject();
        DiscoveredRoute route;
        route.destination = item.value(QStringLiteral("destination")).toString();
        route.gateway = item.value(QStringLiteral("gateway")).toString();
        route.device = item.value(QStringLiteral("device")).toString();
        route.table = item.value(QStringLiteral("table")).toString();
        route.protocol = item.value(QStringLiteral("protocol")).toString();
        route.metric = item.value(QStringLiteral("metric")).toInt(0);
        snapshot.routes.append(route);
    }
    for (const QJsonValue &entry : json.value(QStringLiteral("containers")).toArray()) {
        const QJsonObject item = entry.toObject();
        DiscoveredContainer container;
        container.containerId = item.value(QStringLiteral("id")).toString();
        container.name = item.value(QStringLiteral("name")).toString();
        container.image = item.value(QStringLiteral("image")).toString();
        container.state = item.value(QStringLiteral("state")).toString();
        container.composeProject = item.value(QStringLiteral("composeProject")).toString();
        container.addresses = fromArray(item.value(QStringLiteral("addresses")));
        container.publishedPorts = fromArray(item.value(QStringLiteral("publishedPorts")));
        const QJsonObject labels = item.value(QStringLiteral("labels")).toObject();
        for (auto it = labels.constBegin(); it != labels.constEnd(); ++it)
            container.labels.insert(it.key(), it.value().toString());
        snapshot.containers.append(container);
    }
    for (const QJsonValue &entry : json.value(QStringLiteral("vpnInterfaces")).toArray()) {
        const QJsonObject item = entry.toObject();
        DiscoveredVpnInterface vpn;
        vpn.name = item.value(QStringLiteral("name")).toString();
        vpn.publicKey = item.value(QStringLiteral("publicKey")).toString();
        vpn.listenPort = item.value(QStringLiteral("listenPort")).toString();
        vpn.addresses = fromArray(item.value(QStringLiteral("addresses")));
        vpn.insideContainer = item.value(QStringLiteral("insideContainer")).toBool(false);
        vpn.containerName = item.value(QStringLiteral("containerName")).toString();
        for (const QJsonValue &peerValue : item.value(QStringLiteral("peers")).toArray()) {
            const QJsonObject peerItem = peerValue.toObject();
            DiscoveredVpnPeer peer;
            peer.publicKey = peerItem.value(QStringLiteral("publicKey")).toString();
            peer.endpoint = peerItem.value(QStringLiteral("endpoint")).toString();
            peer.allowedIps = fromArray(peerItem.value(QStringLiteral("allowedIps")));
            peer.latestHandshakeEpoch =
                static_cast<qint64>(peerItem.value(QStringLiteral("latestHandshakeEpoch")).toDouble(0));
            peer.receiveBytes = static_cast<qint64>(peerItem.value(QStringLiteral("receiveBytes")).toDouble(0));
            peer.transmitBytes = static_cast<qint64>(peerItem.value(QStringLiteral("transmitBytes")).toDouble(0));
            vpn.peers.append(peer);
        }
        snapshot.vpnInterfaces.append(vpn);
    }
    for (const QJsonValue &entry : json.value(QStringLiteral("sockets")).toArray()) {
        const QJsonObject item = entry.toObject();
        DiscoveredListenSocket socket;
        socket.protocol = item.value(QStringLiteral("protocol")).toString();
        socket.localAddress = item.value(QStringLiteral("localAddress")).toString();
        socket.port = item.value(QStringLiteral("port")).toInt(0);
        socket.process = item.value(QStringLiteral("process")).toString();
        socket.state = item.value(QStringLiteral("state")).toString();
        snapshot.sockets.append(socket);
    }
    for (const QJsonValue &entry : json.value(QStringLiteral("proxies")).toArray()) {
        const QJsonObject item = entry.toObject();
        DiscoveredProxy proxy;
        proxy.software = item.value(QStringLiteral("software")).toString();
        proxy.configRoot = item.value(QStringLiteral("configRoot")).toString();
        proxy.serverNames = fromArray(item.value(QStringLiteral("serverNames")));
        proxy.listen = fromArray(item.value(QStringLiteral("listen")));
        proxy.destinations = fromArray(item.value(QStringLiteral("destinations")));
        proxy.tlsTermination = item.value(QStringLiteral("tlsTermination")).toBool(false);
        proxy.sourceLine = item.value(QStringLiteral("sourceLine")).toInt();
        proxy.instance = item.value(QStringLiteral("instance")).toString();
        proxy.matchPaths = fromArray(item.value(QStringLiteral("matchPaths")));
        proxy.containerName = item.value(QStringLiteral("containerName")).toString();
        proxy.hostConfigPath = item.value(QStringLiteral("hostConfigPath")).toString();
        proxy.warnings = fromArray(item.value(QStringLiteral("warnings")));
        snapshot.proxies.append(proxy);
    }
    for (const QJsonValue &entry : json.value(QStringLiteral("services")).toArray()) {
        const QJsonObject item = entry.toObject();
        DiscoveredService service;
        service.unit = item.value(QStringLiteral("unit")).toString();
        service.state = item.value(QStringLiteral("state")).toString();
        service.description = item.value(QStringLiteral("description")).toString();
        snapshot.services.append(service);
    }

    const QJsonObject firewall = json.value(QStringLiteral("firewall")).toObject();
    snapshot.firewall.backend = static_cast<FirewallBackendKind>(firewallBackendTable.valueOf(
        firewall.value(QStringLiteral("backend")).toString(),
        static_cast<int>(FirewallBackendKind::Unknown)));
    snapshot.firewall.nftRulesetJson = firewall.value(QStringLiteral("nftRulesetJson")).toString();
    snapshot.firewall.iptablesSave = firewall.value(QStringLiteral("iptablesSave")).toString();
    snapshot.firewall.ip6tablesSave = firewall.value(QStringLiteral("ip6tablesSave")).toString();
    snapshot.firewall.iptablesLegacySave = firewall.value(QStringLiteral("iptablesLegacySave")).toString();
    snapshot.firewall.ufwStatus = firewall.value(QStringLiteral("ufwStatus")).toString();
    snapshot.firewall.tables = fromArray(firewall.value(QStringLiteral("tables")));
    snapshot.firewall.ownershipNotes = fromArray(firewall.value(QStringLiteral("ownershipNotes")));
    snapshot.firewall.managedByWulfwall = firewall.value(QStringLiteral("managedByWulfwall")).toBool(false);
    snapshot.firewall.truncated = firewall.value(QStringLiteral("truncated")).toBool(false);
    return snapshot;
}

} // namespace ww::domain
