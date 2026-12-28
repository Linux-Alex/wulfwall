// Wulfwall — read-only discovery results.
//
// Discovery never mutates the target. Everything it learns is recorded here and
// then persisted as a historical snapshot; live configuration is treated as
// evidence, not as truth.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Ids.h"
#include "domain/Enums.h"

#include <QDateTime>
#include <QJsonObject>
#include <QMap>
#include <QString>
#include <QStringList>

namespace ww::domain {

struct DiscoveredAddress {
    QString address;      ///< "192.168.1.33" or "fe80::1"
    int prefixLength{0};
    QString family;       ///< "ipv4" | "ipv6"
    QString scope;        ///< "global" | "link" | "host"
};

struct DiscoveredInterface {
    QString name;
    QString kind;         ///< "ether" | "bridge" | "vlan" | "wireguard" | "veth" | "loopback"
    QString mac;
    int mtu{0};
    bool up{false};
    QString master;
    QList<DiscoveredAddress> addresses;
    bool dockerManaged{false};
    bool vpn{false};
};

struct DiscoveredRoute {
    QString destination;
    QString gateway;
    QString device;
    QString table{"main"};
    QString protocol;
    int metric{0};
};

struct DiscoveredContainer {
    QString containerId;
    QString name;
    QString image;
    QString state;        ///< "running" | "exited" | ...
    QString composeProject;
    QStringList addresses;      ///< "poseidon=172.20.0.5/24"
    QStringList publishedPorts; ///< "0.0.0.0:443->443/tcp"
    QMap<QString, QString> labels;
};

struct DiscoveredVpnPeer {
    QString publicKey;
    QString endpoint;
    QStringList allowedIps;
    qint64 latestHandshakeEpoch{0};
    qint64 receiveBytes{0};
    qint64 transmitBytes{0};
};

struct DiscoveredVpnInterface {
    QString name;
    QString publicKey;
    QString listenPort;
    QStringList addresses;
    QList<DiscoveredVpnPeer> peers;
    bool insideContainer{false};
    QString containerName;
};

struct DiscoveredListenSocket {
    QString protocol;   ///< "tcp" | "udp" | "tcp6" | "udp6"
    QString localAddress;
    int port{0};
    QString process;
    QString state;
};

struct DiscoveredProxy {
    QString software;   ///< "nginx" | "apache2" | "caddy"
    QString configRoot;
    QStringList serverNames;
    QStringList listen;
    QStringList destinations;
    bool tlsTermination{false};
    QStringList warnings;
    int sourceLine{0};  ///< Start of a virtual host in the configuration file.
    QString instance;
    QStringList matchPaths;
    QString containerName;
    QString hostConfigPath;
};

struct DiscoveredService {
    QString unit;
    QString state;
    QString description;
};

/// Raw firewall evidence. Kept verbatim so that unsupported or third-party rules
/// survive as opaque configuration instead of being silently dropped.
struct DiscoveredFirewall {
    FirewallBackendKind backend{FirewallBackendKind::Unknown};
    QString nftRulesetJson;
    QString iptablesSave;
    QString ip6tablesSave;
    QString iptablesLegacySave;
    QString ufwStatus;
    QStringList tables;
    QStringList ownershipNotes;
    bool managedByWulfwall{false};
    bool truncated{false};
};

struct DiscoverySnapshot {
    core::Uuid runId;
    core::Uuid nodeId;
    QDateTime capturedAt;
    qint64 durationMs{0};

    QString hostname;
    QString distribution;
    QString osVersion;
    QString kernel;
    QString architecture;
    bool ipv6Enabled{false};
    bool ipForwarding{false};

    QList<DiscoveredInterface> interfaces;
    QList<DiscoveredRoute> routes;
    QList<DiscoveredContainer> containers;
    QList<DiscoveredVpnInterface> vpnInterfaces;
    QList<DiscoveredListenSocket> sockets;
    QList<DiscoveredProxy> proxies;
    QList<DiscoveredService> services;
    DiscoveredFirewall firewall;

    /// Problems worth surfacing to the operator (missing tools, mixed backends,
    /// unreadable configuration). Never fatal on its own.
    QStringList warnings;

    [[nodiscard]] QJsonObject summaryJson() const;
    [[nodiscard]] QJsonObject toJson() const;
    [[nodiscard]] static DiscoverySnapshot fromJson(const QJsonObject &json);
};

} // namespace ww::domain
