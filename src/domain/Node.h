// Wulfwall — managed firewall node.
//
// A node is any Linux system whose filtering we manage: the local workstation, a
// remote server, a gateway, or a Docker host. Capabilities are discovered, never
// assumed, because Wulfwall must work on heterogeneous fleets.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"
#include "core/Ids.h"
#include "domain/Enums.h"

#include <QDateTime>
#include <QJsonObject>
#include <QString>
#include <QStringList>

namespace ww::domain {

/// What the discovered system can actually do. Empty means "not yet discovered".
struct NodeCapabilities {
    bool nftables{false};
    bool iptablesNft{false};
    bool iptablesLegacy{false};
    bool ip6tables{false};
    bool ufw{false};
    bool firewalld{false};
    bool netfilterPersistent{false};
    bool docker{false};
    bool dockerRootless{false};
    bool wireguard{false};
    bool nginx{false};
    bool apache{false};
    bool caddy{false};
    bool systemd{false};
    bool ipv6Configured{false};
    bool ipForwarding{false};
    bool passwordlessSudo{false};
    /// Free-form notes from discovery, e.g. "mixed iptables/nftables backends".
    QStringList notes;

    [[nodiscard]] bool hasAnyFirewall() const
    {
        return nftables || iptablesNft || iptablesLegacy || ufw || firewalld;
    }
    [[nodiscard]] QJsonObject toJson() const;
    static NodeCapabilities fromJson(const QJsonObject &json);
};

/// A group of nodes, used to target a policy at many systems at once.
struct NodeGroup {
    core::Uuid id;
    QString name;
    QString description;
    QStringList tags;
    QStringList memberIds; ///< Textual UUIDs, ordered.
};

class Node {
public:
    core::Uuid id;
    QString displayName;
    QString hostname;
    /// Address used for SSH. For the local node this stays empty.
    QString address;
    quint16 sshPort{22};
    QString sshUser;
    /// ~/.ssh/config alias, if the node is addressed through one.
    QString sshAlias;
    QString proxyJump;
    AuthMethod authMethod{AuthMethod::Agent};
    /// Path to a private key file; the key itself is never stored in SQLite.
    QString identityFile;
    /// "SHA256:..." fingerprint recorded on first successful connection.
    QString hostKeyFingerprint;

    NodeEnvironment environment{NodeEnvironment::Development};
    QStringList tags;

    QString distribution;
    QString osVersion;
    QString kernelVersion;
    QString architecture;

    FirewallBackendKind backend{FirewallBackendKind::Unknown};
    NodeCapabilities capabilities;

    bool isLocal{false};
    bool enabled{true};
    ConnectionState connection{ConnectionState::Unknown};

    QDateTime createdAt;
    QDateTime modifiedAt;
    QDateTime lastDiscoveryAt;
    QDateTime lastDeploymentAt;
    QDateTime lastSeenAt;

    /// UUID of the revision currently deployed on this node (if any).
    core::Uuid deployedRevisionId;
    int deployedRevisionNumber{0};

    QString notes;

    [[nodiscard]] bool isProduction() const { return environment == NodeEnvironment::Production; }
    /// How the node is reached: an ssh alias, an addressing tuple, or "local".
    [[nodiscard]] QString connectionSummary() const;
    /// Everything needed for the transport, validated.
    [[nodiscard]] core::Status validate() const;

    [[nodiscard]] QJsonObject toJson() const;
    [[nodiscard]] static core::Result<Node> fromJson(const QJsonObject &json);
};

} // namespace ww::domain
