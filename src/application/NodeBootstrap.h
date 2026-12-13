// Wulfwall — onboarding a node for passwordless management.
//
// Managing a remote host means running commands there as root. Wulfwall does that
// through a dedicated account, never through the operator's own login:
//
//   * flow A ("password once"): the operator supplies an existing sudo account and its
//     password a single time. Wulfwall uses it to create the agent account, install the
//     privileged helper and the sudoers entry, and install a freshly generated key. The
//     password is written to a 0600 file inside a 0700 directory for the duration of one
//     connection and shredded immediately afterwards; it is never stored, logged, or put
//     on a command line.
//   * flow B ("script"): Wulfwall prints a script the operator runs on the target with
//     sudo. The script creates the same account and helper and installs the same
//     generated key, then prints the target's host key fingerprint, which the operator
//     pastes back so Wulfwall can pin it.
//
// Both flows end the same way: the host key is pinned, and the key is proven by a real
// login that runs a privileged read through the helper.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"
#include "core/Ids.h"
#include "domain/Node.h"
#include "transport/HostKey.h"
#include "transport/SshChannel.h"

#include <QString>
#include <QStringList>

namespace ww::application {

/// What the operator has to tell Wulfwall about the target. Anything secret (a
/// password) is passed separately and is never part of this structure.
struct BootstrapOptions {
    QString host;
    quint16 port{22};
    /// Existing account with sudo rights; flow A only.
    QString adminUser;
    /// Account Wulfwall creates and uses from then on.
    QString agentUser{QStringLiteral("wulfwall-agent")};
    /// Local paths for the generated key and the pinned host key.
    QString identityPath;
    QString knownHostsPath;
    int connectTimeoutMs{8000};
    int commandTimeoutMs{30000};
};

struct BootstrapResult {
    QString agentUser;
    QString identityPath;
    QString knownHostsPath;
    transport::HostKey hostKey;
    /// Everything that was done, in order, for the audit trail and the operator.
    QStringList steps;
    /// True while the host key is only a claim (first contact, not yet confirmed).
    bool untrustedHostKey{false};
};

class NodeBootstrap {
public:
    /// Default key location for a node.
    [[nodiscard]] static QString identityPathFor(const core::Uuid &nodeId);
    /// Default pinned known_hosts location for a node.
    [[nodiscard]] static QString knownHostsPathFor(const core::Uuid &nodeId);

    /// The fingerprint already pinned for this node in its own known_hosts file, or an
    /// empty string when nothing is pinned yet. Confirming a key is a one-time act: what has
    /// to be detected afterwards is a *change*, not the absence of a fresh answer.
    [[nodiscard]] static core::Result<QString> pinnedFingerprint(const BootstrapOptions &options);

    /// Read the host key and decide whether it may be trusted. With an expected
    /// fingerprint the scan is compared with it; without one and with allowFirstContact
    /// the key comes back untrusted, so the caller can show it to the operator.
    [[nodiscard]] static core::Result<transport::HostKey> verifyHostKey(
        const BootstrapOptions &options, const QString &expectedFingerprint,
        bool allowFirstContact);

    /// Flow A: create the agent account with the operator's sudo credentials and
    /// install the key. The password is used once and destroyed.
    [[nodiscard]] static core::Result<BootstrapResult> withPassword(
        const BootstrapOptions &options, const QString &adminPassword,
        const QString &expectedFingerprint);

    /// Flow B step 1: create the key pair and render the script the operator runs.
    [[nodiscard]] static core::Result<QString> createScript(const BootstrapOptions &options,
                                                            const QString &expectedFingerprint,
                                                            BootstrapResult *prepared);

    /// Flow B step 2: the operator pasted the fingerprint the script printed. Pin it
    /// and prove the key works.
    [[nodiscard]] static core::Result<BootstrapResult> finishScript(
        const BootstrapOptions &options, const QString &fingerprint);

    /// Keep the node row in step with what the transport needs.
    static void applyToNode(const BootstrapOptions &options, const BootstrapResult &result,
                            domain::Node *node);
};

} // namespace ww::application
