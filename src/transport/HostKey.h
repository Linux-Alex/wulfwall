// Wulfwall — SSH host key identity.
//
// The transport must never trust a host it has not seen before, and it must never
// silently accept a changed key. The identity of a host is therefore one SHA256
// fingerprint, stored with the node; a first connection has to be confirmed by the
// operator, and every later connection is compared against that fingerprint before
// a single command is sent.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"

#include <QByteArray>
#include <QString>
#include <QStringList>

namespace ww::transport {

/// One host key as ssh-keyscan prints it.
struct HostKey {
    QString host;      ///< "[host]:port" as written in known_hosts
    QString keyType;   ///< ssh-ed25519, ecdsa-sha2-nistp256, rsa, ...
    QString base64Key;
    QString fingerprint; ///< SHA256:...

    [[nodiscard]] QString knownHostsLine() const;
};

class HostKeyScanner {
public:
    /// Read the host's advertised keys with ssh-keyscan. Unauthenticated and
    /// therefore only a *claim*: the caller must compare it with a stored
    /// fingerprint, or show it to the operator before trusting it.
    [[nodiscard]] static core::Result<QStringList> scan(const QString &host, quint16 port,
                                                        int timeoutMs = 8000);

    /// Parse ssh-keyscan output into keys with fingerprints. Malformed lines are
    /// skipped, never guessed at.
    [[nodiscard]] static core::Result<QList<HostKey>> parse(const QString &scanOutput,
                                                            const QString &host,
                                                            quint16 port);

    /// SHA256 fingerprint of one base64 public key, computed by ssh-keygen so the
    /// format is exactly what "ssh-keygen -lf" shows operators.
    [[nodiscard]] static core::Result<QString> fingerprint(const QString &keyType,
                                                           const QString &base64Key);

    /// The preferred key, or an error when the host advertised none.
    [[nodiscard]] static core::Result<HostKey> choose(const QList<HostKey> &keys);
};

/// known_hosts entry used to pin exactly one key for exactly one host.
[[nodiscard]] QString knownHostsName(const QString &host, quint16 port);

} // namespace ww::transport
