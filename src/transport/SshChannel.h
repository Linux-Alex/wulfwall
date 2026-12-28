// Wulfwall — SSH channel.
//
// Every remote byte Wulfwall sends or receives goes through OpenSSH, executed with
// an explicit argument vector. The rules the implementation keeps:
//
//  * host keys are pinned per node in a private known_hosts file, with
//    StrictHostKeyChecking=yes and no global known_hosts, so a changed host key is a
//    hard failure rather than a prompt nobody sees;
//  * batch mode is on by default: a connection either works with the configured key
//    or fails, it never stops to ask for a password;
//  * remote commands are built from a quoting helper, never string concatenation of
//    untrusted data;
//  * privileged commands go through the restricted helpers described in
//    PrivilegedHelper.h, not through a general root shell.
// SPDX-License-Identifier: MIT
#pragma once

#include "transport/Channel.h"
#include "transport/HostKey.h"

namespace ww::transport {

/// Everything needed to open one SSH connection.
struct SshSettings {
    QString host;
    quint16 port{22};
    QString user;
    /// Private key used for authentication (0600, never stored in SQLite).
    QString identityFile;
    /// Private known_hosts holding exactly the pinned key for this node.
    QString knownHostsFile;
    QString proxyJump;
    int connectTimeoutMs{8000};
    /// When set, authenticate with this password file instead of a key. Only the
    /// bootstrap uses it, and the file is destroyed as soon as the session ends.
    QString passwordFile;
    /// Command timeout applied to a whole remote invocation.
    int commandTimeoutMs{15000};
    bool reuseConnection{true};

    [[nodiscard]] bool usesPassword() const { return !passwordFile.isEmpty(); }
    [[nodiscard]] QString destination() const;
    [[nodiscard]] core::Status validate() const;
};

class SshChannel final : public Channel {
public:
    explicit SshChannel(SshSettings settings);

    [[nodiscard]] core::Result<ProcessResult> run(const QString &program,
                                                  const QStringList &arguments,
                                                  const ProcessRunner::Limits &limits,
                                                  bool privileged) const override;
    [[nodiscard]] core::Result<ProcessResult> runWithInput(const QString &program,
                                                           const QStringList &arguments,
                                                           const QByteArray &input,
                                                           const ProcessRunner::Limits &limits,
                                                           bool privileged) const override;
    [[nodiscard]] core::Result<QString> readTextFile(const QString &path, qint64 maxBytes,
                                                     bool privileged) const override;
    [[nodiscard]] core::Status writeFile(const QString &path, const QByteArray &content,
                                         int mode, bool privileged) const override;
    [[nodiscard]] core::Result<PathKind> pathKind(const QString &path,
                                                  bool privileged) const override;
    [[nodiscard]] core::Result<QStringList> listFiles(const QString &path,
                                                      bool privileged) const override;
    [[nodiscard]] bool hasTool(const QString &name) const override;
    [[nodiscard]] bool isRemote() const override { return true; }
    [[nodiscard]] QString describe() const override;
    /// Open a fresh authenticated SSH connection for each operation.
    [[nodiscard]] SshChannel withoutConnectionReuse() const;

    /// The ssh argument vector for one remote command. Exposed for the tests: the
    /// exact options are part of the security contract, so they are asserted rather
    /// than trusted.
    [[nodiscard]] QStringList sshArguments(const QStringList &remoteWords) const;
    /// Remote command string for a program and its arguments, with optional sudo.
    [[nodiscard]] static QString remoteCommand(const QString &program,
                                              const QStringList &arguments, bool privileged);

    /// Run an already-built remote command verbatim. Used by the bootstrap, which has
    /// to feed a password to sudo's standard input and cannot go through the
    /// passwordless helper yet.
    [[nodiscard]] core::Result<ProcessResult> runRaw(
        const QString &remoteCommand, const QByteArray *input,
        const ProcessRunner::Limits &limits) const;

private:
    [[nodiscard]] core::Result<ProcessResult> invoke(const QStringList &remoteWords,
                                                     const QByteArray *input,
                                                     const ProcessRunner::Limits &limits) const;

    SshSettings m_settings;
};

/// Pin exactly one host key for a node: writes the known_hosts file the channel reads.
[[nodiscard]] core::Status writePinnedKnownHosts(const QString &knownHostsPath,
                                                const HostKey &key);

} // namespace ww::transport
