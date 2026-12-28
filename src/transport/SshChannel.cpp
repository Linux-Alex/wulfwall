// Wulfwall — SSH channel.
// SPDX-License-Identifier: MIT
#include "transport/SshChannel.h"

#include "core/Logging.h"
#include "core/Paths.h"
#include "transport/PrivilegedHelper.h"
#include "transport/ProcessRunner.h"

#include <QDir>
#include <QStandardPaths>
#include <QFile>
#include <QFileInfo>

#include <algorithm>
#include <limits>

namespace ww::transport {
namespace {

const QString kContext = QStringLiteral("ssh channel");

/// Options every invocation carries. They are the security contract, so they are
/// built in one place and asserted by the tests.
QStringList baseOptions(const SshSettings &settings)
{
    QStringList options;
    options << QStringLiteral("-F") << QStringLiteral("/dev/null"); // ignore ~/.ssh/config
    options << QStringLiteral("-o") << QStringLiteral("BatchMode=%1" )
                .arg(settings.usesPassword() ? QStringLiteral("no") : QStringLiteral("yes"));
    options << QStringLiteral("-o") << QStringLiteral("StrictHostKeyChecking=yes");
    options << QStringLiteral("-o") << QStringLiteral("GlobalKnownHostsFile=/dev/null");
    options << QStringLiteral("-o")
            << QStringLiteral("UserKnownHostsFile=%1").arg(settings.knownHostsFile);
    options << QStringLiteral("-o") << QStringLiteral("ConnectTimeout=%1")
                .arg(std::max(1, settings.connectTimeoutMs / 1000));
    options << QStringLiteral("-o") << QStringLiteral("NumberOfPasswordPrompts=1");
    options << QStringLiteral("-o") << QStringLiteral("PreferredAuthentications=%1")
                .arg(settings.usesPassword()
                         ? QStringLiteral("publickey,password,keyboard-interactive")
                         : QStringLiteral("publickey"));
    options << QStringLiteral("-o") << QStringLiteral("IdentitiesOnly=yes");
    options << QStringLiteral("-o") << QStringLiteral("LogLevel=ERROR");
    // One TCP/TLS handshake per deployment stage is pure latency on a real link: a
    // discovery run alone issues a dozen commands. A control socket lets them share one
    // connection; the socket is private to the user and to that node, and a stale socket
    // simply fails to connect and is replaced.
    if (settings.reuseConnection && !settings.knownHostsFile.isEmpty() && !settings.usesPassword()) {
        // The control socket path is limited to about a hundred bytes by the kernel, and the
        // state directory can be deep, so the name is a short hash of the target instead.
        const QString runtime =
            QStandardPaths::writableLocation(QStandardPaths::RuntimeLocation);
        const QString base = runtime.isEmpty() ? QDir::tempPath() : runtime;
        const QString socket = base + QStringLiteral("/wulfwall-")
            + QString::number(qHash(settings.destination() + settings.knownHostsFile), 16)
            + QStringLiteral(".ctl");
        options << QStringLiteral("-o") << QStringLiteral("ControlMaster=auto");
        options << QStringLiteral("-o") << QStringLiteral("ControlPath=%1").arg(socket);
        options << QStringLiteral("-o") << QStringLiteral("ControlPersist=30s");
    }
    if (!settings.identityFile.isEmpty())
        options << QStringLiteral("-i") << settings.identityFile;
    if (!settings.proxyJump.isEmpty())
        options << QStringLiteral("-o")
                << QStringLiteral("ProxyJump=%1").arg(settings.proxyJump);
    if (!settings.knownHostsFile.isEmpty())
        options << QStringLiteral("-o") << QStringLiteral("UpdateHostKeys=no");
    if (settings.port != 0 && settings.port != 22)
        options << QStringLiteral("-p") << QString::number(settings.port);
    return options;
}

} // namespace

QString SshSettings::destination() const
{
    return user.isEmpty() ? host : QStringLiteral("%1@%2").arg(user, host);
}

core::Status SshSettings::validate() const
{
    if (host.trimmed().isEmpty())
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("the node has no SSH address"), kContext);
    if (user.trimmed().isEmpty())
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("the node has no SSH user; bootstrap it first"),
                          kContext);
    if (knownHostsFile.isEmpty())
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("no pinned host key is configured for %1; run "
                                         "'wulfwall nodes bootstrap' first")
                              .arg(host),
                          kContext);
    if (!usesPassword() && identityFile.isEmpty())
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("no identity file is configured for %1").arg(host),
                          kContext);
    if (!usesPassword()) {
        const QFileInfo key(identityFile);
        if (!key.isFile())
            return core::fail(core::ErrorCode::NotFound,
                              QStringLiteral("the identity file %1 does not exist" )
                                  .arg(identityFile),
                              kContext);
        const QFileDevice::Permissions groupOrOther =
            QFileDevice::ReadGroup | QFileDevice::WriteGroup | QFileDevice::ReadOther
            | QFileDevice::WriteOther;
        if ((key.permissions() & groupOrOther) != QFileDevice::Permissions())
            return core::fail(core::ErrorCode::PermissionDenied,
                              QStringLiteral("the identity file %1 is readable by other "
                                             "users; chmod 600 it")
                                  .arg(identityFile),
                              kContext);
    }
    if (!QFileInfo::exists(knownHostsFile))
        return core::fail(core::ErrorCode::NotFound,
                          QStringLiteral("the pinned known_hosts %1 is missing").arg(knownHostsFile),
                          kContext);
    return core::okStatus();
}

SshChannel::SshChannel(SshSettings settings) : m_settings(std::move(settings)) {}

SshChannel SshChannel::withoutConnectionReuse() const
{
    auto settings = m_settings;
    settings.reuseConnection = false;
    return SshChannel(std::move(settings));
}

QString SshChannel::describe() const
{
    return QStringLiteral("ssh://%1:%2").arg(m_settings.destination())
        .arg(m_settings.port == 0 ? 22 : m_settings.port);
}

QString SshChannel::remoteCommand(const QString &program, const QStringList &arguments,
                                  bool privileged)
{
    QStringList words;
    if (privileged) {
        // Privileged work goes through the helper, never through "sudo <anything>":
        // the helper decides which tools exist and which paths are reachable, so the
        // sudoers file only has to trust one program.
        words << QStringLiteral("sudo") << QStringLiteral("-n") << privileged::ctlPath()
              << QStringLiteral("run") << program;
    } else {
        words << program;
    }
    words << arguments;
    return shellQuoteCommand(words);
}

core::Result<ProcessResult> SshChannel::runRaw(const QString &remoteCommand,
                                               const QByteArray *input,
                                               const ProcessRunner::Limits &limits) const
{
    return invoke({remoteCommand}, input, limits);
}

QStringList SshChannel::sshArguments(const QStringList &remoteWords) const
{
    QStringList arguments = baseOptions(m_settings);
    arguments << QStringLiteral("--") << m_settings.destination();
    arguments << remoteWords;
    return arguments;
}

core::Result<ProcessResult> SshChannel::invoke(const QStringList &remoteWords,
                                              const QByteArray *input,
                                              const ProcessRunner::Limits &limits) const
{
    if (const auto valid = m_settings.validate(); !valid)
        return std::unexpected(valid.error());

    const QStringList sshArgumentsForCall = sshArguments(remoteWords);
    QString program = QStringLiteral("ssh");
    QStringList arguments = sshArgumentsForCall;
    if (m_settings.usesPassword()) {
        // A password session is only ever the bootstrap's admin login. ssh reads
        // it through an askpass helper, so the secret never appears on a command
        // line and never reaches a log.
        QStringList env;
        env << QStringLiteral("SSH_ASKPASS=%1").arg(m_settings.passwordFile);
        env << QStringLiteral("SSH_ASKPASS_REQUIRE=force");
        env << QStringLiteral("DISPLAY=:0");
        env << QStringLiteral("ssh");
        env << arguments;
        program = QStringLiteral("env");
        arguments = env;
    }

    ProcessRunner::Limits effective = limits;
    effective.timeoutMs = std::max(effective.timeoutMs, m_settings.commandTimeoutMs);
    auto result = input == nullptr
        ? ProcessRunner::run(program, arguments, effective)
        : ProcessRunner::runWithInput(program, arguments, *input, effective);
    if (!result)
        return core::fail(result.error().code(), result.error().message(), kContext);
    if (result->timedOut) {
        return core::fail(core::ErrorCode::Timeout,
                          QStringLiteral("ssh to %1 timed out").arg(m_settings.destination()),
                          kContext);
    }
    if (result->exitCode == 255) {
        // 255 is ssh itself failing, not the remote command: bad key, refused host
        // key, unreachable host, or a failed sudo.
        const QString message = result->errorText().trimmed();
        core::ErrorCode code = core::ErrorCode::TransportFailure;
        if (message.contains(QStringLiteral("Host key verification failed"),
                             Qt::CaseInsensitive)
            || message.contains(QStringLiteral("REMOTE HOST IDENTIFICATION HAS CHANGED"),
                                Qt::CaseInsensitive)) {
            code = core::ErrorCode::HostKeyFailure;
        } else if (message.contains(QStringLiteral("Permission denied"), Qt::CaseInsensitive)) {
            code = core::ErrorCode::AuthenticationFailure;
        }
        return core::fail(code,
                          QStringLiteral("ssh to %1 failed: %2")
                              .arg(m_settings.destination(), message.left(400)),
                          kContext);
    }
    return *result;
}

core::Result<ProcessResult> SshChannel::run(const QString &program, const QStringList &arguments,
                                            const ProcessRunner::Limits &limits,
                                            bool privileged) const
{
    return invoke({remoteCommand(program, arguments, privileged)}, nullptr, limits);
}

core::Result<ProcessResult> SshChannel::runWithInput(const QString &program,
                                                     const QStringList &arguments,
                                                     const QByteArray &input,
                                                     const ProcessRunner::Limits &limits,
                                                     bool privileged) const
{
    return invoke({remoteCommand(program, arguments, privileged)}, &input, limits);
}

core::Result<QString> SshChannel::readTextFile(const QString &path, qint64 maxBytes,
                                               bool privileged) const
{
    const QStringList words = privileged
        ? QStringList{QStringLiteral("sudo"), QStringLiteral("-n"), privileged::ctlPath(),
                      QStringLiteral("read"), path}
        : QStringList{QStringLiteral("cat"), QStringLiteral("--"), path};
    // The output cap is an int: clamp instead of narrowing silently.
    const int outputCap = static_cast<int>(
        std::min<qint64>(maxBytes + 4096, std::numeric_limits<int>::max()));
    auto result = invoke({shellQuoteCommand(words)}, nullptr,
                         {m_settings.commandTimeoutMs, outputCap});
    if (!result)
        return std::unexpected(result.error());
    if (!result->succeeded()) {
        const QString message = result->errorText().trimmed().left(300);
        // The helper exits 66 for a missing file and 65 for a refused path; both are
        // ordinary outcomes for discovery, not transport failures.
        const core::ErrorCode code = result->exitCode == 66 ? core::ErrorCode::NotFound
            : result->exitCode == 65                        ? core::ErrorCode::PermissionDenied
                                                           : core::ErrorCode::TransportFailure;
        return core::fail(code, QStringLiteral("cannot read %1 on %2: %3")
                                    .arg(path, m_settings.destination(), message),
                          kContext);
    }
    if (result->standardOutput.size() > maxBytes)
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("%1 on %2 is larger than %3 bytes")
                              .arg(path, m_settings.destination())
                              .arg(maxBytes),
                          kContext);
    return QString::fromUtf8(result->standardOutput);
}

core::Status SshChannel::writeFile(const QString &path, const QByteArray &content, int mode,
                                   bool privileged) const
{
    const QStringList words = privileged
        ? QStringList{QStringLiteral("sudo"), QStringLiteral("-n"), privileged::ctlPath(),
                      QStringLiteral("write"), path, QString::number(mode, 8)}
        : QStringList{QStringLiteral("tee"), path};
    auto result = invoke({shellQuoteCommand(words)}, &content, {m_settings.commandTimeoutMs, 64 * 1024});
    if (!result)
        return std::unexpected(result.error());
    if (!result->succeeded()) {
        return core::fail(core::ErrorCode::IoFailure,
                          QStringLiteral("cannot write %1 on %2: %3")
                              .arg(path, m_settings.destination(),
                                   result->errorText().trimmed().left(300)),
                          kContext);
    }
    return core::okStatus();
}

core::Result<Channel::PathKind> SshChannel::pathKind(const QString &path, bool privileged) const
{
    Q_UNUSED(privileged); // a directory listing test needs no privileges
    static const QString script = QStringLiteral(
        "if [ -d \"$1\" ]; then echo directory; elif [ -f \"$1\" ]; then echo file; "
        "else echo missing; fi");
    auto result = invoke({shellQuoteCommand({QStringLiteral("sh"), QStringLiteral("-c"), script,
                                            QStringLiteral("wulfwall-probe"), path})},
                         nullptr, {m_settings.commandTimeoutMs, 4096});
    if (!result)
        return std::unexpected(result.error());
    if (!result->succeeded()) {
        return core::fail(core::ErrorCode::TransportFailure,
                          QStringLiteral("cannot stat %1 on %2: %3")
                              .arg(path, m_settings.destination(),
                                   result->errorText().trimmed().left(200)),
                          kContext);
    }
    const QString kind = result->outputText().trimmed();
    if (kind == QLatin1String("directory"))
        return PathKind::Directory;
    if (kind == QLatin1String("file"))
        return PathKind::File;
    return PathKind::Missing;
}

core::Result<QStringList> SshChannel::listFiles(const QString &path, bool privileged) const
{
    const QStringList words = privileged
        ? QStringList{QStringLiteral("sudo"), QStringLiteral("-n"), privileged::ctlPath(),
                      QStringLiteral("read"), QStringLiteral("--list"), path}
        : QStringList{QStringLiteral("find"), QStringLiteral("--"), path, QStringLiteral("-maxdepth"),
                      QStringLiteral("1"), QStringLiteral("-mindepth"), QStringLiteral("1"),
                      QStringLiteral("-type"), QStringLiteral("f"), QStringLiteral("-printf"),
                      QStringLiteral("%f\n")};
    auto result = invoke({shellQuoteCommand(words)}, nullptr, {m_settings.commandTimeoutMs, 512 * 1024});
    if (!result)
        return std::unexpected(result.error());
    if (!result->succeeded()) {
        return core::fail(result->exitCode == 66 ? core::ErrorCode::NotFound
                                                : core::ErrorCode::TransportFailure,
                          QStringLiteral("cannot list %1 on %2: %3")
                              .arg(path, m_settings.destination(),
                                   result->errorText().trimmed().left(200)),
                          kContext);
    }
    QStringList names = result->outputText().split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    std::sort(names.begin(), names.end());
    return names;
}

bool SshChannel::hasTool(const QString &name) const
{
    if (name.isEmpty() || name.contains(QLatin1Char('/')))
        return false; // the tool list is a name list; absolute paths are the helper's job
    // A non-login shell has no /usr/sbin on Debian and Ubuntu, where nft and iptables
    // live, so the probe uses the same PATH the helper does.
    static const QString script = QStringLiteral(
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; "
        "command -v -- \"$1\" >/dev/null 2>&1");
    auto result = invoke({shellQuoteCommand({QStringLiteral("sh"), QStringLiteral("-c"), script,
                                            QStringLiteral("wulfwall-probe"), name})},
                         nullptr, {m_settings.commandTimeoutMs, 4096});
    return result && result->exitCode == 0;
}

core::Status writePinnedKnownHosts(const QString &knownHostsPath, const HostKey &key)
{
    if (key.host.isEmpty() || key.keyType.isEmpty() || key.base64Key.isEmpty())
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("the host key is incomplete"), kContext);
    QDir().mkpath(QFileInfo(knownHostsPath).absolutePath());
    // One host, one key: the file is replaced, never appended to, so a node can only
    // ever have the single key the operator confirmed.
    return core::Paths::writePrivateFile(knownHostsPath, (key.knownHostsLine() + QLatin1Char('\n')).toUtf8(),
                                         QStringLiteral("pinned known_hosts"));
}

} // namespace ww::transport