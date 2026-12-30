// Wulfwall — onboarding a node for passwordless management.
// SPDX-License-Identifier: MIT
#include "application/NodeBootstrap.h"

#include "core/Logging.h"
#include "core/Paths.h"
#include "transport/PrivilegedHelper.h"
#include "transport/ProcessRunner.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRandomGenerator>
#include <QRegularExpression>

namespace ww::application {
namespace {

const QString kContext = QStringLiteral("bootstrap");

/// An SSH session authenticated with a password, used only by flow A.
///
/// The password never touches a command line and never reaches a log: it lives in a
/// 0600 file inside a 0700 directory, ssh reads it through an askpass helper, and both
/// files are overwritten and removed when the session ends.
class AdminSession {
public:
    AdminSession(const BootstrapOptions &options, const QString &password)
        : m_options(options)
    {
        m_dir = core::Paths::stateDir() + QStringLiteral("/bootstrap-")
            + QString::number(QRandomGenerator::global()->generate(), 16);
        m_ready = false;
        if (const auto status = core::Paths::ensurePrivateDir(m_dir, QStringLiteral("bootstrap dir"));
            !status) {
            m_error = status.error();
            return;
        }
        const QString passwordPath = m_dir + QStringLiteral("/password");
        if (const auto status =
                core::Paths::writePrivateFile(passwordPath, password.toUtf8(),
                                              QStringLiteral("bootstrap password"));
            !status) {
            m_error = status.error();
            return;
        }
        m_askPass = m_dir + QStringLiteral("/askpass");
        const QString askPassScript = QStringLiteral("#!/bin/sh\nexec cat \"%1\"\n").arg(passwordPath);
        if (const auto status = core::Paths::writePrivateFile(
                m_askPass, askPassScript.toUtf8(), QStringLiteral("askpass helper"));
            !status) {
            m_error = status.error();
            return;
        }
        QFile::setPermissions(m_askPass, QFileDevice::ReadOwner | QFileDevice::WriteOwner
                                            | QFileDevice::ExeOwner);
        transport::SshSettings settings;
        settings.host = m_options.host;
        settings.port = m_options.port;
        settings.user = m_options.adminUser;
        settings.knownHostsFile = m_options.knownHostsPath;
        settings.connectTimeoutMs = m_options.connectTimeoutMs;
        settings.commandTimeoutMs = m_options.commandTimeoutMs;
        settings.passwordFile = m_askPass;
        m_channel = std::make_unique<transport::SshChannel>(settings);
        m_ready = true;
    }

    ~AdminSession() { shred(); }

    AdminSession(const AdminSession &) = delete;
    AdminSession &operator=(const AdminSession &) = delete;

    [[nodiscard]] bool isReady() const { return m_ready; }
    [[nodiscard]] const core::Error &error() const { return m_error; }

    [[nodiscard]] core::Result<transport::ProcessResult> run(const QString &command,
                                                             const QByteArray &input = {}) const
    {
        return m_channel->runRaw(command, input.isEmpty() ? nullptr : &input,
                                 {m_options.commandTimeoutMs, 1024 * 1024});
    }

    /// Run a command as root by feeding the password to sudo, which is what an
    /// existing operator account needs. Never used for anything but the installer.
    [[nodiscard]] core::Result<transport::ProcessResult> runSudo(const QString &command,
                                                                 const QByteArray &input = {}) const
    {
        return m_channel->runRaw(
            transport::shellQuoteCommand({QStringLiteral("sudo"), QStringLiteral("-S"),
                                          QStringLiteral("-p"), QString(),
                                          QStringLiteral("sh"), QStringLiteral("-c"), command}),
            input.isEmpty() ? nullptr : &input,
            {m_options.commandTimeoutMs, 1024 * 1024});
    }

    void shred()
    {
        if (m_channel)
            m_channel.reset();
        if (m_dir.isEmpty())
            return;
        // Overwrite before unlinking: an unlinked file can still be recovered from the
        // block device, a zeroed one cannot be attributed.
        for (const QString &name : {QStringLiteral("/password"), QStringLiteral("/askpass")}) {
            const QString path = m_dir + name;
            QFile file(path);
            if (file.open(QIODevice::ReadWrite)) {
                const QByteArray filler(file.size() > 0 ? file.size() : 64, '\0');
                file.seek(0);
                file.write(filler);
                file.flush();
                file.close();
            }
            QFile::remove(path);
        }
        QDir(m_dir).removeRecursively();
        m_dir.clear();
    }

private:
    BootstrapOptions m_options;
    QString m_dir;
    QString m_askPass;
    core::Error m_error{core::ErrorCode::Ok, QString()};
    std::unique_ptr<transport::SshChannel> m_channel;
    bool m_ready{false};
};

/// The installer script. One script, rendered for either flow: flow A pipes it to
/// "sudo sh" once, flow B hands it to the operator to run. It is idempotent, so
/// running it twice is harmless.
QString installerScript(const BootstrapOptions &options, const QString &publicKey,
                        bool printFingerprint)
{
    const QString agent = transport::shellQuote(options.agentUser);
    const QString key = transport::shellQuote(publicKey);
    const QString ctl = transport::privileged::ctlScript(
        [&] {
            QStringList resolved;
            for (const QString &tool : transport::privileged::tools())
                resolved.append(tool);
            return resolved;
        }());
    // The helper resolves tool paths itself at runtime, so the generated script stays
    // readable and does not embed the target's directory layout.
    QString script;
    script += QStringLiteral("#!/bin/sh\n");
    script += QStringLiteral("# Wulfwall bootstrap for %1 (port %2).\n")
                  .arg(options.host)
                  .arg(options.port);
    script += QStringLiteral("# Run as root on the target: sudo sh wulfwall-bootstrap.sh\n");
    script += QStringLiteral("# It creates the agent account, installs the privileged helper\n");
    script += QStringLiteral("# and the sudoers entry, and authorises one key.\n");
    script += QStringLiteral("set -eu\n");
    script += QStringLiteral("agent=%1\n").arg(agent);
    script += QStringLiteral("key=%1\n").arg(key);
    script += QStringLiteral("case \"$agent\" in ''|*[!a-z0-9-]*) echo \"bad agent name\" >&2; exit 64;; esac\n");
    script += QStringLiteral("[ \"$(id -u)\" -eq 0 ] || { echo \"run this as root\" >&2; exit 64; }\n");
    script += QStringLiteral("echo \"== Wulfwall bootstrap: agent=$agent\"\n");
    // 1. account
    script += QStringLiteral("if ! id -u \"$agent\" >/dev/null 2>&1; then\n");
    script += QStringLiteral("  useradd --create-home --shell /bin/sh \"$agent\"\n");
    script += QStringLiteral("  echo \"   created the account\"\n");
    script += QStringLiteral("else\n");
    script += QStringLiteral("  echo \"   the account already exists\"\n");
    script += QStringLiteral("fi\n");
    script += QStringLiteral("if getent group sudo >/dev/null 2>&1; then admin_group=sudo; else admin_group=wheel; fi\n");
    script += QStringLiteral("usermod -aG \"$admin_group\" \"$agent\"\n");
    script += QStringLiteral("echo \"   member of $admin_group\"\n");
    // useradd leaves the account *locked* (no password at all in shadow), and sshd
    // refuses a locked account even when the login is by key. "*" means "no password
    // may ever authenticate this account", which is what we want: keys only.
    script += QStringLiteral("usermod -p '*' \"$agent\"\n");
    script += QStringLiteral("home=$(getent passwd \"$agent\" | cut -d: -f6)\n");
    // 1b. the host name must resolve locally, or every sudo invocation tries DNS. A
    // firewall that (correctly) denies DNS then makes sudo hang until it times out.
    script += QStringLiteral("host=$(uname -n)\n");
    script += QStringLiteral("if ! getent hosts \"$host\" >/dev/null 2>&1; then\n");
    script += QStringLiteral("  printf '127.0.1.1 %s\\n' \"$host\" >> /etc/hosts\n");
    script += QStringLiteral("  echo \"   host name mapped in /etc/hosts\"\n");
    script += QStringLiteral("fi\n");
    // 2. authorised key
    script += QStringLiteral("install -d -m 0700 -o \"$agent\" -g \"$agent\" \"$home/.ssh\"\n");
    script += QStringLiteral("auth=\"$home/.ssh/authorized_keys\"\n");
    script += QStringLiteral("touch \"$auth\"\n");
    script += QStringLiteral("grep -qF -- \"$key\" \"$auth\" || printf '%s\\n' \"$key\" >> \"$auth\"\n");
    script += QStringLiteral("chown \"$agent\":\"$agent\" \"$auth\"\n");
    script += QStringLiteral("chmod 0600 \"$auth\"\n");
    script += QStringLiteral("echo \"   key installed\"\n");
    // 3. privileged helper
    script += QStringLiteral("mkdir -p %1\n").arg(transport::privileged::libDir());
    script += QStringLiteral("cat > %1 <<'WULFWALL_CTL_EOF'\n").arg(transport::privileged::ctlPath());
    script += ctl;
    if (!ctl.endsWith(QLatin1Char('\n')))
        script += QLatin1Char('\n');
    script += QStringLiteral("WULFWALL_CTL_EOF\n");
    script += QStringLiteral("chown root:root %1\n").arg(transport::privileged::ctlPath());
    script += QStringLiteral("chmod 0755 %1\n").arg(transport::privileged::ctlPath());
    script += QStringLiteral("cat > %1 <<'WULFWALL_APACHE_EOF'\n")
                  .arg(transport::privileged::apacheHelperPath());
    script += transport::privileged::apacheHelperScript();
    script += QStringLiteral("\nWULFWALL_APACHE_EOF\n");
    script += QStringLiteral("chown root:root %1\nchmod 0755 %1\n")
                  .arg(transport::privileged::apacheHelperPath());
    script += QStringLiteral("echo \"   helper installed in %1\"\n").arg(transport::privileged::libDir());
    // 4. sudoers: one program, root owned, validated
    script += QStringLiteral("cat > %1 <<'WULFWALL_SUDOERS_EOF'\n").arg(transport::privileged::sudoersPath());
    script += QStringLiteral("# Managed by Wulfwall. The agent may run one helper as root and nothing else.\n");
    script += QStringLiteral("Defaults:%1 !requiretty\n").arg(options.agentUser);
    script += QStringLiteral("%1 ALL=(root) NOPASSWD: %2\n")
                  .arg(options.agentUser, transport::privileged::ctlPath());
    script += QStringLiteral("WULFWALL_SUDOERS_EOF\n");
    script += QStringLiteral("chown root:root %1\n").arg(transport::privileged::sudoersPath());
    script += QStringLiteral("chmod 0440 %1\n").arg(transport::privileged::sudoersPath());
    script += QStringLiteral("visudo -c -q || { echo \"the sudoers file did not validate\" >&2; exit 65; }\n");
    script += QStringLiteral("echo \"   sudoers entry installed\"\n");
    script += transport::privileged::signedUpdateEnrollment(QStringLiteral("\"$agent\""));
    // 5. boot hook: Wulfwall owns the unit that brings its tables back after a reboot.
    //    It is installed here and not during a deployment because installing a unit needs
    //    real root, and this script is the one place where the operator grants it.
    script += QStringLiteral("cat > %1 <<'WULFWALL_APPLY_EOF'\n")
                  .arg(transport::privileged::bootHookPath());
    script += transport::privileged::applyPersistedScript();
    if (!transport::privileged::applyPersistedScript().endsWith(QLatin1Char('\n')))
        script += QLatin1Char('\n');
    script += QStringLiteral("WULFWALL_APPLY_EOF\n");
    script += QStringLiteral("chown root:root %1\n").arg(transport::privileged::bootHookPath());
    script += QStringLiteral("chmod 0755 %1\n").arg(transport::privileged::bootHookPath());
    script += QStringLiteral("cat > %1 <<'WULFWALL_UNIT_EOF'\n")
                  .arg(transport::privileged::bootUnitPath());
    script += transport::privileged::bootUnit();
    if (!transport::privileged::bootUnit().endsWith(QLatin1Char('\n')))
        script += QLatin1Char('\n');
    script += QStringLiteral("WULFWALL_UNIT_EOF\n");
    script += QStringLiteral("chown root:root %1\n").arg(transport::privileged::bootUnitPath());
    script += QStringLiteral("chmod 0644 %1\n").arg(transport::privileged::bootUnitPath());
    // Enabling is best effort: a container has no systemd, and a failed enable is a
    // message rather than a failed bootstrap.
    script += QStringLiteral("if command -v systemctl >/dev/null 2>&1; then\n");
    script += QStringLiteral("  systemctl daemon-reload || true\n");
    script += QStringLiteral("  if systemctl enable %1 >/dev/null 2>&1; then\n")
                  .arg(transport::privileged::bootUnitName());
    script += QStringLiteral("    echo \"   boot hook installed and enabled (%1)\"\n")
                  .arg(transport::privileged::bootUnitName());
    script += QStringLiteral("  else\n");
    script += QStringLiteral("    echo \"   boot hook written but not enabled: systemd did not "
                             "accept %1\"\n").arg(transport::privileged::bootUnitName());
    script += QStringLiteral("  fi\n");
    script += QStringLiteral("else\n");
    script += QStringLiteral("  echo \"   boot hook written; this host has no systemd to enable it\"\n");
    script += QStringLiteral("fi\n");
    if (printFingerprint) {
        script += QStringLiteral("fp=\"\"\n");
        script += QStringLiteral("for candidate in /etc/ssh/ssh_host_ed25519_key.pub \\\n");
        script += QStringLiteral("                 /etc/ssh/ssh_host_ecdsa_key.pub \\\n");
        script += QStringLiteral("                 /etc/ssh/ssh_host_rsa_key.pub; do\n");
        script += QStringLiteral("  [ -f \"$candidate\" ] || continue\n");
        script += QStringLiteral("  fp=$(ssh-keygen -lf \"$candidate\" | awk '{print $2}')\n");
        script += QStringLiteral("  break\n");
        script += QStringLiteral("done\n");
        script += QStringLiteral("if [ -z \"$fp\" ]; then fp=$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key | awk '{print $2}'); fi\n");
        script += QStringLiteral("echo \"WULFWALL_HOST_KEY=$fp\"\n");
    }
    script += QStringLiteral("echo \"== done\"\n");
    return script;
}

/// Where the *unconfirmed* host key from a first contact is remembered. Keeping it
/// means the confirmed run does not have to scan the host again — which matters, since
/// OpenSSH 9.8+ penalises sources that connect without authenticating, and because a
/// second scan would be a second chance for somebody to answer.
QString pendingHostKeyPath(const BootstrapOptions &options)
{
    return options.knownHostsPath + QStringLiteral(".pending");
}

core::Status writePendingHostKey(const BootstrapOptions &options, const transport::HostKey &key)
{
    const QByteArray content = key.knownHostsLine().toUtf8() + '\n';
    return core::Paths::writePrivateFile(pendingHostKeyPath(options), content,
                                        QStringLiteral("pending host key"));
}

core::Result<transport::HostKey> readPendingHostKey(const BootstrapOptions &options)
{
    QFile file(pendingHostKeyPath(options));
    if (!file.open(QIODevice::ReadOnly)) {
        return core::fail(core::ErrorCode::NotFound,
                          QStringLiteral("no host key was recorded at first contact"), kContext);
    }
    const QString line = QString::fromUtf8(file.readAll()).trimmed();
    const QStringList parts = line.split(QLatin1Char(' '), Qt::SkipEmptyParts);
    if (parts.size() < 3) {
        return core::fail(core::ErrorCode::ParseFailure,
                          QStringLiteral("the recorded host key is unreadable"), kContext);
    }
    transport::HostKey key;
    key.host = parts.at(0);
    key.keyType = parts.at(1);
    key.base64Key = parts.at(2);
    auto fingerprint = transport::HostKeyScanner::fingerprint(key.keyType, key.base64Key);
    if (!fingerprint)
        return std::unexpected(fingerprint.error());
    key.fingerprint = *fingerprint;
    return key;
}

/// Create the key pair if it is not there yet and return the public key line.
core::Result<QString> ensureKeyPair(const BootstrapOptions &options)
{
    const QString path = options.identityPath;
    if (path.isEmpty())
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("no identity path was given"), kContext);
    if (const auto status = core::Paths::ensurePrivateDir(QFileInfo(path).absolutePath(),
                                                          QStringLiteral("ssh key directory"));
        !status) {
        return std::unexpected(status.error());
    }
    const QFileInfo privateKey(path);
    if (!privateKey.isFile()) {
        const QString comment = QStringLiteral("%1@wulfwall").arg(options.agentUser);
        auto generated = transport::ProcessRunner::run(
            QStringLiteral("ssh-keygen"),
            {QStringLiteral("-q"), QStringLiteral("-t"), QStringLiteral("ed25519"),
             QStringLiteral("-N"), QString(), QStringLiteral("-C"), comment,
             QStringLiteral("-f"), path},
            {15000, 64 * 1024});
        if (!generated)
            return std::unexpected(generated.error());
        if (!generated->succeeded()) {
            return core::fail(core::ErrorCode::IoFailure,
                              QStringLiteral("ssh-keygen failed: %1")
                                  .arg(generated->errorText().trimmed().left(300)),
                              kContext);
        }
        QFile::setPermissions(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    }
    QFile publicKey(path + QStringLiteral(".pub"));
    if (!publicKey.open(QIODevice::ReadOnly)) {
        return core::fail(core::ErrorCode::IoFailure,
                          QStringLiteral("cannot read the generated public key %1")
                              .arg(path + QStringLiteral(".pub")),
                          kContext);
    }
    const QString line = QString::fromUtf8(publicKey.readAll()).trimmed();
    if (line.isEmpty())
        return core::fail(core::ErrorCode::IoFailure,
                          QStringLiteral("the generated public key is empty"), kContext);
    return line;
}

/// Prove that the installed key works and that the helper answers with root access.
core::Status verifyAgentLogin(const BootstrapOptions &options, const BootstrapResult &result,
                              QStringList *steps)
{
    transport::SshSettings settings;
    settings.host = options.host;
    settings.port = options.port;
    settings.user = options.agentUser;
    settings.identityFile = options.identityPath;
    settings.knownHostsFile = options.knownHostsPath;
    settings.connectTimeoutMs = options.connectTimeoutMs;
    settings.commandTimeoutMs = options.commandTimeoutMs;
    if (const auto valid = settings.validate(); !valid)
        return valid;
    transport::SshChannel channel(settings);

    auto identity = channel.run(QStringLiteral("id"), {QStringLiteral("-un")},
                               {options.commandTimeoutMs, 4096}, false);
    if (!identity)
        return core::fail(identity.error().code(),
                          QStringLiteral("the agent key does not log in: %1")
                              .arg(identity.error().message()),
                          kContext);
    if (!identity->succeeded()
        || identity->outputText().trimmed() != options.agentUser) {
        return core::fail(core::ErrorCode::AuthenticationFailure,
                          QStringLiteral("the agent key logged in as \"%1\", not \"%2\"")
                              .arg(identity->outputText().trimmed(), options.agentUser),
                          kContext);
    }
    if (steps != nullptr)
        steps->append(QStringLiteral("key login as %1 verified").arg(options.agentUser));

    auto privileged = channel.readTextFile(QStringLiteral("/etc/os-release"), 64 * 1024, true);
    if (!privileged) {
        return core::fail(core::ErrorCode::PermissionDenied,
                          QStringLiteral("the helper did not answer with root access: %1")
                              .arg(privileged.error().message()),
                          kContext);
    }
    if (!privileged->contains(QStringLiteral("ID="))) {
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("the helper returned an unexpected /etc/os-release"),
                          kContext);
    }
    if (steps != nullptr)
        steps->append(QStringLiteral("privileged helper verified through sudo"));
    Q_UNUSED(result);
    return core::okStatus();
}

} // namespace

QString NodeBootstrap::identityPathFor(const core::Uuid &nodeId)
{
    return core::Paths::sshDir() + QLatin1Char('/') + core::uuidToString(nodeId)
        + QStringLiteral(".key");
}

QString NodeBootstrap::knownHostsPathFor(const core::Uuid &nodeId)
{
    return core::Paths::sshDir() + QLatin1Char('/') + core::uuidToString(nodeId)
        + QStringLiteral(".known_hosts");
}

core::Result<QString> NodeBootstrap::pinnedFingerprint(const BootstrapOptions &options)
{
    QFile file(options.knownHostsPath);
    if (!file.exists())
        return QString();
    if (!file.open(QIODevice::ReadOnly)) {
        return core::fail(core::ErrorCode::IoFailure,
                          QStringLiteral("cannot read the pinned host key file %1")
                              .arg(options.knownHostsPath),
                          kContext);
    }
    const QString bare = options.host;
    const QString withPort = QStringLiteral("[%1]:%2").arg(options.host).arg(options.port);
    const QStringList entries = QString::fromUtf8(file.readAll()).split(QLatin1Char('\n'));
    for (const QString &entry : entries) {
        const QString trimmed = entry.trimmed();
        if (trimmed.isEmpty() || trimmed.startsWith(QLatin1Char('#')))
            continue;
        const QStringList fields = trimmed.split(QRegularExpression(QStringLiteral("\\s+")),
                                                 Qt::SkipEmptyParts);
        if (fields.size() < 3)
            continue;
        if (fields.at(0) != bare && fields.at(0) != withPort)
            continue;
        const auto fingerprint = transport::HostKeyScanner::fingerprint(fields.at(1), fields.at(2));
        if (!fingerprint)
            return std::unexpected(fingerprint.error());
        return *fingerprint;
    }
    return QString();
}

core::Result<transport::HostKey> NodeBootstrap::verifyHostKey(const BootstrapOptions &options,
                                                             const QString &expectedFingerprint,
                                                             bool allowFirstContact)
{
    const QString expected = expectedFingerprint.trimmed();
    if (!expected.isEmpty()) {
        // Prefer what was recorded when the operator was shown the key: no second
        // scan, and the answer is compared against the confirmed value.
        auto pending = readPendingHostKey(options);
        if (pending) {
            if (pending->fingerprint.compare(expected, Qt::CaseInsensitive) != 0) {
                return core::fail(core::ErrorCode::HostKeyFailure,
                                  QStringLiteral("the host key of %1 (%2) does not match the "
                                                 "fingerprint that was confirmed (%3)")
                                      .arg(options.host, pending->fingerprint, expected),
                                  kContext);
            }
            return *pending;
        }
    }

    auto scan = transport::HostKeyScanner::scan(options.host, options.port,
                                                options.connectTimeoutMs);
    if (!scan)
        return std::unexpected(scan.error());
    auto parsed = transport::HostKeyScanner::parse(scan->join(QLatin1Char('\n')), options.host,
                                                   options.port);
    if (!parsed)
        return std::unexpected(parsed.error());
    auto key = transport::HostKeyScanner::choose(*parsed);
    if (!key)
        return std::unexpected(key.error());

    if (!expected.isEmpty()) {
        bool found = false;
        for (const transport::HostKey &candidate : *parsed) {
            if (candidate.fingerprint.compare(expected, Qt::CaseInsensitive) == 0) {
                *key = candidate;
                found = true;
                break;
            }
        }
        if (!found) {
            return core::fail(core::ErrorCode::HostKeyFailure,
                              QStringLiteral("the host key of %1 (%2) does not match the "
                                             "fingerprint that was confirmed (%3)")
                                  .arg(options.host, key->fingerprint, expected),
                              kContext);
        }
        return *key;
    }
    // Confirmed once is confirmed: a key that is already pinned for this node and still
    // matches what the host offers needs no second conversation. What must never pass
    // silently is a *different* key, and that is handled above.
    if (const auto pinned = pinnedFingerprint(options); pinned && !pinned->isEmpty()) {
        if (pinned->compare(key->fingerprint, Qt::CaseInsensitive) == 0)
            return *key;
        return core::fail(core::ErrorCode::HostKeyFailure,
                          QStringLiteral("the host key of %1 changed: pinned %2, the host now "
                                         "offers %3")
                              .arg(options.host, *pinned, key->fingerprint),
                          kContext);
    }
    if (!allowFirstContact) {
        return core::fail(core::ErrorCode::HostKeyFailure,
                          QStringLiteral("%1 offered host key %2, which is not confirmed yet; "
                                         "confirm the fingerprint before continuing")
                              .arg(options.host, key->fingerprint),
                          kContext);
    }
    if (const auto recorded = writePendingHostKey(options, *key); !recorded)
        return std::unexpected(recorded.error());
    return *key;
}

core::Result<BootstrapResult> NodeBootstrap::withPassword(const BootstrapOptions &options,
                                                          const QString &adminPassword,
                                                          const QString &expectedFingerprint)
{
    if (options.adminUser.isEmpty()) {
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("the password flow needs the existing account name"),
                          kContext);
    }
    if (adminPassword.isEmpty()) {
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("no admin password was supplied"), kContext);
    }
    BootstrapResult result;
    result.agentUser = options.agentUser;
    result.identityPath = options.identityPath;
    result.knownHostsPath = options.knownHostsPath;

    auto hostKey = verifyHostKey(options, expectedFingerprint, /*allowFirstContact=*/true);
    if (!hostKey)
        return std::unexpected(hostKey.error());
    result.hostKey = *hostKey;
    result.untrustedHostKey = expectedFingerprint.trimmed().isEmpty();
    if (const auto pinned = transport::writePinnedKnownHosts(options.knownHostsPath, *hostKey);
        !pinned) {
        return std::unexpected(pinned.error());
    }
    result.steps.append(QStringLiteral("host key pinned: %1").arg(hostKey->fingerprint));
    QFile::remove(pendingHostKeyPath(options));

    auto publicKey = ensureKeyPair(options);
    if (!publicKey)
        return std::unexpected(publicKey.error());
    result.steps.append(QStringLiteral("key pair ready at %1").arg(options.identityPath));

    AdminSession session(options, adminPassword);
    if (!session.isReady())
        return std::unexpected(session.error());

    // Reachability first: a wrong host or a blocked port must not create anything.
    auto probe = session.run(QStringLiteral("id -un"));
    if (!probe)
        return core::fail(probe.error().code(),
                          QStringLiteral("cannot log in as %1@%2: %3")
                              .arg(options.adminUser, options.host, probe.error().message()),
                          kContext);
    if (!probe->succeeded()) {
        return core::fail(core::ErrorCode::AuthenticationFailure,
                          QStringLiteral("cannot log in as %1@%2: %3")
                              .arg(options.adminUser, options.host,
                                   probe->errorText().trimmed().left(300)),
                          kContext);
    }
    result.steps.append(QStringLiteral("logged in as %1").arg(probe->outputText().trimmed()));

    // The installer is uploaded as a file and then executed with sudo, so the password
    // reaches sudo on standard input and nothing secret appears in an argument list.
    const QString remoteScript = QStringLiteral("/tmp/wulfwall-bootstrap-%1.sh")
                                     .arg(QString::number(QRandomGenerator::global()->generate(), 16));
    const QString script = installerScript(options, *publicKey, /*printFingerprint=*/false);
    auto uploaded = session.run(QStringLiteral("cat > %1").arg(transport::shellQuote(remoteScript)),
                                script.toUtf8());
    if (!uploaded || !uploaded->succeeded()) {
        return core::fail(core::ErrorCode::TransportFailure,
                          QStringLiteral("cannot upload the installer: %1")
                              .arg(uploaded ? uploaded->errorText().trimmed().left(200)
                                            : uploaded.error().message()),
                          kContext);
    }
    auto installed = session.runSudo(
        QStringLiteral("sh %1; status=$?; rm -f -- %1; exit $status").arg(
            transport::shellQuote(remoteScript)),
        (adminPassword + QLatin1Char('\n')).toUtf8());
    if (!installed) {
        return core::fail(installed.error().code(),
                          QStringLiteral("the installer could not run: %1")
                              .arg(installed.error().message()),
                          kContext);
    }
    if (!installed->succeeded()) {
        return core::fail(core::ErrorCode::DeploymentFailure,
                          QStringLiteral("the installer failed (%1): %2")
                              .arg(installed->exitCode)
                              .arg((installed->errorText() + installed->outputText()).trimmed().left(400)),
                          kContext);
    }
    for (const QString &line : installed->outputText().split(QLatin1Char('\n'))) {
        if (line.startsWith(QStringLiteral("   ")))
            result.steps.append(line.trimmed());
    }
    session.shred();

    if (const auto verified = verifyAgentLogin(options, result, &result.steps); !verified)
        return std::unexpected(verified.error());
    return result;
}

core::Result<QString> NodeBootstrap::createScript(const BootstrapOptions &options,
                                                  const QString &expectedFingerprint,
                                                  BootstrapResult *prepared)
{
    BootstrapOptions effective = options;
    if (effective.identityPath.isEmpty())
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("no identity path was given"), kContext);
    if (effective.knownHostsPath.isEmpty())
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("no known_hosts path was given"), kContext);
    auto publicKey = ensureKeyPair(effective);
    if (!publicKey)
        return std::unexpected(publicKey.error());
    if (prepared != nullptr) {
        prepared->agentUser = effective.agentUser;
        prepared->identityPath = effective.identityPath;
        prepared->knownHostsPath = effective.knownHostsPath;
        prepared->steps.append(QStringLiteral("key pair ready at %1").arg(effective.identityPath));
        if (!expectedFingerprint.trimmed().isEmpty()) {
            prepared->hostKey.fingerprint = expectedFingerprint.trimmed();
            prepared->hostKey.host = transport::knownHostsName(effective.host, effective.port);
        }
    }
    return installerScript(effective, *publicKey, /*printFingerprint=*/true);
}

core::Result<BootstrapResult> NodeBootstrap::finishScript(const BootstrapOptions &options,
                                                          const QString &fingerprint)
{
    const QString expected = fingerprint.trimmed();
    if (expected.isEmpty()) {
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("paste the fingerprint the script printed"), kContext);
    }
    BootstrapResult result;
    result.agentUser = options.agentUser;
    result.identityPath = options.identityPath;
    result.knownHostsPath = options.knownHostsPath;

    auto hostKey = verifyHostKey(options, expected, /*allowFirstContact=*/false);
    if (!hostKey)
        return std::unexpected(hostKey.error());
    result.hostKey = *hostKey;
    if (const auto pinned = transport::writePinnedKnownHosts(options.knownHostsPath, *hostKey);
        !pinned) {
        return std::unexpected(pinned.error());
    }
    result.steps.append(QStringLiteral("host key pinned: %1").arg(hostKey->fingerprint));
    QFile::remove(pendingHostKeyPath(options));

    if (const auto qr = QFileInfo(options.identityPath).isFile(); !qr) {
        return core::fail(core::ErrorCode::NotFound,
                          QStringLiteral("the key pair for this node is missing; generate the "
                                         "script again"),
                          kContext);
    }
    if (const auto verified = verifyAgentLogin(options, result, &result.steps); !verified)
        return std::unexpected(verified.error());
    return result;
}

void NodeBootstrap::applyToNode(const BootstrapOptions &options, const BootstrapResult &result,
                                domain::Node *node)
{
    if (node == nullptr)
        return;
    node->isLocal = false;
    node->hostname = node->hostname.isEmpty() ? options.host : node->hostname;
    node->address = options.host;
    node->sshPort = options.port;
    node->sshUser = result.agentUser;
    node->authMethod = domain::AuthMethod::KeyFile;
    node->identityFile = result.identityPath;
    if (!result.hostKey.fingerprint.isEmpty())
        node->hostKeyFingerprint = result.hostKey.fingerprint;
    node->connection = domain::ConnectionState::Reachable;
    node->modifiedAt = QDateTime::currentDateTimeUtc();
}

} // namespace ww::application
