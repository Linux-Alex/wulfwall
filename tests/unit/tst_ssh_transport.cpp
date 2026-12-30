// Wulfwall — the SSH transport: quoting, host-key pinning and the onboarding script.
//
// Everything here runs offline. The parts that need a real server are covered by
// tests/integration/ssh_remote.sh, which drives a disposable container over real SSH.
// SPDX-License-Identifier: MIT
#include "TestSupport.h"

#include "application/NodeBootstrap.h"
#include "transport/Channel.h"
#include "transport/HostKey.h"
#include "transport/PrivilegedHelper.h"
#include "transport/ProcessRunner.h"
#include "transport/SshChannel.h"

#include <QDir>
#include <QFile>
#include <QTemporaryDir>
#include <QTest>

using namespace ww;

namespace {

QString writeFile(const QString &path, const QByteArray &content, int mode)
{
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly))
        return QString();
    file.write(content);
    file.close();
    if (mode == 0600) {
        file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    } else {
        file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner
                            | QFileDevice::ReadGroup | QFileDevice::ReadOther);
    }
    return path;
}

} // namespace

class TestSshTransport : public QObject {
    Q_OBJECT

private slots:
    void shellQuotingIsLiteral();
    void shellQuotingJoinsCommands();
    void knownHostsNamesIncludeNonDefaultPorts();
    void hostKeysAreParsedAndFingered();
    void sshOptionsPinTheHostKey();
    void privilegedCommandsGoThroughTheHelper();
    void settingsValidationRefusesUnsafeInput();
    void helperScriptCoversTheRootsAndTools();
    void bootstrapScriptIsSelfContained();
    void pinnedHostKeyIsRecognised();
    void bootstrapPathsLiveUnderTheStateDirectory();
};

void TestSshTransport::shellQuotingIsLiteral()
{
    // The remote side runs a shell, so every argument has to survive it unchanged.
    QCOMPARE(transport::shellQuote(QStringLiteral("plain")), QStringLiteral("'plain'"));
    QCOMPARE(transport::shellQuote(QStringLiteral("two words")), QStringLiteral("'two words'"));
    QCOMPARE(transport::shellQuote(QString()), QStringLiteral("''"));
    QCOMPARE(transport::shellQuote(QStringLiteral("it's")), QStringLiteral("'it'\\''s'"));
    QCOMPARE(transport::shellQuote(QStringLiteral("$(id)")), QStringLiteral("'$(id)'"));
    QCOMPARE(transport::shellQuote(QStringLiteral("`BACKTICK_id")),
             QStringLiteral("'`BACKTICK_id'"));
    QCOMPARE(transport::shellQuote(QStringLiteral("a;b")), QStringLiteral("'a;b'"));
    // A backtick substitution must not be evaluated either. The character is built
    // from its code so this source file stays plain ASCII.
    const QString backtickSubstitution = QString(QLatin1Char(96)) + QStringLiteral("id")
        + QLatin1Char(96);
    QCOMPARE(transport::shellQuote(backtickSubstitution),
             QLatin1Char('\'') + backtickSubstitution + QLatin1Char('\''));
    QCOMPARE(transport::shellQuote(QStringLiteral("a|b")), QStringLiteral("'a|b'"));
    QCOMPARE(transport::shellQuote(QStringLiteral("a>b")), QStringLiteral("'a>b'"));
    QCOMPARE(transport::shellQuote(QStringLiteral("a b\nc")), QStringLiteral("'a b\nc'"));
}

void TestSshTransport::shellQuotingJoinsCommands()
{
    QCOMPARE(transport::shellQuoteCommand({QStringLiteral("nft"), QStringLiteral("-j"),
                                           QStringLiteral("list ruleset")}),
             QStringLiteral("'nft' '-j' 'list ruleset'"));
}

void TestSshTransport::knownHostsNamesIncludeNonDefaultPorts()
{
    QCOMPARE(transport::knownHostsName(QStringLiteral("10.0.0.5"), 22), QStringLiteral("10.0.0.5"));
    QCOMPARE(transport::knownHostsName(QStringLiteral("10.0.0.5"), 0), QStringLiteral("10.0.0.5"));
    QCOMPARE(transport::knownHostsName(QStringLiteral("10.0.0.5"), 2222),
             QStringLiteral("[10.0.0.5]:2222"));
    QCOMPARE(transport::knownHostsName(QStringLiteral("edge.example"), 22022),
             QStringLiteral("[edge.example]:22022"));
}

void TestSshTransport::hostKeysAreParsedAndFingered()
{
    // A real key, generated here so the fingerprint comes from ssh-keygen exactly as an
    // operator would see it.
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString keyPath = dir.path() + QStringLiteral("/hostkey");
    auto generated = transport::ProcessRunner::run(
        QStringLiteral("ssh-keygen"),
        {QStringLiteral("-q"), QStringLiteral("-t"), QStringLiteral("ed25519"),
         QStringLiteral("-N"), QString(), QStringLiteral("-C"), QStringLiteral("host"),
         QStringLiteral("-f"), keyPath});
    QVERIFY(generated.has_value());
    QVERIFY2(generated->succeeded(), qPrintable(generated->errorText()));
    QFile pub(keyPath + QStringLiteral(".pub"));
    QVERIFY(pub.open(QIODevice::ReadOnly));
    const QString publicLine = QString::fromUtf8(pub.readAll()).trimmed();
    const QStringList parts = publicLine.split(QLatin1Char(' '), Qt::SkipEmptyParts);
    QVERIFY(parts.size() >= 2);

    const QString scan = QStringLiteral("# 10.0.0.5:22 SSH-2.0-OpenSSH_9.6\n"
                                        "[10.0.0.5]:2222 %1 %2\n"
                                        "[10.0.0.5]:2222 ssh-rsa AAAAB3NzaC1yc2EAAAA\n")
                             .arg(parts.at(0), parts.at(1));
    auto parsed = transport::HostKeyScanner::parse(scan, QStringLiteral("10.0.0.5"), 2222);
    QVERIFY(parsed.has_value());
    // The truncated RSA key cannot be fingered, so only one key survives parsing.
    QCOMPARE(parsed->size(), 1);
    QCOMPARE(parsed->first().keyType, QStringLiteral("ssh-ed25519"));
    QCOMPARE(parsed->first().host, QStringLiteral("[10.0.0.5]:2222"));
    QVERIFY(parsed->first().fingerprint.startsWith(QStringLiteral("SHA256:")));
    QVERIFY(parsed->first().knownHostsLine().startsWith(
        QStringLiteral("[10.0.0.5]:2222 ssh-ed25519 ")));

    auto chosen = transport::HostKeyScanner::choose(*parsed);
    QVERIFY(chosen.has_value());
    QCOMPARE(chosen->keyType, QStringLiteral("ssh-ed25519"));

    // Garbage is refused rather than guessed at.
    QVERIFY(!transport::HostKeyScanner::parse(QStringLiteral("nonsense\n"),
                                              QStringLiteral("10.0.0.5"), 22)
                 .has_value());
    QVERIFY(!transport::HostKeyScanner::choose({}).has_value());
}

void TestSshTransport::sshOptionsPinTheHostKey()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString identity = writeFile(dir.path() + QStringLiteral("/id"),
                                       QByteArray("not a real key"), 0600);
    const QString knownHosts = writeFile(dir.path() + QStringLiteral("/kh"),
                                         QByteArray("host ssh-ed25519 AAAA\n"), 0600);
    transport::SshSettings settings;
    settings.host = QStringLiteral("10.0.0.5");
    settings.port = 2222;
    settings.user = QStringLiteral("wulfwall-agent");
    settings.identityFile = identity;
    settings.knownHostsFile = knownHosts;
    QVERIFY2(settings.validate().has_value(), "a complete configuration must validate");
    transport::SshChannel channel(settings);
    const QStringList arguments = channel.sshArguments({QStringLiteral("'true'")});
    const QString joined = arguments.join(QLatin1Char(' '));

    QVERIFY(joined.contains(QStringLiteral("-o StrictHostKeyChecking=yes")));
    QVERIFY(joined.contains(QStringLiteral("-o GlobalKnownHostsFile=/dev/null")));
    QVERIFY(joined.contains(QStringLiteral("-o UserKnownHostsFile=") + knownHosts));
    QVERIFY(joined.contains(QStringLiteral("-o BatchMode=yes")));
    QVERIFY(joined.contains(QStringLiteral("-o IdentitiesOnly=yes")));
    QVERIFY(joined.contains(QStringLiteral("-o PreferredAuthentications=publickey")));
    QVERIFY(joined.contains(QStringLiteral("-F /dev/null")));
    QVERIFY(joined.contains(QStringLiteral("-i ") + identity));
    QVERIFY(joined.contains(QStringLiteral("-p 2222")));
    // Sharing one connection per node keeps a deployment from paying a handshake per
    // stage; the socket lives beside the pin it belongs to.
    QVERIFY(joined.contains(QStringLiteral("-o ControlMaster=auto")));
    // The socket lives in a short runtime path (the kernel caps it at ~100 bytes), not
    // beside the known_hosts, which can be deep.
    QVERIFY(joined.contains(QStringLiteral("ControlPath=/")));
    QVERIFY(joined.contains(QStringLiteral(".ctl")));
    QVERIFY(joined.contains(QStringLiteral("-o ControlPersist=30s")));
    // The one option that must never appear: trust anything the host offers.
    QVERIFY(!joined.contains(QStringLiteral("accept-new")));
    QVERIFY(arguments.contains(QStringLiteral("--")));
    QCOMPARE(channel.describe(), QStringLiteral("ssh://wulfwall-agent@10.0.0.5:2222"));
}

void TestSshTransport::privilegedCommandsGoThroughTheHelper()
{
    const QString privileged = transport::SshChannel::remoteCommand(
        QStringLiteral("nft"), {QStringLiteral("-j"), QStringLiteral("list")}, true);
    QVERIFY(privileged.contains(QStringLiteral("sudo")));
    QVERIFY(privileged.contains(transport::privileged::ctlPath()));
    QVERIFY(privileged.contains(QStringLiteral("run")));
    // The tool is an argument to the helper, not a command of its own.
    QVERIFY(privileged.contains(QStringLiteral("'nft'")));

    const QString plain = transport::SshChannel::remoteCommand(
        QStringLiteral("uname"), {QStringLiteral("-r")}, false);
    QVERIFY(!plain.contains(QStringLiteral("sudo")));
    QVERIFY(plain.startsWith(QStringLiteral("'uname'")));
}

void TestSshTransport::settingsValidationRefusesUnsafeInput()
{
    transport::SshSettings settings;
    settings.host = QStringLiteral("10.0.0.5");
    settings.knownHostsFile = QStringLiteral("/nonexistent/known_hosts");
    // No user is an error: Wulfwall never guesses an account.
    QVERIFY(!settings.validate().has_value());

    settings.user = QStringLiteral("wulfwall-agent");
    // A pin path is configured but the file does not exist.
    QVERIFY(!settings.validate().has_value());

    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    settings.knownHostsFile = writeFile(dir.path() + QStringLiteral("/kh"),
                                        QByteArray("host ssh-ed25519 AAAA\n"), 0600);
    // No identity and no password: still invalid.
    QVERIFY(!settings.validate().has_value());

    // A world-readable key is refused instead of being used quietly.
    settings.identityFile = writeFile(dir.path() + QStringLiteral("/id"), QByteArray("x"), 0644);
    const auto wide = settings.validate();
    QVERIFY(!wide.has_value());
    QVERIFY(wide.error().message().contains(QStringLiteral("chmod 600")));

    settings.identityFile = writeFile(dir.path() + QStringLiteral("/id2"), QByteArray("x"), 0600);
    QVERIFY(settings.validate().has_value());

    // A password session needs no identity file.
    transport::SshSettings password = settings;
    password.identityFile.clear();
    password.passwordFile = QStringLiteral("/tmp/askpass");
    QVERIFY(password.validate().has_value());
    QVERIFY(password.usesPassword());
}

void TestSshTransport::helperScriptCoversTheRootsAndTools()
{
    const QString script = transport::privileged::ctlScript(transport::privileged::tools());
    QVERIFY(script.startsWith(QStringLiteral("#!/bin/sh")));
    for (const QString &root : transport::privileged::allowedRoots())
        QVERIFY2(script.contains(root), qPrintable(QStringLiteral("the helper omits %1").arg(root)));
    for (const QString &tool : transport::privileged::tools())
        QVERIFY2(script.contains(tool), qPrintable(QStringLiteral("the helper omits %1").arg(tool)));
    // The refusals are what make the helper safe, so they are asserted, not assumed.
    QVERIFY(script.contains(QStringLiteral("outside the Wulfwall roots")));
    QVERIFY(script.contains(QStringLiteral("is not a Wulfwall tool")));
    QVERIFY(script.contains(QStringLiteral("readlink -f")));
    QVERIFY(script.contains(QStringLiteral("mktemp")));
    QVERIFY(script.contains(QStringLiteral("set -eu")));
    // No bashisms: a minimal server may only have /bin/sh.
    QVERIFY(!script.contains(QStringLiteral("[[ ")));
    QVERIFY(!script.contains(QStringLiteral("function ")));
}

void TestSshTransport::bootstrapScriptIsSelfContained()
{
    application::BootstrapOptions options;
    options.host = QStringLiteral("10.0.0.5");
    options.port = 2222;
    options.identityPath = core::Paths::sshDir() + QStringLiteral("/unit-test.key");
    options.knownHostsPath = core::Paths::sshDir() + QStringLiteral("/unit-test.known_hosts");
    QFile::remove(options.identityPath);
    QFile::remove(options.identityPath + QStringLiteral(".pub"));
    QFile::remove(options.knownHostsPath + QStringLiteral(".pending"));

    application::BootstrapResult prepared;
    const auto script = application::NodeBootstrap::createScript(options, QString(), &prepared);
    QVERIFY(script.has_value());
    // A key pair was generated next to it, readable only by its owner.
    QVERIFY(QFile::exists(options.identityPath));
    QVERIFY(QFile::exists(options.identityPath + QStringLiteral(".pub")));
    QCOMPARE(QFileInfo(options.identityPath).permissions() & QFileDevice::ReadOther,
             QFileDevice::Permissions());

    QFile pub(options.identityPath + QStringLiteral(".pub"));
    QVERIFY(pub.open(QIODevice::ReadOnly));
    const QString publicKey = QString::fromUtf8(pub.readAll()).trimmed();
    QVERIFY(!publicKey.isEmpty());
    QVERIFY2(script->contains(publicKey), "the script must carry the generated public key");
    // The account name is shell-quoted in the script, so an odd name cannot break it.
    QVERIFY(script->contains(QStringLiteral("agent='wulfwall-agent'")));
    QVERIFY(script->contains(QStringLiteral("WULFWALL_CTL_EOF")));
    QVERIFY(script->contains(transport::privileged::sudoersPath()));
    QVERIFY(script->contains(QStringLiteral("visudo -c -q")));
    QVERIFY(script->contains(QStringLiteral("WULFWALL_HOST_KEY=")));
    QVERIFY(script->contains(QStringLiteral("usermod -p '*'")));
    QVERIFY(script->contains(QStringLiteral("wulfwall_enroll_signed_updates \"$agent\"")));

    // The boot hook is installed here, because installing a systemd unit needs real root
    // and this script is where the operator grants it. Without it a deployed ruleset is
    // gone at the next reboot, and "persisted" would mean nothing.
    QVERIFY(script->contains(transport::privileged::bootHookPath()));
    QVERIFY(script->contains(transport::privileged::bootUnitPath()));
    QVERIFY(script->contains(QStringLiteral("systemctl enable %1")
                                 .arg(transport::privileged::bootUnitName())));
    QVERIFY(script->contains(QStringLiteral("WULFWALL_UNIT_EOF")));
    // The hook has to delete the tables it owns before loading, because the artefact
    // appends when they are already there.
    const QString hook = transport::privileged::applyPersistedScript();
    QVERIFY(hook.contains(QStringLiteral("nft delete table")));
    QVERIFY(hook.contains(QStringLiteral("inet ww_wulfwall")));
    QVERIFY(hook.contains(QStringLiteral("nft -c -f")));

    // The script must not contain any secret: it is meant to be pasted around.
    QVERIFY(!script->contains(QStringLiteral("password"), Qt::CaseInsensitive));

    // It has to be valid shell, so a typo cannot reach an operator.
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString path = dir.path() + QStringLiteral("/bootstrap.sh");
    QFile file(path);
    QVERIFY(file.open(QIODevice::WriteOnly));
    file.write(script->toUtf8());
    file.close();
    auto checked = transport::ProcessRunner::run(QStringLiteral("sh"),
                                                 {QStringLiteral("-n"), path});
    QVERIFY(checked.has_value());
    QVERIFY2(checked->succeeded(),
             qPrintable(QStringLiteral("the generated script is not valid sh: %1")
                            .arg(checked->errorText())));
    QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
    const auto installer = transport::privileged::agentUpdateInstaller();
    QVERIFY(!installer.contains(QStringLiteral("wulfwall_enroll_signed_updates")));
    file.write(installer.toUtf8());
    file.close();
    checked = transport::ProcessRunner::run(QStringLiteral("sh"), {QStringLiteral("-n"), path});
    QVERIFY(checked && checked->succeeded());
    const auto reinstall = transport::privileged::agentUpdateInstaller(
        transport::privileged::AgentInstallMode::Reinstall, QStringLiteral("custom-agent"));
    QVERIFY(reinstall.startsWith(QStringLiteral("#!/bin/sh\n# Wulfwall agent reinstall ")));
    QVERIFY(reinstall.contains(QStringLiteral("wulfwall_enroll_signed_updates 'custom-agent'")));
    QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
    file.write(reinstall.toUtf8());
    file.close();
    checked = transport::ProcessRunner::run(QStringLiteral("sh"), {QStringLiteral("-n"), path});
    QVERIFY(checked && checked->succeeded());
    QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
    file.write(transport::privileged::ctlScript(transport::privileged::tools()).toUtf8());
    file.close();
    const auto version = transport::ProcessRunner::run(QStringLiteral("sh"), {path, QStringLiteral("version")});
    QVERIFY(version && version->succeeded());
    QCOMPARE(version->outputText().trimmed(), transport::privileged::agentVersion());
    QFile::remove(options.identityPath);
    QFile::remove(options.identityPath + QStringLiteral(".pub"));
}

void TestSshTransport::pinnedHostKeyIsRecognised()
{
    // Confirming a key is a one-time act. Re-running bootstrap on a node whose key is
    // already pinned must not interrogate the operator again -- asking every time trains
    // people to answer without looking, which is the opposite of the point. What must be
    // detected is a different key, and that is what the verification compares against.
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString key = dir.path() + QStringLiteral("/hostkey");
    auto generated = transport::ProcessRunner::run(
        QStringLiteral("ssh-keygen"),
        {QStringLiteral("-q"), QStringLiteral("-t"), QStringLiteral("ed25519"),
         QStringLiteral("-N"), QString(), QStringLiteral("-C"), QStringLiteral("test"),
         QStringLiteral("-f"), key});
    QVERIFY(generated.has_value());
    QVERIFY(generated->succeeded());

    QFile pub(key + QStringLiteral(".pub"));
    QVERIFY(pub.open(QIODevice::ReadOnly));
    const QStringList pubFields = QString::fromUtf8(pub.readAll())
                                      .trimmed()
                                      .split(QLatin1Char(' '), Qt::SkipEmptyParts);
    QVERIFY(pubFields.size() >= 2);
    pub.close();

    const QString knownHosts = dir.path() + QStringLiteral("/known_hosts");
    QFile file(knownHosts);
    QVERIFY(file.open(QIODevice::WriteOnly));
    file.write(QStringLiteral("203.0.113.9 %1 %2\n")
                   .arg(pubFields.at(0), pubFields.at(1))
                   .toUtf8());
    file.write(QStringLiteral("[198.51.100.7]:2222 %1 %2\n")
                   .arg(pubFields.at(0), pubFields.at(1))
                   .toUtf8());
    file.close();

    application::BootstrapOptions options;
    options.knownHostsPath = knownHosts;
    options.host = QStringLiteral("203.0.113.9");
    options.port = 22;
    const auto pinned = application::NodeBootstrap::pinnedFingerprint(options);
    QVERIFY(pinned.has_value());
    QVERIFY2(pinned->startsWith(QStringLiteral("SHA256:")), qPrintable(*pinned));

    // A non-default port is written as [host]:port, and has to be found too.
    options.host = QStringLiteral("198.51.100.7");
    options.port = 2222;
    const auto pinnedWithPort = application::NodeBootstrap::pinnedFingerprint(options);
    QVERIFY(pinnedWithPort.has_value());
    QCOMPARE(*pinnedWithPort, *pinned);

    // A host that is not in the file has nothing pinned, and that is not an error.
    options.host = QStringLiteral("192.0.2.55");
    const auto nothing = application::NodeBootstrap::pinnedFingerprint(options);
    QVERIFY(nothing.has_value());
    QVERIFY(nothing->isEmpty());
}

void TestSshTransport::bootstrapPathsLiveUnderTheStateDirectory()
{
    const core::Uuid id = core::newUuid();
    const QString identity = application::NodeBootstrap::identityPathFor(id);
    const QString knownHosts = application::NodeBootstrap::knownHostsPathFor(id);
    QVERIFY(identity.startsWith(core::Paths::sshDir()));
    QVERIFY(knownHosts.startsWith(core::Paths::sshDir()));
    QVERIFY(identity.endsWith(core::uuidToString(id) + QStringLiteral(".key")));
    QVERIFY(knownHosts.endsWith(core::uuidToString(id) + QStringLiteral(".known_hosts")));
    QVERIFY(identity != knownHosts);
}

QTEST_GUILESS_MAIN(TestSshTransport)
#include "tst_ssh_transport.moc"
