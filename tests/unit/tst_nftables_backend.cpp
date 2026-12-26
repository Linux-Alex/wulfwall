// Wulfwall — the live nftables backend.
//
// Two layers are verified here:
//
//  * the safety guards, which must hold on any machine — wrong network namespace,
//    no armed rollback, unsafe timeout, no work directory;
//  * the full lifecycle (arm, apply, verify, rollback, persist), which only runs when
//    this binary is executed inside a throw-away network namespace by
//    tests/integration/nftables_namespace.sh.
//
// The lifecycle never runs on the host, and never even reads the host ruleset: the
// live paths require WULFWALL_NFT_TESTS *and* a network namespace that is not the
// initial one.
// SPDX-License-Identifier: MIT
#include "TestSupport.h"

#include "core/Paths.h"
#include "deployment/NftablesBackend.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTest>

using namespace ww;

namespace {

const QString kTestTable = QStringLiteral("inet ww_foreign");

QString describe(const core::Error &error)
{
    return QStringLiteral("%1: %2").arg(core::errorCodeName(error.code()), error.message());
}

/// Empty when the statement succeeded, otherwise the failure text. Calling error() on a
/// successful expected would be undefined, so every assertion goes through this helper.
QString expectOk(const core::Status &status)
{
    return status ? QString() : describe(status.error());
}

#define WW_OK(statement)                                                                           \
    do {                                                                                           \
        const QString wwMessage = expectOk(statement);                                              \
        QVERIFY2(wwMessage.isEmpty(), qPrintable(wwMessage));                                       \
    } while (false)

struct NftCall {
    int exitCode{-1};
    QString output;
    QString error;

    [[nodiscard]] bool ok() const { return exitCode == 0; }
};

NftCall nft(const QStringList &arguments)
{
    QProcess process;
    process.start(QStringLiteral("nft"), arguments);
    if (!process.waitForStarted(5000))
        return {-1, {}, QStringLiteral("cannot start nft")};
    if (!process.waitForFinished(15000)) {
        process.kill();
        process.waitForFinished(2000);
        return {-2, {}, QStringLiteral("nft did not finish")};
    }
    NftCall call;
    call.exitCode = process.exitStatus() == QProcess::NormalExit ? process.exitCode() : -3;
    call.output = QString::fromUtf8(process.readAllStandardOutput());
    call.error = QString::fromUtf8(process.readAllStandardError());
    return call;
}

/// Splits "inet ww_wulfwall" into an nft table reference.
QStringList tableArguments(const QString &qualified, const QString &verb)
{
    return {verb, QStringLiteral("table"), qualified.section(QLatin1Char(' '), 0, 0),
            qualified.section(QLatin1Char(' '), 1, 1)};
}

bool tableExists(const QString &qualified)
{
    return nft(tableArguments(qualified, QStringLiteral("list"))).ok();
}

void dropTable(const QString &qualified)
{
    nft(tableArguments(qualified, QStringLiteral("delete")));
}

/// Namespace identity declared by the harness (tests/integration/nftables_namespace.sh).
QString declaredNamespaceId()
{
    return qEnvironmentVariable("WULFWALL_NFT_NS_ID");
}

/// Why the live lifecycle tests must not run, or an empty string when they may.
QString liveBlocker()
{
    if (!qEnvironmentVariableIsSet("WULFWALL_NFT_TESTS"))
        return QStringLiteral("WULFWALL_NFT_TESTS is not set (see tests/integration/"
                              "nftables_namespace.sh)");
    const QString declared = declaredNamespaceId();
    if (declared.isEmpty())
        return QStringLiteral("WULFWALL_NFT_NS_ID is not set: isolation cannot be verified");
    switch (deployment::NftablesBackend::networkNamespaceState(declared)) {
    case deployment::NftablesBackend::NamespaceState::Isolated:
        break;
    case deployment::NftablesBackend::NamespaceState::Host:
        return QStringLiteral("this process runs in the host network namespace");
    case deployment::NftablesBackend::NamespaceState::Unknown:
        return QStringLiteral("the declared namespace %1 is not the current one (%2)")
            .arg(declared, deployment::NftablesBackend::currentNamespaceId());
    }
    if (QStandardPaths::findExecutable(QStringLiteral("nft")).isEmpty())
        return QStringLiteral("nft is not installed");
    return {};
}

deployment::NftablesBackend::Options liveOptions(const QString &workDir)
{
    deployment::NftablesBackend::Options options;
    options.workDir = workDir;
    options.requireIsolatedNetns = true;
    options.declaredNamespaceId = declaredNamespaceId();
    options.commandTimeoutMs = 20000;
    return options;
}

/// A small but real ruleset: one owned table, one rule, one comment the verify step can
/// look for in the live listing.
compiler::CompiledRuleset liveRuleset()
{
    compiler::CompiledRuleset ruleset;
    ruleset.backend = domain::FirewallBackendKind::Nftables;
    ruleset.fileName = QStringLiteral("wulfwall-live-test.nft");
    ruleset.content = QStringLiteral(
        "# Wulfwall live backend test\n"
        "# ww-live-marker\n"
        "table inet ww_wulfwall {\n"
        "\tchain input {\n"
        "\t\ttype filter hook input priority 0; policy accept;\n"
        "\t\tcounter comment \"ww-live-marker\"\n"
        "\t}\n"
        "}\n");
    return ruleset;
}

} // namespace

class TestNftablesBackend : public QObject {
    Q_OBJECT

private slots:
    void ownedTablesAreScoped();
    void kernelsRenderingIsNotDrift();
    void realChangesSurviveNormalisation();
    void workDirectoryIsRequired();
    void unsafeTimeoutsAreRejected();
    void applyRefusesWithoutArmedRollback();
    void namespaceIdentityIsReadable();
    void isolationMustBeProven();
    void declaredNamespaceMismatchIsRefused();

    void liveProbeReportsOwnedTables();
    void liveApplyVerifiesAndRollsBack();
    void liveOldWatchdogLeavesNewRollbackArmed();
    void liveForeignTablesSurvive();
    void liveVerifyDetectsMissingRules();
    void liveSyntaxCheckRejectsBrokenInput();
    void liveRollbackRefusesWithoutScript();
    void livePersistWritesPrivateFile();

    void cleanup();
};

void TestNftablesBackend::ownedTablesAreScoped()
{
    const QStringList tables = deployment::NftablesBackend::ownedTables();
    QCOMPARE(tables.size(), 3);
    QVERIFY(tables.contains(QStringLiteral("inet ww_wulfwall")));
    QVERIFY(tables.contains(QStringLiteral("ip ww_nat")));
    QVERIFY(tables.contains(QStringLiteral("ip6 ww_nat6")));

    const QString script = deployment::NftablesBackend::deleteOwnedTablesScript();
    const QStringList lines = script.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    QCOMPARE(lines.size(), 3);
    for (const QString &line : lines)
        QVERIFY2(line.startsWith(QStringLiteral("delete table ")), qPrintable(line));
    // The one construct that would destroy an unrelated firewall.
    QVERIFY(!script.contains(QStringLiteral("flush")));
    QVERIFY(!script.contains(QStringLiteral("ruleset")));
}

namespace {

/// The file Wulfwall wrote, as an operator reads it.
QString artefactText()
{
    return QStringLiteral(
        "table inet ww_wulfwall {\n"
        "    chain input_v4 {\n"
        "        type filter hook input priority filter; policy accept;\n"
        "        # IPv4 rules from policy \"Edge WAN input\"\n"
        "        meta nfproto ipv6 return\n"
        "        ct state established,related counter accept comment \"WULFWALL:wulfwall:established\"\n"
        "        iifname \"lo\" counter accept comment \"WULFWALL:wulfwall:loopback\"\n"
        "        ip saddr { 203.0.113.9 } tcp dport { 22 } counter accept\n"
        "        iifname { \"eth0\" } tcp dport { 22, 80 } counter accept comment \"WULFWALL:wulfwall:3\"\n"
        "        counter limit rate 5/second burst 10 packets log prefix \"WULFWALL:wulfwall:default \" accept comment \"WULFWALL:wulfwall:default\"\n"
        "    }\n"
        "}\n");
}

/// The same ruleset as `nft list ruleset` hands it back: counters, its own indentation,
/// and one-element sets without braces.
QString kernelRendering()
{
    return QStringLiteral(
        "table inet ww_wulfwall {\n"
        "\tchain input_v4 {\n"
        "\t\ttype filter hook input priority filter; policy accept;\n"
        "\t\tmeta nfproto ipv6 return\n"
        "\t\tct state established,related counter packets 321 bytes 55845 accept comment \"WULFWALL:wulfwall:established\"\n"
        "\t\tiifname \"lo\" counter packets 0 bytes 0 accept comment \"WULFWALL:wulfwall:loopback\"\n"
        "\t\tip saddr 203.0.113.9 tcp dport 22 counter packets 1 bytes 60 accept\n"
        "\t\tiifname \"eth0\" tcp dport { 22, 80 } counter packets 40 bytes 1900 accept comment \"WULFWALL:wulfwall:3\"\n"
        "\t\tcounter packets 4 bytes 220 limit rate 5/second burst 10 packets log prefix \"WULFWALL:wulfwall:default \" accept comment \"WULFWALL:wulfwall:default\"\n"
        "\t}\n"
        "}\n");
}

} // namespace

void TestNftablesBackend::kernelsRenderingIsNotDrift()
{
    // Deploying the same policy twice showed a total rewrite in the diff, because the
    // running ruleset was compared as text with the file that produced it. An operator
    // reviewing that diff would conclude everything had changed.
    const QString recorded = deployment::NftablesBackend::normaliseRulesetText(artefactText());
    const QString running = deployment::NftablesBackend::normaliseRulesetText(kernelRendering());
    QCOMPARE(running, recorded);
}

void TestNftablesBackend::realChangesSurviveNormalisation()
{
    // The other half: normalising must not erase a change worth seeing.
    QString changed = kernelRendering();
    changed.replace(QStringLiteral("tcp dport { 22, 80 }"), QStringLiteral("tcp dport { 22, 80, 8080 }"));
    QVERIFY(deployment::NftablesBackend::normaliseRulesetText(changed)
            != deployment::NftablesBackend::normaliseRulesetText(artefactText()));
}

void TestNftablesBackend::workDirectoryIsRequired()
{
    deployment::NftablesBackend::Options options;
    options.requireIsolatedNetns = false; // so only the missing directory can fail
    deployment::NftablesBackend backend(options);

    const auto probe = backend.probe();
    QVERIFY(probe.has_value());
    QVERIFY(!probe->available);
    QVERIFY(probe->notes.join(QLatin1Char(' ')).contains(QStringLiteral("work directory")));
    QVERIFY(!backend.isSimulated());
    QCOMPARE(backend.key(), QStringLiteral("nftables"));

    const auto armed = backend.armRollback(*probe, 60);
    QVERIFY(!armed);
    QCOMPARE(armed.error().code(), core::ErrorCode::InvalidArgument);

    const auto applied = backend.apply(liveRuleset());
    QVERIFY(!applied);
    QCOMPARE(applied.error().code(), core::ErrorCode::InvalidArgument);

    const auto verified = backend.verify(liveRuleset());
    QVERIFY(!verified);
    QCOMPARE(verified.error().code(), core::ErrorCode::InvalidArgument);

    // Nothing was executed: a missing work directory fails before any process starts.
    QVERIFY(backend.journal().isEmpty());
}

void TestNftablesBackend::unsafeTimeoutsAreRejected()
{
    QTemporaryDir workDir;
    QVERIFY(workDir.isValid());
    deployment::NftablesBackend::Options options;
    options.workDir = workDir.path();
    options.requireIsolatedNetns = false;
    deployment::NftablesBackend backend(options);

    deployment::BackendState previous;
    for (const int timeout : {0, 5, 9, 3601, 86400}) {
        const auto armed = backend.armRollback(previous, timeout);
        QVERIFY2(!armed, qPrintable(QStringLiteral("timeout %1 was accepted").arg(timeout)));
        QCOMPARE(armed.error().code(), core::ErrorCode::InvalidArgument);
        QVERIFY(!backend.rollbackArmed());
    }
    QVERIFY(backend.journal().isEmpty());
}

void TestNftablesBackend::applyRefusesWithoutArmedRollback()
{
    QTemporaryDir workDir;
    QVERIFY(workDir.isValid());
    deployment::NftablesBackend::Options options;
    options.workDir = workDir.path();
    options.requireIsolatedNetns = false;
    deployment::NftablesBackend backend(options);
    QVERIFY(!backend.rollbackArmed());

    const auto applied = backend.apply(liveRuleset());
    QVERIFY(!applied);
    QCOMPARE(applied.error().code(), core::ErrorCode::Locked);
    // The refusal happens before nft is even looked at.
    QVERIFY(backend.journal().isEmpty());
}

void TestNftablesBackend::namespaceIdentityIsReadable()
{
    const QString identity = deployment::NftablesBackend::currentNamespaceId();
    QVERIFY2(identity.startsWith(QStringLiteral("net:[")), qPrintable(identity));
    QVERIFY(identity.endsWith(QLatin1Char(']')));
}

void TestNftablesBackend::isolationMustBeProven()
{
    if (deployment::NftablesBackend::networkNamespaceState()
        == deployment::NftablesBackend::NamespaceState::Isolated)
        QSKIP("running inside a namespace whose initial-namespace reference is readable");

    QTemporaryDir workDir;
    QVERIFY(workDir.isValid());
    deployment::NftablesBackend::Options options;
    options.workDir = workDir.path();
    options.requireIsolatedNetns = true;
    options.persistPath = workDir.path() + QStringLiteral("/persisted.nft");
    deployment::NftablesBackend backend(options);

    const auto probe = backend.probe();
    QVERIFY(probe.has_value());
    QVERIFY(!probe->available);
    // Either the host was identified, or isolation could not be proven; both refuse.
    QVERIFY(probe->notes.join(QLatin1Char(' ')).contains(QStringLiteral("network namespace")));

    const auto armed = backend.armRollback(*probe, 60);
    QVERIFY(!armed);
    QCOMPARE(armed.error().code(), core::ErrorCode::PermissionDenied);
    QVERIFY(!backend.rollbackArmed());

    const auto checked = backend.syntaxCheck(liveRuleset());
    QVERIFY(!checked);
    QCOMPARE(checked.error().code(), core::ErrorCode::PermissionDenied);

    const auto applied = backend.apply(liveRuleset());
    QVERIFY(!applied);
    QCOMPARE(applied.error().code(), core::ErrorCode::PermissionDenied);

    const auto rolled = backend.rollback();
    QVERIFY(!rolled);
    QCOMPARE(rolled.error().code(), core::ErrorCode::PermissionDenied);

    const auto persisted = backend.persist(liveRuleset());
    QVERIFY(!persisted);
    QCOMPARE(persisted.error().code(), core::ErrorCode::PermissionDenied);
    QVERIFY(!QFileInfo::exists(options.persistPath));

    // Every one of those refusals must have happened without running nft.
    QVERIFY(backend.journal().isEmpty());
}

void TestNftablesBackend::declaredNamespaceMismatchIsRefused()
{
    QTemporaryDir workDir;
    QVERIFY(workDir.isValid());
    deployment::NftablesBackend::Options options;
    options.workDir = workDir.path();
    options.requireIsolatedNetns = true;
    // A declaration that does not describe this process is not an authorisation.
    options.declaredNamespaceId = QStringLiteral("net:[1]");
    deployment::NftablesBackend backend(options);

    const auto probe = backend.probe();
    QVERIFY(probe.has_value());
    QVERIFY(!probe->available);

    const auto applied = backend.apply(liveRuleset());
    QVERIFY(!applied);
    QCOMPARE(applied.error().code(), core::ErrorCode::PermissionDenied);
    QVERIFY(backend.journal().isEmpty());
}

void TestNftablesBackend::liveProbeReportsOwnedTables()
{
    const QString blocker = liveBlocker();
    if (!blocker.isEmpty())
        QSKIP(qPrintable(blocker));

    QTemporaryDir workDir;
    QVERIFY(workDir.isValid());
    deployment::NftablesBackend backend(liveOptions(workDir.path()));

    auto probe = backend.probe();
    QVERIFY(probe.has_value());
    QVERIFY(probe->available);
    QVERIFY(!probe->wulfwallPresent);
    QVERIFY(probe->runningConfig.trimmed().isEmpty());
    QVERIFY(probe->kind == domain::FirewallBackendKind::Nftables);

    QVERIFY(nft({QStringLiteral("add"), QStringLiteral("table"),
                 QStringLiteral("inet"), QStringLiteral("ww_wulfwall")})
                .ok());
    probe = backend.probe();
    QVERIFY(probe.has_value());
    QVERIFY(probe->wulfwallPresent);
    QVERIFY(probe->runningConfig.contains(QStringLiteral("ww_wulfwall")));
    QVERIFY(probe->notes.join(QLatin1Char(' ')).contains(QStringLiteral("owned table")));
}

void TestNftablesBackend::liveApplyVerifiesAndRollsBack()
{
    const QString blocker = liveBlocker();
    if (!blocker.isEmpty())
        QSKIP(qPrintable(blocker));

    QTemporaryDir workDir;
    QVERIFY(workDir.isValid());
    deployment::NftablesBackend backend(liveOptions(workDir.path()));
    const auto ruleset = liveRuleset();

    auto probe = backend.probe();
    QVERIFY(probe.has_value());
    QVERIFY(probe->available);

    WW_OK(backend.armRollback(*probe, 10));
    QVERIFY(backend.rollbackArmed());

    WW_OK(backend.syntaxCheck(ruleset));
    WW_OK(backend.apply(ruleset));
    QVERIFY(tableExists(QStringLiteral("inet ww_wulfwall")));
    WW_OK(backend.verify(ruleset));

    // The live configuration is exactly what the operator reviewed.
    const QString listing = nft({QStringLiteral("list"), QStringLiteral("ruleset")}).output;
    QVERIFY(listing.contains(QStringLiteral("ww-live-marker")));

    WW_OK(backend.rollback());
    QVERIFY(!backend.rollbackArmed());
    QVERIFY(!tableExists(QStringLiteral("inet ww_wulfwall")));

    // A second apply after a rollback works: the backend does not depend on leftover state.
    WW_OK(backend.armRollback(*probe, 10));
    WW_OK(backend.apply(ruleset));
    QVERIFY(tableExists(QStringLiteral("inet ww_wulfwall")));
    WW_OK(backend.disarmRollback());
    QVERIFY(!backend.rollbackArmed());
}

void TestNftablesBackend::liveOldWatchdogLeavesNewRollbackArmed()
{
    const QString blocker = liveBlocker();
    if (!blocker.isEmpty())
        QSKIP(qPrintable(blocker));

    QTemporaryDir workDir;
    QVERIFY(workDir.isValid());
    deployment::NftablesBackend backend(liveOptions(workDir.path()));
    const auto probe = backend.probe();
    QVERIFY(probe.has_value());
    QVERIFY(probe->available);

    WW_OK(backend.armRollback(*probe, 10));
    WW_OK(backend.disarmRollback());
    WW_OK(backend.armRollback(*probe, 17));
    WW_OK(backend.apply(liveRuleset()));
    QTest::qWait(11000);
    QVERIFY(backend.rollbackArmed());
    QVERIFY(tableExists(QStringLiteral("inet ww_wulfwall")));

    QTRY_VERIFY_WITH_TIMEOUT(!tableExists(QStringLiteral("inet ww_wulfwall")), 10000);
    QVERIFY(!backend.rollbackArmed());
}

void TestNftablesBackend::liveForeignTablesSurvive()
{
    const QString blocker = liveBlocker();
    if (!blocker.isEmpty())
        QSKIP(qPrintable(blocker));

    QTemporaryDir workDir;
    QVERIFY(workDir.isValid());
    deployment::NftablesBackend backend(liveOptions(workDir.path()));

    // A table Wulfwall does not own: someone else's firewall.
    QVERIFY(nft({QStringLiteral("add"), QStringLiteral("table"), QStringLiteral("inet"),
                 QStringLiteral("ww_foreign")})
                .ok());
    QVERIFY(nft({QStringLiteral("add"), QStringLiteral("chain"), QStringLiteral("inet"),
                 QStringLiteral("ww_foreign"), QStringLiteral("c1")})
                .ok());
    QVERIFY(nft({QStringLiteral("add"), QStringLiteral("rule"), QStringLiteral("inet"),
                 QStringLiteral("ww_foreign"), QStringLiteral("c1"), QStringLiteral("counter"),
                 QStringLiteral("accept")})
                .ok());
    const QString before =
        nft({QStringLiteral("list"), QStringLiteral("table"), QStringLiteral("inet"),
             QStringLiteral("ww_foreign")})
            .output;
    QVERIFY(!before.trimmed().isEmpty());

    auto probe = backend.probe();
    QVERIFY(probe.has_value());
    WW_OK(backend.armRollback(*probe, 10));
    WW_OK(backend.apply(liveRuleset()));
    QVERIFY(tableExists(QStringLiteral("inet ww_wulfwall")));
    QCOMPARE(nft({QStringLiteral("list"), QStringLiteral("table"), QStringLiteral("inet"),
                  QStringLiteral("ww_foreign")})
                 .output,
             before);

    WW_OK(backend.rollback());
    QVERIFY(!tableExists(QStringLiteral("inet ww_wulfwall")));
    QCOMPARE(nft({QStringLiteral("list"), QStringLiteral("table"), QStringLiteral("inet"),
                  QStringLiteral("ww_foreign")})
                 .output,
             before);
    QVERIFY(tableExists(kTestTable));
}

void TestNftablesBackend::liveVerifyDetectsMissingRules()
{
    const QString blocker = liveBlocker();
    if (!blocker.isEmpty())
        QSKIP(qPrintable(blocker));

    QTemporaryDir workDir;
    QVERIFY(workDir.isValid());
    deployment::NftablesBackend backend(liveOptions(workDir.path()));
    auto ruleset = liveRuleset();
    const QString marker = QStringLiteral("WULFWALL:wulfwall:42");
    ruleset.content.replace(QStringLiteral("ww-live-marker"), marker);

    auto probe = backend.probe();
    QVERIFY(probe.has_value());
    WW_OK(backend.armRollback(*probe, 10));
    WW_OK(backend.apply(ruleset));
    WW_OK(backend.verify(ruleset));

    // A policy rule can share its comment across multiple kernel rules.
    compiler::CompiledRuleset drifted = ruleset;
    const QString rule = QStringLiteral("\t\tcounter comment \"%1\"\n").arg(marker);
    drifted.content.replace(rule, rule + rule);
    const auto verified = backend.verify(drifted);
    QVERIFY(!verified);
    QCOMPARE(verified.error().code(), core::ErrorCode::BackendFailure);

    // A similarly numbered rule cannot satisfy a different expected marker.
    drifted.content = ruleset.content;
    drifted.content.replace(marker, QStringLiteral("WULFWALL:wulfwall:4"));
    const auto differentMarker = backend.verify(drifted);
    QVERIFY(!differentMarker);
    QCOMPARE(differentMarker.error().code(), core::ErrorCode::BackendFailure);

    WW_OK(backend.rollback());
    // With the rules gone, verification of the applied artefact must fail too.
    const auto verifiedAfterRollback = backend.verify(ruleset);
    QVERIFY(!verifiedAfterRollback);
    QCOMPARE(verifiedAfterRollback.error().code(), core::ErrorCode::BackendFailure);
}

void TestNftablesBackend::liveSyntaxCheckRejectsBrokenInput()
{
    const QString blocker = liveBlocker();
    if (!blocker.isEmpty())
        QSKIP(qPrintable(blocker));

    QTemporaryDir workDir;
    QVERIFY(workDir.isValid());
    deployment::NftablesBackend backend(liveOptions(workDir.path()));

    compiler::CompiledRuleset broken;
    broken.backend = domain::FirewallBackendKind::Nftables;
    broken.content = QStringLiteral("table inet ww_wulfwall {\n\tchain input {\n");
    const auto checked = backend.syntaxCheck(broken);
    QVERIFY(!checked);
    QCOMPARE(checked.error().code(), core::ErrorCode::BackendFailure);
    // Validation is read-only: a rejected candidate never reaches the kernel.
    QVERIFY(!tableExists(QStringLiteral("inet ww_wulfwall")));
    QVERIFY(backend.journal().join(QLatin1Char(' ')).contains(QStringLiteral("-c")));
}

void TestNftablesBackend::liveRollbackRefusesWithoutScript()
{
    const QString blocker = liveBlocker();
    if (!blocker.isEmpty())
        QSKIP(qPrintable(blocker));

    QTemporaryDir workDir;
    QVERIFY(workDir.isValid());
    deployment::NftablesBackend backend(liveOptions(workDir.path()));

    auto probe = backend.probe();
    QVERIFY(probe.has_value());
    WW_OK(backend.armRollback(*probe, 10));
    QVERIFY(backend.rollbackArmed());
    WW_OK(backend.disarmRollback());

    const auto rolled = backend.rollback();
    QVERIFY(!rolled);
    QCOMPARE(rolled.error().code(), core::ErrorCode::RollbackFailure);
}

void TestNftablesBackend::livePersistWritesPrivateFile()
{
    const QString blocker = liveBlocker();
    if (!blocker.isEmpty())
        QSKIP(qPrintable(blocker));

    QTemporaryDir workDir;
    QVERIFY(workDir.isValid());
    deployment::NftablesBackend::Options options = liveOptions(workDir.path());
    options.persistPath = workDir.path() + QStringLiteral("/persisted.nft");
    deployment::NftablesBackend backend(options);
    const auto ruleset = liveRuleset();

    WW_OK(backend.persist(ruleset));
    const QFileInfo persisted(options.persistPath);
    QVERIFY(persisted.isFile());
    QFile file(options.persistPath);
    QVERIFY(file.open(QIODevice::ReadOnly));
    QCOMPARE(QString::fromUtf8(file.readAll()), ruleset.content);
    file.close();
    // Nothing secret, but a deployment artefact is still not world readable.
    const QFileDevice::Permissions others = QFileDevice::ReadOther | QFileDevice::WriteOther
                                            | QFileDevice::ExeOther;
    QVERIFY((persisted.permissions() & others) == QFileDevice::Permissions());

    deployment::NftablesBackend::Options unconfigured = liveOptions(workDir.path());
    deployment::NftablesBackend withoutPersistence(unconfigured);
    const auto persistedNothing = withoutPersistence.persist(ruleset);
    QVERIFY(!persistedNothing);
    QCOMPARE(persistedNothing.error().code(), core::ErrorCode::Unsupported);

    // The same deployment, with the caller stating that the target has no loader for this
    // file: nothing is written and nothing fails, because writing a file no loader reads
    // would be persistence in appearance only.
    deployment::NftablesBackend::Options volatileOptions = liveOptions(workDir.path());
    volatileOptions.persistPath.clear();
    volatileOptions.allowVolatile = true;
    deployment::NftablesBackend volatileTarget(volatileOptions);
    const QStringList before = QDir(workDir.path()).entryList(QDir::Files);
    WW_OK(volatileTarget.persist(ruleset));
    QCOMPARE(QDir(workDir.path()).entryList(QDir::Files), before);
}

void TestNftablesBackend::cleanup()
{
    // Only ever inside the throw-away namespace; on the host this is a no-op.
    if (!liveBlocker().isEmpty())
        return;
    for (const QString &table : deployment::NftablesBackend::ownedTables())
        dropTable(table);
    dropTable(kTestTable);
}

QTEST_GUILESS_MAIN(TestNftablesBackend)
#include "tst_nftables_backend.moc"
