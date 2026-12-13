// Wulfwall — command line frontend.
// SPDX-License-Identifier: MIT
#include "CliRunner.h"

#include "application/SeedData.h"
#include "application/ConfigurationImport.h"
#include "transport/PrivilegedHelper.h"
#include "application/Workspace.h"
#include "compiler/ConfigDiff.h"
#include "core/Logging.h"
#include "core/Paths.h"
#include "database/AuditRepository.h"
#include "database/DeploymentRepository.h"
#include "database/DiscoveryRepository.h"
#include "discovery/SystemDiscovery.h"
#include "deployment/DeploymentEngine.h"
#include "deployment/MockNftablesBackend.h"
#include "application/NodeBootstrap.h"
#include "transport/ProcessRunner.h"
#include "compiler/IptablesCompiler.h"
#include "deployment/IptablesBackend.h"
#include "deployment/NftablesBackend.h"

#include <cstdio>
#include <termios.h>
#include <unistd.h>

#include <QCommandLineParser>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QProcess>
#include <QStandardPaths>
#include <QTextStream>

#include <algorithm>
#include <memory>

namespace ww::cli {
namespace {

QTextStream &out()
{
    static QTextStream stream(stdout);
    return stream;
}

QTextStream &err()
{
    static QTextStream stream(stderr);
    return stream;
}

QString describeNodeRow(const domain::Node &node)
{
    return QStringLiteral("%1  %2  %3  %4")
        .arg(node.displayName.leftJustified(22),
             domain::nodeEnvironmentTable.labelOf(static_cast<int>(node.environment))
                 .leftJustified(12),
             domain::connectionStateTable.labelOf(static_cast<int>(node.connection)).leftJustified(12),
             node.connectionSummary());
}

} // namespace

CliRunner::CliRunner() = default;

CliRunner::~CliRunner() = default;

void CliRunner::printLine(const QString &line) const
{
    if (m_settings.quiet)
        return;
    out() << line << '\n';
    out().flush();
}

void CliRunner::printJson(const QJsonObject &object) const
{
    const QByteArray json = QJsonDocument(object).toJson(QJsonDocument::Indented);
    out() << QString::fromUtf8(json);
    out().flush();
}

void CliRunner::printError(const core::Error &error) const
{
    if (m_settings.json) {
        QJsonObject wrapper{{QStringLiteral("ok"), false},
                            {QStringLiteral("error"), error.toJson()}};
        printJson(wrapper);
        return;
    }
    err() << "error: " << error.toString() << '\n';
    for (const QString &detail : error.details())
        err() << "  - " << detail << '\n';
    err().flush();
}

int CliRunner::failure(const core::Error &error) const
{
    printError(error);
    switch (error.code()) {
    case core::ErrorCode::NotFound: return static_cast<int>(ExitCode::NotFound);
    case core::ErrorCode::ValidationFailure:
    case core::ErrorCode::InvalidArgument: return static_cast<int>(ExitCode::ValidationFailed);
    case core::ErrorCode::Conflict:
    case core::ErrorCode::Locked:
    case core::ErrorCode::AlreadyExists: return static_cast<int>(ExitCode::Conflict);
    case core::ErrorCode::PermissionDenied:
    case core::ErrorCode::HostKeyFailure: return static_cast<int>(ExitCode::Refused);
    default: return static_cast<int>(ExitCode::Failure);
    }
}

core::Status CliRunner::openWorkspace()
{
    application::Workspace::Options options;
    options.databasePath = m_settings.databasePath;
    options.actor = m_settings.actor;
    options.seedDemoData = !m_settings.noSeed;
    auto workspace = application::Workspace::open(options);
    if (!workspace)
        return std::unexpected(workspace.error());
    m_workspace = std::move(*workspace);
    if (m_settings.verbose) {
        QObject::connect(m_workspace.get(), &application::Workspace::auditRecorded,
                         m_workspace.get(), [](const domain::AuditEvent &event) {
                             err() << "audit: " << event.category << '/' << event.action << ' '
                                   << event.target << '\n';
                             err().flush();
                         });
    }
    return core::okStatus();
}

void CliRunner::closeWorkspace()
{
    m_workspace.reset();
}

int CliRunner::run()
{
    QCommandLineParser parser;
    parser.setApplicationDescription(
        QStringLiteral("Wulfwall — Unified Network Security Management\n"
                       "Manage Linux firewall objects, policies, discovery and deployments."));
    parser.addHelpOption();
    parser.addVersionOption();

    const QCommandLineOption dbOption(
        QStringLiteral("db"),
        QStringLiteral("Configuration database to use (default: %1).")
            .arg(core::Paths::defaultDatabasePath()),
        QStringLiteral("path"));
    const QCommandLineOption jsonOption(QStringLiteral("json"),
                                        QStringLiteral("Emit machine readable JSON."));
    const QCommandLineOption verboseOption(QStringLiteral("verbose"),
                                           QStringLiteral("Verbose diagnostics on stderr."));
    const QCommandLineOption quietOption(QStringLiteral("quiet"),
                                         QStringLiteral("Suppress informational output."));
    const QCommandLineOption dryRunOption(QStringLiteral("dry-run"),
                                          QStringLiteral("Plan only; change nothing."));
    const QCommandLineOption yesOption(QStringLiteral("yes"),
                                       QStringLiteral("Confirm dangerous operations non-interactively."));
    const QCommandLineOption noSeedOption(
        QStringLiteral("no-seed"), QStringLiteral("Do not create the demonstration environment."));
    const QCommandLineOption nodeOption(QStringLiteral("node"),
                                        QStringLiteral("Target node name or UUID."),
                                        QStringLiteral("name"));
    const QCommandLineOption actorOption(QStringLiteral("actor"),
                                         QStringLiteral("Identity recorded in the audit trail."),
                                         QStringLiteral("name"));

    const QCommandLineOption policyOption(QStringLiteral("policy"),
                                          QStringLiteral("Policy name or UUID."),
                                          QStringLiteral("name"));
    const QCommandLineOption revisionOption(
        QStringLiteral("revision"),
        QStringLiteral("Revision number or UUID to deploy or restore."), QStringLiteral("rev"));
    const QCommandLineOption rollbackOption(
        QStringLiteral("rollback"), QStringLiteral("Rollback timeout in seconds."),
        QStringLiteral("seconds"));
    const QCommandLineOption noteOption(QStringLiteral("note"),
                                        QStringLiteral("Note stored with a revision."),
                                        QStringLiteral("text"));
    const QCommandLineOption nameOption(QStringLiteral("name"), QStringLiteral("Node name."),
                                        QStringLiteral("name"));
    const QCommandLineOption addressOption(QStringLiteral("address"),
                                           QStringLiteral("Node address."),
                                           QStringLiteral("ip"));
    const QCommandLineOption userOption(QStringLiteral("user"), QStringLiteral("SSH user."),
                                        QStringLiteral("name"));
    const QCommandLineOption environmentOption(QStringLiteral("environment"),
                                                QStringLiteral("Node environment."),
                                                QStringLiteral("env"));
    const QCommandLineOption formatOption(QStringLiteral("format"),
                                           QStringLiteral("Output format."),
                                           QStringLiteral("format"));
    const QCommandLineOption followOption(QStringLiteral("follow"),
                                          QStringLiteral("Follow new log entries."));
    const QCommandLineOption managementPortOption(
        QStringLiteral("management-port"),
        QStringLiteral("Port the target's management service listens on, when it differs from "
                       "the SSH port used to reach it (port forwarding)."),
        QStringLiteral("port"));
    const QCommandLineOption managementSourceOption(
        QStringLiteral("management-source"),
        QStringLiteral("Address the target sees Wulfwall from, when that differs from the local "
                       "route (NAT, port forwarding)."),
        QStringLiteral("ip"));
    const QCommandLineOption defaultActionOption(
        QStringLiteral("default-action"),
        QStringLiteral("Verdict for traffic no rule matched: deny (default) or allow. Use allow "
                       "when the host already has its own WAN policy and Wulfwall should only "
                       "add rules, so the implicit verdict cannot reach loopback, bridges or "
                       "VMs the existing policy never filtered."),
        QStringLiteral("verdict"));
    const QCommandLineOption emitOption(
        QStringLiteral("emit"),
        QStringLiteral("Emitter for 'policy compile'/'policy diff': nftables (default) or "
                       "iptables-nft."),
        QStringLiteral("name"));
    const QCommandLineOption methodOption(
        QStringLiteral("method"),
        QStringLiteral("Bootstrap method: password (use sudo credentials once) or script "
                       "(run a generated script and paste the fingerprint back)."),
        QStringLiteral("name"));
    const QCommandLineOption adminUserOption(
        QStringLiteral("admin-user"),
        QStringLiteral("Existing sudo account used once to create the agent account."),
        QStringLiteral("name"));
    const QCommandLineOption fingerprintOption(
        QStringLiteral("fingerprint"),
        QStringLiteral("Confirmed SSH host key fingerprint (SHA256:...)."),
        QStringLiteral("sha256"));
    const QCommandLineOption portOption(QStringLiteral("port"),
                                        QStringLiteral("SSH port for a new node."),
                                        QStringLiteral("port"));
    const QCommandLineOption backendOption(
        QStringLiteral("backend"),
        QStringLiteral("Deployment backend: mock (default, simulated) or nftables (live kernel)."),
        QStringLiteral("name"));
    const QCommandLineOption persistOption(
        QStringLiteral("persist"),
        QStringLiteral("File the live backend writes so the configuration survives a reboot."),
        QStringLiteral("path"));
    const QCommandLineOption volatileOption(
        QStringLiteral("volatile"),
        QStringLiteral("Deploy without writing a persistent copy. The rules live until the "
                       "next reboot or reload; use it only when the target has no loader for "
                       "Wulfwall's file yet, because a file nothing reads is not persistence."));
    const QCommandLineOption allowHostOption(
        QStringLiteral("allow-host-namespace"),
        QStringLiteral("Allow the live backend to change this machine's own firewall. Without "
                       "it the backend only acts inside an isolated network namespace."));

    // Every flag any sub-command accepts is registered here, so QCommandLineParser
    // never silently drops an unknown option.
    parser.addOptions({dbOption, jsonOption, verboseOption, quietOption, dryRunOption, yesOption,
                       noSeedOption, nodeOption, actorOption, policyOption, revisionOption,
                       rollbackOption, noteOption, nameOption, addressOption, userOption,
                       environmentOption, formatOption, followOption, backendOption,
                       persistOption, volatileOption, allowHostOption, methodOption, adminUserOption,
                       fingerprintOption, portOption, emitOption, managementSourceOption,
                       managementPortOption, defaultActionOption});
    parser.addPositionalArgument(QStringLiteral("command"),
                                 QStringLiteral("Command to run (see --help)."));

    // Unknown options after the command belong to the command itself, so only the
    // leading global options are parsed here.
    parser.parse(QCoreApplication::arguments());

    m_settings.databasePath = parser.value(dbOption);
    if (m_settings.databasePath.isEmpty())
        m_settings.databasePath = core::Paths::defaultDatabasePath();
    m_settings.json = parser.isSet(jsonOption);
    m_settings.verbose = parser.isSet(verboseOption);
    m_settings.quiet = parser.isSet(quietOption);
    m_settings.dryRun = parser.isSet(dryRunOption);
    m_settings.yes = parser.isSet(yesOption);
    m_settings.noSeed = parser.isSet(noSeedOption);
    m_settings.actor = parser.value(actorOption);

    // Command options are registered globally so nothing is dropped; handlers read
    // them through optionValue().
    const QList<QCommandLineOption> commandOptions{nodeOption, policyOption, revisionOption,
                                                  rollbackOption, noteOption, nameOption,
                                                  addressOption, userOption, environmentOption,
                                                  formatOption, backendOption, persistOption,
                                                  volatileOption, allowHostOption, methodOption,
                                                  adminUserOption,
                                                  fingerprintOption, portOption, emitOption,
                                                  managementSourceOption, managementPortOption,
                                                  defaultActionOption};
    for (const QCommandLineOption &option : commandOptions) {
        if (parser.isSet(option)) {
            // Flags carry no value: "true" is recorded so optionValue() can see them.
            m_optionValues.insert(option.names().first(),
                                  option.valueName().isEmpty() ? QStringLiteral("true")
                                                               : parser.value(option));
        }
    }

    QStringList positional = parser.positionalArguments();
    // --help and --version have to work on a packaged binary: QCommandLineParser only
    // handles them in process(), and this application parses in two passes so command
    // options are not mistaken for global ones.
    if (parser.isSet(QStringLiteral("version"))) {
        out() << QStringLiteral("wulfwall %1\n").arg(QStringLiteral(WULFWALL_VERSION));
        out().flush();
        return static_cast<int>(ExitCode::Success);
    }
    if (parser.isSet(QStringLiteral("help"))) {
        out() << parser.helpText();
        out().flush();
        return static_cast<int>(ExitCode::Success);
    }

    if (positional.isEmpty()) {
        out() << parser.helpText();
        out().flush();
        return static_cast<int>(ExitCode::Usage);
    }

    const QString command = positional.takeFirst();
    const auto openStatus = openWorkspace();
    if (!openStatus) {
        return failure(openStatus.error());
    }
    const int result = [&]() -> int {
        if (command == QStringLiteral("status"))
            return handleStatus();
        if (command == QStringLiteral("nodes"))
            return handleNodes(positional);
        if (command == QStringLiteral("objects"))
            return handleObjects(positional);
        if (command == QStringLiteral("groups"))
            return handleGroups(positional);
        if (command == QStringLiteral("policy"))
            return handlePolicy(positional);
        if (command == QStringLiteral("discover"))
            return handleDiscover(positional);
        if (command == QStringLiteral("revisions"))
            return handleRevisions(positional);
        if (command == QStringLiteral("deploy"))
            return handleDeploy(positional);
        if (command == QStringLiteral("logs"))
            return handleLogs(positional);
        if (command == QStringLiteral("export"))
            return handleExport(positional);
        if (command == QStringLiteral("import"))
            return handleImport(positional);
        if (command == QStringLiteral("database"))
            return handleDatabase(positional);
        if (command == QStringLiteral("gui"))
            return handleGui();
        if (command == QStringLiteral("tui")) {
            printError(core::Error(core::ErrorCode::Unsupported,
                                   QStringLiteral("the terminal frontend is not built in this "
                                                  "configuration; rebuild with "
                                                  "-DWULFWALL_BUILD_TUI=ON and FTXUI installed"),
                                   QStringLiteral("tui")));
            return static_cast<int>(ExitCode::Refused);
        }
        printError(core::Error(core::ErrorCode::InvalidArgument,
                              QStringLiteral("unknown command \"%1\"").arg(command),
                              QStringLiteral("cli")));
        return static_cast<int>(ExitCode::Usage);
    }();
    closeWorkspace();
    return result;
}


namespace {

/// Normalise "--flag" / "flag" to a lookup key.
QString optionKey(const QString &name)
{
    return name.startsWith(QStringLiteral("--")) ? name.mid(2) : name;
}

} // namespace

QString CliRunner::optionValue(const QString &name) const
{
    return m_optionValues.value(optionKey(name));
}

int CliRunner::handleStatus()
{
    application::Workspace &workspace = *m_workspace;
    const int auditCount = workspace.audit().count().value_or(-1);
    if (m_settings.json) {
        QJsonArray nodeArray;
        for (const domain::Node &node : workspace.nodeList()) {
            nodeArray.append(QJsonObject{
                {QStringLiteral("name"), node.displayName},
                {QStringLiteral("environment"),
                 domain::nodeEnvironmentTable.keyOf(static_cast<int>(node.environment))},
                {QStringLiteral("connection"),
                 domain::connectionStateTable.keyOf(static_cast<int>(node.connection))},
                {QStringLiteral("isLocal"), node.isLocal},
            });
        }
        printJson(QJsonObject{
            {QStringLiteral("ok"), true},
            {QStringLiteral("database"), workspace.databasePath()},
            {QStringLiteral("objects"), static_cast<int>(workspace.objectList().size())},
            {QStringLiteral("nodes"), nodeArray},
            {QStringLiteral("policies"), static_cast<int>(workspace.policySummaries().size())},
            {QStringLiteral("auditEvents"), auditCount},
            {QStringLiteral("selectedPolicy"), workspace.policy().name},
            {QStringLiteral("validation"), workspace.validation().summaryLine()},
        });
        return static_cast<int>(ExitCode::Success);
    }
    printLine(QStringLiteral("Wulfwall %1").arg(QStringLiteral(WULFWALL_VERSION)));
    printLine(QStringLiteral("Database ........ %1").arg(workspace.databasePath()));
    printLine(QStringLiteral("Objects ......... %1").arg(workspace.objectList().size()));
    printLine(QStringLiteral("Nodes ........... %1").arg(workspace.nodeList().size()));
    printLine(QStringLiteral("Policies ........ %1").arg(workspace.policySummaries().size()));
    printLine(QStringLiteral("Audit events .... %1").arg(auditCount));
    printLine(QStringLiteral("Active policy ... %1").arg(workspace.policy().name));
    printLine(QStringLiteral("Validation ...... %1").arg(workspace.validation().summaryLine()));
    return static_cast<int>(ExitCode::Success);
}

int CliRunner::handleNodes(const QStringList &args)
{
    const QString action = args.isEmpty() ? QStringLiteral("list") : args.first();
    application::Workspace &workspace = *m_workspace;

    if (action == QStringLiteral("list")) {
        if (m_settings.json) {
            QJsonArray array;
            for (const domain::Node &node : workspace.nodeList())
                array.append(node.toJson());
            printJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("nodes"), array}});
            return static_cast<int>(ExitCode::Success);
        }
        printLine(QStringLiteral("%1  %2  %3  %4")
                      .arg(QStringLiteral("NAME").leftJustified(22),
                           QStringLiteral("ENVIRONMENT").leftJustified(12),
                           QStringLiteral("CONNECTION").leftJustified(12), QStringLiteral("TARGET")));
        for (const domain::Node &node : workspace.nodeList())
            printLine(describeNodeRow(node));
        return static_cast<int>(ExitCode::Success);
    }

    if (action == QStringLiteral("bootstrap"))
        return handleBootstrap(args.mid(1));

    if (action == QStringLiteral("inspect")) {
        const QString name = optionValue(QStringLiteral("node"));
        if (name.isEmpty()) {
            printError(core::Error(core::ErrorCode::InvalidArgument,
                                   QStringLiteral("nodes inspect requires --node <name>")));
            return static_cast<int>(ExitCode::Usage);
        }
        for (const domain::Node &node : workspace.nodeList()) {
            if (node.displayName.compare(name, Qt::CaseInsensitive) != 0
                && core::uuidToString(node.id) != name) {
                continue;
            }
            if (m_settings.json) {
                printJson(node.toJson());
                return static_cast<int>(ExitCode::Success);
            }
            printLine(QStringLiteral("Node ............. %1").arg(node.displayName));
            printLine(QStringLiteral("Hostname ......... %1").arg(node.hostname));
            printLine(QStringLiteral("Target ........... %1").arg(node.connectionSummary()));
            printLine(QStringLiteral("Environment ...... %1")
                          .arg(domain::nodeEnvironmentTable.labelOf(
                              static_cast<int>(node.environment))));
            printLine(QStringLiteral("Backend .......... %1")
                          .arg(domain::firewallBackendTable.labelOf(static_cast<int>(node.backend))));
            printLine(QStringLiteral("Kernel ........... %1").arg(node.kernelVersion));
            printLine(QStringLiteral("Last discovery ... %1")
                          .arg(node.lastDiscoveryAt.isValid()
                                   ? node.lastDiscoveryAt.toString(Qt::ISODate)
                                   : QStringLiteral("never")));
            printLine(QStringLiteral("Last deployment .. %1")
                          .arg(node.lastDeploymentAt.isValid()
                                   ? node.lastDeploymentAt.toString(Qt::ISODate)
                                   : QStringLiteral("never")));
            printLine(QStringLiteral("Capabilities ..... nftables=%1 iptables-nft=%2 docker=%3 "
                                     "wireguard=%4")
                          .arg(node.capabilities.nftables ? QStringLiteral("yes")
                                                          : QStringLiteral("no"),
                               node.capabilities.iptablesNft ? QStringLiteral("yes")
                                                             : QStringLiteral("no"),
                               node.capabilities.docker ? QStringLiteral("yes")
                                                        : QStringLiteral("no"),
                               node.capabilities.wireguard ? QStringLiteral("yes")
                                                           : QStringLiteral("no")));
            return static_cast<int>(ExitCode::Success);
        }
        return failure(core::Error(core::ErrorCode::NotFound,
                                   QStringLiteral("no node named \"%1\"").arg(name)));
    }

    if (action == QStringLiteral("set")) {
        const QString name = optionValue(QStringLiteral("node"));
        if (name.isEmpty()) {
            printError(core::Error(core::ErrorCode::InvalidArgument,
                                   QStringLiteral("nodes set requires --node <name>")));
            return static_cast<int>(ExitCode::Usage);
        }
        core::Uuid nodeId;
        for (const domain::Node &node : workspace.nodeList()) {
            if (node.displayName.compare(name, Qt::CaseInsensitive) == 0
                || core::uuidToString(node.id) == name) {
                nodeId = node.id;
                break;
            }
        }
        if (nodeId.isNull()) {
            return failure(core::Error(core::ErrorCode::NotFound,
                                       QStringLiteral("no node named \"%1\"").arg(name)));
        }
        const QString newName = optionValue(QStringLiteral("name"));
        const QString environment = optionValue(QStringLiteral("environment"));
        const QString address = optionValue(QStringLiteral("address"));
        const QString portText = optionValue(QStringLiteral("port"));
        if (newName.isEmpty() && environment.isEmpty() && address.isEmpty() && portText.isEmpty()) {
            printError(core::Error(
                core::ErrorCode::InvalidArgument,
                QStringLiteral("nodes set needs at least one of --name, --environment, --address,"
                               " --port")));
            return static_cast<int>(ExitCode::Usage);
        }
        domain::Node updated = *workspace.findNode(nodeId);
        if (!newName.isEmpty()) {
            for (const domain::Node &other : workspace.nodeList()) {
                if (other.id != updated.id
                    && other.displayName.compare(newName, Qt::CaseInsensitive) == 0) {
                    return failure(core::Error(
                        core::ErrorCode::InvalidArgument,
                        QStringLiteral("another node is already called \"%1\"").arg(newName)));
                }
            }
            updated.displayName = newName;
        }
        if (!environment.isEmpty()) {
            const int value = domain::nodeEnvironmentTable.valueOf(environment, -1);
            if (value < 0) {
                return failure(core::Error(
                    core::ErrorCode::InvalidArgument,
                    QStringLiteral("unknown environment \"%1\"; use development, testing,"
                                   " staging or production")
                        .arg(environment)));
            }
            updated.environment = static_cast<domain::NodeEnvironment>(value);
        }
        if (!address.isEmpty())
            updated.address = address;
        if (!portText.isEmpty()) {
            bool numeric = false;
            const int port = portText.toInt(&numeric);
            if (!numeric || port < 1 || port > 65535) {
                return failure(core::Error(core::ErrorCode::InvalidArgument,
                                           QStringLiteral("--port must be 1..65535")));
            }
            updated.sshPort = port;
        }
        if (m_settings.dryRun) {
            printLine(QStringLiteral("would update node %1 -> %2 [%3]")
                          .arg(name, updated.displayName,
                               domain::nodeEnvironmentTable.labelOf(
                                   static_cast<int>(updated.environment))));
            return static_cast<int>(ExitCode::Success);
        }
        if (auto status = workspace.nodes().update(updated); !status)
            return failure(status.error());
        workspace.recordAudit(QStringLiteral("node"), QStringLiteral("node.update"),
                              updated.displayName, QString::fromLatin1(domain::audit::OutcomeOk),
                              QStringLiteral("renamed from \"%1\"").arg(nodeId.isNull() ? QString() : name));
        printLine(QStringLiteral("node %1: %2 %3 [%4]")
                      .arg(name, updated.displayName, updated.connectionSummary(),
                           domain::nodeEnvironmentTable.labelOf(
                               static_cast<int>(updated.environment))));
        return static_cast<int>(ExitCode::Success);
    }

    if (action == QStringLiteral("add")) {
        const QString name = optionValue(QStringLiteral("name"));
        const QString address = optionValue(QStringLiteral("address"));
        const QString user = optionValue(QStringLiteral("user"));
        const QString environment = optionValue(QStringLiteral("environment"));
        if (name.isEmpty()) {
            printError(core::Error(core::ErrorCode::InvalidArgument,
                                   QStringLiteral("nodes add requires --name=<display name>")));
            return static_cast<int>(ExitCode::Usage);
        }
        domain::Node node;
        node.id = core::newUuid();
        node.displayName = name;
        node.address = address;
        node.sshUser = user.isEmpty() ? QStringLiteral("root") : user;
        node.environment = static_cast<domain::NodeEnvironment>(
            domain::nodeEnvironmentTable.valueOf(environment,
                                                 static_cast<int>(domain::NodeEnvironment::Development)));
        node.createdAt = QDateTime::currentDateTimeUtc();
        node.modifiedAt = node.createdAt;
        if (m_settings.dryRun) {
            printLine(QStringLiteral("would add node %1 (%2)").arg(name, node.connectionSummary()));
            return static_cast<int>(ExitCode::Success);
        }
        const auto status = workspace.nodes().insert(node);
        if (!status)
            return failure(status.error());
        m_workspace->recordAudit(QStringLiteral("node"), QStringLiteral("node.create"), name,
                                 QString::fromLatin1(domain::audit::OutcomeOk));
        printLine(QStringLiteral("added node %1 (%2)").arg(name, node.connectionSummary()));
        return static_cast<int>(ExitCode::Success);
    }

    printError(core::Error(core::ErrorCode::InvalidArgument,
                           QStringLiteral("unknown nodes action \"%1\"").arg(action)));
    return static_cast<int>(ExitCode::Usage);
}

int CliRunner::handleObjects(const QStringList &args)
{
    Q_UNUSED(args);
    Q_UNUSED(args);
    application::Workspace &workspace = *m_workspace;
    if (m_settings.json) {
        QJsonArray array;
        for (const domain::NetworkObject &object : workspace.objectList())
            array.append(object.toJson());
        printJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("objects"), array}});
        return static_cast<int>(ExitCode::Success);
    }
    printLine(QStringLiteral("%1  %2  %3")
                  .arg(QStringLiteral("TYPE").leftJustified(18),
                       QStringLiteral("NAME").leftJustified(34), QStringLiteral("VALUE")));
    for (const domain::NetworkObject &object : workspace.objectList()) {
        printLine(QStringLiteral("%1  %2  %3")
                      .arg(domain::objectTypeLabel(object.type).leftJustified(18),
                           object.name.leftJustified(34), object.displayValue()));
    }
    return static_cast<int>(ExitCode::Success);
}

int CliRunner::handleGroups(const QStringList &args)
{
    Q_UNUSED(args);
    Q_UNUSED(args);
    application::Workspace &workspace = *m_workspace;
    for (const domain::NetworkObject &object : workspace.objectList()) {
        if (!object.isGroup())
            continue;
        printLine(QStringLiteral("%1 [%2] %3 member(s)")
                      .arg(object.name,
                           domain::objectTypeLabel(object.type),
                           QString::number(object.members.size())));
        for (const core::Uuid &memberId : object.members)
            printLine(QStringLiteral("    - %1").arg(workspace.objectName(memberId)));
    }
    return static_cast<int>(ExitCode::Success);
}

int CliRunner::handlePolicy(const QStringList &args)
{
    const QString action = args.isEmpty() ? QStringLiteral("list") : args.first();
    application::Workspace &workspace = *m_workspace;

    if (action == QStringLiteral("list")) {
        if (m_settings.json) {
            QJsonArray array;
            for (const db::PolicySummary &summary : workspace.policySummaries()) {
                array.append(QJsonObject{
                    {QStringLiteral("id"), core::uuidToString(summary.id)},
                    {QStringLiteral("name"), summary.name},
                    {QStringLiteral("kind"),
                     domain::policyKindTable.keyOf(static_cast<int>(summary.kind))},
                    {QStringLiteral("node"), summary.nodeName},
                    {QStringLiteral("state"),
                     domain::revisionStateTable.keyOf(static_cast<int>(summary.state))},
                    {QStringLiteral("rules"), summary.ruleCount},
                });
            }
            printJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("policies"), array}});
            return static_cast<int>(ExitCode::Success);
        }
        printLine(QStringLiteral("%1  %2  %3  %4")
                      .arg(QStringLiteral("NAME").leftJustified(30),
                           QStringLiteral("NODE").leftJustified(18),
                           QStringLiteral("RULES").leftJustified(6), QStringLiteral("STATE")));
        for (const db::PolicySummary &summary : workspace.policySummaries()) {
            printLine(QStringLiteral("%1  %2  %3  %4")
                          .arg(summary.name.leftJustified(30),
                               (summary.nodeName.isEmpty() ? QStringLiteral("-") : summary.nodeName)
                                   .leftJustified(18),
                               QString::number(summary.ruleCount).leftJustified(6),
                               domain::revisionStateTable.labelOf(
                                   static_cast<int>(summary.state))));
        }
        return static_cast<int>(ExitCode::Success);
    }

    const QString policyName = optionValue(QStringLiteral("policy"));
    if (!policyName.isEmpty()) {
        QString target;
        for (const db::PolicySummary &summary : workspace.policySummaries()) {
            if (summary.name.compare(policyName, Qt::CaseInsensitive) == 0
                || core::uuidToString(summary.id) == policyName) {
                target = core::uuidToString(summary.id);
            }
        }
        if (target.isEmpty())
            return failure(core::Error(core::ErrorCode::NotFound,
                                       QStringLiteral("no policy named \"%1\"").arg(policyName)));
        if (const auto status = workspace.selectPolicy(core::uuidFromStringOrNil(target)); !status)
            return failure(status.error());
    }

    // Both the analysis and the artefact have to know the path Wulfwall itself deploys
    // through: the compiler prepends an allow for it, and the lockout analysis is only
    // meaningful when it describes the file that will be applied.
    const QString managementSource = optionValue(QStringLiteral("management-source"));
    if (!managementSource.isEmpty()) {
        const int explicitPort = optionValue(QStringLiteral("management-port")).toInt();
        workspace.setManagementPath({managementSource}, explicitPort > 0 ? explicitPort : 22);
    }

    if (action == QStringLiteral("validate")) {
        const auto report = validation::PolicyValidator::validate(
            workspace.policy(), workspace.objectIndex(), workspace.validatorOptions());
        if (m_settings.json) {
            QJsonObject json = report.toJson();
            json.insert(QStringLiteral("ok"), !report.blocksDeployment());
            printJson(json);
        } else {
            printLine(QStringLiteral("Policy: %1").arg(workspace.policy().name));
            printLine(report.summaryLine());
            for (const validation::ValidationIssue &issue : report.issues()) {
                printLine(QStringLiteral("  [%1] %2")
                              .arg(domain::severityTable.labelOf(
                                       static_cast<int>(issue.severity))
                                       .leftJustified(8),
                                   issue.message));
            }
        }
        return report.blocksDeployment() ? static_cast<int>(ExitCode::ValidationFailed)
                                         : static_cast<int>(ExitCode::Success);
    }

    if (action == QStringLiteral("diff") || action == QStringLiteral("compile")) {
        // Which emitter: nftables (the default, and the one deployments use) or the
        // iptables-nft compatibility emitter, which produces a reviewable restore file.
        const QString emitter = optionValue(QStringLiteral("emit")).trimmed().toLower();
        if (!emitter.isEmpty() && emitter != QStringLiteral("nftables")
            && emitter != QStringLiteral("iptables-nft")) {
            return failure(core::Error(core::ErrorCode::InvalidArgument,
                                       QStringLiteral("--emit must be \"nftables\" or "
                                                      "\"iptables-nft\"")));
        }
        // The implicit verdict is not a policy detail: it decides what happens to every
        // packet the rules did not mention, on every interface.
        const QString defaultActionText = optionValue(QStringLiteral("default-action")).trimmed().toLower();
        if (!defaultActionText.isEmpty()) {
            if (defaultActionText != QStringLiteral("allow") && defaultActionText != QStringLiteral("deny")) {
                return failure(core::Error(core::ErrorCode::InvalidArgument,
                                           QStringLiteral("--default-action must be \"allow\" or "
                                                          "\"deny\"")));
            }
            workspace.setDefaultActionForUnmatched(
                defaultActionText == QStringLiteral("allow") ? domain::RuleAction::Allow
                                                             : domain::RuleAction::Deny);
        }
        core::Result<compiler::CompiledRuleset> compiled = emitter == QStringLiteral("iptables-nft")
            ? compiler::IptablesCompiler::compile(workspace.policy(), workspace.objectIndex(),
                                                  workspace.compileContext())
            : workspace.compileDeploymentArtifact();
        if (!compiled)
            return failure(compiled.error());
        for (const QString &warning : compiled->warnings) {
            if (!m_settings.quiet)
                err() << "warning: " << warning << "\n";
        }
        if (!m_settings.quiet && emitter == QStringLiteral("iptables-nft")) {
            err() << "the jump rule that puts the managed chain in the path is applied "
                     "separately:\n    "
                  << compiler::IptablesCompiler::jumpRule() << "\n";
            err().flush();
        }
        if (action == QStringLiteral("compile")) {
            if (m_settings.json) {
                QJsonObject json = compiled->toJson();
                json.insert(QStringLiteral("content"), compiled->content);
                json.insert(QStringLiteral("ok"), true);
                printJson(json);
            } else {
                out() << compiled->content;
                out().flush();
            }
            return static_cast<int>(ExitCode::Success);
        }
        // Compare against the last successfully deployed artifact, so the diff
        // shows what would actually change on the target.
        QString previousConfig;
        const auto lastDeployment = db::DeploymentRepository(workspace.database())
                                        .lastSuccessful(workspace.policy().nodeId);
        if (lastDeployment && !lastDeployment->artifactPath.isEmpty()) {
            QFile artifact(lastDeployment->artifactPath);
            if (artifact.open(QIODevice::ReadOnly))
                previousConfig = QString::fromUtf8(artifact.readAll());
        }
        const auto diff = compiler::ConfigDiff::unified(previousConfig, compiled->content);
        if (m_settings.json) {
            printJson(QJsonObject{{QStringLiteral("ok"), true},
                                  {QStringLiteral("diff"), diff.text},
                                  {QStringLiteral("added"), diff.addedLines},
                                  {QStringLiteral("removed"), diff.removedLines}});
            return static_cast<int>(ExitCode::Success);
        }
        printLine(QStringLiteral("Candidate for policy \"%1\": %2 rule(s), %3")
                      .arg(workspace.policy().name,
                           QString::number(compiled->emittedRuleCount), diff.summary()));
        if (!diff.text.isEmpty()) {
            printLine(diff.text);
        } else if (previousConfig.isEmpty()) {
            printLine(QStringLiteral("-- candidate ruleset (nothing deployed yet) --"));
            printLine(compiled->content);
        }
        return static_cast<int>(ExitCode::Success);
    }

    printError(core::Error(core::ErrorCode::InvalidArgument,
                           QStringLiteral("unknown policy action \"%1\"").arg(action)));
    return static_cast<int>(ExitCode::Usage);
}

namespace {

/// Hides what is typed while the admin password is read from an interactive terminal, and
/// puts the terminal back on every path out. Reading from a pipe stays silent: a prompt
/// written into a pipe would corrupt the output somebody is parsing.
class TerminalEchoGuard {
public:
    TerminalEchoGuard()
    {
        if (!::isatty(STDIN_FILENO))
            return;
        if (::tcgetattr(STDIN_FILENO, &m_saved) != 0)
            return;
        termios quiet = m_saved;
        quiet.c_lflag &= static_cast<tcflag_t>(~ECHO);
        if (::tcsetattr(STDIN_FILENO, TCSANOW, &quiet) == 0)
            m_active = true;
    }

    TerminalEchoGuard(const TerminalEchoGuard &) = delete;
    TerminalEchoGuard &operator=(const TerminalEchoGuard &) = delete;

    ~TerminalEchoGuard()
    {
        if (!m_active)
            return;
        ::tcsetattr(STDIN_FILENO, TCSANOW, &m_saved);
    }

    [[nodiscard]] bool isInteractive() const { return ::isatty(STDIN_FILENO) != 0; }

private:
    termios m_saved{};
    bool m_active{false};
};

} // namespace

int CliRunner::handleBootstrap(const QStringList &args)
{
    Q_UNUSED(args);
    application::Workspace &workspace = *m_workspace;
    const QString nodeName = optionValue(QStringLiteral("node"));
    const QString method = optionValue(QStringLiteral("method")).trimmed().toLower();
    const QString adminUser = optionValue(QStringLiteral("admin-user"));
    QString fingerprint = optionValue(QStringLiteral("fingerprint")).trimmed();

    if (method != QStringLiteral("password") && method != QStringLiteral("script")) {
        return failure(core::Error(core::ErrorCode::InvalidArgument,
                                   QStringLiteral("--method must be \"password\" or \"script\"")));
    }

    // Find the node, or create it from --address so a brand new host can be
    // bootstrapped in one step.
    core::Uuid nodeId;
    for (const domain::Node &node : workspace.nodeList()) {
        if (node.displayName.compare(nodeName, Qt::CaseInsensitive) == 0
            || core::uuidToString(node.id) == nodeName) {
            nodeId = node.id;
            break;
        }
    }
    if (nodeId.isNull()) {
        const QString address = optionValue(QStringLiteral("address"));
        if (nodeName.isEmpty() || address.isEmpty()) {
            return failure(core::Error(
                core::ErrorCode::NotFound,
                QStringLiteral("no node matches \"%1\"; create it with --name and --address, or "
                               "use an existing node")
                    .arg(nodeName)));
        }
        domain::Node node;
        node.id = core::newUuid();
        node.displayName = nodeName;
        node.address = address;
        const int port = optionValue(QStringLiteral("port")).toInt();
        node.sshPort = static_cast<quint16>(port > 0 ? port : 22);
        // A remote node cannot be stored without an account to reach it: the account
        // given for the bootstrap is the one that exists now, and it is replaced by the
        // agent account as soon as the bootstrap succeeds.
        node.sshUser = adminUser.isEmpty() ? QStringLiteral("root") : adminUser;
        node.authMethod = domain::AuthMethod::Password;
        node.environment = domain::NodeEnvironment::Testing;
        node.createdAt = QDateTime::currentDateTimeUtc();
        node.modifiedAt = node.createdAt;
        if (const auto status = workspace.nodes().insert(node); !status)
            return failure(status.error());
        nodeId = node.id;
        if (const auto status = workspace.reloadAll(); !status)
            return failure(status.error());
        printLine(QStringLiteral("created node \"%1\" for %2").arg(nodeName, address));
    }
    const domain::Node *node = workspace.findNode(nodeId);
    if (node == nullptr)
        return failure(core::Error(core::ErrorCode::NotFound, QStringLiteral("node vanished")));

    application::BootstrapOptions options;
    options.host = node->address;
    options.port = node->sshPort == 0 ? 22 : node->sshPort;
    options.adminUser = adminUser.isEmpty() ? node->sshUser : adminUser;
    options.identityPath = application::NodeBootstrap::identityPathFor(nodeId);
    options.knownHostsPath = application::NodeBootstrap::knownHostsPathFor(nodeId);
    if (options.host.isEmpty()) {
        return failure(core::Error(core::ErrorCode::InvalidArgument,
                                   QStringLiteral("node \"%1\" has no address")
                                       .arg(node->displayName)));
    }

    const auto persist = [&](const application::BootstrapResult &result,
                             const QString &detail) {
        const domain::Node *current = workspace.findNode(nodeId);
        if (current == nullptr)
            return failure(core::Error(core::ErrorCode::NotFound, QStringLiteral("node vanished")));
        domain::Node updated = *current;
        application::NodeBootstrap::applyToNode(options, result, &updated);
        if (const auto status = workspace.nodes().update(updated); !status)
            return failure(status.error());
        workspace.recordAudit(QStringLiteral("node"), QStringLiteral("node.bootstrapped"),
                              updated.displayName,
                              QString::fromLatin1(domain::audit::OutcomeOk), detail);
        if (const auto loaded = workspace.reloadAll(); !loaded)
            return failure(loaded.error());
        return static_cast<int>(ExitCode::Success);
    };

    if (method == QStringLiteral("password")) {
        if (options.adminUser.isEmpty()) {
            return failure(core::Error(
                core::ErrorCode::InvalidArgument,
                QStringLiteral("the password flow needs the existing account: --admin-user <name>")));
        }
        if (fingerprint.isEmpty()) {
            // A first connection must be confirmed by a human: scan, show, refuse. A node
            // whose key is already pinned has already had that conversation, so the earlier
            // answer stands and only a *changed* key is worth interrupting for.
            const auto scanned = application::NodeBootstrap::verifyHostKey(
                options, QString(), /*allowFirstContact=*/true);
            if (!scanned)
                return failure(scanned.error());
            const auto pinned = application::NodeBootstrap::pinnedFingerprint(options);
            if (pinned && pinned->compare(scanned->fingerprint, Qt::CaseInsensitive) == 0) {
                fingerprint = *pinned;
                if (!m_settings.quiet) {
                    printLine(QStringLiteral("host key already confirmed for %1: %2")
                                  .arg(options.host, fingerprint));
                }
            } else {
                err() << "the host key of " << options.host << " is\n    "
                      << scanned->fingerprint << " (" << scanned->keyType << ")\n\n"
                      << "Compare it with the console of that machine, then re-run with:\n"
                      << "    --fingerprint " << scanned->fingerprint << "\n";
                err().flush();
                return static_cast<int>(ExitCode::Refused);
            }
        }
        if (m_settings.dryRun) {
            printLine(QStringLiteral("would create %1 on %2 and install a key")
                          .arg(options.agentUser, options.host));
            return static_cast<int>(ExitCode::Success);
        }
        // The password is read from standard input, never from an argument, so it
        // cannot appear in a process list or in shell history. On a terminal it is read
        // with the echo off, behind a prompt: a command that waits for input without
        // saying so looks like a hang, which is how this one was reported.
        QByteArray rawPassword;
        {
            TerminalEchoGuard guard;
            if (guard.isInteractive()) {
                err() << "admin password for " << options.adminUser << "@" << options.host
                      << " (used once, never stored): ";
                err().flush();
            }
            if (FILE *input = stdin) {
                char buffer[512] = {};
                if (std::fgets(buffer, sizeof(buffer) - 1, input) != nullptr)
                    rawPassword = QByteArray(buffer).trimmed();
            }
            if (guard.isInteractive()) {
                err() << "\n";
                err().flush();
            }
        }
        QString password = QString::fromUtf8(rawPassword);
        rawPassword.fill('\0');
        if (password.isEmpty()) {
            return failure(core::Error(
                core::ErrorCode::InvalidArgument,
                QStringLiteral("no password on standard input; pipe it in, for example "
                               "printf '%s\n' \"$PASS\" | wulfwall nodes bootstrap ...")));
        }
        const auto result =
            application::NodeBootstrap::withPassword(options, password, fingerprint);
        password.fill(QLatin1Char('\0'));
        if (!result)
            return failure(result.error());
        for (const QString &step : result->steps)
            printLine(QStringLiteral("  %1").arg(step));
        printLine(QStringLiteral("bootstrap complete: %1 may now manage %2 without a password")
                      .arg(result->agentUser, options.host));
        return persist(*result, QStringLiteral("agent %1 installed, host key pinned")
                                    .arg(result->agentUser));
    }

    // Flow B: print the script, then finish once the operator pasted the fingerprint.
    if (fingerprint.isEmpty()) {
        application::BootstrapResult prepared;
        const auto script =
            application::NodeBootstrap::createScript(options, QString(), &prepared);
        if (!script)
            return failure(script.error());
        printLine(QStringLiteral("-- run this on %1 as root, then paste the fingerprint back --")
                      .arg(options.host));
        printLine(*script);
        printLine(QStringLiteral("-- then: wulfwall nodes bootstrap --node %1 --method script "
                                 "--fingerprint SHA256:...")
                      .arg(node->displayName));
        return static_cast<int>(ExitCode::Success);
    }
    const auto finished = application::NodeBootstrap::finishScript(options, fingerprint);
    if (!finished)
        return failure(finished.error());
    for (const QString &step : finished->steps)
        printLine(QStringLiteral("  %1").arg(step));
    printLine(QStringLiteral("bootstrap complete: %1 may now manage %2 without a password")
                  .arg(finished->agentUser, options.host));
    return persist(*finished, QStringLiteral("agent %1 verified, host key pinned")
                                  .arg(finished->agentUser));
}

int CliRunner::handleDiscover(const QStringList &args)
{
    Q_UNUSED(args);
    const QString nodeName = optionValue(QStringLiteral("node"));
    application::Workspace &workspace = *m_workspace;

    core::Uuid nodeId;
    for (const domain::Node &node : workspace.nodeList()) {
        if (nodeName.isEmpty() || node.displayName.compare(nodeName, Qt::CaseInsensitive) == 0
            || core::uuidToString(node.id) == nodeName) {
            nodeId = node.id;
            break;
        }
    }
    if (nodeId.isNull()) {
        return failure(core::Error(core::ErrorCode::NotFound,
                                   QStringLiteral("no matching node for \"%1\"").arg(nodeName)));
    }
    const domain::Node *node = workspace.findNode(nodeId);
    QString targetLabel = node != nullptr ? node->displayName : QString();
    auto channel = workspace.channelForNode(nodeId);
    if (!channel)
        return failure(channel.error());
    if (!m_settings.quiet && (*channel)->isRemote()) {
        printLine(QStringLiteral("discovering %1 over %2")
                      .arg(targetLabel, (*channel)->describe()));
    }

    discovery::SystemDiscovery collector(nodeId, *channel);
    const domain::DiscoverySnapshot snapshot = collector.collect();

    if (m_settings.json) {
        printJson(snapshot.toJson());
    } else {
        printLine(QStringLiteral("Discovery of %1 at %2")
                      .arg(snapshot.hostname, snapshot.capturedAt.toString(Qt::ISODate)));
        printLine(QStringLiteral("Distribution ..... %1 %2").arg(snapshot.distribution,
                                                                 snapshot.osVersion));
        printLine(QStringLiteral("Kernel ........... %1 (%2)").arg(snapshot.kernel,
                                                                   snapshot.architecture));
        printLine(QStringLiteral("Interfaces ....... %1").arg(snapshot.interfaces.size()));
        for (const domain::DiscoveredInterface &iface : snapshot.interfaces) {
            QStringList addresses;
            for (const domain::DiscoveredAddress &address : iface.addresses)
                addresses.append(QStringLiteral("%1/%2").arg(address.address,
                                                             QString::number(address.prefixLength)));
            printLine(QStringLiteral("  %1 %2 %3")
                          .arg(iface.name.leftJustified(16), iface.kind.leftJustified(12),
                               addresses.join(QStringLiteral(", "))));
        }
        printLine(QStringLiteral("Routes ........... %1").arg(snapshot.routes.size()));
        printLine(QStringLiteral("Containers ....... %1").arg(snapshot.containers.size()));
        printLine(QStringLiteral("VPN interfaces ... %1").arg(snapshot.vpnInterfaces.size()));
        printLine(QStringLiteral("Listening ........ %1").arg(snapshot.sockets.size()));
        printLine(QStringLiteral("Proxies .......... %1").arg(snapshot.proxies.size()));
        printLine(QStringLiteral("Firewall backend . %1")
                      .arg(domain::firewallBackendTable.labelOf(
                          static_cast<int>(snapshot.firewall.backend))));
        for (const QString &warning : snapshot.warnings)
            printLine(QStringLiteral("warning: %1").arg(warning));
    }

    if (m_settings.dryRun) {
        printLine(QStringLiteral("dry run: nothing was stored"));
        return static_cast<int>(ExitCode::Success);
    }

    db::Transaction transaction(workspace.database());
    if (!transaction.startedSuccessfully())
        return failure(transaction.startError());
    if (auto status = workspace.discovery().saveRun(snapshot, true, QString()); !status)
        return failure(status.error());
    if (auto status = workspace.discovery().replaceInterfaces(nodeId, snapshot.interfaces); !status)
        return failure(status.error());
    if (auto status = workspace.discovery().replaceContainers(nodeId, snapshot.containers); !status)
        return failure(status.error());

    domain::Node updated = *workspace.findNode(nodeId);
    updated.hostname = snapshot.hostname;
    updated.distribution = snapshot.distribution;
    updated.osVersion = snapshot.osVersion;
    updated.kernelVersion = snapshot.kernel;
    updated.architecture = snapshot.architecture;
    updated.backend = snapshot.firewall.backend;
    updated.capabilities.nftables = !snapshot.firewall.nftRulesetJson.isEmpty();
    updated.capabilities.iptablesNft = !snapshot.firewall.iptablesSave.isEmpty();
    updated.capabilities.iptablesLegacy = !snapshot.firewall.iptablesLegacySave.isEmpty();
    updated.capabilities.ufw = !snapshot.firewall.ufwStatus.isEmpty();
    updated.capabilities.docker = !snapshot.containers.isEmpty();
    updated.capabilities.wireguard = !snapshot.vpnInterfaces.isEmpty();
    updated.capabilities.nginx = std::any_of(snapshot.proxies.cbegin(), snapshot.proxies.cend(),
                                            [](const domain::DiscoveredProxy &proxy) {
                                                return proxy.software == QStringLiteral("nginx");
                                            });
    updated.capabilities.apache = std::any_of(snapshot.proxies.cbegin(), snapshot.proxies.cend(),
                                             [](const domain::DiscoveredProxy &proxy) {
                                                 return proxy.software == QStringLiteral("apache2");
                                             });
    updated.capabilities.caddy = std::any_of(snapshot.proxies.cbegin(), snapshot.proxies.cend(),
                                            [](const domain::DiscoveredProxy &proxy) {
                                                return proxy.software == QStringLiteral("caddy");
                                            });
    updated.capabilities.ipv6Configured = snapshot.ipv6Enabled;
    updated.capabilities.ipForwarding = snapshot.ipForwarding;
    updated.capabilities.notes = snapshot.warnings;
    updated.lastDiscoveryAt = snapshot.capturedAt;
    updated.connection = domain::ConnectionState::Reachable;
    if (auto status = workspace.nodes().updateDiscoveryResult(updated); !status)
        return failure(status.error());
    if (auto status = transaction.commit(); !status)
        return failure(status.error());

    workspace.recordAudit(QStringLiteral("discovery"), QStringLiteral("discovery.run"),
                          updated.displayName, QString::fromLatin1(domain::audit::OutcomeOk),
                          QStringLiteral("%1 interface(s), %2 container(s)")
                              .arg(snapshot.interfaces.size())
                              .arg(snapshot.containers.size()));
    printLine(QStringLiteral("discovery stored for %1").arg(updated.displayName));
    return static_cast<int>(ExitCode::Success);
}

int CliRunner::handleDeploy(const QStringList &args)
{
    Q_UNUSED(args);
    const QString nodeName = optionValue(QStringLiteral("node"));
    const QString rollbackText = optionValue(QStringLiteral("rollback"));
    int rollbackSeconds = 120;
    if (!rollbackText.isEmpty()) {
        bool ok = false;
        const int parsed = rollbackText.toInt(&ok);
        if (!ok || parsed < 30 || parsed > 3600) {
            return failure(core::Error(core::ErrorCode::InvalidArgument,
                                       QStringLiteral("--rollback must be between 30 and 3600 seconds")));
        }
        rollbackSeconds = parsed;
    }

    application::Workspace &workspace = *m_workspace;
    core::Uuid nodeId;
    for (const domain::Node &node : workspace.nodeList()) {
        if (node.displayName.compare(nodeName, Qt::CaseInsensitive) == 0
            || core::uuidToString(node.id) == nodeName) {
            nodeId = node.id;
            break;
        }
    }
    if (nodeId.isNull())
        return failure(core::Error(core::ErrorCode::NotFound,
                                   QStringLiteral("no node matching \"%1\"").arg(nodeName)));

    // The simulated backend is the default, so a real deployment cannot happen by
    // accident. The live backend is opt-in twice over: --backend nftables names it, and
    // it still refuses to act unless isolation is proven or --allow-host-namespace says
    // in so many words that this machine's own firewall is the target.
    const QString requestedBackend = optionValue(QStringLiteral("backend")).trimmed().toLower();
    if (!requestedBackend.isEmpty() && requestedBackend != QStringLiteral("mock")
        && requestedBackend != QStringLiteral("nftables")
        && requestedBackend != QStringLiteral("iptables-nft")) {
        return failure(core::Error(core::ErrorCode::InvalidArgument,
                                   QStringLiteral("--backend must be \"mock\", \"nftables\" or "
                                                  "\"iptables-nft\"")));
    }
    const bool liveBackend = requestedBackend == QStringLiteral("nftables")
        || requestedBackend == QStringLiteral("iptables-nft");
    const bool iptablesBackend = requestedBackend == QStringLiteral("iptables-nft");
    const QString workDir = core::Paths::artifactsDir() + QStringLiteral("/deployments/")
        + core::uuidToString(nodeId);

    std::unique_ptr<deployment::FirewallBackend> backend;
    QString persistTarget;
    std::shared_ptr<const transport::Channel> persistenceChannel;
    if (liveBackend) {
        deployment::NftablesBackend::Options options;
        options.workDir = workDir;
        options.persistPath = optionValue(QStringLiteral("persist"));
        options.declaredNamespaceId = qEnvironmentVariable("WULFWALL_NFT_NS_ID");
        options.requireIsolatedNetns =
            optionValue(QStringLiteral("allow-host-namespace")) != QStringLiteral("true");
        // A remote node deploys over its SSH channel: the same backend, the same stages and
        // the same verification, against that machine's own kernel.
        const domain::Node *channelTarget = workspace.findNode(nodeId);
        if (channelTarget != nullptr && !channelTarget->isLocal) {
            auto channel = workspace.channelForNode(*channelTarget);
            if (!channel)
                return failure(channel.error());
            options.channel = *channel;
            if (!m_settings.quiet)
                printLine(QStringLiteral("deploying over %1").arg((*channel)->describe()));
        }
        const bool volatileDeploy = optionValue(QStringLiteral("volatile")) == QStringLiteral("true");
        if (!m_settings.dryRun && options.persistPath.isEmpty() && !volatileDeploy) {
            // Applying first and discovering at the persist stage that the configuration
            // cannot survive a reboot would leave the target changed but unrecorded.
            return failure(core::Error(
                core::ErrorCode::InvalidArgument,
                QStringLiteral("the live backend needs --persist <path> (for example "
                               "/etc/nftables.d/wulfwall.nft) so the deployed ruleset is not lost "
                               "on reboot, or --volatile to say that this target has no loader "
                               "for that file yet")));
        }
        options.allowVolatile = volatileDeploy;
        // Kept for the post-deployment check below: persistence is only real when
        // something loads the file at boot, and that is worth saying once.
        persistTarget = options.persistPath;
        persistenceChannel = options.channel;
        if (volatileDeploy && !m_settings.quiet) {
            err() << "warning: deploying without persistence: the rules are live now and gone "
                     "at the next reboot or reload of the firewall.\n";
            err().flush();
        }
        backend = std::make_unique<deployment::NftablesBackend>(std::move(options));
        if (iptablesBackend) {
            // The emitter has to match the backend: an iptables backend cannot apply an
            // nftables file, and the other way round.
            backend = nullptr;
        }
    } else {
        backend = std::make_unique<deployment::MockNftablesBackend>(workDir);
    }
    if (iptablesBackend) {
        deployment::IptablesBackend::Options iptablesOptions;
        iptablesOptions.workDir = workDir;
        iptablesOptions.persistPath = optionValue(QStringLiteral("persist"));
        const domain::Node *channelTarget = workspace.findNode(nodeId);
        if (channelTarget != nullptr && !channelTarget->isLocal) {
            auto channel = workspace.channelForNode(*channelTarget);
            if (!channel)
                return failure(channel.error());
            iptablesOptions.channel = *channel;
            if (!m_settings.quiet)
                printLine(QStringLiteral("deploying over %1").arg((*channel)->describe()));
        }
        backend = std::make_unique<deployment::IptablesBackend>(std::move(iptablesOptions));
    }
    deployment::DeploymentEngine engine(workspace, *backend);
    if (!m_settings.quiet) {
        printLine(QStringLiteral("backend: %1%2")
                      .arg(backend->displayName(),
                           liveBackend ? QStringLiteral(" — only the tables inet ww_wulfwall, "
                                                        "ip ww_nat and ip6 ww_nat6 are touched")
                                      : QString()));
    }

    deployment::DeploymentRequest request;
    request.nodeId = nodeId;
    request.policyId = workspace.policyId();
    request.dryRun = m_settings.dryRun;
    request.rollbackTimeoutSeconds = rollbackSeconds;
    request.skipConfirmation = m_settings.yes;
    request.emitBackend = iptablesBackend ? domain::FirewallBackendKind::IptablesNft
                                          : domain::FirewallBackendKind::Nftables;

    // Resolve the target and its approval policy before anything is captured, so a
    // production deployment never creates a revision it cannot use.
    const domain::Node *node = workspace.findNode(nodeId);
    request.requireApproval = node != nullptr && application::Workspace::approvalRequired(*node);

    // The management path is whichever address this machine reaches the target from, on
    // the target's SSH port. Asking the routing table is the honest way to find it: the
    // target will see exactly this address. It goes into the artefact, so the deployment
    // cannot cut itself off, and the operator sees the rule in the review diff.
    if (node != nullptr && !node->isLocal) {
        const QString explicitSource = optionValue(QStringLiteral("management-source")).trimmed();
        auto route = transport::ProcessRunner::run(
            QStringLiteral("ip"), {QStringLiteral("route"), QStringLiteral("get"), node->address},
            {3000, 16 * 1024});
        QString source = explicitSource;
        if (source.isEmpty() && route && route->succeeded()) {
            const QStringList fields =
                route->outputText().split(QRegularExpression(QStringLiteral("\\s+")),
                                          Qt::SkipEmptyParts);
            const int at = fields.indexOf(QStringLiteral("src"));
            if (at >= 0 && at + 1 < fields.size())
                source = fields.at(at + 1);
        }
        if (source.isEmpty()) {
            if (!m_settings.quiet) {
                err() << "warning: cannot determine the local address used to reach "
                      << node->address
                      << ", so the artefact will not protect the management path\n";
                err().flush();
            }
        } else {
            request.managementSources = {source};
            const int explicitPort = optionValue(QStringLiteral("management-port")).toInt();
            request.managementPort = explicitPort > 0
                ? explicitPort
                : (node->sshPort == 0 ? 22 : node->sshPort);
            if (!m_settings.quiet) {
                printLine(QStringLiteral("management access kept open: %1 tcp/%2")
                              .arg(source)
                              .arg(request.managementPort));
            }
        }
    }
    if (node != nullptr && node->isProduction() && !m_settings.dryRun && !m_settings.yes) {
        err() << "target \"" << node->displayName
              << "\" is classified as production. Re-run with --yes to confirm, or use --dry-run "
                 "to preview.\n";
        err().flush();
        return static_cast<int>(ExitCode::Refused);
    }

    // --revision <number|uuid> deploys an immutable snapshot; without it the
    // current draft is captured first, so every deployment has a revision.
    const QString revisionArgument = optionValue(QStringLiteral("revision"));
    if (!revisionArgument.isEmpty()) {
        const auto revisions = workspace.policies().listRevisions(workspace.policyId());
        if (!revisions)
            return failure(revisions.error());
        bool found = false;
        for (const domain::RevisionSummary &summary : *revisions) {
            const bool numberMatch = summary.number == revisionArgument.toInt()
                && revisionArgument.toInt() > 0;
            const bool idMatch = core::uuidToString(summary.id) == revisionArgument;
            if (!numberMatch && !idMatch)
                continue;
            request.revisionId = summary.id;
            found = true;
            break;
        }
        if (!found) {
            return failure(core::Error(core::ErrorCode::NotFound,
                                       QStringLiteral("no revision \"%1\" for this policy")
                                           .arg(revisionArgument)));
        }
    } else if (!m_settings.dryRun) {
        const auto captured = workspace.captureRevision(QStringLiteral("deploy from CLI"));
        if (!captured)
            return failure(captured.error());
        request.revisionId = captured->id;
        printLine(QStringLiteral("captured revision %1").arg(captured->number));
        // A production deployment needs an approved revision. Rather than approving
        // silently (which would defeat the gate), the command stops here and says
        // exactly what to do next.
        if (request.requireApproval) {
            printLine(QStringLiteral("revision %1 is %2; production targets require an approved "
                                     "revision")
                          .arg(captured->number)
                          .arg(domain::revisionStateTable.labelOf(
                              static_cast<int>(captured->state))));
            err() << "approve it with: wulfwall revisions approve " << captured->number
                  << "  then deploy with: wulfwall deploy --node " << nodeName
                  << " --revision " << captured->number << "\n";
            err().flush();
            return static_cast<int>(ExitCode::Refused);
        }
    }

    const QString defaultActionText =
        optionValue(QStringLiteral("default-action")).trimmed().toLower();
    if (!defaultActionText.isEmpty()) {
        if (defaultActionText != QStringLiteral("allow") && defaultActionText != QStringLiteral("deny")) {
            return failure(core::Error(core::ErrorCode::InvalidArgument,
                                       QStringLiteral("--default-action must be \"allow\" or "
                                                      "\"deny\"")));
        }
        workspace.setDefaultActionForUnmatched(
            defaultActionText == QStringLiteral("allow") ? domain::RuleAction::Allow
                                                         : domain::RuleAction::Deny);
    }

    const auto report = engine.run(request, [this](deployment::DeploymentStage stage,
                                                  const QString &description, bool ok) {
        if (m_settings.verbose)
            printLine(QStringLiteral("  %1 stage %2 — %3")
                          .arg(ok ? QStringLiteral("ok") : QStringLiteral("fail"),
                               deployment::stageName(stage), description));
    });

    // A file nothing loads at boot is persistence in appearance only. Say it once, at the
    // moment the file is written, rather than letting an operator believe the ruleset will
    // come back after a reboot.
    if (report.succeeded() && !persistTarget.isEmpty() && persistenceChannel) {
        const QString hook = transport::privileged::bootHookPath();
        const auto kind = persistenceChannel->pathKind(hook, /*privileged=*/false);
        if (kind && *kind == transport::Channel::PathKind::Missing) {
            err() << "warning: " << persistTarget
                  << " was written, but nothing on the target loads it at boot (no " << hook
                  << ").\n"
                  << "         re-run 'wulfwall nodes bootstrap --node " << nodeName
                  << "' to install the boot hook.\n";
            err().flush();
        }
    }

    if (m_settings.json) {
        printJson(report.toJson());
    } else {
        printLine(report.stages.join(QLatin1Char('\n')));
        if (!report.diff.isEmpty())
            printLine(QStringLiteral("\n-- diff --\n") + report.diff);
        else
            printLine(QStringLiteral("\nthe target already runs this configuration: no "
                                     "change would be made"));
        printLine(QStringLiteral("\noutcome: %1 (stage %2)")
                      .arg(domain::deploymentOutcomeTable.labelOf(
                               static_cast<int>(report.outcome)),
                           deployment::stageName(report.finalStage)));
    }
    if (report.outcome == domain::DeploymentOutcome::Succeeded)
        return static_cast<int>(ExitCode::Success);
    if (report.outcome == domain::DeploymentOutcome::RolledBack) {
        printError(core::Error(core::ErrorCode::DeploymentFailure,
                               QStringLiteral("deployment failed and the previous configuration was "
                                              "restored"),
                               QStringLiteral("deploy")));
        return static_cast<int>(ExitCode::Failure);
    }
    return failure(report.error);
}

int CliRunner::handleRevisions(const QStringList &args)
{
    application::Workspace &workspace = *m_workspace;
    if (workspace.policyId().isNull())
        return failure(core::Error(core::ErrorCode::NotFound, QStringLiteral("no policy selected")));

    const QString action = args.isEmpty() ? QStringLiteral("list") : args.first();

    if (action == QStringLiteral("capture")) {
        if (m_settings.dryRun) {
            printLine(QStringLiteral("would capture the draft as a new revision"));
            return static_cast<int>(ExitCode::Success);
        }
        const QString note = optionValue(QStringLiteral("note"));
        const auto revision = workspace.captureRevision(note);
        if (!revision)
            return failure(revision.error());
        if (m_settings.json) {
            printJson(QJsonObject{{QStringLiteral("ok"), true},
                                  {QStringLiteral("revision"), revision->number},
                                  {QStringLiteral("state"),
                                   domain::revisionStateTable.keyOf(
                                       static_cast<int>(revision->state))},
                                  {QStringLiteral("summary"), revision->summary}});
        } else {
            printLine(QStringLiteral("captured revision %1 (%2)")
                          .arg(revision->number)
                          .arg(domain::revisionStateTable.labelOf(
                              static_cast<int>(revision->state))));
            printLine(revision->summary);
        }
        return static_cast<int>(ExitCode::Success);
    }

    if (action == QStringLiteral("list")) {
        const auto revisions = workspace.policies().listRevisions(workspace.policyId());
        if (!revisions)
            return failure(revisions.error());
        if (m_settings.json) {
            QJsonArray array;
            for (const domain::RevisionSummary &summary : *revisions) {
                array.append(QJsonObject{
                    {QStringLiteral("id"), core::uuidToString(summary.id)},
                    {QStringLiteral("number"), summary.number},
                    {QStringLiteral("state"),
                     domain::revisionStateTable.keyOf(static_cast<int>(summary.state))},
                    {QStringLiteral("summary"), summary.summary},
                    {QStringLiteral("createdAt"),
                     summary.createdAt.toUTC().toString(Qt::ISODate)},
                    {QStringLiteral("createdBy"), summary.createdBy},
                });
            }
            printJson(QJsonObject{{QStringLiteral("ok"), true},
                                  {QStringLiteral("revisions"), array}});
            return static_cast<int>(ExitCode::Success);
        }
        printLine(QStringLiteral("%1  %2  %3  %4")
                      .arg(QStringLiteral("REV").leftJustified(5),
                           QStringLiteral("STATE").leftJustified(11),
                           QStringLiteral("CREATED").leftJustified(17),
                           QStringLiteral("SUMMARY")));
        for (const domain::RevisionSummary &summary : *revisions) {
            printLine(QStringLiteral("%1  %2  %3  %4")
                          .arg(QString::number(summary.number).leftJustified(5),
                               domain::revisionStateTable.labelOf(static_cast<int>(summary.state))
                                   .leftJustified(11),
                               summary.createdAt.toLocalTime()
                                   .toString(QStringLiteral("yyyy-MM-dd HH:mm"))
                                   .leftJustified(17),
                               summary.summary.left(70)));
        }
        if (revisions->isEmpty())
            printLine(QStringLiteral("no revisions yet; run: wulfwall revisions capture"));
        return static_cast<int>(ExitCode::Success);
    }

    if (action == QStringLiteral("approve") || action == QStringLiteral("reject")) {
        const QString argument = args.value(1);
        const auto findApprovalTarget = [&workspace](const QString &value)
            -> std::optional<domain::RevisionSummary> {
            const auto revisions = workspace.policies().listRevisions(workspace.policyId());
            if (!revisions)
                return std::nullopt;
            for (const domain::RevisionSummary &summary : *revisions) {
                if ((value.toInt() > 0 && summary.number == value.toInt())
                    || core::uuidToString(summary.id) == value) {
                    return summary;
                }
            }
            return std::nullopt;
        };
        const auto target = findApprovalTarget(argument);
        if (!target) {
            return failure(core::Error(core::ErrorCode::NotFound,
                                       QStringLiteral("unknown revision \"%1\"").arg(argument)));
        }
        const QString note = optionValue(QStringLiteral("note"));
        if (action == QStringLiteral("approve")) {
            if (m_settings.dryRun) {
                printLine(QStringLiteral("would approve revision %1").arg(target->number));
                return static_cast<int>(ExitCode::Success);
            }
            if (const auto status = workspace.approveRevision(target->id, note); !status)
                return failure(status.error());
            printLine(QStringLiteral("revision %1 approved").arg(target->number));
            return static_cast<int>(ExitCode::Success);
        }
        if (m_settings.dryRun) {
            printLine(QStringLiteral("would reject revision %1").arg(target->number));
            return static_cast<int>(ExitCode::Success);
        }
        if (note.isEmpty()) {
            return failure(core::Error(core::ErrorCode::InvalidArgument,
                                       QStringLiteral("revisions reject requires --note <reason>")));
        }
        if (const auto status = workspace.rejectRevision(target->id, note); !status)
            return failure(status.error());
        printLine(QStringLiteral("revision %1 rejected").arg(target->number));
        return static_cast<int>(ExitCode::Success);
    }

    if (action == QStringLiteral("approve") || action == QStringLiteral("reject")) {
        const QString argument = args.value(1);
        const auto revisions = workspace.policies().listRevisions(workspace.policyId());
        if (!revisions)
            return failure(revisions.error());
        std::optional<domain::RevisionSummary> target;
        for (const domain::RevisionSummary &summary : *revisions) {
            if ((argument.toInt() > 0 && summary.number == argument.toInt())
                || core::uuidToString(summary.id) == argument) {
                target = summary;
                break;
            }
        }
        if (!target) {
            return failure(core::Error(core::ErrorCode::NotFound,
                                       QStringLiteral("unknown revision \"%1\"").arg(argument)));
        }
        const QString note = optionValue(QStringLiteral("note"));
        if (action == QStringLiteral("approve")) {
            if (m_settings.dryRun) {
                printLine(QStringLiteral("would approve revision %1").arg(target->number));
                return static_cast<int>(ExitCode::Success);
            }
            if (const auto status = workspace.approveRevision(target->id, note); !status)
                return failure(status.error());
            printLine(QStringLiteral("revision %1 approved").arg(target->number));
            return static_cast<int>(ExitCode::Success);
        }
        if (note.isEmpty()) {
            return failure(core::Error(core::ErrorCode::InvalidArgument,
                                       QStringLiteral("revisions reject requires --note <reason>")));
        }
        if (m_settings.dryRun) {
            printLine(QStringLiteral("would reject revision %1").arg(target->number));
            return static_cast<int>(ExitCode::Success);
        }
        if (const auto status = workspace.rejectRevision(target->id, note); !status)
            return failure(status.error());
        printLine(QStringLiteral("revision %1 rejected").arg(target->number));
        return static_cast<int>(ExitCode::Success);
    }

    const auto findRevision = [&workspace](const QString &argument) -> std::optional<domain::RevisionSummary> {
        const auto revisions = workspace.policies().listRevisions(workspace.policyId());
        if (!revisions)
            return std::nullopt;
        for (const domain::RevisionSummary &summary : *revisions) {
            if ((argument.toInt() > 0 && summary.number == argument.toInt())
                || core::uuidToString(summary.id) == argument) {
                return summary;
            }
        }
        return std::nullopt;
    };

    if (action == QStringLiteral("compare")) {
        const QStringList numbers = args.mid(1);
        if (numbers.size() < 2)
            return failure(core::Error(core::ErrorCode::InvalidArgument,
                                       QStringLiteral("revisions compare needs two revision numbers")));
        const auto older = findRevision(numbers.at(0));
        const auto newer = findRevision(numbers.at(1));
        if (!older || !newer) {
            return failure(core::Error(core::ErrorCode::NotFound,
                                       QStringLiteral("unknown revision number")));
        }
        const auto diff = workspace.compareRevisions(older->id, newer->id);
        if (!diff)
            return failure(diff.error());
        if (m_settings.json) {
            printJson(QJsonObject{{QStringLiteral("ok"), true},
                                  {QStringLiteral("diff"), diff->text},
                                  {QStringLiteral("added"), diff->addedLines},
                                  {QStringLiteral("removed"), diff->removedLines}});
            return static_cast<int>(ExitCode::Success);
        }
        printLine(QStringLiteral("revision %1 -> %2: %3")
                      .arg(QString::number(older->number), QString::number(newer->number),
                           diff->summary()));
        printLine(diff->text.isEmpty() ? QStringLiteral("(identical compiled output)")
                                      : diff->text);
        return static_cast<int>(ExitCode::Success);
    }

    if (action == QStringLiteral("restore")) {
        const QString argument = args.value(1);
        const auto revision = findRevision(argument);
        if (!revision) {
            return failure(core::Error(core::ErrorCode::NotFound,
                                       QStringLiteral("unknown revision \"%1\"").arg(argument)));
        }
        if (m_settings.dryRun) {
            printLine(QStringLiteral("would restore revision %1 into the draft")
                          .arg(revision->number));
            return static_cast<int>(ExitCode::Success);
        }
        if (!m_settings.yes) {
            err() << "restoring revision " << revision->number
                  << " replaces the current draft; re-run with --yes to confirm\n";
            err().flush();
            return static_cast<int>(ExitCode::Refused);
        }
        if (const auto status = workspace.restoreRevision(revision->id); !status)
            return failure(status.error());
        printLine(QStringLiteral("restored revision %1 into the draft").arg(revision->number));
        return static_cast<int>(ExitCode::Success);
    }

    return failure(core::Error(core::ErrorCode::InvalidArgument,
                               QStringLiteral("unknown revisions action \"%1\"").arg(action)));
}

int CliRunner::handleLogs(const QStringList &args)
{
    Q_UNUSED(args);
    db::AuditQuery filter;
    filter.limit = 200;
    const auto events = m_workspace->audit().query(filter);
    if (!events)
        return failure(events.error());
    if (m_settings.json) {
        QJsonArray array;
        for (const domain::AuditEvent &event : *events)
            array.append(event.toJson());
        printJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("events"), array}});
        return static_cast<int>(ExitCode::Success);
    }
    for (const domain::AuditEvent &event : *events) {
        printLine(QStringLiteral("%1 %2 %3.%4 %5 (%6)")
                      .arg(event.timestamp.toString(Qt::ISODate), event.outcome,
                           event.category, event.action, event.target, event.actor));
    }
    return static_cast<int>(ExitCode::Success);
}

int CliRunner::handleExport(const QStringList &args)
{
    Q_UNUSED(args);
    const QString format = optionValue(QStringLiteral("format"));
    application::Workspace &workspace = *m_workspace;
    QJsonArray objects;
    for (const domain::NetworkObject &object : workspace.objectList())
        objects.append(object.toJson());
    QJsonArray policies;
    for (const db::PolicySummary &summary : workspace.policySummaries()) {
        const auto policy = workspace.policies().load(summary.id);
        if (policy)
            policies.append(policy->toJson());
    }
    QJsonArray nodes;
    for (const domain::Node &node : workspace.nodeList())
        nodes.append(node.toJson());

    const QJsonObject root{
        {QStringLiteral("format"), QStringLiteral("wulfwall-configuration")},
        {QStringLiteral("version"), 1},
        {QStringLiteral("exportedAt"), QDateTime::currentDateTimeUtc().toString(Qt::ISODate)},
        {QStringLiteral("objects"), objects},
        {QStringLiteral("policies"), policies},
        {QStringLiteral("nodes"), nodes},
    };
    Q_UNUSED(format);
    out() << QString::fromUtf8(QJsonDocument(root).toJson(QJsonDocument::Indented));
    out().flush();
    return static_cast<int>(ExitCode::Success);
}

int CliRunner::handleImport(const QStringList &args)
{
    const QString path = args.isEmpty() ? QString() : args.first();
    if (path.isEmpty())
        return failure(core::Error(core::ErrorCode::InvalidArgument,
                                   QStringLiteral("import requires a file path")));
    const auto verified = core::Paths::verifyPrivateFile(path, QStringLiteral("import"));
    if (!verified)
        return failure(verified.error());
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly))
        return failure(core::Error(core::ErrorCode::IoFailure, file.errorString(), path));
    const QByteArray document = file.readAll();
    file.close();

    application::ConfigurationImport importer(*m_workspace);
    const auto summary = importer.run(document, m_settings.dryRun);
    if (!summary)
        return failure(summary.error());
    if (m_settings.dryRun) {
        printLine(QStringLiteral("dry run: would import %1").arg(summary->summaryLine()));
        return static_cast<int>(ExitCode::Success);
    }
    if (m_settings.json) {
        printJson(QJsonObject{{QStringLiteral("ok"), true},
                              {QStringLiteral("objects"), summary->objects},
                              {QStringLiteral("policies"), summary->policies},
                              {QStringLiteral("rules"), summary->rules}});
    } else {
        printLine(QStringLiteral("imported %1 from %2").arg(summary->summaryLine(), path));
    }
    m_workspace->recordAudit(QStringLiteral("configuration"), QStringLiteral("configuration.import"),
                             path, QString::fromLatin1(domain::audit::OutcomeOk),
                             summary->summaryLine());
    return static_cast<int>(ExitCode::Success);
}

int CliRunner::handleDatabase(const QStringList &args)
{
    const QString action = args.isEmpty() ? QStringLiteral("backup") : args.first();
    if (action == QStringLiteral("backup")) {
        const QString target = core::Paths::artifactsDir() + QStringLiteral("/database-")
            + QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss"))
            + QStringLiteral(".wwdb");
        if (m_settings.dryRun) {
            printLine(QStringLiteral("would back up to %1").arg(target));
            return static_cast<int>(ExitCode::Success);
        }
        if (const auto status = m_workspace->database().backupTo(target); !status)
            return failure(status.error());
        printLine(QStringLiteral("database backed up to %1").arg(target));
        return static_cast<int>(ExitCode::Success);
    }
    if (action == QStringLiteral("check")) {
        if (const auto status = m_workspace->database().integrityCheck(); !status)
            return failure(status.error());
        printLine(QStringLiteral("integrity check: ok (schema version %1)")
                      .arg(m_workspace->database().schemaVersion()));
        return static_cast<int>(ExitCode::Success);
    }
    if (action == QStringLiteral("reset-demo")) {
        if (m_settings.dryRun) {
            printLine(QStringLiteral("would remove the demonstration environment"));
            return static_cast<int>(ExitCode::Success);
        }
        if (const auto status = application::seed::removeDemoData(*m_workspace); !status)
            return failure(status.error());
        printLine(QStringLiteral("demonstration environment removed"));
        return static_cast<int>(ExitCode::Success);
    }
    return failure(core::Error(core::ErrorCode::InvalidArgument,
                               QStringLiteral("unknown database action \"%1\"").arg(action)));
}

int CliRunner::handleGui()
{
    const QString executable = QStandardPaths::findExecutable(QStringLiteral("wulfwall-gui"));
    if (executable.isEmpty()) {
        return failure(core::Error(core::ErrorCode::NotFound,
                                   QStringLiteral("wulfwall-gui was not found in PATH; build with "
                                                  "-DWULFWALL_BUILD_GUI=ON")));
    }
    QStringList arguments;
    arguments << QStringLiteral("--db") << m_settings.databasePath;
    if (!QProcess::startDetached(executable, arguments)) {
        return failure(core::Error(core::ErrorCode::TransportFailure,
                                   QStringLiteral("cannot start the graphical frontend")));
    }
    printLine(QStringLiteral("started wulfwall-gui"));
    return static_cast<int>(ExitCode::Success);
}

} // namespace ww::cli
