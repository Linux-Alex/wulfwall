// Wulfwall — command line frontend.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"

#include <QHash>
#include <QJsonObject>
#include <QString>
#include <QStringList>

#include <memory>

namespace ww::application {
class Workspace;
}

namespace ww::cli {

/// Exit codes are part of the CLI contract and are documented in
/// docs/CLI_REFERENCE.md.
enum class ExitCode : int {
    Success = 0,
    Failure = 1,
    Usage = 2,
    ValidationFailed = 3,
    NotFound = 4,
    Conflict = 5,
    Refused = 6,
};

class CliRunner {
public:
    CliRunner();
    ~CliRunner();

    /// Parses the application arguments already installed by the caller.
    int run();

private:
    struct Settings {
        QString databasePath;
        QString actor;
        bool json{false};
        bool verbose{false};
        bool quiet{false};
        bool dryRun{false};
        bool yes{false};
        bool noSeed{false};
    };

    [[nodiscard]] core::Status openWorkspace();
    void closeWorkspace();

    int handleStatus();
    int handleNodes(const QStringList &args);
    int handleObjects(const QStringList &args);
    int handleGroups(const QStringList &args);
    int handlePolicy(const QStringList &args);
    int handleDiscover(const QStringList &args);
    int handleDeploy(const QStringList &args);
    int handleBootstrap(const QStringList &args);
    int handleRevisions(const QStringList &args);
    int handleLogs(const QStringList &args);
    int handleExport(const QStringList &args);
    int handleImport(const QStringList &args);
    int handleDatabase(const QStringList &args);
    int handleGui();

    void printJson(const QJsonObject &object) const;
    void printLine(const QString &line) const;
    void printError(const core::Error &error) const;
    [[nodiscard]] int failure(const core::Error &error) const;

    /// Values of the registered command options, filled once in run(). Command
    /// handlers look options up here instead of parsing the remaining argv.
    [[nodiscard]] QString optionValue(const QString &name) const;

    Settings m_settings;
    QHash<QString, QString> m_optionValues;
    std::unique_ptr<application::Workspace> m_workspace;
};

} // namespace ww::cli