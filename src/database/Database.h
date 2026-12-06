// Wulfwall — SQLite connection, pragmas and transactions.
//
// One Database instance owns exactly one Qt SQL connection. GUI, TUI and CLI
// each open their own connection, which is safe because every write happens
// inside a BEGIN IMMEDIATE transaction with a busy timeout (see
// docs/DATABASE.md for the concurrency contract).
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"

#include <QSqlDatabase>
#include <QSqlQuery>
#include <QString>

#include <memory>

namespace ww::db {

/// Convert a failed query into a structured error carrying SQLite's message and
/// the failing context. Never includes bound parameter values in the message.
[[nodiscard]] core::Error queryError(const QSqlQuery &query, const QString &context);

/// Convert a failed QSqlDatabase operation into a structured error.
[[nodiscard]] core::Error databaseError(const QSqlDatabase &database, const QString &context);

class Database {
public:
    struct Options {
        QString path;
        bool readOnly{false};
        bool createIfMissing{true};
        int busyTimeoutMs{5000};
        /// Apply pending migrations on open (ignored for read-only connections).
        bool migrate{true};
    };

    ~Database();
    Database(const Database &) = delete;
    Database &operator=(const Database &) = delete;
    Database(Database &&other) noexcept;
    Database &operator=(Database &&other) noexcept;

    /// Open (and by default migrate) a database file. The returned object owns
    /// the connection; closing happens in the destructor.
    [[nodiscard]] static core::Result<std::unique_ptr<Database>> open(const Options &options);

    [[nodiscard]] QSqlDatabase handle() const;
    [[nodiscard]] QString path() const { return m_path; }
    [[nodiscard]] QString connectionName() const { return m_connectionName; }
    [[nodiscard]] bool isReadOnly() const { return m_readOnly; }

    /// Current schema version (0 when the database has never been migrated).
    [[nodiscard]] int schemaVersion();

    /// Begin an immediate write transaction. Fails when another process holds
    /// the write lock longer than the busy timeout.
    [[nodiscard]] core::Status beginImmediate();

    /// Prepare a statement on this connection.
    [[nodiscard]] core::Result<std::unique_ptr<QSqlQuery>> prepare(const QString &sql,
                                                                  const QString &context = {}) const;

    /// Execute a statement with no result set.
    [[nodiscard]] core::Status exec(const QString &sql, const QString &context = {}) const;

    /// Truncate the WAL back into the main database file.
    [[nodiscard]] core::Status checkpoint();

    /// Online backup to another file (used by "Database backup" in the GUI and by
    /// the pre-deployment safety snapshot).
    [[nodiscard]] core::Status backupTo(const QString &targetPath);

    /// Run SQLite's integrity check; returns an error describing the problems.
    [[nodiscard]] core::Status integrityCheck();

    /// Re-read the schema version and report whether migrations are pending.
    [[nodiscard]] bool migrationsPending();

    /// Apply all pending migrations. Called automatically by open().
    [[nodiscard]] core::Status migrate();

private:
    Database(QString connectionName, QString path, bool readOnly);

    QString m_connectionName;
    QString m_path;
    bool m_readOnly{false};
    bool m_open{false};
};

/// RAII transaction. Rolls back unless commit() was called successfully, so an
/// early return can never leave a half-written policy behind.
class Transaction {
public:
    explicit Transaction(Database &database);
    ~Transaction();

    Transaction(const Transaction &) = delete;
    Transaction &operator=(const Transaction &) = delete;

    [[nodiscard]] core::Status commit();
    void rollback() noexcept;
    [[nodiscard]] bool isActive() const { return m_active; }
    /// Error produced by beginImmediate() when the transaction could not start.
    [[nodiscard]] const core::Error &startError() const { return m_startError; }
    [[nodiscard]] bool startedSuccessfully() const { return m_startError.code() == core::ErrorCode::Ok; }

private:
    Database &m_database;
    bool m_active{false};
    /// Default-constructed Error reports ErrorCode::Internal, so the "no failure"
    /// state must be spelled out explicitly.
    core::Error m_startError{core::ErrorCode::Ok, QString()};
};

} // namespace ww::db
