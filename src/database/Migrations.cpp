// Wulfwall — versioned database migrations.
// SPDX-License-Identifier: MIT
#include "database/Migrations.h"

#include "core/Logging.h"
#include "database/Database.h"

#include <QSqlError>
#include <QSqlQuery>

namespace ww::db::migrations {
namespace {

const QString kMetaTableSql = QStringLiteral(
    "CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL)");

core::Status ensureMetaTable(Database &database)
{
    return database.exec(kMetaTableSql, QStringLiteral("create schema_meta"));
}

core::Status readVersion(Database &database, int &version)
{
    version = 0;
    auto query = database.prepare(QStringLiteral("SELECT value FROM schema_meta WHERE key = 'version'"),
                                 QStringLiteral("read schema version"));
    if (!query)
        return std::unexpected(query.error());
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("read schema version")));
    if ((*query)->next())
        version = (*query)->value(0).toInt();
    return core::okStatus();
}

core::Status writeVersion(Database &database, int version)
{
    auto query = database.prepare(
        QStringLiteral("INSERT INTO schema_meta(key, value) VALUES('version', :version) "
                       "ON CONFLICT(key) DO UPDATE SET value = excluded.value"),
        QStringLiteral("write schema version"));
    if (!query)
        return std::unexpected(query.error());
    (*query)->bindValue(QStringLiteral(":version"), QString::number(version));
    if (!(*query)->exec())
        return std::unexpected(queryError(**query, QStringLiteral("write schema version")));
    return core::okStatus();
}

} // namespace

QVector<Migration> all()
{
    static const QVector<Migration> migrations = {
        Migration{1, QStringLiteral("baseline schema"), v1SchemaStatements()},
    };
    return migrations;
}

int latestVersion()
{
    return all().isEmpty() ? 0 : all().last().version;
}

core::Status apply(Database &database)
{
    if (database.isReadOnly()) {
        int version = 0;
        if (auto status = ensureMetaTable(database); !status)
            return status;
        if (auto status = readVersion(database, version); !status)
            return status;
        if (version < latestVersion()) {
            return core::fail(core::ErrorCode::DatabaseFailure,
                              QStringLiteral("database schema is version %1 but %2 is required; "
                                             "open it read-write once to migrate")
                                  .arg(version)
                                  .arg(latestVersion()));
        }
        return core::okStatus();
    }

    if (auto status = ensureMetaTable(database); !status)
        return status;

    int current = 0;
    if (auto status = readVersion(database, current); !status)
        return status;

    if (current > latestVersion()) {
        return core::fail(core::ErrorCode::DatabaseFailure,
                          QStringLiteral("database schema version %1 is newer than this build (%2)")
                              .arg(current)
                              .arg(latestVersion()));
    }

    for (const Migration &migration : all()) {
        if (migration.version <= current)
            continue;
        qCInfo(lcDb) << "applying migration" << migration.version << migration.name;
        Transaction transaction(database);
        if (!transaction.startedSuccessfully())
            return std::unexpected(transaction.startError());
        for (const QString &statement : migration.statements) {
            const auto status = database.exec(statement, QStringLiteral("migration %1").arg(migration.version));
            if (!status) {
                transaction.rollback();
                return std::unexpected(status.error());
            }
        }
        if (auto status = writeVersion(database, migration.version); !status) {
            transaction.rollback();
            return status;
        }
        if (auto status = transaction.commit(); !status)
            return status;
        current = migration.version;
    }
    return core::okStatus();
}

} // namespace ww::db::migrations
