// Wulfwall — SQLite connection, pragmas and transactions.
// SPDX-License-Identifier: MIT
#include "database/Database.h"

#include "core/Logging.h"
#include "core/Paths.h"
#include "database/Migrations.h"

#include <QFile>
#include <QFileInfo>

#include <algorithm>
#include <QSqlError>
#include <QSqlRecord>
#include <QVariant>

namespace ww::db {
namespace {

const QString kContext = QStringLiteral("Database");

QString connectionNameFor(const QString &path)
{
    // One connection per Database instance; the file name is embedded so that
    // Qt's own warnings stay readable when several connections are open.
    return QStringLiteral("wulfwall-%1-%2")
        .arg(QFileInfo(path).fileName(),
             QUuid::createUuid().toString(QUuid::WithoutBraces).left(8));
}

} // namespace

core::Error queryError(const QSqlQuery &query, const QString &context)
{
    // QSqlError::text() is empty for several driver-level failures, so combine the
    // database, driver and generic texts and never report an empty message.
    const QSqlError sqlError = query.lastError();
    QString message = sqlError.text().trimmed();
    if (message.isEmpty()) {
        const QString databaseText = sqlError.databaseText().trimmed();
        const QString driverText = sqlError.driverText().trimmed();
        if (!databaseText.isEmpty() && !driverText.isEmpty())
            message = databaseText + QStringLiteral(" (") + driverText + QLatin1Char(')');
        else
            message = databaseText.isEmpty() ? driverText : databaseText;
    }
    if (message.isEmpty())
        message = QStringLiteral("SQLite reported an unspecified failure");
    core::Error error(core::ErrorCode::DatabaseFailure, message, context);
    const QString sql = query.lastQuery();
    if (!sql.isEmpty())
        error.withDetail(QStringLiteral("statement: ") + sql.simplified().left(200));
    return error;
}

core::Error databaseError(const QSqlDatabase &database, const QString &context)
{
    return core::Error(core::ErrorCode::DatabaseFailure, database.lastError().text(), context);
}

Database::Database(QString connectionName, QString path, bool readOnly)
    : m_connectionName(std::move(connectionName)), m_path(std::move(path)), m_readOnly(readOnly)
{
}

Database::~Database()
{
    if (m_open) {
        {
            QSqlDatabase handle = QSqlDatabase::database(m_connectionName, /*open=*/false);
            if (handle.isValid())
                handle.close();
        }
        QSqlDatabase::removeDatabase(m_connectionName);
    }
}

Database::Database(Database &&other) noexcept
    : m_connectionName(std::move(other.m_connectionName)),
      m_path(std::move(other.m_path)),
      m_readOnly(other.m_readOnly),
      m_open(other.m_open)
{
    other.m_open = false;
    other.m_connectionName.clear();
}

Database &Database::operator=(Database &&other) noexcept
{
    if (this == &other)
        return *this;
    if (m_open) {
        {
            QSqlDatabase handle = QSqlDatabase::database(m_connectionName, /*open=*/false);
            if (handle.isValid())
                handle.close();
        }
        QSqlDatabase::removeDatabase(m_connectionName);
    }
    m_connectionName = std::move(other.m_connectionName);
    m_path = std::move(other.m_path);
    m_readOnly = other.m_readOnly;
    m_open = other.m_open;
    other.m_open = false;
    other.m_connectionName.clear();
    return *this;
}

core::Result<std::unique_ptr<Database>> Database::open(const Options &options)
{
    if (options.path.trimmed().isEmpty())
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("no database path given"), kContext);

    const QFileInfo info(options.path);
    if (!options.readOnly) {
        const QString dir = info.absolutePath();
        const auto dirStatus = core::Paths::ensurePrivateDir(dir, QStringLiteral("Wulfwall data directory"));
        if (!dirStatus)
            return std::unexpected(dirStatus.error());
        if (!info.exists() && !options.createIfMissing) {
            return core::fail(core::ErrorCode::NotFound, QStringLiteral("database file does not exist"),
                              options.path);
        }
    } else if (!info.exists()) {
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("database file does not exist"),
                          options.path);
    }

    std::unique_ptr<Database> database(
        new Database(connectionNameFor(info.fileName()), info.absoluteFilePath(), options.readOnly));

    QSqlDatabase handle = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), database->m_connectionName);
    handle.setDatabaseName(database->m_path);
    if (options.readOnly)
        handle.setConnectOptions(QStringLiteral("QSQLITE_OPEN_READONLY"));

    if (!handle.open()) {
        return std::unexpected(databaseError(handle, QStringLiteral("cannot open %1").arg(database->m_path)));
    }
    database->m_open = true;

    // Pragmas. foreign_keys must be enabled per connection; WAL gives readers
    // concurrency with a single writer, which is exactly the GUI/CLI/TUI model.
    if (!options.readOnly) {
        const auto execPragma = [&handle](const QString &sql) -> core::Status {
            QSqlQuery query(handle);
            if (!query.exec(sql)) {
                return std::unexpected(queryError(query, QStringLiteral("pragma failed")));
            }
            return core::okStatus();
        };
        if (auto status = execPragma(QStringLiteral("PRAGMA journal_mode=WAL")); !status)
            return std::unexpected(status.error());
        if (auto status = execPragma(QStringLiteral("PRAGMA synchronous=NORMAL")); !status)
            return std::unexpected(status.error());
    }
    {
        QSqlQuery query(handle);
        if (!query.exec(QStringLiteral("PRAGMA foreign_keys=ON")))
            return std::unexpected(queryError(query, QStringLiteral("cannot enable foreign keys")));
        // SQLite does not accept bound parameters in PRAGMA statements, so the
        // (already integer-typed) timeout is formatted directly.
        const int timeoutMs = std::clamp(options.busyTimeoutMs, 100, 600000);
        if (!query.exec(QStringLiteral("PRAGMA busy_timeout=%1").arg(timeoutMs)))
            return std::unexpected(queryError(query, QStringLiteral("cannot set busy timeout")));
        if (!query.exec(QStringLiteral("PRAGMA temp_store=MEMORY")))
            return std::unexpected(queryError(query, QStringLiteral("cannot set temp_store")));
    }

    if (options.migrate && !options.readOnly) {
        const auto status = database->migrate();
        if (!status) {
            return std::unexpected(status.error().withContext(database->m_path));
        }
    }

    qCDebug(lcDb) << "opened database" << database->m_path
                  << (options.readOnly ? "(read-only)" : "(read-write)");
    return database;
}

QSqlDatabase Database::handle() const
{
    return QSqlDatabase::database(m_connectionName, /*open=*/false);
}

int Database::schemaVersion()
{
    QSqlQuery query(handle());
    if (!query.exec(QStringLiteral("SELECT value FROM schema_meta WHERE key = 'version'")))
        return 0;
    if (!query.next())
        return 0;
    return query.value(0).toInt();
}

core::Status Database::beginImmediate()
{
    QSqlQuery query(handle());
    // IMMEDIATE takes the write lock up front so that two writers cannot both
    // decide a change is safe and then conflict at commit time.
    if (!query.exec(QStringLiteral("BEGIN IMMEDIATE")))
        return std::unexpected(queryError(query, QStringLiteral("cannot begin transaction")));
    return core::okStatus();
}

core::Result<std::unique_ptr<QSqlQuery>> Database::prepare(const QString &sql, const QString &context) const
{
    auto query = std::make_unique<QSqlQuery>(handle());
    query->setForwardOnly(true);
    if (!query->prepare(sql)) {
        const QString where = context.isEmpty() ? QStringLiteral("prepare") : context;
        return std::unexpected(queryError(*query, where));
    }
    return query;
}

core::Status Database::exec(const QString &sql, const QString &context) const
{
    QSqlQuery query(handle());
    if (!query.exec(sql)) {
        const QString where = context.isEmpty() ? QStringLiteral("execute") : context;
        return std::unexpected(queryError(query, where));
    }
    return core::okStatus();
}

core::Status Database::checkpoint()
{
    return exec(QStringLiteral("PRAGMA wal_checkpoint(TRUNCATE)"), QStringLiteral("wal checkpoint"));
}

core::Status Database::backupTo(const QString &targetPath)
{
    if (targetPath.trimmed().isEmpty())
        return core::fail(core::ErrorCode::InvalidArgument, QStringLiteral("no backup target given"));
    const QString dir = QFileInfo(targetPath).absolutePath();
    const auto dirStatus = core::Paths::ensurePrivateDir(dir, QStringLiteral("database backup"));
    if (!dirStatus)
        return dirStatus;
    if (QFileInfo::exists(targetPath)) {
        return core::fail(core::ErrorCode::AlreadyExists,
                          QStringLiteral("backup target already exists"), targetPath);
    }
    // VACUUM INTO produces a consistent copy without blocking readers.
    const QString escaped = QString(targetPath).replace(QLatin1Char('\''), QStringLiteral("''"));
    QSqlQuery query(handle());
    if (!query.exec(QStringLiteral("VACUUM INTO '%1'").arg(escaped))) {
        return std::unexpected(queryError(query, QStringLiteral("database backup")));
    }
    if (!QFile::setPermissions(targetPath,
                               QFile::ReadOwner | QFile::WriteOwner)) {
        return core::fail(core::ErrorCode::IoFailure,
                          QStringLiteral("cannot restrict backup permissions"), targetPath);
    }
    return core::okStatus();
}

core::Status Database::integrityCheck()
{
    QSqlQuery query(handle());
    if (!query.exec(QStringLiteral("PRAGMA integrity_check")))
        return std::unexpected(queryError(query, QStringLiteral("integrity check")));
    QStringList problems;
    while (query.next()) {
        const QString line = query.value(0).toString();
        if (line.compare(QStringLiteral("ok"), Qt::CaseInsensitive) != 0)
            problems.append(line);
    }
    if (!problems.isEmpty()) {
        return core::fail(core::ErrorCode::DatabaseFailure,
                          QStringLiteral("integrity check reported problems: %1")
                              .arg(problems.join(QStringLiteral("; "))));
    }
    return core::okStatus();
}

bool Database::migrationsPending()
{
    return schemaVersion() < migrations::latestVersion();
}

core::Status Database::migrate()
{
    return migrations::apply(*this);
}

Transaction::Transaction(Database &database) : m_database(database)
{
    const auto status = m_database.beginImmediate();
    if (status) {
        m_active = true;
        return;
    }
    m_startError = status.error();
    qCWarning(lcDb) << "cannot start transaction:" << m_startError.toString();
}

Transaction::~Transaction()
{
    if (m_active)
        rollback();
}

core::Status Transaction::commit()
{
    if (!m_active) {
        return core::fail(core::ErrorCode::DatabaseFailure,
                          QStringLiteral("transaction is not active"));
    }
    const auto status = m_database.exec(QStringLiteral("COMMIT"), QStringLiteral("commit"));
    if (!status) {
        rollback();
        return status;
    }
    m_active = false;
    return core::okStatus();
}

void Transaction::rollback() noexcept
{
    if (!m_active)
        return;
    const auto status = m_database.exec(QStringLiteral("ROLLBACK"), QStringLiteral("rollback"));
    if (!status)
        qCWarning(lcDb) << "rollback failed:" << status.error().toString();
    m_active = false;
}

} // namespace ww::db
