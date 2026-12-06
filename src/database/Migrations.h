// Wulfwall — versioned database migrations.
//
// Migrations are append-only: an existing version's statements are never edited,
// because a database somewhere has already run them. The latest version is
// recorded in schema_meta and every frontend migrates on open.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"

#include <QString>
#include <QStringList>
#include <QVector>

namespace ww::db {
class Database;
namespace migrations {

/// One migration step: a set of statements applied atomically.
struct Migration {
    int version{0};
    QString name;
    QStringList statements;
};

/// Version the current binary expects.
[[nodiscard]] int latestVersion();

/// Every migration in ascending version order.
[[nodiscard]] QVector<Migration> all();

/// Statements that create the baseline schema (version 1).
[[nodiscard]] QStringList v1SchemaStatements();

/// Apply all migrations newer than the stored version. Each step runs in its own
/// transaction, so an interrupted upgrade leaves the previous version intact.
[[nodiscard]] core::Status apply(Database &database);

} // namespace migrations
} // namespace ww::db
