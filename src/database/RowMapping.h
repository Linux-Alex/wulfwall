// Wulfwall — helpers shared by every repository.
//
// List-valued columns are JSON arrays and every timestamp is ISO-8601 in UTC,
// so a database file stays inspectable with the sqlite3 shell and exports are
// byte-for-byte stable.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Ids.h"

#include <QDateTime>
#include <QJsonObject>
#include <QSqlQuery>
#include <QString>
#include <QStringList>

namespace ww::db {

[[nodiscard]] QString encodeStringList(const QStringList &values);
[[nodiscard]] QStringList decodeStringList(const QString &json);

[[nodiscard]] QString encodeUuidList(const QList<core::Uuid> &ids);
[[nodiscard]] QList<core::Uuid> decodeUuidList(const QString &json);

[[nodiscard]] QString encodeJson(const QJsonObject &object);
[[nodiscard]] QJsonObject decodeJsonObject(const QString &json);

// QDateTime is stored as UTC text; empty input maps to an invalid QDateTime so
// callers can distinguish "never" from "epoch".
[[nodiscard]] QString encodeDateTime(const QDateTime &value);
[[nodiscard]] QDateTime decodeDateTime(const QString &text);

[[nodiscard]] int encodeBool(bool value) noexcept;
[[nodiscard]] bool decodeBool(int value) noexcept;

/// A read-only cursor over the current row of a query, addressed by column name.
/// Using column names (not indexes) keeps the mapping code resilient when a
/// migration adds a column.
class SqlRow {
public:
    explicit SqlRow(const QSqlQuery &query) : m_query(query) {}

    [[nodiscard]] QString text(const char *column) const
    {
        return m_query.value(QLatin1StringView(column)).toString();
    }
    [[nodiscard]] int integer(const char *column, int fallback = 0) const
    {
        const QVariant value = m_query.value(QLatin1StringView(column));
        return value.isNull() ? fallback : value.toInt();
    }
    [[nodiscard]] quint64 u64(const char *column, quint64 fallback = 0) const
    {
        const QVariant value = m_query.value(QLatin1StringView(column));
        return value.isNull() ? fallback : value.toULongLong();
    }
    [[nodiscard]] bool flag(const char *column, bool fallback = false) const
    {
        const QVariant value = m_query.value(QLatin1StringView(column));
        return value.isNull() ? fallback : decodeBool(value.toInt());
    }
    [[nodiscard]] QStringList stringList(const char *column) const
    {
        return decodeStringList(text(column));
    }
    [[nodiscard]] QDateTime dateTime(const char *column) const
    {
        return decodeDateTime(text(column));
    }
    [[nodiscard]] QJsonObject jsonObject(const char *column) const
    {
        return decodeJsonObject(text(column));
    }

private:
    const QSqlQuery &m_query;
};

} // namespace ww::db
