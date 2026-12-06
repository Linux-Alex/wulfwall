// Wulfwall — helpers shared by every repository.
// SPDX-License-Identifier: MIT
#include "database/RowMapping.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QVariant>

namespace ww::db {

QString encodeStringList(const QStringList &values)
{
    QJsonArray array;
    for (const QString &value : values)
        array.append(value);
    return QString::fromUtf8(QJsonDocument(array).toJson(QJsonDocument::Compact));
}

QStringList decodeStringList(const QString &json)
{
    QStringList out;
    if (json.isEmpty())
        return out;
    const QJsonDocument doc = QJsonDocument::fromJson(json.toUtf8());
    if (!doc.isArray())
        return out;
    for (const QJsonValue &value : doc.array()) {
        const QString text = value.toString();
        if (!text.isEmpty())
            out.append(text);
    }
    return out;
}

QString encodeUuidList(const QList<core::Uuid> &ids)
{
    QStringList parts;
    parts.reserve(ids.size());
    for (const core::Uuid &id : ids)
        parts.append(core::uuidToString(id));
    QJsonArray array;
    for (const QString &part : parts)
        array.append(part);
    return QString::fromUtf8(QJsonDocument(array).toJson(QJsonDocument::Compact));
}

QList<core::Uuid> decodeUuidList(const QString &json)
{
    QList<core::Uuid> out;
    for (const QString &text : decodeStringList(json)) {
        if (const auto id = core::uuidFromString(text))
            out.append(*id);
    }
    return out;
}

QString encodeJson(const QJsonObject &object)
{
    return QString::fromUtf8(QJsonDocument(object).toJson(QJsonDocument::Compact));
}

QJsonObject decodeJsonObject(const QString &json)
{
    if (json.isEmpty())
        return {};
    QJsonParseError error{};
    const QJsonDocument doc = QJsonDocument::fromJson(json.toUtf8(), &error);
    if (error.error != QJsonParseError::NoError || !doc.isObject())
        return {};
    return doc.object();
}

QString encodeDateTime(const QDateTime &value)
{
    if (!value.isValid())
        return {};
    return value.toUTC().toString(Qt::ISODateWithMs);
}

QDateTime decodeDateTime(const QString &text)
{
    if (text.isEmpty())
        return {};
    return QDateTime::fromString(text, Qt::ISODateWithMs);
}

int encodeBool(bool value) noexcept
{
    return value ? 1 : 0;
}

bool decodeBool(int value) noexcept
{
    return value != 0;
}

} // namespace ww::db
