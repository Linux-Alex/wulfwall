// Wulfwall — identifier helpers.
// SPDX-License-Identifier: MIT
#pragma once

#include <QString>
#include <QUuid>

#include <optional>

namespace ww::core {

/// Stable identifier for every persistent entity. Wulfwall uses UUIDs (not row
/// ids) as object references so that policies survive import/export and so that
/// rules reference object *definitions* rather than copies of their content.
using Uuid = QUuid;

[[nodiscard]] inline Uuid newUuid() { return QUuid::createUuid(); }

/// Canonical text form: 8-4-4-4-12, lower case, no braces. This is exactly the
/// form stored in SQLite and emitted by the CLI.
[[nodiscard]] inline QString uuidToString(const Uuid &id)
{
    return id.toString(QUuid::WithoutBraces).toLower();
}

[[nodiscard]] inline std::optional<Uuid> uuidFromString(const QString &text)
{
    const QUuid id = QUuid::fromString(text.trimmed());
    if (id.isNull())
        return std::nullopt;
    return id;
}

[[nodiscard]] inline Uuid uuidFromStringOrNil(const QString &text)
{
    const auto parsed = uuidFromString(text);
    return parsed.value_or(Uuid{});
}

[[nodiscard]] inline bool isNilUuid(const Uuid &id) { return id.isNull(); }

} // namespace ww::core
