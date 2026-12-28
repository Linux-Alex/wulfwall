// SPDX-License-Identifier: MIT
#pragma once

#include <QList>
#include <QStringList>

#include <optional>

namespace ww::discovery {

struct CaddyfileSite {
    QStringList addresses;
    qsizetype start;
    qsizetype end;
};

/// Locate editable, explicit top-level site blocks in one source document.
[[nodiscard]] std::optional<QList<CaddyfileSite>> caddyfileSites(const QString &source);

} // namespace ww::discovery
