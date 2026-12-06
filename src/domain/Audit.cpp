// Wulfwall — audit trail.
// SPDX-License-Identifier: MIT
#include "domain/Audit.h"

namespace ww::domain {

QJsonObject AuditEvent::toJson() const
{
    return QJsonObject{
        {QStringLiteral("id"), static_cast<double>(id)},
        {QStringLiteral("timestamp"), timestamp.toUTC().toString(Qt::ISODateWithMs)},
        {QStringLiteral("actor"), actor},
        {QStringLiteral("category"), category},
        {QStringLiteral("action"), action},
        {QStringLiteral("target"), target},
        {QStringLiteral("outcome"), outcome},
        {QStringLiteral("detail"), detail},
    };
}

} // namespace ww::domain
