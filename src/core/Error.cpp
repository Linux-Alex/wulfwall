// Wulfwall — structured error handling.
// SPDX-License-Identifier: MIT
#include "core/Error.h"

#include <QJsonArray>

namespace ww::core {

QString errorCodeName(ErrorCode code)
{
    switch (code) {
    case ErrorCode::Ok: return QStringLiteral("ok");
    case ErrorCode::Cancelled: return QStringLiteral("cancelled");
    case ErrorCode::Timeout: return QStringLiteral("timeout");
    case ErrorCode::NotFound: return QStringLiteral("not_found");
    case ErrorCode::AlreadyExists: return QStringLiteral("already_exists");
    case ErrorCode::InvalidArgument: return QStringLiteral("invalid_argument");
    case ErrorCode::ParseFailure: return QStringLiteral("parse_failure");
    case ErrorCode::ValidationFailure: return QStringLiteral("validation_failure");
    case ErrorCode::Unsupported: return QStringLiteral("unsupported");
    case ErrorCode::Conflict: return QStringLiteral("conflict");
    case ErrorCode::Locked: return QStringLiteral("locked");
    case ErrorCode::PermissionDenied: return QStringLiteral("permission_denied");
    case ErrorCode::IoFailure: return QStringLiteral("io_failure");
    case ErrorCode::DatabaseFailure: return QStringLiteral("database_failure");
    case ErrorCode::TransportFailure: return QStringLiteral("transport_failure");
    case ErrorCode::AuthenticationFailure: return QStringLiteral("authentication_failure");
    case ErrorCode::HostKeyFailure: return QStringLiteral("host_key_failure");
    case ErrorCode::BackendFailure: return QStringLiteral("backend_failure");
    case ErrorCode::DeploymentFailure: return QStringLiteral("deployment_failure");
    case ErrorCode::RollbackFailure: return QStringLiteral("rollback_failure");
    case ErrorCode::Internal: return QStringLiteral("internal");
    }
    return QStringLiteral("internal");
}

bool isCritical(ErrorCode code) noexcept
{
    return code == ErrorCode::RollbackFailure || code == ErrorCode::DeploymentFailure
        || code == ErrorCode::HostKeyFailure;
}

Error &Error::withDetail(QString detail)
{
    m_details.append(std::move(detail));
    return *this;
}

Error &Error::inContext(QString context)
{
    if (m_context.isEmpty())
        m_context = std::move(context);
    return *this;
}

Error Error::withContext(QString context) const
{
    Error copy = *this;
    copy.inContext(std::move(context));
    return copy;
}

QString Error::toString() const
{
    if (m_context.isEmpty())
        return m_message;
    return m_context + QStringLiteral(": ") + m_message;
}

QJsonObject Error::toJson() const
{
    QJsonObject obj{
        {QStringLiteral("code"), errorCodeName(m_code)},
        {QStringLiteral("message"), m_message},
    };
    if (!m_context.isEmpty())
        obj.insert(QStringLiteral("context"), m_context);
    if (!m_details.isEmpty()) {
        QJsonArray arr;
        for (const QString &line : m_details)
            arr.append(line);
        obj.insert(QStringLiteral("details"), arr);
    }
    return obj;
}

} // namespace ww::core
