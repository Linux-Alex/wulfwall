// Wulfwall — structured error handling.
// SPDX-License-Identifier: MIT
#pragma once

#include <QJsonObject>
#include <QString>
#include <QStringList>

#include <expected>

namespace ww::core {

/// Machine-readable failure classification. Every fallible operation in Wulfwall
/// returns one of these so frontends can map failures onto exit codes without
/// parsing human readable text.
enum class ErrorCode {
    Ok = 0,
    Cancelled,             ///< Cancelled by the user, a deadline or shutdown.
    Timeout,               ///< A bounded operation exceeded its deadline.
    NotFound,              ///< A referenced entity does not exist.
    AlreadyExists,         ///< A uniqueness constraint (usually a name) was hit.
    InvalidArgument,       ///< Caller supplied data that cannot be valid.
    ParseFailure,          ///< Untrusted external input could not be parsed.
    ValidationFailure,     ///< A policy or object failed semantic validation.
    Unsupported,           ///< The target backend cannot express the request.
    Conflict,              ///< Optimistic concurrency / drift conflict.
    Locked,                ///< A required deployment or database lock is held.
    PermissionDenied,      ///< Privileges are insufficient for the request.
    IoFailure,             ///< Local file system failure.
    DatabaseFailure,       ///< SQLite failure.
    TransportFailure,      ///< SSH/process transport failure.
    AuthenticationFailure, ///< Credentials or agent refused the session.
    HostKeyFailure,        ///< SSH host key verification failed.
    BackendFailure,        ///< The firewall backend rejected the configuration.
    DeploymentFailure,     ///< A deployment stage failed.
    RollbackFailure,       ///< The rollback path itself failed (critical).
    Internal,              ///< Programming error or unclassified internal fault.
};

/// Stable lower-case identifier, suitable for JSON output and CLI messages.
[[nodiscard]] QString errorCodeName(ErrorCode code);

/// True for failures that require immediate operator attention.
[[nodiscard]] bool isCritical(ErrorCode code) noexcept;

/// A structured, self-describing failure. Copyable and cheap to pass around.
/// Never carries credentials.
class Error {
public:
    Error() = default;

    Error(ErrorCode code, QString message, QString context = {})
        : m_code(code), m_message(std::move(message)), m_context(std::move(context))
    {
    }

    /// Attach a diagnostic line (for example one per failed rule).
    Error &withDetail(QString detail);
    /// Attach a context label when the current one is empty.
    Error &inContext(QString context);
    /// Const overload returning a copy with the context applied.
    [[nodiscard]] Error withContext(QString context) const;

    [[nodiscard]] ErrorCode code() const noexcept { return m_code; }
    [[nodiscard]] QString message() const { return m_message; }
    [[nodiscard]] QString context() const { return m_context; }
    [[nodiscard]] QStringList details() const { return m_details; }
    [[nodiscard]] bool isValid() const noexcept { return m_code != ErrorCode::Ok; }

    /// "context: message", or just "message" when no context is set.
    [[nodiscard]] QString toString() const;
    [[nodiscard]] QJsonObject toJson() const;

private:
    ErrorCode m_code{ErrorCode::Internal};
    QString m_message;
    QString m_context;
    QStringList m_details;
};

/// Result of an operation that produces a value.
template <typename T>
using Result = std::expected<T, Error>;

/// Result of an operation that produces nothing.
using Status = std::expected<void, Error>;

/// Convenience builders that keep call sites short and readable.
[[nodiscard]] inline std::unexpected<Error> fail(ErrorCode code, QString message, QString context = {})
{
    return std::unexpected(Error(code, std::move(message), std::move(context)));
}

[[nodiscard]] inline Status okStatus() noexcept
{
    return Status{};
}

/// Re-wrap a failed status with an extra context label. Used to add "which
/// entity failed" information without losing the original error code.
[[nodiscard]] inline std::unexpected<Error> recontextualise(const Error &error, QString context)
{
    return std::unexpected(error.withContext(std::move(context)));
}

} // namespace ww::core
