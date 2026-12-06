// Wulfwall — audit trail.
//
// Every state change that matters for accountability produces an audit event:
// object edits, policy edits, validation runs, revocations, deployment stages,
// rollbacks and authentication outcomes. Events never contain credentials.
// SPDX-License-Identifier: MIT
#pragma once

#include <QDateTime>
#include <QJsonObject>
#include <QString>

namespace ww::domain {

struct AuditEvent {
    qint64 id{0};
    QDateTime timestamp;
    QString actor;      ///< OS user or "system"
    QString category;   ///< policy | object | node | deployment | discovery | auth | database
    QString action;     ///< dotted verb, e.g. "rule.create"
    QString target;     ///< human readable subject
    QString outcome;    ///< "ok" | "failed" | "denied"
    QString detail;

    [[nodiscard]] QJsonObject toJson() const;
};

/// Well-known categories, so call sites cannot drift.
namespace audit {
inline constexpr const char *CategoryPolicy = "policy";
inline constexpr const char *CategoryObject = "object";
inline constexpr const char *CategoryNode = "node";
inline constexpr const char *CategoryDeployment = "deployment";
inline constexpr const char *CategoryDiscovery = "discovery";
inline constexpr const char *CategoryAuth = "auth";
inline constexpr const char *CategoryDatabase = "database";
inline constexpr const char *OutcomeOk = "ok";
inline constexpr const char *OutcomeFailed = "failed";
inline constexpr const char *OutcomeDenied = "denied";
} // namespace audit

} // namespace ww::domain
