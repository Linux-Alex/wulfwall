// Wulfwall — validation findings.
//
// A finding always carries a stable code so that tests, documentation and the
// GUI can refer to the same condition without depending on message text.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Ids.h"
#include "domain/Enums.h"

#include <QJsonObject>
#include <QString>
#include <QVector>

namespace ww::validation {

/// Stable identifiers for validation findings.
namespace codes {
inline constexpr const char *MissingObject = "object.missing";
inline constexpr const char *InvalidObjectValue = "object.invalid_value";
inline constexpr const char *EmptyGroup = "object.empty_group";
inline constexpr const char *GroupCycle = "object.group_cycle";
inline constexpr const char *UnresolvedDynamic = "object.unresolved_dynamic";
inline constexpr const char *WrongFieldObject = "rule.wrong_field_object";
inline constexpr const char *WrongNodeObject = "object.wrong_node";
inline constexpr const char *UnnamedRule = "rule.unnamed";
inline constexpr const char *DuplicateRule = "rule.duplicate";
inline constexpr const char *ShadowedRule = "rule.shadowed";
inline constexpr const char *UnreachableRule = "rule.unreachable";
inline constexpr const char *DisabledRuleBetween = "rule.disabled_in_sequence";
inline constexpr const char *AddressFamilyMismatch = "rule.address_family_mismatch";
inline constexpr const char *NoAddresses = "rule.no_addresses";
inline constexpr const char *SshExposure = "security.ssh_exposure";
inline constexpr const char *SshLockout = "security.ssh_lockout";
inline constexpr const char *PublicExposure = "security.public_exposure";
inline constexpr const char *DockerBypass = "docker.published_port_bypass";
inline constexpr const char *BackendUnsupported = "backend.unsupported";
inline constexpr const char *NatConflict = "nat.conflict";
inline constexpr const char *NoLoggedDeny = "policy.no_logged_deny";
} // namespace codes

struct ValidationIssue {
    domain::Severity severity{domain::Severity::Warning};
    QString code;
    QString message;
    /// Context: at least one of these is set for rule/object findings.
    core::Uuid policyId;
    core::Uuid sectionId;
    core::Uuid ruleId;
    core::Uuid objectId;
    int ruleNumber{0};
    /// Concrete suggestion shown in the validation panel.
    QString hint;

    [[nodiscard]] QJsonObject toJson() const;
};

class ValidationReport {
public:
    ValidationReport() = default;

    void add(ValidationIssue issue);
    void append(const ValidationReport &other);

    [[nodiscard]] const QVector<ValidationIssue> &issues() const { return m_issues; }
    [[nodiscard]] bool isEmpty() const { return m_issues.isEmpty(); }
    [[nodiscard]] int count(domain::Severity severity) const;
    [[nodiscard]] int errorCount() const;
    [[nodiscard]] int warningCount() const;
    [[nodiscard]] bool hasErrors() const { return errorCount() > 0; }
    /// True when deployment must be refused (errors or critical findings).
    [[nodiscard]] bool blocksDeployment() const;
    [[nodiscard]] QVector<ValidationIssue> forRule(const core::Uuid &ruleId) const;
    [[nodiscard]] QVector<ValidationIssue> forObject(const core::Uuid &objectId) const;
    /// Highest severity affecting a rule, used by the editor's status column.
    [[nodiscard]] domain::Severity worstSeverityForRule(const core::Uuid &ruleId) const;

    [[nodiscard]] QString summaryLine() const;
    [[nodiscard]] QJsonObject toJson() const;

private:
    QVector<ValidationIssue> m_issues;
};

} // namespace ww::validation
