// Wulfwall — validation findings.
// SPDX-License-Identifier: MIT
#include "validation/ValidationReport.h"

#include <QJsonArray>

namespace ww::validation {

QJsonObject ValidationIssue::toJson() const
{
    QJsonObject obj{
        {QStringLiteral("severity"), domain::severityTable.keyOf(static_cast<int>(severity))},
        {QStringLiteral("code"), code},
        {QStringLiteral("message"), message},
    };
    if (!ruleId.isNull())
        obj.insert(QStringLiteral("ruleId"), core::uuidToString(ruleId));
    if (!objectId.isNull())
        obj.insert(QStringLiteral("objectId"), core::uuidToString(objectId));
    if (!policyId.isNull())
        obj.insert(QStringLiteral("policyId"), core::uuidToString(policyId));
    if (ruleNumber > 0)
        obj.insert(QStringLiteral("ruleNumber"), ruleNumber);
    if (!hint.isEmpty())
        obj.insert(QStringLiteral("hint"), hint);
    return obj;
}

void ValidationReport::add(ValidationIssue issue) { m_issues.append(std::move(issue)); }

void ValidationReport::append(const ValidationReport &other) { m_issues += other.m_issues; }

int ValidationReport::count(domain::Severity severity) const
{
    int total = 0;
    for (const ValidationIssue &issue : m_issues) {
        if (issue.severity == severity)
            ++total;
    }
    return total;
}

int ValidationReport::errorCount() const { return count(domain::Severity::Error); }

int ValidationReport::warningCount() const { return count(domain::Severity::Warning); }

bool ValidationReport::blocksDeployment() const
{
    return errorCount() > 0 || count(domain::Severity::Critical) > 0;
}

QVector<ValidationIssue> ValidationReport::forRule(const core::Uuid &ruleId) const
{
    QVector<ValidationIssue> out;
    for (const ValidationIssue &issue : m_issues) {
        if (issue.ruleId == ruleId)
            out.append(issue);
    }
    return out;
}

QVector<ValidationIssue> ValidationReport::forObject(const core::Uuid &objectId) const
{
    QVector<ValidationIssue> out;
    for (const ValidationIssue &issue : m_issues) {
        if (issue.objectId == objectId)
            out.append(issue);
    }
    return out;
}

domain::Severity ValidationReport::worstSeverityForRule(const core::Uuid &ruleId) const
{
    domain::Severity worst = domain::Severity::Info;
    bool found = false;
    for (const ValidationIssue &issue : m_issues) {
        if (issue.ruleId != ruleId)
            continue;
        if (!found || static_cast<int>(issue.severity) > static_cast<int>(worst))
            worst = issue.severity;
        found = true;
    }
    if (!found)
        return worst;
    return worst;
}

QString ValidationReport::summaryLine() const
{
    const int errors = errorCount();
    const int warnings = warningCount();
    const int infos = count(domain::Severity::Info);
    const int criticals = count(domain::Severity::Critical);
    if (m_issues.isEmpty())
        return QStringLiteral("No validation findings");
    return QStringLiteral("%1 critical, %2 error(s), %3 warning(s), %4 note(s)")
        .arg(criticals)
        .arg(errors)
        .arg(warnings)
        .arg(infos);
}

QJsonObject ValidationReport::toJson() const
{
    QJsonArray array;
    for (const ValidationIssue &issue : m_issues)
        array.append(issue.toJson());
    return QJsonObject{
        {QStringLiteral("errors"), errorCount()},
        {QStringLiteral("warnings"), warningCount()},
        {QStringLiteral("critical"), count(domain::Severity::Critical)},
        {QStringLiteral("blocksDeployment"), blocksDeployment()},
        {QStringLiteral("issues"), array},
    };
}

} // namespace ww::validation
