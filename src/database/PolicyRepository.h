// Wulfwall — persistence for policies, sections, rules and revisions.
//
// Mutations are deliberately fine grained: the undo system records the inverse
// of a single operation, so each operation must be expressible on its own.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"
#include "database/Database.h"
#include "domain/Policy.h"
#include "domain/Revision.h"

namespace ww::db {

/// Row of the policy list (cheap query, no rule loading).
struct PolicySummary {
    core::Uuid id;
    QString name;
    QString description;
    domain::PolicyKind kind{domain::PolicyKind::Access};
    core::Uuid nodeId;
    QString nodeName;
    domain::RevisionState state{domain::RevisionState::Draft};
    int revisionNumber{0};
    int ruleCount{0};
    QDateTime modifiedAt;
};

class PolicyRepository {
public:
    explicit PolicyRepository(Database &database) : m_database(database) {}

    [[nodiscard]] core::Result<QList<PolicySummary>> listSummaries();
    [[nodiscard]] core::Result<domain::Policy> load(const core::Uuid &policyId);
    [[nodiscard]] core::Result<domain::Policy> findByName(const QString &name);

    [[nodiscard]] core::Status insertPolicy(const domain::Policy &policy);
    [[nodiscard]] core::Status updatePolicyMeta(const domain::Policy &policy);
    [[nodiscard]] core::Status deletePolicy(const core::Uuid &policyId);

    [[nodiscard]] core::Status insertSection(const core::Uuid &policyId, const domain::PolicySection &section);
    [[nodiscard]] core::Status updateSection(const domain::PolicySection &section);
    [[nodiscard]] core::Status deleteSection(const core::Uuid &sectionId);

    /// Insert a rule at a 1-based position inside its section (0 or less appends).
    [[nodiscard]] core::Status insertRule(const core::Uuid &sectionId, const domain::Rule &rule,
                                          int position);
    [[nodiscard]] core::Status updateRule(const domain::Rule &rule);
    [[nodiscard]] core::Status deleteRule(const core::Uuid &ruleId);
    /// Replace one object-reference column of a rule.
    [[nodiscard]] core::Status setRuleField(const core::Uuid &ruleId, domain::RuleField field,
                                            const QList<core::Uuid> &objectIds);
    [[nodiscard]] core::Status setRuleEnabled(const core::Uuid &ruleId, bool enabled);
    [[nodiscard]] core::Status setRuleNat(const core::Uuid &ruleId,
                                          const domain::NatTranslation &nat);
    /// Rewrite the rule order inside one section from an explicit id sequence.
    [[nodiscard]] core::Status renumberRules(const core::Uuid &sectionId,
                                             const QList<core::Uuid> &orderedRuleIds);

    [[nodiscard]] core::Result<QList<domain::RevisionSummary>> listRevisions(const core::Uuid &policyId);
    [[nodiscard]] core::Result<domain::Revision> loadRevision(const core::Uuid &revisionId);
    [[nodiscard]] core::Result<domain::Revision> latestRevision(const core::Uuid &policyId);
    [[nodiscard]] core::Status insertRevision(const domain::Revision &revision);
    [[nodiscard]] core::Status setRevisionState(const core::Uuid &revisionId,
                                                domain::RevisionState state);

    /// Total number of rules referencing an object, across all policies.
    [[nodiscard]] core::Result<int> ruleCountForObject(const core::Uuid &objectId);

private:
    [[nodiscard]] core::Status writeRefs(const core::Uuid &ruleId, const QString &field,
                                         const QList<core::Uuid> &objectIds);

    Database &m_database;
};

} // namespace ww::db
