// Wulfwall — access policy, sections and rules.
//
// The policy model is the central domain object of the application. Rules hold
// *references* (UUIDs) to network objects, never copies, so editing an object
// updates every rule that uses it. Sections give the editor its collapsible
// structure and keep rule numbering stable per section.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"
#include "core/Ids.h"
#include "domain/Enums.h"

#include <QDateTime>
#include <QJsonObject>
#include <QString>
#include <QStringList>

namespace ww::domain {

/// Which object-reference column a reference belongs to.
enum class RuleField : int { Source = 0, Destination = 1, Service = 2, Zone = 3 };

[[nodiscard]] QString ruleFieldKey(RuleField field);
[[nodiscard]] QString ruleFieldLabel(RuleField field);

/// NAT translation attached to a rule of a NAT policy.
struct NatTranslation {
    NatKind kind{NatKind::None};
    QList<core::Uuid> translatedSources;
    QList<core::Uuid> translatedDestinations;
    QList<core::Uuid> translatedServices; ///< Port translation, e.g. 8080 -> 80.

    [[nodiscard]] bool isActive() const { return kind != NatKind::None; }
    [[nodiscard]] QJsonObject toJson() const;
    static NatTranslation fromJson(const QJsonObject &json);
};

/// A single policy rule.
class Rule {
public:
    core::Uuid id;
    /// 1-based position within the owning section; maintained by the repository.
    int order{0};
    bool enabled{true};
    QString name;
    QString description;
    QString comment;
    QStringList tags;

    RuleAction action{RuleAction::Allow};
    LogMode logging{LogMode::None};

    QList<core::Uuid> sources;
    QList<core::Uuid> destinations;
    QList<core::Uuid> services;
    QList<core::Uuid> zones;
    core::Uuid scheduleId;

    NatTranslation nat;

    /// Counter read back from the backend during monitoring; never authoritative
    /// for policy decisions.
    quint64 hitCount{0};

    [[nodiscard]] QList<core::Uuid> &field(RuleField which);
    [[nodiscard]] const QList<core::Uuid> &field(RuleField which) const;

    /// Structural validation: at least one source, destination and service, and
    /// no duplicate references inside one column.
    [[nodiscard]] core::Status validate() const;

    /// True when the rule uses "any" semantics for a column.
    [[nodiscard]] bool sourcesAny() const { return sources.isEmpty() || hasAnyObject(sources); }
    [[nodiscard]] bool destinationsAny() const { return destinations.isEmpty() || hasAnyObject(destinations); }
    [[nodiscard]] bool servicesAny() const { return services.isEmpty() || hasAnyObject(services); }

    /// Keys used to detect exact duplicates and shadowing candidates.
    [[nodiscard]] QString signature() const;

    /// Name for messages, falling back to the rule number when unnamed.
    [[nodiscard]] QString displayName() const;

    [[nodiscard]] QJsonObject toJson() const;
    [[nodiscard]] static core::Result<Rule> fromJson(const QJsonObject &json);

    /// Marker UUID standing for "any" (see domain/BuiltinObjects.h).
    static core::Uuid anyObjectId();

private:
    [[nodiscard]] static bool hasAnyObject(const QList<core::Uuid> &refs);
};

/// A collapsible group of rules inside a policy.
class PolicySection {
public:
    core::Uuid id;
    QString name;
    QString description;
    int order{0};
    bool collapsed{false};
    QList<Rule> rules;

    [[nodiscard]] int enabledRuleCount() const;
    [[nodiscard]] const Rule *findRule(const core::Uuid &ruleId) const;
    [[nodiscard]] Rule *findRule(const core::Uuid &ruleId);

    [[nodiscard]] QJsonObject toJson() const;
    [[nodiscard]] static core::Result<PolicySection> fromJson(const QJsonObject &json);
};

/// A complete policy document: metadata plus ordered sections.
class Policy {
public:
    core::Uuid id;
    QString name;
    QString description;
    PolicyKind kind{PolicyKind::Access};
    /// Node this policy is assigned to; null means "unassigned template".
    core::Uuid nodeId;
    RevisionState state{RevisionState::Draft};
    int revisionNumber{0};
    QString createdBy;
    QString modifiedBy;
    QDateTime createdAt;
    QDateTime modifiedAt;
    QList<PolicySection> sections;

    [[nodiscard]] int ruleCount() const;
    [[nodiscard]] int enabledRuleCount() const;
    /// Flattened rule list in document order (section order, then rule order).
    [[nodiscard]] QList<const Rule *> allRules() const;
    [[nodiscard]] QList<Rule *> allRules();
    [[nodiscard]] const Rule *findRule(const core::Uuid &ruleId) const;
    [[nodiscard]] Rule *findRule(const core::Uuid &ruleId);
    /// Section that owns a rule, or nullptr.
    [[nodiscard]] const PolicySection *sectionOfRule(const core::Uuid &ruleId) const;
    [[nodiscard]] PolicySection *sectionOfRule(const core::Uuid &ruleId);
    /// Sequential number of a rule across the whole policy, as shown in the
    /// editor's "#" column.
    [[nodiscard]] int globalRuleNumber(const core::Uuid &ruleId) const;

    [[nodiscard]] core::Status validate() const;
    [[nodiscard]] QJsonObject toJson() const;
    [[nodiscard]] static core::Result<Policy> fromJson(const QJsonObject &json);
};

} // namespace ww::domain
