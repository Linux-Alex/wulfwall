// Wulfwall — access policy, sections and rules.
// SPDX-License-Identifier: MIT
#include "domain/Policy.h"

#include "domain/BuiltinObjects.h"

#include <QJsonArray>

namespace ww::domain {
namespace {

QJsonArray uuidArray(const QList<core::Uuid> &ids)
{
    QJsonArray array;
    for (const core::Uuid &id : ids)
        array.append(core::uuidToString(id));
    return array;
}

QList<core::Uuid> uuidsFromJson(const QJsonValue &value)
{
    QList<core::Uuid> out;
    for (const QJsonValue &entry : value.toArray()) {
        if (const auto id = core::uuidFromString(entry.toString()))
            out.append(*id);
    }
    return out;
}

QJsonArray stringArray(const QStringList &values)
{
    QJsonArray array;
    for (const QString &value : values)
        array.append(value);
    return array;
}

QStringList stringsFromJson(const QJsonValue &value)
{
    QStringList out;
    for (const QJsonValue &entry : value.toArray()) {
        const QString text = entry.toString();
        if (!text.isEmpty())
            out.append(text);
    }
    return out;
}

QString signatureOf(const QList<core::Uuid> &ids)
{
    QStringList keys;
    keys.reserve(ids.size());
    for (const core::Uuid &id : ids)
        keys.append(core::uuidToString(id));
    keys.sort();
    return keys.join(QLatin1Char(','));
}

} // namespace

QString ruleFieldKey(RuleField field)
{
    switch (field) {
    case RuleField::Source: return QStringLiteral("source");
    case RuleField::Destination: return QStringLiteral("destination");
    case RuleField::Service: return QStringLiteral("service");
    case RuleField::Zone: return QStringLiteral("zone");
    }
    return QStringLiteral("source");
}

QString ruleFieldLabel(RuleField field)
{
    switch (field) {
    case RuleField::Source: return QStringLiteral("Source");
    case RuleField::Destination: return QStringLiteral("Destination");
    case RuleField::Service: return QStringLiteral("Service");
    case RuleField::Zone: return QStringLiteral("Interface / Zone");
    }
    return QStringLiteral("Source");
}

core::Uuid Rule::anyObjectId()
{
    return domain::anyObjectId();
}

bool Rule::hasAnyObject(const QList<core::Uuid> &refs)
{
    return refs.contains(anyObjectId());
}

QList<core::Uuid> &Rule::field(RuleField which)
{
    switch (which) {
    case RuleField::Source: return sources;
    case RuleField::Destination: return destinations;
    case RuleField::Service: return services;
    case RuleField::Zone: return zones;
    }
    return sources;
}

const QList<core::Uuid> &Rule::field(RuleField which) const
{
    switch (which) {
    case RuleField::Source: return sources;
    case RuleField::Destination: return destinations;
    case RuleField::Service: return services;
    case RuleField::Zone: return zones;
    }
    return sources;
}

core::Status Rule::validate() const
{
    if (id.isNull())
        return core::fail(core::ErrorCode::InvalidArgument, QStringLiteral("rule has no identifier"));
    if (name.size() > 200)
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("rule name must not exceed 200 characters"));
    const auto checkDuplicates = [this](const QList<core::Uuid> &refs,
                                       RuleField field) -> core::Status {
        QList<core::Uuid> seen;
        for (const core::Uuid &ref : refs) {
            if (ref.isNull()) {
                return core::fail(core::ErrorCode::ValidationFailure,
                                  QStringLiteral("%1 contains an empty reference")
                                      .arg(ruleFieldLabel(field)));
            }
            if (seen.contains(ref)) {
                return core::fail(core::ErrorCode::ValidationFailure,
                                  QStringLiteral("%1 references the same object twice")
                                      .arg(ruleFieldLabel(field)));
            }
            seen.append(ref);
        }
        return core::okStatus();
    };
    for (const RuleField field : {RuleField::Source, RuleField::Destination, RuleField::Service,
                                  RuleField::Zone}) {
        const auto status = checkDuplicates(this->field(field), field);
        if (!status)
            return core::recontextualise(status.error(), displayName());
    }
    // Masquerade rewrites the source address implicitly, so it needs no explicit
    // target; source and destination NAT do.
    if ((nat.kind == NatKind::SourceNat || nat.kind == NatKind::DestinationNat)
        && nat.translatedDestinations.isEmpty() && nat.translatedSources.isEmpty()) {
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("NAT translation is enabled but no translated address "
                                         "is set"),
                          displayName());
    }
    return core::okStatus();
}

QString Rule::signature() const
{
    return QStringLiteral("%1|%2|%3|%4")
        .arg(signatureOf(sources), signatureOf(destinations), signatureOf(services),
             QString::number(static_cast<int>(action)));
}

QJsonObject NatTranslation::toJson() const
{
    return QJsonObject{
        {QStringLiteral("kind"), natKindTable.keyOf(static_cast<int>(kind))},
        {QStringLiteral("translatedSources"), uuidArray(translatedSources)},
        {QStringLiteral("translatedDestinations"), uuidArray(translatedDestinations)},
        {QStringLiteral("translatedServices"), uuidArray(translatedServices)},
    };
}

NatTranslation NatTranslation::fromJson(const QJsonObject &json)
{
    NatTranslation nat;
    nat.kind = static_cast<NatKind>(natKindTable.valueOf(
        json.value(QStringLiteral("kind")).toString(), static_cast<int>(NatKind::None)));
    nat.translatedSources = uuidsFromJson(json.value(QStringLiteral("translatedSources")));
    nat.translatedDestinations = uuidsFromJson(json.value(QStringLiteral("translatedDestinations")));
    nat.translatedServices = uuidsFromJson(json.value(QStringLiteral("translatedServices")));
    return nat;
}

QString Rule::displayName() const
{
    const QString trimmed = name.trimmed();
    if (!trimmed.isEmpty())
        return QStringLiteral("Rule %1 \"%2\"").arg(order).arg(trimmed);
    return QStringLiteral("Rule %1").arg(order);
}

QJsonObject Rule::toJson() const
{
    return QJsonObject{
        {QStringLiteral("id"), core::uuidToString(id)},
        {QStringLiteral("order"), order},
        {QStringLiteral("enabled"), enabled},
        {QStringLiteral("name"), name},
        {QStringLiteral("description"), description},
        {QStringLiteral("comment"), comment},
        {QStringLiteral("tags"), stringArray(tags)},
        {QStringLiteral("action"), ruleActionTable.keyOf(static_cast<int>(action))},
        {QStringLiteral("logging"), logModeTable.keyOf(static_cast<int>(logging))},
        {QStringLiteral("sources"), uuidArray(sources)},
        {QStringLiteral("destinations"), uuidArray(destinations)},
        {QStringLiteral("services"), uuidArray(services)},
        {QStringLiteral("zones"), uuidArray(zones)},
        {QStringLiteral("scheduleId"),
         scheduleId.isNull() ? QString() : core::uuidToString(scheduleId)},
        {QStringLiteral("nat"), nat.toJson()},
        {QStringLiteral("hitCount"), static_cast<double>(hitCount)},
    };
}

core::Result<Rule> Rule::fromJson(const QJsonObject &json)
{
    Rule rule;
    const auto id = core::uuidFromString(json.value(QStringLiteral("id")).toString());
    if (!id)
        return core::fail(core::ErrorCode::ParseFailure, QStringLiteral("rule has an invalid identifier"));
    rule.id = *id;
    rule.order = json.value(QStringLiteral("order")).toInt(0);
    rule.enabled = json.value(QStringLiteral("enabled")).toBool(true);
    rule.name = json.value(QStringLiteral("name")).toString();
    rule.description = json.value(QStringLiteral("description")).toString();
    rule.comment = json.value(QStringLiteral("comment")).toString();
    rule.tags = stringsFromJson(json.value(QStringLiteral("tags")));
    rule.action = static_cast<RuleAction>(ruleActionTable.valueOf(
        json.value(QStringLiteral("action")).toString(), static_cast<int>(RuleAction::Allow)));
    rule.logging = static_cast<LogMode>(logModeTable.valueOf(
        json.value(QStringLiteral("logging")).toString(), static_cast<int>(LogMode::None)));
    rule.sources = uuidsFromJson(json.value(QStringLiteral("sources")));
    rule.destinations = uuidsFromJson(json.value(QStringLiteral("destinations")));
    rule.services = uuidsFromJson(json.value(QStringLiteral("services")));
    rule.zones = uuidsFromJson(json.value(QStringLiteral("zones")));
    rule.scheduleId = core::uuidFromStringOrNil(json.value(QStringLiteral("scheduleId")).toString());
    rule.nat = NatTranslation::fromJson(json.value(QStringLiteral("nat")).toObject());
    rule.hitCount = static_cast<quint64>(json.value(QStringLiteral("hitCount")).toDouble(0));

    const auto status = rule.validate();
    if (!status)
        return std::unexpected(status.error());
    return rule;
}

int PolicySection::enabledRuleCount() const
{
    int count = 0;
    for (const Rule &rule : rules) {
        if (rule.enabled)
            ++count;
    }
    return count;
}

const Rule *PolicySection::findRule(const core::Uuid &ruleId) const
{
    for (const Rule &rule : rules) {
        if (rule.id == ruleId)
            return &rule;
    }
    return nullptr;
}

Rule *PolicySection::findRule(const core::Uuid &ruleId)
{
    for (Rule &rule : rules) {
        if (rule.id == ruleId)
            return &rule;
    }
    return nullptr;
}

QJsonObject PolicySection::toJson() const
{
    QJsonArray ruleArray;
    for (const Rule &rule : rules)
        ruleArray.append(rule.toJson());
    return QJsonObject{
        {QStringLiteral("id"), core::uuidToString(id)},
        {QStringLiteral("name"), name},
        {QStringLiteral("description"), description},
        {QStringLiteral("order"), order},
        {QStringLiteral("collapsed"), collapsed},
        {QStringLiteral("rules"), ruleArray},
    };
}

core::Result<PolicySection> PolicySection::fromJson(const QJsonObject &json)
{
    PolicySection section;
    const auto id = core::uuidFromString(json.value(QStringLiteral("id")).toString());
    if (!id)
        return core::fail(core::ErrorCode::ParseFailure,
                          QStringLiteral("policy section has an invalid identifier"));
    section.id = *id;
    section.name = json.value(QStringLiteral("name")).toString();
    section.description = json.value(QStringLiteral("description")).toString();
    section.order = json.value(QStringLiteral("order")).toInt(0);
    section.collapsed = json.value(QStringLiteral("collapsed")).toBool(false);
    for (const QJsonValue &entry : json.value(QStringLiteral("rules")).toArray()) {
        auto rule = Rule::fromJson(entry.toObject());
        if (!rule)
            return std::unexpected(rule.error());
        section.rules.append(*rule);
    }
    return section;
}

int Policy::ruleCount() const
{
    int count = 0;
    for (const PolicySection &section : sections)
        count += static_cast<int>(section.rules.size());
    return count;
}

int Policy::enabledRuleCount() const
{
    int count = 0;
    for (const PolicySection &section : sections)
        count += section.enabledRuleCount();
    return count;
}

QList<const Rule *> Policy::allRules() const
{
    QList<const Rule *> out;
    for (const PolicySection &section : sections) {
        for (const Rule &rule : section.rules)
            out.append(&rule);
    }
    return out;
}

QList<Rule *> Policy::allRules()
{
    QList<Rule *> out;
    for (PolicySection &section : sections) {
        for (Rule &rule : section.rules)
            out.append(&rule);
    }
    return out;
}

const Rule *Policy::findRule(const core::Uuid &ruleId) const
{
    for (const PolicySection &section : sections) {
        if (const Rule *rule = section.findRule(ruleId))
            return rule;
    }
    return nullptr;
}

Rule *Policy::findRule(const core::Uuid &ruleId)
{
    for (PolicySection &section : sections) {
        if (Rule *rule = section.findRule(ruleId))
            return rule;
    }
    return nullptr;
}

const PolicySection *Policy::sectionOfRule(const core::Uuid &ruleId) const
{
    for (const PolicySection &section : sections) {
        if (section.findRule(ruleId) != nullptr)
            return &section;
    }
    return nullptr;
}

PolicySection *Policy::sectionOfRule(const core::Uuid &ruleId)
{
    for (PolicySection &section : sections) {
        if (section.findRule(ruleId) != nullptr)
            return &section;
    }
    return nullptr;
}

int Policy::globalRuleNumber(const core::Uuid &ruleId) const
{
    int number = 0;
    for (const PolicySection &section : sections) {
        for (const Rule &rule : section.rules) {
            ++number;
            if (rule.id == ruleId)
                return number;
        }
    }
    return 0;
}

core::Status Policy::validate() const
{
    if (id.isNull())
        return core::fail(core::ErrorCode::InvalidArgument, QStringLiteral("policy has no identifier"));
    const QString trimmedName = name.trimmed();
    if (trimmedName.isEmpty())
        return core::fail(core::ErrorCode::ValidationFailure, QStringLiteral("policy name is required"));
    if (trimmedName.size() > 128) {
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("policy name must not exceed 128 characters"));
    }
    if (sections.isEmpty()) {
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("policy has no sections"), trimmedName);
    }
    QList<core::Uuid> seenRuleIds;
    for (const PolicySection &section : sections) {
        if (section.id.isNull()) {
            return core::fail(core::ErrorCode::ValidationFailure,
                              QStringLiteral("policy section has no identifier"), trimmedName);
        }
        if (section.name.trimmed().isEmpty()) {
            return core::fail(core::ErrorCode::ValidationFailure,
                              QStringLiteral("policy section name is required"), trimmedName);
        }
        for (const Rule &rule : section.rules) {
            if (seenRuleIds.contains(rule.id)) {
                return core::fail(core::ErrorCode::ValidationFailure,
                                  QStringLiteral("duplicate rule identifier in policy"), trimmedName);
            }
            seenRuleIds.append(rule.id);
            const auto status = rule.validate();
            if (!status)
                return status;
        }
    }
    return core::okStatus();
}

QJsonObject Policy::toJson() const
{
    QJsonArray sectionArray;
    for (const PolicySection &section : sections)
        sectionArray.append(section.toJson());
    return QJsonObject{
        {QStringLiteral("id"), core::uuidToString(id)},
        {QStringLiteral("name"), name},
        {QStringLiteral("description"), description},
        {QStringLiteral("kind"), policyKindTable.keyOf(static_cast<int>(kind))},
        {QStringLiteral("nodeId"), nodeId.isNull() ? QString() : core::uuidToString(nodeId)},
        {QStringLiteral("state"), revisionStateTable.keyOf(static_cast<int>(state))},
        {QStringLiteral("revisionNumber"), revisionNumber},
        {QStringLiteral("createdBy"), createdBy},
        {QStringLiteral("modifiedBy"), modifiedBy},
        {QStringLiteral("createdAt"), createdAt.toUTC().toString(Qt::ISODateWithMs)},
        {QStringLiteral("modifiedAt"), modifiedAt.toUTC().toString(Qt::ISODateWithMs)},
        {QStringLiteral("sections"), sectionArray},
    };
}

core::Result<Policy> Policy::fromJson(const QJsonObject &json)
{
    Policy policy;
    const auto id = core::uuidFromString(json.value(QStringLiteral("id")).toString());
    if (!id)
        return core::fail(core::ErrorCode::ParseFailure, QStringLiteral("policy has an invalid identifier"));
    policy.id = *id;
    policy.name = json.value(QStringLiteral("name")).toString();
    policy.description = json.value(QStringLiteral("description")).toString();
    policy.kind = static_cast<PolicyKind>(policyKindTable.valueOf(
        json.value(QStringLiteral("kind")).toString(), static_cast<int>(PolicyKind::Access)));
    policy.nodeId = core::uuidFromStringOrNil(json.value(QStringLiteral("nodeId")).toString());
    policy.state = static_cast<RevisionState>(revisionStateTable.valueOf(
        json.value(QStringLiteral("state")).toString(), static_cast<int>(RevisionState::Draft)));
    policy.revisionNumber = json.value(QStringLiteral("revisionNumber")).toInt(0);
    policy.createdBy = json.value(QStringLiteral("createdBy")).toString();
    policy.modifiedBy = json.value(QStringLiteral("modifiedBy")).toString();
    policy.createdAt = QDateTime::fromString(json.value(QStringLiteral("createdAt")).toString(),
                                            Qt::ISODateWithMs);
    policy.modifiedAt = QDateTime::fromString(json.value(QStringLiteral("modifiedAt")).toString(),
                                             Qt::ISODateWithMs);
    for (const QJsonValue &entry : json.value(QStringLiteral("sections")).toArray()) {
        auto section = PolicySection::fromJson(entry.toObject());
        if (!section)
            return std::unexpected(section.error());
        policy.sections.append(*section);
    }
    const auto status = policy.validate();
    if (!status)
        return std::unexpected(status.error());
    return policy;
}

} // namespace ww::domain