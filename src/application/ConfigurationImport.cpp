// Wulfwall — configuration import.
// SPDX-License-Identifier: MIT
#include "application/ConfigurationImport.h"

#include "application/Workspace.h"
#include "core/Error.h"
#include "database/Database.h"
#include "domain/NetworkObject.h"
#include "domain/Policy.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>

namespace ww::application {
namespace {

constexpr auto kContext = "application.import";
constexpr auto kFormat = "wulfwall-configuration";
constexpr int kSupportedVersion = 1;

} // namespace

QString ImportSummary::summaryLine() const
{
    QString line = QStringLiteral("%1 object(s), %2 policy/policies, %3 rule(s)")
                       .arg(objects)
                       .arg(policies)
                       .arg(rules);
    if (!ignored.isEmpty())
        line += QStringLiteral("; ignored: %1").arg(ignored.join(QStringLiteral(", ")));
    return line;
}

core::Result<ImportSummary> ConfigurationImport::run(const QByteArray &json, bool dryRun)
{
    QJsonParseError parseError{};
    const QJsonDocument document = QJsonDocument::fromJson(json, &parseError);
    if (document.isNull()) {
        return core::fail(core::ErrorCode::ParseFailure,
                          QStringLiteral("not valid JSON at offset %1: %2")
                              .arg(parseError.offset)
                              .arg(parseError.errorString()),
                          kContext);
    }
    if (!document.isObject())
        return core::fail(core::ErrorCode::ParseFailure,
                          QStringLiteral("the document root is not an object"), kContext);
    const QJsonObject root = document.object();
    const QString format = root.value(QStringLiteral("format")).toString();
    if (format != QLatin1String(kFormat)) {
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("unexpected format \"%1\"; this importer reads \"%2\" "
                                         "documents as written by 'wulfwall export'")
                              .arg(format, QLatin1String(kFormat)),
                          kContext);
    }
    const int version = root.value(QStringLiteral("version")).toInt(0);
    if (version < 1 || version > kSupportedVersion) {
        return core::fail(core::ErrorCode::Unsupported,
                          QStringLiteral("document version %1 is not supported (this build reads "
                                         "version %2)")
                              .arg(version)
                              .arg(kSupportedVersion),
                          kContext);
    }

    ImportSummary summary;
    if (root.contains(QStringLiteral("nodes"))) {
        // Node identity carries pinned host keys and the agent account: it is set up by
        // bootstrap on the host, never by pasting a file.
        summary.ignored.append(QStringLiteral("nodes"));
    }

    // --- objects -----------------------------------------------------------------
    QSet<QString> existingObjects;
    for (const domain::NetworkObject &object : m_workspace.objectList())
        existingObjects.insert(object.name.toLower());

    QList<domain::NetworkObject> objects;
    QSet<QString> seenObjects;
    for (const QJsonValue &entry : root.value(QStringLiteral("objects")).toArray()) {
        auto object = domain::NetworkObject::fromJson(entry.toObject());
        if (!object)
            return std::unexpected(object.error());
        const QString key = object->name.toLower();
        if (seenObjects.contains(key)) {
            return core::fail(core::ErrorCode::InvalidArgument,
                              QStringLiteral("the document defines object \"%1\" twice")
                                  .arg(object->name),
                              kContext);
        }
        if (existingObjects.contains(key)) {
            return core::fail(core::ErrorCode::InvalidArgument,
                              QStringLiteral("object \"%1\" already exists in this workspace; "
                                             "rename or remove one of the two before importing")
                                  .arg(object->name),
                              kContext);
        }
        seenObjects.insert(key);
        objects.append(*object);
    }

    // --- policies ----------------------------------------------------------------
    QSet<QString> existingPolicies;
    for (const db::PolicySummary &entry : m_workspace.policySummaries())
        existingPolicies.insert(entry.name.toLower());

    QList<domain::Policy> policies;
    QSet<QString> seenPolicies;
    for (const QJsonValue &entry : root.value(QStringLiteral("policies")).toArray()) {
        auto policy = domain::Policy::fromJson(entry.toObject());
        if (!policy)
            return std::unexpected(policy.error());
        const QString key = policy->name.toLower();
        if (seenPolicies.contains(key) || existingPolicies.contains(key)) {
            return core::fail(core::ErrorCode::InvalidArgument,
                              QStringLiteral("policy \"%1\" already exists (in the document or in "
                                             "this workspace)")
                                  .arg(policy->name),
                              kContext);
        }
        seenPolicies.insert(key);
        summary.rules += policy->ruleCount();
        policies.append(*policy);
    }

    summary.objects = static_cast<int>(objects.size());
    summary.policies = static_cast<int>(policies.size());
    QSet<core::Uuid> nodeIds;
    for (const domain::Node &node : m_workspace.nodeList())
        nodeIds.insert(node.id);

    for (domain::Policy &policy : policies) {
        // A policy bound to a node that this workspace does not have cannot keep the
        // binding: the node row (and its pinned host key) is created by bootstrap on the
        // target, never by a document. Say so instead of failing or silently rebinding.
        if (!policy.nodeId.isNull() && !nodeIds.contains(policy.nodeId)) {
            policy.nodeId = core::Uuid{};
            summary.ignored.append(
                QStringLiteral("policy \"%1\" is not bound to a node (that node is not in this "
                               "workspace)")
                    .arg(policy.name));
        }
    }
    if (dryRun)
        return summary;

    db::Transaction transaction(m_workspace.database());
    if (!transaction.startedSuccessfully())
        return std::unexpected(transaction.startError());

    for (const domain::NetworkObject &object : objects) {
        if (const auto status = m_workspace.objects().insert(object); !status)
            return std::unexpected(status.error());
    }
    // Membership in a second pass: a group may appear before its members in the document,
    // and the rows are foreign keys.
    for (const domain::NetworkObject &object : objects) {
        if (object.members.isEmpty())
            continue;
        if (const auto status = m_workspace.objects().setGroupMembers(object.id, object.members);
            !status) {
            return std::unexpected(status.error());
        }
    }
    for (const domain::Policy &policy : policies) {
        if (const auto status = m_workspace.policies().insertPolicy(policy); !status)
            return std::unexpected(status.error());
        for (const domain::PolicySection &section : policy.sections) {
            if (const auto status = m_workspace.policies().insertSection(policy.id, section);
                !status) {
                return std::unexpected(status.error());
            }
            for (const domain::Rule &rule : section.rules) {
                // Append in document order: the position column is the rule order.
                if (const auto status = m_workspace.policies().insertRule(section.id, rule, 0);
                    !status) {
                    return std::unexpected(status.error());
                }
            }
        }
    }
    if (const auto status = transaction.commit(); !status)
        return std::unexpected(status.error());

    if (const auto status = m_workspace.reloadAll(); !status)
        return std::unexpected(status.error());
    return summary;
}

core::Result<QByteArray> exportConfiguration(Workspace &workspace)
{
    QJsonArray objects;
    for (const domain::NetworkObject &object : workspace.objectList())
        objects.append(object.toJson());
    QJsonArray policies;
    for (const db::PolicySummary &summary : workspace.policySummaries()) {
        const auto policy = workspace.policies().load(summary.id);
        if (!policy)
            return std::unexpected(policy.error());
        policies.append(policy->toJson());
    }
    QJsonArray nodes;
    for (const domain::Node &node : workspace.nodeList())
        nodes.append(node.toJson());

    const QJsonObject root{
        {QStringLiteral("format"), QStringLiteral("wulfwall-configuration")},
        {QStringLiteral("version"), 1},
        {QStringLiteral("exportedAt"), QDateTime::currentDateTimeUtc().toString(Qt::ISODate)},
        {QStringLiteral("objects"), objects},
        {QStringLiteral("policies"), policies},
        {QStringLiteral("nodes"), nodes},
    };
    return QJsonDocument(root).toJson(QJsonDocument::Indented);
}

} // namespace ww::application
