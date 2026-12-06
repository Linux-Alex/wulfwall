// Wulfwall — immutable policy revisions.
// SPDX-License-Identifier: MIT
#include "domain/Revision.h"

#include <QJsonDocument>
#include <QJsonParseError>

namespace ww::domain {

core::Result<Policy> Revision::policy() const
{
    QJsonParseError error{};
    const QJsonDocument doc = QJsonDocument::fromJson(content.toUtf8(), &error);
    if (error.error != QJsonParseError::NoError || !doc.isObject()) {
        return core::fail(core::ErrorCode::ParseFailure,
                          QStringLiteral("revision content is not valid JSON: %1")
                              .arg(error.errorString()),
                          QStringLiteral("Revision %1").arg(number));
    }
    return Policy::fromJson(doc.object());
}

Revision Revision::capture(const Policy &policy, int number, QString summary, QString createdBy)
{
    Revision revision;
    revision.id = core::newUuid();
    revision.policyId = policy.id;
    revision.number = number;
    revision.state = RevisionState::Draft;
    revision.summary = std::move(summary);
    revision.createdBy = std::move(createdBy);
    revision.createdAt = QDateTime::currentDateTimeUtc();
    revision.content = QString::fromUtf8(
        QJsonDocument(policy.toJson()).toJson(QJsonDocument::Compact));
    return revision;
}

} // namespace ww::domain
