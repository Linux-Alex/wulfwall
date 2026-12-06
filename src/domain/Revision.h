// Wulfwall — immutable policy revisions.
//
// A revision is a frozen snapshot of a policy: its content is never edited, so a
// deployed revision can always be re-inspected, compared and re-deployed.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"
#include "core/Ids.h"
#include "domain/Enums.h"
#include "domain/Policy.h"

#include <QDateTime>
#include <QString>

namespace ww::domain {

struct Revision {
    core::Uuid id;
    core::Uuid policyId;
    int number{0};
    RevisionState state{RevisionState::Draft};
    QString summary;
    QString createdBy;
    QDateTime createdAt;
    QString note;
    /// Serialised Policy document (JSON). Immutable once stored.
    QString content;

    /// Parse the stored document back into a policy.
    [[nodiscard]] core::Result<Policy> policy() const;
    /// Build a revision snapshot of a policy document.
    [[nodiscard]] static Revision capture(const Policy &policy, int number, QString summary,
                                          QString createdBy);
};

/// One row of the revision list shown in the GUI and CLI.
struct RevisionSummary {
    core::Uuid id;
    core::Uuid policyId;
    QString policyName;
    int number{0};
    RevisionState state{RevisionState::Draft};
    QString summary;
    QString createdBy;
    QDateTime createdAt;
    QString note;
};

} // namespace ww::domain
