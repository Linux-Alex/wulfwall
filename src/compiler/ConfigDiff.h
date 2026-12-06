// Wulfwall — configuration diffing.
//
// Deployment review depends on a diff the operator can actually read, so this is
// a small, dependency-free unified diff over lines with a configurable amount of
// context. It is used for rule-level previews and for whole-file comparisons.
// SPDX-License-Identifier: MIT
#pragma once

#include <QString>
#include <QStringList>

namespace ww::compiler {

struct DiffResult {
    /// Unified diff body; empty when both sides are identical.
    QString text;
    int addedLines{0};
    int removedLines{0};
    bool truncated{false};

    [[nodiscard]] bool identical() const { return addedLines == 0 && removedLines == 0; }
    [[nodiscard]] QString summary() const;
};

class ConfigDiff {
public:
    /// Compare two texts line by line.
    [[nodiscard]] static DiffResult unified(const QString &before, const QString &after,
                                            int contextLines = 3, int maxLines = 4000);
};

} // namespace ww::compiler
