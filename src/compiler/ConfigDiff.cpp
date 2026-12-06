// Wulfwall — configuration diffing.
// SPDX-License-Identifier: MIT
#include "compiler/ConfigDiff.h"

namespace ww::compiler {
namespace {

/// Longest-common-subsequence table for line diffing. Policies produce a few
/// thousand lines at most, so the quadratic table is acceptable and much easier
/// to verify than a heuristic.
QStringList editScript(const QStringList &a, const QStringList &b)
{
    const int n = static_cast<int>(a.size());
    const int m = static_cast<int>(b.size());
    QVector<QVector<int>> lengths(n + 1, QVector<int>(m + 1, 0));
    for (int i = n - 1; i >= 0; --i) {
        for (int j = m - 1; j >= 0; --j) {
            if (a.at(i) == b.at(j))
                lengths[i][j] = lengths[i + 1][j + 1] + 1;
            else
                lengths[i][j] = std::max(lengths[i + 1][j], lengths[i][j + 1]);
        }
    }

    QStringList script;
    int i = 0;
    int j = 0;
    while (i < n && j < m) {
        if (a.at(i) == b.at(j)) {
            script.append(QStringLiteral(" ") + a.at(i));
            ++i;
            ++j;
        } else if (lengths[i + 1][j] >= lengths[i][j + 1]) {
            script.append(QStringLiteral("-") + a.at(i));
            ++i;
        } else {
            script.append(QStringLiteral("+") + b.at(j));
            ++j;
        }
    }
    while (i < n)
        script.append(QStringLiteral("-") + a.at(i++));
    while (j < m)
        script.append(QStringLiteral("+") + b.at(j++));
    return script;
}

} // namespace

QString DiffResult::summary() const
{
    if (identical())
        return QStringLiteral("no changes");
    return QStringLiteral("+%1 / -%2 lines").arg(addedLines).arg(removedLines);
}

DiffResult ConfigDiff::unified(const QString &before, const QString &after, int contextLines,
                               int maxLines)
{
    DiffResult result;
    const QStringList beforeLines = before.split(QLatin1Char('\n'));
    const QStringList afterLines = after.split(QLatin1Char('\n'));
    if (beforeLines == afterLines)
        return result;

    const QStringList script = editScript(beforeLines, afterLines);

    // Group the edit script into hunks with context.
    const int context = std::max(0, contextLines);
    QStringList output;
    int index = 0;
    const int scriptSize = static_cast<int>(script.size());
    while (index < scriptSize) {
        // Find the next change.
        while (index < scriptSize && script.at(index).startsWith(QLatin1Char(' ')))
            ++index;
        if (index >= scriptSize)
            break;
        const int hunkStart = std::max(0, index - context);
        int hunkEnd = index;
        int trailingContext = 0;
        while (hunkEnd < scriptSize) {
            const QChar marker = script.at(hunkEnd).at(0);
            if (marker == QLatin1Char(' ')) {
                ++trailingContext;
                if (trailingContext > context * 2)
                    break;
            } else {
                trailingContext = 0;
            }
            ++hunkEnd;
        }
        hunkEnd = std::min(scriptSize, hunkEnd);

        int beforeLine = 1;
        int afterLine = 1;
        for (int k = 0; k < hunkStart; ++k) {
            const QChar marker = script.at(k).at(0);
            if (marker != QLatin1Char('+'))
                ++beforeLine;
            if (marker != QLatin1Char('-'))
                ++afterLine;
        }
        output.append(QStringLiteral("@@ -%1 +%2 @@").arg(beforeLine).arg(afterLine));
        for (int k = hunkStart; k < hunkEnd; ++k) {
            const QString &entry = script.at(k);
            output.append(entry);
            if (entry.startsWith(QLatin1Char('+')))
                ++result.addedLines;
            else if (entry.startsWith(QLatin1Char('-')))
                ++result.removedLines;
        }
        index = hunkEnd;
        if (output.size() > maxLines) {
            result.truncated = true;
            break;
        }
    }
    result.text = output.join(QLatin1Char('\n'));
    return result;
}

} // namespace ww::compiler
