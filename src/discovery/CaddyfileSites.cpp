// SPDX-License-Identifier: MIT
#include "discovery/CaddyfileSites.h"

#include <QRegularExpression>

namespace ww::discovery {

std::optional<QList<CaddyfileSite>> caddyfileSites(const QString &source)
{
    static const QRegularExpression token(
        QStringLiteral(R"PAT(#[^\r\n]*|"(?:\\.|[^"\\])*"|`[^`]*`|[^\s]+)PAT"));
    QList<CaddyfileSite> sites;
    QStringList header;
    qsizetype start = 0;
    qsizetype previousEnd = 0;
    qsizetype depth = 0;
    auto matches = token.globalMatch(source);
    while (matches.hasNext()) {
        const auto match = matches.next();
        const auto value = match.capturedView();
        if (value.startsWith(QLatin1Char('#')))
            continue;
        // Leave unusual syntax to the full source editor.
        if (value.startsWith(QStringLiteral("<<")) || value == QStringLiteral("\\")
            || (value.startsWith(QLatin1Char('"')) && !value.endsWith(QLatin1Char('"')))
            || (value.startsWith(QLatin1Char('`')) && !value.endsWith(QLatin1Char('`'))))
            return std::nullopt;
        if (depth == 0) {
            const bool newLine = source.sliced(previousEnd, match.capturedStart() - previousEnd)
                .contains(QLatin1Char('\n'));
            if (newLine && (header.isEmpty() || !header.last().endsWith(QLatin1Char(','))))
                header.clear();
            if (value == QStringLiteral("{")) {
                depth = 1;
            } else if (value == QStringLiteral("}")) {
                return std::nullopt;
            } else {
                if (header.isEmpty())
                    start = match.capturedStart();
                header.append(value.toString());
            }
        } else if (value == QStringLiteral("{")) {
            ++depth;
        } else if (value == QStringLiteral("}") && --depth == 0) {
            if (!header.isEmpty() && !header.first().startsWith(QLatin1Char('('))
                && !header.first().startsWith(QLatin1Char('&'))
                && header.first() != QStringLiteral("import")) {
                const auto addresses = header.join(QLatin1Char(' ')).split(
                    QRegularExpression(QStringLiteral("[,\\s]+")), Qt::SkipEmptyParts);
                sites.append({addresses, start, match.capturedEnd()});
            }
            header.clear();
        }
        previousEnd = match.capturedEnd();
    }
    if (depth != 0)
        return std::nullopt;
    return sites;
}

} // namespace ww::discovery
