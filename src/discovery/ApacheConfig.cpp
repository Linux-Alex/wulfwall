// Wulfwall — Apache virtual hosts and literal reverse-proxy directives.
// SPDX-License-Identifier: MIT
#include "discovery/ApacheConfig.h"

#include <QRegularExpression>
#include <QUrl>

namespace ww::discovery {
namespace {

const QRegularExpression vhost(QStringLiteral(R"(^\s*<VirtualHost\s+([^>]+)>\s*$)"),
                               QRegularExpression::CaseInsensitiveOption);
const QRegularExpression endHost(QStringLiteral(R"(^\s*</VirtualHost\s*>\s*$)"),
                                 QRegularExpression::CaseInsensitiveOption);
const QRegularExpression words(QStringLiteral(R"re("([^"]*)"|'([^']*)'|([^\s"']+))re"));

QStringList tokens(const QString &line)
{
    QStringList result;
    auto matches = words.globalMatch(line);
    while (matches.hasNext()) {
        const auto token = matches.next();
        if (token.captured().startsWith(QLatin1Char('#')))
            break;
        result.append(token.captured(token.lastCapturedIndex()));
    }
    return result;
}

bool literalUrl(const QString &text)
{
    static const QRegularExpression safe(
        QStringLiteral(R"re(^(?:https?|wss?)://(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:]+\])(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~%/+=,;:@-]*)?$)re"));
    const QUrl url(text, QUrl::StrictMode);
    return safe.match(text).hasMatch() && url.isValid() && !url.host().isEmpty();
}

ApacheUpstream upstream(const QStringList &args, const QString &location, int line)
{
    if (args.size() < 2)
        return {};
    const int target = location.isEmpty() ? 2 : 1;
    if (args.size() <= target || args.at(target) == QStringLiteral("!"))
        return {};
    return {line, args.first(), location.isEmpty() ? args.at(1) : location, args.at(target)};
}

QString scopeName(const QString &line)
{
    static const QRegularExpression scope(QStringLiteral(R"(^<Location(?:Match)?\s+(.+)>$)"),
                                          QRegularExpression::CaseInsensitiveOption);
    const auto match = scope.match(line);
    return match.hasMatch() ? tokens(match.captured(1)).value(0) : QString();
}

bool proxyDirective(const QString &name)
{
    return name == QStringLiteral("proxypass") || name == QStringLiteral("proxypassmatch")
        || name == QStringLiteral("proxypassreverse");
}

} // namespace

QList<ApacheUpstream> editableApacheUpstreams(const QString &source, int virtualHostLine)
{
    QList<ApacheUpstream> result;
    const auto lines = source.split(QLatin1Char('\n'));
    if (virtualHostLine < 1 || virtualHostLine > lines.size()
        || !vhost.match(lines.at(virtualHostLine - 1)).hasMatch())
        return result;
    QString location;
    for (int i = virtualHostLine; i < lines.size(); ++i) {
        const QString line = lines.at(i).trimmed();
        if (endHost.match(line).hasMatch() || vhost.match(line).hasMatch())
            break;
        if (line.startsWith(QStringLiteral("</Location"), Qt::CaseInsensitive))
            location.clear();
        else if (const auto name = scopeName(line); !name.isEmpty())
            location = name;
        const auto args = tokens(line);
        const auto name = args.value(0).toLower();
        if (!proxyDirective(name) || name == QStringLiteral("proxypassmatch"))
            continue;
        const auto candidate = upstream(args, location, i + 1);
        if (literalUrl(candidate.url))
            result.append(candidate);
    }
    return result;
}

QList<domain::DiscoveredProxy> parseApacheSites(const QString &path, const QString &source)
{
    QList<domain::DiscoveredProxy> sites;
    domain::DiscoveredProxy site;
    QString location;
    const auto lines = source.split(QLatin1Char('\n'));
    for (int i = 0; i < lines.size(); ++i) {
        const QString line = lines.at(i).trimmed();
        if (const auto start = vhost.match(line); start.hasMatch()) {
            site = {};
            site.software = QStringLiteral("apache2");
            site.configRoot = path;
            site.sourceLine = i + 1;
            site.listen = tokens(start.captured(1));
            location.clear();
        } else if (site.sourceLine > 0 && endHost.match(line).hasMatch()) {
            site.serverNames.removeDuplicates();
            site.destinations.removeDuplicates();
            sites.append(site);
            site = {};
        } else if (site.sourceLine > 0) {
            if (line.startsWith(QStringLiteral("</Location"), Qt::CaseInsensitive))
                location.clear();
            else if (const auto name = scopeName(line); !name.isEmpty())
                location = name;
            const auto args = tokens(line);
            const auto directive = args.value(0).toLower();
            if (directive == QStringLiteral("servername") && args.size() > 1)
                site.serverNames.prepend(args.at(1));
            else if (directive == QStringLiteral("serveralias"))
                site.serverNames.append(args.mid(1));
            else if (directive == QStringLiteral("sslengine")
                     && args.value(1).compare(QStringLiteral("on"), Qt::CaseInsensitive) == 0)
                site.tlsTermination = true;
            else if (proxyDirective(directive)) {
                const auto found = upstream(args, location, i + 1);
                const QUrl url(found.url, QUrl::StrictMode);
                if (url.isValid() && !url.host().isEmpty() && !url.scheme().isEmpty())
                    site.destinations.append(found.match + QStringLiteral(" → ")
                        + url.toString(QUrl::RemoveUserInfo | QUrl::RemoveQuery | QUrl::RemoveFragment));
            } else if (directive == QStringLiteral("include") || directive == QStringLiteral("includeoptional")
                       || directive == QStringLiteral("rewriterule")) {
                const auto warning = QStringLiteral("Includes and rewrite-based routing may add routes.");
                if (!site.warnings.contains(warning))
                    site.warnings.append(warning);
            }
        }
    }
    return sites;
}

} // namespace ww::discovery
