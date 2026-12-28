// SPDX-License-Identifier: MIT
#include "discovery/CaddyConfig.h"

#include <QDir>
#include <QJsonArray>
#include <QHash>

namespace ww::discovery {
namespace {

QStringList strings(const QJsonValue &value)
{
    QStringList result;
    for (const auto &item : value.toArray()) {
        if (item.isString())
            result.append(item.toString());
    }
    return result;
}

void routes(const QJsonArray &entries, const domain::DiscoveredProxy &server,
            QList<domain::DiscoveredProxy> &found, int depth)
{
    if (depth > 24)
        return;
    for (const auto &routeValue : entries) {
        const auto route = routeValue.toObject();
        auto matchers = route.value(QStringLiteral("match")).toArray();
        if (matchers.isEmpty())
            matchers.append(QJsonObject{});
        for (const auto &entry : matchers) {
            const auto match = entry.toObject();
            auto site = server;
            const auto hosts = strings(match.value(QStringLiteral("host")));
            if (!hosts.isEmpty())
                site.serverNames = hosts;
            const auto paths = strings(match.value(QStringLiteral("path")));
            if (!paths.isEmpty())
                site.matchPaths = paths;
            const auto before = found.size();
            for (const auto &handlerValue : route.value(QStringLiteral("handle")).toArray()) {
                const auto handler = handlerValue.toObject();
                const auto kind = handler.value(QStringLiteral("handler")).toString();
                if (kind == QStringLiteral("subroute")) {
                    routes(handler.value(QStringLiteral("routes")).toArray(), site, found, depth + 1);
                } else if (kind == QStringLiteral("reverse_proxy")) {
                    for (const auto &upstream : handler.value(QStringLiteral("upstreams")).toArray()) {
                        const auto address = upstream.toObject().value(QStringLiteral("dial")).toString();
                        if (!address.isEmpty() && !address.contains(QLatin1Char('@'))
                            && !address.contains(QLatin1Char('?')))
                            site.destinations.append(address);
                    }
                    if (handler.contains(QStringLiteral("dynamic_upstreams")))
                        site.warnings.append(QStringLiteral("This route resolves its upstreams dynamically."));
                }
            }
            if (!site.destinations.isEmpty() || !site.warnings.isEmpty() || !hosts.isEmpty()
                || (found.size() == before && site.serverNames.isEmpty()
                    && !route.value(QStringLiteral("handle")).toArray().isEmpty()))
                found.append(site);
        }
    }
}

} // namespace

QList<domain::DiscoveredProxy> parseCaddyConfig(const QJsonObject &config, const QString &path,
                                               const QString &instance)
{
    QList<domain::DiscoveredProxy> found;
    const auto servers = config.value(QStringLiteral("apps")).toObject()
        .value(QStringLiteral("http")).toObject().value(QStringLiteral("servers")).toObject();
    for (auto server = servers.begin(); server != servers.end(); ++server) {
        const auto data = server.value().toObject();
        domain::DiscoveredProxy source;
        source.software = QStringLiteral("caddy");
        source.configRoot = path;
        source.instance = instance;
        source.listen = strings(data.value(QStringLiteral("listen")));
        routes(data.value(QStringLiteral("routes")).toArray(), source, found, 0);
    }
    QList<domain::DiscoveredProxy> sites;
    QHash<QString, qsizetype> byHost;
    for (const auto &route : found) {
        const auto hosts = route.serverNames.isEmpty() ? QStringList{QString()} : route.serverNames;
        for (const auto &host : hosts) {
            const auto key = host.toLower();
            auto it = byHost.constFind(key);
            if (it == byHost.cend()) {
                byHost.insert(key, sites.size());
                auto site = route;
                site.serverNames = host.isEmpty() ? QStringList{} : QStringList{host};
                sites.append(site);
                continue;
            }
            auto &site = sites[*it];
            site.listen.append(route.listen);
            site.destinations.append(route.destinations);
            site.matchPaths.append(route.matchPaths);
            site.warnings.append(route.warnings);
            site.listen.removeDuplicates();
            site.destinations.removeDuplicates();
            site.matchPaths.removeDuplicates();
            site.warnings.removeDuplicates();
        }
    }
    return sites;
}

QString caddyContainerPath(const QJsonArray &mounts, const QString &hostPath)
{
    const auto path = QDir::cleanPath(hostPath);
    QString result;
    qsizetype longest = 0;
    for (const auto &entry : mounts) {
        const auto mount = entry.toObject();
        if (mount.value(QStringLiteral("Type")).toString() != QStringLiteral("bind"))
            continue;
        const auto source = QDir::cleanPath(mount.value(QStringLiteral("Source")).toString());
        const auto destination = QDir::cleanPath(mount.value(QStringLiteral("Destination")).toString());
        if (!source.startsWith(QLatin1Char('/')) || !destination.startsWith(QLatin1Char('/')))
            continue;
        const auto prefix = source.endsWith(QLatin1Char('/')) ? source : source + QLatin1Char('/');
        if (source.size() <= longest || (path != source && !path.startsWith(prefix)))
            continue;
        longest = source.size();
        result = path == source ? destination
                               : QDir::cleanPath(destination + QLatin1Char('/') + path.mid(prefix.size()));
    }
    return result;
}

} // namespace ww::discovery
