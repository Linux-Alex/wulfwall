// SPDX-License-Identifier: MIT
#include "discovery/CaddyConfig.h"

#include <QJsonArray>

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
            bool hadSubroute = false;
            bool servesLocalContent = false;
            for (const auto &handlerValue : route.value(QStringLiteral("handle")).toArray()) {
                const auto handler = handlerValue.toObject();
                const auto kind = handler.value(QStringLiteral("handler")).toString();
                if (kind == QStringLiteral("subroute")) {
                    hadSubroute = true;
                    routes(handler.value(QStringLiteral("routes")).toArray(), site, found, depth + 1);
                } else if (kind == QStringLiteral("file_server") || kind == QStringLiteral("static_response")) {
                    servesLocalContent = true;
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
            if (!site.destinations.isEmpty() || !site.warnings.isEmpty() || servesLocalContent
                || (!hadSubroute && !hosts.isEmpty()))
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
    return found;
}

} // namespace ww::discovery
