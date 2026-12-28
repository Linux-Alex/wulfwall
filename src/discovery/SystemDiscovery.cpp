// Wulfwall — read-only discovery of a target system.
// SPDX-License-Identifier: MIT
#include "discovery/SystemDiscovery.h"

#include "discovery/ApacheConfig.h"
#include "discovery/CaddyConfig.h"

#include "core/Logging.h"
#include "discovery/DiscoveryParsers.h"

#include <QElapsedTimer>
#include <QHostInfo>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QtConcurrent>

#include <algorithm>

namespace ww::discovery {
namespace {

constexpr qint64 kMaxConfigFileBytes = 1024 * 1024;
const QString kContext = QStringLiteral("discovery");



} // namespace

SystemDiscovery::SystemDiscovery(core::Uuid nodeId, DiscoveryOptions options)
    : m_nodeId(std::move(nodeId)),
      m_channel(transport::localChannel()),
      m_options(std::move(options)),
      m_cancelled(std::make_shared<std::atomic<bool>>(false))
{
}

SystemDiscovery::SystemDiscovery(core::Uuid nodeId,
                                 std::shared_ptr<const transport::Channel> channel,
                                 DiscoveryOptions options)
    : m_nodeId(std::move(nodeId)),
      m_channel(std::move(channel)),
      m_options(std::move(options)),
      m_cancelled(std::make_shared<std::atomic<bool>>(false))
{
    if (!m_channel)
        m_channel = transport::localChannel();
}

QString SystemDiscovery::target() const
{
    return m_channel != nullptr ? m_channel->describe() : QStringLiteral("local");
}

void SystemDiscovery::warn(domain::DiscoverySnapshot &snapshot, const QString &message) const
{
    // Every warning names the target: with several nodes in play, "nft is not
    // installed" is useless without knowing on which host.
    if (m_channel != nullptr && m_channel->isRemote())
        snapshot.warnings.append(QStringLiteral("[%1] %2").arg(target(), message));
    else
        snapshot.warnings.append(message);
}

QString SystemDiscovery::readConfig(const QString &path, bool privileged, bool *ok) const
{
    if (ok != nullptr)
        *ok = false;
    auto result = m_channel->readTextFile(path, kMaxConfigFileBytes, privileged);
    if (!result)
        return {};
    if (ok != nullptr)
        *ok = true;
    return *result;
}

core::Status SystemDiscovery::checkConnection() const
{
    if (!m_channel->isRemote())
        return {};
    const auto probe = m_channel->run(QStringLiteral("true"), {}, {m_options.timeoutMs, 4096}, false);
    if (!probe)
        return std::unexpected(probe.error());
    if (!probe->succeeded())
        return core::fail(core::ErrorCode::IoFailure,
                          QStringLiteral("Could not reach %1: %2")
                              .arg(target(), probe->errorText().trimmed()));
    return {};
}

domain::DiscoverySnapshot SystemDiscovery::collect(
    const std::function<void(const QString &)> &progress)
{
    QElapsedTimer timer;
    timer.start();

    domain::DiscoverySnapshot snapshot;
    snapshot.runId = core::newUuid();
    snapshot.nodeId = m_nodeId;

    const auto runStage = [&](bool enabled, const QString &label, auto collectStage) {
        if (enabled && !cancelled()) {
            if (progress)
                progress(label);
            (this->*collectStage)(snapshot);
        }
    };
    runStage(m_options.system, DiscoveryRunner::tr("Reading system information…"),
             &SystemDiscovery::collectSystem);
    runStage(m_options.network, DiscoveryRunner::tr("Reading network interfaces and routes…"),
             &SystemDiscovery::collectNetwork);
    runStage(m_options.firewall, DiscoveryRunner::tr("Reading firewall rules…"),
             &SystemDiscovery::collectFirewall);
    runStage(m_options.docker, DiscoveryRunner::tr("Discovering Docker containers…"),
             &SystemDiscovery::collectDocker);
    runStage(m_options.vpn, DiscoveryRunner::tr("Discovering VPN interfaces…"),
             &SystemDiscovery::collectVpn);
    runStage(m_options.proxies, DiscoveryRunner::tr("Reading reverse proxy configurations…"),
             &SystemDiscovery::collectProxies);
    runStage(m_options.services, DiscoveryRunner::tr("Reading listening services…"),
             &SystemDiscovery::collectServices);

    if (cancelled())
        snapshot.warnings.append(QStringLiteral("discovery was cancelled; results are partial"));

    snapshot.capturedAt = QDateTime::currentDateTimeUtc();
    snapshot.durationMs = timer.elapsed();
    return snapshot;
}

void SystemDiscovery::collectSystem(domain::DiscoverySnapshot &snapshot)
{
    bool ok = false;
    const QString osRelease = readConfig(QStringLiteral("/etc/os-release"), false, &ok);
    if (ok) {
        if (const auto values = parseOsRelease(osRelease)) {
            snapshot.distribution = values->value(QStringLiteral("PRETTY_NAME"));
            if (snapshot.distribution.isEmpty())
                snapshot.distribution = values->value(QStringLiteral("NAME"));
            snapshot.osVersion = values->value(QStringLiteral("VERSION_ID"));
        } else {
            warn(snapshot, QStringLiteral("/etc/os-release could not be parsed"));
        }
    } else {
        warn(snapshot, QStringLiteral("/etc/os-release is not readable"));
    }

    auto uname = m_channel->run(QStringLiteral("uname"),
                                {QStringLiteral("-r"), QStringLiteral("-m")},
                                {m_options.timeoutMs, 4096}, false);
    if (uname && uname->succeeded()) {
        const QStringList parts = uname->outputText().split(
            QRegularExpression(QStringLiteral("\\s+")), Qt::SkipEmptyParts);
        if (!parts.isEmpty())
            snapshot.kernel = parts.first();
        if (parts.size() > 1)
            snapshot.architecture = parts.at(1);
    } else {
        warn(snapshot, QStringLiteral("uname is unavailable; kernel information is missing"));
    }

    // The host name of the target, not of the machine running Wulfwall.
    auto hostname = m_channel->run(QStringLiteral("uname"), {QStringLiteral("-n")},
                                   {m_options.timeoutMs, 4096}, false);
    if (hostname && hostname->succeeded())
        snapshot.hostname = hostname->outputText().trimmed();
    if (snapshot.hostname.isEmpty()) {
        snapshot.hostname = m_channel->isRemote() ? QString() : QHostInfo::localHostName();
        if (snapshot.hostname.isEmpty())
            warn(snapshot, QStringLiteral("the host name could not be determined"));
    }
}

void SystemDiscovery::collectNetwork(domain::DiscoverySnapshot &snapshot)
{
    auto addresses = m_channel->run(QStringLiteral("ip"),
                                    {QStringLiteral("-j"), QStringLiteral("addr"),
                                     QStringLiteral("show")},
                                    {m_options.timeoutMs, 8 * 1024 * 1024}, false);
    if (addresses && addresses->succeeded()) {
        if (auto parsed = parseIpJsonAddresses(addresses->standardOutput)) {
            snapshot.interfaces = std::move(*parsed);
        } else {
            warn(snapshot, QStringLiteral("interface list could not be parsed: ")
                              + parsed.error().message());
        }
    } else {
        warn(snapshot, QStringLiteral("ip address discovery failed; install iproute2"));
    }

    auto routes = m_channel->run(QStringLiteral("ip"),
                                 {QStringLiteral("-j"), QStringLiteral("route"),
                                  QStringLiteral("show")},
                                 {m_options.timeoutMs, 4 * 1024 * 1024}, false);
    if (routes && routes->succeeded()) {
        if (auto parsed = parseIpJsonRoutes(routes->standardOutput))
            snapshot.routes = std::move(*parsed);
        else
            warn(snapshot, QStringLiteral("routing table could not be parsed"));
    } else {
        warn(snapshot, QStringLiteral("routing table discovery failed"));
    }

    for (const domain::DiscoveredInterface &iface : snapshot.interfaces) {
        for (const domain::DiscoveredAddress &address : iface.addresses) {
            if (address.family == QStringLiteral("inet6") && address.scope != QStringLiteral("host"))
                snapshot.ipv6Enabled = true;
        }
    }

    if (auto forwarding = m_channel->run(
            QStringLiteral("sysctl"),
            {QStringLiteral("-n"), QStringLiteral("net.ipv4.ip_forward")}, {3000, 4096}, true);
        forwarding && forwarding->succeeded()) {
        snapshot.ipForwarding = forwarding->outputText().trimmed() == QStringLiteral("1");
    }
}

void SystemDiscovery::collectFirewall(domain::DiscoverySnapshot &snapshot)
{
    auto &firewall = snapshot.firewall;

    const bool haveNft = m_channel->hasTool(QStringLiteral("nft"));
    const bool haveIptables = m_channel->hasTool(QStringLiteral("iptables"));
    const bool haveIptablesLegacy = m_channel->hasTool(QStringLiteral("iptables-legacy"));
    const bool haveUfw = m_channel->hasTool(QStringLiteral("ufw"));
    const bool haveFirewalld = m_channel->hasTool(QStringLiteral("firewall-cmd"));

    if (haveNft) {
        // Read-only listing. This is the machine readable form nftables provides.
        // Reading it needs root, which on a managed node means the agent's helper.
        if (auto result = m_channel->run(
                QStringLiteral("nft"),
                {QStringLiteral("-j"), QStringLiteral("list"), QStringLiteral("ruleset")},
                {m_options.timeoutMs, 8 * 1024 * 1024}, true);
            result) {
            if (result->succeeded()) {
                firewall.nftRulesetJson = result->outputText();
                if (auto summary = summariseNftablesJson(result->standardOutput)) {
                    firewall.tables = summary->tables;
                    firewall.managedByWulfwall = summary->containsWulfwallTables;
                    if (summary->containsDockerChains) {
                        firewall.ownershipNotes.append(
                            QStringLiteral("Docker-managed tables or chains detected; Wulfwall "
                                           "will not modify them"));
                    }
                }
            } else {
                firewall.ownershipNotes.append(
                    QStringLiteral("nftables ruleset is not readable with the privileges the "
                                   "agent has"));
            }
        }
    } else {
        warn(snapshot, QStringLiteral("nft is not installed"));
    }

    if (haveIptables) {
        if (auto result = m_channel->run(QStringLiteral("iptables-save"), {},
                                        {m_options.timeoutMs, 8 * 1024 * 1024}, true);
            result && result->succeeded()) {
            firewall.iptablesSave = result->outputText();
        } else {
            firewall.ownershipNotes.append(
                QStringLiteral("iptables-save requires privileges and was skipped"));
        }
    }
    if (haveIptablesLegacy) {
        if (auto result = m_channel->run(QStringLiteral("iptables-legacy-save"), {},
                                        {m_options.timeoutMs, 4 * 1024 * 1024}, true);
            result && result->succeeded()) {
            firewall.iptablesLegacySave = result->outputText();
        }
    }
    if (haveUfw) {
        if (auto result = m_channel->run(QStringLiteral("ufw"),
                                        {QStringLiteral("status"),
                                         QStringLiteral("verbose")},
                                        {m_options.timeoutMs, 256 * 1024}, true);
            result && result->succeeded()) {
            firewall.ufwStatus = summariseUfwStatus(result->outputText());
        }
    }

    // Backend classification. Mixed environments are called out explicitly
    // instead of being silently normalised.
    if (haveNft && !firewall.nftRulesetJson.isEmpty()) {
        firewall.backend = domain::FirewallBackendKind::Nftables;
    } else if (haveIptablesLegacy && !firewall.iptablesLegacySave.isEmpty()) {
        firewall.backend = domain::FirewallBackendKind::IptablesLegacy;
    } else if (haveIptables && !firewall.iptablesSave.isEmpty()) {
        firewall.backend = domain::FirewallBackendKind::IptablesNft;
    } else if (haveUfw) {
        firewall.backend = domain::FirewallBackendKind::Ufw;
    } else if (haveFirewalld) {
        firewall.backend = domain::FirewallBackendKind::Firewalld;
    }
    if (haveNft && (haveIptables || haveIptablesLegacy) && !firewall.iptablesSave.isEmpty()) {
        warn(snapshot, QStringLiteral("both nftables and iptables report rules: this host may "
                                     "use a mixed backend, so ownership must be reviewed before "
                                     "deployment"));
    }
}

void SystemDiscovery::collectDocker(domain::DiscoverySnapshot &snapshot)
{
    if (!m_channel->hasTool(QStringLiteral("docker")))
        return;
    auto containers = m_channel->run(
        QStringLiteral("docker"),
        {QStringLiteral("ps"), QStringLiteral("-a"), QStringLiteral("--no-trunc"),
         QStringLiteral("--format"), QStringLiteral("json")},
        {m_options.timeoutMs, 8 * 1024 * 1024}, true);
    if (!containers) {
        warn(snapshot, QStringLiteral("docker is installed but could not be queried"));
        return;
    }
    if (!containers->succeeded()) {
        warn(snapshot, QStringLiteral("docker container list failed: ")
                           + containers->errorText().trimmed().left(200));
        return;
    }
    auto parsed = parseDockerPsJson(containers->standardOutput);
    if (!parsed) {
        warn(snapshot, QStringLiteral("docker container list could not be parsed"));
        return;
    }
    snapshot.containers = std::move(*parsed);

    // Container addresses need one inspect call each; cap the work so a host with
    // hundreds of containers cannot stall discovery.
    int inspected = 0;
    for (domain::DiscoveredContainer &container : snapshot.containers) {
        if (inspected >= 64 || cancelled())
            break;
        ++inspected;
        auto inspectedResult = m_channel->run(
            QStringLiteral("docker"),
            {QStringLiteral("inspect"), QStringLiteral("--format"),
             QStringLiteral("{{json .NetworkSettings.Networks}}"), container.containerId},
            {m_options.timeoutMs, 512 * 1024}, true);
        if (!inspectedResult || !inspectedResult->succeeded())
            continue;
        if (auto addresses = parseDockerNetworksJson(inspectedResult->standardOutput, container.name))
            container.addresses = std::move(*addresses);
    }
}

void SystemDiscovery::collectVpn(domain::DiscoverySnapshot &snapshot)
{
    const auto collect = [&](const QString &container) {
        const auto wg = [&](const QStringList &arguments) {
            if (container.isEmpty())
                return m_channel->run(QStringLiteral("wg"), arguments,
                                      {m_options.timeoutMs, 512 * 1024}, true);
            return m_channel->run(QStringLiteral("docker"),
                QStringList{QStringLiteral("exec"), QStringLiteral("-e"),
                            QStringLiteral("WG_HIDE_KEYS=always"), container, QStringLiteral("wg")} + arguments,
                {m_options.timeoutMs, 512 * 1024}, true);
        };
        const auto result = wg({QStringLiteral("show")});
        if (!result || !result->succeeded()) {
            warn(snapshot, container.isEmpty() ? QStringLiteral("Could not read host WireGuard state.")
                                               : QStringLiteral("Could not read WireGuard in %1.").arg(container));
            return;
        }
        auto parsed = parseWgShow(result->outputText());
        if (!parsed) {
            warn(snapshot, QStringLiteral("WireGuard output could not be parsed."));
            return;
        }
        const auto handshakes = wg({QStringLiteral("show"), QStringLiteral("all"),
                                    QStringLiteral("latest-handshakes")});
        const auto transfer = wg({QStringLiteral("show"), QStringLiteral("all"), QStringLiteral("transfer")});
        for (auto &iface : *parsed) {
            iface.insideContainer = !container.isEmpty();
            iface.containerName = container;
        }
        if (handshakes && handshakes->succeeded() && transfer && transfer->succeeded()) {
            const auto metrics = parseWgPeerMetrics(handshakes->outputText(), transfer->outputText());
            for (auto &iface : *parsed) {
                for (auto &peer : iface.peers) {
                    const auto metric = metrics.constFind({iface.name, peer.publicKey});
                    if (metric == metrics.cend())
                        continue;
                    peer.latestHandshakeEpoch = metric->latestHandshakeEpoch;
                    peer.receiveBytes = metric->receiveBytes;
                    peer.transmitBytes = metric->transmitBytes;
                }
            }
        }
        snapshot.vpnInterfaces.append(*parsed);
    };
    if (m_channel->hasTool(QStringLiteral("wg")))
        collect({});
    for (const auto &container : m_options.wireGuardContainers) {
        static const QRegularExpression name(QStringLiteral("^[A-Za-z0-9][A-Za-z0-9_.-]*$"));
        if (!cancelled() && name.match(container).hasMatch())
            collect(container);
    }
}

void SystemDiscovery::collectProxies(domain::DiscoverySnapshot &snapshot)
{
    // nginx
    const QString nginxRoot = QStringLiteral("/etc/nginx");
    if (m_channel->pathKind(nginxRoot + QStringLiteral("/nginx.conf"), true).value_or(
            transport::Channel::PathKind::Missing)
        == transport::Channel::PathKind::File) {
        domain::DiscoveredProxy proxy;
        proxy.software = QStringLiteral("nginx");
        proxy.configRoot = nginxRoot;
        const QStringList candidates{
            nginxRoot + QStringLiteral("/sites-enabled"),
            nginxRoot + QStringLiteral("/conf.d"),
        };
        QStringList files;
        for (const QString &candidate : candidates) {
            auto names = m_channel->listFiles(candidate, true);
            if (!names)
                continue;
            for (const QString &name : *names)
                files.append(candidate + QLatin1Char('/') + name);
        }
        files.append(nginxRoot + QStringLiteral("/nginx.conf"));
        int parsedFiles = 0;
        for (const QString &file : files) {
            if (parsedFiles >= 64)
                break;
            bool ok = false;
            const QString content = readConfig(file, true, &ok);
            if (!ok)
                continue;
            ++parsedFiles;
            for (const QString &rawLine : content.split(QLatin1Char('\n'))) {
                const QString line = rawLine.trimmed();
                if (line.startsWith(QStringLiteral("server_name")))
                    proxy.serverNames.append(line.mid(11).remove(QLatin1Char(';')).trimmed());
                else if (line.startsWith(QStringLiteral("listen")))
                    proxy.listen.append(line.mid(6).remove(QLatin1Char(';')).trimmed());
                else if (line.startsWith(QStringLiteral("proxy_pass")))
                    proxy.destinations.append(line.mid(10).remove(QLatin1Char(';')).trimmed());
                else if (line.contains(QStringLiteral("ssl_certificate")))
                    proxy.tlsTermination = true;
            }
        }
        if (proxy.serverNames.isEmpty() && proxy.destinations.isEmpty()) {
            proxy.warnings.append(QStringLiteral("no virtual hosts found; configuration may be "
                                                "unreadable without privileges"));
        }
        snapshot.proxies.append(proxy);
    }

    const QString apacheSites = QStringLiteral("/etc/apache2/sites-enabled");
    if (m_channel->pathKind(apacheSites, false).value_or(transport::Channel::PathKind::Missing)
        == transport::Channel::PathKind::Directory) {
        // Old remote agents list only regular entries. Apache enables sites with symlinks.
        auto listed = m_channel->run(QStringLiteral("find"),
            {QStringLiteral("-L"), apacheSites, QStringLiteral("-maxdepth"), QStringLiteral("1"),
             QStringLiteral("-type"), QStringLiteral("f"), QStringLiteral("-name"),
             QStringLiteral("*.conf"), QStringLiteral("-printf"), QStringLiteral("%f\n")},
            {m_options.timeoutMs, 128 * 1024}, false);
        if (listed && listed->succeeded()) {
            auto names = listed->outputText().split(QLatin1Char('\n'), Qt::SkipEmptyParts);
            names.sort();
            for (const QString &name : names.first(std::min<qsizetype>(128, names.size()))) {
                if (cancelled())
                    break;
                if (name.contains(QLatin1Char('/')) || name.contains(QStringLiteral("..")))
                    continue;
                const auto path = apacheSites + QLatin1Char('/') + name;
                bool ok = false;
                const auto source = readConfig(path, m_channel->isRemote(), &ok);
                if (ok) {
                    snapshot.proxies.append(parseApacheSites(path, source));
                } else {
                    warn(snapshot, QStringLiteral("Could not read Apache site %1").arg(path));
                }
            }
        } else {
            warn(snapshot, QStringLiteral("Could not list enabled Apache sites"));
        }
    }

    auto proxySources = m_options.proxySources;
    const QString defaultCaddy = QStringLiteral("/etc/caddy/Caddyfile");
    if (m_channel->pathKind(defaultCaddy, false).value_or(transport::Channel::PathKind::Missing)
            == transport::Channel::PathKind::File
        && std::none_of(proxySources.cbegin(), proxySources.cend(), [&defaultCaddy](const auto &source) {
            return source.path == defaultCaddy && source.container.isEmpty();
        })) {
        proxySources.append({QStringLiteral("caddy"), QStringLiteral("Host Caddy"), defaultCaddy, {}});
    }
    static const QRegularExpression containerName(QStringLiteral("^[A-Za-z0-9][A-Za-z0-9_.-]*$"));
    for (const auto &source : proxySources) {
        if (cancelled())
            break;
        if (!source.path.startsWith(QLatin1Char('/'))
            || (!source.container.isEmpty() && !containerName.match(source.container).hasMatch()))
            continue;
        if (source.software == QStringLiteral("apache2") && source.container.isEmpty()) {
            bool ok = false;
            const auto contents = readConfig(source.path, false, &ok);
            if (!ok) {
                warn(snapshot, QStringLiteral("Cannot read Apache configuration %1.").arg(source.path));
                continue;
            }
            auto sites = parseApacheSites(source.path, contents);
            for (auto &site : sites)
                site.instance = source.name;
            snapshot.proxies.append(sites);
            continue;
        }
        if (source.software != QStringLiteral("caddy"))
            continue;
        const bool json = source.path.endsWith(QStringLiteral(".json"), Qt::CaseInsensitive);
        const QString program = json ? QStringLiteral("cat") : QStringLiteral("caddy");
        const QStringList args = json ? QStringList{QStringLiteral("--"), source.path}
                                      : QStringList{QStringLiteral("adapt"), QStringLiteral("--config"),
                                                    source.path, QStringLiteral("--adapter"),
                                                    QStringLiteral("caddyfile")};
        const auto readIn = [&](const QString &container, const QString &path) {
            auto arguments = args;
            arguments[json ? 1 : 2] = path;
            return container.isEmpty()
                ? m_channel->run(program, arguments, {m_options.timeoutMs, 2 * 1024 * 1024}, false)
                : m_channel->run(QStringLiteral("docker"), QStringList{QStringLiteral("exec"),
                    container, program} + arguments, {m_options.timeoutMs, 2 * 1024 * 1024}, true);
        };
        auto activePath = source.path;
        auto activeContainer = source.container;
        auto read = readIn(activeContainer, activePath);
        QString failure;
        if ((!read || !read->succeeded()) && !json) {
            QStringList containers;
            if (!source.container.isEmpty()) {
                containers.append(source.container);
            } else {
                for (const auto &candidate : snapshot.containers) {
                    if ((candidate.image.contains(QStringLiteral("caddy"), Qt::CaseInsensitive)
                         || candidate.name.contains(QStringLiteral("caddy"), Qt::CaseInsensitive))
                        && containerName.match(candidate.name).hasMatch())
                        containers.append(candidate.name);
                }
            }
            QList<QPair<QString, QString>> matches;
            for (const auto &container : containers) {
                if (cancelled())
                    break;
                const auto inspected = m_channel->run(QStringLiteral("docker"),
                    {QStringLiteral("inspect"), QStringLiteral("--format"),
                     QStringLiteral("{{json .Mounts}}"), container},
                    {m_options.timeoutMs, 256 * 1024}, true);
                if (inspected && inspected->succeeded() && !inspected->truncated) {
                    const auto path = caddyContainerPath(
                        QJsonDocument::fromJson(inspected->standardOutput).array(), source.path);
                    if (!path.isEmpty() && (path != activePath || container != activeContainer))
                        matches.append({container, path});
                }
            }
            if (matches.size() == 1) {
                activeContainer = matches.first().first;
                activePath = matches.first().second;
                read = readIn(activeContainer, activePath);
            } else if (matches.size() > 1) {
                failure = QStringLiteral("Several Caddy containers mount this file. Select the intended container and its path.");
            } else if (source.container.isEmpty()) {
                failure = QStringLiteral("Caddy could not adapt this host path and no matching Caddy bind mount was found. Check the path or select the container and its path.");
            }
        }
        auto sites = read && read->succeeded() && !read->truncated
            ? parseCaddyConfig(QJsonDocument::fromJson(read->standardOutput).object(), activePath, source.name)
            : QList<domain::DiscoveredProxy>{};
        if (sites.isEmpty()) {
            domain::DiscoveredProxy unresolved;
            unresolved.software = QStringLiteral("caddy");
            unresolved.configRoot = activePath;
            unresolved.instance = source.name;
            if (failure.isEmpty()) {
                failure = read && read->succeeded() && !read->truncated
                    ? QStringLiteral("No HTTP sites were found in the adapted Caddy configuration.")
                    : QStringLiteral("Caddy could not adapt this file. Check its path, permissions and imports in the selected environment.");
            }
            unresolved.warnings.append(failure);
            sites.append(unresolved);
        }
        for (auto &site : sites) {
            site.containerName = activeContainer;
            if (activePath != source.path)
                site.hostConfigPath = source.path;
        }
        snapshot.proxies.append(sites);
    }
}

void SystemDiscovery::collectServices(domain::DiscoverySnapshot &snapshot)
{
    if (m_channel->hasTool(QStringLiteral("ss"))) {
        if (auto result = m_channel->run(QStringLiteral("ss"),
                                        {QStringLiteral("-tulpn"), QStringLiteral("-H")},
                                        {m_options.timeoutMs, 2 * 1024 * 1024}, true);
            result && result->succeeded()) {
            if (auto sockets = parseSsOutput(result->outputText()))
                snapshot.sockets = std::move(*sockets);
            else
                warn(snapshot, QStringLiteral("listening sockets could not be parsed"));
        } else {
            warn(snapshot, QStringLiteral("listening sockets need privileges; install the "
                                          "Wulfwall agent to see them"));
        }
    }

    if (m_channel->hasTool(QStringLiteral("systemctl"))) {
        if (auto result = m_channel->run(
                QStringLiteral("systemctl"),
                {QStringLiteral("list-units"), QStringLiteral("--type=service"),
                 QStringLiteral("--state=running"), QStringLiteral("--no-legend"),
                 QStringLiteral("--plain"), QStringLiteral("--no-pager")},
                {m_options.timeoutMs, 1024 * 1024}, false);
            result && result->succeeded()) {
            for (const QString &rawLine : result->outputText().split(QLatin1Char('\n'))) {
                const QString line = rawLine.trimmed();
                if (line.isEmpty())
                    continue;
                const QStringList fields = line.split(QRegularExpression(QStringLiteral("\\s+")),
                                                      Qt::SkipEmptyParts);
                if (fields.size() < 4)
                    continue;
                domain::DiscoveredService service;
                service.unit = fields.at(0);
                service.state = fields.at(2);
                service.description = fields.mid(4).join(QLatin1Char(' '));
                snapshot.services.append(service);
                if (snapshot.services.size() > 512)
                    break;
            }
        }
    }
}

DiscoveryRunner::DiscoveryRunner(QObject *parent) : QObject(parent)
{
    qRegisterMetaType<ww::domain::DiscoverySnapshot>();
    m_watcher = new QFutureWatcher<core::Result<domain::DiscoverySnapshot>>(this);
    connect(m_watcher, &QFutureWatcher<core::Result<domain::DiscoverySnapshot>>::finished, this, [this] {
        m_running = false;
        const auto result = m_watcher->result();
        if (m_collector && m_collector->cancelled())
            emit progress(QStringLiteral("Discovery cancelled"));
        if (result)
            emit finished(*result);
        else
            emit failed(result.error());
        m_collector.reset();
    });
}

DiscoveryRunner::~DiscoveryRunner()
{
    if (m_collector)
        m_collector->requestCancel();
    if (m_watcher && m_watcher->isRunning())
        m_watcher->waitForFinished();
}

void DiscoveryRunner::start(const core::Uuid &nodeId, const DiscoveryOptions &options)
{
    startWith(std::make_shared<SystemDiscovery>(nodeId, options));
}

void DiscoveryRunner::start(const core::Uuid &nodeId,
                            std::shared_ptr<const transport::Channel> channel,
                            const DiscoveryOptions &options)
{
    startWith(std::make_shared<SystemDiscovery>(nodeId, std::move(channel), options));
}

void DiscoveryRunner::startWith(std::shared_ptr<SystemDiscovery> collector)
{
    if (m_running || !collector)
        return;
    m_running = true;
    m_collector = std::move(collector);
    std::shared_ptr<SystemDiscovery> running = m_collector;
    emit started();
    emit progress(tr("Checking connection…"));
    m_watcher->setFuture(QtConcurrent::run([this, running]() -> core::Result<domain::DiscoverySnapshot> {
        if (const auto status = running->checkConnection(); !status)
            return std::unexpected(status.error());
        return running->collect([this](const QString &message) {
            QMetaObject::invokeMethod(this, [this, message] {
                if (m_running)
                    emit progress(message);
            },
                                      Qt::QueuedConnection);
        });
    }));
}

void DiscoveryRunner::cancel()
{
    if (m_collector)
        m_collector->requestCancel();
}

} // namespace ww::discovery
