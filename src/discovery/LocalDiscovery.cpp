// Wulfwall — read-only discovery of the local Linux system.
// SPDX-License-Identifier: MIT
#include "discovery/LocalDiscovery.h"

#include "core/Logging.h"
#include "discovery/DiscoveryParsers.h"
#include "transport/ProcessRunner.h"

#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QHostInfo>
#include <QRegularExpression>
#include <QtConcurrent>

namespace ww::discovery {
namespace {

constexpr qint64 kMaxConfigFileBytes = 1024 * 1024;

/// Read a system configuration file. Symlinks are followed on purpose: on
/// modern distributions /etc/os-release is a symlink into /usr/lib, and refusing
/// it would silently hide the distribution. The path is never user supplied, and
/// the size cap still applies.
QString readTextFile(const QString &path, bool *ok = nullptr)
{
    if (ok != nullptr)
        *ok = false;
    const QFileInfo info(path);
    if (!info.isFile())
        return {};
    if (info.size() > kMaxConfigFileBytes)
        return {};
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text))
        return {};
    if (ok != nullptr)
        *ok = true;
    return QString::fromUtf8(file.readAll());
}

QString firstToken(const QString &line)
{
    const QStringList parts = line.split(QRegularExpression(QStringLiteral("\\s+")),
                                        Qt::SkipEmptyParts);
    return parts.isEmpty() ? QString() : parts.first();
}

} // namespace

LocalDiscovery::LocalDiscovery(core::Uuid nodeId, DiscoveryOptions options)
    : m_nodeId(std::move(nodeId)),
      m_options(std::move(options)),
      m_cancelled(std::make_shared<std::atomic<bool>>(false))
{
}

domain::DiscoverySnapshot LocalDiscovery::collect()
{
    QElapsedTimer timer;
    timer.start();

    domain::DiscoverySnapshot snapshot;
    snapshot.runId = core::newUuid();
    snapshot.nodeId = m_nodeId;

    if (m_options.system && !cancelled())
        collectSystem(snapshot);
    if (m_options.network && !cancelled())
        collectNetwork(snapshot);
    if (m_options.firewall && !cancelled())
        collectFirewall(snapshot);
    if (m_options.docker && !cancelled())
        collectDocker(snapshot);
    if (m_options.vpn && !cancelled())
        collectVpn(snapshot);
    if (m_options.proxies && !cancelled())
        collectProxies(snapshot);
    if (m_options.services && !cancelled())
        collectServices(snapshot);

    if (cancelled())
        snapshot.warnings.append(QStringLiteral("discovery was cancelled; results are partial"));

    snapshot.capturedAt = QDateTime::currentDateTimeUtc();
    snapshot.durationMs = timer.elapsed();
    return snapshot;
}

void LocalDiscovery::collectSystem(domain::DiscoverySnapshot &snapshot)
{
    bool ok = false;
    const QString osRelease = readTextFile(QStringLiteral("/etc/os-release"), &ok);
    if (ok) {
        if (const auto values = parseOsRelease(osRelease)) {
            snapshot.distribution = values->value(QStringLiteral("PRETTY_NAME"));
            if (snapshot.distribution.isEmpty())
                snapshot.distribution = values->value(QStringLiteral("NAME"));
            snapshot.osVersion = values->value(QStringLiteral("VERSION_ID"));
        } else {
            snapshot.warnings.append(QStringLiteral("/etc/os-release could not be parsed"));
        }
    } else {
        snapshot.warnings.append(QStringLiteral("/etc/os-release is not readable"));
    }

    snapshot.hostname = QHostInfo::localHostName();
    if (auto result = transport::ProcessRunner::run(QStringLiteral("uname"),
                                                   {QStringLiteral("-r"), QStringLiteral("-m")});
        result && result->succeeded()) {
        const QStringList parts = result->outputText().split(QRegularExpression(QStringLiteral("\\s+")),
                                                            Qt::SkipEmptyParts);
        if (!parts.isEmpty())
            snapshot.kernel = parts.first();
        if (parts.size() > 1)
            snapshot.architecture = parts.at(1);
    } else {
        snapshot.warnings.append(QStringLiteral("uname is unavailable; kernel information is missing"));
    }
}

void LocalDiscovery::collectNetwork(domain::DiscoverySnapshot &snapshot)
{
    auto addresses = transport::ProcessRunner::run(QStringLiteral("ip"),
                                                   {QStringLiteral("-j"), QStringLiteral("addr"),
                                                    QStringLiteral("show")},
                                                   {m_options.timeoutMs, 8 * 1024 * 1024});
    if (addresses && addresses->succeeded()) {
        if (auto parsed = parseIpJsonAddresses(addresses->standardOutput)) {
            snapshot.interfaces = std::move(*parsed);
        } else {
            snapshot.warnings.append(QStringLiteral("interface list could not be parsed: ")
                                     + parsed.error().message());
        }
    } else {
        snapshot.warnings.append(QStringLiteral("ip address discovery failed; install iproute2"));
    }

    auto routes = transport::ProcessRunner::run(QStringLiteral("ip"),
                                                {QStringLiteral("-j"), QStringLiteral("route"),
                                                 QStringLiteral("show")},
                                                {m_options.timeoutMs, 4 * 1024 * 1024});
    if (routes && routes->succeeded()) {
        if (auto parsed = parseIpJsonRoutes(routes->standardOutput))
            snapshot.routes = std::move(*parsed);
        else
            snapshot.warnings.append(QStringLiteral("routing table could not be parsed"));
    }

    for (const domain::DiscoveredInterface &iface : snapshot.interfaces) {
        for (const domain::DiscoveredAddress &address : iface.addresses) {
            if (address.family == QStringLiteral("inet6") && address.scope != QStringLiteral("host"))
                snapshot.ipv6Enabled = true;
        }
    }

    if (auto forwarding = transport::ProcessRunner::run(
            QStringLiteral("sysctl"),
            {QStringLiteral("-n"), QStringLiteral("net.ipv4.ip_forward")}, {3000, 4096});
        forwarding && forwarding->succeeded()) {
        snapshot.ipForwarding = forwarding->outputText().trimmed() == QStringLiteral("1");
    }
}


void LocalDiscovery::collectFirewall(domain::DiscoverySnapshot &snapshot)
{
    auto &firewall = snapshot.firewall;

    const bool haveNft = transport::ProcessRunner::executableExists(QStringLiteral("nft"));
    const bool haveIptables = transport::ProcessRunner::executableExists(QStringLiteral("iptables"));
    const bool haveIptablesLegacy =
        transport::ProcessRunner::executableExists(QStringLiteral("iptables-legacy"));
    const bool haveUfw = transport::ProcessRunner::executableExists(QStringLiteral("ufw"));
    const bool haveFirewalld = transport::ProcessRunner::executableExists(QStringLiteral("firewall-cmd"));

    if (haveNft) {
        // Read-only listing. This is the machine readable form nftables provides.
        if (auto result = transport::ProcessRunner::run(
                QStringLiteral("nft"),
                {QStringLiteral("-j"), QStringLiteral("list"), QStringLiteral("ruleset")},
                {m_options.timeoutMs, 8 * 1024 * 1024});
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
                    QStringLiteral("nftables ruleset is not readable as an unprivileged user"));
            }
        }
    } else {
        snapshot.warnings.append(QStringLiteral("nft is not installed"));
    }

    if (haveIptables) {
        if (auto result = transport::ProcessRunner::run(QStringLiteral("iptables-save"), {},
                                                       {m_options.timeoutMs, 8 * 1024 * 1024});
            result && result->succeeded()) {
            firewall.iptablesSave = result->outputText();
        } else {
            firewall.ownershipNotes.append(
                QStringLiteral("iptables-save requires privileges and was skipped"));
        }
    }
    if (haveIptablesLegacy) {
        if (auto result = transport::ProcessRunner::run(QStringLiteral("iptables-legacy-save"), {},
                                                       {m_options.timeoutMs, 4 * 1024 * 1024});
            result && result->succeeded()) {
            firewall.iptablesLegacySave = result->outputText();
        }
    }
    if (haveUfw) {
        if (auto result = transport::ProcessRunner::run(QStringLiteral("ufw"),
                                                       {QStringLiteral("status"),
                                                        QStringLiteral("verbose")},
                                                       {m_options.timeoutMs, 256 * 1024});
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
        snapshot.warnings.append(
            QStringLiteral("both nftables and iptables report rules: this host may use a mixed "
                           "backend, so ownership must be reviewed before deployment"));
    }
}

void LocalDiscovery::collectDocker(domain::DiscoverySnapshot &snapshot)
{
    if (!transport::ProcessRunner::executableExists(QStringLiteral("docker"))) {
        return;
    }
    auto containers = transport::ProcessRunner::run(
        QStringLiteral("docker"),
        {QStringLiteral("ps"), QStringLiteral("-a"), QStringLiteral("--no-trunc"),
         QStringLiteral("--format"), QStringLiteral("json")},
        {m_options.timeoutMs, 8 * 1024 * 1024});
    if (!containers) {
        snapshot.warnings.append(QStringLiteral("docker is installed but could not be queried"));
        return;
    }
    if (!containers->succeeded()) {
        snapshot.warnings.append(QStringLiteral("docker container list failed: ")
                                 + containers->errorText().trimmed().left(200));
        return;
    }
    auto parsed = parseDockerPsJson(containers->standardOutput);
    if (!parsed) {
        snapshot.warnings.append(QStringLiteral("docker container list could not be parsed"));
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
        auto inspectedResult = transport::ProcessRunner::run(
            QStringLiteral("docker"),
            {QStringLiteral("inspect"), QStringLiteral("--format"),
             QStringLiteral("{{json .NetworkSettings.Networks}}"), container.containerId},
            {m_options.timeoutMs, 512 * 1024});
        if (!inspectedResult || !inspectedResult->succeeded())
            continue;
        if (auto addresses = parseDockerNetworksJson(inspectedResult->standardOutput, container.name))
            container.addresses = std::move(*addresses);
    }
}

void LocalDiscovery::collectVpn(domain::DiscoverySnapshot &snapshot)
{
    if (!transport::ProcessRunner::executableExists(QStringLiteral("wg"))) {
        return;
    }
    auto interfaces = transport::ProcessRunner::run(QStringLiteral("wg"), {QStringLiteral("show")},
                                                   {m_options.timeoutMs, 512 * 1024});
    if (!interfaces) {
        snapshot.warnings.append(QStringLiteral("wg is installed but could not be queried"));
        return;
    }
    if (!interfaces->succeeded()) {
        snapshot.warnings.append(
            QStringLiteral("WireGuard state requires privileges; interface list is unavailable"));
        return;
    }
    auto parsed = parseWgShow(interfaces->outputText());
    if (!parsed) {
        snapshot.warnings.append(QStringLiteral("WireGuard output could not be parsed"));
        return;
    }
    snapshot.vpnInterfaces = std::move(*parsed);

    // Machine readable peer metrics (handshake age, byte counters).
    const auto handshakes = transport::ProcessRunner::run(
        QStringLiteral("wg"), {QStringLiteral("show"), QStringLiteral("all"),
                               QStringLiteral("latest-handshakes")}, {m_options.timeoutMs, 512 * 1024});
    const auto transfer = transport::ProcessRunner::run(
        QStringLiteral("wg"), {QStringLiteral("show"), QStringLiteral("all"),
                               QStringLiteral("transfer")}, {m_options.timeoutMs, 512 * 1024});
    if (handshakes && handshakes->succeeded() && transfer && transfer->succeeded()) {
        const auto metrics = parseWgPeerMetrics(handshakes->outputText(), transfer->outputText());
        for (domain::DiscoveredVpnInterface &vpn : snapshot.vpnInterfaces) {
            for (domain::DiscoveredVpnPeer &peer : vpn.peers) {
                const auto it = metrics.constFind(peer.publicKey);
                if (it == metrics.constEnd())
                    continue;
                peer.latestHandshakeEpoch = it->latestHandshakeEpoch;
                peer.receiveBytes = it->receiveBytes;
                peer.transmitBytes = it->transmitBytes;
            }
        }
    }
}

void LocalDiscovery::collectProxies(domain::DiscoverySnapshot &snapshot)
{
    // nginx
    const QString nginxRoot = QStringLiteral("/etc/nginx");
    if (QFileInfo::exists(nginxRoot + QStringLiteral("/nginx.conf"))) {
        domain::DiscoveredProxy proxy;
        proxy.software = QStringLiteral("nginx");
        proxy.configRoot = nginxRoot;
        const QStringList candidates{
            nginxRoot + QStringLiteral("/sites-enabled"),
            nginxRoot + QStringLiteral("/conf.d"),
            nginxRoot + QStringLiteral("/nginx.conf"),
        };
        for (const QString &candidate : candidates) {
            QStringList files;
            const QFileInfo info(candidate);
            if (info.isDir()) {
                const QStringList entries =
                    QDir(candidate).entryList({QStringLiteral("*")}, QDir::Files, QDir::Name);
                for (const QString &entry : entries)
                    files.append(candidate + QLatin1Char('/') + entry);
            } else if (info.isFile()) {
                files.append(candidate);
            }
            for (const QString &file : files) {
                if (files.size() > 64)
                    break;
                bool ok = false;
                const QString content = readTextFile(file, &ok);
                if (!ok)
                    continue;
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
        }
        if (proxy.serverNames.isEmpty() && proxy.destinations.isEmpty()) {
            proxy.warnings.append(QStringLiteral("no virtual hosts found; configuration may be "
                                                 "unreadable without privileges"));
        }
        snapshot.proxies.append(proxy);
    }

    // Apache2
    const QString apacheRoot = QStringLiteral("/etc/apache2");
    if (QFileInfo::exists(apacheRoot + QStringLiteral("/apache2.conf"))) {
        domain::DiscoveredProxy proxy;
        proxy.software = QStringLiteral("apache2");
        proxy.configRoot = apacheRoot;
        const QString sitesDir = apacheRoot + QStringLiteral("/sites-enabled");
        const QStringList entries = QDir(sitesDir).entryList({QStringLiteral("*")}, QDir::Files,
                                                             QDir::Name);
        for (const QString &entry : entries) {
            bool ok = false;
            const QString content = readTextFile(sitesDir + QLatin1Char('/') + entry, &ok);
            if (!ok)
                continue;
            for (const QString &rawLine : content.split(QLatin1Char('\n'))) {
                const QString line = rawLine.trimmed();
                if (line.startsWith(QStringLiteral("ServerName")))
                    proxy.serverNames.append(firstToken(line.mid(10)));
                else if (line.startsWith(QStringLiteral("ProxyPass")))
                    proxy.destinations.append(firstToken(line.mid(9)));
                else if (line.contains(QStringLiteral("SSLEngine on")))
                    proxy.tlsTermination = true;
            }
        }
        snapshot.proxies.append(proxy);
    }

    // Caddy
    const QString caddyFile = QStringLiteral("/etc/caddy/Caddyfile");
    if (QFileInfo::exists(caddyFile)) {
        domain::DiscoveredProxy proxy;
        proxy.software = QStringLiteral("caddy");
        proxy.configRoot = caddyFile;
        bool ok = false;
        const QString content = readTextFile(caddyFile, &ok);
        if (ok) {
            for (const QString &rawLine : content.split(QLatin1Char('\n'))) {
                const QString line = rawLine.trimmed();
                if (line.isEmpty() || line.startsWith(QLatin1Char('#'))
                    || line.startsWith(QLatin1Char('}'))) {
                    continue;
                }
                if (line.endsWith(QLatin1Char('{')))
                    proxy.serverNames.append(firstToken(line));
                else if (line.startsWith(QStringLiteral("reverse_proxy")))
                    proxy.destinations.append(firstToken(line.mid(13)));
            }
        }
        snapshot.proxies.append(proxy);
    }
}

void LocalDiscovery::collectServices(domain::DiscoverySnapshot &snapshot)
{
    if (transport::ProcessRunner::executableExists(QStringLiteral("ss"))) {
        if (auto result = transport::ProcessRunner::run(
                QStringLiteral("ss"),
                {QStringLiteral("-tulpn"), QStringLiteral("-H")}, {m_options.timeoutMs, 2 * 1024 * 1024});
            result && result->succeeded()) {
            if (auto sockets = parseSsOutput(result->outputText()))
                snapshot.sockets = std::move(*sockets);
            else
                snapshot.warnings.append(QStringLiteral("listening sockets could not be parsed"));
        }
    }

    if (transport::ProcessRunner::executableExists(QStringLiteral("systemctl"))) {
        if (auto result = transport::ProcessRunner::run(
                QStringLiteral("systemctl"),
                {QStringLiteral("list-units"), QStringLiteral("--type=service"),
                 QStringLiteral("--state=running"), QStringLiteral("--no-legend"),
                 QStringLiteral("--plain"), QStringLiteral("--no-pager")},
                {m_options.timeoutMs, 1024 * 1024});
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
    m_watcher = new QFutureWatcher<ww::domain::DiscoverySnapshot>(this);
    connect(m_watcher, &QFutureWatcher<domain::DiscoverySnapshot>::finished, this, [this] {
        m_running = false;
        const auto result = m_watcher->result();
        if (m_collector && m_collector->cancelled())
            emit progress(QStringLiteral("Discovery cancelled"));
        emit finished(result);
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
    if (m_running)
        return;
    m_running = true;
    m_collector = std::make_shared<LocalDiscovery>(nodeId, options);
    std::shared_ptr<LocalDiscovery> collector = m_collector;
    emit started();
    emit progress(QStringLiteral("Collecting read-only system state"));
    m_watcher->setFuture(QtConcurrent::run([collector] { return collector->collect(); }));
}

void DiscoveryRunner::cancel()
{
    if (m_collector)
        m_collector->requestCancel();
}

} // namespace ww::discovery
