// Wulfwall — discovery parsers against recorded fixtures.
//
// Parsers handle untrusted tool output, so the fixtures include truncated and
// malformed documents on purpose.
// SPDX-License-Identifier: MIT
#include "discovery/DiscoveryParsers.h"
#include "discovery/ApacheConfig.h"
#include "discovery/CaddyConfig.h"
#include "discovery/CaddyfileSites.h"
#include <QJsonDocument>

#include <QTest>

using namespace ww;

class TestDiscoveryParsers : public QObject {
    Q_OBJECT

private slots:
    void parsesIpAddresses();
    void parsesRoutes();
    void rejectsMalformedJson();
    void parsesSsOutput();
    void parsesDockerPs();
    void skipsMalformedDockerLines();
    void parsesWgShowWithoutPrivateKeys();
    void mergesPeerMetrics();
    void summarisesNftables();
    void summarisesIptablesOwnership();
    void parsesOsRelease();
    void parsesApacheVirtualHostsAndUpstreams();
    void parsesCaddyNestedRoutes();
    void resolvesCaddyMounts();
    void locatesCaddySiteBlocks();
    void summarisesUfw();
};

void TestDiscoveryParsers::parsesCaddyNestedRoutes()
{
    const auto config = QJsonDocument::fromJson(R"JSON({
      "apps":{"http":{"servers":{"main":{"listen":[":443"],"routes":[
        {"match":[{"host":["example.test"]}],"handle":[{"handler":"subroute","routes":[
          {"match":[{"path":["/api/*"]}],"handle":[{"handler":"reverse_proxy",
            "upstreams":[{"dial":"backend:8080"}]}]},
          {"handle":[{"handler":"file_server"}]}
        ]}]},
        {"match":[{"host":["another.test"]}],"handle":[{"handler":"subroute","routes":[]}]}
      ]}}}}
    })JSON").object();
    const auto rows = discovery::parseCaddyConfig(config, QStringLiteral("/srv/proxy/Caddyfile"),
                                                   QStringLiteral("edge Caddy"));
    QCOMPARE(rows.size(), 2);
    QCOMPARE(rows.first().serverNames, QStringList{QStringLiteral("example.test")});
    QCOMPARE(rows.first().matchPaths, QStringList{QStringLiteral("/api/*")});
    QCOMPARE(rows.first().destinations, QStringList{QStringLiteral("backend:8080")});
    QCOMPARE(rows.first().configRoot, QStringLiteral("/srv/proxy/Caddyfile"));
    QCOMPARE(rows.last().serverNames, QStringList{QStringLiteral("another.test")});
    QVERIFY(rows.last().destinations.isEmpty());
}

void TestDiscoveryParsers::resolvesCaddyMounts()
{
    const auto mounts = QJsonDocument::fromJson(R"JSON([
        {"Type":"bind","Source":"/srv","Destination":"/config"},
        {"Type":"bind","Source":"/srv/proxy/Caddyfile","Destination":"/etc/caddy/Caddyfile"},
        {"Type":"volume","Source":"/srv/ignored","Destination":"/data"}
    ])JSON").array();
    QCOMPARE(discovery::caddyContainerPath(mounts, QStringLiteral("/srv/proxy/Caddyfile")),
             QStringLiteral("/etc/caddy/Caddyfile"));
    QCOMPARE(discovery::caddyContainerPath(mounts, QStringLiteral("/srv/proxy/sites/test")),
             QStringLiteral("/config/proxy/sites/test"));
    QVERIFY(discovery::caddyContainerPath(mounts, QStringLiteral("/srv-other/Caddyfile")).isEmpty());
}

void TestDiscoveryParsers::locatesCaddySiteBlocks()
{
    const auto source = QStringLiteral(R"CFG(# Global config
{
    debug
}
(common) {
    header X-Sample "space and } in a quoted value"
}
import sites/*.caddy
one.test,
www.one.test {
    reverse_proxy 127.0.0.1:8080
}
two.test {
    handle {
        respond "ok"
    }
}
)CFG");
    const auto sites = discovery::caddyfileSites(source);
    QVERIFY(sites);
    QCOMPARE(sites->size(), 2);
    QCOMPARE(sites->first().addresses, (QStringList{QStringLiteral("one.test"), QStringLiteral("www.one.test")}));
    const auto second = sites->last();
    auto draft = source;
    draft.remove(second.start, second.end - second.start);
    QVERIFY(draft.contains(QStringLiteral("import sites/*.caddy")));
    QVERIFY(draft.contains(QStringLiteral("(common) {")));
    QVERIFY(!draft.contains(QStringLiteral("two.test")));
    QVERIFY(!discovery::caddyfileSites(QStringLiteral("test {\nrespond <<END\n}")));
}

void TestDiscoveryParsers::parsesApacheVirtualHostsAndUpstreams()
{
    const auto path = QStringLiteral("/etc/apache2/sites-enabled/team.conf");
    const auto source = QStringLiteral(R"(<VirtualHost *:80>
  ServerName team.example.test
  ServerAlias www.team.example.test *.old.example.test
  ProxyPass "/api/" "http://127.0.0.1:8080/" timeout=3
  ProxyPassReverse "/api/" "http://127.0.0.1:8080/"
  ProxyPass /assets !
</VirtualHost>
<VirtualHost *:443>
  ServerName team.example.test
  SSLEngine on
  <Location "/socket/">
    ProxyPass "ws://localhost:9000/"
  </Location>
  ProxyPass /secret http://user:pass@localhost:9001/private?key=token
</VirtualHost>
)");
    const auto sites = discovery::parseApacheSites(path, source);
    QCOMPARE(sites.size(), 2);
    QCOMPARE(sites.at(0).sourceLine, 1);
    QCOMPARE(sites.at(0).configRoot, path);
    QCOMPARE(sites.at(0).serverNames.size(), 3);
    QCOMPARE(sites.at(0).destinations, QStringList{QStringLiteral("/api/ → http://127.0.0.1:8080/")});
    QCOMPARE(sites.at(1).listen, QStringList{QStringLiteral("*:443")});
    QVERIFY(sites.at(1).tlsTermination);
    QVERIFY(!sites.at(1).destinations.join(QLatin1Char(' ')).contains(QStringLiteral("pass@")));
    QVERIFY(!sites.at(1).destinations.join(QLatin1Char(' ')).contains(QStringLiteral("token")));
    QCOMPARE(discovery::editableApacheUpstreams(source, 1).size(), 2);
    const auto editable = discovery::editableApacheUpstreams(source, sites.at(1).sourceLine);
    QCOMPARE(editable.size(), 1);
    QCOMPARE(editable.first().url, QStringLiteral("ws://localhost:9000/"));
    domain::DiscoverySnapshot snapshot;
    snapshot.proxies = sites;
    QCOMPARE(domain::DiscoverySnapshot::fromJson(snapshot.toJson()).proxies.at(1).sourceLine,
             sites.at(1).sourceLine);
}

void TestDiscoveryParsers::parsesIpAddresses()
{
    const QByteArray json = R"([
      {"ifname":"lo","mtu":65536,"operstate":"UNKNOWN","link_type":"loopback",
       "addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host"}]},
      {"ifname":"eth0","mtu":1500,"operstate":"UP","address":"02:42:ac:11:00:02",
       "link_type":"ether",
       "addr_info":[{"family":"inet","local":"10.20.30.40","prefixlen":24,"scope":"global"},
                    {"family":"inet6","local":"2001:db8::40","prefixlen":64,"scope":"global"}]},
      {"ifname":"veth1234","mtu":1500,"operstate":"UP","master":"docker0","link_type":"ether",
       "addr_info":[]}
    ])";
    const auto interfaces = discovery::parseIpJsonAddresses(json);
    QVERIFY(interfaces.has_value());
    QCOMPARE(interfaces->size(), 3);
    QCOMPARE(interfaces->at(0).kind, QStringLiteral("loopback"));
    QCOMPARE(interfaces->at(1).kind, QStringLiteral("ether"));
    QVERIFY(interfaces->at(1).up);
    QCOMPARE(interfaces->at(1).addresses.size(), 2);
    QVERIFY(interfaces->at(2).dockerManaged);
}

void TestDiscoveryParsers::parsesRoutes()
{
    const QByteArray json = R"([
      {"dst":"default","gateway":"192.168.1.1","dev":"wlp4s0","metric":600,"protocol":"dhcp"},
      {"dst":"10.20.30.0/24","dev":"wg0","protocol":"static"}
    ])";
    const auto routes = discovery::parseIpJsonRoutes(json);
    QVERIFY(routes.has_value());
    QCOMPARE(routes->size(), 2);
    QCOMPARE(routes->at(0).destination, QStringLiteral("default"));
    QCOMPARE(routes->at(0).gateway, QStringLiteral("192.168.1.1"));
    QCOMPARE(routes->at(1).device, QStringLiteral("wg0"));
}

void TestDiscoveryParsers::rejectsMalformedJson()
{
    QVERIFY(!discovery::parseIpJsonAddresses(QByteArray("{not json")).has_value());
    QVERIFY(!discovery::parseIpJsonRoutes(QByteArray("[]extra")).has_value());
    // A JSON object where an array is expected must be refused, not guessed.
    QVERIFY(!discovery::parseIpJsonAddresses(QByteArray("{}")).has_value());
}

void TestDiscoveryParsers::parsesSsOutput()
{
    const QString output = QStringLiteral(
        "Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\n"
        "udp   UNCONN 0      0      0.0.0.0:631        0.0.0.0:*\n"
        "tcp   LISTEN 0      4096   127.0.0.53%lo:53  0.0.0.0:*\n"
        "tcp   LISTEN 0      128    [::]:22           [::]:*       users:((\"sshd\",pid=1,fd=3))\n");
    const auto sockets = discovery::parseSsOutput(output);
    QVERIFY(sockets.has_value());
    QCOMPARE(sockets->size(), 3);
    QCOMPARE(sockets->at(0).protocol, QStringLiteral("udp"));
    QCOMPARE(sockets->at(0).port, 631);
    QCOMPARE(sockets->at(1).port, 53);
    QCOMPARE(sockets->at(2).port, 22);
    QVERIFY(sockets->at(2).process.contains(QStringLiteral("sshd")));
}

void TestDiscoveryParsers::parsesDockerPs()
{
    const QByteArray output =
        "{\"ID\":\"abc123\",\"Names\":\"web\",\"Image\":\"nginx:1.27\",\"State\":\"running\","
        "\"Ports\":\"0.0.0.0:443->443/tcp, 0.0.0.0:80->80/tcp\","
        "\"Labels\":\"com.docker.compose.project=poseidon,com.example.role=web\"}\n";
    const auto containers = discovery::parseDockerPsJson(output);
    QVERIFY(containers.has_value());
    QCOMPARE(containers->size(), 1);
    QCOMPARE(containers->at(0).name, QStringLiteral("web"));
    QCOMPARE(containers->at(0).publishedPorts.size(), 2);
    QCOMPARE(containers->at(0).composeProject, QStringLiteral("poseidon"));
    QCOMPARE(containers->at(0).labels.value(QStringLiteral("com.example.role")),
             QStringLiteral("web"));
}

void TestDiscoveryParsers::skipsMalformedDockerLines()
{
    const QByteArray output =
        "{\"ID\":\"abc\",\"Names\":\"good\",\"State\":\"running\"}\n"
        "this is not json\n"
        "{\"ID\":\"def\",\"Names\":\"alsogood\",\"State\":\"exited\"}\n";
    const auto containers = discovery::parseDockerPsJson(output);
    QVERIFY(containers.has_value());
    QCOMPARE(containers->size(), 2);
}

void TestDiscoveryParsers::parsesWgShowWithoutPrivateKeys()
{
    const QString output = QStringLiteral(
        "interface: wg0\n"
        "  public key: SERVERPUBKEY=\n"
        "  private key: (hidden)\n"
        "  listening port: 51820\n"
        "\n"
        "peer: PEERPUBKEY=\n"
        "  preshared key: (hidden)\n"
        "  endpoint: 203.0.113.7:51820\n"
        "  allowed ips: 10.90.0.2/32\n"
        "  latest handshake: 1 minute, 20 seconds ago\n"
        "  transfer: 1.23 MiB received, 4.56 MiB sent\n");
    const auto interfaces = discovery::parseWgShow(output);
    QVERIFY(interfaces.has_value());
    QCOMPARE(interfaces->size(), 1);
    const domain::DiscoveredVpnInterface &vpn = interfaces->first();
    QCOMPARE(vpn.name, QStringLiteral("wg0"));
    QCOMPARE(vpn.publicKey, QStringLiteral("SERVERPUBKEY="));
    QCOMPARE(vpn.listenPort, QStringLiteral("51820"));
    QCOMPARE(vpn.peers.size(), 1);
    QCOMPARE(vpn.peers.first().publicKey, QStringLiteral("PEERPUBKEY="));
    QCOMPARE(vpn.peers.first().allowedIps.first(), QStringLiteral("10.90.0.2/32"));
    // Private and preshared keys are never stored.
    QVERIFY(vpn.publicKey != QStringLiteral("(hidden)"));
    QCOMPARE(vpn.peers.first().latestHandshakeEpoch, qint64{0});
}

void TestDiscoveryParsers::mergesPeerMetrics()
{
    const QString handshakes = QStringLiteral("wg0\tPEERA=\t1700000000\nwg1\tPEERA=\t0\n");
    const QString transfer = QStringLiteral("wg0\tPEERA=\t1024\t2048\nwg1\tPEERA=\t3\t10\n");
    const auto metrics = discovery::parseWgPeerMetrics(handshakes, transfer);
    QCOMPARE(metrics.size(), 2);
    const auto first = metrics.value({QStringLiteral("wg0"), QStringLiteral("PEERA=")});
    QCOMPARE(first.latestHandshakeEpoch, qint64{1700000000});
    QCOMPARE(first.receiveBytes, qint64{1024});
    QCOMPARE(first.transmitBytes, qint64{2048});
    const auto second = metrics.value({QStringLiteral("wg1"), QStringLiteral("PEERA=")});
    QCOMPARE(second.latestHandshakeEpoch, qint64{0});
    QCOMPARE(second.receiveBytes, qint64{3});
    QCOMPARE(second.transmitBytes, qint64{10});
}

void TestDiscoveryParsers::summarisesNftables()
{
    const QByteArray json = R"({"nftables":[
      {"metainfo":{"version":"1.0.9"}},
      {"table":{"family":"inet","name":"filter"}},
      {"chain":{"family":"inet","table":"filter","name":"DOCKER-USER"}},
      {"set":{"family":"inet","table":"filter","name":"allowed"}},
      {"table":{"family":"inet","name":"ww_wulfwall"}}
    ]})";
    const auto summary = discovery::summariseNftablesJson(json);
    QVERIFY(summary.has_value());
    QCOMPARE(summary->tables.size(), 2);
    QVERIFY(summary->containsDockerChains);
    QVERIFY(summary->containsWulfwallTables);
    QCOMPARE(summary->sets.size(), 1);
}

void TestDiscoveryParsers::summarisesIptablesOwnership()
{
    const QString dump = QStringLiteral(
        "*filter\n"
        ":INPUT ACCEPT [0:0]\n"
        ":DOCKER-USER - [0:0]\n"
        ":DOCKER-FORWARD - [0:0]\n"
        "-A INPUT -j ACCEPT\n"
        "-A DOCKER-USER -j RETURN\n"
        "COMMIT\n");
    const auto summary = discovery::summariseIptablesSave(dump);
    QVERIFY(summary.has_value());
    QCOMPARE(summary->tables.size(), 1);
    QCOMPARE(summary->dockerChains.size(), 2);
    QVERIFY(summary->otherChains.contains(QStringLiteral("INPUT")));
    QCOMPARE(summary->ruleLines, 2);
}

void TestDiscoveryParsers::parsesOsRelease()
{
    const QString content = QStringLiteral(
        "PRETTY_NAME=\"Ubuntu 26.04 LTS\"\n"
        "# a comment\n"
        "VERSION_ID=26.04\n"
        "ID=ubuntu\n");
    const auto values = discovery::parseOsRelease(content);
    QVERIFY(values.has_value());
    QCOMPARE(values->value(QStringLiteral("PRETTY_NAME")), QStringLiteral("Ubuntu 26.04 LTS"));
    QCOMPARE(values->value(QStringLiteral("VERSION_ID")), QStringLiteral("26.04"));
}

void TestDiscoveryParsers::summarisesUfw()
{
    const QString output = QStringLiteral(
        "Status: active\n"
        "Logging: on (low)\n"
        "Default: deny (incoming), allow (outgoing)\n"
        "22/tcp  ALLOW  192.0.2.0/24\n"
        "443/tcp ALLOW  Anywhere\n");
    const QString summary = discovery::summariseUfwStatus(output);
    QVERIFY(summary.contains(QStringLiteral("active")));
    QVERIFY(summary.contains(QStringLiteral("2 rule")));
}

QTEST_MAIN(TestDiscoveryParsers)
#include "tst_discovery_parsers.moc"
