// Wulfwall — network object and IP validation tests.
// SPDX-License-Identifier: MIT
#include "TestSupport.h"

#include "core/Ip.h"
#include "domain/NetworkObject.h"
#include "domain/ObjectType.h"
#include "domain/ServiceSpec.h"

#include <QTest>

using namespace ww;

class TestNetworkObject : public QObject {
    Q_OBJECT

private slots:
    void ipv4Parsing();
    void ipv6Parsing();
    void rejectsInvalidAddresses();
    void cidrContainment();
    void cidrOverlap();
    void rangeContainment();
    void mappedAddressesAreNormalised();
    void objectValueValidation_data();
    void objectValueValidation();
    void normalisation();
    void objectRoundTripJson();
    void buildInAnyObject();
};

void TestNetworkObject::ipv4Parsing()
{
    const auto address = core::IpAddress::parse(QStringLiteral("192.0.2.10"));
    QVERIFY(address.has_value());
    QCOMPARE(address->family(), core::IpFamily::V4);
    QCOMPARE(address->toString(), QStringLiteral("192.0.2.10"));
    // RFC 5737 documentation space is globally routable, not private.
    QVERIFY(!address->isPrivate());
}

void TestNetworkObject::ipv6Parsing()
{
    const auto address = core::IpAddress::parse(QStringLiteral("2001:db8:20::1"));
    QVERIFY(address.has_value());
    QCOMPARE(address->family(), core::IpFamily::V6);
    QCOMPARE(address->toString(), QStringLiteral("2001:db8:20::1"));

    const auto loopback = core::IpAddress::parse(QStringLiteral("::1"));
    QVERIFY(loopback.has_value());
    QVERIFY(loopback->isLoopback());

    const auto linkLocal = core::IpAddress::parse(QStringLiteral("fe80::1"));
    QVERIFY(linkLocal.has_value());
    QVERIFY(linkLocal->isLinkLocal());
}

void TestNetworkObject::rejectsInvalidAddresses()
{
    QVERIFY(!core::IpAddress::parse(QStringLiteral("")).has_value());
    QVERIFY(!core::IpAddress::parse(QStringLiteral("999.1.1.1")).has_value());
    QVERIFY(!core::IpAddress::parse(QStringLiteral("10.0.0.1/24")).has_value());
    QVERIFY(!core::IpAddress::parse(QStringLiteral("not an address")).has_value());
    QVERIFY(!core::Cidr::parse(QStringLiteral("10.0.0.0/33")).has_value());
    QVERIFY(!core::Cidr::parse(QStringLiteral("2001:db8::/129")).has_value());
    QVERIFY(!core::Cidr::parse(QStringLiteral("10.0.0.0/")).has_value());
}

void TestNetworkObject::cidrContainment()
{
    const auto cidr = core::Cidr::parse(QStringLiteral("10.20.30.0/24"));
    QVERIFY(cidr.has_value());
    const auto inside = core::IpAddress::parse(QStringLiteral("10.20.30.200"));
    const auto outside = core::IpAddress::parse(QStringLiteral("10.20.31.1"));
    const auto otherFamily = core::IpAddress::parse(QStringLiteral("2001:db8::1"));
    QVERIFY(inside.has_value());
    QVERIFY(outside.has_value());
    QVERIFY(otherFamily.has_value());
    QVERIFY(cidr->contains(*inside));
    QVERIFY(!cidr->contains(*outside));
    QVERIFY(!cidr->contains(*otherFamily)); // never leak across families
    QCOMPARE(cidr->addressCount(), quint64{256});
}

void TestNetworkObject::cidrOverlap()
{
    const auto a = core::Cidr::parse(QStringLiteral("10.0.0.0/8"));
    const auto b = core::Cidr::parse(QStringLiteral("10.20.0.0/16"));
    const auto c = core::Cidr::parse(QStringLiteral("11.0.0.0/8"));
    QVERIFY(a && b && c);
    QVERIFY(a->overlaps(*b));
    QVERIFY(b->overlaps(*a));
    QVERIFY(!a->overlaps(*c));
}

void TestNetworkObject::rangeContainment()
{
    const auto range = core::IpRange::parse(QStringLiteral("10.0.0.10-10.0.0.20"));
    QVERIFY(range.has_value());
    const auto inside = core::IpAddress::parse(QStringLiteral("10.0.0.15"));
    const auto below = core::IpAddress::parse(QStringLiteral("10.0.0.9"));
    QVERIFY(inside && below);
    QVERIFY(range->contains(*inside));
    QVERIFY(!range->contains(*below));
    // A reversed range is rejected rather than silently swapped.
    QVERIFY(!core::IpRange::parse(QStringLiteral("10.0.0.20-10.0.0.10")).has_value());
}

void TestNetworkObject::mappedAddressesAreNormalised()
{
    // ::ffff:10.0.0.1 must behave as the IPv4 address, otherwise a containment
    // test would silently fail and a rule would not match.
    const auto mapped = core::IpAddress::parse(QStringLiteral("::ffff:10.0.0.1"));
    QVERIFY(mapped.has_value());
    QCOMPARE(mapped->family(), core::IpFamily::V4);
    const auto cidr = core::Cidr::parse(QStringLiteral("10.0.0.0/24"));
    QVERIFY(cidr && cidr->contains(*mapped));
}

void TestNetworkObject::objectValueValidation_data()
{
    QTest::addColumn<int>("type");
    QTest::addColumn<QString>("value");
    QTest::addColumn<bool>("valid");

    const auto type = [](domain::ObjectType value) { return static_cast<int>(value); };
    QTest::newRow("ipv4 host") << type(domain::ObjectType::Ipv4Host) << "10.1.2.3" << true;
    QTest::newRow("ipv4 host v6") << type(domain::ObjectType::Ipv4Host) << "2001:db8::1" << false;
    QTest::newRow("ipv6 host") << type(domain::ObjectType::Ipv6Host) << "2001:db8::1" << true;
    QTest::newRow("subnet") << type(domain::ObjectType::Ipv4Subnet) << "10.0.0.0/24" << true;
    QTest::newRow("subnet bad prefix") << type(domain::ObjectType::Ipv4Subnet) << "10.0.0.0/64" << false;
    QTest::newRow("range") << type(domain::ObjectType::IpRange) << "10.0.0.1-10.0.0.5" << true;
    QTest::newRow("fqdn") << type(domain::ObjectType::Fqdn) << "intranet.example.com" << true;
    QTest::newRow("fqdn bad") << type(domain::ObjectType::Fqdn) << "bad_name.example.com" << false;
    QTest::newRow("mac") << type(domain::ObjectType::MacAddress) << "02:42:ac:11:00:02" << true;
    QTest::newRow("mac bad") << type(domain::ObjectType::MacAddress) << "02-42-ac-11-00-02" << true;
    QTest::newRow("ifname") << type(domain::ObjectType::Interface) << "wg0" << true;
    QTest::newRow("ifname too long") << type(domain::ObjectType::Interface)
                                     << "abcdefghijklmnopq" << false;
    QTest::newRow("tcp port") << type(domain::ObjectType::TcpService) << "443" << true;
    QTest::newRow("tcp port zero") << type(domain::ObjectType::TcpService) << "0" << false;
    QTest::newRow("tcp port high") << type(domain::ObjectType::TcpService) << "70000" << false;
    QTest::newRow("port range") << type(domain::ObjectType::PortRange) << "8000-8100" << true;
    QTest::newRow("port range reversed") << type(domain::ObjectType::PortRange) << "8100-8000" << false;
    QTest::newRow("protocol") << type(domain::ObjectType::Protocol) << "gre" << true;
    QTest::newRow("protocol number") << type(domain::ObjectType::Protocol) << "47" << true;
    QTest::newRow("protocol bad") << type(domain::ObjectType::Protocol) << "notaproto" << false;
    QTest::newRow("icmp name") << type(domain::ObjectType::IcmpService) << "echo-request" << true;
    QTest::newRow("icmp any") << type(domain::ObjectType::IcmpService) << "" << true;
    QTest::newRow("schedule always") << type(domain::ObjectType::Schedule) << "{\"always\":true}" << true;
    QTest::newRow("schedule bad json") << type(domain::ObjectType::Schedule) << "{" << false;
    QTest::newRow("label") << type(domain::ObjectType::DockerLabelSelector)
                           << "com.example.role=web" << true;
}

void TestNetworkObject::objectValueValidation()
{
    QFETCH(int, type);
    QFETCH(QString, value);
    QFETCH(bool, valid);
    const auto status = domain::validateObjectValue(static_cast<domain::ObjectType>(type), value);
    QCOMPARE(status.has_value(), valid);
    if (!valid)
        QVERIFY(!status.error().message().isEmpty());
}

void TestNetworkObject::normalisation()
{
    QCOMPARE(domain::normaliseObjectValue(domain::ObjectType::MacAddress,
                                          QStringLiteral("02-42-AC-11-00-02")),
             QStringLiteral("02:42:ac:11:00:02"));
    QCOMPARE(domain::normaliseObjectValue(domain::ObjectType::Fqdn,
                                          QStringLiteral(" Intranet.Example.COM ")),
             QStringLiteral("intranet.example.com"));
    QCOMPARE(domain::normaliseObjectValue(domain::ObjectType::Ipv4Subnet,
                                          QStringLiteral("10.0.0.1/24")),
             QStringLiteral("10.0.0.1/24"));
}

void TestNetworkObject::objectRoundTripJson()
{
    domain::NetworkObject object;
    object.id = core::newUuid();
    object.type = domain::ObjectType::Ipv4Subnet;
    object.name = QStringLiteral("Office LAN");
    object.value = QStringLiteral("192.0.2.0/24");
    object.description = QStringLiteral("Head office");
    object.tags = {QStringLiteral("management")};
    object.scope = domain::ObjectScope::Global;
    object.createdAt = QDateTime::currentDateTimeUtc();
    object.modifiedAt = object.createdAt;

    const auto parsed = domain::NetworkObject::fromJson(object.toJson());
    QVERIFY(parsed.has_value());
    QCOMPARE(parsed->id, object.id);
    QCOMPARE(parsed->name, object.name);
    QCOMPARE(parsed->value, object.value);
    QCOMPARE(parsed->tags, object.tags);
}

void TestNetworkObject::buildInAnyObject()
{
    const auto any = domain::makeAnyObject(QDateTime::currentDateTimeUtc());
    QCOMPARE(any.id, domain::anyObjectId());
    QCOMPARE(any.type, domain::ObjectType::Any);
    QVERIFY(domain::isBuiltInObjectType(any.type));
    // "Any" is valid in every column.
    QVERIFY(domain::isAllowedInAddressField(any.type));
    QVERIFY(domain::isAllowedInServiceField(any.type));
    QVERIFY(domain::isAllowedInZoneField(any.type));
}

QTEST_MAIN(TestNetworkObject)
#include "tst_network_object.moc"
