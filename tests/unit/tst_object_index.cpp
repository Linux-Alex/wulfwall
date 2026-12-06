// Wulfwall — group expansion, cycle detection and service/address resolution.
// SPDX-License-Identifier: MIT
#include "core/Ip.h"
#include "domain/BuiltinObjects.h"
#include "domain/ObjectIndex.h"

#include <QTest>

using namespace ww;

namespace {

domain::NetworkObject makeHost(const QString &name, const QString &address)
{
    domain::NetworkObject object;
    object.id = core::newUuid();
    object.type = domain::ObjectType::Ipv4Host;
    object.name = name;
    object.value = address;
    return object;
}

domain::NetworkObject makeService(const QString &name, const QString &port, bool tcp = true)
{
    domain::NetworkObject object;
    object.id = core::newUuid();
    object.type = tcp ? domain::ObjectType::TcpService : domain::ObjectType::UdpService;
    object.name = name;
    object.value = port;
    return object;
}

domain::NetworkObject makeGroup(const QString &name, domain::ObjectType type,
                                const QList<core::Uuid> &members)
{
    domain::NetworkObject object;
    object.id = core::newUuid();
    object.type = type;
    object.name = name;
    object.members = members;
    return object;
}

} // namespace

class TestObjectIndex : public QObject {
    Q_OBJECT

private slots:
    void flattensNestedGroups();
    void detectsSelfReference();
    void detectsIndirectCycle();
    void wouldCreateCycle();
    void resolvesAddressesThroughGroups();
    void resolvesServicesThroughGroups();
    void dynamicObjectUsesResolvedValues();
    void missingMemberIsReported();
    void depthLimitProtectsTheStack();
    void anyObjectContributesNothing();
};

void TestObjectIndex::flattensNestedGroups()
{
    const auto hostA = makeHost(QStringLiteral("A"), QStringLiteral("10.0.0.1"));
    const auto hostB = makeHost(QStringLiteral("B"), QStringLiteral("10.0.0.2"));
    const auto inner = makeGroup(QStringLiteral("Inner"), domain::ObjectType::GroupStatic, {hostB.id});
    const auto outer = makeGroup(QStringLiteral("Outer"), domain::ObjectType::GroupStatic,
                                 {hostA.id, inner.id});
    domain::ObjectIndex index({hostA, hostB, inner, outer});
    const auto leaves = index.flatten(outer.id);
    QVERIFY(leaves.has_value());
    QCOMPARE(leaves->size(), 2);
    QCOMPARE(leaves->at(0)->name, QStringLiteral("A"));
    QCOMPARE(leaves->at(1)->name, QStringLiteral("B"));
}

void TestObjectIndex::detectsSelfReference()
{
    domain::NetworkObject group = makeGroup(QStringLiteral("Loop"), domain::ObjectType::GroupStatic, {});
    group.members = {group.id};
    domain::ObjectIndex index({group});
    const auto leaves = index.flatten(group.id);
    QVERIFY(!leaves.has_value());
    QCOMPARE(leaves.error().code(), core::ErrorCode::ValidationFailure);
    QVERIFY(!index.cyclicGroups().isEmpty());
}

void TestObjectIndex::detectsIndirectCycle()
{
    const auto a = makeGroup(QStringLiteral("A"), domain::ObjectType::GroupStatic, {});
    auto b = makeGroup(QStringLiteral("B"), domain::ObjectType::GroupStatic, {a.id});
    domain::NetworkObject aWithCycle = a;
    aWithCycle.members = {b.id};
    domain::ObjectIndex index({aWithCycle, b});
    QVERIFY(!index.flatten(aWithCycle.id).has_value());
    QCOMPARE(index.cyclicGroups().size(), 2);
}

void TestObjectIndex::wouldCreateCycle()
{
    const auto a = makeGroup(QStringLiteral("A"), domain::ObjectType::GroupStatic, {});
    const auto b = makeGroup(QStringLiteral("B"), domain::ObjectType::GroupStatic, {a.id});
    domain::ObjectIndex index({a, b});
    QVERIFY(index.wouldCreateCycle(a.id, b.id));      // b already contains a
    QVERIFY(index.wouldCreateCycle(a.id, a.id));      // self
    QVERIFY(!index.wouldCreateCycle(b.id, a.id));     // already true edge, not new
}

void TestObjectIndex::resolvesAddressesThroughGroups()
{
    const auto hostA = makeHost(QStringLiteral("A"), QStringLiteral("10.0.0.1"));
    const auto hostB = makeHost(QStringLiteral("B"), QStringLiteral("10.0.1.0/24"));
    const auto group = makeGroup(QStringLiteral("G"), domain::ObjectType::GroupStatic, {hostA.id, hostB.id});
    domain::ObjectIndex index({hostA, hostB, group});
    const auto addresses = index.addressesOf(group.id);
    QVERIFY(addresses.has_value());
    QCOMPARE(addresses->size(), 2);
    const auto cidr = core::Cidr::parse(QStringLiteral("10.0.1.0/24"));
    QVERIFY(cidr.has_value());
    bool found = false;
    for (const core::AddressExpression &expression : *addresses) {
        if (expression.kind() == core::AddressExpression::Kind::Cidr
            && expression.cidr() == *cidr) {
            found = true;
        }
    }
    QVERIFY(found);
}

void TestObjectIndex::resolvesServicesThroughGroups()
{
    const auto tcp = makeService(QStringLiteral("HTTPS"), QStringLiteral("443"));
    const auto udp = makeService(QStringLiteral("DNS"), QStringLiteral("53"), false);
    const auto group = makeGroup(QStringLiteral("Web"), domain::ObjectType::GroupStatic, {tcp.id, udp.id});
    domain::ObjectIndex index({tcp, udp, group});
    const auto services = index.servicesOf(group.id);
    QVERIFY(services.has_value());
    QCOMPARE(services->size(), 2);
    QCOMPARE(services->at(0).protocol, domain::ServiceProtocol::Tcp);
    QCOMPARE(services->at(0).firstPort, 443);
    QCOMPARE(services->at(1).protocol, domain::ServiceProtocol::Udp);
}

void TestObjectIndex::dynamicObjectUsesResolvedValues()
{
    domain::NetworkObject fqdn;
    fqdn.id = core::newUuid();
    fqdn.type = domain::ObjectType::Fqdn;
    fqdn.name = QStringLiteral("intranet.example.com");
    fqdn.value = QStringLiteral("intranet.example.com");
    fqdn.dynamicMode = domain::DynamicMode::Dns;
    // Unresolved dynamic objects contribute nothing: a deployment must never
    // silently widen a rule because DNS was unavailable.
    domain::ObjectIndex unresolved({fqdn});
    const auto none = unresolved.addressesOf(fqdn.id);
    QVERIFY(none.has_value());
    QCOMPARE(none->size(), 0);

    fqdn.resolution.resolved = true;
    fqdn.resolution.values = {QStringLiteral("10.20.30.40"), QStringLiteral("2001:db8::40")};
    domain::ObjectIndex resolved({fqdn});
    const auto values = resolved.addressesOf(fqdn.id);
    QVERIFY(values.has_value());
    QCOMPARE(values->size(), 2);
    QCOMPARE(values->at(0).family(), core::IpFamily::V4);
    QCOMPARE(values->at(1).family(), core::IpFamily::V6);
}

void TestObjectIndex::missingMemberIsReported()
{
    const auto group = makeGroup(QStringLiteral("G"), domain::ObjectType::GroupStatic, {core::newUuid()});
    domain::ObjectIndex index({group});
    const auto leaves = index.flatten(group.id);
    QVERIFY(!leaves.has_value());
    QCOMPARE(leaves.error().code(), core::ErrorCode::NotFound);
}

void TestObjectIndex::depthLimitProtectsTheStack()
{
    QList<domain::NetworkObject> objects;
    core::Uuid previous;
    for (int i = 0; i < 40; ++i) {
        auto group = makeGroup(QStringLiteral("G%1").arg(i), domain::ObjectType::GroupStatic,
                               previous.isNull() ? QList<core::Uuid>{}
                                                 : QList<core::Uuid>{previous});
        previous = group.id;
        objects.append(group);
    }
    domain::ObjectIndex index(objects);
    const auto leaves = index.flatten(previous);
    QVERIFY(!leaves.has_value());
    QVERIFY(leaves.error().message().contains(QStringLiteral("deeper")));
}

void TestObjectIndex::anyObjectContributesNothing()
{
    const auto host = makeHost(QStringLiteral("A"), QStringLiteral("10.0.0.1"));
    domain::ObjectIndex index({host, domain::makeAnyObject(QDateTime::currentDateTimeUtc())});
    const auto addresses = index.addressesOf(domain::anyObjectId());
    QVERIFY(addresses.has_value());
    QCOMPARE(addresses->size(), 0);
    const auto services = index.servicesOf(domain::anyObjectId());
    QVERIFY(services.has_value());
    QCOMPARE(services->size(), 0);
}

QTEST_MAIN(TestObjectIndex)
#include "tst_object_index.moc"
