#include "connectionattemptstrategy.test.h"

#include <QtTest>
#include <wsnet/WSNetServerLocations.h>

#include "engine/firewall/firewallpolicy.h"
#include "engine/connectionmanager/attemptstrategy/autoconnectionattemptstrategy.h"
#include "engine/connectionmanager/attemptstrategy/connectionattemptstrategyfactory.h"
#include "engine/connectionmanager/attemptstrategy/customconfigconnectionattemptstrategy.h"
#include "engine/connectionmanager/attemptstrategy/manualconnectionattemptstrategy.h"
#include "engine/locationsmodel/customconfiglocationinfo.h"
#include "engine/locationsmodel/mutablelocationinfo.h"
#include "engine/locationsmodel/tests/customconfigfixtures.h"
#include "extraconfig_mock.h"
#include "types/locationid.h"
#include "types/proxysettings.h"

using customconfig_fixtures::makeOvpnCustomConfigLocationInfo;
using customconfig_fixtures::makeWireGuardCustomConfigLocationInfo;

namespace {

QSharedPointer<locationsmodel::MutableLocationInfo> makeLocationInfo()
{
    QVector<QSharedPointer<const locationsmodel::BaseNode>> nodes;
    nodes << QSharedPointer<const locationsmodel::BaseNode>(
        new locationsmodel::ApiLocationNode({"10.0.0.1", "10.0.0.1", "10.0.0.1"}, "node1", 1, "pubkey1", false, 101));
    nodes << QSharedPointer<const locationsmodel::BaseNode>(
        new locationsmodel::ApiLocationNode({"10.0.0.2", "10.0.0.2", "10.0.0.2"}, "node2", 1, "pubkey2", false, 102));
    nodes << QSharedPointer<const locationsmodel::BaseNode>(
        new locationsmodel::ApiLocationNode({"10.0.0.3", "10.0.0.3", "10.0.0.3"}, "node3", 1, "pubkey3", false, 103));
    return QSharedPointer<locationsmodel::MutableLocationInfo>::create(
        LocationID::createApiLocationId(1, "City", "Nick"), "Location", nodes, 0, "dns.host", "");
}

api_responses::PortMap makePortMap(const QVector<types::Protocol> &protocols)
{
    api_responses::PortMap portMap;
    for (const auto &protocol : protocols) {
        api_responses::PortItem item;
        item.protocol = protocol;
        item.heading = protocol.toLongString();
        item.use = "ip";
        item.ports = {443};
        portMap.items() << item;
    }
    return portMap;
}

QSharedPointer<locationsmodel::MutableLocationInfo> makeStaticIpsLocationInfo()
{
    api_responses::StaticIpPortsVector staticPorts;
    staticPorts << 1195 << 1196;
    QVector<QSharedPointer<const locationsmodel::BaseNode>> nodes;
    nodes << QSharedPointer<const locationsmodel::BaseNode>(
        new locationsmodel::StaticLocationNode({"10.1.0.1", "10.1.0.2", "10.1.0.3"}, "static1", "pubkey1", "10.255.255.1",
                                               "dns.static", "user1", "pass1", staticPorts, false, 201));
    return QSharedPointer<locationsmodel::MutableLocationInfo>::create(
        LocationID::createStaticIpsLocationId("City", "10.1.0.1"), "Static", nodes, 0, "dns.host", "");
}

} // namespace

void TestConnectionAttemptStrategy::initTestCase()
{
    qRegisterMetaType<QVector<types::ProtocolStatus>>("QVector<types::ProtocolStatus>");
}

void TestConnectionAttemptStrategy::init()
{
    ExtraConfigMock::reset();
}

void TestConnectionAttemptStrategy::testNodeIdentityFromWsnet()
{
    wsnet::ServerNode source;
    source.id = 101;
    source.host = "shared-host";
    source.ip = "192.0.2.1";
    source.ip2 = "192.0.2.2";
    source.ip3 = "192.0.2.3";

    api_responses::Node first;
    first.initFromWsnet(source);
    QCOMPARE(first.getId(), 101);

    api_responses::Node second;
    second.initFromWsnet(source);
    QVERIFY(first == second);
    source.id = 102;
    second.initFromWsnet(source);
    QCOMPARE(second.getId(), 102);
    QCOMPARE(first.getId(), 101);
    QVERIFY(first != second);
}

void TestConnectionAttemptStrategy::testManualWireGuardOverrideSelectsNodeByIp()
{
    auto li = makeLocationInfo();
    ExtraConfigMock::remoteIp = "10.0.0.2";

    ManualConnectionAttemptStrategy strategy(li, types::ConnectionSettings(types::Protocol::WIREGUARD, 443, false),
                                             makePortMap({types::Protocol::WIREGUARD}), "");

    QCOMPARE(li->getHostnameForSelectedNode(), QString("node2"));
    QCOMPARE(strategy.getCurrentConnectionSettings().nodeId, 102);
}

void TestConnectionAttemptStrategy::testManualOverrideIgnoredForNonWireGuard()
{
    auto li = makeLocationInfo();
    ExtraConfigMock::remoteIp = "10.0.0.2";

    ManualConnectionAttemptStrategy strategy(li, types::ConnectionSettings(types::Protocol::OPENVPN_UDP, 443, false),
                                             makePortMap({types::Protocol::OPENVPN_UDP}), "");

    QCOMPARE(li->getHostnameForSelectedNode(), QString("node1"));
}

void TestConnectionAttemptStrategy::testManualInvalidOverrideFallsBackToPreferredHostname()
{
    auto li = makeLocationInfo();
    ExtraConfigMock::remoteIp = "not-an-ip";

    ManualConnectionAttemptStrategy strategy(li, types::ConnectionSettings(types::Protocol::WIREGUARD, 443, false),
                                             makePortMap({types::Protocol::WIREGUARD}), "node3");

    QCOMPARE(li->getHostnameForSelectedNode(), QString("node3"));
}

void TestConnectionAttemptStrategy::testManualRetryAdvancesNode()
{
    auto li = makeLocationInfo();

    ManualConnectionAttemptStrategy strategy(li, types::ConnectionSettings(types::Protocol::WIREGUARD, 443, false),
                                             makePortMap({types::Protocol::WIREGUARD}), "");
    QCOMPARE(li->getHostnameForSelectedNode(), QString("node1"));
    QCOMPARE(strategy.getCurrentConnectionSettings().nodeId, 101);

    strategy.putFailedConnection();

    QCOMPARE(li->getHostnameForSelectedNode(), QString("node2"));
    QCOMPARE(strategy.getCurrentConnectionSettings().nodeId, 102);
}

void TestConnectionAttemptStrategy::testManualRetryKeepsPreferredNode()
{
    // With a preferred node set, a retry re-selects it rather than advancing to the next node.
    auto li = makeLocationInfo();

    ManualConnectionAttemptStrategy strategy(li, types::ConnectionSettings(types::Protocol::WIREGUARD, 443, false),
                                             makePortMap({types::Protocol::WIREGUARD}), "node2");
    QCOMPARE(li->getHostnameForSelectedNode(), QString("node2"));

    strategy.putFailedConnection();

    QCOMPARE(li->getHostnameForSelectedNode(), QString("node2"));
}

void TestConnectionAttemptStrategy::testManualRetryPreferredNodeMissingAdvances()
{
    // A preferred node absent from the location leaves the default node initially, and a retry
    // falls through to the next node instead of wedging on the missing one.
    auto li = makeLocationInfo();

    ManualConnectionAttemptStrategy strategy(li, types::ConnectionSettings(types::Protocol::WIREGUARD, 443, false),
                                             makePortMap({types::Protocol::WIREGUARD}), "ghost");
    QCOMPARE(li->getHostnameForSelectedNode(), QString("node1"));

    strategy.putFailedConnection();

    QCOMPARE(li->getHostnameForSelectedNode(), QString("node2"));
}

void TestConnectionAttemptStrategy::testAutoWireGuardOverrideSelectsNodeByIp()
{
    auto li = makeLocationInfo();
    ExtraConfigMock::remoteIp = "10.0.0.2";

    AutoConnectionAttemptStrategy strategy(li, makePortMap({types::Protocol::WIREGUARD}), false, false, false, "");

    QCOMPARE(li->getHostnameForSelectedNode(), QString("node2"));
    QCOMPARE(strategy.getCurrentConnectionSettings().nodeId, 102);
}

void TestConnectionAttemptStrategy::testAutoRetryReadsOverrideLive()
{
    auto li = makeLocationInfo();

    AutoConnectionAttemptStrategy strategy(li, makePortMap({types::Protocol::WIREGUARD}), false, false, false, "");
    QCOMPARE(li->getHostnameForSelectedNode(), QString("node1"));

    // The override is read live on every attempt, so a value appearing mid-walk applies to the
    // next node change.
    ExtraConfigMock::remoteIp = "10.0.0.3";
    strategy.putFailedConnection();

    QCOMPARE(li->getHostnameForSelectedNode(), QString("node3"));
}

void TestConnectionAttemptStrategy::testAutoWalkTwoAttemptsPerProtocolInOrder()
{
    auto li = makeLocationInfo();
    auto portMap = makePortMap({types::Protocol::WIREGUARD, types::Protocol::IKEV2, types::Protocol::OPENVPN_UDP});
    portMap.items()[1].ports = {500};
    portMap.items()[2].ports = {1194};

    AutoConnectionAttemptStrategy strategy(li, portMap, false, false, false, "");

    const QVector<QPair<types::Protocol, uint>> expected = {
        {types::Protocol::WIREGUARD, 443u}, {types::Protocol::WIREGUARD, 443u},
        {types::Protocol::IKEV2, 500u}, {types::Protocol::IKEV2, 500u},
        {types::Protocol::OPENVPN_UDP, 1194u}, {types::Protocol::OPENVPN_UDP, 1194u}};
    for (const auto &attempt : expected) {
        QVERIFY(!strategy.isFailed());
        const CurrentConnectionDescr descr = strategy.getCurrentConnectionSettings();
        QCOMPARE(descr.protocol, attempt.first);
        QCOMPARE(descr.port, attempt.second);
        strategy.putFailedConnection();
    }
    QVERIFY(strategy.isFailed());
}

void TestConnectionAttemptStrategy::testAutoProxyEnabledKeepsOnlyOpenVpnTcp()
{
    auto li = makeLocationInfo();
    auto portMap = makePortMap({types::Protocol::OPENVPN_UDP, types::Protocol::OPENVPN_TCP, types::Protocol::STUNNEL,
                                types::Protocol::WIREGUARD});

    // Only OpenVPN TCP can be carried through the proxy; every other protocol would bypass it.
    AutoConnectionAttemptStrategy strategy(li, portMap, true, false, false, "");

    const QVector<types::Protocol> expected = {types::Protocol::OPENVPN_TCP, types::Protocol::OPENVPN_TCP};
    for (const auto &protocol : expected) {
        QVERIFY(!strategy.isFailed());
        QCOMPARE(strategy.getCurrentConnectionSettings().protocol, protocol);
        strategy.putFailedConnection();
    }
    QVERIFY(strategy.isFailed());

    // A portmap without OpenVPN TCP leaves an empty walk under a proxy.
    AutoConnectionAttemptStrategy noTcp(li, makePortMap({types::Protocol::OPENVPN_UDP, types::Protocol::WIREGUARD}),
                                        true, false, false, "");
    QCOMPARE(noTcp.getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::UNINITIALIZED));
}

void TestConnectionAttemptStrategy::testAutoSocksUdpWalkKeepsUdpThenTcp()
{
    auto li = makeLocationInfo();
    auto portMap = makePortMap({types::Protocol::WIREGUARD, types::Protocol::OPENVPN_UDP, types::Protocol::OPENVPN_TCP,
                                types::Protocol::STUNNEL});

    // A SOCKS5 proxy with OpenVPN UDP through it enabled: UDP and TCP, nothing else.
    AutoConnectionAttemptStrategy strategy(li, portMap, true, false, false, "", true);
    const QVector<types::Protocol> expected = {types::Protocol::OPENVPN_UDP, types::Protocol::OPENVPN_UDP,
                                               types::Protocol::OPENVPN_TCP, types::Protocol::OPENVPN_TCP};
    for (const auto &protocol : expected) {
        QVERIFY(!strategy.isFailed());
        QCOMPARE(strategy.getCurrentConnectionSettings().protocol, protocol);
        strategy.putFailedConnection();
    }
    QVERIFY(strategy.isFailed());
}

void TestConnectionAttemptStrategy::testAutoSocksUdpDropMovesToTcp()
{
    auto li = makeLocationInfo();
    auto portMap = makePortMap({types::Protocol::OPENVPN_UDP, types::Protocol::OPENVPN_TCP});

    AutoConnectionAttemptStrategy strategy(li, portMap, true, false, false, "", true);
    QCOMPARE(strategy.getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::OPENVPN_UDP));
    QVERIFY(strategy.hasTcpAttemptAfterUdp());

    // The relay failed: the second UDP attempt (another node) is skipped.
    strategy.dropRemainingUdpAttempts();
    strategy.putFailedConnection();
    QVERIFY(!strategy.isFailed());
    QCOMPARE(strategy.getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::OPENVPN_TCP));
    QVERIFY(!strategy.hasTcpAttemptAfterUdp());
    strategy.dropRemainingUdpAttempts();   // nothing to drop on TCP
    strategy.putFailedConnection();
    QCOMPARE(strategy.getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::OPENVPN_TCP));
    strategy.putFailedConnection();
    QVERIFY(strategy.isFailed());

    // Without TCP in the walk there is nothing to move on to.
    AutoConnectionAttemptStrategy udpOnly(li, makePortMap({types::Protocol::OPENVPN_UDP}), true, false, false, "", true);
    QVERIFY(!udpOnly.hasTcpAttemptAfterUdp());

    // The same walk without UDP carriage (the default) is TCP only.
    AutoConnectionAttemptStrategy tcpOnly(li, portMap, true, false, false, "");
    QCOMPARE(tcpOnly.getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::OPENVPN_TCP));
    QVERIFY(!tcpOnly.hasTcpAttemptAfterUdp());
}

void TestConnectionAttemptStrategy::testAutoSkipWireguardProtocol()
{
    auto li = makeLocationInfo();
    auto portMap = makePortMap({types::Protocol::WIREGUARD, types::Protocol::IKEV2});

    AutoConnectionAttemptStrategy strategy(li, portMap, false, false, true, "");

    QCOMPARE(strategy.getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::IKEV2));
    strategy.putFailedConnection();
    QCOMPARE(strategy.getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::IKEV2));
    strategy.putFailedConnection();
    QVERIFY(strategy.isFailed());
}

void TestConnectionAttemptStrategy::testAutoLockdownSkipsIkev2()
{
    // Under macOS Lockdown Mode, IKEv2 is dropped from the automatic walk (NEVPNManager is blocked).
    auto li = makeLocationInfo();
    auto portMap = makePortMap({types::Protocol::WIREGUARD, types::Protocol::IKEV2, types::Protocol::OPENVPN_UDP});
    portMap.items()[2].ports = {1194};

    AutoConnectionAttemptStrategy strategy(li, portMap, false, true, false, "");

    const QVector<types::Protocol> expected = {
        types::Protocol::WIREGUARD, types::Protocol::WIREGUARD,
        types::Protocol::OPENVPN_UDP, types::Protocol::OPENVPN_UDP};
    for (const auto &protocol : expected) {
        QVERIFY(!strategy.isFailed());
        QCOMPARE(strategy.getCurrentConnectionSettings().protocol, protocol);
        strategy.putFailedConnection();
    }
    QVERIFY(strategy.isFailed());
}

void TestConnectionAttemptStrategy::testAutoHasProtocolChangedOnEvenAttemptsOnly()
{
    auto li = makeLocationInfo();

    AutoConnectionAttemptStrategy strategy(li, makePortMap({types::Protocol::WIREGUARD, types::Protocol::IKEV2}), false, false, false, "");

    QVERIFY(strategy.hasProtocolChanged());
    strategy.putFailedConnection();
    QVERIFY(!strategy.hasProtocolChanged());
    strategy.putFailedConnection();
    QVERIFY(strategy.hasProtocolChanged());
    strategy.putFailedConnection();
    QVERIFY(!strategy.hasProtocolChanged());
}

void TestConnectionAttemptStrategy::testAutoExhaustionAndReset()
{
    auto li = makeLocationInfo();

    AutoConnectionAttemptStrategy strategy(li, makePortMap({types::Protocol::WIREGUARD, types::Protocol::IKEV2}), false, false, false, "");

    for (int i = 0; i < 4; ++i) {
        strategy.putFailedConnection();
    }
    QVERIFY(strategy.isFailed());

    strategy.reset();

    QVERIFY(!strategy.isFailed());
    QCOMPARE(strategy.getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::WIREGUARD));
    QVERIFY(strategy.hasProtocolChanged());
    strategy.putFailedConnection();
    QVERIFY(!strategy.isFailed());
    QCOMPARE(strategy.getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::WIREGUARD));
}

void TestConnectionAttemptStrategy::testAutoDescrUsesFirstPortAndUseIpInd()
{
    QVector<QSharedPointer<const locationsmodel::BaseNode>> nodes;
    nodes << QSharedPointer<const locationsmodel::BaseNode>(
        new locationsmodel::ApiLocationNode({"10.0.0.1", "10.0.1.1", "10.0.2.1"}, "node1", 1, "pubkey1", true));
    auto li = QSharedPointer<locationsmodel::MutableLocationInfo>::create(
        LocationID::createApiLocationId(1, "City", "Nick"), "Location", nodes, 0, "dns.host", "x509name");
    auto portMap = makePortMap({types::Protocol::WIREGUARD});
    portMap.items()[0].use = "ip2";
    portMap.items()[0].ports = {1194, 443};

    AutoConnectionAttemptStrategy strategy(li, portMap, false, false, false, "");

    const CurrentConnectionDescr descr = strategy.getCurrentConnectionSettings();
    QCOMPARE(descr.connectionNodeType, CONNECTION_NODE_DEFAULT);
    QCOMPARE(descr.protocol, types::Protocol(types::Protocol::WIREGUARD));
    QCOMPARE(descr.port, 1194u);
    QCOMPARE(descr.ip, QString("10.0.1.1"));
    QCOMPARE(descr.hostname, QString("node1"));
    QCOMPARE(descr.wireGuard.peerPublicKey, QString("pubkey1"));
    QCOMPARE(descr.verifyX509name, QString("x509name"));
    QVERIFY(descr.isIpv6Support);
}

void TestConnectionAttemptStrategy::testAutoStaticIpsDescr()
{
    auto li = makeStaticIpsLocationInfo();
    auto portMap = makePortMap({types::Protocol::WIREGUARD, types::Protocol::IKEV2});
    portMap.items()[1].ports = {500};

    AutoConnectionAttemptStrategy strategy(li, portMap, false, false, false, "");

    CurrentConnectionDescr descr = strategy.getCurrentConnectionSettings();
    QCOMPARE(descr.connectionNodeType, CONNECTION_NODE_STATIC_IPS);
    QCOMPARE(descr.staticIps.credentials.username(), QString("user1"));
    QCOMPARE(descr.staticIps.credentials.password(), QString("pass1"));
    QCOMPARE(descr.staticIps.ports.size(), 2);
    QCOMPARE(descr.staticIps.ports[0], 1195u);
    QCOMPARE(descr.staticIps.ports[1], 1196u);
    // WireGuard attempts on a static-IPs location connect to the dedicated wg_ip, not the node ip.
    QCOMPARE(descr.ip, QString("10.255.255.1"));

    strategy.putFailedConnection();
    strategy.putFailedConnection();

    descr = strategy.getCurrentConnectionSettings();
    QCOMPARE(descr.protocol, types::Protocol(types::Protocol::IKEV2));
    QCOMPARE(descr.port, 500u);
    QCOMPARE(descr.connectionNodeType, CONNECTION_NODE_STATIC_IPS);
    QCOMPARE(descr.ip, QString("10.1.0.1"));
}

void TestConnectionAttemptStrategy::testAutoProtocolStatusCadenceAndContents()
{
    auto li = makeLocationInfo();
    auto portMap = makePortMap({types::Protocol::WIREGUARD, types::Protocol::IKEV2, types::Protocol::OPENVPN_UDP});
    portMap.items()[1].ports = {500};
    portMap.items()[2].ports = {1194};

    AutoConnectionAttemptStrategy strategy(li, portMap, false, false, false, "");
    QSignalSpy spy(&strategy, &IConnectionAttemptStrategy::protocolStatusChanged);

    // Odd attempt indices retry the same protocol, so no status change is broadcast.
    strategy.putFailedConnection();
    QCOMPARE(spy.count(), 0);

    strategy.putFailedConnection();
    QCOMPARE(spy.count(), 1);
    auto status = spy.at(0).at(0).value<QVector<types::ProtocolStatus>>();
    QCOMPARE(spy.at(0).at(1).toBool(), true);
    QCOMPARE(status.size(), 3);
    QCOMPARE(status[0].protocol, types::Protocol(types::Protocol::IKEV2));
    QCOMPARE(status[0].port, 500);
    QCOMPARE(status[0].status, types::ProtocolStatus::kUpNext);
    QCOMPARE(status[1].protocol, types::Protocol(types::Protocol::OPENVPN_UDP));
    QCOMPARE(status[1].status, types::ProtocolStatus::kDisconnected);
    QCOMPARE(status[2].protocol, types::Protocol(types::Protocol::WIREGUARD));
    QCOMPARE(status[2].status, types::ProtocolStatus::kFailed);

    strategy.putFailedConnection();
    QCOMPARE(spy.count(), 1);
    strategy.putFailedConnection();
    QCOMPARE(spy.count(), 2);
    strategy.putFailedConnection();
    QCOMPARE(spy.count(), 2);

    strategy.putFailedConnection();
    QVERIFY(strategy.isFailed());
    QCOMPARE(spy.count(), 3);
    status = spy.at(2).at(0).value<QVector<types::ProtocolStatus>>();
    QCOMPARE(status.size(), 3);
    for (const auto &s : status) {
        QCOMPARE(s.status, types::ProtocolStatus::kFailed);
    }
}

void TestConnectionAttemptStrategy::testManualFailsAfterTwoFailures()
{
    auto li = makeLocationInfo();

    ManualConnectionAttemptStrategy strategy(li, types::ConnectionSettings(types::Protocol::IKEV2, 443, false),
                                             makePortMap({types::Protocol::IKEV2}), "");
    QSignalSpy spy(&strategy, &IConnectionAttemptStrategy::protocolStatusChanged);
    QCOMPARE(li->getHostnameForSelectedNode(), QString("node1"));

    strategy.putFailedConnection();
    QVERIFY(!strategy.isFailed());
    QCOMPARE(spy.count(), 0);
    QCOMPARE(li->getHostnameForSelectedNode(), QString("node2"));

    strategy.putFailedConnection();
    QVERIFY(strategy.isFailed());
    QCOMPARE(spy.count(), 1);
    QVERIFY(spy.at(0).at(0).value<QVector<types::ProtocolStatus>>().isEmpty());
    QCOMPARE(spy.at(0).at(1).toBool(), false);
}

void TestConnectionAttemptStrategy::testManualStaticIpsWireguardIpOverride()
{
    auto li = makeStaticIpsLocationInfo();

    ManualConnectionAttemptStrategy strategy(li, types::ConnectionSettings(types::Protocol::WIREGUARD, 443, false),
                                             makePortMap({types::Protocol::WIREGUARD}), "");

    const CurrentConnectionDescr descr = strategy.getCurrentConnectionSettings();
    QCOMPARE(descr.connectionNodeType, CONNECTION_NODE_STATIC_IPS);
    QCOMPARE(descr.nodeId, 201);
    QCOMPARE(descr.protocol, types::Protocol(types::Protocol::WIREGUARD));
    QCOMPARE(descr.port, 443u);
    QCOMPARE(descr.ip, QString("10.255.255.1"));
    QCOMPARE(descr.staticIps.credentials.username(), QString("user1"));
    QCOMPARE(descr.staticIps.credentials.password(), QString("pass1"));
}

void TestConnectionAttemptStrategy::testFactoryCustomConfigLocation()
{
    auto li = makeOvpnCustomConfigLocationInfo();
    QVERIFY(!li.isNull());

    ConnectionAttemptStrategyFactory factory;
    QScopedPointer<IConnectionAttemptStrategy> strategy(
        factory.createStrategy(li, types::ConnectionSettings(types::Protocol::OPENVPN_UDP, 443, false),
                               makePortMap({types::Protocol::OPENVPN_UDP}), types::ProxySettings(), "", false, true, false));

    QVERIFY(!strategy->usesConnectTimeout());
    QVERIFY(strategy->surfacesTunnelTestFailure());
    QVERIFY(!strategy->isAutomaticMode());
    // The custom-config strategy never consults the cached-config advice; the factory must not seed it.
    QVERIFY(!strategy->hasUsableCachedConfig());
}

void TestConnectionAttemptStrategy::testFactoryAutoAlwaysOnPlusSkipsWireguardWithoutCachedConfig()
{
    auto li = makeLocationInfo();

    ConnectionAttemptStrategyFactory factory;
    QScopedPointer<IConnectionAttemptStrategy> strategy(
        factory.createStrategy(li, types::ConnectionSettings(types::Protocol::WIREGUARD, 443, true),
                               makePortMap({types::Protocol::WIREGUARD, types::Protocol::IKEV2}), types::ProxySettings(), "", true, false, false));

    QVERIFY(strategy->isAutomaticMode());
    QCOMPARE(strategy->getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::IKEV2));
    strategy->putFailedConnection();
    QCOMPARE(strategy->getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::IKEV2));
    strategy->putFailedConnection();
    // Only the two IKEv2 attempts existed: WireGuard never entered the walk.
    QVERIFY(strategy->isFailed());
}

void TestConnectionAttemptStrategy::testFactoryAutoAllProtocolsFilteredReportsErrorNode()
{
    auto li = makeLocationInfo();

    // Always On+ without a cached config filters WireGuard, leaving a WireGuard-only portmap with no
    // attempts at all: the empty walk must report an error node (ConnectionManager fails the attempt
    // with kLocationUnavailable) instead of indexing an empty list.
    ConnectionAttemptStrategyFactory factory;
    QScopedPointer<IConnectionAttemptStrategy> strategy(
        factory.createStrategy(li, types::ConnectionSettings(types::Protocol::WIREGUARD, 443, true),
                               makePortMap({types::Protocol::WIREGUARD}), types::ProxySettings(), "", true, false, false));

    QCOMPARE(strategy->getCurrentConnectionSettings().connectionNodeType, CONNECTION_NODE_ERROR);
    strategy->putFailedConnection();
    QVERIFY(strategy->isFailed());
}

void TestConnectionAttemptStrategy::testFactoryManualWireguardSubstitutedToIkev2()
{
    auto li = makeLocationInfo();
    auto portMap = makePortMap({types::Protocol::WIREGUARD, types::Protocol::IKEV2, types::Protocol::OPENVPN_UDP});
    portMap.items()[1].ports = {500};

    ConnectionAttemptStrategyFactory factory;
    QScopedPointer<IConnectionAttemptStrategy> strategy(
        factory.createStrategy(li, types::ConnectionSettings(types::Protocol::WIREGUARD, 443, false),
                               portMap, types::ProxySettings(), "", true, false, false));

    QVERIFY(!strategy->isAutomaticMode());
    const CurrentConnectionDescr descr = strategy->getCurrentConnectionSettings();
#ifdef Q_OS_LINUX
    // IKEv2 is unsupported on Linux; the substitution falls through to OpenVPN UDP.
    QCOMPARE(descr.protocol, types::Protocol(types::Protocol::OPENVPN_UDP));
    QCOMPARE(descr.port, 443u);
#else
    QCOMPARE(descr.protocol, types::Protocol(types::Protocol::IKEV2));
    QCOMPARE(descr.port, 500u);
#endif
}

void TestConnectionAttemptStrategy::testFactoryManualWireguardSubstitutionSkipsIkev2UnderLockdown()
{
    auto li = makeLocationInfo();
    auto portMap = makePortMap({types::Protocol::WIREGUARD, types::Protocol::IKEV2, types::Protocol::OPENVPN_UDP});
    portMap.items()[1].ports = {500};
    portMap.items()[2].ports = {1194};

    // A substituted IKEv2 would hard-fail the lockdown gate at attempt time; the substitution must
    // fall through to OpenVPN UDP even with IKEv2 present in the portmap.
    ConnectionAttemptStrategyFactory factory;
    QScopedPointer<IConnectionAttemptStrategy> strategy(
        factory.createStrategy(li, types::ConnectionSettings(types::Protocol::WIREGUARD, 443, false),
                               portMap, types::ProxySettings(), "", true, false, true));

    const CurrentConnectionDescr descr = strategy->getCurrentConnectionSettings();
    QCOMPARE(descr.protocol, types::Protocol(types::Protocol::OPENVPN_UDP));
    QCOMPARE(descr.port, 1194u);
}

void TestConnectionAttemptStrategy::testFactoryManualWireguardFallsBackToOpenVpnUdp()
{
    auto li = makeLocationInfo();
    auto portMap = makePortMap({types::Protocol::WIREGUARD, types::Protocol::OPENVPN_UDP});
    portMap.items()[1].ports = {1194};

    ConnectionAttemptStrategyFactory factory;
    QScopedPointer<IConnectionAttemptStrategy> strategy(
        factory.createStrategy(li, types::ConnectionSettings(types::Protocol::WIREGUARD, 443, false),
                               portMap, types::ProxySettings(), "", true, false, false));

    const CurrentConnectionDescr descr = strategy->getCurrentConnectionSettings();
    QCOMPARE(descr.protocol, types::Protocol(types::Protocol::OPENVPN_UDP));
    QCOMPARE(descr.port, 1194u);
}

void TestConnectionAttemptStrategy::testFactoryManualWireguardUnchangedWhenNoAlternative()
{
    auto li = makeLocationInfo();

    ConnectionAttemptStrategyFactory factory;
    QScopedPointer<IConnectionAttemptStrategy> strategy(
        factory.createStrategy(li, types::ConnectionSettings(types::Protocol::WIREGUARD, 443, false),
                               makePortMap({types::Protocol::WIREGUARD}), types::ProxySettings(), "", true, false, false));

    const CurrentConnectionDescr descr = strategy->getCurrentConnectionSettings();
    QCOMPARE(descr.protocol, types::Protocol(types::Protocol::WIREGUARD));
    QCOMPARE(descr.port, 443u);
}

void TestConnectionAttemptStrategy::testFactoryManualWireguardKeptWithCachedConfig()
{
    auto li = makeLocationInfo();

    ConnectionAttemptStrategyFactory factory;
    QScopedPointer<IConnectionAttemptStrategy> strategy(
        factory.createStrategy(li, types::ConnectionSettings(types::Protocol::WIREGUARD, 443, false),
                               makePortMap({types::Protocol::WIREGUARD, types::Protocol::IKEV2}), types::ProxySettings(), "", true, true, false));

    QCOMPARE(strategy->getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::WIREGUARD));
    QVERIFY(strategy->hasUsableCachedConfig());
}

void TestConnectionAttemptStrategy::testFactoryPropagatesCachedConfigAvailability()
{
    auto li = makeLocationInfo();
    auto portMap = makePortMap({types::Protocol::WIREGUARD});

    ConnectionAttemptStrategyFactory factory;
    QScopedPointer<IConnectionAttemptStrategy> withConfig(
        factory.createStrategy(li, types::ConnectionSettings(types::Protocol::WIREGUARD, 443, true),
                               portMap, types::ProxySettings(), "", false, true, false));
    QScopedPointer<IConnectionAttemptStrategy> withoutConfig(
        factory.createStrategy(li, types::ConnectionSettings(types::Protocol::WIREGUARD, 443, true),
                               portMap, types::ProxySettings(), "", false, false, false));

    QVERIFY(withConfig->hasUsableCachedConfig());
    QVERIFY(!withoutConfig->hasUsableCachedConfig());
}

void TestConnectionAttemptStrategy::testCustomConfigOvpnDescriptorAndNodeAdvance()
{
    auto li = makeOvpnCustomConfigLocationInfo("dev tun\nproto udp\nauth-user-pass\nremote 1.2.3.4 443\nremote 5.6.7.8 1194\n");
    QVERIFY(!li.isNull());

    CustomConfigConnectionAttemptStrategy strategy(li);
    QCOMPARE(strategy.preResolveProtocol(), types::Protocol(types::Protocol::OPENVPN_UDP));

    QSignalSpy resolvedSpy(&strategy, &IConnectionAttemptStrategy::hostnamesResolved);
    strategy.resolveHostnames();
    QCOMPARE(resolvedSpy.count(), 1);

    CurrentConnectionDescr descr = strategy.getCurrentConnectionSettings();
    QCOMPARE(descr.connectionNodeType, CONNECTION_NODE_CUSTOM_CONFIG);
    QCOMPARE(descr.nodeId, 0);
    QCOMPARE(descr.ip, QString("1.2.3.4"));
    QCOMPARE(descr.port, 443u);
    QCOMPARE(descr.protocol, types::Protocol(types::Protocol::OPENVPN_UDP));
    QVERIFY(descr.openVpn.customConfig.contains("dev tun"));
    QVERIFY(descr.openVpn.customConfig.contains("remote 1.2.3.4 443"));
    QVERIFY(descr.wireGuard.customConfig.isNull());

    // The walk is endless: a failure advances to the next remote and wraps, never exhausting.
    strategy.putFailedConnection();
    QVERIFY(!strategy.isFailed());
    descr = strategy.getCurrentConnectionSettings();
    QCOMPARE(descr.ip, QString("5.6.7.8"));
    QCOMPARE(descr.port, 1194u);
    QVERIFY(descr.openVpn.customConfig.contains("remote 5.6.7.8 1194"));

    strategy.putFailedConnection();
    QVERIFY(!strategy.isFailed());
    QCOMPARE(strategy.getCurrentConnectionSettings().ip, QString("1.2.3.4"));
}

void TestConnectionAttemptStrategy::testCustomConfigUnderProxyKeepsOnlyTcpRemotes()
{
    auto li = makeOvpnCustomConfigLocationInfo(
        "dev tun\nauth-user-pass\nremote 1.2.3.4 1194 udp\nremote 5.6.7.8 443 tcp\nremote 9.9.9.9 1195 udp\n");
    QVERIFY(!li.isNull());

    CustomConfigConnectionAttemptStrategy strategy(li, true);
    QSignalSpy resolvedSpy(&strategy, &IConnectionAttemptStrategy::hostnamesResolved);
    strategy.resolveHostnames();
    QCOMPARE(resolvedSpy.count(), 1);

    // Only the TCP remote is kept, so failures never walk onto a UDP one.
    for (int i = 0; i < 3; ++i) {
        const CurrentConnectionDescr descr = strategy.getCurrentConnectionSettings();
        QCOMPARE(descr.connectionNodeType, CONNECTION_NODE_CUSTOM_CONFIG);
        QCOMPARE(descr.ip, QString("5.6.7.8"));
        QCOMPARE(descr.protocol, types::Protocol(types::Protocol::OPENVPN_TCP));
        strategy.putFailedConnection();
    }
}

void TestConnectionAttemptStrategy::testCustomConfigUnderProxyWithoutTcpRemoteResolvesNothing()
{
    // Hostnames: resolving would send a direct DNS query, which must not happen for a config the
    // proxy cannot carry. The strategy answers at once with the UDP protocol and no endpoint, and
    // ConnectionManager refuses it with kProxyRequiresTcp.
    auto li = makeOvpnCustomConfigLocationInfo("dev tun\nauth-user-pass\nremote vpn.example.com 1194 udp\n");
    QVERIFY(!li.isNull());

    CustomConfigConnectionAttemptStrategy strategy(li, true);
    QSignalSpy resolvedSpy(&strategy, &IConnectionAttemptStrategy::hostnamesResolved);
    strategy.resolveHostnames();
    QCOMPARE(resolvedSpy.count(), 1);

    const CurrentConnectionDescr descr = strategy.getCurrentConnectionSettings();
    QCOMPARE(descr.connectionNodeType, CONNECTION_NODE_CUSTOM_CONFIG);
    QCOMPARE(descr.protocol, types::Protocol(types::Protocol::OPENVPN_UDP));
    QVERIFY(descr.ip.isEmpty());
    strategy.putFailedConnection();  // must not touch the (empty) endpoint list

    // WireGuard configs cannot use the proxy either.
    auto wg = makeWireGuardCustomConfigLocationInfo("vpn.example.com:51820");
    QVERIFY(!wg.isNull());
    CustomConfigConnectionAttemptStrategy wgStrategy(wg, true);
    QSignalSpy wgResolvedSpy(&wgStrategy, &IConnectionAttemptStrategy::hostnamesResolved);
    wgStrategy.resolveHostnames();
    QCOMPARE(wgResolvedSpy.count(), 1);
    QCOMPARE(wgStrategy.getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::WIREGUARD));
}

void TestConnectionAttemptStrategy::testCustomConfigNeedsHostnameLookup()
{
    // Exactly when resolveHostnames() would ask a DNS server: the firewall opens the local one for that.
    const QString head = "dev tun\nauth-user-pass\n";
    const auto needs = [](const auto &location, bool isProxied, bool carriesUdp) {
        return CustomConfigConnectionAttemptStrategy(location, isProxied, carriesUdp).needsHostnameLookup();
    };
    const auto name = makeOvpnCustomConfigLocationInfo(head + "remote 1.2.3.4 443 tcp\nremote vpn.example.com 1194 udp\n");
    QVERIFY(needs(name, false, false));
    QVERIFY(!needs(name, true, false));  // the proxy carries only the TCP remote, an address
    QVERIFY(!needs(name, true, true));   // looked up through the proxy: nothing to open in the firewall
    const auto udpOnly = makeOvpnCustomConfigLocationInfo(head + "remote vpn.example.com 1194 udp\n");
    QVERIFY(!needs(udpOnly, true, false));  // refused
    const auto addresses = makeOvpnCustomConfigLocationInfo(head + "remote 1.2.3.4 443 tcp\nremote 5.6.7.8 1194 udp\n");
    QVERIFY(!needs(addresses, false, false));
    CustomConfigConnectionAttemptStrategy(addresses).resolveHostnames();
    QVERIFY(!needs(addresses, false, false));
    QVERIFY(needs(makeWireGuardCustomConfigLocationInfo("vpn.example.com:51820"), false, false));
    QVERIFY(!needs(makeWireGuardCustomConfigLocationInfo("1.2.3.4:51820"), false, false));
    QVERIFY(!needs(makeWireGuardCustomConfigLocationInfo("vpn.example.com:51820"), true, true));
}

void TestConnectionAttemptStrategy::testCustomConfigEncryptedDnsFailure()
{
    for (const bool isFailing : {false, true}) {
        auto info = customconfig_fixtures::makeRecordedLookupsLocationInfo("dev tun\nauth-user-pass\nremote vpn.example.com 1194 udp\n");
        info->isEncryptedDnsFailingNow = isFailing;
        CustomConfigConnectionAttemptStrategy strategy(info, false, false);
        QSignalSpy resolvedSpy(&strategy, &IConnectionAttemptStrategy::hostnamesResolved);
        strategy.resolveHostnames();
        info->lookups[0]->answer({});
        QTRY_COMPARE(resolvedSpy.count(), 1);
        const CurrentConnectionDescr descr = strategy.getCurrentConnectionSettings();
        QCOMPARE(descr.connectionNodeType, CONNECTION_NODE_ERROR);
        // Told apart, so that the window can say what to change (and does not try the best location).
        QCOMPARE(descr.nodeError, isFailing ? ConnectError::kEncryptedDnsFailed : ConnectError::kLocationUnavailable);
        QCOMPARE(info->lookups.count(), 1);
    }
}

void TestConnectionAttemptStrategy::testCustomConfigHostnamesUnderProxy()
{
    using customconfig_fixtures::makeRecordedLookupsLocationInfo;
    // TCP: by the address found through the proxy as well, so that a reserved one is seen here.
    auto tcp = makeRecordedLookupsLocationInfo("dev tun\nauth-user-pass\nremote vpn.example.com 1194 udp\nremote vpn.example.com 443 tcp\n");
    CustomConfigConnectionAttemptStrategy http(tcp, true, false);
    QSignalSpy tcpSpy(&http, &IConnectionAttemptStrategy::hostnamesResolved);
    http.resolveHostnames();
    QCOMPARE(tcpSpy.count(), 0);
    QCOMPARE(tcp->lookups.count(), 1);
    tcp->lookups[0]->answer({"10.255.255.7"});
    QTRY_COMPARE(tcpSpy.count(), 1);
    CurrentConnectionDescr descr = http.getCurrentConnectionSettings();
    QCOMPARE(descr.connectionNodeType, CONNECTION_NODE_CUSTOM_CONFIG);
    QCOMPARE(descr.protocol, types::Protocol(types::Protocol::OPENVPN_TCP));
    QCOMPARE(descr.ip, QString("10.255.255.7"));  // ConnectionManager refuses it
    QVERIFY(firewall_policy::isReservedEndpoint(descr.ip));
    QVERIFY(descr.openVpn.customConfig.contains("remote 10.255.255.7 443 tcp"));
    QVERIFY(!descr.openVpn.customConfig.contains("vpn.example.com"));

    // SOCKS5 with UDP: UDP by the address found through the proxy; after its relay failed, TCP by the same.
    auto both = makeRecordedLookupsLocationInfo("dev tun\nauth-user-pass\nremote vpn.example.com 1194 udp\nremote vpn.example.com 443 tcp\n");
    CustomConfigConnectionAttemptStrategy socks(both, true, true);
    QSignalSpy resolvedSpy(&socks, &IConnectionAttemptStrategy::hostnamesResolved);
    socks.resolveHostnames();
    QCOMPARE(resolvedSpy.count(), 0);
    both->lookups[0]->answer({"5.6.7.8"});
    QTRY_COMPARE(resolvedSpy.count(), 1);
    descr = socks.getCurrentConnectionSettings();
    QCOMPARE(descr.ip, QString("5.6.7.8"));
    QCOMPARE(descr.protocol, types::Protocol(types::Protocol::OPENVPN_UDP));
    socks.dropRemainingUdpAttempts();
    for (int i = 0; i < 3; ++i) {
        socks.putFailedConnection();
        socks.resolveHostnames();
        descr = socks.getCurrentConnectionSettings();
        QCOMPARE(descr.protocol, types::Protocol(types::Protocol::OPENVPN_TCP));
        QCOMPARE(descr.ip, QString("5.6.7.8"));
    }
    QCOMPARE(both->lookups.count(), 1);

    // The TCP remote has another name: looked up when its turn comes, and the resolved UDP one is not taken instead.
    auto names = makeRecordedLookupsLocationInfo("dev tun\nauth-user-pass\nremote a.example.com 1194 udp\nremote b.example.com 443 tcp\nremote c.example.com 443 tcp\n");
    CustomConfigConnectionAttemptStrategy mixed(names, true, true);
    QSignalSpy mixedSpy(&mixed, &IConnectionAttemptStrategy::hostnamesResolved);
    mixed.resolveHostnames();
    names->lookups[0]->answer({"5.6.7.8"});
    QTRY_COMPARE(mixedSpy.count(), 1);
    mixed.dropRemainingUdpAttempts();
    for (int i = 1; i <= 2; ++i) {
        mixed.putFailedConnection();
        mixed.resolveHostnames();
        QCOMPARE(names->lookups.count(), i + 1);
        QCOMPARE(names->lookups[i]->hostname, QString(i == 1 ? "b.example.com" : "c.example.com"));
        names->lookups[i]->answer({i == 1 ? "10.255.255.8" : "192.168.1.9"});
        QTRY_COMPARE(mixedSpy.count(), i + 1);
        descr = mixed.getCurrentConnectionSettings();
        QCOMPARE(descr.protocol, types::Protocol(types::Protocol::OPENVPN_TCP));
        QCOMPARE(descr.ip, QString(i == 1 ? "10.255.255.8" : "192.168.1.9"));  // a private one is a valid server
    }
    // No TCP name can be looked up: an error, not a UDP remote, and no lookup for one.
    auto failing = makeRecordedLookupsLocationInfo("dev tun\nauth-user-pass\nremote 1.2.3.4 1194 udp\nremote b.example.com 443 tcp\nremote c.example.com 1194 udp\n");
    CustomConfigConnectionAttemptStrategy tcpLeft(failing, true, true);
    QSignalSpy tcpLeftSpy(&tcpLeft, &IConnectionAttemptStrategy::hostnamesResolved);
    tcpLeft.resolveHostnames();
    QCOMPARE(tcpLeftSpy.count(), 1);
    tcpLeft.dropRemainingUdpAttempts();
    tcpLeft.putFailedConnection();
    tcpLeft.resolveHostnames();
    failing->lookups[0]->answer({});
    QTRY_COMPARE(tcpLeftSpy.count(), 2);
    QCOMPARE(failing->lookups.count(), 1);
    QCOMPARE(tcpLeft.getCurrentConnectionSettings().connectionNodeType, CONNECTION_NODE_ERROR);
    QCOMPARE(tcpLeft.getCurrentConnectionSettings().nodeError, ConnectError::kProxiedLookupFailed);
    // and in the next attempt again
    tcpLeft.putFailedConnection();
    tcpLeft.resolveHostnames();
    QCOMPARE(failing->lookups.count(), 2);
    failing->lookups[1]->answer({"5.6.7.8"});
    QTRY_COMPARE(tcpLeftSpy.count(), 3);
    QCOMPARE(tcpLeft.getCurrentConnectionSettings().ip, QString("5.6.7.8"));

    // Nothing left to dial: its own error, not "the location does not exist".
    auto udp = makeRecordedLookupsLocationInfo("dev tun\nauth-user-pass\nremote vpn.example.com 1194 udp\n");
    CustomConfigConnectionAttemptStrategy udpOnly(udp, true, true);
    QSignalSpy failedSpy(&udpOnly, &IConnectionAttemptStrategy::hostnamesResolved);
    udpOnly.resolveHostnames();
    udp->lookups[0]->answer({});
    QTRY_COMPARE(failedSpy.count(), 1);
    QCOMPARE(udpOnly.getCurrentConnectionSettings().connectionNodeType, CONNECTION_NODE_ERROR);
    QCOMPARE(udpOnly.getCurrentConnectionSettings().nodeError, ConnectError::kProxiedLookupFailed);
    udpOnly.resolveHostnames();
    udpOnly.cancelHostnameLookups();
    QVERIFY(udp->lookups.last()->isCanceled);
    QCOMPARE(tcp->directLookups() + both->directLookups() + udp->directLookups(), 0);
}

void TestConnectionAttemptStrategy::testCustomConfigRouteNames()
{
    // A config that needs a name nobody could look up is not dialed, whichever proxy and protocol.
    const QString head = "dev tun\nauth-user-pass\nroute files.example.com 255.255.255.255\n";
    for (const bool carriesUdp : {false, true}) {
        const QString remote = QString("remote 5.6.7.8 443 %1\n").arg(carriesUdp ? "udp" : "tcp");
        auto info = customconfig_fixtures::makeRecordedLookupsLocationInfo(head + remote);
        CustomConfigConnectionAttemptStrategy strategy(info, true, carriesUdp);
        QSignalSpy resolvedSpy(&strategy, &IConnectionAttemptStrategy::hostnamesResolved);
        strategy.resolveHostnames();
        QCOMPARE(resolvedSpy.count(), 0);
        QCOMPARE(info->directLookups(), 0);
        QCOMPARE(info->lookups.count(), 1);
        info->lookups[0]->answer({});
        QTRY_COMPARE(resolvedSpy.count(), 1);
        CurrentConnectionDescr descr = strategy.getCurrentConnectionSettings();
        QCOMPARE(descr.connectionNodeType, CONNECTION_NODE_ERROR);
        QCOMPARE(descr.nodeError, ConnectError::kRouteLookupFailed);
        strategy.resolveHostnames();
        QCOMPARE(info->lookups.count(), 2);
        info->lookups[1]->answer({"192.168.1.9"});
        QTRY_COMPARE(resolvedSpy.count(), 2);
        descr = strategy.getCurrentConnectionSettings();
        QCOMPARE(descr.connectionNodeType, CONNECTION_NODE_CUSTOM_CONFIG);
        QCOMPARE(descr.ip, QString("5.6.7.8"));
        QVERIFY(descr.openVpn.customConfig.contains("route 192.168.1.9 255.255.255.255\n"));
        // Found once, then not: nothing to dial, until there is a new answer.
        for (const std::vector<std::string> &answer : std::vector<std::vector<std::string>>{{}, {"2001:db8::1"}, {"192.168.1.10"}}) {
            const int resolved = resolvedSpy.count();
            strategy.resolveHostnames();
            info->lookups.last()->answer(answer);
            QTRY_COMPARE(resolvedSpy.count(), resolved + 1);
            descr = strategy.getCurrentConnectionSettings();
            const bool isFound = answer == std::vector<std::string>{"192.168.1.10"};
            QCOMPARE(descr.connectionNodeType, isFound ? CONNECTION_NODE_CUSTOM_CONFIG : CONNECTION_NODE_ERROR);
            QVERIFY(isFound || descr.nodeError == ConnectError::kRouteLookupFailed);
            QCOMPARE(descr.openVpn.customConfig.contains("route 192.168.1.10 255.255.255.255\n"), isFound);
            QVERIFY(!descr.openVpn.customConfig.contains("192.168.1.9"));
        }
        QCOMPARE(info->directLookups(), 0);

        // The server's own name fails: that is the error, and the route's name is not asked for.
        auto named = customconfig_fixtures::makeRecordedLookupsLocationInfo(head + QString("remote vpn.example.com 443 %1\n").arg(carriesUdp ? "udp" : "tcp"));
        CustomConfigConnectionAttemptStrategy unresolved(named, true, carriesUdp);
        QSignalSpy unresolvedSpy(&unresolved, &IConnectionAttemptStrategy::hostnamesResolved);
        unresolved.resolveHostnames();
        named->lookups[0]->answer({});
        QTRY_COMPARE(unresolvedSpy.count(), 1);
        QCOMPARE(named->lookups.count(), 1);
        QCOMPARE(unresolved.getCurrentConnectionSettings().nodeError, ConnectError::kProxiedLookupFailed);

        CustomConfigConnectionAttemptStrategy refused(customconfig_fixtures::makeRecordedLookupsLocationInfo(head + "local host.example.com\n" + remote), true, carriesUdp);
        refused.resolveHostnames();
        QCOMPARE(refused.getCurrentConnectionSettings().connectionNodeType, CONNECTION_NODE_ERROR);
        QCOMPARE(refused.getCurrentConnectionSettings().nodeError, ConnectError::kHostnameNotAllowed);
    }
}

void TestConnectionAttemptStrategy::testCustomConfigUnderSocksUdpDropsToTcpRemotes()
{
    auto li = makeOvpnCustomConfigLocationInfo(
        "dev tun\nauth-user-pass\nremote 1.2.3.4 1194 udp\nremote 5.6.7.8 443 tcp\nremote 9.9.9.9 1195 udp\n");
    QVERIFY(!li.isNull());

    // SOCKS5 with OpenVPN UDP through it: the remotes in file order, UDP included.
    CustomConfigConnectionAttemptStrategy strategy(li, true, true);
    QSignalSpy resolvedSpy(&strategy, &IConnectionAttemptStrategy::hostnamesResolved);
    strategy.resolveHostnames();
    QCOMPARE(resolvedSpy.count(), 1);
    QCOMPARE(strategy.getCurrentConnectionSettings().ip, QString("1.2.3.4"));
    QCOMPARE(strategy.getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::OPENVPN_UDP));
    QVERIFY(strategy.hasTcpAttemptAfterUdp());

    // The relay failed: the next TCP remote in file order, and only TCP remotes from then on.
    strategy.dropRemainingUdpAttempts();
    QVERIFY(!strategy.hasTcpAttemptAfterUdp());
    for (int i = 0; i < 3; ++i) {
        strategy.putFailedConnection();
        const CurrentConnectionDescr descr = strategy.getCurrentConnectionSettings();
        QCOMPARE(descr.ip, QString("5.6.7.8"));
        QCOMPARE(descr.protocol, types::Protocol(types::Protocol::OPENVPN_TCP));
    }
}

void TestConnectionAttemptStrategy::testCustomConfigUnderSocksUdpOnlyUdpRemote()
{
    auto li = makeOvpnCustomConfigLocationInfo("dev tun\nauth-user-pass\nremote 1.2.3.4 1194 udp\n");
    QVERIFY(!li.isNull());

    // With UDP carriage a UDP-only profile is dialed through the proxy; there is no TCP to move on to.
    CustomConfigConnectionAttemptStrategy strategy(li, true, true);
    QSignalSpy resolvedSpy(&strategy, &IConnectionAttemptStrategy::hostnamesResolved);
    strategy.resolveHostnames();
    QCOMPARE(resolvedSpy.count(), 1);
    QCOMPARE(strategy.getCurrentConnectionSettings().ip, QString("1.2.3.4"));
    QCOMPARE(strategy.getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::OPENVPN_UDP));
    QVERIFY(!strategy.hasTcpAttemptAfterUdp());

    // Without it (the default), the same profile has nothing the proxy can carry.
    CustomConfigConnectionAttemptStrategy tcpOnly(li, true);
    QSignalSpy tcpOnlyResolvedSpy(&tcpOnly, &IConnectionAttemptStrategy::hostnamesResolved);
    tcpOnly.resolveHostnames();
    QVERIFY(tcpOnly.getCurrentConnectionSettings().ip.isEmpty());

    // WireGuard never goes through a proxy, UDP carriage or not.
    auto wg = makeWireGuardCustomConfigLocationInfo("vpn.example.com:51820");
    QVERIFY(!wg.isNull());
    CustomConfigConnectionAttemptStrategy wgStrategy(wg, true, true);
    QSignalSpy wgResolvedSpy(&wgStrategy, &IConnectionAttemptStrategy::hostnamesResolved);
    wgStrategy.resolveHostnames();
    QCOMPARE(wgResolvedSpy.count(), 1);
    QCOMPARE(wgStrategy.getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::WIREGUARD));
    QVERIFY(wgStrategy.getCurrentConnectionSettings().ip.isEmpty());
}

void TestConnectionAttemptStrategy::testFactorySocksUdpWalk()
{
    auto li = makeLocationInfo();
    ConnectionAttemptStrategyFactory factory;
    const auto portMap = makePortMap({types::Protocol::OPENVPN_UDP, types::Protocol::OPENVPN_TCP});
    const types::ConnectionSettings automatic(types::Protocol::OPENVPN_UDP, 443, true);

    auto firstProtocol = [&](const types::ProxySettings &proxy, bool isSocksUdpEnabled) {
        QScopedPointer<IConnectionAttemptStrategy> strategy(
            factory.createStrategy(li, automatic, portMap, proxy, "", false, false, false, isSocksUdpEnabled));
        return strategy->getCurrentConnectionSettings().protocol;
    };
    const types::ProxySettings socks(PROXY_OPTION_SOCKS, "127.0.0.1", 2080, "", "");
    const types::ProxySettings socksV6(PROXY_OPTION_SOCKS, "::1", 2080, "", "");
    const types::ProxySettings http(PROXY_OPTION_HTTP, "127.0.0.1", 2080, "", "");
    QCOMPARE(firstProtocol(socks, true), types::Protocol(types::Protocol::OPENVPN_UDP));
    QCOMPARE(firstProtocol(socks, false), types::Protocol(types::Protocol::OPENVPN_TCP));
    QCOMPARE(firstProtocol(http, true), types::Protocol(types::Protocol::OPENVPN_TCP));
    QCOMPARE(firstProtocol(socksV6, true), types::Protocol(types::Protocol::OPENVPN_TCP));   // IPv4 relays only
    QCOMPARE(firstProtocol(types::ProxySettings(), true), types::Protocol(types::Protocol::OPENVPN_UDP));
}

void TestConnectionAttemptStrategy::testCustomConfigWireGuardDescriptor()
{
    auto li = makeWireGuardCustomConfigLocationInfo();
    QVERIFY(!li.isNull());

    CustomConfigConnectionAttemptStrategy strategy(li);
    QCOMPARE(strategy.preResolveProtocol(), types::Protocol(types::Protocol::WIREGUARD));

    QSignalSpy resolvedSpy(&strategy, &IConnectionAttemptStrategy::hostnamesResolved);
    strategy.resolveHostnames();
    QCOMPARE(resolvedSpy.count(), 1);

    const CurrentConnectionDescr descr = strategy.getCurrentConnectionSettings();
    QCOMPARE(descr.connectionNodeType, CONNECTION_NODE_CUSTOM_CONFIG);
    QCOMPARE(descr.nodeId, 0);
    QCOMPARE(descr.ip, QString("1.2.3.4"));
    QCOMPARE(descr.port, 51820u);
    QCOMPARE(descr.protocol, types::Protocol(types::Protocol::WIREGUARD));
    QVERIFY(!descr.wireGuard.customConfig.isNull());
    QCOMPARE(descr.wireGuard.customConfig->clientDnsAddress(), QString("10.255.255.1"));
    QVERIFY(descr.openVpn.customConfig.isEmpty());
}

void TestConnectionAttemptStrategy::testCustomConfigNoUsableRemoteReportsErrorNode()
{
    // IPv6-literal remotes are skipped at resolve (v6 endpoints unsupported), leaving no usable
    // node: the descriptor must report an error node instead of indexing an empty remotes list.
    auto li = makeOvpnCustomConfigLocationInfo("dev tun\nproto udp\nauth-user-pass\nremote ::1 443\n");
    QVERIFY(!li.isNull());

    CustomConfigConnectionAttemptStrategy strategy(li);
    QSignalSpy resolvedSpy(&strategy, &IConnectionAttemptStrategy::hostnamesResolved);
    strategy.resolveHostnames();
    QCOMPARE(resolvedSpy.count(), 1);

    QCOMPARE(strategy.getCurrentConnectionSettings().connectionNodeType, CONNECTION_NODE_ERROR);
}

void TestConnectionAttemptStrategy::testFactoryAutoAlwaysOnPlusKeepsWireguardWithCachedConfig()
{
    auto li = makeLocationInfo();

    ConnectionAttemptStrategyFactory factory;
    QScopedPointer<IConnectionAttemptStrategy> strategy(
        factory.createStrategy(li, types::ConnectionSettings(types::Protocol::WIREGUARD, 443, true),
                               makePortMap({types::Protocol::WIREGUARD, types::Protocol::IKEV2}), types::ProxySettings(), "", true, true, false));

    QVERIFY(strategy->isAutomaticMode());
    QCOMPARE(strategy->getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::WIREGUARD));
    strategy->putFailedConnection();
    QCOMPARE(strategy->getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::WIREGUARD));
    strategy->putFailedConnection();
    QCOMPARE(strategy->getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::IKEV2));
}

void TestConnectionAttemptStrategy::testFactoryManualWireguardSubstitutionEmptyPortsGuard()
{
    auto li = makeLocationInfo();
    auto portMap = makePortMap({types::Protocol::WIREGUARD, types::Protocol::IKEV2, types::Protocol::OPENVPN_UDP});
#ifdef Q_OS_LINUX
    // The lookup skips unsupported IKEv2 on Linux; exercise the empty-ports guard on the UDP item.
    portMap.items()[2].ports = {};
#else
    portMap.items()[1].ports = {};
    portMap.items()[2].ports = {1194};
#endif

    ConnectionAttemptStrategyFactory factory;
    QScopedPointer<IConnectionAttemptStrategy> strategy(
        factory.createStrategy(li, types::ConnectionSettings(types::Protocol::WIREGUARD, 443, false),
                               portMap, types::ProxySettings(), "", true, false, false));

    // An item with no ports is found but unusable: no substitution happens, and the lookup
    // does not fall through past it.
    QVERIFY(!strategy->isAutomaticMode());
    const CurrentConnectionDescr descr = strategy->getCurrentConnectionSettings();
    QCOMPARE(descr.protocol, types::Protocol(types::Protocol::WIREGUARD));
    QCOMPARE(descr.port, 443u);
}

void TestConnectionAttemptStrategy::testAutoWalkSkipsEmptyPortsItem()
{
    auto li = makeLocationInfo();
    auto portMap = makePortMap({types::Protocol::WIREGUARD, types::Protocol::IKEV2});
    portMap.items()[1].ports = {};

    AutoConnectionAttemptStrategy strategy(li, portMap, false, false, false, "");
    QSignalSpy spy(&strategy, &IConnectionAttemptStrategy::protocolStatusChanged);

    QCOMPARE(strategy.getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::WIREGUARD));
    strategy.putFailedConnection();
    QVERIFY(!strategy.isFailed());
    QCOMPARE(strategy.getCurrentConnectionSettings().protocol, types::Protocol(types::Protocol::WIREGUARD));
    strategy.putFailedConnection();
    QVERIFY(strategy.isFailed());

    QCOMPARE(spy.count(), 1);
    const auto status = spy.at(0).at(0).value<QVector<types::ProtocolStatus>>();
    QCOMPARE(status.size(), 1);
    QCOMPARE(status[0].protocol, types::Protocol(types::Protocol::WIREGUARD));
    QCOMPARE(status[0].status, types::ProtocolStatus::kFailed);
}

void TestConnectionAttemptStrategy::testManualStrategyResetClearsFailureCount()
{
    auto li = makeLocationInfo();

    ManualConnectionAttemptStrategy strategy(li, types::ConnectionSettings(types::Protocol::IKEV2, 500, false),
                                             makePortMap({types::Protocol::IKEV2}), "");

    strategy.putFailedConnection();
    QVERIFY(!strategy.isFailed());

    strategy.reset();

    strategy.putFailedConnection();
    QVERIFY(!strategy.isFailed());
}

void TestConnectionAttemptStrategy::testManualPreResolveProtocolMatchesSettings()
{
    auto li = makeLocationInfo();

    ManualConnectionAttemptStrategy strategy(li, types::ConnectionSettings(types::Protocol::OPENVPN_TCP, 443, false),
                                             makePortMap({types::Protocol::OPENVPN_TCP}), "");

    QCOMPARE(strategy.preResolveProtocol(), types::Protocol(types::Protocol::OPENVPN_TCP));
}

void TestConnectionAttemptStrategy::testDefaultPolicyVirtualsAutoAndManual()
{
    auto autoLi = makeLocationInfo();
    AutoConnectionAttemptStrategy autoStrategy(autoLi, makePortMap({types::Protocol::WIREGUARD}), false, false, false, "");
    auto manualLi = makeLocationInfo();
    ManualConnectionAttemptStrategy manualStrategy(manualLi, types::ConnectionSettings(types::Protocol::IKEV2, 500, false),
                                                   makePortMap({types::Protocol::IKEV2}), "");

    for (IConnectionAttemptStrategy *strategy : {static_cast<IConnectionAttemptStrategy *>(&autoStrategy),
                                                 static_cast<IConnectionAttemptStrategy *>(&manualStrategy)}) {
        QVERIFY(strategy->shouldWaitForNetwork());
        QVERIFY(!strategy->shouldRetryOnAttemptFailure());
        QVERIFY(strategy->usesConnectTimeout());
        QVERIFY(!strategy->surfacesTunnelTestFailure());
    }
    QVERIFY(!manualStrategy.hasProtocolChanged());
}

void TestConnectionAttemptStrategy::testResolveHostnamesEmitsForAutoAndManual()
{
    auto autoLi = makeLocationInfo();
    AutoConnectionAttemptStrategy autoStrategy(autoLi, makePortMap({types::Protocol::WIREGUARD}), false, false, false, "");
    auto manualLi = makeLocationInfo();
    ManualConnectionAttemptStrategy manualStrategy(manualLi, types::ConnectionSettings(types::Protocol::IKEV2, 500, false),
                                                   makePortMap({types::Protocol::IKEV2}), "");

    QSignalSpy autoSpy(&autoStrategy, &IConnectionAttemptStrategy::hostnamesResolved);
    QSignalSpy manualSpy(&manualStrategy, &IConnectionAttemptStrategy::hostnamesResolved);

    autoStrategy.resolveHostnames();
    manualStrategy.resolveHostnames();

    QCOMPARE(autoSpy.count(), 1);
    QCOMPARE(manualSpy.count(), 1);
}

void TestConnectionAttemptStrategy::testCachedConfigBudgetEdges()
{
    auto manualLi = makeLocationInfo();
    ManualConnectionAttemptStrategy manualStrategy(manualLi, types::ConnectionSettings(types::Protocol::WIREGUARD, 443, false),
                                                   makePortMap({types::Protocol::WIREGUARD}), "");
    manualStrategy.setCachedConfigAvailability(true);

    QVERIFY(!manualStrategy.isCachedConfigExhausted());
    QCOMPARE(manualStrategy.takeCachedConfigAdvice(), IConnectionAttemptStrategy::CachedConfigAdvice::UseCachedOnly);
    // attempts == kMaxCachedConfigAttempts - 1: budget not exhausted yet.
    QCOMPARE(manualStrategy.cachedConfigAttempts(), IConnectionAttemptStrategy::kMaxCachedConfigAttempts - 1);
    QVERIFY(!manualStrategy.isCachedConfigExhausted());
    QCOMPARE(manualStrategy.takeCachedConfigAdvice(), IConnectionAttemptStrategy::CachedConfigAdvice::UseCachedOnly);
    QCOMPARE(manualStrategy.cachedConfigAttempts(), IConnectionAttemptStrategy::kMaxCachedConfigAttempts);
    QVERIFY(manualStrategy.isCachedConfigExhausted());
    QCOMPARE(manualStrategy.takeCachedConfigAdvice(), IConnectionAttemptStrategy::CachedConfigAdvice::Abort);

    manualStrategy.resetCachedConfigBudget();
    QVERIFY(!manualStrategy.isCachedConfigExhausted());

    auto autoLi = makeLocationInfo();
    AutoConnectionAttemptStrategy autoStrategy(autoLi, makePortMap({types::Protocol::WIREGUARD}), false, false, false, "");
    autoStrategy.setCachedConfigAvailability(true);

    QCOMPARE(autoStrategy.takeCachedConfigAdvice(), IConnectionAttemptStrategy::CachedConfigAdvice::UseCachedOnly);
    QCOMPARE(autoStrategy.takeCachedConfigAdvice(), IConnectionAttemptStrategy::CachedConfigAdvice::UseCachedOnly);
    QVERIFY(autoStrategy.isCachedConfigExhausted());
    QCOMPARE(autoStrategy.takeCachedConfigAdvice(), IConnectionAttemptStrategy::CachedConfigAdvice::Advance);
}

QTEST_MAIN(TestConnectionAttemptStrategy)
