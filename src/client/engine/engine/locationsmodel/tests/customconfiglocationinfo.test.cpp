#include "customconfiglocationinfo.test.h"

#include <QSignalSpy>
#include <QtTest>

#include "engine/customconfigs/wireguardcustomconfig.h"
#include "engine/locationsmodel/customconfiglocationinfo.h"
#include "engine/locationsmodel/tests/customconfigfixtures.h"
#include "utils/dns_utils/dnsserversconfiguration.h"
#include "types/locationid.h"

using customconfig_fixtures::FakeDnsResult;
using customconfig_fixtures::makeOvpnCustomConfigLocationInfo;
using customconfig_fixtures::makeRecordedLookupsLocationInfo;
using customconfig_fixtures::makeWireGuardCustomConfigLocationInfo;

namespace {

// The WG file parser can't produce a v6-literal endpoint (it splits the Endpoint value on ':'),
// so hand-roll a config that reports one to reach the v6 skip in resolveHostnamesForWireGuardConfig.
class V6EndpointWireguardConfig : public customconfigs::WireguardCustomConfig
{
public:
    QStringList hostnames() const override { return QStringList() << "2001:db8::1"; }
};

} // namespace

void TestCustomConfigLocationInfo::testSelectedEndpointConfigAppendsRemoteToBody()
{
    auto info = makeOvpnCustomConfigLocationInfo("dev tun\nauth-user-pass\nremote 1.2.3.4 443\n");
    QVERIFY(info);
    QSignalSpy resolvedSpy(info.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved);
    info->resolveHostnames();
    // IP-literal remotes resolve synchronously.
    QCOMPARE(resolvedSpy.count(), 1);

    const QString config = info->getOvpnConfigForSelectedEndpoint();
    // The body (remote lines stripped at parse) comes first; the selected remote is re-appended
    // last with CRLF framing, exactly once.
    QVERIFY(config.contains("dev tun\n"));
    QVERIFY(config.contains("auth-user-pass\n"));
    QVERIFY(config.endsWith("remote 1.2.3.4 443\r\n"));
    QCOMPARE(config.count("remote 1.2.3.4"), 1);
}

void TestCustomConfigLocationInfo::testSelectedEndpointConfigSubstitutesResolvedIp()
{
    // Seed a resolved hostname remote directly: real resolution goes through wsnet DNS, which is
    // out of reach for a unit test.
    auto info = makeOvpnCustomConfigLocationInfo("dev tun\nauth-user-pass\nremote vpn.example.com 443 tcp\n");
    QVERIFY(info);
    locationsmodel::CustomConfigLocationInfo::RemoteDescr rd;
    rd.ipOrHostname_ = "vpn.example.com";
    rd.isHostname = true;
    rd.isResolved = true;
    rd.ipsForHostname_ = QStringList() << "5.6.7.8";
    rd.remoteCmdLine = "remote vpn.example.com 443 tcp";
    rd.port = 443;
    rd.protocol = "tcp";
    info->remotes_ << rd;
    info->bAllResolved_ = true;

    QVERIFY(info->isExistSelectedNode());
    QCOMPARE(info->getSelectedIp(), QString("5.6.7.8"));
    QVERIFY(info->getOvpnConfigForSelectedEndpoint().endsWith("remote 5.6.7.8 443 tcp\r\n"));
}

void TestCustomConfigLocationInfo::testSelectedEndpointConfigFollowsSelectedNode()
{
    auto info = makeOvpnCustomConfigLocationInfo("dev tun\nauth-user-pass\nremote 1.2.3.4 443\nremote 9.8.7.6 1194\n");
    QVERIFY(info);
    info->resolveHostnames();

    QVERIFY(info->getOvpnConfigForSelectedEndpoint().endsWith("remote 1.2.3.4 443\r\n"));
    info->selectNextNode();
    QVERIFY(info->getOvpnConfigForSelectedEndpoint().endsWith("remote 9.8.7.6 1194\r\n"));
}

void TestCustomConfigLocationInfo::testIsExistSelectedNodeFalseCases()
{
    // A v6-only DNS answer leaves ipsForHostname_ empty on a resolved remote; such an endpoint
    // must not be selectable, or doConnect() dials into the firewall with no useful error.
    auto info = makeOvpnCustomConfigLocationInfo("dev tun\nauth-user-pass\nremote vpn.example.com 443 tcp\n");
    QVERIFY(info);
    locationsmodel::CustomConfigLocationInfo::RemoteDescr rd;
    rd.ipOrHostname_ = "vpn.example.com";
    rd.isHostname = true;
    rd.isResolved = true;
    rd.remoteCmdLine = "remote vpn.example.com 443 tcp";
    rd.port = 443;
    rd.protocol = "tcp";
    info->remotes_ << rd;
    info->bAllResolved_ = true;
    QVERIFY(!info->isExistSelectedNode());
    // Before resolution completes the node reports selectable by design: the connect flow
    // resolves first and only consults concrete endpoints afterwards.
    auto unresolved = makeOvpnCustomConfigLocationInfo("dev tun\nauth-user-pass\nremote vpn.example.com 443 tcp\n");
    QVERIFY(unresolved);
    QVERIFY(unresolved->isExistSelectedNode());
}

void TestCustomConfigLocationInfo::testResolveHostnamesReEmitsWhenAlreadyResolved()
{
    auto info = makeOvpnCustomConfigLocationInfo("dev tun\nauth-user-pass\nremote 1.2.3.4 443\n");
    QVERIFY(info);
    QSignalSpy resolvedSpy(info.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved);
    info->resolveHostnames();
    QCOMPARE(resolvedSpy.count(), 1);
    // A second attempt on an already-resolved location must re-emit instead of stalling the connect.
    info->resolveHostnames();
    QCOMPARE(resolvedSpy.count(), 2);
}

void TestCustomConfigLocationInfo::testSelectedPortProtocolGlobalFallback()
{
    auto info = makeOvpnCustomConfigLocationInfo("dev tun\nauth-user-pass\nport 1194\nproto tcp\nremote 1.2.3.4\n");
    QVERIFY(info);
    info->resolveHostnames();
    QCOMPARE(info->remotes_[0].port, 0u);
    QCOMPARE(info->getSelectedPort(), 1194u);
    // The parser pre-fills the per-remote protocol from the global directive, so blank it to
    // exercise getSelectedProtocol()'s own fallback branch.
    info->remotes_[0].protocol.clear();
    QCOMPARE(info->getSelectedProtocol(), QString("tcp"));
}

void TestCustomConfigLocationInfo::testOvpnV6LiteralRemoteSkipped()
{
    auto info = makeOvpnCustomConfigLocationInfo("dev tun\nauth-user-pass\nremote 2001:db8::1 443\nremote 1.2.3.4 443\n");
    QVERIFY(info);
    QSignalSpy resolvedSpy(info.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved);
    info->resolveHostnames();
    QCOMPARE(resolvedSpy.count(), 1);
    QCOMPARE(info->remotes_.count(), 1);
    QVERIFY(info->isExistSelectedNode());
    QCOMPARE(info->getSelectedIp(), QString("1.2.3.4"));
}

void TestCustomConfigLocationInfo::testWireGuardIpLiteralResolve()
{
    auto info = makeWireGuardCustomConfigLocationInfo("1.2.3.4:51820");
    QVERIFY(info);
    QSignalSpy resolvedSpy(info.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved);
    info->resolveHostnames();
    QCOMPARE(resolvedSpy.count(), 1);
    QVERIFY(info->isExistSelectedNode());
    QCOMPARE(info->getSelectedIp(), QString("1.2.3.4"));
    QCOMPARE(info->getSelectedPort(), 51820u);
    QCOMPARE(info->getSelectedProtocol(), QString("WireGuard"));
}

void TestCustomConfigLocationInfo::testWireGuardV6LiteralEndpointSkipped()
{
    QSharedPointer<const customconfigs::ICustomConfig> config(new V6EndpointWireguardConfig);
    auto info = QSharedPointer<locationsmodel::CustomConfigLocationInfo>::create(
        LocationID::createCustomConfigLocationId(config->filename()), config);
    QSignalSpy resolvedSpy(info.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved);
    info->resolveHostnames();
    QCOMPARE(resolvedSpy.count(), 1);
    QVERIFY(!info->isExistSelectedNode());
}

void TestCustomConfigLocationInfo::testHostnameMultiIpRotation()
{
    auto info = makeOvpnCustomConfigLocationInfo("dev tun\nauth-user-pass\nremote vpn.example.com 443 tcp\n");
    QVERIFY(info);
    locationsmodel::CustomConfigLocationInfo::RemoteDescr rd;
    rd.ipOrHostname_ = "vpn.example.com";
    rd.isHostname = true;
    rd.isResolved = true;
    rd.ipsForHostname_ = QStringList() << "10.0.0.1" << "10.0.0.2" << "10.0.0.3";
    rd.remoteCmdLine = "remote vpn.example.com 443 tcp";
    rd.port = 443;
    rd.protocol = "tcp";
    info->remotes_ << rd;
    info->bAllResolved_ = true;
    QCOMPARE(info->getSelectedIp(), QString("10.0.0.1"));
    info->selectNextNode();
    QCOMPARE(info->getSelectedIp(), QString("10.0.0.2"));
    info->selectNextNode();
    QCOMPARE(info->getSelectedIp(), QString("10.0.0.3"));
    // Past the last resolved ip a single remote wraps back to its first ip.
    info->selectNextNode();
    QCOMPARE(info->getSelectedIp(), QString("10.0.0.1"));
}

void TestCustomConfigLocationInfo::testSelectNodeWithProtocolSkipsUdpRemotes()
{
    // Mixed profile: under a proxy only the TCP remote may be dialed.
    auto info = makeOvpnCustomConfigLocationInfo(
        "dev tun\nauth-user-pass\nremote 1.2.3.4 1194 udp\nremote 9.8.7.6 443 tcp\nremote 5.5.5.5 1195 udp\n");
    QVERIFY(info);
    info->resolveHostnames();

    QCOMPARE(info->getSelectedProtocol(), QString("udp"));
    QVERIFY(info->selectNodeWithProtocol("tcp"));
    QCOMPARE(info->getSelectedIp(), QString("9.8.7.6"));
    QCOMPARE(info->getSelectedProtocol(), QString("tcp"));

    // Already on a TCP node: the selection stays put.
    QVERIFY(info->selectNodeWithProtocol("TCP"));
    QCOMPARE(info->getSelectedIp(), QString("9.8.7.6"));

    // After a failure the walk advances, skips the UDP remotes and wraps back to the TCP one.
    info->selectNextNode();
    QVERIFY(info->selectNodeWithProtocol("tcp"));
    QCOMPARE(info->getSelectedIp(), QString("9.8.7.6"));
}

void TestCustomConfigLocationInfo::testSelectNodeWithProtocolNoMatchKeepsSelection()
{
    auto info = makeOvpnCustomConfigLocationInfo("dev tun\nauth-user-pass\nremote 1.2.3.4 1194 udp\nremote 9.8.7.6 1195 udp\n");
    QVERIFY(info);
    info->resolveHostnames();
    info->selectNextNode();
    QCOMPARE(info->getSelectedIp(), QString("9.8.7.6"));

    QVERIFY(!info->selectNodeWithProtocol("tcp"));
    QCOMPARE(info->getSelectedIp(), QString("9.8.7.6"));
    QCOMPARE(info->getSelectedProtocol(), QString("udp"));
}

void TestCustomConfigLocationInfo::testSharedHostnameResolvesEveryRemote()
{
    // A common provider layout: one hostname, a UDP and a TCP remote. Seeded as resolveHostnames()
    // leaves it while the lookups are in flight.
    auto info = makeOvpnCustomConfigLocationInfo("dev tun\nauth-user-pass\nremote vpn.example.com 1194 udp\n");
    QVERIFY(info);
    auto unresolvedRemote = [](const QString &hostname, uint port, const QString &protocol) {
        locationsmodel::CustomConfigLocationInfo::RemoteDescr rd;
        rd.ipOrHostname_ = hostname;
        rd.isHostname = true;
        rd.isResolved = false;
        rd.remoteCmdLine = QString("remote %1 %2 %3").arg(hostname).arg(port).arg(protocol);
        rd.port = port;
        rd.protocol = protocol;
        return rd;
    };
    info->remotes_ << unresolvedRemote("vpn.example.com", 1194, "udp") << unresolvedRemote("vpn.example.com", 443, "tcp");
    QSignalSpy resolvedSpy(info.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved);

    info->onDnsRequestFinished("vpn.example.com", std::make_shared<FakeDnsResult>(std::vector<std::string>{"5.6.7.8"}));

    // One answer resolves both remotes, so the attempt can proceed (it used to hang here).
    QCOMPARE(resolvedSpy.count(), 1);
    // A second answer for the same name (a duplicate lookup) must not start the attempt again.
    info->onDnsRequestFinished("vpn.example.com", std::make_shared<FakeDnsResult>(std::vector<std::string>{"5.6.7.8"}));
    QCOMPARE(resolvedSpy.count(), 1);
    QVERIFY(info->remotes_[0].isResolved);
    QVERIFY(info->remotes_[1].isResolved);
    QCOMPARE(info->remotes_[1].ipsForHostname_, QStringList() << "5.6.7.8");
    QVERIFY(info->selectNodeWithProtocol("tcp"));
    QCOMPARE(info->getSelectedPort(), 443u);
    QVERIFY(info->getOvpnConfigForSelectedEndpoint().endsWith("remote 5.6.7.8 443 tcp\r\n"));
}

void TestCustomConfigLocationInfo::testResolveOnlyProtocolKeepsMatchingRemotes()
{
    auto info = makeOvpnCustomConfigLocationInfo("dev tun\nauth-user-pass\nremote 1.2.3.4 1194 udp\nremote 5.6.7.8 443 tcp\n");
    QVERIFY(info);
    QVERIFY(info->hasRemoteWithProtocol("tcp"));
    QVERIFY(info->hasRemoteWithProtocol("UDP"));
    info->resolveHostnames("tcp");
    QCOMPARE(info->remotes_.count(), 1);
    QCOMPARE(info->getSelectedIp(), QString("5.6.7.8"));
    QCOMPARE(info->getSelectedProtocol(), QString("tcp"));

    auto udpOnly = makeOvpnCustomConfigLocationInfo("dev tun\nauth-user-pass\nremote 1.2.3.4 1194 udp\n");
    QVERIFY(udpOnly);
    QVERIFY(!udpOnly->hasRemoteWithProtocol("tcp"));
}

void TestCustomConfigLocationInfo::testOvpnConfigDoesNotVetoFirewall()
{
    // The engine requires this import-time flag and the connection's runtime answer; for OpenVPN the
    // runtime answer alone decides, so the flag must not veto (e.g. a 10.0.0.0/8 local route).
    auto info = makeOvpnCustomConfigLocationInfo(
        "dev tun\nauth-user-pass\nredirect-gateway def1\nroute 10.0.0.0 255.0.0.0 net_gateway\nremote 1.2.3.4 443\n");
    QVERIFY(info);
    QVERIFY(info->isAllowFirewallAfterConnection());
    auto ignoresPush = makeOvpnCustomConfigLocationInfo("dev tun\nauth-user-pass\npull-filter ignore redirect-gateway\nremote 1.2.3.4 443\n");
    QVERIFY(ignoresPush);
    QVERIFY(ignoresPush->isAllowFirewallAfterConnection());
}

void TestCustomConfigLocationInfo::testProxiedTcpHostnameIsLookedUpToo()
{
    auto info = makeRecordedLookupsLocationInfo("dev tun\nauth-user-pass\nremote vpn.example.com 443 tcp\nremote 1.2.3.4 8443 tcp\n");
    QVERIFY(info);
    QSignalSpy resolvedSpy(info.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved);
    // The proxy would take the name; then nobody here would see that it stands for a reserved address.
    info->resolveHostnamesThroughProxy("tcp");
    QCOMPARE(resolvedSpy.count(), 0);
    QCOMPARE(info->lookups.count(), 1);
    QVERIFY(!info->lookups[0]->encryptedServerUrl.isEmpty());
    info->lookups[0]->answer({"5.6.7.8"});
    QTRY_COMPARE(resolvedSpy.count(), 1);
    QVERIFY(info->isExistSelectedNode());
    QCOMPARE(info->getSelectedIp(), QString("5.6.7.8"));
    QVERIFY(info->getOvpnConfigForSelectedEndpoint().endsWith("remote 5.6.7.8 443 tcp\r\n"));
    info->selectNextNode();
    QCOMPARE(info->getSelectedIp(), QString("1.2.3.4"));
    info->selectNextNode();
    info->resolveHostnamesThroughProxy("tcp");
    QCOMPARE(resolvedSpy.count(), 2);
    QCOMPARE(info->getSelectedIp(), QString("5.6.7.8"));
    QCOMPARE(info->lookups.count(), 1);
}

void TestCustomConfigLocationInfo::testProxiedUdpHostnameIsLookedUpThroughTheProxy()
{
    auto info = makeRecordedLookupsLocationInfo(
        "dev tun\nauth-user-pass\nremote 1.2.3.4 1194 udp\nremote vpn.example.com 1194 udp\nremote vpn.example.com 443 tcp\n");
    QVERIFY(info);
    QSignalSpy resolvedSpy(info.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved);
    // An address first: the name behind it is not asked for yet.
    info->resolveHostnamesThroughProxy(QString());
    QCOMPARE(resolvedSpy.count(), 1);
    QCOMPARE(info->getSelectedIp(), QString("1.2.3.4"));
    QCOMPARE(info->lookups.count(), 0);

    info->selectNextNode();
    info->resolveHostnamesThroughProxy(QString());
    info->resolveHostnamesThroughProxy(QString());  // asked again while it runs: one lookup
    QCOMPARE(info->lookups.count(), 1);
    QCOMPARE(info->lookups[0]->hostname, QString("vpn.example.com"));
    QCOMPARE(info->lookups[0]->encryptedServerUrl, QString("https://cloudflare-dns.com/dns-query"));
    QCOMPARE(resolvedSpy.count(), 1);
    info->lookups[0]->answer({"5.6.7.8", "5.6.7.9"});
    QTRY_COMPARE(resolvedSpy.count(), 2);
    QVERIFY(info->getOvpnConfigForSelectedEndpoint().endsWith("remote 5.6.7.8 1194 udp\r\n"));

    // Both addresses, then the TCP remote by the same; a reconnect uses the answer it has.
    info->selectNextNode();
    info->resolveHostnamesThroughProxy(QString());
    QCOMPARE(info->getSelectedIp(), QString("5.6.7.9"));
    info->selectNextNode();
    info->resolveHostnamesThroughProxy(QString());
    QVERIFY(info->getOvpnConfigForSelectedEndpoint().endsWith("remote 5.6.7.8 443 tcp\r\n"));
    QCOMPARE(info->lookups.count(), 1);
    QCOMPARE(info->directLookups(), 0);
}

void TestCustomConfigLocationInfo::testProxiedLookupFailureNeverGoesDirect()
{
    auto info = makeRecordedLookupsLocationInfo(
        "dev tun\nauth-user-pass\nremote a.example.com 1194 udp\nremote a.example.com 1195 udp\nremote b.example.com 1194 udp\n");
    QVERIFY(info);
    QSignalSpy resolvedSpy(info.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved);
    for (int attempt = 1; attempt <= 2; ++attempt) {
        info->resolveHostnamesThroughProxy(QString());
        QCOMPARE(info->lookups.last()->hostname, QString("a.example.com"));
        info->lookups.last()->answer({});
        QTRY_COMPARE(info->lookups.last()->hostname, QString("b.example.com"));  // a failed name once per attempt
        QCOMPARE(resolvedSpy.count(), attempt - 1);
        info->lookups.last()->answer({});
        QTRY_COMPARE(resolvedSpy.count(), attempt);
        QVERIFY(!info->isExistSelectedNode());
        QCOMPARE(info->lookups.count(), 2 * attempt);  // not remembered: asked again in the next attempt
        info->selectNextNode();
        while (info->selected_ != 0) {
            info->selectNextNode();
        }
    }
    QCOMPARE(info->directLookups(), 0);

    // With a TCP remote left, that is where the attempt goes.
    auto withTcp = makeRecordedLookupsLocationInfo("dev tun\nauth-user-pass\nremote a.example.com 1194 udp\nremote 5.6.7.8 443 tcp\n");
    QSignalSpy tcpSpy(withTcp.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved);
    withTcp->resolveHostnamesThroughProxy(QString());
    withTcp->lookups[0]->answer({});
    QTRY_COMPARE(tcpSpy.count(), 1);
    QCOMPARE(withTcp->getSelectedProtocol(), QString("tcp"));
    QVERIFY(withTcp->isExistSelectedNode());
    QCOMPARE(withTcp->lookups.count(), 1);
}

void TestCustomConfigLocationInfo::testCanceledLookupsAreForgotten()
{
    const QString body = "dev tun\nauth-user-pass\nremote vpn.example.com 1194 udp\n";
    for (const bool isProxied : {true, false}) {
        auto info = makeRecordedLookupsLocationInfo(body);
        QSignalSpy resolvedSpy(info.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved);
        const auto resolve = [&]() { isProxied ? info->resolveHostnamesThroughProxy(QString()) : info->resolveHostnames(); };
        resolve();
        QCOMPARE(info->directLookups(), isProxied ? 0 : 1);
        info->lookups[0]->answer({"5.6.7.8"});  // queued, not delivered yet
        info->cancelLookups();
        QVERIFY(info->lookups[0]->isCanceled);
        QTest::qWait(20);
        QCOMPARE(resolvedSpy.count(), 0);
        info->selectNextNode();  // the failed attempt is recorded: nothing to walk
        resolve();
        QCOMPARE(info->lookups.count(), 2);
        info->lookups[1]->answer({"5.6.7.10"});
        QTRY_COMPARE(resolvedSpy.count(), 1);
        QCOMPARE(info->getSelectedIp(), QString("5.6.7.10"));
        // The object goes while a lookup runs.
        auto gone = makeRecordedLookupsLocationInfo(body);
        isProxied ? gone->resolveHostnamesThroughProxy(QString()) : gone->resolveHostnames();
        const auto lookup = gone->lookups[0];
        gone.reset();
        QVERIFY(lookup->isCanceled);
    }
}

void TestCustomConfigLocationInfo::testDirectAnswersAreNotUsedThroughTheProxy()
{
    auto info = makeRecordedLookupsLocationInfo("dev tun\nauth-user-pass\nremote vpn.example.com 1194 udp\n");
    QSignalSpy resolvedSpy(info.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved);
    info->resolveHostnames();
    info->lookups[0]->answer({"5.6.7.8"});
    QTRY_COMPARE(resolvedSpy.count(), 1);
    info->resolveHostnamesThroughProxy(QString());
    QCOMPARE(resolvedSpy.count(), 1);
    QCOMPARE(info->lookups.count(), 2);
    QVERIFY(!info->lookups[1]->encryptedServerUrl.isEmpty());
}

void TestCustomConfigLocationInfo::testAnswersOfAnotherDnsSettingAreNotUsed_data()
{
    QTest::addColumn<bool>("isProxied");
    QTest::newRow("direct") << false;
    QTest::newRow("through the proxy") << true;
}

void TestCustomConfigLocationInfo::testAnswersOfAnotherDnsSettingAreNotUsed()
{
    QFETCH(bool, isProxied);
    auto &config = DnsServersConfiguration::instance();
    config.setDnsServersPolicy(DNS_TYPE_CUSTOM_ENCRYPTED, "https://a.example.com/dns-query", "192.168.1.53");
    auto info = makeRecordedLookupsLocationInfo("dev tun\nauth-user-pass\nremote vpn.example.com 1194 udp\n");
    QSignalSpy resolvedSpy(info.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved);
    const auto resolve = [&]() { isProxied ? info->resolveHostnamesThroughProxy(QString()) : info->resolveHostnames(); };
    resolve();
    info->lookups[0]->answer({"5.6.7.8", "5.6.7.9"});
    QTRY_COMPARE(resolvedSpy.count(), 1);
    info->selectNextNode();

    // The same setting, also through a connection and back: the answer is kept.
    config.setConnectedState(QStringList{"127.0.0.1"});
    config.setDisconnectedState();
    ++info->configurationNumberNow;
    resolve();
    QCOMPARE(resolvedSpy.count(), 2);
    QCOMPARE(info->lookups.count(), 1);
    QCOMPARE(info->getSelectedIp(), QString("5.6.7.9"));

    // Changed between two attempts, only in the server's address.
    config.setDnsServersPolicy(DNS_TYPE_CUSTOM_ENCRYPTED, "https://a.example.com/dns-query", "192.168.1.54");
    resolve();
    QCOMPARE(resolvedSpy.count(), 2);
    QCOMPARE(info->lookups.count(), 2);

    // Changed while the lookup runs: the late answer, or failure, is the previous server's.
    for (const bool isAnswered : {true, false}) {
        const auto late = info->lookups.last();
        const int count = info->lookups.count();
        config.setDnsServersPolicy(DNS_TYPE_CUSTOM_ENCRYPTED, isAnswered ? "https://b.example.com/dns-query" : "https://c.example.com/dns-query", "192.168.1.54");
        late->answer(isAnswered ? std::vector<std::string>{"5.6.7.10"} : std::vector<std::string>{});
        QTRY_COMPARE(info->lookups.count(), count + 1);
        QCOMPARE(resolvedSpy.count(), 2);
        if (isProxied) {
            QCOMPARE(info->lookups.last()->encryptedServerUrl, config.serverForProxiedLookups().url);
        }
    }
    info->lookups.last()->answer({"5.6.7.11"});
    QTRY_COMPARE(resolvedSpy.count(), 3);
    QCOMPARE(info->getSelectedIp(), QString("5.6.7.11"));
    QCOMPARE(info->directLookups(), isProxied ? 0 : info->lookups.count());

    // The tunnel's DNS went while a direct lookup ran: once more. A proxied one does not depend on it.
    auto other = makeRecordedLookupsLocationInfo("dev tun\nauth-user-pass\nremote vpn.example.com 1194 udp\n");
    isProxied ? other->resolveHostnamesThroughProxy(QString()) : other->resolveHostnames();
    ++other->configurationNumberNow;
    other->lookups[0]->answer({"5.6.7.8"});
    QTRY_VERIFY(isProxied ? other->isExistSelectedNode() : other->lookups.count() == 2);
    QCOMPARE(other->lookups.count(), isProxied ? 1 : 2);
    config.setDnsServersPolicy(DNS_TYPE_CLOUDFLARE);
}

void TestCustomConfigLocationInfo::testProxiedLookupUsesTheEncryptedSetting()
{
    const QString body = "dev tun\nauth-user-pass\nremote a.example.com 1194 udp\nremote 5.6.7.8 443 tcp\n";
    auto &config = DnsServersConfiguration::instance();
    const auto urlFor = [&](DNS_POLICY_TYPE policy, const QString &url = QString(), const QString &ip = QString()) {
        config.setDnsServersPolicy(policy, url, ip);
        auto info = makeRecordedLookupsLocationInfo(body);
        info->resolveHostnamesThroughProxy(QString());
        return info->lookups.count() == 1 ? info->lookups[0]->encryptedServerUrl : QString();
    };
    const QString custom = "https://dns.example.com/dns-query";
    QCOMPARE(urlFor(DNS_TYPE_GOOGLE), QString("https://dns.google/dns-query"));
    QCOMPARE(urlFor(DNS_TYPE_GOOGLE_ENCRYPTED), QString("https://dns.google/dns-query"));
    QCOMPARE(urlFor(DNS_TYPE_OS_DEFAULT), QString("https://cloudflare-dns.com/dns-query"));
    QCOMPARE(urlFor(DNS_TYPE_CUSTOM_ENCRYPTED, custom, "192.168.1.53"), custom);

    // Not set completely: no lookup at all, neither another service's nor a direct one; the TCP remote is left.
    config.setDnsServersPolicy(DNS_TYPE_CUSTOM_ENCRYPTED, custom, QString());
    auto info = makeRecordedLookupsLocationInfo(body);
    QSignalSpy resolvedSpy(info.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved);
    info->resolveHostnamesThroughProxy(QString());
    QCOMPARE(info->lookups.count(), 0);
    QCOMPARE(resolvedSpy.count(), 1);
    QCOMPARE(info->getSelectedProtocol(), QString("tcp"));
    config.setDnsServersPolicy(DNS_TYPE_CLOUDFLARE);
}

void TestCustomConfigLocationInfo::testProxiedConfigHasNoRouteToTheServersName()
{
    const QString body = "dev tun\nauth-user-pass\nroute VPN.example.com 255.255.255.255 net_gateway\n--route \"vpn.example.com\"\n"
                         "route 10.0.0.0 255.0.0.0\nroute other.example.com\nremote vpn.example.com 443 tcp\n";
    auto info = makeRecordedLookupsLocationInfo(body);
    info->resolveHostnamesThroughProxy("tcp");
    info->lookups[0]->answer({"5.6.7.8"});
    QTRY_VERIFY(info->isExistSelectedNode());
    const QString config = info->getOvpnConfigForSelectedEndpoint();
    QCOMPARE(config.count("vpn.example.com", Qt::CaseInsensitive), 0);
    QVERIFY(config.contains("route 10.0.0.0 255.0.0.0\n") && config.contains("route other.example.com\n"));
    // Unchanged without a proxy.
    auto direct = makeRecordedLookupsLocationInfo(body);
    direct->resolveHostnames();
    direct->lookups[0]->answer({"5.6.7.8"});
    QTRY_VERIFY(direct->bAllResolved_);
    QCOMPARE(direct->getOvpnConfigForSelectedEndpoint().count("vpn.example.com", Qt::CaseInsensitive), 2);
}

QTEST_MAIN(TestCustomConfigLocationInfo)
