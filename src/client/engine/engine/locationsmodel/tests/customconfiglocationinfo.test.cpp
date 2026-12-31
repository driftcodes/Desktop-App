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
    QTRY_COMPARE(info->lookups.count(), 2);
    QCOMPARE(info->lookups[1]->hostname, QString("other.example.com"));  // not the server's own
    info->lookups[1]->answer({"5.6.7.20"});
    QTRY_VERIFY(info->pendingRouteNames_.isEmpty());
    const QString config = info->getOvpnConfigForSelectedEndpoint();
    QCOMPARE(config.count("vpn.example.com", Qt::CaseInsensitive), 0);
    QVERIFY(config.contains("route 10.0.0.0 255.0.0.0\n") && config.contains("route 5.6.7.20\n"));
    // Unchanged without a proxy.
    auto direct = makeRecordedLookupsLocationInfo(body);
    direct->resolveHostnames();
    direct->lookups[0]->answer({"5.6.7.8"});
    QTRY_VERIFY(direct->bAllResolved_);
    QCOMPARE(direct->getOvpnConfigForSelectedEndpoint().count("vpn.example.com", Qt::CaseInsensitive), 2);
}

namespace {
const QString kRoutes = "dev tun\nauth-user-pass\nroute files.example.com 255.255.255.255\nroute 10.1.0.0 255.255.0.0 gw.example.com\n"
                        "route 10.2.0.0 255.255.0.0 vpn_gateway\n";
}

void TestCustomConfigLocationInfo::testRouteNamesAreLookedUpProtected_data()
{
    QTest::addColumn<bool>("isProxied");
    QTest::addColumn<bool>("isEncrypted");
    QTest::addColumn<QString>("remote");
    for (const QString &remote : {QString("5.6.7.1"), QString("vpn.example.com")}) {
        QTest::addRow("proxy, %s", qPrintable(remote)) << true << false << remote;
        QTest::addRow("encrypted DNS, %s", qPrintable(remote)) << false << true << remote;
        QTest::addRow("plain DNS, %s", qPrintable(remote)) << false << false << remote;
    }
}

void TestCustomConfigLocationInfo::testRouteNamesAreLookedUpProtected()
{
    QFETCH(bool, isProxied);
    QFETCH(bool, isEncrypted);
    QFETCH(QString, remote);
    auto &dns = DnsServersConfiguration::instance();
    dns.setDnsServersPolicy(isEncrypted ? DNS_TYPE_CLOUDFLARE_ENCRYPTED : DNS_TYPE_CLOUDFLARE);
    auto info = makeRecordedLookupsLocationInfo(kRoutes + "remote " + remote + " 443 tcp\n");
    QSignalSpy resolvedSpy(info.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved);
    const auto resolve = [&]() { isProxied ? info->resolveHostnamesThroughProxy("tcp") : info->resolveHostnames(); };
    const bool isName = remote == "vpn.example.com";
    // The firewall opens the way for a direct lookup by this.
    QCOMPARE(info->needsHostnameLookup(), isEncrypted || isName);
    resolve();
    if (isName) {
        QCOMPARE(info->lookups.count(), 1);
        info->lookups[0]->answer({"5.6.7.1"});
    }
    const int first = isName ? 1 : 0;
    if (!isProxied && !isEncrypted) {
        // As before: OpenVPN asks the servers Windows has.
        QTRY_COMPARE(resolvedSpy.count(), 1);
        QCOMPARE(info->lookups.count(), first);
        QCOMPARE(info->routingNamesError(), ConnectError::kNoError);
        QVERIFY(info->getOvpnConfigForSelectedEndpoint().contains("route files.example.com 255.255.255.255\n"));
        return;
    }
    QTRY_COMPARE(info->lookups.count(), first + 2);
    for (int i = first; i < first + 2; ++i) {
        // Through the proxy the encrypted server is named; without one wsnet uses the encrypted setting.
        QCOMPARE(info->lookups[i]->encryptedServerUrl.isEmpty(), !isProxied);
    }
    QCOMPARE(info->lookups[first]->hostname, QString("files.example.com"));
    QCOMPARE(info->lookups[first + 1]->hostname, QString("gw.example.com"));
    // Another attempt while they run: neither asked twice, nor done early.
    resolve();
    info->lookups[first]->answer({"5.6.7.8", "2001:db8::8", "5.6.7.9"});
    QCoreApplication::processEvents();
    QCOMPARE(resolvedSpy.count(), 0);
    info->lookups[first + 1]->answer({"192.168.1.7", "192.168.1.8"});
    QTRY_COMPARE(resolvedSpy.count(), 1);
    QCOMPARE(info->lookups.count(), first + 2);
    QCOMPARE(info->routingNamesError(), ConnectError::kNoError);
    const QString config = info->getOvpnConfigForSelectedEndpoint();
    QVERIFY(!config.contains("example.com"));
    QVERIFY(config.contains("route 5.6.7.8 255.255.255.255\nroute 5.6.7.9 255.255.255.255\nroute 10.1.0.0 255.255.0.0 192.168.1.7\n"
                            "route 10.2.0.0 255.255.0.0 vpn_gateway\n"));
    // A reconnect asks for the routes again, in the same way, and uses the new answers.
    QVERIFY(info->needsHostnameLookup());
    resolve();
    QCOMPARE(resolvedSpy.count(), 1);
    QCOMPARE(info->lookups.count(), first + 4);
    for (int i = first; i < first + 2; ++i) {
        QCOMPARE(info->lookups[i + 2]->hostname, info->lookups[i]->hostname);
        QCOMPARE(info->lookups[i + 2]->encryptedServerUrl, info->lookups[i]->encryptedServerUrl);
    }
    info->lookups[first + 2]->answer({"5.6.7.10"});
    info->lookups[first + 3]->answer({"192.168.1.9"});
    QTRY_COMPARE(resolvedSpy.count(), 2);
    QVERIFY(info->getOvpnConfigForSelectedEndpoint().contains(
        "\nroute 5.6.7.10 255.255.255.255\nroute 10.1.0.0 255.255.0.0 192.168.1.9\nroute 10.2.0.0 255.255.0.0 vpn_gateway\n"));
    QVERIFY(!info->getOvpnConfigForSelectedEndpoint().contains("5.6.7.8"));
    // An attempt gets no address of an earlier one, whatever the reason and whichever of the two names it is. A timeout, a
    // refused certificate, NXDOMAIN and a name without addresses all come as an answer without addresses.
    const std::vector<std::string> none, onlyIpv6{"2001:db8::1"}, invalid{"", "5.6.7", "files.example.com"};
    int resolved = 2;
    for (const auto &[destination, gateway] : std::vector<std::pair<std::vector<std::string>, std::vector<std::string>>>{
             {none, none}, {none, {"192.168.1.10"}}, {{"5.6.7.11"}, none}, {onlyIpv6, {"192.168.1.10"}}, {{"5.6.7.11"}, onlyIpv6},
             {invalid, {"192.168.1.10"}}, {{"5.6.7.11"}, invalid}}) {
        const int next = info->lookups.count();
        resolve();
        QCOMPARE(info->lookups.count(), next + 2);
        QVERIFY(info->routingNamesError() != ConnectError::kNoError);  // nothing to start with before the answers either
        info->lookups[next]->answer(destination);
        info->lookups[next + 1]->answer(gateway);
        ++resolved;
        QTRY_COMPARE(resolvedSpy.count(), resolved);
        QCOMPARE(info->routingNamesError(), ConnectError::kRouteLookupFailed);
        const QString failed = info->getOvpnConfigForSelectedEndpoint();
        QVERIFY(!failed.contains("5.6.7.10") && !failed.contains("192.168.1.9"));
        QCOMPARE(info->directLookups(), isProxied ? 0 : info->lookups.count());
    }
    // Given up after one of two answers: that one does not count for the next attempt.
    int next = info->lookups.count();
    resolve();
    info->lookups[next]->answer({"5.6.7.12"});
    QTRY_COMPARE(info->pendingRouteNames_.count(), 1);
    info->cancelLookups();
    info->lookups[next + 1]->answer({"192.168.1.12"});
    QCoreApplication::processEvents();
    QCOMPARE(resolvedSpy.count(), resolved);
    QVERIFY(info->routingNamesError() != ConnectError::kNoError);
    // The service answers again: the new addresses, and only those.
    next = info->lookups.count();
    resolve();
    QTRY_VERIFY(info->lookups.count() >= next + 2);
    next = info->lookups.count() - 2;
    info->lookups[next]->answer({"5.6.7.13"});
    info->lookups[next + 1]->answer({"192.168.1.13"});
    QTRY_COMPARE(resolvedSpy.count(), resolved + 1);
    QCOMPARE(info->routingNamesError(), ConnectError::kNoError);
    QVERIFY(info->getOvpnConfigForSelectedEndpoint().contains(
        "\nroute 5.6.7.13 255.255.255.255\nroute 10.1.0.0 255.255.0.0 192.168.1.13\nroute 10.2.0.0 255.255.0.0 vpn_gateway\n"));
    info->cancelLookups();
    QVERIFY(info->routingNamesError() != ConnectError::kNoError);
    dns.setDnsServersPolicy(DNS_TYPE_CLOUDFLARE);
}

void TestCustomConfigLocationInfo::testRouteNameWithoutAddress()
{
    auto &dns = DnsServersConfiguration::instance();
    for (const bool isProxied : {true, false}) {
        dns.setDnsServersPolicy(isProxied ? DNS_TYPE_CLOUDFLARE : DNS_TYPE_CLOUDFLARE_ENCRYPTED);
        auto info = makeRecordedLookupsLocationInfo(kRoutes + "remote 5.6.7.1 443 tcp\n");
        QSignalSpy resolvedSpy(info.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved);
        const auto resolve = [&]() { isProxied ? info->resolveHostnamesThroughProxy("tcp") : info->resolveHostnames(); };
        resolve();
        QCOMPARE(info->lookups.count(), 2);
        info->lookups[0]->answer({"5.6.7.8"});
        info->lookups[1]->answer({"2001:db8::8"});  // of no use to an IPv4 route
        QTRY_COMPARE(resolvedSpy.count(), 1);
        QCOMPARE(info->routingNamesError(), ConnectError::kRouteLookupFailed);
        info->isEncryptedDnsFailingNow = true;
        QCOMPARE(info->routingNamesError(), isProxied ? ConnectError::kRouteLookupFailed : ConnectError::kEncryptedDnsFailed);
        // The next attempt asks again; canceled, its late answers count for nothing.
        resolve();
        QCOMPARE(info->lookups.count(), 4);
        QCOMPARE(info->lookups[3]->hostname, QString("gw.example.com"));
        info->cancelLookups();
        QVERIFY(info->lookups[2]->isCanceled && info->lookups[3]->isCanceled);
        info->lookups[2]->answer({"5.6.7.8"});
        info->lookups[3]->answer({"192.168.1.7"});
        QCoreApplication::processEvents();
        QCOMPARE(resolvedSpy.count(), 1);
        resolve();
        QCOMPARE(info->lookups.count(), 6);
        info->lookups[4]->answer({"5.6.7.8"});
        info->lookups[5]->answer({"192.168.1.7"});
        QTRY_COMPARE(resolvedSpy.count(), 2);
        QCOMPARE(info->routingNamesError(), ConnectError::kNoError);

        // Nothing here can look this one up in OpenVPN's place: refused before any lookup.
        auto local = makeRecordedLookupsLocationInfo(kRoutes + "local host.example.com\nremote 5.6.7.1 443 tcp\n");
        QSignalSpy localSpy(local.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved);
        isProxied ? local->resolveHostnamesThroughProxy("tcp") : local->resolveHostnames();
        QCOMPARE(localSpy.count(), 1);
        QVERIFY(local->lookups.isEmpty());
        QCOMPARE(local->routingNamesError(), ConnectError::kHostnameNotAllowed);
    }
    // An incomplete Custom server: the error, no lookup.
    dns.setDnsServersPolicy(DNS_TYPE_CUSTOM_ENCRYPTED, "https://a.example.com/dns-query", "");
    auto info = makeRecordedLookupsLocationInfo(kRoutes + "remote 5.6.7.1 443 tcp\n");
    QSignalSpy resolvedSpy(info.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved);
    info->resolveHostnamesThroughProxy("tcp");
    QCOMPARE(resolvedSpy.count(), 1);
    QVERIFY(info->lookups.isEmpty());
    QCOMPARE(info->routingNamesError(), ConnectError::kRouteLookupFailed);
    dns.setDnsServersPolicy(DNS_TYPE_CLOUDFLARE);
}

void TestCustomConfigLocationInfo::testRouteNamesOfAnotherDnsSetting()
{
    auto &dns = DnsServersConfiguration::instance();
    for (const bool isProxied : {true, false}) {
        dns.setDnsServersPolicy(DNS_TYPE_CLOUDFLARE_ENCRYPTED);
        auto info = makeRecordedLookupsLocationInfo("dev tun\nauth-user-pass\nroute files.example.com\nremote 5.6.7.1 443 tcp\n");
        QSignalSpy resolvedSpy(info.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved);
        const auto resolve = [&]() { isProxied ? info->resolveHostnamesThroughProxy("tcp") : info->resolveHostnames(); };
        resolve();
        QCOMPARE(info->lookups.count(), 1);
        info->lookups[0]->answer({"5.6.7.8"});
        QTRY_COMPARE(resolvedSpy.count(), 1);
        dns.setDnsServersPolicy(DNS_TYPE_CUSTOM_ENCRYPTED, "https://a.example.com/dns-query", "192.168.1.53");
        QVERIFY(info->needsHostnameLookup());
        resolve();
        QCOMPARE(resolvedSpy.count(), 1);
        QCOMPARE(info->lookups.count(), 2);
        // Changed during the lookup: the late answer is the previous server's.
        dns.setDnsServersPolicy(DNS_TYPE_CUSTOM_ENCRYPTED, "https://b.example.com/dns-query", "192.168.1.53");
        info->lookups[1]->answer({"5.6.7.9"});
        QTRY_COMPARE(info->lookups.count(), 3);
        QCOMPARE(resolvedSpy.count(), 1);
        info->lookups[2]->answer({"5.6.7.10"});
        QTRY_COMPARE(resolvedSpy.count(), 2);
        QVERIFY(info->getOvpnConfigForSelectedEndpoint().contains("route 5.6.7.10\n"));
        // Nor does an answer of another setting stand in for a failed lookup.
        dns.setDnsServersPolicy(DNS_TYPE_CUSTOM_ENCRYPTED, "https://c.example.com/dns-query", "192.168.1.53");
        resolve();
        QCOMPARE(info->lookups.count(), 4);
        info->lookups[3]->answer({});
        QTRY_COMPARE(resolvedSpy.count(), 3);
        QVERIFY(info->routingNamesError() != ConnectError::kNoError);
    }
    dns.setDnsServersPolicy(DNS_TYPE_CLOUDFLARE);
}

QTEST_MAIN(TestCustomConfigLocationInfo)
