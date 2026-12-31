#include "sessiontraffic.test.h"

#include <QtTest>

#include "engine/apiresources/myipmanager.h"
#include "engine/ping/keepalivemanager.h"
#include "engine/sessiontraffic.h"

// Finding F5 of build #43's live test: in a session through a proxy, with an imported profile that routes a few addresses
// only and the firewall off, the app gave its proxy up once connected, and its API requests, exit check and name lookups
// went out from this computer's own address. What wsnet makes of these calls: tools/wsnet-serverapi-tests/tunnel_only.test.cpp.

namespace {

// The calls that wsnet gets, HTTP and DNS in one list: their order matters.
struct Calls
{
    QStringList all;
    QStringList take() { return std::exchange(all, QStringList()); }
};

struct Http
{
    Calls &calls;
    void setProxySettings(const std::string &address, const std::string &username, const std::string &password)
    {
        calls.all << QString("proxy %1 %2 %3").arg(address.c_str(), username.c_str(), password.c_str()).trimmed();
    }
    void setTunnel(const std::string &ipv4, const std::string &ipv6, std::uint32_t index, const std::string &)
    {
        calls.all << QString("tunnel %1 %2 %3").arg(ipv4.c_str(), ipv6.c_str()).arg(index > 0);
    }
    void clearTunnel() { calls.all << "no tunnel"; }
};

struct Resolver
{
    Calls &calls;
    static QString join(const std::vector<std::string> &list)
    {
        QStringList l;
        for (const std::string &s : list) {
            l << QString::fromStdString(s);
        }
        return l.isEmpty() ? QString("-") : l.join(',');
    }
    void setDnsServers(const std::vector<std::string> &servers) { calls.all << "dns " + join(servers); }
    void setDnsServersInTunnel(const std::vector<std::string> &servers, const std::string &ipv4, const std::string &ipv6, std::uint32_t,
                               const std::string &)
    {
        calls.all << QString("dns in tunnel %1 from %2 %3").arg(join(servers), ipv4.c_str(), ipv6.c_str()).trimmed();
    }
    void setEncryptedServer(const std::string &url, const std::vector<std::string> &)
    {
        calls.all << (url.empty() ? QString("no doh") : "doh " + QString::fromStdString(url));
    }
};

types::ProxySettings proxy(PROXY_OPTION option = PROXY_OPTION_SOCKS)
{
    return types::ProxySettings(option, "127.0.0.1", 2090, "word", "user");
}

AdapterGatewayInfo adapter(const QStringList &dnsServers = {"10.8.0.1"}, bool hasIpv6 = false)
{
    AdapterGatewayInfo info;
    info.setAdapterName("lo");  // one that exists where the index is found by the name
    info.setIfIndex(7);
    info.addAdapterIp(types::IpAddress("10.8.0.2"));
    if (hasIpv6) {
        info.addAdapterIp(types::IpAddress("fd00::2"));
    }
    for (const QString &server : dnsServers) {
        info.addDnsServer(types::IpAddress(server.toStdString()));
    }
    return info;
}

struct Rig
{
    Calls calls;
    Http http{calls};
    Resolver resolver{calls};
    DnsServersConfiguration &dns = DnsServersConfiguration::instance();
    void up(const types::ProxySettings &p, const AdapterGatewayInfo &a) { session_traffic::onTunnelUp(http, resolver, dns, p, a); }
    void down(const types::ProxySettings &p) { session_traffic::onTunnelDown(http, resolver, dns, p); }
};

class FakeStateController : public IConnectStateController
{
public:
    FakeStateController() : IConnectStateController(nullptr) {}
    CONNECT_STATE currentState() override { return state_; }
    CONNECT_STATE prevState() override { return state_; }
    DISCONNECT_REASON disconnectReason() override { return DISCONNECTED_ITSELF; }
    ConnectError connectionError() override { return ConnectError::kNoError; }
    const LocationID &locationId() override { return location_; }
    void set(CONNECT_STATE state)
    {
        state_ = state;
        emit stateChanged(state, DISCONNECTED_ITSELF, ConnectError::kNoError, QString(), location_);
    }

private:
    CONNECT_STATE state_ = CONNECT_STATE_DISCONNECTED;
    LocationID location_;
};

class FakeNetwork : public INetworkDetectionManager
{
public:
    FakeNetwork() : INetworkDetectionManager(nullptr) {}
    void getCurrentNetworkInterface(types::NetworkInterface &, bool) override {}
    bool isOnline() override { return online; }
    bool online = true;
};

class KeepAlive : public KeepAliveManager
{
public:
    explicit KeepAlive(IConnectStateController *controller) : KeepAliveManager(nullptr, controller) { intervalMs_ = 40; }
    void answer(bool isSuccess) { onLookupFinished(isSuccess, isSuccess ? QStringList{"192.0.2.1"} : QStringList()); }
    int lookups = 0;
    int pings = 0;

protected:
    void sendLookup() override { ++lookups; }
    void sendPing(const QString &) override { ++pings; }
};

class MyIp : public api_resources::MyIpManager
{
public:
    using MyIpManager::MyIpManager;
    int requests = 0;
    wsnet::WSNetRequestFinishedCallback callback;

protected:
    std::shared_ptr<wsnet::WSNetCancelableCallback> sendRequest(wsnet::WSNetRequestFinishedCallback c) override
    {
        ++requests;
        callback = c;
        return nullptr;
    }
};

} // namespace

void TestSessionTraffic::init()
{
    DnsServersConfiguration::instance().setDisconnectedState();
    DnsServersConfiguration::instance().setDnsServersPolicy(DNS_TYPE_CLOUDFLARE);
}

void TestSessionTraffic::cleanup()
{
    init();
}

void TestSessionTraffic::testWithoutProxy()
{
    // As upstream: connected, by the system's routes and DNS.
    Rig rig;
    rig.up(types::ProxySettings(), adapter());
    QCOMPARE(rig.calls.take(), (QStringList{"proxy", "dns -", "no doh"}));
    rig.down(types::ProxySettings());
    QCOMPARE(rig.calls.take(), (QStringList{"no tunnel", "proxy", "dns 1.1.1.1,1.0.0.1", "no doh"}));
}

void TestSessionTraffic::testProxiedSessionKeepsProxy()
{
    for (const PROXY_OPTION option : {PROXY_OPTION_SOCKS, PROXY_OPTION_HTTP}) {
        for (const bool hasIpv6 : {false, true}) {
            Rig rig;
            rig.up(proxy(option), adapter({"10.8.0.1", "10.8.0.3"}, hasIpv6));
            const QStringList calls = rig.calls.take();
            const QString v6 = hasIpv6 ? "fd00::2" : "";
            // The lookups go into the tunnel before the requests that must use it; the proxy is not touched.
            QCOMPARE(calls.value(0), QString("dns in tunnel 10.8.0.1,10.8.0.3 from 10.8.0.2 " + v6).trimmed());
            QCOMPARE(calls.last(), "tunnel 10.8.0.2 " + v6 + (session_traffic::tunnelOf(adapter()).interfaceIndex ? " 1" : " 0"));
            QCOMPARE(calls.filter("proxy"), QStringList());
            QCOMPARE(calls.filter(QRegularExpression("^dns [^i]")), QStringList());
        }
    }
#ifdef Q_OS_WIN
    QCOMPARE(session_traffic::tunnelOf(adapter()).interfaceIndex, 7u);
#endif
    // Not detected completely: passed on as it is, wsnet then sends nothing (never "no tunnel needed").
    Rig rig;
    rig.up(proxy(), AdapterGatewayInfo());
    QCOMPARE(rig.calls.all.filter("proxy"), QStringList());
    QCOMPARE(rig.calls.all.value(0), QString("dns in tunnel - from"));
    QCOMPARE(rig.calls.all.last(), QString("tunnel   0"));
}

void TestSessionTraffic::testProxiedSessionEnds()
{
    Rig rig;
    DnsServersConfiguration::instance().setDnsServersPolicy(DNS_TYPE_GOOGLE_ENCRYPTED);
    rig.up(proxy(), adapter());
    rig.calls.take();
    rig.down(proxy());
    // The tunnel first: nothing that needs it looks a name up with the servers that follow.
    QCOMPARE(rig.calls.take(), (QStringList{"no tunnel", "proxy socks5h://127.0.0.1:2090 user word", "doh https://dns.google/dns-query", "dns -"}));
}

void TestSessionTraffic::testReconnectsAndRouteChanges()
{
    // No state in between in which a request is direct: the proxy is only ever set to the session's.
    Rig rig;
    for (int i = 0; i < 3; ++i) {
        AdapterGatewayInfo next = adapter({QString("10.9.%1.1").arg(i)});
        rig.up(proxy(), next);
        QVERIFY(rig.calls.all.contains(QString("dns in tunnel 10.9.%1.1 from 10.8.0.2").arg(i)));
        rig.down(proxy());
    }
    const QStringList set = rig.calls.all.filter(QRegularExpression("^proxy"));
    QCOMPARE(set.count(), 3);
    QCOMPARE(set.filter("127.0.0.1:2090").count(), 3);
}

void TestSessionTraffic::testLookupsInTunnelOnly_data()
{
    QTest::addColumn<QStringList>("servers");
    QTest::addColumn<QString>("expected");
    QTest::newRow("the VPN's") << QStringList{"10.8.0.1"} << "10.8.0.1";
    QTest::newRow("custom connected DNS") << QStringList{"1.1.1.1"} << "1.1.1.1";
    QTest::newRow("ctrld or local") << QStringList{"127.0.0.1"} << "127.0.0.1";
    // Before: the system's, which can be the physical adapter's.
    QTest::newRow("none") << QStringList() << "-";
}

void TestSessionTraffic::testLookupsInTunnelOnly()
{
    QFETCH(QStringList, servers);
    QFETCH(QString, expected);
    Rig rig;
    rig.up(proxy(), adapter(servers));
    QCOMPARE(rig.calls.all.value(0), "dns in tunnel " + expected + " from 10.8.0.2");
}

void TestSessionTraffic::testDnsSettingChangedWhileConnected()
{
    Rig rig;
    rig.up(proxy(), adapter());
    rig.calls.take();
    for (const DNS_POLICY_TYPE policy : {DNS_TYPE_OS_DEFAULT, DNS_TYPE_GOOGLE, DNS_TYPE_CLOUDFLARE_ENCRYPTED}) {
        rig.dns.setDnsServersPolicy(policy);
        rig.dns.applyTo(rig.resolver);
        QCOMPARE(rig.calls.take(), (QStringList{"dns in tunnel 10.8.0.1 from 10.8.0.2", "no doh"}));
    }
    // Kept for after it.
    rig.down(proxy());
    QVERIFY(rig.calls.all.contains("doh https://cloudflare-dns.com/dns-query"));
}

void TestSessionTraffic::testKeepAlive_data()
{
    QTest::addColumn<bool>("isAnswered");
    QTest::newRow("the profile carries it") << true;
    QTest::newRow("the profile does not carry it") << false;
}

void TestSessionTraffic::testKeepAlive()
{
    QFETCH(bool, isAnswered);
    FakeStateController controller;
    KeepAlive keepAlive(&controller);
    keepAlive.setEnabled(true);
    keepAlive.setTunnelLookupsOnly(true);
    controller.set(CONNECT_STATE_CONNECTED);
    QCOMPARE(keepAlive.lookups, 1);
    for (int i = 2; i <= 4; ++i) {
        keepAlive.answer(isAnswered);
        QCOMPARE(keepAlive.lookups, i - 1);  // later, not at once: a lookup can fail immediately, every time
        QTRY_COMPARE_WITH_TIMEOUT(keepAlive.lookups, i, 2000);
        QTest::qWait(100);
        QCOMPARE(keepAlive.lookups, i);  // no other one while this one is not answered
    }
    QCOMPARE(keepAlive.pings, 0);  // it would leave outside a tunnel that does not route it
    controller.set(CONNECT_STATE_CONNECTING);
    keepAlive.answer(isAnswered);
    QTest::qWait(150);
    QCOMPARE(keepAlive.lookups, 4);

    // Without a proxy as before: pings of the address found.
    keepAlive.setTunnelLookupsOnly(false);
    controller.set(CONNECT_STATE_CONNECTED);
    QCOMPARE(keepAlive.lookups, 5);
    keepAlive.answer(true);
    QTRY_VERIFY_WITH_TIMEOUT(keepAlive.pings > 0, 2000);
    QCOMPARE(keepAlive.lookups, 5);
}

void TestSessionTraffic::testMyIpNotAskedThroughProxyWhileConnected()
{
    FakeStateController controller;
    FakeNetwork network;
    MyIp myIp(nullptr, &network, &controller);
    bool isProxied = true;
    myIp.setVpnExitLookupAllowed([&] { return session_traffic::exitCheck(isProxied) == session_traffic::ExitCheck::kMyIpRequest; });
    QSignalSpy changed(&myIp, &api_resources::MyIpManager::myIpChanged);
    const std::string answer = R"({"data":{"user_ip":"192.0.2.7"}})";

    // Not connected: through the proxy, as before.
    myIp.getIP(1);
    QTRY_COMPARE_WITH_TIMEOUT(myIp.requests, 1, 2000);

    // It answers once connected: the proxy's exit, not shown as the VPN's.
    controller.set(CONNECT_STATE_CONNECTED);
    myIp.callback(wsnet::ServerApiRetCode::kSuccess, answer);
    QTest::qWait(50);
    QCOMPARE(changed.count(), 0);

    // Asked for while connected, or before and still waiting for the network: not sent.
    myIp.getIP(1);
    QTest::qWait(100);
    QCOMPARE(myIp.requests, 1);
    controller.set(CONNECT_STATE_DISCONNECTED);
    network.online = false;
    myIp.getIP(1);
    QTest::qWait(50);
    controller.set(CONNECT_STATE_CONNECTED);
    network.online = true;
    QTest::qWait(1200);
    QCOMPARE(myIp.requests, 1);

    // Without a proxy as before.
    isProxied = false;
    myIp.getIP(1);
    QTRY_COMPARE_WITH_TIMEOUT(myIp.requests, 2, 2000);
    myIp.callback(wsnet::ServerApiRetCode::kSuccess, answer);
    QTRY_COMPARE_WITH_TIMEOUT(changed.count(), 1, 2000);
    QCOMPARE(changed.at(0).at(1).toBool(), false);
}

void TestSessionTraffic::testTunnelTestReport()
{
    using session_traffic::testReport;
    // Through a proxy a failed test says that the exit is not verified: no success, no known fault either.
    QVERIFY(!testReport(false, true).isSuccess);
    QVERIFY(testReport(false, true).isExitUnverified);
    QVERIFY(!testReport(false, true).mayStartDecoyTraffic);
    for (const bool isProxied : {false, true}) {
        QVERIFY(testReport(true, isProxied).isSuccess);
        QVERIFY(!testReport(true, isProxied).isExitUnverified);
        QVERIFY(testReport(true, isProxied).mayStartDecoyTraffic);
    }
    // Without a proxy as upstream.
    QVERIFY(!testReport(false, false).isSuccess);
    QVERIFY(!testReport(false, false).isExitUnverified);
    QVERIFY(testReport(false, false).mayStartDecoyTraffic);
}

void TestSessionTraffic::testEngineLeavesTheProxyNowhereElse()
{
    // The engine itself cannot be run here. Its proxy, tunnel and connected DNS go through session_traffic alone: a call of
    // its own, as the ones that caused F5, is noticed.
    const QString path = QFINDTESTDATA("../engine.cpp");
    if (path.isEmpty()) {
        QSKIP("The sources are not there");
    }
    QFile file(path);
    QVERIFY(file.open(QIODevice::ReadOnly));
    const QString source = QString::fromUtf8(file.readAll());
    for (const char *call : {"setProxySettings(", "setTunnel(", "clearTunnel(", "DnsServersConfiguration::instance().setConnectedState(",
                             "DnsServersConfiguration::instance().setDisconnectedState("}) {
        // engineSettings_.setProxySettings: the user's preference, not wsnet's.
        QString code = source;
        code.remove("engineSettings_.setProxySettings(");
        QVERIFY2(!code.contains(call), call);
    }
    QCOMPARE(source.count("session_traffic::onTunnelUp("), 2);  // the connection and the emergency connection
}

QTEST_MAIN(TestSessionTraffic)
