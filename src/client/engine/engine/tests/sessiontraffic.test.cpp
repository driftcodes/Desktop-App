#include "sessiontraffic.test.h"

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <thread>

#include <QSettings>
#include <QThread>
#include <QtTest>

#include "engine/apiresources/myipmanager.h"
#include "engine/packetsizecontroller.h"
#include "engine/ping/keepalivemanager.h"
#include "engine/ping/pingmanager.h"
#include "engine/sessiontraffic.h"
#ifdef Q_OS_WIN
#include "utils/network_utils/network_utils_win.h"
#endif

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

// The latency measurements of the locations, with what wsnet would be asked to send.
class LocationPings : public PingManager
{
public:
    LocationPings(IConnectStateController *controller, INetworkDetectionManager *network) : PingManager(nullptr, controller, network, "sessionTrafficTest") {}
    struct Sent
    {
        QString ip;
        wsnet::PingType type;
        wsnet::WSNetPingCallback callback;
        void answer(bool isSuccess, int ms) const { callback(ip.toStdString(), isSuccess, ms, true); }
    };
    QVector<Sent> sent;

protected:
    void sendPing(const PingIpInfo &info, wsnet::PingType type, wsnet::WSNetPingCallback callback) override { sent << Sent{info.ip, type, callback}; }
};

// The packet size detection, on its thread, with a lookup and pings that the test holds.
class PacketSizes : public PacketSizeController
{
public:
    PacketSizes()
    {
        moveToThread(&thread);
        connect(this, &PacketSizeController::packetSizeChanged, [this](bool, int mtu) { size = mtu; });
        connect(this, &PacketSizeController::finishedPacketSizeDetection, [this](bool isError) { ++(isError ? failed : found); });
        thread.start();
    }
    ~PacketSizes() override
    {
        earlyStop();
        thread.quit();
        thread.wait();
    }
    // Lets the lookup, or the ping, that is held go on.
    void answerLookup(const QStringList &ips)
    {
        std::function<void(const QStringList &)> callback;
        {
            std::lock_guard<std::mutex> l(m);
            callback = std::exchange(lookup, nullptr);
        }
        if (callback) {
            callback(ips);
        }
    }
    void answerPing(bool isAnswered)
    {
        std::lock_guard<std::mutex> l(m);
        answer = isAnswered;
        hasAnswer = true;
        cv.notify_all();
    }
    // Everything that was given to its thread has run.
    void settle()
    {
        QMetaObject::invokeMethod(this, []() {}, Qt::BlockingQueuedConnection);
    }

    QThread thread;
    std::atomic<int> lookups{0}, pings{0}, stoppedPings{0}, size{0}, found{0}, failed{0}, lastMtu{0};

protected:
    std::function<void()> lookUp(const QString &hostname, std::function<void(const QStringList &)> callback) override
    {
        std::lock_guard<std::mutex> l(m);
        name = hostname;
        lookup = std::move(callback);
        ++lookups;
        return [this]() {
            std::lock_guard<std::mutex> l(m);
            lookup = nullptr;
        };
    }
    std::unique_ptr<PacketSizePing> startPing(const QString &ip, int mtu) override
    {
        struct Ping : PacketSizePing
        {
            PacketSizes &p;
            bool isStopped = false;
            explicit Ping(PacketSizes &p) : p(p) {}
            bool waitForAnswer() override
            {
                std::unique_lock<std::mutex> l(p.m);
                p.cv.wait(l, [this]() { return isStopped || p.hasAnswer; });
                p.hasAnswer = false;
                return p.answer;  // also when stopped: an answer that came at the last moment
            }
            void stop() override
            {
                std::lock_guard<std::mutex> l(p.m);
                if (!isStopped) {
                    isStopped = true;
                    ++p.stoppedPings;
                    p.cv.notify_all();
                }
            }
        };
        std::lock_guard<std::mutex> l(m);
        target = ip;
        lastMtu = mtu;
        ++pings;
        return std::make_unique<Ping>(*this);
    }

public:
    std::mutex m;
    std::condition_variable cv;
    std::function<void(const QStringList &)> lookup;
    QString name, target;
    bool hasAnswer = false;
    bool answer = false;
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

void TestSessionTraffic::testDirectProbesFollowTheProxy()
{
    // Review of the corrections, 2: everything that goes out directly is told, wsnet's queue first.
    struct Recorder
    {
        QStringList &calls;
        void setIcmpAllowed(bool b) { calls << QString("icmp %1").arg(b); }
        void setDetectionAllowed(bool b) { calls << QString("packet size %1").arg(b); }
        void setTunnelLookupsOnly(bool b) { calls << QString("keep alive lookups %1").arg(b); }
        void cancelIcmpPings() { calls << "pings cancelled"; }
        void cancelCustomConfigLookups() { calls << "lookups cancelled"; }
    };
    QStringList calls;
    Recorder r{calls};
    session_traffic::applyDirectProbes(r, &r, &r, &r, true, true);
    QCOMPARE(calls, (QStringList{"icmp 0", "packet size 0", "keep alive lookups 1", "pings cancelled", "lookups cancelled"}));
    // Selected during a direct session, which goes on: the lookups come back with no proxy change to start them again.
    calls.clear();
    session_traffic::applyDirectProbes(r, &r, &r, &r, true, false);
    QCOMPARE(calls, (QStringList{"icmp 0", "packet size 0", "keep alive lookups 1", "pings cancelled"}));
    // No proxy. A session's keep-alive goes on as it was set up.
    calls.clear();
    session_traffic::applyDirectProbes(r, &r, &r, &r, false, false);
    QCOMPARE(calls, (QStringList{"icmp 1", "packet size 1"}));
    // While the engine starts.
    calls.clear();
    Recorder *none = nullptr;
    session_traffic::applyDirectProbes(r, none, none, none, true, true);
    QCOMPARE(calls, QStringList{"icmp 0"});

    // The engine does it before the requests get the new proxy, and so before the change is reported.
    QFile file(QFINDTESTDATA("../engine.cpp"));
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        QSKIP("sources not found");
    }
    const QString source = QString::fromUtf8(file.readAll());
    const qsizetype apply = source.indexOf("void Engine::applyEngineTrafficProxy()");
    const qsizetype effective = source.indexOf("login_proxy::applyEffectiveProxy(", apply);
    const qsizetype probes = source.indexOf("updateDirectProbes();", apply);
    const qsizetype requests = source.indexOf("session_traffic::applyProxy(", apply);
    QVERIFY(apply >= 0 && apply < effective && effective < probes && probes < requests);
    // At the start as well: the objects are created after the saved proxy was read.
    const qsizetype created = source.indexOf("keepAliveManager_ = new ");
    const qsizetype atStart = source.indexOf("updateDirectProbes();", created);
    QVERIFY(source.indexOf("packetSizeController_ = new ") < created && created < atStart && atStart < source.indexOf("\n}\n", created));
    const qsizetype update = source.indexOf("void Engine::updateDirectProbes()");
    QVERIFY(update >= 0 && source.indexOf("isAnyProxySelected(), requestProxySettings().isProxyEnabled()", update) > update);
}

void TestSessionTraffic::testLocationPingsStopWithAProxy()
{
    QSettings().remove("sessionTrafficTest");
    FakeStateController controller;
    FakeNetwork network;
    LocationPings pings(&controller, &network);
    QSignalSpy changed(&pings, &PingManager::pingInfoChanged);
    bool isAllowed = true;
    pings.setIcmpAllowed([&]() { return isAllowed; });
    QVector<PingIpInfo> ips;
    for (int i = 1; i <= 25; ++i) {  // imported profiles' servers: ICMP only
        ips << PingIpInfo{QString("192.0.2.%1").arg(i), QString(), "config", "config", wsnet::PingType::kIcmp};
    }
    ips << PingIpInfo{"198.51.100.1", "location.example", "city", "nick", wsnet::PingType::kHttp};
    pings.updateIps(ips);
    QCOMPARE(pings.sent.size(), 26);

    // A proxy: what was under way ends without a result, whether it was sent already or fails because it was not.
    isAllowed = false;
    pings.cancelIcmpPings();
    const auto old = std::exchange(pings.sent, {});
    for (int i = 0; i < old.size(); ++i) {
        old[i].answer(old[i].type == wsnet::PingType::kHttp || i % 2 == 0, 10 + i);
    }
    QTRY_COMPARE(changed.count(), 1);  // the request over HTTP, which is no direct ping
    QCOMPARE(changed.at(0).at(0).toString(), QString("198.51.100.1"));
    QTest::qWait(2300);  // two rounds of the timer
    QCOMPARE(pings.sent.size(), 0);
    QCOMPARE(changed.count(), 1);
    QCOMPARE(pings.getPing("192.0.2.1").toInt(), PingTime::NO_PING_INFO);

    // Without one again: all are measured anew, and only these answers count.
    isAllowed = true;
    QTRY_COMPARE_WITH_TIMEOUT(pings.sent.size(), 25, 3000);
    for (const auto &sent : old) {
        sent.answer(true, 999);
    }
    for (const auto &sent : std::as_const(pings.sent)) {
        QCOMPARE(sent.type, wsnet::PingType::kIcmp);
        sent.answer(true, 42);
    }
    QTRY_COMPARE(changed.count(), 26);
    QCOMPARE(pings.getPing("192.0.2.1").toInt(), 42);
    QCOMPARE(pings.getPing("192.0.2.25").toInt(), 42);
    pings.clearIps();
    QSettings().remove("sessionTrafficTest");
}

void TestSessionTraffic::testPacketSizeDetection()
{
    // One lookup, then pings of the address, smaller and smaller, until one is answered.
    PacketSizes p;
    p.detectAppropriatePacketSize("windscribe.example");
    QTRY_COMPARE(p.lookups.load(), 1);
    p.answerLookup({"192.0.2.7", "192.0.2.8"});
    for (int i = 1; i <= 3; ++i) {
        QTRY_COMPARE(p.pings.load(), i);
        QCOMPARE(p.lastMtu.load(), 1480 - 10 * i);
        p.answerPing(i == 3);
    }
    QTRY_COMPARE(p.found.load(), 1);
    QCOMPARE(p.size.load(), 1450);
    QCOMPARE(p.lookups.load(), 1);
    QCOMPARE(p.name, QString("checkip.windscribe.example"));
    QCOMPARE(p.target, QString("192.0.2.7"));
    QCOMPARE(p.failed.load(), 0);

    // An address is not looked up; none of the sizes gets through.
    p.detectAppropriatePacketSize("192.0.2.9");
    for (int i = 4; i <= 21; ++i) {
        QTRY_COMPARE(p.pings.load(), i);
        p.answerPing(false);
    }
    QTRY_COMPARE(p.failed.load(), 1);
    QCOMPARE(p.lastMtu.load(), 1300);
    QCOMPARE(p.lookups.load(), 1);
    // A name without an address: nothing is pinged.
    p.detectAppropriatePacketSize("windscribe.example");
    QTRY_COMPARE(p.lookups.load(), 2);
    p.answerLookup({});
    QTRY_COMPARE(p.failed.load(), 2);
    QCOMPARE(p.pings.load(), 21);
}

void TestSessionTraffic::testPacketSizeDetectionStopsWithAProxy_data()
{
    QTest::addColumn<bool>("isInLookup");
    QTest::newRow("during the lookup") << true;
    QTest::newRow("during a ping") << false;
}

void TestSessionTraffic::testPacketSizeDetectionStopsWithAProxy()
{
    QFETCH(bool, isInLookup);
    PacketSizes p;
    p.detectAppropriatePacketSize("windscribe.example");
    QTRY_COMPARE(p.lookups.load(), 1);
    if (!isInLookup) {
        p.answerLookup({"192.0.2.7"});
        QTRY_COMPARE(p.pings.load(), 1);
        p.answerPing(false);
        QTRY_COMPARE(p.pings.load(), 2);  // held
    }
    p.setDetectionAllowed(false);
    // At once: reported, and the ping under way ended.
    QCOMPARE(p.failed.load(), 1);
    QCOMPARE(p.stoppedPings.load(), isInLookup ? 0 : 1);
    {
        std::lock_guard<std::mutex> l(p.m);
        QVERIFY(!p.lookup);  // the lookup was told to stop, not only its answer dropped
    }
    const int pings = p.pings;
    // Whatever is answered now is late.
    p.answerLookup({"192.0.2.7"});
    p.answerPing(true);
    p.settle();
    QTest::qWait(100);
    QCOMPARE(p.pings.load(), pings);
    QCOMPARE(p.lookups.load(), 1);
    QCOMPARE(p.size.load(), 0);
    QCOMPARE(p.found.load(), 0);
    QCOMPARE(p.failed.load(), 1);
    // Another one is refused.
    p.detectAppropriatePacketSize("windscribe.example");
    p.settle();
    QCOMPARE(p.failed.load(), 2);
    QCOMPARE(p.lookups.load(), 1);
    // Without a proxy it works again.
    {
        std::lock_guard<std::mutex> l(p.m);
        p.hasAnswer = false;
    }
    p.setDetectionAllowed(true);
    p.detectAppropriatePacketSize("windscribe.example");
    QTRY_COMPARE(p.lookups.load(), 2);
    p.answerLookup({"192.0.2.7"});
    QTRY_COMPARE(p.pings.load(), pings + 1);
    p.answerPing(true);
    QTRY_COMPARE(p.found.load(), 1);
    QCOMPARE(p.size.load(), 1470);
}

void TestSessionTraffic::testPacketSizeDetectionStoppedBeforeItStarts()
{
    // Asked for while its thread is busy: stopping it before its turn comes is not undone when that comes (before, the start
    // forgot the stop).
    PacketSizes p;
    QSemaphore busy, go;
    QMetaObject::invokeMethod(&p, [&]() {
        busy.release();
        go.acquire();
    }, Qt::QueuedConnection);
    busy.acquire();
    p.detectAppropriatePacketSize("windscribe.example");
    p.earlyStop();
    QCOMPARE(p.failed.load(), 1);
    // And one asked for afterwards is not taken for it.
    p.detectAppropriatePacketSize("192.0.2.9");
    go.release();
    QTRY_COMPARE(p.pings.load(), 1);
    QCOMPARE(p.target, QString("192.0.2.9"));
    QCOMPARE(p.lookups.load(), 0);
    // Asked for once more while that one's ping is held: the ping is ended, and only the new one reports.
    p.detectAppropriatePacketSize("192.0.2.10");
    QCOMPARE(p.stoppedPings.load(), 1);
    QTRY_COMPARE(p.pings.load(), 2);
    QCOMPARE(p.target, QString("192.0.2.10"));
    p.answerPing(true);
    QTRY_COMPARE(p.found.load(), 1);
    QCOMPARE(p.failed.load(), 1);
}

void TestSessionTraffic::testPacketSizePingProcess()
{
#ifdef Q_OS_WIN
    // Windows' ping.exe, to this computer.
    QVERIFY(NetworkUtils_win::MtuPing("127.0.0.1", 1300).waitForAnswer());
    // One that is stopped from another thread has ended at once (these fifty would take 49 s).
    NetworkUtils_win::MtuPing stopped("127.0.0.1 -n 50", 1300);
    QElapsedTimer timer;
    timer.start();
    std::thread other([&stopped]() { stopped.stop(); });
    stopped.waitForAnswer();
    other.join();
    QVERIFY(timer.elapsed() < 3000);
#else
    QSKIP("Windows only");
#endif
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
