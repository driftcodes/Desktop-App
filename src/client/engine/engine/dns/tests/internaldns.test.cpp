#include "internaldns.test.h"

#include <QTcpServer>
#include <QTcpSocket>
#include <QtTest>
#include <atomic>
#include <memory>

#include <wsnet/WSNet.h>

#include "engine/dns/internaldns.h"
#include "engine/connectstatecontroller/iconnectstatecontroller.h"
#include "engine/firewall/firewallexceptions.h"
#include "engine/locationsmodel/customconfiglocationsmodel.h"
#include "engine/locationsmodel/tests/customconfigfixtures.h"

namespace {

types::EngineSettings engineSettings(DNS_POLICY_TYPE policy, const QString &url = QString(), const QString &ip = QString())
{
    types::EngineSettings settings;
    settings.setDnsPolicy(policy);
    settings.setCustomEncryptedDns(url, ip);
    return settings;
}

// A Custom DNS service of the test on this computer: counts who connects and hangs up. What it would answer
// is the business of tools/wsnet-serverapi-tests; here it is about which one is asked.
class Service
{
public:
    explicit Service(const char *name) : name_(name)
    {
        QObject::connect(&server_, &QTcpServer::newConnection, &server_, [this] {
            while (QTcpSocket *socket = server_.nextPendingConnection()) {
                ++connections;
                socket->abort();
                socket->deleteLater();
            }
        });
        server_.listen(QHostAddress::LocalHost);
    }
    bool isListening() const { return server_.isListening(); }
    types::EngineSettings settings() const
    {
        return engineSettings(DNS_TYPE_CUSTOM_ENCRYPTED, QString("https://%1.example.test:%2/dns-query").arg(name_).arg(server_.serverPort()), "127.0.0.1");
    }
    int connections = 0;

private:
    const QString name_;
    QTcpServer server_;
};

// One request of the app through the real wsnet. Its server's name has to be looked up first.
struct Request
{
    Request()
    {
        const auto http = wsnet::WSNet::instance()->httpNetworkManager();
        const auto result = state;
        handle = http->executeRequest(http->createGetRequest("https://api.example.test/", 5000), 0,
                                      [result](std::uint64_t, std::uint32_t, std::shared_ptr<wsnet::WSNetRequestError> error, const std::string &) {
                                          result->isDnsError = error->isDnsError();
                                          ++result->completions;
                                      });
    }
    struct State
    {
        std::atomic<int> completions{0};
        std::atomic<bool> isDnsError{false};
    };
    const std::shared_ptr<State> state = std::make_shared<State>();
    std::shared_ptr<wsnet::WSNetCancelableCallback> handle;
};

class DisconnectedState : public IConnectStateController
{
public:
    DisconnectedState() : IConnectStateController(nullptr) {}
    CONNECT_STATE currentState() override { return CONNECT_STATE_DISCONNECTED; }
    CONNECT_STATE prevState() override { return CONNECT_STATE_DISCONNECTED; }
    DISCONNECT_REASON disconnectReason() override { return DISCONNECTED_ITSELF; }
    ConnectError connectionError() override { return ConnectError::kNoError; }
    const LocationID &locationId() override { return id_; }

private:
    LocationID id_;
};

class OfflineNetwork : public INetworkDetectionManager
{
public:
    OfflineNetwork() : INetworkDetectionManager(nullptr) {}
    void getCurrentNetworkInterface(types::NetworkInterface &, bool) override {}
    bool isOnline() override { return false; }
};

wsnet::WSNetDnsResolver &resolver() { return *wsnet::WSNet::instance()->dnsResolver(); }

} // namespace

void TestInternalDns::initTestCase()
{
    QVERIFY(wsnet::WSNet::initialize("windows", "test", "1.0.0", "", "", "3", false, "en", "", [](const std::string &) {}, false, ""));
}

void TestInternalDns::cleanupTestCase()
{
    DnsServersConfiguration::instance().setDisconnectedState();
    DnsServersConfiguration::instance().setDnsServersPolicy(DNS_TYPE_CLOUDFLARE);
    wsnet::WSNet::cleanup();
}

void TestInternalDns::testChangedInAnyState()
{
    // As wsnet's resolver: the server that a lookup asks now.
    struct Resolver
    {
        std::string url;
        std::vector<std::string> ips, servers;
        void setEncryptedServer(const std::string &u, const std::vector<std::string> &i) { url = u; ips = i; }
        void setDnsServersInTunnel(const std::vector<std::string> &, const std::string &, const std::string &, std::uint32_t, const std::string &) { QFAIL("not without a proxied session"); }
        void setDnsServers(const std::vector<std::string> &s) { servers = s; }
        QString asked() const
        {
            if (!url.empty()) {
                return QString::fromStdString(url) + (ips.empty() ? QString(" -") : " " + QString::fromStdString(ips[0]));
            }
            return servers.empty() ? QString("system") : QString::fromStdString(servers[0]);
        }
    };
    struct Setting { DNS_POLICY_TYPE policy; QString url, ip, asked, firewall; };
    const QString urlA = "https://a.example.com/dns-query", urlB = "https://b.example.com/dns-query";
    const QList<Setting> settings{
        {DNS_TYPE_CLOUDFLARE, "", "", "1.1.1.1", "1.1.1.1"},
        {DNS_TYPE_GOOGLE, "", "", "8.8.8.8", "8.8.8.8"},
        {DNS_TYPE_OS_DEFAULT, "", "", "system", ""},
        {DNS_TYPE_CLOUDFLARE_ENCRYPTED, "", "", "https://cloudflare-dns.com/dns-query 1.1.1.1", "1.1.1.1"},
        {DNS_TYPE_GOOGLE_ENCRYPTED, "", "", "https://dns.google/dns-query 8.8.8.8", "8.8.8.8"},
        {DNS_TYPE_CUSTOM_ENCRYPTED, urlA, "203.0.113.53", urlA + " 203.0.113.53", "203.0.113.53"},
        {DNS_TYPE_CUSTOM_ENCRYPTED, urlB, "203.0.113.53", urlB + " 203.0.113.53", "203.0.113.53"},  // only the URL differs
        {DNS_TYPE_CUSTOM_ENCRYPTED, urlB, "203.0.113.54", urlB + " 203.0.113.54", "203.0.113.54"},  // only the address
        {DNS_TYPE_CUSTOM_ENCRYPTED, urlB, "", "https://unset.invalid/ -", ""},                      // a field deleted
    };
    auto &configuration = DnsServersConfiguration::instance();
    // From every setting to every other, not connected and while connected (with a manual disconnect, and a
    // reconnect, after it).
    for (const Setting &before : settings) {
        for (const Setting &after : settings) {
            for (const bool isConnected : {false, true}) {
                const QString what = before.asked + " -> " + after.asked + (isConnected ? ", connected" : "");
                Resolver resolver;
                FirewallExceptions exceptions;
                const auto opened = [&exceptions] { return exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(false, true); };
                configuration.setDisconnectedState();
                internal_dns::store(engineSettings(before.policy, before.url, before.ip), configuration, exceptions);
                configuration.applyTo(resolver);
                QCOMPARE(resolver.asked(), before.asked);
                if (isConnected) {
                    configuration.setConnectedState(QStringList{"10.255.255.2"});
                    configuration.applyTo(resolver);
                }
                const QString askedBefore = resolver.asked();
                QCOMPARE(askedBefore, isConnected ? QString("system") : before.asked);

                QStringList steps;
                internal_dns::change(engineSettings(after.policy, after.url, after.ip), configuration, exceptions, resolver,
                                     [&] {
                                         // the rules for the next start of Windows
                                         steps << "boot";
                                         QVERIFY2(after.firewall.isEmpty() || opened().contains(after.firewall), qPrintable(what));
                                         QCOMPARE(resolver.asked(), askedBefore);
                                     },
                                     [&] {
                                         // no lookup goes to the new server before the firewall lets it
                                         steps << "firewall";
                                         QVERIFY2(after.firewall.isEmpty() || opened().contains(after.firewall), qPrintable(what));
                                         QCOMPARE(resolver.asked(), askedBefore);
                                     });
                QCOMPARE(steps, (QStringList{"boot", "firewall"}));
                // (with OS Default the computer's own servers are opened, which can be the previous ones)
                if (before.firewall != after.firewall && !before.firewall.isEmpty() && after.policy != DNS_TYPE_OS_DEFAULT) {
                    QVERIFY2(!opened().contains(before.firewall), qPrintable(what));
                }
                if (isConnected) {
                    QCOMPARE(resolver.asked(), QString("system"));  // the tunnel's DNS, untouched
                    for (int i = 0; i < 2; ++i) {
                        configuration.setDisconnectedState();
                        configuration.applyTo(resolver);
                        QVERIFY2(resolver.asked() == after.asked, qPrintable(what + ": " + resolver.asked()));
                        configuration.setConnectedState(QStringList{"10.255.255.2"});
                        configuration.applyTo(resolver);
                    }
                    configuration.setDisconnectedState();
                    configuration.applyTo(resolver);
                }
                QCOMPARE(resolver.asked(), after.asked);
            }
        }
    }
    configuration.setDnsServersPolicy(DNS_TYPE_CLOUDFLARE);
}

void TestInternalDns::testServerAskedAfterReconnect_data()
{
    QTest::addColumn<bool>("isConnected");
    QTest::newRow("changed while not connected") << false;
    QTest::newRow("changed while connected") << true;
}

// The server that is really asked, not the stored setting.
void TestInternalDns::testServerAskedAfterReconnect()
{
    QFETCH(bool, isConnected);
    auto &configuration = DnsServersConfiguration::instance();
    FirewallExceptions exceptions;
    Service first("a"), second("b");
    QVERIFY(first.isListening() && second.isListening());

    configuration.setDisconnectedState();
    internal_dns::store(first.settings(), configuration, exceptions);
    configuration.applyTo(resolver());
    {
        Request request;
        QTRY_COMPARE(request.state->completions.load(), 1);
        QVERIFY(request.state->isDnsError);  // it hung up; and nobody else was asked
    }
    QVERIFY(first.connections > 0);
    QCOMPARE(second.connections, 0);

    if (isConnected) {
        configuration.setConnectedState(QStringList{"127.0.0.9"});
        configuration.applyTo(resolver());
    }
    internal_dns::change(second.settings(), configuration, exceptions, resolver(), [] {}, [] {});
    if (isConnected) {
        configuration.setDisconnectedState();
        configuration.applyTo(resolver());
    }
    const int before = first.connections;
    Request request;
    QTRY_COMPARE(request.state->completions.load(), 1);
    QVERIFY(second.connections > 0);
    QCOMPARE(first.connections, before);
}

void TestInternalDns::testIncompleteCustomServer()
{
    auto &configuration = DnsServersConfiguration::instance();
    FirewallExceptions exceptions;
    Service service("a");
    configuration.setDisconnectedState();
    const types::EngineSettings complete = service.settings();
    const types::EngineSettings noUrl = engineSettings(DNS_TYPE_CUSTOM_ENCRYPTED, "", complete.customEncryptedDnsIp());
    const types::EngineSettings noIp = engineSettings(DNS_TYPE_CUSTOM_ENCRYPTED, complete.customEncryptedDnsUrl(), "");
    for (const types::EngineSettings &incomplete : {engineSettings(DNS_TYPE_CUSTOM_ENCRYPTED), noUrl, noIp}) {
        internal_dns::change(incomplete, configuration, exceptions, resolver(), [] {}, [] {});
        const int before = service.connections;
        Request request;
        QTRY_COMPARE_WITH_TIMEOUT(request.state->completions.load(), 1, 2000);
        QVERIFY(request.state->isDnsError);
        QVERIFY(resolver().isEncryptedServerFailing());
        QCOMPARE(service.connections, before);
        // completed in the same session
        internal_dns::change(complete, configuration, exceptions, resolver(), [] {}, [] {});
        QVERIFY(!resolver().isEncryptedServerFailing());
        Request again;
        QTRY_COMPARE(again.state->completions.load(), 1);
        QVERIFY(service.connections > before);
        QCOMPARE(request.state->completions.load(), 1);
    }
}

// The list of imported profiles looks their servers' names up (for the ping times and the firewall's exceptions).
void TestInternalDns::testNamesOfImportedProfilesAreAskedAgain()
{
    auto &configuration = DnsServersConfiguration::instance();
    FirewallExceptions exceptions;
    Service first("a"), second("b"), third("c");
    configuration.setDisconnectedState();
    internal_dns::change(first.settings(), configuration, exceptions, resolver(), [] {}, [] {});

    DisconnectedState state;
    OfflineNetwork network;
    locationsmodel::CustomConfigLocationsModel model(nullptr, &state, &network);
    const auto config = customconfig_fixtures::loadOvpnConfig("dev tun\nauth-user-pass\nremote vpn.example.test 443 tcp\n");
    QVERIFY(config);
    model.setCustomConfigs({config});
    QTRY_VERIFY(first.connections > 0);
    QTRY_VERIFY(resolver().isEncryptedServerFailing());

    internal_dns::change(second.settings(), configuration, exceptions, resolver(), [] {}, [] {});
    model.onDnsSettingChanged();
    QTRY_VERIFY(second.connections > 0);

    // Not with a proxy, where nothing is looked up directly.
    model.setDirectProbesAllowed(false);
    internal_dns::change(third.settings(), configuration, exceptions, resolver(), [] {}, [] {});
    model.onDnsSettingChanged();
    QTest::qWait(300);
    QCOMPARE(third.connections, 0);
}

QTEST_MAIN(TestInternalDns)
