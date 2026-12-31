#include "firewallpolicy.test.h"

#include <QtTest>
#include <stdexcept>

#include "engine/firewall/firewallcontroller.h"
#include "engine/firewall/firewallexceptions.h"
#include "engine/firewall/firewallpolicy.h"
#include "engine/ping/pingpolicy.h"
#include "engine/requestproxysettings.h"
#include "types/alwaysonconfirmation.h"
#include "types/proxysettings.h"
#include "utils/hardcodedsettings.h"
#include "../../../../../helper/common/dns_filter_ownership.h"
#include "../../../../../helper/common/protection_report.h"
#include "../../../../../windscribe-cli/clidisconnectgate.h"
#include "types/firewallrequest.h"
#include "types/firewallsettings.h"

namespace {

// Records what the engine asks of the firewall.
class FakeFirewallController : public FirewallController
{
public:
    explicit FakeFirewallController(bool isOn) : FirewallController(nullptr), isOn_(isOn) {}

    void firewallOn(const QString &connectingIp, const QSet<QString> &ips, bool allowLan, bool isCustom, bool isVpnConnected,
                    const QSet<QString> &windscribeOnlyIps) override
    {
        FirewallController::firewallOn(connectingIp, ips, allowLan, isCustom, isVpnConnected, windscribeOnlyIps);
        isOn_ = true;
        isComplete_ = !failApply && failNextApplies <= 0;
        if (failNextApplies > 0) {
            --failNextApplies;
        }
        if (isComplete_) {
            // As the real controllers do: only a request applied successfully is committed.
            commitFirewallOn(connectingIp, ips, allowLan, isCustom, isVpnConnected, windscribeOnlyIps);
        }
        ++onCalls;
        lastConnectingIp = connectingIp;
        lastIps = ips;
        lastWindscribeOnlyIps = windscribeOnlyIps;
        lastIsVpnConnected = isVpnConnected;
    }
    void firewallOff() override
    {
        FirewallController::firewallOff();
        isOn_ = false;
        isComplete_ = true;
        ++offCalls;
    }
    bool firewallActualState() override
    {
        if (failNextStateQueries > 0) {
            --failNextStateQueries;
            return false;
        }
        return !failStateQuery && isOn_;
    }
    bool isFirewallComplete() const override { return isComplete_; }
    const ScopedEndpoints &scopedEndpoints() const { return latestScopedEndpoints_; }

    bool failApply = false;       // the helper reports the firewall incomplete (e.g. no DNS baseline)
    int failNextApplies = 0;      // only the next ones
    int failNextStateQueries = 0; // only the next state queries fail
    bool failStateQuery = false;  // the helper's state query fails (reads as off)
    bool isComplete_ = true;
    void setVpnInterface_posix(const QString &) override {}
    void setFirewallOnBoot(bool, const QSet<QString> &, bool) override {}

    int onCalls = 0;
    int offCalls = 0;
    QString lastConnectingIp;
    QSet<QString> lastIps;
    QSet<QString> lastWindscribeOnlyIps;
    bool lastIsVpnConnected = true;

private:
    bool isOn_;
};

FirewallExceptions makeExceptions(bool withProxy)
{
    FirewallExceptions exceptions;
    exceptions.setDnsPolicy(DNS_TYPE_CLOUDFLARE);
    exceptions.setHostIPs(QSet<QString>{"104.20.0.1"});
    exceptions.setLocationsPingIps(QStringList{"185.1.1.1"});
    exceptions.setCustomConfigPingIps(QStringList{"5.6.7.8"});
    if (withProxy) {
        exceptions.setProxyIP(types::ProxySettings(PROXY_OPTION_HTTP, "127.0.0.1", 2080, "", ""));
    }
    return exceptions;
}

} // namespace

void TestFirewallPolicy::testNotConnectedExceptionsUnderProxy()
{
    const FirewallExceptions exceptions = makeExceptions(true);
    QVERIFY(exceptions.isProxySet());
    const QSet<QString> ips = exceptions.getIPAddressesForNotConnectedState(false, false);

    QVERIFY(ips.contains("127.0.0.1"));
    // macOS and Linux: DNS stays as it was.
    for (const QString &dns : HardcodedSettings::instance().cloudflareDns()) {
        QVERIFY(ips.contains(dns));
    }
    // No direct permits for the API hosts or ping targets while the tunnel is down.
    QVERIFY(!ips.contains("104.20.0.1"));
    QVERIFY(!ips.contains("185.1.1.1"));
    QVERIFY(!ips.contains("5.6.7.8"));

    // Always On+ keeps its own (connected-state) list.
    QCOMPARE(exceptions.getIPAddressesForNotConnectedState(true, false), exceptions.getIPAddressesForFirewallForConnectedState(false));
    QVERIFY(exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(false, false).isEmpty());

    // Windows: nothing the app does through a proxy asks the App Internal DNS servers; they are not opened,
    // not even for Windscribe's programs, nor are ControlD's (testCtrldBootstrapOnlyDuringItsAttempts).
    const QSet<QString> scoped = exceptions.getIPAddressesForNotConnectedState(false, true);
    const QSet<QString> windscribeOnly = exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(false, true);
    QVERIFY(scoped.contains("127.0.0.1"));
    for (const QString &dns : HardcodedSettings::instance().cloudflareDns()) {
        QVERIFY(!scoped.contains(dns));
        QVERIFY(!windscribeOnly.contains(dns));
    }
    for (const QString &controld : HardcodedSettings::instance().controldDns()) {
        QVERIFY(!scoped.contains(controld));
        QVERIFY(!ips.contains(controld));
    }
    QVERIFY(windscribeOnly.isEmpty());
    // Always On+ scopes nothing (its list has no DNS servers at all).
    QVERIFY(exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(true, true).isEmpty());
}

void TestFirewallPolicy::testNotConnectedExceptionsWithoutProxy()
{
    const FirewallExceptions exceptions = makeExceptions(false);
    QVERIFY(!exceptions.isProxySet());
    // macOS and Linux cannot limit a permit to programs: upstream's list, nothing scoped.
    QCOMPARE(exceptions.getIPAddressesForNotConnectedState(false, false), exceptions.getIPAddressesForFirewall());
    QVERIFY(exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(false, false).isEmpty());
    QVERIFY(exceptions.getIPAddressesForFirewall().contains("104.20.0.1"));

    // Windows, build #38 on a fresh installation: Always On let every program reach 1.1.1.1:443 with the
    // real address. Every address of the full list is now for Windscribe's programs only, except loopback.
    const QSet<QString> everyProgram = exceptions.getIPAddressesForNotConnectedState(false, true);
    const QSet<QString> windscribeOnly = exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(false, true);
    QCOMPARE(everyProgram, QSet<QString>{"127.0.0.1"});
    QVERIFY(!windscribeOnly.contains("127.0.0.1"));
    // Nothing Windscribe itself needs is lost. An imported profile's server is only ever pinged, and with the
    // firewall on it is not (ping_policy), so it has no permit at all.
    const QSet<QString> imported{"5.6.7.8"};
    QVERIFY(!everyProgram.contains("5.6.7.8") && !windscribeOnly.contains("5.6.7.8"));
    QVERIFY(windscribeOnly.contains("185.1.1.1"));
    QCOMPARE(everyProgram + windscribeOnly + imported, exceptions.getIPAddressesForFirewall());
    for (const DNS_POLICY_TYPE policy : {DNS_TYPE_OPEN_DNS, DNS_TYPE_CLOUDFLARE, DNS_TYPE_GOOGLE, DNS_TYPE_CONTROLD}) {
        FirewallExceptions other = makeExceptions(false);
        other.setDnsPolicy(policy);
        QCOMPARE(other.getIPAddressesForNotConnectedState(false, true), QSet<QString>{"127.0.0.1"});
        QCOMPARE(other.getWindscribeOnlyIPAddressesForNotConnectedState(false, true) + QSet<QString>{"127.0.0.1"} + imported,
                 other.getIPAddressesForFirewall());
    }
    // Always On+ stays as narrow as before.
    QCOMPARE(exceptions.getIPAddressesForNotConnectedState(true, true), exceptions.getIPAddressesForFirewallForConnectedState(true));
    QVERIFY(exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(true, true).isEmpty());
}

void TestFirewallPolicy::testEncryptedDnsExceptions()
{
    const QStringList dohIps{"203.0.113.53", "203.0.113.54"};
    for (const bool withProxy : {false, true}) {
        FirewallExceptions exceptions = makeExceptions(withProxy);
        exceptions.setDnsPolicy(DNS_TYPE_CUSTOM_ENCRYPTED, dohIps);
        // Windows: never for every program, for Windscribe's only without a proxy.
        const QSet<QString> everyProgram = exceptions.getIPAddressesForNotConnectedState(false, true);
        const QSet<QString> windscribeOnly = exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(false, true);
        QCOMPARE(everyProgram, QSet<QString>{"127.0.0.1"});
        for (const QString &ip : dohIps) {
            QCOMPARE(windscribeOnly.contains(ip), !withProxy);
        }
        // The plain servers are not opened, whatever was chosen before, nor ControlD's.
        for (const QString &dns : HardcodedSettings::instance().cloudflareDns() + HardcodedSettings::instance().googleDns()) {
            QVERIFY(!windscribeOnly.contains(dns));
        }
        for (const QString &dns : HardcodedSettings::instance().controldDns()) {
            QVERIFY(!windscribeOnly.contains(dns));
        }
        // Always On+ and the connected state open nothing for it.
        for (const QString &ip : dohIps) {
            QVERIFY(!exceptions.getIPAddressesForNotConnectedState(true, true).contains(ip));
            QVERIFY(!exceptions.getIPAddressesForFirewallForConnectedState(true).contains(ip));
        }
    }
    // An encrypted server in the local network is not opened for plain DNS during a lookup.
    {
        FirewallExceptions exceptions = makeExceptions(false);
        bool isChanged = false;
        exceptions.setHostnameLookup(true, isChanged);
        exceptions.setDnsPolicy(DNS_TYPE_CUSTOM_ENCRYPTED, {"192.168.1.53"});
        QVERIFY(exceptions.getScopedEndpoints(false, false).dnsServers.isEmpty());
    }
    // Back to a plain one: that one's servers, not the encrypted one's.
    FirewallExceptions exceptions = makeExceptions(false);
    exceptions.setDnsPolicy(DNS_TYPE_CUSTOM_ENCRYPTED, dohIps);
    exceptions.setDnsPolicy(DNS_TYPE_CLOUDFLARE);
    const QSet<QString> ips = exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(false, true);
    QVERIFY(ips.contains("1.1.1.1") && !ips.contains(dohIps[0]));
}

void TestFirewallPolicy::testNoIcmpPingUnderTheFirewall()
{
    using namespace ping_policy;
    // Windows cannot permit a ping to one program: with the firewall on none is sent, and none is permitted.
    // Windscribe's own locations are measured over HTTP by themselves, and also when the advanced parameters
    // ask for pings.
    QVERIFY(method(false, true, false) == Method::kHttp);
    QVERIFY(method(true, true, false) == Method::kHttp);
    // An imported profile's server has nothing to answer HTTP with: not measured, not counted as failed.
    QVERIFY(method(true, false, false) == Method::kNone);
    // Firewall off (and macOS, Linux): as before.
    QVERIFY(method(false, true, true) == Method::kHttp);
    QVERIFY(method(true, true, true) == Method::kIcmp);
    QVERIFY(method(true, false, true) == Method::kIcmp);
    for (const bool isWanted : {false, true}) {
        for (const bool hasHost : {false, true}) {
            QVERIFY(method(isWanted, hasHost, false) != Method::kIcmp);
        }
    }
}

void TestFirewallPolicy::testCustomRemoteOnlyForOpenVpnDuringASession()
{
    const QString remote = QStringLiteral("198.51.100.4");
    FirewallExceptions exceptions = makeExceptions(false);
    bool isChanged = false;
    exceptions.setCustomRemoteIp(remote, isChanged);
    const auto isForEveryProgram = [&](bool isScoped) {
        return exceptions.getIPAddressesForNotConnectedState(false, isScoped).contains(remote) ||
               exceptions.getIPAddressesForNotConnectedState(true, isScoped).contains(remote) ||
               exceptions.getIPAddressesForFirewallForConnectedState(isScoped).contains(remote);
    };
    // macOS and Linux cannot limit it to a program: as upstream. Windows: configured, but no session, so no
    // permit for anyone (not Windscribe's other programs either).
    QVERIFY(isForEveryProgram(false));
    QVERIFY(!isForEveryProgram(true));
    QVERIFY(!exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(false, true).contains(remote));
    QVERIFY(exceptions.getScopedEndpoints(false, false).customRemoteIp.isEmpty());

    // A session that uses it: connecting, connected and in Always On+, with what it is reached with.
    exceptions.setCustomRemoteTransport(true, 443, 6, isChanged);
    QVERIFY(isChanged);
    exceptions.setCustomRemoteTransport(true, 443, 6, isChanged);
    QVERIFY(!isChanged);
    FakeFirewallController controller(true);
    firewall_policy::applyConnectedState(controller, exceptions, "203.0.113.7", false, false, true);
    QVERIFY(!controller.lastIps.contains(remote));
    for (const ScopedEndpoints &endpoints : {controller.scopedEndpoints(), exceptions.getScopedEndpoints(false, false),
                                             exceptions.getScopedEndpoints(false, true)}) {
        QCOMPARE(endpoints.customRemoteIp, remote);
        QCOMPARE(endpoints.customRemotePort, 443u);
        QCOMPARE(endpoints.customRemoteProtocol, 6u);
    }
    QVERIFY(!isForEveryProgram(true));

    // Another port or protocol alone is a change the helper must hear about.
    ScopedEndpoints other = exceptions.getScopedEndpoints(false, false);
    other.customRemotePort = 1194;
    QVERIFY(other != exceptions.getScopedEndpoints(false, false));
    other = exceptions.getScopedEndpoints(false, false);
    other.customRemoteProtocol = 17;
    QVERIFY(other != exceptions.getScopedEndpoints(false, false));

    // A proxy, an unusable one too: only the proxy reaches the server.
    exceptions.setProxyIP(types::ProxySettings(PROXY_OPTION_SOCKS, "not-an-ip", 1080, "", ""));
    QVERIFY(exceptions.getScopedEndpoints(false, false).customRemoteIp.isEmpty());
    exceptions.setProxyIP(types::ProxySettings());

    // The session ends, and its permit with it.
    firewall_policy::leaveConnection(controller, exceptions,
                                     [&]() { return exceptions.getIPAddressesForNotConnectedState(false, true); },
                                     [&]() { return exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(false, true); },
                                     false, false);
    QVERIFY(controller.scopedEndpoints().customRemoteIp.isEmpty());
    QCOMPARE(controller.lastIps, QSet<QString>{"127.0.0.1"});
}

void TestFirewallPolicy::testCtrldRunsOnlyConfinedInProxiedSession()
{
    // Review of the corrections, 1. An answer that did not come (a helper that is gone, or too old to know the question)
    // is no confirmation; without a proxy nobody is asked.
    int asked = 0;
    const auto answer = [&asked](DnsProxyRestriction r) { return [&asked, r]() { ++asked; return r; }; };
    QVERIFY(firewall_policy::mayStartDnsProxy(true, answer(DnsProxyRestriction::kConfirmed)));
    QVERIFY(!firewall_policy::mayStartDnsProxy(true, answer(DnsProxyRestriction::kNotConfirmed)));
    QVERIFY(!firewall_policy::mayStartDnsProxy(true, answer(DnsProxyRestriction::kNoAnswer)));
    QCOMPARE(asked, 3);
    QVERIFY(firewall_policy::mayStartDnsProxy(false, answer(DnsProxyRestriction::kNotConfirmed)));
    QCOMPARE(asked, 3);
    // While it runs: the rules of a helper that is restarting stay in Windows until they are restored; without a restore
    // that is confirmed ctrld does not go on.
    QVERIFY(!firewall_policy::mustStopDnsProxy(DnsProxyRestriction::kConfirmed, false) && !firewall_policy::mustStopDnsProxy(DnsProxyRestriction::kConfirmed, true));
    QVERIFY(firewall_policy::mustStopDnsProxy(DnsProxyRestriction::kNotConfirmed, false) && firewall_policy::mustStopDnsProxy(DnsProxyRestriction::kNotConfirmed, true));
    QVERIFY(!firewall_policy::mustStopDnsProxy(DnsProxyRestriction::kNoAnswer, false));
    QVERIFY(firewall_policy::mustStopDnsProxy(DnsProxyRestriction::kNoAnswer, true));
}

void TestFirewallPolicy::testCtrldBootstrapOnlyDuringItsAttempts()
{
    const QString server = HardcodedSettings::instance().ctrldBootstrapDns();
    const QSet<QString> controlD{server, "76.76.10.0"};
    const auto opened = [&](const FirewallExceptions &e) {  // to more than ctrld
        QSet<QString> ips;
        for (const bool isPlus : {false, true}) {
            ips += e.getIPAddressesForNotConnectedState(isPlus, true) + e.getWindscribeOnlyIPAddressesForNotConnectedState(isPlus, true);
        }
        return ips & controlD;
    };
    for (const DNS_POLICY_TYPE policy : {DNS_TYPE_OS_DEFAULT, DNS_TYPE_CLOUDFLARE, DNS_TYPE_CLOUDFLARE_ENCRYPTED, DNS_TYPE_CONTROLD}) {
        for (const bool withProxy : {false, true}) {
            FirewallExceptions exceptions = makeExceptions(withProxy);
            exceptions.setDnsPolicy(policy);
            // The plain ControlD setting itself keeps its servers, without a proxy.
            const QSet<QString> chosen = policy == DNS_TYPE_CONTROLD && !withProxy ? controlD : QSet<QString>();
            QCOMPARE(opened(exceptions), chosen);
            QVERIFY(exceptions.getScopedEndpoints(false, false).ctrldBootstrapDns.isEmpty());

            bool isChanged = false;
            exceptions.setCtrldBootstrap(true, isChanged);
            QVERIFY(isChanged);
            exceptions.setCtrldBootstrap(true, isChanged);
            QVERIFY(!isChanged);
            QCOMPARE(opened(exceptions), chosen);
            QCOMPARE(exceptions.getScopedEndpoints(false, false).ctrldBootstrapDns, withProxy ? QString() : server);
            QVERIFY(exceptions.getScopedEndpoints(true, false).ctrldBootstrapDns.isEmpty());
            QVERIFY(exceptions.getScopedEndpoints(false, true).ctrldBootstrapDns.isEmpty());
            // macOS and Linux cannot limit it to a program.
            if (policy == DNS_TYPE_CLOUDFLARE) {
                QCOMPARE(exceptions.getIPAddressesForNotConnectedState(false, false) & controlD, withProxy ? QSet<QString>() : QSet<QString>{server});
            }

            FakeFirewallController controller(true);
            firewall_policy::leaveConnection(controller, exceptions,
                                             [&]() { return exceptions.getIPAddressesForNotConnectedState(false, true); },
                                             [&]() { return exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(false, true); },
                                             false, false);
            QVERIFY(controller.scopedEndpoints().ctrldBootstrapDns.isEmpty());
            QCOMPARE(controller.lastWindscribeOnlyIps & controlD, chosen);
        }
    }
    ScopedEndpoints with;
    with.ctrldBootstrapDns = server;
    QVERIFY(with != ScopedEndpoints());  // a change the helper must hear about
}

void TestFirewallPolicy::testCustomRemoteTransport()
{
    using P = types::Protocol;
    const auto is = [](P protocol, uint port, bool isImported, const QString &extra, bool isUsed, uint wantedPort, uint wantedProtocol) {
        const auto t = firewall_policy::customRemoteTransport(protocol, port, isImported, extra);
        return t.isUsed == isUsed && t.port == wantedPort && t.protocol == wantedProtocol;
    };
    const QString remote = QStringLiteral("remote 198.51.100.4\n");
    QVERIFY(is(P::OPENVPN_UDP, 443, false, remote, true, 443, 17));
    QVERIFY(is(P::OPENVPN_TCP, 1194, false, remote, true, 1194, 6));
    // The wrapped ones: their port is the wrapper's local one, so the remote's is not known.
    QVERIFY(is(P::STUNNEL, 443, false, remote, true, 0, 6));
    QVERIFY(is(P::WSTUNNEL, 443, false, remote, true, 0, 6));
    // The others connect to the session's server, an imported profile to its own.
    QVERIFY(is(P::WIREGUARD, 443, false, remote, false, 0, 0));
    QVERIFY(is(P::IKEV2, 500, false, remote, false, 0, 0));
    QVERIFY(is(P::OPENVPN_UDP, 443, true, remote, false, 0, 0));
    // The advanced parameters come last in the configuration, so theirs decide; the last of them does.
    QVERIFY(is(P::OPENVPN_UDP, 443, false, remote + "port 8080\n", true, 8080, 17));
    QVERIFY(is(P::OPENVPN_UDP, 443, false, "port 8080\n" + remote + "\t rport  9090 \r\n", true, 9090, 17));
    QVERIFY(is(P::OPENVPN_UDP, 443, false, remote + "--port 8080\n", true, 8080, 17));
    QVERIFY(is(P::STUNNEL, 443, false, remote + "port 8080\n", true, 8080, 6));
    QVERIFY(is(P::OPENVPN_UDP, 443, false, remote + "proto tcp-client\n", true, 443, 6));
    QVERIFY(is(P::OPENVPN_TCP, 443, false, remote + "PROTO udp4\n", true, 443, 17));
    // Not understood: any port, either protocol, still that address and OpenVPN only.
    QVERIFY(is(P::OPENVPN_UDP, 443, false, remote + "port openvpn\n", true, 0, 17));
    QVERIFY(is(P::OPENVPN_UDP, 443, false, remote + "port 70000\n", true, 0, 17));
    QVERIFY(is(P::OPENVPN_UDP, 443, false, remote + "proto\n", true, 443, 0));
    // Others of theirs do not matter.
    QVERIFY(is(P::OPENVPN_UDP, 443, false, remote + "lport 9090\n# port 1\nmssfix 1300\n", true, 443, 17));
}

void TestFirewallPolicy::testLeaveConnectionForgetsEndpointAndKeepsFirewallOn()
{
    FirewallExceptions exceptions = makeExceptions(true);
    bool changed = false;
    exceptions.setConnectingIp("203.0.113.7", changed);
    exceptions.setDNSServers(QStringList{"10.8.0.1"}, changed);

    FakeFirewallController controller(true);
    firewall_policy::leaveConnection(controller, exceptions,
                                     [&exceptions]() { return exceptions.getIPAddressesForNotConnectedState(false, true); },
                                     [&exceptions]() { return exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(false, true); },
                                     true, true);

    QVERIFY(exceptions.connectingIp().isEmpty());
    QVERIFY(controller.firewallActualState());
    QCOMPARE(controller.offCalls, 0);
    QCOMPARE(controller.onCalls, 1);
    QVERIFY(controller.lastConnectingIp.isEmpty());
    QVERIFY(!controller.lastIsVpnConnected);
    QVERIFY(!controller.lastIps.contains("203.0.113.7"));
    QVERIFY(!controller.lastIps.contains("10.8.0.1"));
    // With a proxy no DNS server is left open.
    for (const QString &dns : HardcodedSettings::instance().controldDns()) {
        QVERIFY(!controller.lastWindscribeOnlyIps.contains(dns));
        QVERIFY(!controller.lastIps.contains(dns));
    }
    for (const QString &dns : HardcodedSettings::instance().cloudflareDns()) {
        QVERIFY(!controller.lastWindscribeOnlyIps.contains(dns));
        QVERIFY(!controller.lastIps.contains(dns));
    }
}

void TestFirewallPolicy::testLeaveConnectionLeavesFirewallOff()
{
    FirewallExceptions exceptions = makeExceptions(true);
    bool changed = false;
    exceptions.setConnectingIp("203.0.113.7", changed);

    FakeFirewallController controller(false);
    firewall_policy::leaveConnection(controller, exceptions,
                                     [&exceptions]() { return exceptions.getIPAddressesForNotConnectedState(false, true); },
                                     [&exceptions]() { return exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(false, true); },
                                     true, true);

    QVERIFY(exceptions.connectingIp().isEmpty());
    QVERIFY(!controller.firewallActualState());
    QCOMPARE(controller.onCalls, 0);
}

void TestFirewallPolicy::testAfterConnectedDecision()
{
    using firewall_policy::AutomaticAction;
    using firewall_policy::afterConnected;

    // Automatic / before connection: a full tunnel keeps the firewall; a split one turns it off.
    QCOMPARE(afterConnected(FIREWALL_MODE_AUTOMATIC, FIREWALL_WHEN_BEFORE_CONNECTION, true, true), AutomaticAction::None);
    QCOMPARE(afterConnected(FIREWALL_MODE_AUTOMATIC, FIREWALL_WHEN_BEFORE_CONNECTION, true, false), AutomaticAction::TurnOff);
    // Automatic / after connection: only a full tunnel turns it on.
    QCOMPARE(afterConnected(FIREWALL_MODE_AUTOMATIC, FIREWALL_WHEN_AFTER_CONNECTION, false, true), AutomaticAction::TurnOn);
    QCOMPARE(afterConnected(FIREWALL_MODE_AUTOMATIC, FIREWALL_WHEN_AFTER_CONNECTION, false, false), AutomaticAction::None);
    QCOMPARE(afterConnected(FIREWALL_MODE_AUTOMATIC, FIREWALL_WHEN_AFTER_CONNECTION, true, true), AutomaticAction::None);
    // The other modes never change it here.
    for (FIREWALL_MODE mode : {FIREWALL_MODE_MANUAL, FIREWALL_MODE_ALWAYS_ON, FIREWALL_MODE_ALWAYS_ON_PLUS}) {
        QCOMPARE(afterConnected(mode, FIREWALL_WHEN_BEFORE_CONNECTION, true, false), AutomaticAction::None);
        QCOMPARE(afterConnected(mode, FIREWALL_WHEN_AFTER_CONNECTION, false, true), AutomaticAction::None);
    }
}

void TestFirewallPolicy::testProxiedDnsLeakFilterSpansReconnect()
{
    using namespace firewall_policy;
    // Connect, drop (Wi-Fi), reconnect, location change, then the user's disconnect, as the state
    // controller reports them: CONNECTING once per connect or reconnect, never twice in a row. The
    // filter must never be off in between, also where the old OpenVPN process has exited and the next
    // has not started.
    const CONNECT_STATE sequence[] = {CONNECT_STATE_CONNECTING, CONNECT_STATE_CONNECTED,
                                      CONNECT_STATE_CONNECTING, CONNECT_STATE_CONNECTED,      // reconnect
                                      CONNECT_STATE_DISCONNECTING, CONNECT_STATE_CONNECTING,  // location change
                                      CONNECT_STATE_CONNECTED,  CONNECT_STATE_DISCONNECTING};
    const DnsLeakFilter expected[] = {DnsLeakFilter::kPermitWindscribeApps, DnsLeakFilter::kBlockAll,
                                      DnsLeakFilter::kPermitWindscribeApps, DnsLeakFilter::kBlockAll,
                                      DnsLeakFilter::kPermitWindscribeApps, DnsLeakFilter::kPermitWindscribeApps,
                                      DnsLeakFilter::kBlockAll,             DnsLeakFilter::kPermitWindscribeApps};
    DnsLeakFilter filter = DnsLeakFilter::kOff;
    for (size_t i = 0; i < sizeof(sequence) / sizeof(sequence[0]); ++i) {
        // The proxy being turned off mid-session does not drop the filter either.
        const auto step = proxiedDnsLeakFilter(filter, sequence[i], i < 3);
        filter = step.next;
        QCOMPARE(filter, expected[i]);
        if (sequence[i] == CONNECT_STATE_CONNECTING) {
            QVERIFY(step.apply);
        }
    }
    const auto last = proxiedDnsLeakFilter(filter, CONNECT_STATE_DISCONNECTED, false);
    QCOMPARE(last.next, DnsLeakFilter::kOff);
    QVERIFY(last.apply);
    // A connect refused before any attempt (e.g. UDP-only profile) also ends with the filter off.
    auto refused = proxiedDnsLeakFilter(DnsLeakFilter::kOff, CONNECT_STATE_CONNECTING, true);
    refused = proxiedDnsLeakFilter(refused.next, CONNECT_STATE_DISCONNECTED, true);
    QCOMPARE(refused.next, DnsLeakFilter::kOff);
    QVERIFY(refused.apply);
}

void TestFirewallPolicy::testDnsLeakFilterRebuiltOnNetworkChangeWhileConnecting()
{
    using namespace firewall_policy;
    // Wi-Fi drops while connected: CONNECTING. Wi-Fi returns with router B as its resolver while the
    // state stays CONNECTING; only the network change can rebuild the filter for B.
    auto step = proxiedDnsLeakFilter(DnsLeakFilter::kBlockAll, CONNECT_STATE_CONNECTING, true);
    QCOMPARE(step.next, DnsLeakFilter::kPermitWindscribeApps);
    step = proxiedDnsLeakFilterOnNetworkChange(step.next);
    QCOMPARE(step.next, DnsLeakFilter::kPermitWindscribeApps);
    QVERIFY(step.apply);
    // Also while kept after an error, and while connected.
    QVERIFY(proxiedDnsLeakFilterOnNetworkChange(DnsLeakFilter::kBlockAll).apply);
    // Nothing to rebuild when the filter is not the engine's.
    QVERIFY(!proxiedDnsLeakFilterOnNetworkChange(DnsLeakFilter::kOff).apply);
}

void TestFirewallPolicy::testDnsLeakFilterUntouchedWithoutProxy()
{
    using namespace firewall_policy;
    // Without a proxy the engine leaves the filter to each connection, as in the official app.
    for (CONNECT_STATE state : {CONNECT_STATE_CONNECTING, CONNECT_STATE_CONNECTED, CONNECT_STATE_DISCONNECTING,
                                CONNECT_STATE_DISCONNECTED}) {
        const auto step = proxiedDnsLeakFilter(DnsLeakFilter::kOff, state, false);
        QCOMPARE(step.next, DnsLeakFilter::kOff);
        QVERIFY(!step.apply);
    }
}

void TestFirewallPolicy::testDnsLeakFilterKeptAfterErrorUntilFirewallOff()
{
    using namespace firewall_policy;
    // Throne stopped: the reconnect's proxy check fails and the session ends with an error while the
    // firewall stays on. The filter stays, still letting Windscribe's programs and Throne resolve.
    auto step = proxiedDnsLeakFilter(DnsLeakFilter::kPermitWindscribeApps, CONNECT_STATE_DISCONNECTED, true, true);
    QCOMPARE(step.next, DnsLeakFilter::kPermitWindscribeApps);
    QVERIFY(!step.apply);
    step = proxiedDnsLeakFilter(DnsLeakFilter::kBlockAll, CONNECT_STATE_DISCONNECTED, true, true);
    QCOMPARE(step.next, DnsLeakFilter::kPermitWindscribeApps);
    QVERIFY(step.apply);

    // Turning the firewall off while disconnected removes it ...
    step = proxiedDnsLeakFilterAfterFirewallOff(DnsLeakFilter::kPermitWindscribeApps, CONNECT_STATE_DISCONNECTED);
    QCOMPARE(step.next, DnsLeakFilter::kOff);
    QVERIFY(step.apply);
    // ... but not during a session (Automatic mode can turn the firewall off once connected).
    for (CONNECT_STATE state : {CONNECT_STATE_CONNECTING, CONNECT_STATE_CONNECTED, CONNECT_STATE_DISCONNECTING}) {
        step = proxiedDnsLeakFilterAfterFirewallOff(DnsLeakFilter::kBlockAll, state);
        QCOMPARE(step.next, DnsLeakFilter::kBlockAll);
        QVERIFY(!step.apply);
    }
    step = proxiedDnsLeakFilterAfterFirewallOff(DnsLeakFilter::kOff, CONNECT_STATE_DISCONNECTED);
    QVERIFY(!step.apply);
}

namespace {

// The helper as the controller sees it: scripted answers, a log of what was sent, and the retries
// scheduled (token, delay) for the test to fire whenever it likes.
struct FakeDnsLeakFilterHelper
{
    QList<firewall_policy::DnsLeakFilterSendResult> answers;  // consumed in order; then kApplied
    // Requests lost before the helper acts on them (it never saw them; the engine gets no answer).
    // A kFailed answer otherwise means the helper acted but could not change the rules.
    int dropNext = 0;
    QList<firewall_policy::DnsLeakFilter> sent;
    QList<QPair<quint64, int>> retries;
    // The rules the real helper has in place, from the engine's requests or a connector's, with the
    // helper's ownership rules (the real DnsLeakFilterOwnership).
    firewall_policy::DnsLeakFilter inPlace = firewall_policy::DnsLeakFilter::kOff;
    QList<firewall_policy::DnsLeakFilter> history;  // every change of inPlace, in order
    DnsLeakFilterOwnership ownership;

    void set(firewall_policy::DnsLeakFilter f)
    {
        if (f != inPlace) {
            inPlace = f;
            history << f;
        }
    }

    firewall_policy::ProxiedDnsLeakFilter makeController()
    {
        return firewall_policy::ProxiedDnsLeakFilter(
            [this](firewall_policy::DnsLeakFilter f) {
                using firewall_policy::DnsLeakFilterSendResult;
                sent << f;
                if (dropNext > 0) {
                    --dropNext;
                    return DnsLeakFilterSendResult::kFailed;
                }
                const auto answer = answers.isEmpty() ? DnsLeakFilterSendResult::kApplied : answers.takeFirst();
                if (!firewall_policy::isEnginesDnsLeakFilter(f)) {
                    if (!ownership.acceptDisable(DnsLeakFilterOwner::kProxiedSession)) {
                        return DnsLeakFilterSendResult::kApplied;  // a connector's filter: ignored
                    }
                    if (f == firewall_policy::DnsLeakFilter::kHandedOver) {
                        return answer;  // let go, rules left in place
                    }
                } else {
                    ownership.acceptEnable(DnsLeakFilterOwner::kProxiedSession);
                }
                if (answer != DnsLeakFilterSendResult::kFailed) {
                    set(f);
                }
                return answer;
            },
            [this](quint64 token, int delayMs) { retries << qMakePair(token, delayMs); });
    }

    // An OpenVPN connector without a proxy starting / ending (its run() enables / disables the filter).
    // installFails: the helper takes the request (the connector owns the filter) but cannot replace
    // the rules, which stay as they were. Returns what the helper answers.
    DnsLeakFilterResult connectorStarts(bool installFails = false)
    {
        if (!ownership.acceptEnable(DnsLeakFilterOwner::kConnection)) {
            return DnsLeakFilterResult::kIgnored;  // the engine holds the filter
        }
        if (installFails) {
            return DnsLeakFilterResult::kFailed;
        }
        set(firewall_policy::DnsLeakFilter::kBlockAll);
        return DnsLeakFilterResult::kApplied;
    }
    void connectorEnds()
    {
        if (ownership.acceptDisable(DnsLeakFilterOwner::kConnection)) {
            set(firewall_policy::DnsLeakFilter::kOff);
        }
    }
};

} // namespace

void TestFirewallPolicy::testFirstConnectHeldUntilBlockConfirmed()
{
    using namespace firewall_policy;
    FakeDnsLeakFilterHelper helper;
    // Empty rule store and the helper cannot install anything: two failures (state change, then the
    // check before connecting).
    helper.answers = {DnsLeakFilterSendResult::kFailed, DnsLeakFilterSendResult::kFailed};
    auto filter = helper.makeController();
    filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    QCOMPARE(filter.wanted(), DnsLeakFilter::kPermitWindscribeApps);
    QVERIFY(!filter.isBlockConfirmed());
    QCOMPARE(helper.inPlace, DnsLeakFilter::kOff);  // no block at all
    QVERIFY(!filter.mayConnect(true));                  // the connection is held
    QCOMPARE(helper.sent.size(), 2);                // it asked once more first
    QVERIFY(!helper.retries.isEmpty());             // and keeps retrying

    // The retry gets the blocks in: the next connect may go ahead.
    filter.onRetry(helper.retries.last().first);
    QVERIFY(filter.isBlockConfirmed());
    QVERIFY(filter.mayConnect(true));

    // Blocks in but a permit missing: blocks are what matters for connecting.
    FakeDnsLeakFilterHelper partial;
    partial.answers = {DnsLeakFilterSendResult::kIncomplete};
    auto filter2 = partial.makeController();
    filter2.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    QVERIFY(filter2.mayConnect(true));
    QCOMPARE(partial.sent.size(), 1);
    QCOMPARE(partial.retries.size(), 1);  // the rest is still retried

    // Once confirmed, a later failure keeps the confirmed blocks in place (the helper keeps them).
    FakeDnsLeakFilterHelper later;
    auto filter3 = later.makeController();
    filter3.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    later.answers = {DnsLeakFilterSendResult::kFailed};
    filter3.onConnectState(CONNECT_STATE_CONNECTED, true, false);
    QVERIFY(filter3.isBlockConfirmed());
    QCOMPARE(later.inPlace, DnsLeakFilter::kPermitWindscribeApps);

    // Without a proxy nothing is held.
    FakeDnsLeakFilterHelper none;
    auto filter4 = none.makeController();
    filter4.onConnectState(CONNECT_STATE_CONNECTING, false, false);
    QVERIFY(filter4.mayConnect(false));
    QVERIFY(none.sent.isEmpty());
}

void TestFirewallPolicy::testStaleRetryDoesNotUndoUnproxiedSession()
{
    using namespace firewall_policy;
    FakeDnsLeakFilterHelper helper;
    auto filter = helper.makeController();
    // A proxied session; at its end the helper fails to remove the filter once.
    filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    filter.onConnectState(CONNECT_STATE_CONNECTED, true, false);
    filter.onConnectState(CONNECT_STATE_DISCONNECTING, true, false);
    helper.answers = {DnsLeakFilterSendResult::kFailed};
    filter.onConnectState(CONNECT_STATE_DISCONNECTED, true, false);
    QCOMPARE(filter.wanted(), DnsLeakFilter::kOff);
    QCOMPARE(helper.inPlace, DnsLeakFilter::kPermitWindscribeApps);  // the disable failed
    QCOMPARE(helper.retries.size(), 1);
    const quint64 staleToken = helper.retries.last().first;

    // The proxy is turned off and an ordinary OpenVPN session starts; its connector enables the filter.
    filter.onConnectState(CONNECT_STATE_CONNECTING, false, false);
    helper.connectorStarts();
    const int sentBefore = helper.sent.size();

    // The old retry fires late: it must not turn the new session's filter off.
    filter.onRetry(staleToken);
    QCOMPARE(helper.sent.size(), sentBefore);
    QCOMPARE(helper.inPlace, DnsLeakFilter::kBlockAll);
    QVERIFY(!filter.isBlockConfirmed());  // the filter is not the engine's any more

    // That session ends; its connector removes the filter.
    filter.onConnectState(CONNECT_STATE_CONNECTED, false, false);
    filter.onConnectState(CONNECT_STATE_DISCONNECTING, false, false);
    filter.onConnectState(CONNECT_STATE_DISCONNECTED, false, false);
    helper.connectorEnds();

    // The next proxied connection cannot install its rules: it must not be allowed on the old
    // confirmation.
    helper.answers = {DnsLeakFilterSendResult::kFailed, DnsLeakFilterSendResult::kFailed};
    filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    QVERIFY(!filter.mayConnect(true));
    QCOMPARE(helper.inPlace, DnsLeakFilter::kOff);
    // Once the helper confirms, it may.
    QVERIFY(filter.mayConnect(true));
    QCOMPARE(helper.inPlace, DnsLeakFilter::kPermitWindscribeApps);
}

void TestFirewallPolicy::testReconnectNeedsNotConnectedRules()
{
    using namespace firewall_policy;
    FakeDnsLeakFilterHelper helper;
    auto filter = helper.makeController();
    filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    QVERIFY(filter.mayStartAttempt(true));
    filter.onConnectState(CONNECT_STATE_CONNECTED, true, false);
    QCOMPARE(filter.confirmed(), DnsLeakFilter::kBlockAll);  // connected rules in place

    // The tunnel drops. Windows rejects the reconnecting rules (local ranges, no custom DNS
    // exception): the connected rules stay, and they are not enough for an attempt.
    // (Two failures: the state change, then the check, which asks the helper once more.)
    helper.answers = {DnsLeakFilterSendResult::kFailed, DnsLeakFilterSendResult::kFailed};
    filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    QCOMPARE(helper.inPlace, DnsLeakFilter::kBlockAll);
    QVERIFY(filter.isBlockConfirmed());
    QVERIFY(!filter.mayStartAttempt(true));  // the connection manager's own retry is stopped
    QVERIFY(filter.mayStartAttempt(true));   // after the helper confirms, it goes ahead
    QCOMPARE(helper.inPlace, DnsLeakFilter::kPermitWindscribeApps);

    // The connection manager retrying before the engine has seen the reconnect (state still
    // CONNECTED, wanted still the connected rules) also gets the not-connected rules first.
    filter.onConnectState(CONNECT_STATE_CONNECTED, true, false);
    QCOMPARE(filter.confirmed(), DnsLeakFilter::kBlockAll);
    helper.answers = {DnsLeakFilterSendResult::kFailed, DnsLeakFilterSendResult::kFailed};
    QVERIFY(!filter.mayStartAttempt(true));
    QCOMPARE(filter.wanted(), DnsLeakFilter::kPermitWindscribeApps);
    QVERIFY(filter.mayStartAttempt(true));

    // Sessions without a proxy are never stopped here.
    FakeDnsLeakFilterHelper none;
    auto plain = none.makeController();
    plain.onConnectState(CONNECT_STATE_CONNECTING, false, false);
    QVERIFY(plain.mayStartAttempt(false));
    QVERIFY(none.sent.isEmpty());
}

void TestFirewallPolicy::testRetryBacksOffAndStopsOnSuccess()
{
    using namespace firewall_policy;
    FakeDnsLeakFilterHelper helper;
    helper.answers = {DnsLeakFilterSendResult::kFailed, DnsLeakFilterSendResult::kFailed};
    auto filter = helper.makeController();
    filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    QCOMPARE(helper.retries.size(), 1);
    QCOMPARE(helper.retries[0].second, ProxiedDnsLeakFilter::kFirstRetryMs);
    filter.onRetry(helper.retries[0].first);
    QCOMPARE(helper.retries.size(), 2);
    QCOMPARE(helper.retries[1].second, 2 * ProxiedDnsLeakFilter::kFirstRetryMs);

    // A newer send succeeds before the retry fires: the retry is void and nothing more is scheduled.
    filter.onConnectState(CONNECT_STATE_CONNECTED, true, false);
    const int sentBefore = helper.sent.size();
    filter.onRetry(helper.retries[1].first);
    QCOMPARE(helper.sent.size(), sentBefore);
    QCOMPARE(helper.retries.size(), 2);
    QCOMPARE(helper.inPlace, DnsLeakFilter::kBlockAll);
}

void TestFirewallPolicy::testLocationSwitchFromUnproxiedKeepsNewRules()
{
    using namespace firewall_policy;
    FakeDnsLeakFilterHelper helper;
    auto filter = helper.makeController();
    // An ordinary OpenVPN session (no proxy) is connected; its connector holds the filter.
    filter.onConnectState(CONNECT_STATE_CONNECTING, false, false);
    helper.connectorStarts();
    filter.onConnectState(CONNECT_STATE_CONNECTED, false, false);
    QCOMPARE(helper.inPlace, DnsLeakFilter::kBlockAll);

    // The user turns the proxy on and picks another location: CONNECTING for the new session comes
    // before the old session is torn down, and the engine installs the new rules.
    filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    QCOMPARE(helper.inPlace, DnsLeakFilter::kPermitWindscribeApps);

    // The old connector ends and disables the filter: ignored, it is the engine's now.
    helper.connectorEnds();
    QCOMPARE(helper.inPlace, DnsLeakFilter::kPermitWindscribeApps);
    // The new attempt goes ahead with the rules really in place.
    QVERIFY(filter.mayStartAttempt(true));
    QCOMPARE(helper.inPlace, filter.confirmed());

    // Through to the end of the proxied session.
    filter.onConnectState(CONNECT_STATE_CONNECTED, true, false);
    QCOMPARE(helper.inPlace, DnsLeakFilter::kBlockAll);
    filter.onConnectState(CONNECT_STATE_DISCONNECTING, true, false);
    filter.onConnectState(CONNECT_STATE_DISCONNECTED, true, false);
    QCOMPARE(helper.inPlace, DnsLeakFilter::kOff);
    QVERIFY(!helper.ownership.hasOwner());
}

void TestFirewallPolicy::testNewUnproxiedSessionAfterErrorTakesOverFilter()
{
    using namespace firewall_policy;
    FakeDnsLeakFilterHelper helper;
    auto filter = helper.makeController();
    // A proxied session ends with an error while the firewall stays on: the engine keeps its filter.
    filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    filter.onConnectState(CONNECT_STATE_CONNECTED, true, false);
    filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    filter.onConnectState(CONNECT_STATE_DISCONNECTED, true, true);
    QCOMPARE(helper.inPlace, DnsLeakFilter::kPermitWindscribeApps);

    // The proxy is turned off and a new session starts: it is not a reconnect of the proxied one. The
    // engine hands the filter over with its rules left in place; the connector replaces them.
    filter.onConnectState(CONNECT_STATE_CONNECTING, false, false);
    QCOMPARE(filter.wanted(), DnsLeakFilter::kHandedOver);
    QCOMPARE(helper.inPlace, DnsLeakFilter::kPermitWindscribeApps);
    QVERIFY(!helper.ownership.hasOwner());
    QVERIFY(filter.mayConnect(false));
    QVERIFY(filter.mayStartAttempt(false));
    helper.connectorStarts();
    QCOMPARE(helper.inPlace, DnsLeakFilter::kBlockAll);
    QVERIFY(helper.ownership.hasOwner() && helper.ownership.owner() == DnsLeakFilterOwner::kConnection);
    // Connected: the engine leaves the connector's rules alone.
    filter.onConnectState(CONNECT_STATE_CONNECTED, false, false);
    QCOMPARE(filter.wanted(), DnsLeakFilter::kHandedOver);
    QCOMPARE(helper.inPlace, DnsLeakFilter::kBlockAll);
    filter.onConnectState(CONNECT_STATE_DISCONNECTING, false, false);
    helper.connectorEnds();
    filter.onConnectState(CONNECT_STATE_DISCONNECTED, false, false);
    QCOMPARE(helper.inPlace, DnsLeakFilter::kOff);

    // Same, but the hand-over's removal fails: the helper still passes ownership on, and the engine's
    // retry, arriving once the connector holds the filter, is ignored.
    FakeDnsLeakFilterHelper failing;
    auto filter2 = failing.makeController();
    filter2.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    filter2.onConnectState(CONNECT_STATE_DISCONNECTED, true, true);
    failing.answers = {DnsLeakFilterSendResult::kFailed};
    filter2.onConnectState(CONNECT_STATE_CONNECTING, false, false);
    QCOMPARE(failing.inPlace, DnsLeakFilter::kPermitWindscribeApps);  // rules left in place
    QCOMPARE(failing.retries.size(), 1);
    failing.connectorStarts();
    QCOMPARE(failing.inPlace, DnsLeakFilter::kBlockAll);
    filter2.onRetry(failing.retries.last().first);
    QCOMPARE(failing.inPlace, DnsLeakFilter::kBlockAll);

    // A reconnect of a proxied session after the proxy was turned off keeps the engine's filter.
    FakeDnsLeakFilterHelper reconnect;
    auto filter3 = reconnect.makeController();
    filter3.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    filter3.onConnectState(CONNECT_STATE_CONNECTED, true, false);
    filter3.onConnectState(CONNECT_STATE_CONNECTING, false, false);
    QCOMPARE(filter3.wanted(), DnsLeakFilter::kPermitWindscribeApps);
    QCOMPARE(reconnect.inPlace, DnsLeakFilter::kPermitWindscribeApps);
}

void TestFirewallPolicy::testProxiedRequestReplacingAttemptStillConnecting()
{
    using namespace firewall_policy;
    // The order Engine::connectClickImpl takes: the request is accepted (onConnectRequest) before the
    // earlier attempt is told to stop, and again once it has ended; then the connect check and the
    // connection manager's per-attempt check.
    {
        FakeDnsLeakFilterHelper helper;
        auto filter = helper.makeController();
        // A direct attempt (no proxy) is still CONNECTING; its connector holds the filter.
        filter.onConnectState(CONNECT_STATE_CONNECTING, false, false);
        helper.connectorStarts();
        QCOMPARE(helper.inPlace, DnsLeakFilter::kBlockAll);
        const int historyBefore = helper.history.size();

        // The proxy is turned on and another profile picked: the state stays CONNECTING. The engine
        // accepts the proxied request while the old attempt is still running.
        filter.onConnectRequest(true, true);
        QCOMPARE(helper.inPlace, DnsLeakFilter::kPermitWindscribeApps);
        // The old connector ends: ignored.
        helper.connectorEnds();
        // Re-entered once it has ended; then the checks.
        filter.onConnectRequest(true, false);
        QVERIFY(filter.mayConnect(true));
        QVERIFY(filter.mayStartAttempt(true));
        filter.onConnectState(CONNECT_STATE_CONNECTED, true, false);
        QCOMPARE(helper.inPlace, DnsLeakFilter::kBlockAll);

        // The filter was never off at any point of the hand-over.
        for (int i = historyBefore; i < helper.history.size(); ++i) {
            QVERIFY(helper.history[i] != DnsLeakFilter::kOff);
        }
        filter.onConnectState(CONNECT_STATE_DISCONNECTING, true, false);
        filter.onConnectState(CONNECT_STATE_DISCONNECTED, true, false);
        QCOMPARE(helper.inPlace, DnsLeakFilter::kOff);
    }
    // Fallback: the connection manager's own redial is the first to see a proxied request (its
    // request was updated underneath). The per-attempt check claims the filter before dialing.
    {
        FakeDnsLeakFilterHelper helper;
        auto filter = helper.makeController();
        filter.onConnectState(CONNECT_STATE_CONNECTING, false, false);
        QVERIFY(filter.mayStartAttempt(true));
        QCOMPARE(helper.inPlace, DnsLeakFilter::kPermitWindscribeApps);
        QCOMPARE(helper.sent.size(), 1);
    }
    // And if the helper cannot install it, the attempt is stopped.
    {
        FakeDnsLeakFilterHelper helper;
        auto filter = helper.makeController();
        filter.onConnectState(CONNECT_STATE_CONNECTING, false, false);
        helper.answers = {DnsLeakFilterSendResult::kFailed, DnsLeakFilterSendResult::kFailed,
                          DnsLeakFilterSendResult::kFailed};
        filter.onConnectRequest(true, true);
        QVERIFY(!filter.mayStartAttempt(true));
        QCOMPARE(helper.inPlace, DnsLeakFilter::kOff);
    }
}

void TestFirewallPolicy::testDirectRequestReplacingProxiedSession()
{
    using namespace firewall_policy;
    {
        FakeDnsLeakFilterHelper helper;
        auto filter = helper.makeController();
        // A proxied session is connected; the engine holds the filter.
        filter.onConnectRequest(true, false);
        filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
        QVERIFY(filter.mayStartAttempt(true));
        filter.onConnectState(CONNECT_STATE_CONNECTED, true, false);
        QCOMPARE(helper.inPlace, DnsLeakFilter::kBlockAll);

        // The proxy is turned off and another profile picked. While the proxied session is still
        // being torn down it keeps its filter.
        const int historyBefore = helper.history.size();
        filter.onConnectState(CONNECT_STATE_CONNECTING, false, false);
        filter.onConnectRequest(false, true);
        QVERIFY(helper.inPlace != DnsLeakFilter::kOff);
        // Once it has ended, the new direct request takes over: its connector's rules are installed.
        filter.onConnectRequest(false, false);
        QVERIFY(filter.mayConnect(false));
        QVERIFY(filter.mayStartAttempt(false));
        helper.connectorStarts();
        QCOMPARE(helper.inPlace, DnsLeakFilter::kBlockAll);
        QVERIFY(helper.ownership.hasOwner() && helper.ownership.owner() == DnsLeakFilterOwner::kConnection);
        filter.onConnectState(CONNECT_STATE_CONNECTED, false, false);
        QCOMPARE(helper.inPlace, DnsLeakFilter::kBlockAll);
        // No moment without a filter from the old session to the new one being connected.
        for (int i = historyBefore; i < helper.history.size(); ++i) {
            QVERIFY(helper.history[i] != DnsLeakFilter::kOff);
        }
        helper.connectorEnds();
        QCOMPARE(helper.inPlace, DnsLeakFilter::kOff);
    }
    // The direct connection fails before its connector starts: the handed-over rules are removed
    // when the session ends.
    {
        FakeDnsLeakFilterHelper helper;
        auto filter = helper.makeController();
        filter.onConnectRequest(true, false);
        filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
        filter.onConnectState(CONNECT_STATE_CONNECTED, true, false);
        filter.onConnectState(CONNECT_STATE_CONNECTING, false, false);
        filter.onConnectRequest(false, false);
        QVERIFY(helper.inPlace != DnsLeakFilter::kOff);
        filter.onConnectState(CONNECT_STATE_DISCONNECTED, false, true);
        QCOMPARE(helper.inPlace, DnsLeakFilter::kOff);
    }
    // The old session's reconnect rules cannot be installed: the new direct request is not refused
    // for it, and its connector still gets the filter.
    {
        FakeDnsLeakFilterHelper helper;
        auto filter = helper.makeController();
        filter.onConnectRequest(true, false);
        filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
        filter.onConnectState(CONNECT_STATE_CONNECTED, true, false);
        helper.answers = {DnsLeakFilterSendResult::kFailed, DnsLeakFilterSendResult::kFailed};
        filter.onConnectState(CONNECT_STATE_CONNECTING, false, false);
        filter.onConnectRequest(false, true);
        filter.onConnectRequest(false, false);
        QVERIFY(filter.mayConnect(false));
        QVERIFY(filter.mayStartAttempt(false));
        helper.connectorStarts();
        QCOMPARE(helper.inPlace, DnsLeakFilter::kBlockAll);
    }
    // An automatic retry of the proxied request itself keeps the engine's filter.
    {
        FakeDnsLeakFilterHelper helper;
        auto filter = helper.makeController();
        filter.onConnectRequest(true, false);
        filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
        filter.onConnectState(CONNECT_STATE_CONNECTED, true, false);
        filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
        QVERIFY(filter.mayStartAttempt(true));
        QCOMPARE(helper.inPlace, DnsLeakFilter::kPermitWindscribeApps);
        QVERIFY(helper.ownership.hasOwner() && helper.ownership.owner() == DnsLeakFilterOwner::kProxiedSession);
    }
}

void TestFirewallPolicy::testRequestKeepsProxyChosenAtSelection()
{
    using namespace firewall_policy;
    const types::ProxySettings throne(PROXY_OPTION_HTTP, "127.0.0.1", 2080, "", "");
    const types::ProxySettings none;
    QVERIFY(!none.isProxyEnabled());

    RequestProxySettings request;
    FakeDnsLeakFilterHelper helper;
    auto filter = helper.makeController();
    // A direct session is connected; its connector holds the filter.
    filter.onConnectState(CONNECT_STATE_CONNECTING, false, false);
    helper.connectorStarts();
    filter.onConnectState(CONNECT_STATE_CONNECTED, false, false);

    // A profile is picked with Throne enabled (connectClickImpl).
    request.onRequest(throne);
    filter.onConnectRequest(request.get(throne).isProxyEnabled(), true);
    // While the old session is torn down, the proxy is turned off in Preferences.
    helper.connectorEnds();
    // Re-entry after the old session ended, the request built, a credential-refresh redial: all with
    // the settings the profile was picked with.
    const types::ProxySettings used = request.get(none);
    QVERIFY(used.isProxyEnabled());
    QCOMPARE(used.address(), QString("127.0.0.1"));
    QCOMPARE(used.getPort(), static_cast<uint>(2080));
    filter.onConnectRequest(used.isProxyEnabled(), false);
    QVERIFY(filter.mayConnect(used.isProxyEnabled()));
    QVERIFY(filter.mayStartAttempt(used.isProxyEnabled()));
    QCOMPARE(helper.inPlace, DnsLeakFilter::kPermitWindscribeApps);
    QVERIFY(helper.ownership.hasOwner() && helper.ownership.owner() == DnsLeakFilterOwner::kProxiedSession);

    // Once the session is over, the next request takes the preference as it is then.
    request.onSessionEnded();
    QVERIFY(!request.get(none).isProxyEnabled());
}

void TestFirewallPolicy::testDroppedHandOverHoldsDirectAttempt()
{
    using namespace firewall_policy;
    const auto connectProxied = [](FakeDnsLeakFilterHelper &helper, ProxiedDnsLeakFilter &filter) {
        filter.onConnectRequest(true, false);
        filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
        QVERIFY(filter.mayStartAttempt(true));
        filter.onConnectState(CONNECT_STATE_CONNECTED, true, false);
        QCOMPARE(helper.inPlace, DnsLeakFilter::kBlockAll);
        // The proxy is turned off and another profile picked; the old session is torn down.
        filter.onConnectState(CONNECT_STATE_CONNECTING, false, false);
        filter.onConnectRequest(false, true);
    };
    // The hand-over is lost once: the check before the direct attempt sends it again.
    {
        FakeDnsLeakFilterHelper helper;
        auto filter = helper.makeController();
        connectProxied(helper, filter);
        helper.dropNext = 1;
        filter.onConnectRequest(false, false);
        QVERIFY(helper.ownership.hasOwner() && helper.ownership.owner() == DnsLeakFilterOwner::kProxiedSession);  // the helper never saw it
        QVERIFY(filter.mayConnect(false));
        QVERIFY(!helper.ownership.hasOwner());
        QVERIFY(filter.mayStartAttempt(false));
        helper.connectorStarts();
        QVERIFY(helper.ownership.hasOwner() && helper.ownership.owner() == DnsLeakFilterOwner::kConnection);
        QCOMPARE(helper.inPlace, DnsLeakFilter::kBlockAll);
    }
    // The helper keeps not getting it: the direct attempt is held, the old rules stay, and nothing
    // removes them.
    {
        FakeDnsLeakFilterHelper helper;
        auto filter = helper.makeController();
        connectProxied(helper, filter);
        const DnsLeakFilter rulesBefore = helper.inPlace;
        helper.dropNext = 3;
        filter.onConnectRequest(false, false);
        QVERIFY(!filter.mayConnect(false));
        QVERIFY(!filter.mayStartAttempt(false));
        QVERIFY(helper.ownership.hasOwner() && helper.ownership.owner() == DnsLeakFilterOwner::kProxiedSession);
        QCOMPARE(helper.inPlace, rulesBefore);
        QVERIFY(helper.inPlace != DnsLeakFilter::kOff);
        // A retry gets through later; then the attempt may go ahead.
        filter.onRetry(helper.retries.last().first);
        QVERIFY(filter.mayStartAttempt(false));
        QVERIFY(!helper.ownership.hasOwner());
    }
    // The held attempt ends the way the engine ends it: DISCONNECTED with an error, the firewall on.
    // The engine still holds its rules (the hand-over never arrived): they stay.
    {
        FakeDnsLeakFilterHelper helper;
        auto filter = helper.makeController();
        connectProxied(helper, filter);
        helper.dropNext = 3;
        filter.onConnectRequest(false, false);
        QVERIFY(!filter.mayConnect(false));
        const quint64 pendingHandOver = helper.retries.last().first;
        filter.onConnectState(CONNECT_STATE_DISCONNECTED, false, true);  // with error, firewall on
        QVERIFY(helper.inPlace != DnsLeakFilter::kOff);
        QVERIFY(helper.ownership.hasOwner() && helper.ownership.owner() == DnsLeakFilterOwner::kProxiedSession);
        QCOMPARE(filter.wanted(), DnsLeakFilter::kPermitWindscribeApps);
        // The hand-over retry, now stale, does nothing.
        const int sentBefore = helper.sent.size();
        filter.onRetry(pendingHandOver);
        QCOMPARE(helper.sent.size(), sentBefore);
        QVERIFY(helper.ownership.hasOwner() && helper.ownership.owner() == DnsLeakFilterOwner::kProxiedSession);
        // Turning the firewall off then removes them, as for any filter kept after an error.
        helper.dropNext = 0;
        filter.onFirewallOff(CONNECT_STATE_DISCONNECTED);
        QCOMPARE(helper.inPlace, DnsLeakFilter::kOff);
    }
    // A connector whose session is connected keeps the handed-over filter until the session is over:
    // nothing removes the rules at CONNECTED.
    {
        FakeDnsLeakFilterHelper helper;
        auto filter = helper.makeController();
        connectProxied(helper, filter);
        filter.onConnectRequest(false, false);
        QVERIFY(filter.mayConnect(false));
        const DnsLeakFilter left = helper.inPlace;
        filter.onConnectState(CONNECT_STATE_CONNECTED, false, false);  // before the connector claimed
        QCOMPARE(helper.inPlace, left);
        QVERIFY(helper.inPlace != DnsLeakFilter::kOff);
    }
}

void TestFirewallPolicy::testEngineTrafficKeepsRequestProxy()
{
    const types::ProxySettings throne(PROXY_OPTION_HTTP, "127.0.0.1", 2080, "", "");
    const types::ProxySettings throneOtherPort(PROXY_OPTION_HTTP, "127.0.0.1", 3080, "", "");
    const types::ProxySettings none;

    for (const types::ProxySettings &changed : {none, throneOtherPort}) {
        RequestProxySettings request;
        // Start-up: the engine's own traffic follows the preference.
        auto update = request.engineTrafficUpdate(throne);
        QVERIFY(update.has_value());
        QVERIFY(*update == throne);

        // A connection through Throne; while it reconnects (a credential refresh pending), the
        // preference is turned off or its port changed.
        request.onRequest(throne);
        QVERIFY(!request.engineTrafficUpdate(changed).has_value());  // API keeps 127.0.0.1:2080
        // The credential request (restoreWsnetProxySettings) and the VPN redial (doConnect) both use
        // the request's proxy.
        QVERIFY(request.get(changed) == throne);
        QCOMPARE(request.get(changed).getPort(), static_cast<uint>(2080));

        // The session ends: now the changed preference applies.
        request.onSessionEnded();
        update = request.engineTrafficUpdate(changed);
        QVERIFY(update.has_value());
        QVERIFY(*update == changed);
        QVERIFY(!request.engineTrafficUpdate(changed).has_value());  // applied once
    }
}

void TestFirewallPolicy::testDirectConnectorNeedsItsOwnRules()
{
    using namespace firewall_policy;
    FakeDnsLeakFilterHelper helper;
    auto filter = helper.makeController();
    filter.onConnectRequest(true, false);
    filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    filter.onConnectState(CONNECT_STATE_CONNECTED, true, false);
    // Switch to a direct profile; the hand-over is confirmed.
    filter.onConnectState(CONNECT_STATE_CONNECTING, false, false);
    filter.onConnectRequest(false, true);
    filter.onConnectRequest(false, false);
    QVERIFY(filter.mayStartAttempt(false));
    const DnsLeakFilter engineRules = helper.inPlace;
    QVERIFY(engineRules != DnsLeakFilter::kOff);

    // The connector's own rules cannot be installed: the engine's (permissive for Windscribe and
    // Throne) stay, and the connector must not start its tunnel.
    const DnsLeakFilterResult result = helper.connectorStarts(true);
    QVERIFY(!isDnsLeakFilterInstalled(result));
    QCOMPARE(helper.inPlace, engineRules);
    // When they do go in (or only a permit is missing), it may.
    QVERIFY(isDnsLeakFilterInstalled(DnsLeakFilterResult::kApplied));
    QVERIFY(isDnsLeakFilterInstalled(DnsLeakFilterResult::kIncomplete));
}

void TestFirewallPolicy::testLocationSwitchAppliesNewRequestProxy()
{
    const types::ProxySettings throne(PROXY_OPTION_HTTP, "127.0.0.1", 2080, "", "");
    const types::ProxySettings none;
    RequestProxySettings request;
    // A direct session: the engine's traffic is direct.
    QVERIFY(request.engineTrafficUpdate(none).has_value());
    request.onRequest(none);
    QVERIFY(!request.engineTrafficUpdate(none).has_value());
    // Throne is turned on during the session: held until the session ends...
    QVERIFY(!request.engineTrafficUpdate(throne).has_value());
    // ...but an imported profile is picked now, without a disconnect in between. Accepting the
    // request (connectClickImpl) applies its proxy to the firewall exception and the probes at once.
    request.onRequest(throne);
    const auto update = request.engineTrafficUpdate(throne);
    QVERIFY(update.has_value());
    QVERIFY(*update == throne);
    QVERIFY(update->isProxyEnabled());  // direct probes of imported servers off
}

void TestFirewallPolicy::testConnectedReportedOnlyWithConnectedRules()
{
    using namespace firewall_policy;
    FakeDnsLeakFilterHelper helper;
    auto filter = helper.makeController();
    // Throne on throughout. Connecting: the not-connected rules (Windscribe and Throne may resolve).
    filter.onConnectRequest(true, false);
    filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    QVERIFY(filter.mayStartAttempt(true));
    QCOMPARE(helper.inPlace, DnsLeakFilter::kPermitWindscribeApps);

    // The tunnel is up; Windows rejects the connected rules (twice: the change and one more try).
    helper.answers = {DnsLeakFilterSendResult::kFailed, DnsLeakFilterSendResult::kFailed};
    QVERIFY(!filter.mayReportConnected());  // the engine disconnects with an error instead
    QCOMPARE(helper.inPlace, DnsLeakFilter::kPermitWindscribeApps);
    QCOMPARE(filter.confirmed(), DnsLeakFilter::kPermitWindscribeApps);
    // The engine's error disconnect, firewall on: the not-connected rules stay.
    filter.onConnectState(CONNECT_STATE_DISCONNECTED, true, true);
    QVERIFY(helper.inPlace != DnsLeakFilter::kOff);

    // When they go in, the session may be reported connected, with them in place.
    FakeDnsLeakFilterHelper ok;
    auto filter2 = ok.makeController();
    filter2.onConnectRequest(true, false);
    filter2.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    ok.answers = {DnsLeakFilterSendResult::kFailed};  // first try fails, the second goes in
    QVERIFY(filter2.mayReportConnected());
    QCOMPARE(ok.inPlace, DnsLeakFilter::kBlockAll);
    const int sentBefore = ok.sent.size();
    filter2.onConnectState(CONNECT_STATE_CONNECTED, true, false);
    QCOMPARE(ok.sent.size(), sentBefore);  // nothing more to do

    // A direct session is never held here.
    FakeDnsLeakFilterHelper none;
    auto filter3 = none.makeController();
    filter3.onConnectState(CONNECT_STATE_CONNECTING, false, false);
    QVERIFY(filter3.mayReportConnected());
}

void TestFirewallPolicy::testLostHandOverReplyReclaimsFilter()
{
    using namespace firewall_policy;
    FakeDnsLeakFilterHelper helper;
    auto filter = helper.makeController();
    filter.onConnectRequest(true, false);
    filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    filter.onConnectState(CONNECT_STATE_CONNECTED, true, false);
    filter.onConnectState(CONNECT_STATE_CONNECTING, false, false);
    filter.onConnectRequest(false, true);
    // The helper acts on the hand-over (and on the one more try) but the answers are lost.
    helper.answers = {DnsLeakFilterSendResult::kFailed, DnsLeakFilterSendResult::kFailed};
    filter.onConnectRequest(false, false);
    QVERIFY(!helper.ownership.hasOwner());  // the helper let go, and stopped watching
    QVERIFY(!filter.mayConnect(false));     // the direct attempt is held
    // The engine's error disconnect, firewall on: the engine claims its rules back explicitly.
    filter.onConnectState(CONNECT_STATE_DISCONNECTED, false, true);
    QVERIFY(helper.ownership.hasOwner());
    QVERIFY(helper.ownership.hasOwner() && helper.ownership.owner() == DnsLeakFilterOwner::kProxiedSession);
    QCOMPARE(filter.confirmed(), DnsLeakFilter::kPermitWindscribeApps);
    QVERIFY(helper.inPlace != DnsLeakFilter::kOff);

    // If the claim's answer is lost as well, it is retried until confirmed.
    FakeDnsLeakFilterHelper helper2;
    auto filter2 = helper2.makeController();
    filter2.onConnectRequest(true, false);
    filter2.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    filter2.onConnectState(CONNECT_STATE_CONNECTED, true, false);
    filter2.onConnectState(CONNECT_STATE_CONNECTING, false, false);
    filter2.onConnectRequest(false, true);
    helper2.answers = {DnsLeakFilterSendResult::kFailed, DnsLeakFilterSendResult::kFailed,
                       DnsLeakFilterSendResult::kFailed};
    filter2.onConnectRequest(false, false);
    QVERIFY(!filter2.mayConnect(false));
    filter2.onConnectState(CONNECT_STATE_DISCONNECTED, false, true);
    QVERIFY(!filter2.isBlockConfirmed());
    filter2.onRetry(helper2.retries.last().first);
    QVERIFY(filter2.isBlockConfirmed());
    QVERIFY(helper2.ownership.hasOwner());
    QVERIFY(helper2.ownership.hasOwner() && helper2.ownership.owner() == DnsLeakFilterOwner::kProxiedSession);
}

void TestFirewallPolicy::testSecondFailedHandOverBeforeReclaimKeepsRules()
{
    using namespace firewall_policy;
    FakeDnsLeakFilterHelper helper;
    auto filter = helper.makeController();
    filter.onConnectRequest(true, false);
    filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    filter.onConnectState(CONNECT_STATE_CONNECTED, true, false);
    QVERIFY(helper.ownership.hasOwner() && helper.ownership.owner() == DnsLeakFilterOwner::kProxiedSession);

    // Switch to a direct profile. The helper never gets the hand-over, the one more try, nor the
    // reclaim after the error.
    filter.onConnectState(CONNECT_STATE_CONNECTING, false, false);
    filter.onConnectRequest(false, true);
    helper.dropNext = 3;
    filter.onConnectRequest(false, false);
    QVERIFY(!filter.mayConnect(false));
    filter.onConnectState(CONNECT_STATE_DISCONNECTED, false, true);  // error, firewall on
    QVERIFY(!filter.isBlockConfirmed());                             // the reclaim is pending
    QVERIFY(helper.inPlace != DnsLeakFilter::kOff);

    // The user tries the direct profile again before the reclaim was confirmed; that hand-over is lost
    // too, and the attempt ends with an error again.
    helper.dropNext = 2;
    filter.onConnectState(CONNECT_STATE_CONNECTING, false, false);
    QCOMPARE(filter.wanted(), DnsLeakFilter::kHandedOver);
    QVERIFY(!filter.mayConnect(false));
    filter.onConnectState(CONNECT_STATE_DISCONNECTED, false, true);

    // The rules are still there (as the not-connected ones kept after an error), and the engine has
    // claimed them back.
    QVERIFY(helper.inPlace != DnsLeakFilter::kOff);
    QVERIFY(helper.ownership.hasOwner() && helper.ownership.owner() == DnsLeakFilterOwner::kProxiedSession);
    QVERIFY(isEnginesDnsLeakFilter(filter.wanted()));
    QVERIFY(filter.isBlockConfirmed());
    // The filter was never off at any point.
    QVERIFY(!helper.history.contains(DnsLeakFilter::kOff));
}

void TestFirewallPolicy::testDirectWireGuardOrIkev2AfterProxiedOpenVpn()
{
    // WireGuard (also AmneziaWG) and IKEv2 on Windows enable the filter before starting the tunnel
    // and do not start it unless isDnsLeakFilterInstalled(), like OpenVPN without a proxy. The
    // connector here stands for any of them.
    using namespace firewall_policy;
    const auto proxiedThenSwitch = [](FakeDnsLeakFilterHelper &helper, ProxiedDnsLeakFilter &filter) {
        filter.onConnectRequest(true, false);
        filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
        filter.onConnectState(CONNECT_STATE_CONNECTED, true, false);
        QCOMPARE(helper.inPlace, DnsLeakFilter::kBlockAll);
        filter.onConnectState(CONNECT_STATE_CONNECTING, false, false);
        filter.onConnectRequest(false, true);
    };
    // kFailed: the hand-over went through, but the connector's rules cannot be installed. It does
    // not start; it releases what it took, as its teardown does.
    {
        FakeDnsLeakFilterHelper helper;
        auto filter = helper.makeController();
        proxiedThenSwitch(helper, filter);
        filter.onConnectRequest(false, false);
        QVERIFY(filter.mayStartAttempt(false));
        const DnsLeakFilterResult result = helper.connectorStarts(true);
        QCOMPARE(result, DnsLeakFilterResult::kFailed);
        QVERIFY(!isDnsLeakFilterInstalled(result));
        QVERIFY(helper.inPlace != DnsLeakFilter::kOff);  // nothing changed while it decided not to start
        helper.connectorEnds();
        QVERIFY(!helper.ownership.hasOwner());
    }
    // kIgnored: the connector got there while the engine still held the filter (the hand-over was not
    // through). It does not start; its release is ignored too, so the engine's rules stay.
    {
        FakeDnsLeakFilterHelper helper;
        auto filter = helper.makeController();
        proxiedThenSwitch(helper, filter);
        const DnsLeakFilter engineRules = helper.inPlace;
        const DnsLeakFilterResult result = helper.connectorStarts();
        QCOMPARE(result, DnsLeakFilterResult::kIgnored);
        QVERIFY(!isDnsLeakFilterInstalled(result));
        helper.connectorEnds();
        QCOMPARE(helper.inPlace, engineRules);
        QVERIFY(helper.ownership.hasOwner() && helper.ownership.owner() == DnsLeakFilterOwner::kProxiedSession);
    }
}

void TestFirewallPolicy::testIgnoredConnectorRequestIsNotInstalled()
{
    using namespace firewall_policy;
    FakeDnsLeakFilterHelper helper;
    auto filter = helper.makeController();
    filter.onConnectRequest(true, false);
    filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    QVERIFY(helper.ownership.hasOwner() && helper.ownership.owner() == DnsLeakFilterOwner::kProxiedSession);
    // A direct connector's request while the engine holds the filter is ignored: its rules are not
    // in, and it must not start its tunnel.
    const DnsLeakFilterResult result = helper.connectorStarts();
    QCOMPARE(result, DnsLeakFilterResult::kIgnored);
    QVERIFY(!isDnsLeakFilterInstalled(result));
    QCOMPARE(helper.inPlace, DnsLeakFilter::kPermitWindscribeApps);
}

void TestFirewallPolicy::testFailedBaselineHoldsConnectionDespiteSessionFilter()
{
    using namespace firewall_policy;
    int resends = 0;
    const auto resend = [&resends]() { ++resends; };

    // Automatic / Before Connection: the firewall is turned on before connecting and the helper
    // reports it incomplete (no DNS baseline). The session DNS leak filter goes in fine, but the
    // engine does not connect, nor start an attempt.
    {
        FakeFirewallController controller(false);
        controller.failApply = true;
        controller.firewallOn("", {}, true, true, false, {});
        FakeDnsLeakFilterHelper helper;
        auto filter = helper.makeController();
        filter.onConnectRequest(true, false);
        filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
        QVERIFY(filter.mayConnect(true));
        QVERIFY(!ensureFirewallReady(controller, resend));
        QVERIFY(filter.mayStartAttempt(true));
        QVERIFY(!ensureFirewallReady(controller, resend));
        QVERIFY(resends > 0);
    }
    // Automatic / After Connection: off while connecting (nothing to hold), turned on once the tunnel
    // is up; that activation fails. Checked after it, in the engine's order, it is not reported
    // connected. (Checked before it, as the engine used to, it would have passed.)
    {
        FakeFirewallController controller(false);
        controller.failApply = true;
        QVERIFY(ensureFirewallReady(controller, resend));  // intentionally off while connecting
        const auto action = afterConnected(FIREWALL_MODE_AUTOMATIC, FIREWALL_WHEN_AFTER_CONNECTION,
                                           controller.firewallActualState(), true);
        QCOMPARE(action, AutomaticAction::TurnOn);
        controller.firewallOn("", {}, true, true, true, {});
        QVERIFY(!ensureFirewallReady(controller, resend));
    }
    // The helper's state query fails: wanted on but unknown is not ready (not taken as "off").
    {
        FakeFirewallController controller(false);
        controller.firewallOn("", {}, true, true, false, {});
        controller.failStateQuery = true;
        QVERIFY(!ensureFirewallReady(controller, resend));
    }
    // Complete and on, or meant to be off: ready.
    {
        FakeFirewallController on(false);
        on.firewallOn("", {}, true, true, false, {});
        QVERIFY(ensureFirewallReady(on, resend));
        FakeFirewallController off(false);
        QVERIFY(ensureFirewallReady(off, resend));
        on.firewallOff();
        QVERIFY(ensureFirewallReady(on, resend));
    }
}

void TestFirewallPolicy::testConnectedRetrySendsConnectedRules()
{
    using namespace firewall_policy;
    FirewallExceptions exceptions = makeExceptions(true);
    bool isChanged = false;
    exceptions.setDNSServers({"203.0.113.99"}, isChanged);
    const QSet<QString> connected = exceptions.getIPAddressesForFirewallForConnectedState(true);
    // The not-connected request is told apart by its connected flag and its Windscribe-only DNS list
    // (here the address lists happen to be the same).
    QVERIFY(!exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(false, true).isEmpty());

    FakeFirewallController controller(true);
    // The tunnel is up; the connected-state request is not applied completely the first time.
    controller.failNextApplies = 1;
    applyConnectedState(controller, exceptions, "203.0.113.5", true, true, true);
    QVERIFY(!controller.isFirewallComplete());
    // The check before reporting connected retries with the same connected-state request (the
    // engine's resend for that check), which succeeds.
    const bool isReady = ensureFirewallReady(
        controller, [&]() { applyConnectedState(controller, exceptions, "203.0.113.5", true, true, true); });
    QVERIFY(isReady);
    QCOMPARE(controller.onCalls, 2);
    // What reached the helper last: the connected rules, not the not-connected ones.
    QVERIFY(controller.lastIsVpnConnected);
    QCOMPARE(controller.lastIps, connected);
    QCOMPARE(controller.lastConnectingIp, QString("203.0.113.5"));
    QVERIFY(controller.lastWindscribeOnlyIps.isEmpty());
}

void TestFirewallPolicy::testConnectedReportNeedsConnectedRequest()
{
    using namespace firewall_policy;
    FirewallExceptions exceptions = makeExceptions(true);
    const auto applyConnected = [&](FakeFirewallController &controller) {
        applyConnectedState(controller, exceptions, "203.0.113.5", true, true, true);
    };

    // Always On: the connecting-state rules are in and complete.
    FakeFirewallController controller(false);
    controller.firewallOn(exceptions.connectingIp(), exceptions.getIPAddressesForNotConnectedState(false, true), true, true,
                          false, exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(false, true));
    QVERIFY(controller.isFirewallComplete());
    QVERIFY(!controller.isConnectedStateCommitted());
    const int callsBefore = controller.onCalls;

    // The tunnel is up; the first status read fails. The engine still applies the connected rules,
    // since the firewall is meant to be on.
    controller.failNextStateQueries = 1;
    const bool isApplied = shouldApplyConnectedFirewall(controller.isFirewallWanted(), controller.firewallActualState());
    QVERIFY(isApplied);
    applyConnected(controller);
    QCOMPARE(controller.onCalls, callsBefore + 1);
    QVERIFY(controller.lastIsVpnConnected);
    QVERIFY(ensureConnectedFirewallReady(controller, [&]() { applyConnected(controller); }));

    // Had that apply been skipped (as before), the final check does not accept the complete
    // connecting-state firewall: it sends the connected request, and only then is it ready.
    FakeFirewallController skipped(false);
    skipped.firewallOn(exceptions.connectingIp(), exceptions.getIPAddressesForNotConnectedState(false, true), true, true,
                       false, exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(false, true));
    skipped.failNextStateQueries = 1;
    QVERIFY(!skipped.firewallActualState());  // the read that failed
    QVERIFY(skipped.firewallActualState());   // the next one succeeds
    const int skippedCalls = skipped.onCalls;
    QVERIFY(ensureConnectedFirewallReady(skipped, [&]() { applyConnected(skipped); }));
    QCOMPARE(skipped.onCalls, skippedCalls + 1);
    QVERIFY(skipped.lastIsVpnConnected);
    QCOMPARE(skipped.lastConnectingIp, QString("203.0.113.5"));
    QVERIFY(skipped.lastWindscribeOnlyIps.isEmpty());

    // And if that connected request is not applied completely either: not ready.
    FakeFirewallController failing(false);
    failing.firewallOn(exceptions.connectingIp(), exceptions.getIPAddressesForNotConnectedState(false, true), true, true,
                       false, exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(false, true));
    failing.failApply = true;
    QVERIFY(!ensureConnectedFirewallReady(failing, [&]() { applyConnected(failing); }));
}

void TestFirewallPolicy::testIpv6BlockGatesConnected()
{
    // The IPv6 block (an IPv4-only VPN, native IPv6 on the Wi-Fi, firewall off) must be in before
    // connected is reported: the helper's failure is not just logged.
    int retries = 0;
    const auto retryWorks = [&]() { ++retries; return true; };
    const auto retryFails = [&]() { ++retries; return false; };

    QVERIFY(firewall_policy::ensureStepApplied(true, retryFails));
    QCOMPARE(retries, 0);

    QVERIFY(firewall_policy::ensureStepApplied(false, retryWorks));
    QCOMPARE(retries, 1);

    QVERIFY(!firewall_policy::ensureStepApplied(false, retryFails));
    QCOMPARE(retries, 2);
}

void TestFirewallPolicy::testProxiedSplitTunnelFailureEndsAttemptKeepsSettings()
{
    using firewall_policy::SplitTunnelStartAction;
    // The user's saved split tunneling settings: Exclusive, Throne and its core excluded.
    struct Saved {
        bool isActive = true;
        bool isExclusive = true;
        QStringList apps = {"throne.exe", "sing-box.exe"};
    } saved;
    struct Outcome {
        bool isConnected = false;
        bool isError = false;
    };
    // Engine::onConnectionManagerConnected for a proxied session (built-in or imported OpenVPN TCP
    // profile alike), with the GUI's reaction to splitTunnelingStartFailed (it turns the preference off).
    QStringList appliedApps;
    const auto attempt = [&](bool isHelperApplied) {
        Outcome outcome;
        switch (firewall_policy::splitTunnelStartAction(isHelperApplied, true, saved.isActive, saved.isExclusive)) {
        case SplitTunnelStartAction::kEndAttempt:
            outcome.isError = true;
            return outcome;
        case SplitTunnelStartAction::kWarnAndDisable:
            saved.isActive = false;
            break;
        case SplitTunnelStartAction::kContinue:
            appliedApps = saved.apps;
            break;
        }
        outcome.isConnected = true;
        return outcome;
    };

    // The helper reports failure: not connected, an error, the settings untouched.
    const Outcome failed = attempt(false);
    QVERIFY(!failed.isConnected && failed.isError);
    QVERIFY(saved.isActive && saved.isExclusive);
    QCOMPARE(saved.apps, QStringList({"throne.exe", "sing-box.exe"}));

    // The next attempt succeeds, with the exclusions.
    const Outcome next = attempt(true);
    QVERIFY(next.isConnected && !next.isError);
    QCOMPARE(appliedApps, QStringList({"throne.exe", "sing-box.exe"}));

    // Upstream handling elsewhere: without a proxy, or in Inclusive mode, a failure warns (the GUI then
    // turns split tunneling off) and the connection goes on.
    QVERIFY(firewall_policy::splitTunnelStartAction(false, false, true, true) == SplitTunnelStartAction::kWarnAndDisable);
    QVERIFY(firewall_policy::splitTunnelStartAction(false, true, true, false) == SplitTunnelStartAction::kWarnAndDisable);
    QVERIFY(firewall_policy::splitTunnelStartAction(false, true, false, true) == SplitTunnelStartAction::kWarnAndDisable);
    QVERIFY(firewall_policy::splitTunnelStartAction(true, true, true, true) == SplitTunnelStartAction::kContinue);
}

namespace {
// The Windows helper's split tunneling, as the engine sees it through setSplitTunnelingSettings and
// the report that comes with each sendConnectStatus.
struct FakeSplitTunnelHelper {
    firewall_policy::SplitTunnelState settings;  // what it applies (a fresh one: off, no apps)
    QStringList unidentifiable;                  // programs it cannot identify (they exist)
    int failNextRoutes = 0;                      // attempts whose IP routes cannot be created
    int settingsSent = 0;
    int dropNextSettings = 0;                    // settings lost on the way (the previous ones stay)
    void restart() { settings = firewall_policy::SplitTunnelState(); }
    void setSettings(const firewall_policy::SplitTunnelState &s)
    {
        ++settingsSent;
        if (dropNextSettings > 0) {
            --dropNextSettings;
            return;
        }
        settings = s;
    }
    bool areRoutesIn = true;
    bool sendConnectStatus()  // the status itself applies (and the routes are made)
    {
        areRoutesIn = failNextRoutes == 0;
        if (failNextRoutes > 0) {
            --failNextRoutes;
        }
        return true;
    }
    firewall_policy::SplitTunnelState report() const
    {
        firewall_policy::SplitTunnelState r = settings;
        r.areRoutesApplied = areRoutesIn;
        for (const QString &app : settings.apps) {
            if (unidentifiable.contains(app)) {
                r.areAppsResolved = false;
            }
        }
        return r;
    }
    // The exclusions that have rules.
    QStringList excludedWithRules() const
    {
        QStringList apps;
        for (const QString &app : settings.apps) {
            if (!unidentifiable.contains(app)) {
                apps << app;
            }
        }
        return apps;
    }
};

firewall_policy::SplitTunnelState throneExclusions()
{
    firewall_policy::SplitTunnelState s;
    s.isActive = true;
    s.isExclusive = true;
    s.apps = {"C:/Throne/throne.exe", "C:/Throne/sing-box.exe"};
    s.ips = {"198.51.100.20/32"};  // the VLESS server
    return s;
}

// Engine::onConnectionManagerConnected for a proxied Exclusive session: whether connected is shown.
bool connectedAttempt(FakeSplitTunnelHelper &helper, const firewall_policy::SplitTunnelState &requested)
{
    const bool isApplied = firewall_policy::ensureSplitTunnelConfirmed(
        helper.sendConnectStatus(), requested, [&]() { return helper.report(); },
        [&]() { helper.setSettings(requested); return helper.sendConnectStatus(); });
    return firewall_policy::splitTunnelStartAction(isApplied, true, requested.isActive, requested.isExclusive) ==
           firewall_policy::SplitTunnelStartAction::kContinue;
}
} // namespace

void TestFirewallPolicy::testRestartedHelperSplitTunnelIsReapplied()
{
    const firewall_policy::SplitTunnelState requested = throneExclusions();
    FakeSplitTunnelHelper helper;
    helper.setSettings(requested);

    // The helper restarts between receiving the settings and the connected status: it reports its
    // defaults (and the status applied). The settings are sent again, then confirmed.
    helper.restart();
    QVERIFY(!firewall_policy::isSplitTunnelConfirmed(requested, helper.report()));
    QVERIFY(connectedAttempt(helper, requested));
    QCOMPARE(helper.settingsSent, 2);
    QCOMPARE(helper.excludedWithRules(), requested.apps);

    // Settings in place from the start: no resend.
    QVERIFY(connectedAttempt(helper, requested));
    QCOMPARE(helper.settingsSent, 2);

    // A helper that keeps losing them (it restarts again during the resend): not connected.
    struct Restarting : FakeSplitTunnelHelper {
        bool sendConnectStatus() { restart(); return true; }
    } restarting;
    const bool isApplied = firewall_policy::ensureSplitTunnelConfirmed(
        restarting.sendConnectStatus(), requested, [&]() { return restarting.report(); },
        [&]() { restarting.setSettings(requested); return restarting.sendConnectStatus(); });
    QVERIFY(!isApplied);
}

void TestFirewallPolicy::testUnresolvedExcludedAppIsNotConfirmed()
{
    // throne.exe is identified, sing-box.exe (the core that reaches the VLESS server) is not.
    const firewall_policy::SplitTunnelState requested = throneExclusions();
    FakeSplitTunnelHelper helper;
    helper.setSettings(requested);
    helper.unidentifiable = {"C:/Throne/sing-box.exe"};
    QVERIFY(!connectedAttempt(helper, requested));  // the resend does not help: the attempt ends
    QCOMPARE(helper.excludedWithRules(), QStringList({"C:/Throne/throne.exe"}));
    QCOMPARE(requested.apps.size(), 2);  // the saved exclusions are untouched

    // The next attempt, once it can be identified, uses both exclusions.
    helper.unidentifiable.clear();
    QVERIFY(connectedAttempt(helper, requested));
    QCOMPARE(helper.excludedWithRules(), requested.apps);
}

void TestFirewallPolicy::testChangedVlessIpIsConfirmed()
{
    // The VLESS server moves; only its IP exclusion changes, the executables stay the same.
    FakeSplitTunnelHelper helper;
    helper.setSettings(throneExclusions());
    firewall_policy::SplitTunnelState requested = throneExclusions();
    requested.ips = {"203.0.113.40/32"};

    // The helper still has the previous list: the first stale report makes the engine send the
    // settings again, and it then reports the new address.
    helper.dropNextSettings = 1;
    helper.setSettings(requested);
    QVERIFY(!firewall_policy::isSplitTunnelConfirmed(requested, helper.report()));
    QVERIFY(connectedAttempt(helper, requested));
    QCOMPARE(helper.report().ips, QStringList({"203.0.113.40/32"}));

    // Stale again after the resend: the attempt ends.
    requested.ips = {"203.0.113.41/32"};
    helper.dropNextSettings = 2;
    helper.setSettings(requested);
    QVERIFY(!connectedAttempt(helper, requested));
    QCOMPARE(helper.report().ips, QStringList({"203.0.113.40/32"}));

    // The same for a hostname exclusion.
    firewall_policy::SplitTunnelState withHost = throneExclusions();
    withHost.hosts = {"vless.example.net"};
    QVERIFY(!firewall_policy::isSplitTunnelConfirmed(withHost, throneExclusions()));
}

void TestFirewallPolicy::testMissingVlessRouteIsNotConfirmed()
{
    // The VLESS IP is in the helper's settings, but Windows refused its route: resent once.
    const firewall_policy::SplitTunnelState requested = throneExclusions();
    FakeSplitTunnelHelper helper;
    helper.setSettings(requested);
    helper.failNextRoutes = 1;
    QVERIFY(connectedAttempt(helper, requested));
    QCOMPARE(helper.settingsSent, 2);

    // Refused again after the resend: the attempt ends (retryable), the settings kept.
    helper.failNextRoutes = 2;
    QVERIFY(!connectedAttempt(helper, requested));
    QCOMPARE(helper.settings.ips, requested.ips);
}

QTEST_MAIN(TestFirewallPolicy)

void TestFirewallPolicy::testInvalidProxyKeepsProxiedExceptions()
{
    // A selected proxy whose settings are invalid stays "a proxy is set" for the firewall: the API hosts
    // and ping targets are not opened as if there were no proxy. Its address (no IP) is not permitted.
    for (PROXY_OPTION option : {PROXY_OPTION_HTTP, PROXY_OPTION_SOCKS}) {
        FirewallExceptions exceptions = makeExceptions(false);
        exceptions.setProxyIP(types::ProxySettings(option, "not-an-ip", 2080, "", ""));
        QVERIFY(exceptions.isProxySet());
        const QSet<QString> ips = exceptions.getIPAddressesForNotConnectedState(false, true);
        QVERIFY(ips.contains("127.0.0.1"));
        QVERIFY(!ips.contains("not-an-ip"));
        QVERIFY(!ips.contains(""));
        QVERIFY(!ips.contains("104.20.0.1"));
        QVERIFY(!ips.contains("185.1.1.1"));
        QVERIFY(!exceptions.getIPAddressesForFirewall().contains("not-an-ip"));
        QVERIFY(!exceptions.getIPAddressesForFirewallForConnectedState(true).contains("not-an-ip"));
        QVERIFY(exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(false, true).isEmpty());

        // a valid port but bad credentials: the address is an IP but the proxy is unusable
        exceptions.setProxyIP(types::ProxySettings(option, "127.0.0.2", 2080, "", QString(300, 'x')));
        QVERIFY(exceptions.isProxySet());
        QVERIFY(!exceptions.getIPAddressesForNotConnectedState(false, true).contains("127.0.0.2"));

        // turning the proxy off returns to the list without a proxy: more addresses, for Windscribe's programs only
        exceptions.setProxyIP(types::ProxySettings());
        QVERIFY(!exceptions.isProxySet());
        QCOMPARE(exceptions.getIPAddressesForNotConnectedState(false, true), QSet<QString>{"127.0.0.1"});
        QVERIFY(exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(false, true).contains("104.20.0.1"));
    }
}

void TestFirewallPolicy::testSocksProxyExceptions()
{
    FirewallExceptions exceptions = makeExceptions(false);
    exceptions.setProxyIP(types::ProxySettings(PROXY_OPTION_SOCKS, "192.168.1.20", 1080, "", ""));
    QVERIFY(exceptions.isProxySet());
    const QSet<QString> ips = exceptions.getIPAddressesForNotConnectedState(false, true);
    QVERIFY(ips.contains("192.168.1.20"));
    QVERIFY(!ips.contains("104.20.0.1"));
    QVERIFY(exceptions.getIPAddressesForFirewallForConnectedState(true).contains("192.168.1.20"));
}

void TestFirewallPolicy::testCustomRemoteExceptionFollowsProxyAndConfig()
{
    // Review of a6ffaec0, F6 finding 2, with the real FirewallExceptions: an advanced-parameters remote
    // hostname resolved during a direct connection must not stay permitted once a proxy is selected,
    // the remote is removed or changed, or its lookup fails.
    using firewall_policy::CustomRemoteException;
    using firewall_policy::customRemoteException;
    const QString host = QStringLiteral("vpn.example.com");
    const QString resolvedIp = QStringLiteral("203.0.113.7");
    int lookups = 0;
    QString nextLookup = resolvedIp;
    const std::function<QString()> resolve = [&]() {
        ++lookups;
        return nextLookup;
    };
    FirewallExceptions exceptions = makeExceptions(false);
    CustomRemoteException current;
    // One reconciliation as the engine does it: compute, store, apply; true if the exceptions changed.
    const auto reconcile = [&](const QString &h, bool isIp, bool isDomain, bool isProxy, bool atConnect) {
        current = customRemoteException(h, isIp, isDomain, isProxy, current, atConnect ? &resolve : nullptr);
        bool isChanged = false;
        exceptions.setCustomRemoteIp(current.ip, isChanged);
        return isChanged;
    };
    // A session that uses the remote is under way throughout: on Windows only then is there a permit.
    bool isTransportChanged = false;
    exceptions.setCustomRemoteTransport(true, 1194, 17, isTransportChanged);
    QVERIFY(isTransportChanged);
    const auto isPermitted = [&](const QString &ip) {
        const bool isInLists = exceptions.getIPAddressesForFirewall().contains(ip) ||
                               exceptions.getIPAddressesForFirewallForConnectedState(false).contains(ip) ||
                               exceptions.getIPAddressesForNotConnectedState(false, false).contains(ip) ||
                               exceptions.getIPAddressesForNotConnectedState(true, false).contains(ip);
        const bool isScoped = exceptions.getScopedEndpoints(false, false).customRemoteIp == ip ||
                              exceptions.getScopedEndpoints(true, false).customRemoteIp == ip ||
                              exceptions.getScopedEndpoints(false, true).customRemoteIp == ip;
        // Never for every program on Windows, and the two platforms agree on when there is a permit at all.
        return exceptions.getIPAddressesForNotConnectedState(false, true).contains(ip) ||
               exceptions.getIPAddressesForNotConnectedState(true, true).contains(ip) ||
               exceptions.getIPAddressesForFirewallForConnectedState(true).contains(ip) || isInLists != isScoped
            ? throw std::runtime_error("the remote is open to every program, or the platforms differ") : isScoped;
    };

    // Direct connection: resolved and permitted (direct-mode behaviour kept).
    QVERIFY(reconcile(host, false, true, false, true));
    QCOMPARE(lookups, 1);
    QVERIFY(isPermitted(resolvedIp));
    // The connection ends; nothing changes without a reason.
    QVERIFY(!reconcile(host, false, true, false, false));
    QVERIFY(isPermitted(resolvedIp));

    // HTTP, then SOCKS5 selected: removed at once (the engine refreshes the firewall), no lookup.
    for (const PROXY_OPTION option : {PROXY_OPTION_HTTP, PROXY_OPTION_SOCKS}) {
        const int lookupsBefore = lookups;
        exceptions.setProxyIP(types::ProxySettings(option, "127.0.0.1", 2080, "", ""));
        QVERIFY(reconcile(host, false, true, true, false));
        QVERIFY(!isPermitted(resolvedIp));
        // The next connect through the proxy looks nothing up and adds nothing.
        QVERIFY(!reconcile(host, false, true, true, true));
        QCOMPARE(lookups, lookupsBefore);
        QVERIFY(!isPermitted(resolvedIp));
        // Proxy off again: nothing until the next direct connect resolves it.
        exceptions.setProxyIP(types::ProxySettings());
        QVERIFY(!reconcile(host, false, true, false, false));
        QVERIFY(!isPermitted(resolvedIp));
        QVERIFY(reconcile(host, false, true, false, true));
        QVERIFY(isPermitted(resolvedIp));
    }

    // Remote removed from the advanced parameters.
    QVERIFY(reconcile(QString(), false, false, false, false));
    QVERIFY(!isPermitted(resolvedIp));
    // Remote changed to another host: the old address is not kept for it.
    QVERIFY(reconcile(host, false, true, false, true));
    QVERIFY(reconcile(QStringLiteral("other.example.com"), false, true, false, false));
    QVERIFY(!isPermitted(resolvedIp));
    // A failed lookup leaves none (before: the previous address stayed).
    QVERIFY(reconcile(host, false, true, false, true));
    nextLookup.clear();
    QVERIFY(reconcile(host, false, true, false, true));
    QVERIFY(!isPermitted(resolvedIp));
    // A literal IP is permitted without a proxy, without a lookup.
    const int before = lookups;
    QVERIFY(reconcile(QStringLiteral("198.51.100.4"), true, false, false, true));
    QCOMPARE(lookups, before);
    QVERIFY(isPermitted(QStringLiteral("198.51.100.4")));
}

void TestFirewallPolicy::testProxyChangePublishesNoObsoleteRemote()
{
    // Review of 65da80a1, F6 finding 2: Engine::applyEngineTrafficProxy goes through
    // applyExceptionChanges. Every refresh it emits is recorded: none may combine the new proxy with
    // the obsolete hostname exception.
    using firewall_policy::CustomRemoteException;
    using firewall_policy::customRemoteException;
    const QString host = QStringLiteral("vpn.example.com");
    const QString oldIp = QStringLiteral("203.0.113.7");
    const QString literal = QStringLiteral("198.51.100.4");
    const std::function<QString()> resolve = [&]() { return oldIp; };
    FirewallExceptions exceptions = makeExceptions(false);
    bool isTransportChanged = false;
    exceptions.setCustomRemoteTransport(true, 1194, 17, isTransportChanged);
    struct Snapshot
    {
        QSet<QString> all, connected, notConnected, notConnectedPlus;
        QString scopedRemote;
    };
    QList<Snapshot> refreshes;
    const auto refresh = [&]() {
        refreshes << Snapshot{exceptions.getIPAddressesForFirewall(), exceptions.getIPAddressesForFirewallForConnectedState(true),
                              exceptions.getIPAddressesForNotConnectedState(false, true),
                              exceptions.getIPAddressesForNotConnectedState(true, true),
                              exceptions.getScopedEndpoints(false, false).customRemoteIp};
    };
    const auto contains = [](const Snapshot &s, const QString &ip) {
        return s.all.contains(ip) || s.connected.contains(ip) || s.notConnected.contains(ip) || s.notConnectedPlus.contains(ip) ||
               s.scopedRemote == ip;
    };

    // Direct state: the resolved remote is permitted.
    CustomRemoteException current = customRemoteException(host, false, true, false, {}, &resolve);
    QVERIFY(firewall_policy::applyExceptionChanges(exceptions, nullptr, current.ip, refresh));
    QCOMPARE(refreshes.size(), 1);
    QVERIFY(contains(refreshes.last(), oldIp));

    for (const PROXY_OPTION option : {PROXY_OPTION_HTTP, PROXY_OPTION_SOCKS}) {
        // The proxy is selected: one refresh, already without the old remote, with the proxy.
        refreshes.clear();
        const types::ProxySettings proxy(option, "127.0.0.1", 2080, "", "");
        current = customRemoteException(host, false, true, true, current, nullptr);
        QVERIFY(firewall_policy::applyExceptionChanges(exceptions, &proxy, current.ip, refresh));
        QCOMPARE(refreshes.size(), 1);
        QVERIFY(!contains(refreshes.first(), oldIp));
        QVERIFY(refreshes.first().notConnected.contains(QStringLiteral("127.0.0.1")));
        // Nothing changed: no refresh.
        QVERIFY(!firewall_policy::applyExceptionChanges(exceptions, nullptr, current.ip, refresh));
        QCOMPARE(refreshes.size(), 1);
        // Back to direct (the next direct connect resolves it again).
        const types::ProxySettings none;
        current = customRemoteException(host, false, true, false, current, nullptr);
        QVERIFY(firewall_policy::applyExceptionChanges(exceptions, &none, current.ip, refresh));
        QVERIFY(!contains(refreshes.last(), oldIp));
        current = customRemoteException(host, false, true, false, current, &resolve);
        QVERIFY(firewall_policy::applyExceptionChanges(exceptions, nullptr, current.ip, refresh));
        QVERIFY(contains(refreshes.last(), oldIp));
    }

    // A literal IP remote goes with the proxy's arrival too: the server is reached only through it.
    refreshes.clear();
    current = customRemoteException(literal, true, false, false, current, &resolve);
    QVERIFY(firewall_policy::applyExceptionChanges(exceptions, nullptr, current.ip, refresh));
    const types::ProxySettings proxy(PROXY_OPTION_SOCKS, "127.0.0.1", 2080, "", "");
    current = customRemoteException(literal, true, false, true, current, nullptr);
    QVERIFY(firewall_policy::applyExceptionChanges(exceptions, &proxy, current.ip, refresh));
    for (const Snapshot &s : refreshes) {
        QVERIFY(!contains(s, oldIp));
    }
    QCOMPARE(refreshes.size(), 2);
    QVERIFY(contains(refreshes.first(), literal));
    QVERIFY(!contains(refreshes.last(), literal));
}

void TestFirewallPolicy::testProxiedSessionHasNoServerException()
{
    // T0, finding 6: a session through the proxy kept a direct permit for the VPN server, for the system's
    // service host among others.
    using firewall_policy::serverExceptionIp;
    const QString server = QStringLiteral("203.0.113.5");
    QCOMPARE(serverExceptionIp(false, server), server);
    QCOMPARE(serverExceptionIp(true, server), QString());
    QCOMPARE(serverExceptionIp(false, QString()), QString());

    FakeFirewallController controller(true);
    FirewallExceptions exceptions = makeExceptions(true);
    bool isChanged = false;
    exceptions.setConnectingIp(serverExceptionIp(true, server), isChanged);
    firewall_policy::applyConnectedState(controller, exceptions, serverExceptionIp(true, server), false, true, true);
    QCOMPARE(controller.lastConnectingIp, QString());
    QVERIFY(!controller.lastIps.contains(server));

    // The advanced-parameters remote, a literal address included.
    using firewall_policy::customRemoteException;
    QCOMPARE(customRemoteException(server, true, false, true, {}, nullptr).ip, QString());
    QCOMPARE(customRemoteException(server, true, false, false, {}, nullptr).ip, server);

    // The reserved range (T0, finding 7): never an exception, with or without a proxy.
    for (const QString &address : {QStringLiteral("10.255.255.0"), QStringLiteral("10.255.255.1"), QStringLiteral("10.255.255.255"),
                                   QStringLiteral("::ffff:10.255.255.1")}) {
        QVERIFY2(firewall_policy::isReservedEndpoint(address), qPrintable(address));
        QCOMPARE(serverExceptionIp(false, address), QString());
        QCOMPARE(customRemoteException(address, true, false, false, {}, nullptr).ip, QString());
    }
    for (const QString &address : {QStringLiteral("10.255.254.255"), QStringLiteral("11.0.0.0"), QStringLiteral("10.0.0.1"), server,
                                   QStringLiteral("vpn.example.com"), QStringLiteral("2001:db8::1"), QString()}) {
        QVERIFY2(!firewall_policy::isReservedEndpoint(address), qPrintable(address));
    }
}

void TestFirewallPolicy::testProxyEndpointForTheFirewall()
{
    FirewallExceptions exceptions;
    bool isChanged = false;
    const auto now = [&exceptions]() { return exceptions.getScopedEndpoints(false, false); };
    QVERIFY(now() == ScopedEndpoints());
    exceptions.setProxyIP(types::ProxySettings(PROXY_OPTION_HTTP, "192.168.1.20", 8080, "", ""));
    QCOMPARE(now().proxyIp, QStringLiteral("192.168.1.20"));
    QCOMPARE(now().proxyPort, 8080u);
    // The UDP relay of a SOCKS5 proxy has a port of its own, known only once the proxy has opened it.
    exceptions.setProxyIP(types::ProxySettings(PROXY_OPTION_SOCKS, "192.168.1.20", 1080, "", ""));
    QCOMPARE(now().proxyPort, 1080u);
    QCOMPARE(now().proxyRelayPort, 0u);
    exceptions.setSocksRelayPort(50123, isChanged);
    QVERIFY(isChanged);
    QCOMPARE(now().proxyRelayPort, 50123u);
    exceptions.setSocksRelayPort(50123, isChanged);
    QVERIFY(!isChanged);
    // The same proxy set again keeps it; another one, or none, does not inherit it.
    exceptions.setProxyIP(types::ProxySettings(PROXY_OPTION_SOCKS, "192.168.1.20", 1080, "", ""));
    QCOMPARE(now().proxyRelayPort, 50123u);
    exceptions.setProxyIP(types::ProxySettings(PROXY_OPTION_SOCKS, "192.168.1.21", 1080, "", ""));
    QCOMPARE(now().proxyRelayPort, 0u);
    exceptions.setSocksRelayPort(50123, isChanged);
    exceptions.setProxyIP(types::ProxySettings());
    QVERIFY(now() == ScopedEndpoints());
}

void TestFirewallPolicy::testScopedEndpointsNameNoDnsServerButTheLookups()
{
    // Review of c1c32a43, finding 4: everything that can be a general exception, all private.
    FirewallExceptions exceptions;
    bool isChanged = false;
    exceptions.setDnsPolicy(DNS_TYPE_OS_DEFAULT);
    exceptions.setProxyIP(types::ProxySettings(PROXY_OPTION_SOCKS, "192.168.77.20", 1080, "", ""));
    exceptions.setCustomRemoteIp("192.168.77.30", isChanged);
    exceptions.setConnectingIp("192.168.77.31", isChanged);
    exceptions.setHostIPs({"192.168.77.32"});
    exceptions.setLocationsPingIps({"192.168.77.33"});
    exceptions.setCustomConfigPingIps({"192.168.77.34"});
    exceptions.setDNSServers({"192.168.77.35"}, isChanged);  // the tunnel's own
    QVERIFY(exceptions.getScopedEndpoints(false, false).dnsServers.isEmpty());  // no lookup

    exceptions.setHostnameLookup(true, isChanged);
    QVERIFY(isChanged);
    for (const bool isProxied : {true, false}) {
        if (!isProxied) {
            exceptions.setProxyIP(types::ProxySettings());
        }
        for (const QString &server : exceptions.getScopedEndpoints(false, false).dnsServers) {
            QVERIFY2(!server.startsWith("192.168.77."), qPrintable(server));
        }
    }
    // The DNS policy's servers are public ones: ordinary exceptions, not named here.
    exceptions.setDnsPolicy(DNS_TYPE_CLOUDFLARE);
    QVERIFY(exceptions.getScopedEndpoints(false, false).dnsServers.isEmpty());
}

void TestFirewallPolicy::testScopedEndpointsEndWithTheConnection()
{
    FirewallExceptions exceptions = makeExceptions(false);
    bool isChanged = false;
    const auto connect = [&]() {
        exceptions.setConnectingIp("192.168.1.30", isChanged);
        exceptions.setServerTransport(1194, 17, isChanged);
        exceptions.setSocksRelayPort(50123, isChanged);
        exceptions.setHostnameLookup(true, isChanged);
    };
    connect();
    FakeFirewallController controller(true);
    firewall_policy::applyConnectedState(controller, exceptions, "192.168.1.30", false, true, true);
    QCOMPARE(controller.scopedEndpoints().serverPort, 1194u);
    QCOMPARE(controller.scopedEndpoints().serverProtocol, 17u);
    QCOMPARE(controller.scopedEndpoints().proxyRelayPort, 50123u);
    QVERIFY(controller.scopedEndpoints().dnsServers.isEmpty());

    firewall_policy::leaveConnection(controller, exceptions, []() { return QSet<QString>(); }, []() { return QSet<QString>(); }, false, true);
    QVERIFY(controller.scopedEndpoints() == ScopedEndpoints());
    exceptions.setHostnameLookup(true, isChanged);
    QVERIFY(isChanged);  // it had been ended too
}

void TestFirewallPolicy::testLookupDnsServers()
{
    using firewall_policy::lookupDnsServers;
    const QSet<QString> policy = {"192.168.1.1", "8.8.8.8", "fd00::1", "10.255.255.2", "127.0.0.1", "172.32.0.1", "::ffff:10.0.0.1", ""};
    QCOMPARE(lookupDnsServers(policy, true, false, false), QSet<QString>({"192.168.1.1", "fd00::1", "::ffff:10.0.0.1"}));
    QVERIFY(lookupDnsServers(policy, false, false, false).isEmpty());  // before and after the lookup
    QVERIFY(lookupDnsServers(policy, true, true, false).isEmpty());    // connected
    QVERIFY(lookupDnsServers(policy, true, false, true).isEmpty());    // Always On+
}

void TestFirewallPolicy::testServerTransport()
{
    using P = types::Protocol;
    const auto is = [](P protocol, uint port, const QString &profile, const QString &extra, uint wantedPort, uint wantedProtocol) {
        const auto t = firewall_policy::serverTransport(protocol, port, profile, extra);
        return t.port == wantedPort && t.protocol == wantedProtocol;
    };
    const QString profile = "client\ndev tun\nremote 192.168.1.30 1194 udp\nport 1194\n";
    QVERIFY(is(P::OPENVPN_UDP, 1194, profile, "", 1194, 17));
    QVERIFY(is(P::OPENVPN_TCP, 443, profile, "", 443, 6));
    QVERIFY(is(P::WIREGUARD, 51820, "", "remote 192.168.1.40\n", 51820, 17));  // that is OpenVPN's
    QVERIFY(is(P::OPENVPN_UDP, 0, "", "", 0, 17));
    // The port the profile sets apart from its remote line.
    QVERIFY(is(P::OPENVPN_UDP, 1194, profile + "\t rport 1200\n", "", 0, 17));
    QVERIFY(is(P::OPENVPN_UDP, 1194, profile + "# rport 1200\n", "", 1194, 17));
    // The advanced parameters replace what the profile says; others of theirs do not matter.
    for (const char *line : {"remote 192.168.1.40 80", "port 80", "rport 80", "PROTO tcp"}) {
        QVERIFY2(is(P::OPENVPN_UDP, 1194, profile, QString("mssfix 1300\n%1\n").arg(line), 0, 0), line);
    }
    QVERIFY(is(P::OPENVPN_UDP, 1194, profile, "mssfix 1300\n", 1194, 17));
    // Not certain what they use, or more than one port.
    QVERIFY(is(P::IKEV2, 500, "", "", 0, 0));
    QVERIFY(is(P::UNINITIALIZED, 1194, "", "", 0, 0));
}

void TestFirewallPolicy::testRelayPortToPermit()
{
    using firewall_policy::relayPortToPermit;
    QCOMPARE(relayPortToPermit("192.168.1.20", "192.168.1.20", 50123), 50123u);  // not the proxy's own port
    QCOMPARE(relayPortToPermit("192.168.1.20", "192.168.1.21", 50123), 0u);      // another machine
    QCOMPARE(relayPortToPermit("192.168.1.20", "", 0), 0u);                      // a new attempt
    // Loopback and public addresses have their permits already.
    QCOMPARE(relayPortToPermit("127.0.0.1", "127.0.0.1", 50123), 0u);
    QCOMPARE(relayPortToPermit("127.0.0.1", "192.168.1.20", 50123), 0u);
    QCOMPARE(relayPortToPermit("203.0.113.5", "203.0.113.5", 50123), 0u);
    QCOMPARE(relayPortToPermit("10.255.255.4", "10.255.255.4", 50123), 0u);
    QCOMPARE(relayPortToPermit("", "192.168.1.20", 50123), 0u);
}

void TestFirewallPolicy::testCliDisconnectIgnoresLoginState()
{
    // Before: refused with "not logged in" while a connection was up (run #29, invalid proxy).
    QVERIFY(cli_disconnect::decide(false, false) == cli_disconnect::Action::kSendDisconnect);
    QVERIFY(cli_disconnect::decide(true, false) == cli_disconnect::Action::kSendDisconnect);
    QVERIFY(cli_disconnect::decide(false, true) == cli_disconnect::Action::kAlreadyDisconnected);
    QVERIFY(cli_disconnect::decide(true, true) == cli_disconnect::Action::kAlreadyDisconnected);
}

void TestFirewallPolicy::testCliAlreadyDisconnectedExplainsFirewall()
{
    // Phase 2.1 F4: after a connection error the firewall stays on; "disconnect" must not imply
    // that direct connectivity is back, and says how to get it (it never turns the firewall off).
    using cli_disconnect::alreadyDisconnectedMessage;
    const QString confirmed;  // protectionStateString(0)
    QCOMPARE(alreadyDisconnectedMessage(false, false, false, false, confirmed), QStringLiteral("Already disconnected"));
    const QString on = alreadyDisconnectedMessage(true, false, false, false, confirmed);
    QVERIFY(on.contains(QStringLiteral("firewall is still on")));
    QVERIFY(on.contains(QStringLiteral("windscribe-cli firewall off")));
    const QString alwaysOn = alreadyDisconnectedMessage(true, false, false, true, confirmed);
    QVERIFY(alwaysOn.contains(QStringLiteral("firewall is still on")));
    QVERIFY(alwaysOn.contains(QStringLiteral("Always On")));
    QVERIFY(!alwaysOn.contains(QStringLiteral("firewall off\"")));  // the CLI refuses that while always on

    // Review of a6ffaec0, finding 7: the same semantics as "status". While the helper's protection is
    // restoring or not confirmed after a service restart, nothing is claimed about the firewall.
    for (const QString &protection : {QStringLiteral("Restoring after a service restart (not confirmed)"),
                                      QStringLiteral("Not confirmed after a service restart")}) {
        for (const bool isOn : {true, false}) {
            const QString m = alreadyDisconnectedMessage(isOn, false, false, false, protection);
            QVERIFY(m.contains(QStringLiteral("not confirmed")));
            QVERIFY(m.contains(protection));
            QVERIFY(!m.contains(QStringLiteral("still on")));
            QVERIFY(!m.contains(QStringLiteral("stays blocked")));
            QVERIFY(!m.contains(QStringLiteral("firewall off")));
        }
    }
    // An off requested, not confirmed: not reported as done (before: plain "Already disconnected").
    const QString offPending = alreadyDisconnectedMessage(true, true, false, false, confirmed);
    QVERIFY(offPending.contains(QStringLiteral("Firewall off was requested")));
    QVERIFY(offPending.contains(QStringLiteral("not confirmed")));
    QVERIFY(offPending.contains(QStringLiteral("may still be blocked")));
    // An on requested, not confirmed: not claimed as on, nor as plain off.
    const QString onPending = alreadyDisconnectedMessage(false, false, true, false, confirmed);
    QVERIFY(onPending.contains(QStringLiteral("Firewall on was requested")));
    QVERIFY(!onPending.contains(QStringLiteral("still on")));
    // Review of 65da80a1, finding 4: confirmed on, an unconfirmed off, then another on: the last
    // established state is still on, but it is not claimed.
    const QString onPendingAfterOn = alreadyDisconnectedMessage(true, false, true, false, confirmed);
    QVERIFY(onPendingAfterOn.contains(QStringLiteral("Firewall on was requested")));
    QVERIFY(onPendingAfterOn.contains(QStringLiteral("not confirmed")));
    QVERIFY(!onPendingAfterOn.contains(QStringLiteral("still on")));
    QVERIFY(!onPendingAfterOn.contains(QStringLiteral("stays blocked")));
    QCOMPARE(alreadyDisconnectedMessage(true, false, true, true, confirmed), onPendingAfterOn);
}

void TestFirewallPolicy::testAlwaysOnAsksBeforeTurningOn()
{
    // Phase 2.1 F5: entering an Always On mode (which blocks remote access while the VPN is down)
    // asks first; leaving it, or moving between the two Always On modes, does not.
    const auto settings = [](FIREWALL_MODE mode) {
        types::FirewallSettings s;
        s.mode = mode;
        return s;
    };
    using FS = types::FirewallSettings;
    QVERIFY(FS::needsAlwaysOnConfirmation(settings(FIREWALL_MODE_AUTOMATIC), settings(FIREWALL_MODE_ALWAYS_ON)));
    QVERIFY(FS::needsAlwaysOnConfirmation(settings(FIREWALL_MODE_MANUAL), settings(FIREWALL_MODE_ALWAYS_ON)));
    QVERIFY(FS::needsAlwaysOnConfirmation(settings(FIREWALL_MODE_AUTOMATIC), settings(FIREWALL_MODE_ALWAYS_ON_PLUS)));
    QVERIFY(FS::needsAlwaysOnConfirmation(settings(FIREWALL_MODE_MANUAL), settings(FIREWALL_MODE_ALWAYS_ON_PLUS)));
    QVERIFY(!FS::needsAlwaysOnConfirmation(settings(FIREWALL_MODE_ALWAYS_ON), settings(FIREWALL_MODE_ALWAYS_ON_PLUS)));
    QVERIFY(!FS::needsAlwaysOnConfirmation(settings(FIREWALL_MODE_ALWAYS_ON_PLUS), settings(FIREWALL_MODE_ALWAYS_ON)));
    QVERIFY(!FS::needsAlwaysOnConfirmation(settings(FIREWALL_MODE_ALWAYS_ON), settings(FIREWALL_MODE_AUTOMATIC)));
    QVERIFY(!FS::needsAlwaysOnConfirmation(settings(FIREWALL_MODE_AUTOMATIC), settings(FIREWALL_MODE_MANUAL)));
    QVERIFY(!FS::needsAlwaysOnConfirmation(settings(FIREWALL_MODE_ALWAYS_ON), settings(FIREWALL_MODE_ALWAYS_ON)));
}

void TestFirewallPolicy::testAlwaysOnConfirmationKeepsRequestedMode()
{
    // Review of a6ffaec0, finding 3: the control emits its own settings member by reference through a
    // Qt signal, and showing the saved mode again overwrites that member before the confirmation is
    // built. The confirmation must still apply the requested mode.
    const auto settings = [](FIREWALL_MODE mode) {
        types::FirewallSettings s;
        s.mode = mode;
        return s;
    };
    enum class Answer { kAccept, kCancel, kDismiss };
    struct Run
    {
        types::FirewallSettings control;  // the control's member (FirewallGroup::settings_)
        QList<types::FirewallSettings> applied;
        int asked = 0;
        int cautions = 0;
        bool isPlusText = false;
    };
    const auto run = [&](FIREWALL_MODE savedMode, FIREWALL_MODE requestedMode, Answer answer) {
        Run r;
        const types::FirewallSettings saved = settings(savedMode);
        always_on_confirmation::Actions actions;
        actions.resetControl = [&r](const types::FirewallSettings &s) { r.control = s; };
        actions.askConfirmation = [&r, answer](bool isPlus, std::function<void()> accept) {
            ++r.asked;
            r.isPlusText = isPlus;
            if (answer == Answer::kAccept) {
                accept();
            }
            // kCancel and kDismiss: the dialog runs no handler.
        };
        actions.showPlusCaution = [&r]() { ++r.cautions; };
        actions.apply = [&r](const types::FirewallSettings &s) { r.applied << s; };
        const auto conn = connect(this, &TestFirewallPolicy::controlChanged, this,
                                  [&](const types::FirewallSettings &fm) { always_on_confirmation::onUserChange(fm, saved, actions); },
                                  Qt::DirectConnection);
        r.control = settings(requestedMode);  // the user picked it in the control
        emit controlChanged(r.control);
        disconnect(conn);
        return r;
    };

    for (const FIREWALL_MODE from : {FIREWALL_MODE_AUTOMATIC, FIREWALL_MODE_MANUAL}) {
        for (const FIREWALL_MODE to : {FIREWALL_MODE_ALWAYS_ON, FIREWALL_MODE_ALWAYS_ON_PLUS}) {
            const bool isPlus = to == FIREWALL_MODE_ALWAYS_ON_PLUS;
            // Accept: exactly the requested mode is applied, once.
            Run accepted = run(from, to, Answer::kAccept);
            QCOMPARE(accepted.asked, 1);
            QCOMPARE(accepted.isPlusText, isPlus);
            QCOMPARE(accepted.applied.size(), 1);
            QCOMPARE(accepted.applied.first().mode, to);
            QCOMPARE(accepted.cautions, 0);
            // Cancel and dismissal: nothing applied, the control shows the saved mode.
            for (const Answer answer : {Answer::kCancel, Answer::kDismiss}) {
                Run declined = run(from, to, answer);
                QCOMPARE(declined.asked, 1);
                QVERIFY(declined.applied.isEmpty());
                QCOMPARE(declined.control.mode, from);
            }
        }
    }
    // Between the two Always On modes: no confirmation; Always On+ keeps its caution.
    Run toPlus = run(FIREWALL_MODE_ALWAYS_ON, FIREWALL_MODE_ALWAYS_ON_PLUS, Answer::kCancel);
    QCOMPARE(toPlus.asked, 0);
    QCOMPARE(toPlus.cautions, 1);
    QCOMPARE(toPlus.applied.size(), 1);
    QCOMPARE(toPlus.applied.first().mode, FIREWALL_MODE_ALWAYS_ON_PLUS);
    // Leaving Always On: applied directly.
    Run off = run(FIREWALL_MODE_ALWAYS_ON, FIREWALL_MODE_AUTOMATIC, Answer::kCancel);
    QCOMPARE(off.asked, 0);
    QCOMPARE(off.cautions, 0);
    QCOMPARE(off.applied.size(), 1);
    QCOMPARE(off.applied.first().mode, FIREWALL_MODE_AUTOMATIC);
}

void TestFirewallPolicy::testHelperRestartIsRestoredOnClient()
{
    // The engine's health check (Engine::checkHelperProtection) with the client's wanted state: a
    // connected session with split tunneling, the session DNS filter and the IPv6 block.
    protection_report::Wanted wanted;
    wanted.isFirewallOn = true;
    wanted.isSplitTunnelEnabled = true;
    wanted.isSessionDnsOn = true;
    wanted.sessionDnsOwner = static_cast<int>(DnsLeakFilterOwner::kConnection);
    wanted.isIpv6Blocked = true;

    ProtectionReport restarted;  // a new instance that kept the rules for the client
    restarted.instanceId = "new";
    restarted.isKeepingForClient = true;
    restarted.firewall = 0;
    protection_report::HealthCheck health;
    QVERIFY(health.onReport("old", true, restarted, wanted, true) == protection_report::HealthCheck::Decision::kRestore);
    // The client is still starting: wait (the helper keeps its rules meanwhile).
    protection_report::HealthCheck starting;
    QVERIFY(starting.onReport("", true, restarted, wanted, false) == protection_report::HealthCheck::Decision::kNone);

    // After the restore, the full report is healthy; a DNS filter owned by another is not.
    ProtectionReport restored;
    restored.instanceId = "new";
    restored.firewall = 0;
    restored.areSplitTunnelPermitsInSync = true;
    restored.isFirewallWorkPending = false;
    restored.isDnsBaselineInPlace = true;
    restored.isSessionDnsOn = true;
    restored.isSessionDnsComplete = true;
    restored.sessionDnsOwner = static_cast<int>(DnsLeakFilterOwner::kConnection);
    restored.isIpv6BlockInstalled = true;
    restored.isIpv6Pending = false;
    restored.isSplitTunnelEnabled = true;
    restored.areSplitTunnelAppsResolved = true;
    restored.areSplitTunnelRoutesApplied = true;
    // Checked against what Windows has installed (protection_report::Check::kVerified).
    restored.firewallRules = restored.dnsBaselineRules = restored.sessionDnsRules = restored.ipv6Rules = 0;
    // Taken, but with an incomplete report: not confirmed (a commit alone confirms nothing).
    ProtectionReport partial = restored;
    partial.isSessionDnsComplete = false;
    QVERIFY(health.onRestoreResult("new", true, true, partial, wanted) == 2000);
    QVERIFY(health.state() != protection_report::State::kConfirmed);
    // Taken with a healthy report of that instance: confirmed.
    QVERIFY(health.onRestoreResult("new", true, true, restored, wanted) == -1);
    QVERIFY(health.state() == protection_report::State::kConfirmed);
    QVERIFY(health.onReport("new", true, restored, wanted, true) == protection_report::HealthCheck::Decision::kConfirmed);
    ProtectionReport otherOwner = restored;
    otherOwner.sessionDnsOwner = static_cast<int>(DnsLeakFilterOwner::kProxiedSession);
    QVERIFY(protection_report::classify(true, otherOwner, wanted) == protection_report::Verdict::kIncomplete);

    // Three failed rounds after the first attempt: not confirmed (the critical path), no more
    // restores into that instance.
    protection_report::HealthCheck failing;
    QVERIFY(failing.onReport("old", true, restarted, wanted, true) == protection_report::HealthCheck::Decision::kRestore);
    QCOMPARE(failing.onRestoreResult("new", false, true, restarted, wanted), 2000);
    QCOMPARE(failing.onRestoreResult("new", false, true, restarted, wanted), 5000);
    QCOMPARE(failing.onRestoreResult("new", false, true, restarted, wanted), 10000);
    QCOMPARE(failing.onRestoreResult("new", false, false, ProtectionReport(), wanted), -1);
    QVERIFY(failing.isNotConfirmed());
    QVERIFY(failing.state() == protection_report::State::kNotConfirmed);
    // Then a late restore every kChecksBetweenLateRestores checks, not none (a partial result can
    // still be repaired), and the warning stays meanwhile.
    int lateRestores = 0;
    for (int i = 0; i < 2 * protection_report::kChecksBetweenLateRestores; ++i) {
        if (failing.onReport("old", true, restarted, wanted, true) == protection_report::HealthCheck::Decision::kRestore) {
            ++lateRestores;
        }
        QVERIFY(failing.isNotConfirmed());
    }
    QCOMPARE(lateRestores, 2);
    // The pipe lost during a service restart is not a lost service before 30 s.
    QVERIFY(!protection_report::shouldGiveUpOnHelper(10000));
    QVERIFY(protection_report::shouldGiveUpOnHelper(30000));
}

namespace {
// The Windows path for a firewall whose off the replacement helper refused before this client's restore:
// Helper_win records each firewall request before it is sent (what the restore replays), the helper
// leaves its rules in place, and FirewallController_win, the off not confirmed, invalidates its
// committed state (so the next request is sent whatever it is).
class RefusedOffController : public FirewallController
{
public:
    RefusedOffController() : FirewallController(nullptr) {}
    void firewallOn(const QString &connectingIp, const QSet<QString> &ips, bool allowLan, bool isCustom, bool isVpnConnected,
                    const QSet<QString> &windscribeOnlyIps) override
    {
        FirewallController::firewallOn(connectingIp, ips, allowLan, isCustom, isVpnConnected, windscribeOnlyIps);
        recorded = "on";
        ++onCalls;
        if (!isRefusing) {
            isInstalled = true;
            commitFirewallOn(connectingIp, ips, allowLan, isCustom, isVpnConnected, windscribeOnlyIps);
        }
    }
    void firewallOff() override
    {
        FirewallController::firewallOff();
        recorded = "off";
        ++offCalls;
        if (isRefusing) {
            invalidateCommittedState();  // kNotSent: not known to be off
        } else {
            isInstalled = false;
            commitFirewallOff();
        }
    }
    bool firewallActualState() override { return isInstalled; }
    void setVpnInterface_posix(const QString &) override {}
    void setFirewallOnBoot(bool, const QSet<QString> &, bool) override {}

    bool isInstalled = true;    // the kept rules
    bool isRefusing = true;     // the instance takes only this client's restore for now
    QString recorded = "on";    // the firewall request a restore would replay
    int onCalls = 0;
    int offCalls = 0;
};

void leave(RefusedOffController &controller, FirewallExceptions &exceptions)
{
    firewall_policy::leaveConnection(controller, exceptions,
                                     [&exceptions]() { return exceptions.getIPAddressesForNotConnectedState(false, true); },
                                     [&exceptions]() { return exceptions.getWindscribeOnlyIPAddressesForNotConnectedState(false, true); },
                                     true, false);
}
} // namespace

void TestFirewallPolicy::testPendingOffSurvivesRefreshAndTeardown()
{
    // The user turns the firewall off; the instance refuses it before the restore.
    RefusedOffController controller;
    controller.firewallOff();
    QCOMPARE(controller.recorded, QString("off"));
    QVERIFY(controller.firewallActualState());  // the rules are still in place
    QVERIFY(!controller.isOnForRefresh());
    // A location or whitelist update refreshes the permits (Engine::updateFirewallSettings()): not sent.
    QVERIFY(!firewall_policy::shouldSendFirewallOn(controller, false));
    // Leaving a connection: the firewall is not turned back on either.
    FirewallExceptions exceptions = makeExceptions(false);
    leave(controller, exceptions);
    QCOMPARE(controller.onCalls, 0);
    QCOMPARE(controller.recorded, QString("off"));  // the restore replays the off
    // Retries exhausted, refreshed again: still the off.
    for (int i = 0; i < 3; ++i) {
        QVERIFY(!firewall_policy::shouldSendFirewallOn(controller, false));
        leave(controller, exceptions);
    }
    QCOMPARE(controller.recorded, QString("off"));
    // The restore applies it (the helper removes the firewall): off, and refreshes stay off.
    controller.isRefusing = false;
    controller.firewallOff();  // the replay's effect on the client's view: confirmed off
    QVERIFY(!controller.firewallActualState());
    QVERIFY(!firewall_policy::shouldSendFirewallOn(controller, false));

    // An explicit on before the replay: the latest real request wins.
    RefusedOffController superseded;
    superseded.firewallOff();
    QVERIFY(firewall_policy::shouldSendFirewallOn(superseded, true));  // Engine::firewallOnImpl
    superseded.firewallOn("", QSet<QString>{"1.2.3.4"}, true, false, false, QSet<QString>());
    QCOMPARE(superseded.recorded, QString("on"));
    QVERIFY(superseded.isOnForRefresh());  // and refreshes resume
    QVERIFY(firewall_policy::shouldSendFirewallOn(superseded, false));

    // Always On (and a firewall on from boot, or never turned off): refreshes as before.
    RefusedOffController alwaysOn;
    QVERIFY(alwaysOn.isOnForRefresh());
    QVERIFY(firewall_policy::shouldSendFirewallOn(alwaysOn, false));
    FirewallExceptions more = makeExceptions(false);
    leave(alwaysOn, more);
    QCOMPARE(alwaysOn.onCalls, 1);
}

void TestFirewallPolicy::testConfirmedOffCleansUpKeptDnsFilter()
{
    using namespace firewall_policy;
    using namespace protection_report;
    // A filter kept after a proxied session that ended in an error, the firewall on.
    FakeDnsLeakFilterHelper helper;
    auto filter = helper.makeController();
    filter.onConnectRequest(true, false);
    filter.onConnectState(CONNECT_STATE_CONNECTING, true, false);
    filter.onConnectState(CONNECT_STATE_CONNECTED, true, false);
    filter.onConnectState(CONNECT_STATE_DISCONNECTED, true, true);
    QVERIFY(helper.inPlace != DnsLeakFilter::kOff);
    // The engine's firewallStateChanged(false) handler (Engine::Engine): the filter goes with the firewall.
    const auto onFirewallStateChanged = [&](bool isOn) {
        if (!isOn) {
            filter.onFirewallOff(CONNECT_STATE_DISCONNECTED);
        }
    };
    // The off is refused before the restore: reported on, the filter stays.
    FirewallOffConfirmation claim;
    onFirewallStateChanged(!claim.onRequested(FirewallOffResult::kNotSent));
    QVERIFY(helper.inPlace != DnsLeakFilter::kOff);
    // The restore removes it; the next report (the excluded program still unresolved) confirms it.
    Wanted w;
    w.isSplitTunnelEnabled = true;
    w.digests.assign(kStepCount, 0);
    w.digests[kStepFirewall] = stepDigest(1, "");
    ProtectionReport r;
    r.instanceId = "B";
    r.firewall = kFirewallStatusOff;
    r.firewallRules = static_cast<int>(firewallRulesCheckForStatus(r.firewall, []() { return Check::kVerified; }));
    r.isFirewallWorkPending = false;
    r.dnsBaselineRules = static_cast<int>(Check::kAbsent);
    r.isSplitTunnelEnabled = r.areSplitTunnelRoutesApplied = true;
    r.areSplitTunnelAppsResolved = false;
    r.appliedDigests = w.digests;
    int offEvents = 0;
    for (int poll = 0; poll < 3; ++poll) {
        if (onFirewallOffReport(claim, "B", true, r, w)) {
            ++offEvents;
            onFirewallStateChanged(false);
        }
    }
    QCOMPARE(offEvents, 1);
    QCOMPARE(helper.inPlace, DnsLeakFilter::kOff);
}

void TestFirewallPolicy::testCliFirewallDecisionsUseEstablishedState()
{
    using namespace firewall_request;
    // Arguments: wantOn, isOn (established), isOffPending, isOnPending, isAlwaysOn.
    // An off waiting for confirmation: an on request goes through, both from the CLI and at the app's
    // IPC server; another off is not sent again.
    QVERIFY(cliAction(true, true, true, false, false) == CliAction::kSend);
    QVERIFY(shouldForward(true, true, true, false, false));
    QVERIFY(cliAction(false, true, true, false, false) == CliAction::kOffPending);
    QVERIFY(!shouldForward(false, true, true, false, false));
    // An off waiting while what was established is off (an on that was never confirmed): still pending,
    // not "already off".
    QVERIFY(cliAction(false, false, true, false, false) == CliAction::kOffPending);
    // Confirmed off: on is sent; off is already done.
    QVERIFY(cliAction(true, false, false, false, false) == CliAction::kSend);
    QVERIFY(cliAction(false, false, false, false, false) == CliAction::kAlreadyOff);
    // Established on, nothing waiting: as before.
    QVERIFY(cliAction(true, true, false, false, false) == CliAction::kAlreadyOn);
    QVERIFY(cliAction(false, true, false, false, false) == CliAction::kSend);
    QVERIFY(shouldForward(false, true, false, false, false));
    // Review round 5, 1: an on waiting for confirmation is never "already on": another on is a genuine
    // retry, and an off supersedes it (the firewall may be partly installed).
    QVERIFY(cliAction(true, false, false, true, false) == CliAction::kSend);
    QVERIFY(cliAction(true, true, false, true, false) == CliAction::kSend);
    QVERIFY(shouldForward(true, true, false, true, false));
    QVERIFY(cliAction(false, false, false, true, false) == CliAction::kSend);
    QVERIFY(shouldForward(false, false, false, true, false));
    // Always On: never turned off.
    QVERIFY(cliAction(false, true, false, false, true) == CliAction::kAlwaysOn);
    QVERIFY(!shouldForward(false, true, false, false, true));
}

namespace {
// Review round 5, 1: Engine::reportFirewallOnRequested, confirmFirewallOnIfApplied and
// confirmFirewallOnIfDone, with the state shown (firewallStateChanged) and the pending flags
// (firewallPendingChanged) as the CLI reads them. The decisions are firewall_policy::isOnApplied and
// protection_report's FirewallOnConfirmation / FirewallOffConfirmation / onFirewallOnReport.
struct ShownFirewall
{
    FakeFirewallController &controller;
    protection_report::FirewallOnConfirmation onClaim;
    protection_report::FirewallOffConfirmation offClaim;
    bool isOn = false;  // what was last established (shown)
    int onEvents = 0;

    void show(bool on)
    {
        isOn = on;
        if (on) {
            ++onEvents;
        }
    }
    void onRequested()  // the user's on, or Automatic mode's (before or after connecting)
    {
        offClaim.onFirewallOnRequested();
        if (onClaim.onRequested(firewall_policy::isOnApplied(controller))) {
            show(true);
        }
    }
    void offRequested(protection_report::FirewallOffResult result)
    {
        controller.firewallOff();
        onClaim.onFirewallOffRequested();
        if (offClaim.onRequested(result)) {
            show(false);
        }
    }
    void afterUpdate()  // updateFirewallSettings / applyConnectedFirewall
    {
        if (onClaim.onConfirmation(firewall_policy::isOnApplied(controller), !controller.isFirewallOffRequested())) {
            show(true);
        }
    }
    void onReport(const ProtectionReport &r, const protection_report::Wanted &w)
    {
        if (protection_report::onFirewallOnReport(onClaim, "B", true, r, w)) {
            show(true);
        }
    }
    firewall_request::CliAction cli(bool wantOn) const
    {
        return firewall_request::cliAction(wantOn, isOn, offClaim.isAwaiting(), onClaim.isAwaiting(), false);
    }
};

protection_report::Wanted wantedOn()
{
    protection_report::Wanted w;
    w.isFirewallOn = true;
    w.digests.assign(protection_report::kStepCount, 0);
    w.digests[protection_report::kStepFirewall] = protection_report::stepDigest(10, "on");
    return w;
}

ProtectionReport verifiedOnReport(const protection_report::Wanted &w)
{
    ProtectionReport r;
    r.instanceId = "B";
    r.firewall = 0;
    r.firewallRules = static_cast<int>(protection_report::Check::kVerified);
    r.isFirewallWorkPending = false;
    r.isDnsBaselineInPlace = true;
    r.dnsBaselineRules = static_cast<int>(protection_report::Check::kVerified);
    r.appliedDigests = w.digests;
    return r;
}
} // namespace

void TestFirewallPolicy::testUnconfirmedOnIsNotShownOn()
{
    using protection_report::Check;
    const protection_report::Wanted w = wantedOn();
    // Absent: the on request's answer is false and nothing is installed. Before: shown on at once, and
    // a CLI "firewall on" answered "already on".
    FakeFirewallController absent(false);
    absent.failApply = true;
    ShownFirewall a{absent};
    absent.firewallOn("", {}, false, false, false, {});
    a.onRequested();
    QVERIFY(!a.isOn);                       // not claimed on
    QVERIFY(a.onClaim.isAwaiting());        // shown as requested, not confirmed
    QVERIFY(a.cli(true) == firewall_request::CliAction::kSend);  // a genuine retry
    QVERIFY(a.cli(false) == firewall_request::CliAction::kSend); // an off supersedes it
    ProtectionReport r = verifiedOnReport(w);
    r.firewall = protection_report::kFirewallStatusOff;
    r.firewallRules = static_cast<int>(Check::kAbsent);
    a.onReport(r, w);                       // the helper has nothing: still not on, still pending
    QVERIFY(!a.isOn && a.onClaim.isAwaiting());
    // The retry applies completely (the next update or a request again): on, once.
    absent.failApply = false;
    QVERIFY(firewall_policy::shouldSendFirewallOn(absent, true));
    absent.firewallOn("", {}, false, false, false, {});
    a.afterUpdate();
    QVERIFY(a.isOn && !a.onClaim.isAwaiting());
    a.afterUpdate();
    QCOMPARE(a.onEvents, 1);
    QVERIFY(a.cli(true) == firewall_request::CliAction::kAlreadyOn);

    // Incomplete: installed in part (a permit or the DNS baseline missing): the report shows the
    // firewall, but not complete; not confirmed until it is.
    FakeFirewallController partial(false);
    partial.failApply = true;
    ShownFirewall b{partial};
    partial.firewallOn("", {}, false, false, false, {});
    b.onRequested();
    QVERIFY(!b.isOn && b.onClaim.isAwaiting());
    ProtectionReport incomplete = verifiedOnReport(w);
    incomplete.isFirewallWorkPending = true;  // a LAN permit held for the baseline
    incomplete.isDnsBaselineInPlace = false;
    incomplete.dnsBaselineRules = static_cast<int>(Check::kMissing);
    incomplete.appliedDigests[protection_report::kStepFirewall] = 0;
    b.onReport(incomplete, w);
    QVERIFY(!b.isOn && b.onClaim.isAwaiting());
    b.onReport(verifiedOnReport(w), w);  // completed by the helper's retry or a restore: confirmed
    QVERIFY(b.isOn && !b.onClaim.isAwaiting());

    // Lost reply: the answer never came (empty), but the helper applied it completely: the report of
    // the current instance confirms it; one of another instance, or for another request, does not.
    FakeFirewallController lost(false);
    lost.failApply = true;
    ShownFirewall c{lost};
    lost.firewallOn("", {}, false, false, false, {});
    c.onRequested();
    QVERIFY(!c.isOn);
    ProtectionReport other = verifiedOnReport(w);
    other.instanceId = "A";
    c.onReport(other, w);
    ProtectionReport stale = verifiedOnReport(w);
    stale.appliedDigests[protection_report::kStepFirewall] = protection_report::stepDigest(10, "older");
    c.onReport(stale, w);
    QVERIFY(!c.isOn);
    c.onReport(verifiedOnReport(w), w);
    QVERIFY(c.isOn);
    QCOMPARE(c.onEvents, 1);

    // An on superseding an off still waiting, then failing: the off is no longer pending, the on is,
    // and what was established (on) stays shown; neither is claimed done.
    FakeFirewallController both(true);
    ShownFirewall d{both};
    both.firewallOn("", {}, false, false, false, {});
    d.onRequested();
    QVERIFY(d.isOn);
    d.offRequested(protection_report::FirewallOffResult::kNotSent);
    QVERIFY(d.isOn && d.offClaim.isAwaiting());
    both.failApply = true;
    both.firewallOn("", {}, false, false, false, {});
    d.onRequested();
    QVERIFY(!d.offClaim.isAwaiting() && d.onClaim.isAwaiting());
    QVERIFY(d.cli(true) == firewall_request::CliAction::kSend);
    // And an off superseding the on still waiting: the on is no longer confirmed by a late update.
    d.offRequested(protection_report::FirewallOffResult::kNotSent);
    QVERIFY(!d.onClaim.isAwaiting());
    both.failApply = false;
    d.afterUpdate();
    QCOMPARE(d.onEvents, 1);  // only the first, confirmed on
}
