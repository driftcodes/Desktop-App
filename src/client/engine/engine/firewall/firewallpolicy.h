#pragma once

#include <functional>
#include <QtGlobal>
#include <QHostAddress>
#include <QSet>
#include <QString>
#include <QStringList>
#include "types/enums.h"
#include "types/protocol.h"
#include "../../../../helper/common/dns_filter_ownership.h"

class FirewallController;
class FirewallExceptions;
namespace types { class ProxySettings; }

// Firewall decisions the engine takes at connection-state changes, kept out of Engine so they can be
// tested against a fake controller.
namespace firewall_policy {

enum class AutomaticAction { None, TurnOn, TurnOff };

// What the automatic firewall does once a connection is up. Only FIREWALL_MODE_AUTOMATIC acts:
// "after connection" turns it on when the tunnel carries all traffic; "before connection" turns it off
// when it does not (the profile wants traffic outside the tunnel that the firewall would block).
// The Always On modes never change it here.
AutomaticAction afterConnected(FIREWALL_MODE mode, FIREWALL_WHEN when, bool isFirewallOn, bool tunnelCarriesAllTraffic);

// Leaving a connection (disconnect, or a terminal error after dialing): forgets its exceptions (the
// server it dialed, its DNS servers) and, if the firewall is on, re-applies it for the not-connected
// state with notConnectedIps() (every program) and windscribeOnlyIps() (Windscribe's programs only).
// It never turns the firewall on or off.
void leaveConnection(FirewallController &controller, FirewallExceptions &exceptions,
                     const std::function<QSet<QString>()> &notConnectedIps,
                     const std::function<QSet<QString>()> &windscribeOnlyIps, bool allowLanTraffic, bool isCustomConfig);

// 10.255.255.0/24: addresses inside Windscribe's tunnel, never a VPN server's. A profile naming one is
// refused, and the firewall (which blocks the range outside the tunnel) gets no exception for it.
inline bool isReservedEndpoint(const QString &address)
{
    bool isV4 = false;  // also an IPv4 address written as an IPv6 one
    const quint32 v4 = QHostAddress(address).toIPv4Address(&isV4);
    return isV4 && (v4 & 0xFFFFFF00u) == 0x0AFFFF00u;
}

// A private address on the network this computer is in (or could be): lan_rules::privateRanges(). Not
// this computer itself, and not the reserved range.
inline bool isInLocalNetwork(const QString &address)
{
    QHostAddress ip(address);
    bool isV4 = false;
    const quint32 v4 = ip.toIPv4Address(&isV4);
    if (isV4) {
        ip = QHostAddress(v4);
    }
    if (ip.isNull() || isReservedEndpoint(address)) {
        return false;
    }
    for (const char *range : {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7"}) {
        if (ip.isInSubnet(QHostAddress::parseSubnet(QString::fromLatin1(range)))) {
            return true;
        }
    }
    return false;
}

// The DNS servers in the local network that are opened while an imported profile's hostname is looked up:
// the DNS policy's own (policyServers), and only for that time. Not in Always On+, which opens nothing but
// the server, nor once connected.
inline QSet<QString> lookupDnsServers(const QSet<QString> &policyServers, bool isLookupActive, bool isVpnConnected, bool isAlwaysOnPlus)
{
    QSet<QString> servers;
    if (isLookupActive && !isVpnConnected && !isAlwaysOnPlus) {
        for (const QString &ip : policyServers) {
            if (isInLocalNetwork(ip)) {
                servers.insert(ip);
            }
        }
    }
    return servers;
}

// What the VPN server is reached with, as far as it is certain; port 0: any, protocol 0: any. An OpenVPN
// profile can move the port apart from its remote line (rport), and the advanced parameters can replace
// all of it.
struct ServerTransport
{
    uint port = 0;
    uint protocol = 0;  // IPPROTO_TCP (6), IPPROTO_UDP (17)
};
inline ServerTransport serverTransport(types::Protocol protocol, uint port, const QString &profile, const QString &extraOpenVpnConfig)
{
    const auto hasDirective = [](const QString &config, const QStringList &directives) {
        const QStringList lines = config.split('\n');
        for (const QString &line : lines) {
            if (directives.contains(line.simplified().section(' ', 0, 0), Qt::CaseInsensitive)) {
                return true;
            }
        }
        return false;
    };
    if (protocol.isWireGuardProtocol()) {
        return {port, 17};
    }
    if (protocol != types::Protocol::OPENVPN_UDP && protocol != types::Protocol::OPENVPN_TCP) {
        return {};
    }
    if (hasDirective(extraOpenVpnConfig, {"remote", "port", "rport", "proto"})) {
        return {};
    }
    return {hasDirective(profile, {"rport"}) ? 0 : port, protocol == types::Protocol::OPENVPN_UDP ? 17u : 6u};
}

// What OpenVPN reaches the advanced parameters' "remote" with, when it connects to it in the place of the
// session's server: MakeOVPNFile adds the parameters to every configuration it builds, so to those of
// Windscribe's own locations, not to an imported profile. WireGuard and IKEv2 take the remote as the session's
// server itself, which has its own exception.
struct CustomRemoteTransport
{
    bool isUsed = false;
    uint port = 0;      // 0: not known, any
    uint protocol = 0;  // IPPROTO_TCP (6), IPPROTO_UDP (17); 0: not known, either
};
inline CustomRemoteTransport customRemoteTransport(types::Protocol protocol, uint port, bool isImportedProfile,
                                                   const QString &extraOpenVpnConfig)
{
    const bool isWrapped = protocol.isStunnelOrWStunnelProtocol();
    if (isImportedProfile || (protocol != types::Protocol::OPENVPN_UDP && protocol != types::Protocol::OPENVPN_TCP && !isWrapped)) {
        return {};
    }
    // The wrapped protocols' configuration names the wrapper's local port, not one of the remote's.
    CustomRemoteTransport transport{true, isWrapped ? 0 : port, protocol == types::Protocol::OPENVPN_UDP ? 17u : 6u};
    const QStringList lines = extraOpenVpnConfig.split('\n');
    for (const QString &line : lines) {
        const QStringList words = line.simplified().split(' ');
        const QString directive = words[0].startsWith("--") ? words[0].mid(2) : words[0];
        const QString value = words.value(1);
        if (directive.compare("port", Qt::CaseInsensitive) == 0 || directive.compare("rport", Qt::CaseInsensitive) == 0) {
            const uint number = value.toUInt();
            transport.port = number <= 65535 ? number : 0;
        } else if (directive.compare("proto", Qt::CaseInsensitive) == 0) {
            transport.protocol = value.startsWith("udp", Qt::CaseInsensitive) ? 17 : value.startsWith("tcp", Qt::CaseInsensitive) ? 6 : 0;
        }
    }
    return transport;
}

// The port to permit at the SOCKS5 proxy for the UDP relay it opened for OpenVPN; 0: none. Only a relay at
// the proxy's own address in the local network needs one (elsewhere: loopback and public addresses have
// theirs). A relay at another local address gets none: the attempt then has no answer over UDP and goes
// on to OpenVPN TCP through the same proxy where the walk or profile has it (kSocksUdpNoResponse).
inline uint relayPortToPermit(const QString &proxyAddress, const QString &relayAddress, uint relayPort)
{
    const QHostAddress proxy(proxyAddress);
    return isInLocalNetwork(proxyAddress) && proxy == QHostAddress(relayAddress) && relayPort <= 65535 ? relayPort : 0;
}

// The firewall exception for the VPN server a session uses ("" none). A proxied session has none: only
// the proxy reaches the server. The exception was open to every service of the system's service host, and
// a direct packet to the server would show it this computer's own address.
inline QString serverExceptionIp(bool isProxied, const QString &serverIp)
{
    return isProxied || isReservedEndpoint(serverIp) ? QString() : serverIp;
}

// The advanced-parameters "remote" and the firewall exception made for it (review of a6ffaec0, F6
// finding 2): host is the configured remote it was made for, ip the address permitted ("" none).
struct CustomRemoteException
{
    QString host;
    QString ip;
    bool operator==(const CustomRemoteException &o) const { return host == o.host && ip == o.ip; }
};

// The exception the configured remote needs now. Reconciled at every connect (resolve given: the only
// place a hostname is looked up, and never while a proxy is selected), at proxy changes and when the
// advanced parameters change (resolve null: no lookup). A hostname's address is kept only while it is
// still the configured host, no proxy is selected and its last lookup succeeded; removed or changed
// configuration, a proxy and a failed lookup all leave no exception. A literal IP needs no lookup, but
// follows the same rule: with a proxy the server is reached only through it.
inline CustomRemoteException customRemoteException(const QString &host, bool isIp, bool isDomain, bool isProxySelected,
                                                   const CustomRemoteException &current,
                                                   const std::function<QString()> *resolve)
{
    if (host.isEmpty()) {
        return {};
    }
    if (isProxySelected) {
        return {};
    }
    if (isIp) {
        return isReservedEndpoint(host) ? CustomRemoteException() : CustomRemoteException{host, host};
    }
    if (!isDomain) {
        return {};
    }
    if (resolve != nullptr) {
        return {host, (*resolve)()};
    }
    if (current.host == host) {
        return current;
    }
    return {};
}

// Review of 65da80a1, F6 finding 2: a change of the engine traffic's proxy (newProxy; null: unchanged)
// and the advanced-parameters remote's exception it implies (customRemoteIp, CustomRemoteException::ip)
// are both put into the exceptions before the firewall is refreshed, once, so no refresh is published
// with the new proxy and the obsolete remote. refreshFirewall runs only if something changed. Returns
// whether it ran.
bool applyExceptionChanges(FirewallExceptions &exceptions, const types::ProxySettings *newProxy,
                           const QString &customRemoteIp, const std::function<void()> &refreshFirewall);

// With the firewall wanted on, a connection (and each attempt, and reporting it connected) needs it
// applied completely and actually on: on Windows that includes the DNS baseline, without which the
// helper holds the LAN permit back and reports it incomplete; a failed state query counts as not on.
// The session DNS leak filter being in place does not make up for it. A firewall that is meant to
// be off (Automatic before it turns on) does not hold anything.
inline bool isFirewallReady(bool isWanted, bool isComplete, bool isActuallyOn)
{
    return !isWanted || (isComplete && isActuallyOn);
}

// The connected state's firewall request: the server it connected to, the connected-state exceptions.
// The engine applies it once the tunnel is up and, if the helper did not apply it completely, sends
// exactly this again before reporting connected (not the not-connected rules, which the generic
// update would pick while the connect state still says CONNECTING).
// scopeRemoteToOpenVpn: see FirewallExceptions::getIPAddressesForFirewallForConnectedState.
void applyConnectedState(FirewallController &controller, FirewallExceptions &exceptions, const QString &connectedIp,
                         bool allowLanTraffic, bool isCustomConfig, bool scopeRemoteToOpenVpn);

// Whether the engine applies the connected-state firewall once the tunnel is up: when the firewall is
// meant to be on, also if a status query fails then (the query alone decided before).
inline bool shouldApplyConnectedFirewall(bool isWanted, bool isActuallyOnQuery)
{
    return isWanted || isActuallyOnQuery;
}

// Engine::updateFirewallSettings (review round 4, A2): whether firewallOn is sent. forceTurnOn: an actual
// on request (the user's, or a mode's own). Otherwise only a refresh of a firewall that is on and not
// waiting for an off (FirewallController::isOnForRefresh).
bool shouldSendFirewallOn(FirewallController &controller, bool forceTurnOn);

// Review round 5, 1: whether the app may claim the firewall on after an on request (or a later update):
// the helper applied the last firewallOn completely (committed), and no off was asked for since. Not
// from the request itself, nor from a false or lost answer (absent, partly installed or unknown).
bool isOnApplied(const FirewallController &controller);

// Before reporting connected: like ensureFirewallReady, but the request applied completely must be the
// connected-state one (resendConnected() sends it). A complete connecting-state firewall is not.
bool ensureConnectedFirewallReady(FirewallController &controller, const std::function<void()> &resendConnected);

// Split tunneling settings: what the engine asked the helper for, or what the helper reports it
// applies (areAppsResolved false: an excluded program that exists could not be identified, so its
// rules are missing).
struct SplitTunnelState
{
    bool isActive = false;
    bool isExclusive = false;
    QStringList apps;
    bool areAppsResolved = true;
    QStringList ips;    // as sent, e.g. the VLESS server's address
    QStringList hosts;  // as sent
    bool areRoutesApplied = true;  // the routes for those IPs are in place (hostnames not waited for)
};

// Whether the helper applies what was asked for. A helper that restarted runs on its defaults (split
// tunneling off, no apps) until it is sent the settings again, and its connect status still succeeds.
inline bool isSplitTunnelConfirmed(const SplitTunnelState &requested, const SplitTunnelState &applied)
{
    return applied.isActive == requested.isActive && applied.isExclusive == requested.isExclusive &&
           applied.apps == requested.apps && applied.areAppsResolved && applied.ips == requested.ips &&
           applied.hosts == requested.hosts && applied.areRoutesApplied;
}

// The connected status for a session that depends on its exclusions (proxied, Exclusive): applied
// and confirmed, or, once, the settings sent again with the status (reapplyAndResend returns the
// status's result; applied() reads the helper's latest report).
inline bool ensureSplitTunnelConfirmed(bool isStatusApplied, const SplitTunnelState &requested,
                                       const std::function<SplitTunnelState()> &applied,
                                       const std::function<bool()> &reapplyAndResend)
{
    if (isStatusApplied && isSplitTunnelConfirmed(requested, applied())) {
        return true;
    }
    return reapplyAndResend() && isSplitTunnelConfirmed(requested, applied());
}

// The helper's answer to the connected-state split tunneling settings (sendConnectStatus). Upstream a
// failure only warns, and the GUI turns split tunneling off. For a session with a proxy and Exclusive
// split tunneling (Windows) the proxy app (Throne) and its core depend on their exclusion: the attempt
// ends with an error instead, and the user's settings stay as they are, for the next attempt.
enum class SplitTunnelStartAction { kContinue, kWarnAndDisable, kEndAttempt };
inline SplitTunnelStartAction splitTunnelStartAction(bool isApplied, bool isProxiedSession, bool isSplitTunnelActive,
                                                     bool isExclusive)
{
    if (isApplied) {
        return SplitTunnelStartAction::kContinue;
    }
    if (isProxiedSession && isSplitTunnelActive && isExclusive) {
        return SplitTunnelStartAction::kEndAttempt;
    }
    return SplitTunnelStartAction::kWarnAndDisable;
}

// A required protection step reported by the helper (Windows: the IPv6 block outside the tunnel, which
// is installed when connected whatever the firewall setting): retried once if it was not applied, and
// the result decides whether connected may be reported. The helper keeps retrying in the background.
inline bool ensureStepApplied(bool isApplied, const std::function<bool()> &retry)
{
    return isApplied || retry();
}

// isFirewallReady for the controller, resending once (resend()) if it is not: what the engine checks
// before connecting, before each attempt and before reporting connected.
bool ensureFirewallReady(FirewallController &controller, const std::function<void()> &resend);

// Windows DNS leak filter (port 53 to the physical adapters' DNS servers) for a session started with a
// proxy set. It is on from the first CONNECTING to the final DISCONNECTED, reconnects and the gaps
// between OpenVPN processes included. While not connected Windscribe's programs and Exclusive-mode
// excluded apps are permitted (kPermitWindscribeApps) and every local-network range is blocked for the
// rest; while connected every program is blocked from the adapters' resolvers.
// A session that ends without the user's Disconnect (proxy unreachable, route error, sleep) while the
// firewall stays on keeps it (keepAfterSession) until the firewall goes off or the next session.
// kHandedOver: the engine let go of the filter for a connection without a proxy but left its rules in
// place; that connection's connector replaces them in one step when it starts (no moment without a
// filter). The direct attempt starts only once the helper has confirmed the hand-over (otherwise the
// helper would still ignore the connector). The engine removes the rules when the session is over,
// which the helper ignores if the connector holds the filter by then.
enum class DnsLeakFilter { kOff, kPermitWindscribeApps, kBlockAll, kHandedOver };

// The engine holds the filter (kPermitWindscribeApps or kBlockAll).
inline bool isEnginesDnsLeakFilter(DnsLeakFilter f)
{
    return f == DnsLeakFilter::kPermitWindscribeApps || f == DnsLeakFilter::kBlockAll;
}

struct DnsLeakFilterStep
{
    DnsLeakFilter next;
    bool apply;  // send next to the helper
};

// isNewSession: CONNECTING straight from DISCONNECTED (a connect, not a reconnect or a location
// switch of a running session). A new session without a proxy hands the filter back to its connector,
// also one kept after a proxied session's error; a reconnect of a proxied session keeps it even if
// the proxy was turned off meanwhile.
DnsLeakFilterStep proxiedDnsLeakFilter(DnsLeakFilter current, CONNECT_STATE state, bool isProxySet,
                                       bool keepAfterSession = false, bool isNewSession = false);
// Windows reported a network change: rebuild an active filter for the new adapters' DNS servers.
DnsLeakFilterStep proxiedDnsLeakFilterOnNetworkChange(DnsLeakFilter current);
// The firewall was turned off: a filter kept after a session ends with it.
DnsLeakFilterStep proxiedDnsLeakFilterAfterFirewallOff(DnsLeakFilter current, CONNECT_STATE state);

// What the helper reported for a change (mirrors DnsLeakFilterResult in helper_commands.h).
enum class DnsLeakFilterSendResult {
    kFailed,      // nothing changed: the rules in place before stay
    kIncomplete,  // blocks in place, something else missing; retried
    kApplied
};

// Whether ctrld may be started: without a proxy as before; in a session through one, only on the helper's word that it is
// confined to the tunnel. isRestricted is asked only then.
template <typename AskHelper>
bool mayStartDnsProxy(bool isProxiedSession, AskHelper isRestricted)
{
    return !isProxiedSession || isRestricted() == DnsProxyRestriction::kConfirmed;
}

// Whether a ctrld that runs in a session through a proxy is to be stopped, and the connection made again (which asks
// before it starts one). The helper gave no answer: its rules outlast it, and its recovery, with the restore of the
// session's rules, comes first; isRecoveryOver: that has ended without a confirmed restore.
inline bool mustStopDnsProxy(DnsProxyRestriction answer, bool isRecoveryOver)
{
    return answer == DnsProxyRestriction::kNotConfirmed || (answer == DnsProxyRestriction::kNoAnswer && isRecoveryOver);
}

// Drives the proxied DNS leak filter for the engine: sends the filter each state wants, knows whether
// a block is confirmed in place, and retries until the helper confirms the wanted filter. A retry
// carries a token; any later send or a change of owner (a session the engine does not handle, whose
// connector manages the filter itself) invalidates it, so a late retry never undoes newer rules.
class ProxiedDnsLeakFilter
{
public:
    using Send = std::function<DnsLeakFilterSendResult(DnsLeakFilter)>;
    using ScheduleRetry = std::function<void(quint64 token, int delayMs)>;
    static constexpr int kFirstRetryMs = 2000;
    static constexpr int kMaxRetryMs = 60000;

    ProxiedDnsLeakFilter(Send send, ScheduleRetry scheduleRetry);

    void onConnectState(CONNECT_STATE state, bool isProxySet, bool keepAfterSession);
    void onNetworkChange();
    void onFirewallOff(CONNECT_STATE state);
    void onShutdown();
    void onRetry(quint64 token);

    DnsLeakFilter wanted() const { return wanted_; }
    // The filter the helper last confirmed for the engine (blocks in place); kOff when none, or when
    // the filter has not been the engine's since (a connector without a proxy managed it).
    DnsLeakFilter confirmed() const { return confirmed_; }
    bool isBlockConfirmed() const { return isEnginesDnsLeakFilter(confirmed_); }
    // The engine accepted a connection request (a connect, a location switch, a redial it starts);
    // isProxied: whether that request uses the proxy, isPreviousSessionActive: whether an earlier
    // session is still being torn down. A proxied request claims the filter right away, before the
    // outgoing connector is told to stop, so its teardown is ignored. A request without a proxy hands
    // the filter to its own connector, but only once the earlier session is gone, so that session
    // keeps its protection while it ends.
    void onConnectRequest(bool isProxied, bool isPreviousSessionActive);

    // isProxied: whether the request being started uses the proxy (its own settings, not the connect
    // state: a request replacing an attempt still CONNECTING brings no new CONNECTING). A proxied
    // request while the filter is not the engine's makes the engine take it over first.
    // Whether a connection may start: the filter is not the engine's, or the helper has confirmed
    // exactly the wanted rules. If not, it asks the helper once more first.
    bool mayConnect(bool isProxied);
    // Before every attempt, the first and each retry the connection manager starts on its own: an
    // attempt is not connected, so a proxied session needs the not-connected rules (local ranges
    // blocked, no custom DNS exception) confirmed, not the connected ones still in place.
    bool mayStartAttempt(bool isProxied);
    // The tunnel is up, before the session is reported connected: the connected rules (every program
    // blocked from the adapters' resolvers) replace the not-connected ones, which still let Windscribe
    // and excluded apps reach them. false when the helper has not confirmed them (after one more
    // try); the session must not be reported connected then.
    bool mayReportConnected();

private:
    void apply(const DnsLeakFilterStep &step);
    void claimForProxiedRequest(bool isProxied);
    void send();

    Send send_;
    ScheduleRetry scheduleRetry_;
    DnsLeakFilter wanted_ = DnsLeakFilter::kOff;
    DnsLeakFilter confirmed_ = DnsLeakFilter::kOff;
    // The engine's rules the helper may still have in place, held by the engine: set whenever the
    // engine sends its rules (answered or not), cleared only when the helper confirms letting go. An
    // unconfirmed hand-over falls back to these and reclaims them, however many failed hand-overs
    // and reclaims came in between.
    DnsLeakFilter heldRules_ = DnsLeakFilter::kOff;
    CONNECT_STATE lastState_ = CONNECT_STATE_DISCONNECTED;
    quint64 token_ = 0;
    int retryDelayMs_ = kFirstRetryMs;
};

} // namespace firewall_policy
