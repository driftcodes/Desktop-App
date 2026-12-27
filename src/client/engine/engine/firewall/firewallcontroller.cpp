#include "firewallcontroller.h"

FirewallController::FirewallController(QObject *parent) : QObject(parent),
    latestAllowLanTraffic_(false), latestIsCustomConfig_(false), latestEnabledState_(false), latestIsVpnConnected_(false),
    bInitialized_(false), bStateChanged_(false)
{
}

void FirewallController::firewallOn(const QString &connectingIp, const QSet<QString> &ips, bool bAllowLanTraffic, bool bIsCustomConfig, bool isVpnConnected,
                                    const QSet<QString> &windscribeOnlyIps)
{
    isWanted_ = true;
    isOffRequested_ = false;
    if (!bInitialized_) {
        bStateChanged_ = true;
    } else {
        bStateChanged_ = (latestEnabledState_ != true ||
                          latestConnectingIp_ != connectingIp ||
                          latestProxyIp_ != proxyIp_ ||
                          latestProxyPort_ != proxyPort_ ||
                          latestIps_ != ips ||
                          latestWindscribeOnlyIps_ != windscribeOnlyIps ||
                          latestAllowLanTraffic_ != bAllowLanTraffic ||
                          latestIsCustomConfig_ != bIsCustomConfig ||
                          latestIsVpnConnected_ != isVpnConnected);
    }
}

void FirewallController::commitFirewallOn(const QString &connectingIp, const QSet<QString> &ips, bool bAllowLanTraffic, bool bIsCustomConfig, bool isVpnConnected,
                                          const QSet<QString> &windscribeOnlyIps)
{
    latestConnectingIp_ = connectingIp;
    latestProxyIp_ = proxyIp_;
    latestProxyPort_ = proxyPort_;
    latestIps_ = ips;
    latestWindscribeOnlyIps_ = windscribeOnlyIps;
    latestAllowLanTraffic_ = bAllowLanTraffic;
    latestIsCustomConfig_ = bIsCustomConfig;
    latestIsVpnConnected_ = isVpnConnected;
    latestEnabledState_ = true;
    bInitialized_ = true;
}

void FirewallController::firewallOff()
{
    isWanted_ = false;
    isOffRequested_ = true;
    if (!bInitialized_) {
        bStateChanged_ = true;
    } else {
        bStateChanged_ = (latestEnabledState_ != false);
    }
}

void FirewallController::commitFirewallOff()
{
    latestEnabledState_ = false;
    bInitialized_ = true;
}

bool FirewallController::isOnForRefresh()
{
    return !isOffRequested_ && firewallActualState();
}

bool FirewallController::whitelistPorts(const api_responses::StaticIpPortsVector &ports)
{
    // The ports' own cache: marking the firewall's committed state initialized here would revalidate a
    // state invalidated since (review round 6), and an off after it would be taken for "already off".
    if (!isPortsInitialized_) {
        bStateChanged_ = true;
        isPortsInitialized_ = true;
    } else {
        bStateChanged_ = (latestStaticIpPorts_.getAsStringWithDelimiters() != ports.getAsStringWithDelimiters());
    }
    latestStaticIpPorts_ = ports;
    return true;
}

bool FirewallController::deleteWhitelistPorts()
{
    // the same logic as in whitelistPorts with empty static ip ports vector
    return whitelistPorts(api_responses::StaticIpPortsVector());
}

bool FirewallController::isStateChanged()
{
    return bStateChanged_;
}
