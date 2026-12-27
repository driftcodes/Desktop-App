#pragma once

#include <QObject>
#include <QSet>
#include "api_responses/staticips.h"
#include "../../../../helper/common/protection_report.h"

class IHelper;

// basic class FirewallController
// implement state changes logic
class FirewallController : public QObject
{
    Q_OBJECT
public:
    explicit FirewallController(QObject *parent);
    virtual ~FirewallController() {}

    // this function also uses for change firewall ips, then it is already enabled.
    // windscribeOnlyIps: addresses permitted only for Windscribe's own programs (Windows: the client,
    // its bundled tools, ctrld and the helper service), not for every program like ips. Only the
    // Windows controller uses it; elsewhere it is empty.
    virtual void firewallOn(const QString &connectingIp, const QSet<QString> &ips, bool bAllowLanTraffic, bool bIsCustomConfig,
                            bool isVpnConnected, const QSet<QString> &windscribeOnlyIps = QSet<QString>());
    // The selected proxy's address, for the next firewallOn ("" none; port 0: any, as a SOCKS5 proxy
    // chooses the port of its UDP relay). Only the Windows controller uses it: a proxy in the local
    // network stays reachable for Windscribe's programs with "Allow LAN traffic" off.
    void setProxyEndpoint(const QString &ip, uint port)
    {
        proxyIp_ = ip;
        proxyPort_ = port;
    }
    virtual void firewallOff();
    virtual bool firewallActualState() = 0;
    // Whether the helper applied the last firewallOn completely (Windows: including the DNS baseline
    // that keeps DNS off the LAN). An incomplete one is not committed, so the next update resends it.
    virtual bool isFirewallComplete() const { return true; }
    // What the last firewallOff that was sent came to (Windows; elsewhere a sent removal counts as done).
    virtual protection_report::FirewallOffResult lastFirewallOffResult() const { return protection_report::FirewallOffResult::kRemoved; }
    // Whether the firewall was last asked to be on (by firewallOn) rather than off: tells a firewall
    // that is intentionally off from one that should be on but is not (or whose state is unknown).
    bool isFirewallWanted() const { return isWanted_; }
    // Review round 4, A2: whether a refresh of the permits (a location or whitelist update, leaving a
    // connection, an Automatic mode's own check) treats the firewall as on. Not while a firewallOff asked
    // since the last firewallOn waits to be applied (refused before a restore, or a removal the helper
    // retries): the rules are still in place, but a refresh resending firewallOn would replace that off
    // in the request a restore replays. Only an actual firewallOn supersedes it. Otherwise the actual
    // state, as before (a firewall on from boot, Always On, or another process's session).
    bool isOnForRefresh();
    bool isFirewallOffRequested() const { return isOffRequested_; }
    // Whether the last firewall request applied successfully (committed) was an on, to this helper
    // instance. A false or lost answer commits nothing (review round 5, 1).
    bool isOnCommitted() const { return bInitialized_ && latestEnabledState_; }
    // Whether the last firewallOn that was applied successfully (committed) was the connected-state
    // one: a complete connecting-state firewall does not count for reporting connected.
    bool isConnectedStateCommitted() const { return bInitialized_ && latestEnabledState_ && latestIsVpnConnected_; }

    // Another helper instance answers (a restart), or a request's outcome is not known (an off not
    // confirmed, an on the helper did not apply completely or whose answer was lost): what was committed
    // before says nothing about what is installed now, so the next firewallOn/firewallOff is sent
    // whatever it is.
    void invalidateCommittedState() { bInitialized_ = false; }

    virtual bool whitelistPorts(const api_responses::StaticIpPortsVector &ports);
    virtual bool deleteWhitelistPorts();

    // Mac/Linux specific functions
    virtual void setVpnInterface_posix(const QString &vpnInterface) = 0;
    virtual void setFirewallOnBoot(bool bEnable, const QSet<QString>& ipTable = QSet<QString>(), bool isAllowLanTraffic = false) = 0;

protected:
    bool isStateChanged();

    // firewallOn()/firewallOff() only evaluate whether the desired state differs from the last
    // SUCCESSFULLY applied state; they no longer latch it. Platform subclasses call these commit
    // helpers after the apply actually succeeds, so a failed apply can't poison the change-detection
    // baseline — the next call still sees a change and retries instead of short-circuiting.
    void commitFirewallOn(const QString &connectingIp, const QSet<QString> &ips, bool bAllowLanTraffic, bool bIsCustomConfig, bool isVpnConnected,
                          const QSet<QString> &windscribeOnlyIps = QSet<QString>());
    void commitFirewallOff();

    QString proxyIp_;
    uint proxyPort_ = 0;
    QString latestConnectingIp_;
    QString latestProxyIp_;
    uint latestProxyPort_ = 0;
    QSet<QString> latestIps_;
    QSet<QString> latestWindscribeOnlyIps_;
    bool latestAllowLanTraffic_;
    bool latestIsCustomConfig_;
    bool latestEnabledState_;
    bool latestIsVpnConnected_;
    api_responses::StaticIpPortsVector latestStaticIpPorts_;
    bool bInitialized_;              // latestEnabledState_ and the rest describe what was last committed
    bool isPortsInitialized_ = false; // latestStaticIpPorts_ (its own: never revalidates the firewall's)
    bool bStateChanged_;
    bool isWanted_ = false;
    bool isOffRequested_ = false;
};
