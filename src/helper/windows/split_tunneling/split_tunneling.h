#pragma once

#include "hostnames_manager/hostnames_manager.h"
#include "callout_filter.h"
#include "routes_manager.h"
#include "split_tunnel_service_manager.h"
#include "../apps_ids.h"

class SplitTunneling
{
public:
    static SplitTunneling &instance(FwpmWrapper *wrapper = nullptr)
    {
        static SplitTunneling st(*wrapper);
        return st;
    }

    void release();
    // A helper stop that keeps protection for the next instance (scoped_permits::keepProtectionAtStop):
    // the firewall's split-tunnel permits (the excluded apps and addresses) stay; the callout and its
    // driver service stop, and the routes this helper created are deleted (it knows them now; the
    // tunnel they bypass ends with this stop).
    void releaseKeepingPermits();

    // false if the state could not be applied (the split tunnel driver did not start, say).
    bool setSettings(bool isEnabled, bool isExclude, const std::vector<std::wstring>& apps, const std::vector<std::wstring>& ips,
                     const std::vector<std::string>& hosts, bool isAllowLanTraffic);
    bool setConnectStatus(ConnectStatus& connectStatus);
    bool updateState();
    // Deletes split tunneling routes and filters left behind by a failed cleanup (called periodically).
    void retryPendingCleanup()
    {
        hostnamesManager_.retryPendingCleanup();
        calloutFilter_.retryPendingRemoval();
    }

    // What this helper applies, for the client to compare with what it asked for: a helper that
    // restarted runs on its defaults (split tunneling off, no apps) until the client sends them again.
    struct Confirmation {
        bool isEnabled;
        bool isExclude;
        std::vector<std::wstring> apps;
        bool areAppsResolved;
        std::vector<std::wstring> ips;    // as received (e.g. the VLESS server's address)
        std::vector<std::wstring> hosts;  // as received
        // The routes for the valid IP exclusions are in place (a destination that needs none, such as
        // a directly attached one, counts), and none that should be gone is left. Hostnames resolve
        // asynchronously and are not waited for.
        bool areRoutesApplied;
    };
    Confirmation confirmation()
    {
        return {isSplitTunnelEnabled_, isExclude_, apps_, unresolvedApps_.empty(), receivedIps_, receivedHosts_,
                hostnamesManager_.areManualRoutesApplied()};
    }
    // The programs exempted from the UDP redirect while a VPN session is active (udp_redirect_exemption.h);
    // empty: none. Changes nothing else: no routes, firewall rules, lookups or connections.
    udp_redirect_exemption::State setUdpRedirectExemption(const std::vector<std::wstring> &apps);
    udp_redirect_exemption::State udpRedirectExemptionState() { return calloutFilter_.udpRedirectExemptionState(); }
    void setReceivedLists(const std::vector<std::wstring> &ips, const std::vector<std::wstring> &hosts)
    {
        receivedIps_ = ips;
        receivedHosts_ = hosts;
    }

    // false if the callout objects could not all be removed.
    static bool removeAllFilters(FwpmWrapper& fwmpWrapper);

    // Looks for Windscribe's programs again when none could be identified at service start (the
    // scoped firewall and DNS permits need them). Returns how many are known afterwards.
    size_t redetectWindscribeAppsIfMissing();
    // The same for ctrld alone, which a proxied session that uses it needs to be known.
    void redetectDnsProxyIfMissing();

private:
    CalloutFilter calloutFilter_;
    RoutesManager routesManager_;
    HostnamesManager hostnamesManager_;
    SplitTunnelServiceManager splitTunnelServiceManager_;

    AppsIds vpnMainExecutableId_;
    AppsIds vpnOtherExecutablesId_;
    AppsIds ctrldExecutableId_;

    ConnectStatus connectStatus_;
    bool isSplitTunnelEnabled_ = false;
    bool isExclude_ = false;
    bool isAllowLanTraffic_ = false;
    std::vector<std::wstring> apps_;
    std::vector<std::wstring> unresolvedApps_;
    std::vector<std::wstring> receivedIps_;
    std::vector<std::wstring> receivedHosts_;
    bool prevIsSplitTunnelActive_ = false;
    bool prevIsExclude_ = false;
    // LUID of the VPN adapter of the last connected state. Kept after disconnect: a "default
    // adapter" with this LUID is the tunnel, never a valid exclusive redirect target (#2048).
    // While a later session is not connected yet, the per-app and per-destination blocks stay on
    // this adapter so a reconnect does not lift them while it is still up.
    // Not the ifIndex: Windows reuses the index of a removed tunnel adapter for a new physical
    // one, which would then be mistaken for the tunnel.
    UINT64 lastVpnLuid_ = 0;
    size_t windscribeAppsCount_ = 0;

    SplitTunneling(FwpmWrapper& fwpmWrapper);
    void detectVpnExecutables();
    void publishWindscribeAppsIds();
};
