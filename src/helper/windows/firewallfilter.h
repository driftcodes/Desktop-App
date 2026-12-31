#pragma once

#include <functional>

#include "ws_branding.h"
#include "apps_ids.h"
#include "fwpm_wrapper.h"

#include <ifdef.h>

#include "types/ipaddress.h"
#include "lan_rules.h"
#include "scoped_permit_plan.h"

#define UUID_LAYER L"367016b3-3af8-4966-8442-d8bb6435f4a0"
#define FIREWALL_SUBLAYER_NAMEW WS_APP_IDENTIFIER_W L"Firewall"

class FirewallFilter
{
public:
    static FirewallFilter &instance(FwpmWrapper *wrapper = nullptr)
    {
        static FirewallFilter ff(*wrapper);
        return ff;
    }

    void release();

    // ips are permitted for every program; windscribeOnlyIps only for Windscribe's own programs (see
    // setWindscribeAppsIds) - not svchost, so the Windows DNS client cannot relay other programs'
    // lookups through them. Returns false when a requested permit could not be added (e.g. Windscribe's
    // programs are unknown, so windscribeOnlyIps get no permit); the firewall is on either way.
    // endpoints: what the connection itself uses (proxy, its UDP relay, DNS servers for a hostname lookup;
    // server is taken from connectingIp): permitted in the local network whatever the LAN setting, each
    // for its own purpose only (lan_rules::localPermits).
    // bHoldLanPermit: turn the firewall on without its LAN permit (Allow LAN / custom config), e.g.
    // while the DNS baseline that keeps DNS off the LAN is not in place yet.
    // requireComplete (a client's restore after a helper restart): committed only with every requested
    // permit in; otherwise aborted, so the rules in place (kept from the previous instance) stay.
    bool on(const wchar_t *connectingIp, const std::vector<std::wstring> &ips, const std::vector<std::wstring> &windscribeOnlyIps,
            bool bAllowLocalTraffic, bool bIsCustomConfig, const lan_rules::Endpoints &endpoints,
            bool bHoldLanPermit = false, bool requireComplete = false, bool *isCommitted = nullptr);
    // false if the firewall could not be removed completely: nothing changed then (aborted), it stays
    // whole.
    bool off();
    // Removes the LAN permits of the firewall in place (kept from before, at service start) and
    // blocks DNS to IPv6 link-local: while no DNS baseline is in place they would let any program
    // query a router's DNS.
    bool holdLanPermit();
    // Rules kept from an earlier version (persistent): its permits for every program go, everything else
    // stays (rules_migration.h). All or nothing: if it fails, nothing has changed. Whether it is done (also
    // when there is nothing to do).
    bool migrateObsoletePermits();
    // Retries bringing the split-tunnel filters (app and IP exclusions) in line with the latest
    // settings, after an update that failed or could not read the firewall's state; called periodically.
    void retryPendingSplitTunnelUpdate();
    // true only if the firewall is known to be on (see firewallStatus()).
    bool currentStatus();
    // On, off, or unknown (the state could not be read).
    scoped_permits::FirewallStatus firewallStatus();
    // Whether the rules in place hold the default blocks (IPv4 and IPv6, both directions), and hold them
    // so that they are in force from the start of Windows (start_rules.h included): for rules an earlier
    // instance built, whose filters this one does not know. kUnreadable if they could not be read.
    scoped_permits::RuleSetCheck checkBootBlocks();
    // Always On without its default blocks, and no request of a client to build from. No firewall: the
    // smallest one (the default blocks, DHCP, loopback, neighbor discovery, the local network closed).
    // Rules there without the blocks: these are added, and every permit in place stays. Returns whether
    // the blocks were read back as installed afterwards.
    bool restoreBootProtection(bool bHoldLanPermit);
    // The split-tunnel permits (app and IP exclusions) this instance built match the latest settings.
    bool areSplitTunnelPermitsInSync();
    // Checks every filter this instance's last build added (both default blocks, every permit and
    // block, the split-tunnel permits) against what Windows has installed now, by filter id. Rules kept
    // from a previous instance are unknown to this one (kUnknownSet) until the client's restore
    // rebuilds them. A split-tunnel permit found missing makes them out of sync (rebuilt by the retry).
    scoped_permits::RuleSetCheck verifyInstalledRules();
    // Whether the main firewall's sublayer, and that of its rules for the first seconds of Windows, are gone
    // (false also when unreadable).
    bool isRemoved();
    // While rules are kept for a client (or its restore runs): split-tunnel changes are staged, not
    // applied on their own; the restore's firewall build applies them with everything else. Released,
    // a pending change is applied.
    void setSplitSyncHeld(bool isHeld);

    // split tunnelling parameters: each changes its part of the latest request, then the filters are
    // rebuilt from the whole request (see scoped_permits::SplitTunnelFilterSync)
    void setSplitTunnelingEnabled(bool isExclusiveMode);
    void setSplitTunnelingDisabled();

    void setSplitTunnelingAppsIds(const AppsIds &appsIds);
    // Dual-stack: ips holds IPv4 and/or IPv6 ranges; family is dispatched in
    // addPermitFilterForSplitRoutingWhitelistIps via isV4()/isV6().
    void setSplitTunnelingWhitelistIps(const std::vector<types::IpAddressRange> &ips);
    void setVpnAppsIds(const AppsIds &appsIds);
    // Windscribe's own programs for windscribeOnlyIps: the client and its bundled tools, ctrld and the
    // helper service.
    void setWindscribeAppsIds(const AppsIds &appsIds);

private:
    FwpmWrapper &fwpmWrapper_;
    GUID   subLayerGUID_;

    std::recursive_mutex mutex_;
    bool lastAllowLocalTraffic_;

    explicit FirewallFilter(FwpmWrapper &fwmpWrapper);

    bool currentStatusImpl(HANDLE engineHandle);
    scoped_permits::FirewallStatus firewallStatusImpl(HANDLE engineHandle);
    // The firewall's own rules; offImpl also takes those for the first seconds of Windows.
    bool removeMainRules(HANDLE engineHandle);
    bool offImpl(HANDLE engineHandle);

    bool addFilters(HANDLE engineHandle, const wchar_t *connectingIp, const std::vector<std::wstring> &ips,
                    const std::vector<std::wstring> &windscribeOnlyIps, bool bAllowLocalTraffic, bool bIsCustomConfig,
                    const lan_rules::Endpoints &endpoints, bool bHoldLanPermit, bool areDefaultBlocksAdded[2], bool *isSplitTunnelComplete);
    bool addPermitFilterForVpnAndSystemServices(HANDLE engineHandle, const wchar_t *ip, const lan_rules::Request &lanRequest);
    // The connection's own addresses in the local network (lan_rules::localPermits).
    bool addLocalPermits(HANDLE engineHandle, const lan_rules::Endpoints &endpoints, const lan_rules::Request &lanRequest);
    // The advanced parameters' remote, for OpenVPN (lan_rules::customRemotePermits).
    bool addCustomRemotePermits(HANDLE engineHandle, const lan_rules::Endpoints &endpoints, const lan_rules::Request &lanRequest);
    bool addCtrldBootstrapPermits(HANDLE engineHandle, const lan_rules::Endpoints &endpoints, const lan_rules::Request &lanRequest);
    bool addLanRule(HANDLE engineHandle, const lan_rules::Rule &rule, NET_LUID *luid);
    bool addLinkLocalDnsBlock(HANDLE engineHandle, std::vector<UINT64> *filterIds);
    // What stays permitted whatever the settings: DHCP, loopback, IPv6 link-local and neighbor discovery.
    bool addEssentialPermits(HANDLE engineHandle, std::vector<UINT64> *filterIds);
    std::vector<scoped_permits::BootBlockLayer> readBootBlocks(HANDLE engineHandle);
    // Runs body in one WFP transaction; if it does not commit, the recorded split-tunnel filter ids
    // are put back as they were (Windows keeps the old filters). Returns whether it committed.
    // body returns false when a step failed (e.g. a filter could not be deleted): aborted then.
    bool runTransaction(const std::function<bool()> &body);
    // The split-tunnel filters (from the latest request) and their sync; with mutex_ held.
    bool addSplitTunnelingFilters(HANDLE engineHandle);
    void syncSplitTunnelFilters();
    bool addPermitFilterForAppsIds(HANDLE engineHandle);
    bool addPermitFilterForSplitRoutingWhitelistIps(HANDLE engineHandle);

    // false if a filter could not be deleted (and was not already gone).
    bool removeAppsSplitTunnelingFilter(HANDLE engineHandle);
    bool removeIpsSplitTunnelingFilter(HANDLE engineHandle);
    bool removeAllSplitTunnelingFilters(HANDLE engineHandle);

    std::vector<std::wstring> tapAdapters_;

    // The split-tunnel settings requested (mode, excluded apps and IPs) and what Windows confirmed.
    scoped_permits::SplitTunnelFilterSync<scoped_permits::SplitTunnelState<AppsIds, std::vector<types::IpAddressRange>>> splitTunnel_;
    AppsIds vpnAppsIds_;
    AppsIds windscribeAppsIds_;

    std::vector<UINT64> filterIdsApps_;
    std::vector<UINT64> filterIdsSplitRoutingIps_;
    // Every other filter of the last committed build, for verifyInstalledRules().
    std::vector<UINT64> filterIdsDefaultBlocks_;
    std::vector<UINT64> filterIdsRequired_;
    bool isRuleSetKnown_ = false;  // this instance built the rules in place (and recorded their ids)
    bool isSplitSyncHeld_ = false;
};
