#pragma once

#include "../apps_ids.h"
#include "../fwpm_wrapper.h"
#include "filter_transaction.h"
#include "types/ipaddress.h"

class CalloutFilter
{
public:
    explicit CalloutFilter(FwpmWrapper &fwmpWrapper);

    // Every change is one transaction and is read back (filter_transaction.h). false: not in place. The
    // filters of the call before stay if they are known to be unchanged and are not stale
    // (scoped_permits::mayKeepSplitTunnelFilters), otherwise everything is removed if possible. The next
    // call with the same parameters tries again.
    bool enable(UINT32 localIp, UINT32 vpnIp,
                const types::IpAddress &localIpV6, const types::IpAddress &vpnIpV6,
                const AppsIds &appsIds, const AppsIds &ctrldAppId,
                bool isExclude, bool allowLanTraffic,
                unsigned long vpnIfIndex);
    // false: not confirmed gone; retryPendingRemoval() (called periodically) and the next enable() remove it.
    bool disable();
    void retryPendingRemoval();

    // Remote IPs from the split tunneling hostname/CIDR list (resolved hostnames + manual
    // entries). Installs per-destination v6 filters on the VPN LUID, mode-dependent:
    //  - Inclusive: PERMITs bypassing the v6 anti-leak BLOCK, so any app can reach
    //    hostname-routed destinations through the tunnel.
    //  - Exclusive: BLOCKs, unconditionally — enforces that excluded destinations' v6
    //    never egresses the tunnel. When IpRoutes steers them off-tunnel the BLOCK is
    //    idle (traffic uses the physical LUID); when it can't (no v6 address or gateway
    //    on the physical adapter, route races), blocked v6 falls back to v4, which the
    //    host routes carry outside.
    // v4 entries are ignored here. Stored across enable/disable cycles; the next enable()
    // reapplies the list.
    void setV6WhitelistIps(const std::vector<types::IpAddressRange> &ips);

    // Exempts these programs' UDP from the bind redirect (udp_redirect_exemption.h), without touching
    // the rest; empty: none. Kept across enable() until changed or forgotten.
    udp_redirect_exemption::State setUdpRedirectExemption(const AppsIds &appsIds);
    udp_redirect_exemption::State udpRedirectExemptionState();
    void forgetUdpRedirectExemption();

    static bool removeAllFilters(FwpmWrapper &fwmpWrapper);

private:
    struct Request {
        UINT32 localIp = 0;
        UINT32 vpnIp = 0;
        types::IpAddress localIpV6;
        types::IpAddress vpnIpV6;
        AppsIds appsIds;
        AppsIds ctrldAppId;
        bool isExclude = false;
        bool isAllowLanTraffic = false;
        unsigned long vpnIfIndex = 0;

        // ctrldAppId (this service's own programs) does not decide a rebuild.
        bool operator==(const Request &r) const
        {
            return localIp == r.localIp && vpnIp == r.vpnIp && localIpV6 == r.localIpV6 && vpnIpV6 == r.vpnIpV6 &&
                   appsIds == r.appsIds && isExclude == r.isExclude && isAllowLanTraffic == r.isAllowLanTraffic &&
                   vpnIfIndex == r.vpnIfIndex;
        }
    };

    struct Exemption {
        AppsIds appsIds;
        bool empty() const { return appsIds.count() == 0; }
        bool operator==(const Exemption &e) const { return appsIds == e.appsIds; }
    };

    struct Installed {
        Request request;
        std::vector<types::IpAddressRange> list;
        // Per-destination v6 filters are installed on the VPN LUID (when the list has v6 entries): in
        // inclusive mode a PERMIT alongside the app-wide BLOCK, in exclusive mode a BLOCK. The LUID is
        // stored as UINT64 to keep Windows-specific includes out of this header.
        bool isListActive = false;
        UINT64 vpnLuid = 0;
        bool isV6Redirected = false;
        std::vector<UINT64> filterIds;  // all but the ones below
        std::vector<UINT64> listIds;
        Exemption exemption;
        std::vector<UINT64> exemptionIds;
    };

    // The WFP calls behind filter_transaction::FilterKeeper. Used with the wrapper's lock held (Lock).
    class Backend
    {
    public:
        using Request = CalloutFilter::Request;
        using List = std::vector<types::IpAddressRange>;
        using Installed = CalloutFilter::Installed;
        using Exemption = CalloutFilter::Exemption;

        explicit Backend(FwpmWrapper &fwmpWrapper) : fwmpWrapper_(fwmpWrapper) {}

        bool begin() { return fwmpWrapper_.beginTransaction(); }
        bool commit() { return fwmpWrapper_.endTransaction(); }
        bool abort() { return fwmpWrapper_.abortTransaction(); }
        bool removeAll() { return removeAllObjectsLocked(engineHandle_); }
        bool build(Installed &next);
        bool replaceList(Installed &next, const List &list);
        bool isInstalled(const Installed &installed);
        bool isAllRemoved();
        bool mayKeep(const Request &previous, const Request &next) const;
        bool mayExempt(const Request &request, const Exemption &exemption) const;
        bool addExemption(const Installed &installed, const Exemption &exemption, std::vector<UINT64> &ids);
        bool deleteFilters(const std::vector<UINT64> &ids);
        bool areInstalled(const std::vector<UINT64> &ids);
        bool areGone(const std::vector<UINT64> &ids);

        class Lock
        {
        public:
            explicit Lock(Backend &backend) : backend_(backend)
            {
                backend_.engineHandle_ = backend_.fwmpWrapper_.getHandleAndLock();
            }
            ~Lock()
            {
                backend_.engineHandle_ = nullptr;
                backend_.fwmpWrapper_.unlock();
            }
            Lock(const Lock &) = delete;
            Lock &operator=(const Lock &) = delete;

        private:
            Backend &backend_;
        };

    private:
        FwpmWrapper &fwmpWrapper_;
        HANDLE engineHandle_ = nullptr;
    };

    static bool addProviderContext(HANDLE engineHandle, const GUID &guid, UINT32 localIp, UINT32 vpnIp, bool isExclude);
    static bool addProviderContextV6(HANDLE engineHandle, const GUID &guid, const types::IpAddress &localIp, const types::IpAddress &vpnIp, bool isExclude);
    static bool addCallouts(HANDLE engineHandle, bool withV6);
    static bool addSubLayer(HANDLE engineHandle);
    static bool addFilters(HANDLE engineHandle, bool withTcpFilters, bool withV6,
                           const AppsIds &appsIds, const AppsIds &ctrldAppId,
                           bool isExclude, unsigned long vpnIfIndex, std::vector<UINT64> &ids);

    static bool deleteSublayer(HANDLE engineHandle);
    // Deletes the sublayer with its filters, the callouts and the provider contexts. Caller must
    // hold an open engine handle and an active FwpmTransaction.
    // false if an object could not be removed (one that is not there counts as removed).
    static bool removeAllObjectsLocked(HANDLE engineHandle);

    // The per-destination v6 filters (see setV6WhitelistIps). Caller must hold an open engine handle and
    // an active FwpmTransaction, and abort it on false.
    static bool addV6WhitelistFilters(HANDLE engineHandle, const std::vector<types::IpAddressRange> &ips, bool isExclude,
                                      UINT64 vpnLuidValue, std::vector<UINT64> &ids);

    std::recursive_mutex mutex_;
    Backend backend_;
    filter_transaction::FilterKeeper<Backend> keeper_;
};
