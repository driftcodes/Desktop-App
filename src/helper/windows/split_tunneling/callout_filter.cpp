#include "ws_branding.h"
#include <Windows.h>
#include <Fwpmu.h>
#include <initguid.h>
#include <iphlpapi.h>
#include <ws2tcpip.h>
#include <spdlog/spdlog.h>

#include "callout_filter.h"
#include "../scoped_permit_plan.h"
#include "../utils.h"
#include "types/ipaddress.h"

DEFINE_GUID(
    BIND_CALLOUT_GUID,
    0x5DF29179,
    0x344E,
    0x4F9C,
    0xA4, 0x5D, 0xC3, 0x0F, 0x95, 0x9B, 0x01, 0x2D
);

DEFINE_GUID(
    TCP_CALLOUT_GUID,
    0xB53C4ADE,
    0x7A35,
    0x4A63,
    0xB6, 0x90, 0xD9, 0x6B, 0xD4, 0x26, 0x23, 0x03
);

DEFINE_GUID(
    BIND_CALLOUT_V6_GUID,
    0x6EF39280,
    0x455F,
    0x4A9D,
    0xB5, 0x6E, 0xD4, 0x1F, 0xA6, 0xAC, 0x02, 0x36
);

DEFINE_GUID(
    TCP_CALLOUT_V6_GUID,
    0xC64D5BEF,
    0x8B46,
    0x4B74,
    0xC7, 0xA1, 0xEA, 0x7C, 0xE5, 0x37, 0x34, 0x14
);

DEFINE_GUID(
    CALLOUT_PROVIDER_CONTEXT_IP_GUID,
    0x9DCD5EC9,
    0x56A2,
    0x42D3,
    0xA1, 0x8A, 0x52, 0xA7, 0x99, 0xA1, 0xD4, 0x62
);

DEFINE_GUID(
    CALLOUT_PROVIDER_CONTEXT_IPV6_GUID,
    0xAEE46FCA,
    0x67B3,
    0x43E4,
    0xB2, 0x9B, 0x63, 0xA8, 0x8A, 0xB2, 0xE5, 0x73
);

DEFINE_GUID(
    SUBLAYER_CALLOUT_GUID,
    0xB32BE898,
    0x4077,
    0x45E2,
    0xBC, 0x77, 0x1F, 0xA4, 0x6E, 0x99, 0x4A, 0x4B
);


#pragma pack(push,1)
typedef struct CALLOUT_DATA_
{
    UINT32 localIp;
    UINT32 vpnIp;
    UINT8 isExclude;

    // this is a list of addresses represented by pairs of addreses and masks:
    // excludeAddresses[0] -> Address_0; excludeAddresses[1] -> Mask_0
    // .....
    // excludeAddresses[cntExcludeAddresses - 2] -> Address_last; excludeAddresses[cntExcludeAddresses - 1] -> Mask_last
    UINT16 cntExcludeAddresses;
    UINT32 excludeAddresses[1];

} CALLOUT_DATA;

typedef struct CALLOUT_DATA_V6_
{
    UINT8 localIp[16];
    UINT8 vpnIp[16];
    UINT8 isExclude;

    // Pairs of 16-byte entries: address then mask (each IN6_ADDR-sized).
    // cntExcludeAddresses is the total number of 16-byte entries (pairs * 2).
    UINT16 cntExcludeAddresses;
    UINT8 excludeAddresses[1];

} CALLOUT_DATA_V6;
#pragma pack(pop)

// Destinations the driver never redirects (local address ranges).
static const std::vector<std::string> kLanRangesV4 = {
    "10.0.0.0/9",    // this and the following 10.x.x.x ranges represent the range 10.0.0.0 - 10.254.255.255,
    "10.128.0.0/10", // specifically excluding the reserved range of 10.255.255.0/24
    "10.192.0.0/11",
    "10.224.0.0/12",
    "10.240.0.0/13",
    "10.248.0.0/14",
    "10.252.0.0/15",
    "10.254.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
};

static const std::vector<std::string> kLanRangesV6 = {
    "::1/128",
    "fe80::/10",
    "fc00::/7",
    "ff00::/8",
};

static std::vector<types::IpAddressRange> toIpAddressRanges(const std::vector<std::string> &ranges)
{
    std::vector<types::IpAddressRange> result;
    result.reserve(ranges.size());
    for (const auto &it : ranges) {
        result.emplace_back(it);
    }
    return result;
}

static void prefixToMaskV6(UINT8 prefix, UINT8 mask[16])
{
    memset(mask, 0, 16);
    for (int i = 0; i < 16; i++) {
        if (prefix >= 8) {
            mask[i] = 0xFF;
            prefix -= 8;
        } else {
            mask[i] = static_cast<UINT8>(0xFF << (8 - prefix));
            prefix = 0;
        }
    }
}


CalloutFilter::CalloutFilter(FwpmWrapper &fwmpWrapper) : backend_(fwmpWrapper), keeper_(backend_)
{
}

bool CalloutFilter::enable(UINT32 localIp, UINT32 vpnIp,
                           const types::IpAddress &localIpV6, const types::IpAddress &vpnIpV6,
                           const AppsIds &appsIds, const AppsIds &ctrldAppId,
                           bool isExclude, bool isAllowLanTraffic,
                           unsigned long vpnIfIndex)
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);

    spdlog::debug("CalloutFilter::enable()");

    Request request;
    request.localIp = localIp;
    request.vpnIp = vpnIp;
    request.localIpV6 = localIpV6;
    request.vpnIpV6 = vpnIpV6;
    request.appsIds = appsIds;
    request.ctrldAppId = ctrldAppId;
    request.isExclude = isExclude;
    request.isAllowLanTraffic = isAllowLanTraffic;
    request.vpnIfIndex = vpnIfIndex;

    Backend::Lock lock(backend_);
    const bool isInPlace = keeper_.enable(request);
    if (!isInPlace) {
        spdlog::error("CalloutFilter::enable(), the split tunnel filters are not in place; {}",
                      keeper_.isUnknown() ? "what Windows has is not known"
                                          : keeper_.installed() ? "the previous ones stay" : "none are");
    }
    return isInPlace;
}

bool CalloutFilter::disable()
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);

    spdlog::debug("CalloutFilter::disable()");
    Backend::Lock lock(backend_);
    const bool isRemoved = keeper_.disable();
    if (!isRemoved) {
        spdlog::error("CalloutFilter::disable(), the split tunnel filters are not confirmed gone; retrying");
    }
    return isRemoved;
}

void CalloutFilter::retryPendingRemoval()
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    Backend::Lock lock(backend_);
    keeper_.retryPendingRemoval();
}

void CalloutFilter::setV6WhitelistIps(const std::vector<types::IpAddressRange> &ips)
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    Backend::Lock lock(backend_);
    if (!keeper_.setList(ips)) {
        spdlog::error("CalloutFilter::setV6WhitelistIps(), the per-destination IPv6 filters are not updated; tried again with the next list");
    }
}

udp_redirect_exemption::State CalloutFilter::setUdpRedirectExemption(const AppsIds &appsIds)
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    Backend::Lock lock(backend_);
    Exemption exemption;
    exemption.appsIds = appsIds;
    return keeper_.setExemption(exemption);
}

udp_redirect_exemption::State CalloutFilter::udpRedirectExemptionState()
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    Backend::Lock lock(backend_);
    return keeper_.exemptionState();
}

void CalloutFilter::forgetUdpRedirectExemption()
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    keeper_.forgetExemption();
}

bool CalloutFilter::Backend::build(Installed &next)
{
    const Request &request = next.request;

    // The v6 redirect machinery needs the address the driver actually rewrites the app's
    // source to, and that is mode-dependent (CalloutFunctions.c, ClassifyFnV6): exclusive
    // rewrites to the physical adapter's v6 (localIpV6) and never reads vpnIp; inclusive
    // rewrites to the tunnel's v6 (vpnIpV6) and never reads localIp. Each mode is therefore
    // gated on its own redirect target only.
    //
    // Requiring vpnIpV6 in exclusive mode would withhold a working redirect over the
    // adapter-info race (tunnel v6 not yet assigned at capture) and degrade excluded apps to
    // the per-app v6 BLOCK below — v4-only for the session. Requiring localIpV6 in inclusive
    // mode used to withhold the redirect on machines whose physical adapter has no routable
    // v6 (link-local only — e.g. an RA default route advertised without a usable prefix),
    // which left included apps with no v6 path at all: routing sends them out the physical
    // adapter because the tunnel's ::/0 is a deliberate last-resort route (see
    // Routes::calcLastResortMetric), and Ipv6Firewall's per-app BLOCK then denies the rest.
    const bool localV6Ok = request.localIpV6.isValid() && request.localIpV6.isV6();
    const bool vpnV6Ok = request.vpnIpV6.isValid() && request.vpnIpV6.isV6();
    const bool withV6 = request.isExclude ? localV6Ok : vpnV6Ok;
    next.isV6Redirected = withV6;

    spdlog::debug("CalloutFilter::enable(), isExclude={}, withV6={} (localV6Ok={}, vpnV6Ok={})",
                  request.isExclude, withV6, localV6Ok, vpnV6Ok);

    if (!addProviderContext(engineHandle_, CALLOUT_PROVIDER_CONTEXT_IP_GUID, request.localIp, request.vpnIp, request.isExclude)) {
        spdlog::error("CalloutFilter::enable(), addProviderContext failed");
        return false;
    }
    if (withV6 && !addProviderContextV6(engineHandle_, CALLOUT_PROVIDER_CONTEXT_IPV6_GUID, request.localIpV6, request.vpnIpV6,
                                        request.isExclude)) {
        spdlog::error("CalloutFilter::enable(), addProviderContextV6 failed");
        return false;
    }
    if (!addCallouts(engineHandle_, withV6)) {
        spdlog::error("CalloutFilter::enable(), FwpmCalloutAdd failed");
        return false;
    }
    if (!addSubLayer(engineHandle_)) {
        spdlog::error("CalloutFilter::enable(), addSubLayer failed");
        return false;
    }
    if (!addFilters(engineHandle_, !request.isExclude && request.isAllowLanTraffic, withV6, request.appsIds, request.ctrldAppId,
                    request.isExclude, request.vpnIfIndex, next.filterIds)) {
        spdlog::error("CalloutFilter::enable(), addFilters failed");
        return false;
    }

    // Activate the per-destination v6 filters (see setV6WhitelistIps) and reapply any IPs
    // pushed before this enable() ran (HostnamesManager::enable() fires first in
    // SplitTunneling::updateState()). Inclusive gating matches the anti-leak BLOCK in
    // addFilters(); the exclusive case is not gated on appsIds — hostname/CIDR exclusions
    // work without any excluded apps.
    //
    // The exclusive BLOCK is deliberately unconditional (not gated on withV6): it enforces
    // "excluded destinations' v6 never egresses the tunnel" regardless of why off-tunnel
    // steering is unavailable. When IpRoutes *can* steer (physical adapter has both a v6
    // address and a v6 gateway — selected independently in AdapterUtils_win), the traffic
    // uses the physical LUID and the BLOCK never matches; when it can't (no address, no
    // gateway despite a global address — static config or expired RA, host-route races,
    // third-party route interference), the blocked v6 falls back to v4, which the v4 host
    // routes carry outside the tunnel.
    const bool v6InclusiveAntiLeak = !request.isExclude && request.appsIds.count() > 0;
    const bool v6ExclusiveDestinationBlock = request.isExclude;
    if (request.vpnIfIndex == 0 || !(v6InclusiveAntiLeak || v6ExclusiveDestinationBlock)) {
        return true;
    }
    NET_LUID vpnLuid = { 0 };
    const NETIO_STATUS luidRet = ConvertInterfaceIndexToLuid(static_cast<NET_IFINDEX>(request.vpnIfIndex), &vpnLuid);
    if (luidRet != NO_ERROR) {
        // Reachable only in exclusive mode when addFilters() didn't already convert
        // (and fail on) the same index — no per-app v6 BLOCK was installed there.
        // Fail enable() rather than silently leak excluded destinations' v6.
        spdlog::error("CalloutFilter::enable(), ConvertInterfaceIndexToLuid failed for vpnIfIndex={}: {}", request.vpnIfIndex, luidRet);
        return false;
    }
    next.isListActive = true;
    next.vpnLuid = vpnLuid.Value;
    // Part of the fail-loud contract: without these filters the split tunnel
    // either over-blocks hostname-routed destinations (inclusive) or leaks
    // excluded destinations' v6 (exclusive), so a failed install fails enable().
    return addV6WhitelistFilters(engineHandle_, next.list, request.isExclude, next.vpnLuid, next.listIds);
}

bool CalloutFilter::Backend::replaceList(Installed &next, const List &list)
{
    // One that could not be deleted fails the change: it would stay next to the new ones, untracked.
    const bool areRemoved = deleteFilters(next.listIds);
    next.listIds.clear();
    return areRemoved && addV6WhitelistFilters(engineHandle_, list, next.request.isExclude, next.vpnLuid, next.listIds);
}

bool CalloutFilter::Backend::isInstalled(const Installed &installed)
{
    return areInstalled(installed.filterIds) && areInstalled(installed.listIds);
}

bool CalloutFilter::Backend::isAllRemoved()
{
    // The sublayer cannot go while a filter is left in it.
    bool isGone = false;
    return Utils::isSublayerGone(engineHandle_, SUBLAYER_CALLOUT_GUID, isGone) && isGone;
}

static std::vector<std::string> toList(const AppsIds &apps)
{
    std::vector<std::string> ids;
    for (size_t i = 0; i < apps.count(); ++i) {
        const FWP_BYTE_BLOB *id = apps.getAppId(i);
        ids.emplace_back(reinterpret_cast<const char *>(id->data), id->size);
    }
    return ids;
}

bool CalloutFilter::Backend::mayKeep(const Request &previous, const Request &next) const
{
    // What the driver rewrites the source address to; see build(). In exclusive mode the tunnel only
    // decides where the blocks are: the redirect stays right when it connects or changes.
    const bool isSameTarget = next.isExclude ? previous.localIp == next.localIp && previous.localIpV6 == next.localIpV6
                                             : previous.vpnIp == next.vpnIp && previous.vpnIpV6 == next.vpnIpV6 &&
                                                   previous.vpnIfIndex == next.vpnIfIndex;
    return scoped_permits::mayKeepSplitTunnelFilters(previous.isExclude, next.isExclude, isSameTarget, toList(previous.appsIds),
                                                     toList(next.appsIds));
}

bool CalloutFilter::Backend::mayExempt(const Request &request, const Exemption &exemption) const
{
    return scoped_permits::mayExemptFromUdpRedirect(request.isExclude, toList(request.appsIds), toList(exemption.appsIds));
}

bool CalloutFilter::Backend::addExemption(const Installed &installed, const Exemption &exemption, std::vector<UINT64> &ids)
{
    // Above the bind filters' weight 0: within a sublayer the first terminating match decides, so the
    // redirect callout is not reached for these programs' UDP.
    std::vector<FWPM_FILTER_CONDITION> conditions;
    for (size_t i = 0; i < exemption.appsIds.count(); ++i) {
        FWPM_FILTER_CONDITION condition;
        condition.fieldKey = FWPM_CONDITION_ALE_APP_ID;
        condition.matchType = FWP_MATCH_EQUAL;
        condition.conditionValue.type = FWP_BYTE_BLOB_TYPE;
        condition.conditionValue.byteBlob = (FWP_BYTE_BLOB *)exemption.appsIds.getAppId(i);
        conditions.push_back(condition);
    }
    FWPM_FILTER_CONDITION udp;
    udp.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    udp.matchType = FWP_MATCH_EQUAL;
    udp.conditionValue.type = FWP_UINT8;
    udp.conditionValue.uint8 = IPPROTO_UDP;
    conditions.push_back(udp);

    std::vector<GUID> layers = {FWPM_LAYER_ALE_BIND_REDIRECT_V4};
    if (installed.isV6Redirected) {
        layers.push_back(FWPM_LAYER_ALE_BIND_REDIRECT_V6);
    }
    for (const GUID &layer : layers) {
        FWPM_FILTER filter = { 0 };
        filter.subLayerKey = SUBLAYER_CALLOUT_GUID;
        filter.layerKey = layer;
        filter.displayData.name = (wchar_t *)WS_PRODUCT_NAME_W L" UDP redirect exemption for the local proxy";
        filter.weight.type = FWP_UINT8;
        filter.weight.uint8 = 13;
        filter.numFilterConditions = static_cast<UINT32>(conditions.size());
        filter.filterCondition = conditions.data();
        filter.action.type = FWP_ACTION_PERMIT;

        UINT64 filterId = 0;
        const DWORD ret = FwpmFilterAdd(engineHandle_, &filter, NULL, &filterId);
        if (ret != ERROR_SUCCESS) {
            spdlog::error("CalloutFilter::addExemption(), FwpmFilterAdd failed ({}): {}",
                          layer == FWPM_LAYER_ALE_BIND_REDIRECT_V4 ? "IPv4" : "IPv6", ret);
            return false;
        }
        ids.push_back(filterId);
    }
    return true;
}

bool CalloutFilter::Backend::deleteFilters(const std::vector<UINT64> &ids)
{
    return scoped_permits::deleteRecordedFilters(ids, [this](UINT64 id) {
        const DWORD ret = FwpmFilterDeleteById0(engineHandle_, id);
        if (ret == ERROR_SUCCESS) {
            return scoped_permits::DeleteResult::kDeleted;
        }
        if (ret == FWP_E_FILTER_NOT_FOUND) {
            return scoped_permits::DeleteResult::kNotFound;
        }
        spdlog::error("CalloutFilter: FwpmFilterDeleteById0 failed for filter {}: {}", id, ret);
        return scoped_permits::DeleteResult::kFailed;
    });
}

bool CalloutFilter::Backend::areInstalled(const std::vector<UINT64> &ids)
{
    size_t missing = 0;
    size_t unreadable = 0;
    Utils::lookupFilterIds(engineHandle_, ids, missing, unreadable);
    if (missing > 0 || unreadable > 0) {
        spdlog::error("CalloutFilter: read back: of {} filter(s), {} missing, {} not readable", ids.size(), missing, unreadable);
        return false;
    }
    return true;
}

bool CalloutFilter::Backend::areGone(const std::vector<UINT64> &ids)
{
    size_t missing = 0;
    size_t unreadable = 0;
    Utils::lookupFilterIds(engineHandle_, ids, missing, unreadable);
    return missing == ids.size();
}

bool CalloutFilter::addV6WhitelistFilters(HANDLE engineHandle, const std::vector<types::IpAddressRange> &ips, bool isExclude,
                                          UINT64 vpnLuidValue, std::vector<UINT64> &ids)
{
    if (ips.empty()) {
        return true;
    }

    // addFilterV6 internally skips ranges whose family doesn't match and turns into a
    // no-op when no v6 entries remain, so passing the dual-stack vector unfiltered is
    // safe. It does, however, pack all matching ranges into a single filter via repeated
    // FWPM_CONDITION_IP_REMOTE_ADDRESS conditions (WFP OR's same-field conditions),
    // which keeps the per-packet cost flat as the list grows.
    //
    // persistent=false in both branches: SUBLAYER_CALLOUT_GUID is transient; persistent
    // filters in a transient sublayer fail to register with FWP_E_LIFETIME_MISMATCH.
    NET_LUID vpnLuid;
    vpnLuid.Value = vpnLuidValue;

    bool ok;
    if (isExclude) {
        // Exclusive: BLOCK excluded destinations' v6 on the VPN LUID. Weight 4 for
        // consistency with the other anti-leak BLOCKs; nothing competes with it here.
        ok = Utils::addFilterV6(engineHandle, &ids, FWP_ACTION_BLOCK, 4,
                                SUBLAYER_CALLOUT_GUID,
                                (wchar_t *)WS_PRODUCT_NAME_W L" v6 excluded destinations block on VPN",
                                &vpnLuid, &ips, 0, 0, nullptr, false);
    } else {
        // Inclusive: PERMIT through the anti-leak BLOCK. Weight 5 — above the BLOCK (4);
        // relative order against the per-app PERMIT (6) doesn't matter between two PERMITs.
        ok = Utils::addFilterV6(engineHandle, &ids, FWP_ACTION_PERMIT, 5,
                                SUBLAYER_CALLOUT_GUID,
                                (wchar_t *)WS_PRODUCT_NAME_W L" v6 whitelist permit on VPN",
                                &vpnLuid, &ips, 0, 0, nullptr, false);
    }
    if (!ok) {
        spdlog::error("CalloutFilter::addV6WhitelistFilters(), addFilterV6 failed (isExclude={})", isExclude);
    }
    return ok;
}

bool CalloutFilter::addProviderContext(HANDLE engineHandle, const GUID &guid, UINT32 localIp, UINT32 vpnIp, bool isExclude)
{
    const std::vector<std::string> &lanRanges = kLanRangesV4;

    bool bRet = true;
    FWP_BYTE_BLOB         byteBlob = { 0 };

    // fill callout data struct
    // here is some C style code needed to fill the structure and pass it to the driver
    std::vector<unsigned char> data;
    data.resize(sizeof(CALLOUT_DATA) - sizeof(CALLOUT_DATA().excludeAddresses) + lanRanges.size() * 2 * sizeof(UINT32));
    CALLOUT_DATA *proxyData = reinterpret_cast<CALLOUT_DATA *>(data.data());

    proxyData->localIp = localIp;
    proxyData->vpnIp = vpnIp;
    proxyData->isExclude = isExclude;
    proxyData->cntExcludeAddresses = lanRanges.size() * 2;

    int ind = 0;
    for (const auto &it: lanRanges) {
        types::IpAddressRange addr(it);
        proxyData->excludeAddresses[ind++] = addr.address().ipv4HostOrder();
        proxyData->excludeAddresses[ind++] = addr.ipv4MaskHostOrder();
    }

    FWPM_PROVIDER_CONTEXT1 providerContext = { 0 };
    UINT64 providerContextId;

    providerContext.displayData.name = (wchar_t*)WS_PRODUCT_NAME_W " provider context for callout driver";
    providerContext.providerContextKey = guid;
    providerContext.type = FWPM_GENERAL_CONTEXT;

    providerContext.dataBuffer = &byteBlob;
    providerContext.dataBuffer->size = data.size();
    providerContext.dataBuffer->data = (UINT8*)data.data();

    DWORD ret = FwpmProviderContextAdd1(engineHandle, &providerContext, 0, &providerContextId);
    if (ret != ERROR_SUCCESS) {
        spdlog::error("CalloutFilter::addProviderContext(): {}", ret);
        bRet = false;
    }

    return bRet;
}

bool CalloutFilter::addProviderContextV6(HANDLE engineHandle, const GUID &guid, const types::IpAddress &localIp, const types::IpAddress &vpnIp, bool isExclude)
{
    const std::vector<std::string> &lanRangesV6 = kLanRangesV6;

    std::vector<unsigned char> data;
    data.resize(sizeof(CALLOUT_DATA_V6) - sizeof(CALLOUT_DATA_V6().excludeAddresses) + lanRangesV6.size() * 2 * 16);
    CALLOUT_DATA_V6 *proxyData = reinterpret_cast<CALLOUT_DATA_V6 *>(data.data());

    if (localIp.isValid() && localIp.isV6())
        memcpy(proxyData->localIp, localIp.bytes(), 16);
    else
        memset(proxyData->localIp, 0, 16);

    if (vpnIp.isValid() && vpnIp.isV6())
        memcpy(proxyData->vpnIp, vpnIp.bytes(), 16);
    else
        memset(proxyData->vpnIp, 0, 16);

    proxyData->isExclude = isExclude;
    proxyData->cntExcludeAddresses = static_cast<UINT16>(lanRangesV6.size() * 2);

    int ind = 0;
    for (const auto &it : lanRangesV6) {
        types::IpAddressRange addr(it);
        UINT8 mask[16];
        prefixToMaskV6(addr.prefixLength(), mask);

        // Store the address in canonical form (host bits cleared). The kernel callout compares
        // (remoteAddr & mask) against the stored address directly, so a non-canonical CIDR like
        // fe80::1/10 would otherwise never match anything. Masking once here keeps the per-packet
        // comparison cheap and removes the foot-gun for future entries.
        UINT8 canonicalAddr[16];
        const UINT8 *raw = addr.address().bytes();
        for (int b = 0; b < 16; b++) {
            canonicalAddr[b] = raw[b] & mask[b];
        }
        memcpy(&proxyData->excludeAddresses[ind * 16], canonicalAddr, 16);
        ind++;
        memcpy(&proxyData->excludeAddresses[ind * 16], mask, 16);
        ind++;
    }

    FWP_BYTE_BLOB byteBlob = { 0 };
    FWPM_PROVIDER_CONTEXT1 providerContext = { 0 };
    UINT64 providerContextId;

    providerContext.displayData.name = (wchar_t*)WS_PRODUCT_NAME_W " provider context for callout driver (IPv6)";
    providerContext.providerContextKey = guid;
    providerContext.type = FWPM_GENERAL_CONTEXT;
    providerContext.dataBuffer = &byteBlob;
    providerContext.dataBuffer->size = static_cast<UINT32>(data.size());
    providerContext.dataBuffer->data = (UINT8*)data.data();

    DWORD ret = FwpmProviderContextAdd1(engineHandle, &providerContext, 0, &providerContextId);
    if (ret != ERROR_SUCCESS) {
        spdlog::error("CalloutFilter::addProviderContextV6(): {}", ret);
        return false;
    }
    return true;
}

bool CalloutFilter::addCallouts(HANDLE engineHandle, bool withV6)
{
    // Callout for non-TCP traffic
    {
        FWPM_CALLOUT0 callout = { 0 };
        UINT32 calloutId;
        callout.calloutKey = BIND_CALLOUT_GUID;
        callout.displayData.name = (wchar_t*)WS_PRODUCT_NAME_W " split tunnel non-TCP callout";
        callout.applicableLayer = FWPM_LAYER_ALE_BIND_REDIRECT_V4;
        callout.flags |= FWPM_CALLOUT_FLAG_USES_PROVIDER_CONTEXT;
        DWORD ret = FwpmCalloutAdd(engineHandle, &callout, NULL, &calloutId);
        if (ret != ERROR_SUCCESS) {
            spdlog::error("CalloutFilter::addCallouts(), FwpmCalloutAdd (non-TCP) failed: {}", ret);
            return false;
        }
    }

    // Callout for TCP traffic
    {
        FWPM_CALLOUT0 callout = { 0 };
        UINT32 calloutId;
        callout.calloutKey = TCP_CALLOUT_GUID;
        callout.displayData.name = (wchar_t*)WS_PRODUCT_NAME_W " split tunnel TCP callout";
        callout.applicableLayer = FWPM_LAYER_ALE_CONNECT_REDIRECT_V4;
        callout.flags |= FWPM_CALLOUT_FLAG_USES_PROVIDER_CONTEXT;
        DWORD ret = FwpmCalloutAdd(engineHandle, &callout, NULL, &calloutId);
        if (ret != ERROR_SUCCESS) {
            spdlog::error("CalloutFilter::addCallouts(), FwpmCalloutAdd (TCP) failed: {}", ret);
            return false;
        }
    }

    if (withV6) {
        {
            FWPM_CALLOUT0 callout = { 0 };
            UINT32 calloutId;
            callout.calloutKey = BIND_CALLOUT_V6_GUID;
            callout.displayData.name = (wchar_t*)WS_PRODUCT_NAME_W " split tunnel non-TCP callout (IPv6)";
            callout.applicableLayer = FWPM_LAYER_ALE_BIND_REDIRECT_V6;
            callout.flags |= FWPM_CALLOUT_FLAG_USES_PROVIDER_CONTEXT;
            DWORD ret = FwpmCalloutAdd(engineHandle, &callout, NULL, &calloutId);
            if (ret != ERROR_SUCCESS) {
                spdlog::error("CalloutFilter::addCallouts(), FwpmCalloutAdd (non-TCP v6) failed: {}", ret);
                return false;
            }
        }

        {
            FWPM_CALLOUT0 callout = { 0 };
            UINT32 calloutId;
            callout.calloutKey = TCP_CALLOUT_V6_GUID;
            callout.displayData.name = (wchar_t*)WS_PRODUCT_NAME_W " split tunnel TCP callout (IPv6)";
            callout.applicableLayer = FWPM_LAYER_ALE_CONNECT_REDIRECT_V6;
            callout.flags |= FWPM_CALLOUT_FLAG_USES_PROVIDER_CONTEXT;
            DWORD ret = FwpmCalloutAdd(engineHandle, &callout, NULL, &calloutId);
            if (ret != ERROR_SUCCESS) {
                spdlog::error("CalloutFilter::addCallouts(), FwpmCalloutAdd (TCP v6) failed: {}", ret);
                return false;
            }
        }
    }

    return true;
}

bool CalloutFilter::addSubLayer(HANDLE engineHandle)
{
    FWPM_SUBLAYER subLayer = { 0 };
    subLayer.subLayerKey = SUBLAYER_CALLOUT_GUID;
    subLayer.displayData.name = (wchar_t*)WS_PRODUCT_NAME_W " sublayer for callout driver";
    subLayer.weight = 0x200;

    DWORD dwFwAPiRetCode = FwpmSubLayerAdd(engineHandle, &subLayer, NULL);
    if (dwFwAPiRetCode != ERROR_SUCCESS) {
        spdlog::error("CalloutFilter::addSubLayer(), FwpmSubLayerAdd failed: {}", dwFwAPiRetCode);
        return false;
    }
    return true;
}

bool CalloutFilter::addFilters(HANDLE engineHandle, bool withTcpFilters, bool withV6,
                               const AppsIds &appsIds, const AppsIds &ctrldAppId,
                               bool isExclude, unsigned long vpnIfIndex, std::vector<UINT64> &ids)
{
    bool retValue = true;

    // All TCP-traffic for apps goes to ALE_CONNECT_REDIRECT_V4 filter
    // According to the tests, it works well and no need to make the FWPM_LAYER_ALE_BIND_REDIRECT_V4 filter for TCP traffic
    if (appsIds.count() > 0) {
        std::vector<FWPM_FILTER_CONDITION> conditions;
        conditions.reserve(appsIds.count() + 1);

        // Must match one of the apps
        for (size_t i = 0; i < appsIds.count(); ++i) {
            FWPM_FILTER_CONDITION condition;
            condition.fieldKey = FWPM_CONDITION_ALE_APP_ID;
            condition.matchType = FWP_MATCH_EQUAL;
            condition.conditionValue.type = FWP_BYTE_BLOB_TYPE;
            condition.conditionValue.byteBlob = (FWP_BYTE_BLOB *)appsIds.getAppId(i);
            conditions.push_back(condition);
        }

        // must match TCP
        {
            FWPM_FILTER_CONDITION condition;
            condition.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
            condition.matchType = FWP_MATCH_EQUAL;
            condition.conditionValue.type = FWP_UINT8;
            condition.conditionValue.uint8 = IPPROTO_TCP;
            conditions.push_back(condition);
        }

        FWPM_FILTER filter = { 0 };
        filter.subLayerKey = SUBLAYER_CALLOUT_GUID;
        filter.layerKey = FWPM_LAYER_ALE_CONNECT_REDIRECT_V4;
        filter.displayData.name = (wchar_t *)WS_PRODUCT_NAME_W " TCP filter for callout driver";
        filter.weight.type = FWP_UINT8;
        filter.weight.uint8 = 0x00;
        filter.providerContextKey = CALLOUT_PROVIDER_CONTEXT_IP_GUID;
        filter.flags |= FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT;
        filter.numFilterConditions = static_cast<UINT32>(conditions.size());
        filter.filterCondition = &conditions[0];
        filter.action.type = FWP_ACTION_CALLOUT_UNKNOWN;
        filter.action.calloutKey = TCP_CALLOUT_GUID;

        UINT64 filterId;
        DWORD ret = FwpmFilterAdd(engineHandle, &filter, NULL, &filterId);
        retValue = (ret == ERROR_SUCCESS);
        if (!retValue) {
            spdlog::error("CalloutFilter::addFilter(), TCP redirect filter failed: {}", ret);
            return retValue;
        }
        ids.push_back(filterId);
    }

    // All other non TCP-traffic for apps goes to ALE_BIND_REDIRECT_V4 filter
    if (appsIds.count() > 0) {
        std::vector<FWPM_FILTER_CONDITION> conditions;
        conditions.reserve(appsIds.count());
        for (size_t i = 0; i < appsIds.count(); ++i) {
            FWPM_FILTER_CONDITION condition;
            condition.fieldKey = FWPM_CONDITION_ALE_APP_ID;
            condition.matchType = FWP_MATCH_EQUAL;
            condition.conditionValue.type = FWP_BYTE_BLOB_TYPE;
            condition.conditionValue.byteBlob = (FWP_BYTE_BLOB *)appsIds.getAppId(i);
            conditions.push_back(condition);
        }

        // non TCP-traffic
        {
            FWPM_FILTER_CONDITION condition;
            condition.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
            condition.matchType = FWP_MATCH_NOT_EQUAL;
            condition.conditionValue.type = FWP_UINT8;
            condition.conditionValue.uint8 = IPPROTO_TCP;
            conditions.push_back(condition);
        }

        FWPM_FILTER filter = { 0 };
        filter.subLayerKey = SUBLAYER_CALLOUT_GUID;
        filter.layerKey = FWPM_LAYER_ALE_BIND_REDIRECT_V4;
        filter.displayData.name = (wchar_t *)WS_PRODUCT_NAME_W " bind filter for callout driver";
        filter.weight.type = FWP_UINT8;
        filter.weight.uint8 = 0x00;
        filter.providerContextKey = CALLOUT_PROVIDER_CONTEXT_IP_GUID;
        filter.flags |= FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT;
        filter.numFilterConditions = static_cast<UINT32>(conditions.size());
        filter.filterCondition = &conditions[0];
        filter.action.type = FWP_ACTION_CALLOUT_UNKNOWN;
        filter.action.calloutKey = BIND_CALLOUT_GUID;

        UINT64 filterId;
        DWORD ret = FwpmFilterAdd(engineHandle, &filter, NULL, &filterId);
        retValue = (ret == ERROR_SUCCESS);
        if (!retValue) {
            spdlog::error("CalloutFilter::addFilter(), bind filter failed: {}", ret);
            return retValue;
        }
        ids.push_back(filterId);
    }


    // All traffic for ctrld app goes to ALE_CONNECT_REDIRECT_V4 filter
    if (ctrldAppId.count() > 0) {
        std::vector<FWPM_FILTER_CONDITION> conditions;
        conditions.reserve(ctrldAppId.count());

        for (size_t i = 0; i < ctrldAppId.count(); ++i) {
            FWPM_FILTER_CONDITION condition;
            condition.fieldKey = FWPM_CONDITION_ALE_APP_ID;
            condition.matchType = FWP_MATCH_EQUAL;
            condition.conditionValue.type = FWP_BYTE_BLOB_TYPE;
            condition.conditionValue.byteBlob = (FWP_BYTE_BLOB *)ctrldAppId.getAppId(i);
            conditions.push_back(condition);
        }

        FWPM_FILTER filter = { 0 };
        filter.subLayerKey = SUBLAYER_CALLOUT_GUID;
        filter.layerKey = FWPM_LAYER_ALE_CONNECT_REDIRECT_V4;
        filter.displayData.name = (wchar_t *)WS_PRODUCT_NAME_W " ctrld filter for callout driver";
        filter.weight.type = FWP_UINT8;
        filter.weight.uint8 = 0x00;
        filter.providerContextKey = CALLOUT_PROVIDER_CONTEXT_IP_GUID;
        filter.flags |= FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT;
        filter.numFilterConditions = static_cast<UINT32>(conditions.size());
        filter.filterCondition = &conditions[0];
        filter.action.type = FWP_ACTION_CALLOUT_UNKNOWN;
        filter.action.calloutKey = TCP_CALLOUT_GUID;

        UINT64 filterId;
        DWORD ret = FwpmFilterAdd(engineHandle, &filter, NULL, &filterId);
        retValue = (ret == ERROR_SUCCESS);
        if (!retValue) {
            spdlog::error("CalloutFilter::addFilter(), ctrld redirect filter failed: {}", ret);
            return retValue;
        }
        ids.push_back(filterId);
    }

    // --- IPv6 filters ---
    if (withV6) {
        // V6 TCP filter for apps → ALE_CONNECT_REDIRECT_V6
        if (appsIds.count() > 0) {
            std::vector<FWPM_FILTER_CONDITION> conditions;
            conditions.reserve(appsIds.count() + 1);

            for (size_t i = 0; i < appsIds.count(); ++i) {
                FWPM_FILTER_CONDITION condition;
                condition.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                condition.matchType = FWP_MATCH_EQUAL;
                condition.conditionValue.type = FWP_BYTE_BLOB_TYPE;
                condition.conditionValue.byteBlob = (FWP_BYTE_BLOB *)appsIds.getAppId(i);
                conditions.push_back(condition);
            }

            {
                FWPM_FILTER_CONDITION condition;
                condition.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
                condition.matchType = FWP_MATCH_EQUAL;
                condition.conditionValue.type = FWP_UINT8;
                condition.conditionValue.uint8 = IPPROTO_TCP;
                conditions.push_back(condition);
            }

            FWPM_FILTER filter = { 0 };
            filter.subLayerKey = SUBLAYER_CALLOUT_GUID;
            filter.layerKey = FWPM_LAYER_ALE_CONNECT_REDIRECT_V6;
            filter.displayData.name = (wchar_t *)WS_PRODUCT_NAME_W " TCP filter for callout driver (IPv6)";
            filter.weight.type = FWP_UINT8;
            filter.weight.uint8 = 0x00;
            filter.providerContextKey = CALLOUT_PROVIDER_CONTEXT_IPV6_GUID;
            filter.flags |= FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT;
            filter.numFilterConditions = static_cast<UINT32>(conditions.size());
            filter.filterCondition = &conditions[0];
            filter.action.type = FWP_ACTION_CALLOUT_UNKNOWN;
            filter.action.calloutKey = TCP_CALLOUT_V6_GUID;

            UINT64 filterId;
            DWORD ret = FwpmFilterAdd(engineHandle, &filter, NULL, &filterId);
            retValue = (ret == ERROR_SUCCESS);
            if (!retValue) {
                spdlog::error("CalloutFilter::addFilter(), TCP v6 redirect filter failed: {}", ret);
                return retValue;
            }
            ids.push_back(filterId);
        }

        // V6 non-TCP (bind) filter for apps → ALE_BIND_REDIRECT_V6
        if (appsIds.count() > 0) {
            std::vector<FWPM_FILTER_CONDITION> conditions;
            conditions.reserve(appsIds.count() + 1);
            for (size_t i = 0; i < appsIds.count(); ++i) {
                FWPM_FILTER_CONDITION condition;
                condition.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                condition.matchType = FWP_MATCH_EQUAL;
                condition.conditionValue.type = FWP_BYTE_BLOB_TYPE;
                condition.conditionValue.byteBlob = (FWP_BYTE_BLOB *)appsIds.getAppId(i);
                conditions.push_back(condition);
            }

            {
                FWPM_FILTER_CONDITION condition;
                condition.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
                condition.matchType = FWP_MATCH_NOT_EQUAL;
                condition.conditionValue.type = FWP_UINT8;
                condition.conditionValue.uint8 = IPPROTO_TCP;
                conditions.push_back(condition);
            }

            FWPM_FILTER filter = { 0 };
            filter.subLayerKey = SUBLAYER_CALLOUT_GUID;
            filter.layerKey = FWPM_LAYER_ALE_BIND_REDIRECT_V6;
            filter.displayData.name = (wchar_t *)WS_PRODUCT_NAME_W " bind filter for callout driver (IPv6)";
            filter.weight.type = FWP_UINT8;
            filter.weight.uint8 = 0x00;
            filter.providerContextKey = CALLOUT_PROVIDER_CONTEXT_IPV6_GUID;
            filter.flags |= FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT;
            filter.numFilterConditions = static_cast<UINT32>(conditions.size());
            filter.filterCondition = &conditions[0];
            filter.action.type = FWP_ACTION_CALLOUT_UNKNOWN;
            filter.action.calloutKey = BIND_CALLOUT_V6_GUID;

            UINT64 filterId;
            DWORD ret = FwpmFilterAdd(engineHandle, &filter, NULL, &filterId);
            retValue = (ret == ERROR_SUCCESS);
            if (!retValue) {
                spdlog::error("CalloutFilter::addFilter(), bind v6 filter failed: {}", ret);
                return retValue;
            }
            ids.push_back(filterId);
        }

        // V6 ctrld filter → ALE_CONNECT_REDIRECT_V6
        if (ctrldAppId.count() > 0) {
            std::vector<FWPM_FILTER_CONDITION> conditions;
            conditions.reserve(ctrldAppId.count());

            for (size_t i = 0; i < ctrldAppId.count(); ++i) {
                FWPM_FILTER_CONDITION condition;
                condition.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                condition.matchType = FWP_MATCH_EQUAL;
                condition.conditionValue.type = FWP_BYTE_BLOB_TYPE;
                condition.conditionValue.byteBlob = (FWP_BYTE_BLOB *)ctrldAppId.getAppId(i);
                conditions.push_back(condition);
            }

            FWPM_FILTER filter = { 0 };
            filter.subLayerKey = SUBLAYER_CALLOUT_GUID;
            filter.layerKey = FWPM_LAYER_ALE_CONNECT_REDIRECT_V6;
            filter.displayData.name = (wchar_t *)WS_PRODUCT_NAME_W " ctrld filter for callout driver (IPv6)";
            filter.weight.type = FWP_UINT8;
            filter.weight.uint8 = 0x00;
            filter.providerContextKey = CALLOUT_PROVIDER_CONTEXT_IPV6_GUID;
            filter.flags |= FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT;
            filter.numFilterConditions = static_cast<UINT32>(conditions.size());
            filter.filterCondition = &conditions[0];
            filter.action.type = FWP_ACTION_CALLOUT_UNKNOWN;
            filter.action.calloutKey = TCP_CALLOUT_V6_GUID;

            UINT64 filterId;
            DWORD ret = FwpmFilterAdd(engineHandle, &filter, NULL, &filterId);
            retValue = (ret == ERROR_SUCCESS);
            if (!retValue) {
                spdlog::error("CalloutFilter::addFilter(), ctrld v6 redirect filter failed: {}", ret);
                return retValue;
            }
            ids.push_back(filterId);
        }
    }

    // Anti-leak v6 on VPN interface for inclusive split tunneling.
    // Closes the leak where non-included apps fall through to a helper-managed bound ::/0
    // on the VPN adapter (any protocol that puts one there: WireGuard, OpenVPN, etc.) when
    // the ISP has no v6 default of its own.
    //
    // Deliberately NOT gated on withV6: the BLOCK is needed most when the physical adapter
    // has no v6 address at all (localIpV6 invalid — a dual-stack tunnel is then the only v6
    // path in the system), and it is safe to install before the tunnel's v6 address is
    // assigned (vpnIpV6 invalid — the adapter-info race). withV6 only gates the redirect
    // machinery, which needs the mode's redirect target (see the withV6 definition in
    // enable()).
    if (!isExclude && vpnIfIndex != 0 && appsIds.count() > 0) {
        NET_LUID vpnLuid = { 0 };
        NETIO_STATUS luidRet = ConvertInterfaceIndexToLuid(static_cast<NET_IFINDEX>(vpnIfIndex), &vpnLuid);
        if (luidRet != NO_ERROR) {
            // This is now the only path that would silently skip the anti-leak BLOCK, so
            // treat it as fatal: fail addFilters() so enable() does not report a working
            // split tunnel that leaks v6.
            spdlog::error("CalloutFilter::addFilters(), ConvertInterfaceIndexToLuid failed for vpnIfIndex={}: {}", vpnIfIndex, luidRet);
            return false;
        }

        // 1) BLOCK all v6 traffic on VPN LUID (weight=4).
        // 2) PERMIT v6 traffic on VPN LUID for appsIds + ctrldAppId (weight=6, beats the block in arbitration).
        // Non-included apps that fell through to bound ::/0 get blocked here; included apps
        // post callout-redirect to the VPN address are permitted. Filters are bound to the
        // VPN LUID, so traffic on the ISP interface is not affected.
        // persistent=false: SUBLAYER_CALLOUT_GUID itself is transient, and adding a
        // persistent filter to a transient sublayer fails with FWP_E_LIFETIME_MISMATCH.
        bool ok = Utils::addFilterV6(engineHandle, &ids, FWP_ACTION_BLOCK, 4,
                                     SUBLAYER_CALLOUT_GUID,
                                     (wchar_t *)WS_PRODUCT_NAME_W L" v6 leak block on VPN",
                                     &vpnLuid, nullptr, 0, 0, nullptr, false);
        if (!ok) {
            spdlog::error("CalloutFilter::addFilters(), v6 leak BLOCK on VPN LUID failed");
            return false;
        }

        // ctrldAppId (main app + ctrld) isn't part of appsIds but is redirected into the
        // tunnel too — its v6 must not be vetoed by the BLOCK above.
        AppsIds permitAppsIds = appsIds;
        permitAppsIds.addFrom(ctrldAppId);
        ok = Utils::addFilterV6(engineHandle, &ids, FWP_ACTION_PERMIT, 6,
                                SUBLAYER_CALLOUT_GUID,
                                (wchar_t *)WS_PRODUCT_NAME_W L" v6 leak permit on VPN for apps",
                                &vpnLuid, nullptr, 0, 0, &permitAppsIds, false);
        if (!ok) {
            spdlog::error("CalloutFilter::addFilters(), v6 leak PERMIT on VPN LUID failed");
            return false;
        }
    }

    // Exclusive split tunneling: excluded apps must never egress the tunnel, over v4 or v6. The
    // callout redirect normally keeps them off it and these BLOCKs on the VPN LUID never match.
    // They catch what the redirect cannot:
    //  - v6 without a valid localIpV6: there is no address to redirect to, the v6 redirect
    //    filters are not installed (withV6 == false), and v6 would follow the default route into
    //    the tunnel. Blocked, it falls back to v4, which the callout steers outside.
    //  - sockets that got the tunnel source before the redirect was in place (#2048).
    // Other apps are unaffected: in exclusive mode they are supposed to use the tunnel (excluded
    // hostname/CIDR destinations are handled separately via setV6WhitelistIps).
    //
    // The driver does not redirect LAN destinations (kLanRangesV4/V6, the provider context
    // lists), and those can legitimately be routed into the tunnel, e.g. by a custom config.
    // A higher-weight PERMIT for them keeps that working.
    if (isExclude && vpnIfIndex != 0 && appsIds.count() > 0) {
        NET_LUID vpnLuid = { 0 };
        NETIO_STATUS luidRet = ConvertInterfaceIndexToLuid(static_cast<NET_IFINDEX>(vpnIfIndex), &vpnLuid);
        if (luidRet != NO_ERROR) {
            // Same reasoning as the inclusive branch above: this is the only way to silently
            // end up without the block, so fail loudly.
            spdlog::error("CalloutFilter::addFilters(), ConvertInterfaceIndexToLuid failed for vpnIfIndex={}: {}", vpnIfIndex, luidRet);
            return false;
        }

        // persistent=false for the same FWP_E_LIFETIME_MISMATCH reason as above. Weights match
        // the inclusive BLOCK/PERMIT pair: the LAN PERMIT (5) beats the BLOCK (4).
        AppsIds blockAppsIds = appsIds;
        bool ok = Utils::addFilterV4(engineHandle, &ids, FWP_ACTION_BLOCK, 4,
                                     SUBLAYER_CALLOUT_GUID,
                                     (wchar_t *)WS_PRODUCT_NAME_W L" v4 leak block on VPN for excluded apps",
                                     &vpnLuid, nullptr, 0, 0, &blockAppsIds, false);
        if (!ok) {
            spdlog::error("CalloutFilter::addFilters(), v4 leak BLOCK for excluded apps on VPN LUID failed");
            return false;
        }
        ok = Utils::addFilterV6(engineHandle, &ids, FWP_ACTION_BLOCK, 4,
                                SUBLAYER_CALLOUT_GUID,
                                (wchar_t *)WS_PRODUCT_NAME_W L" v6 leak block on VPN for excluded apps",
                                &vpnLuid, nullptr, 0, 0, &blockAppsIds, false);
        if (!ok) {
            spdlog::error("CalloutFilter::addFilters(), v6 leak BLOCK for excluded apps on VPN LUID failed");
            return false;
        }

        const std::vector<types::IpAddressRange> lanRanges = toIpAddressRanges(kLanRangesV4);
        ok = Utils::addFilterV4(engineHandle, &ids, FWP_ACTION_PERMIT, 5,
                                SUBLAYER_CALLOUT_GUID,
                                (wchar_t *)WS_PRODUCT_NAME_W L" v4 LAN permit on VPN for excluded apps",
                                &vpnLuid, &lanRanges, 0, 0, &blockAppsIds, false);
        if (!ok) {
            spdlog::error("CalloutFilter::addFilters(), v4 LAN PERMIT for excluded apps on VPN LUID failed");
            return false;
        }
        const std::vector<types::IpAddressRange> lanRangesV6 = toIpAddressRanges(kLanRangesV6);
        ok = Utils::addFilterV6(engineHandle, &ids, FWP_ACTION_PERMIT, 5,
                                SUBLAYER_CALLOUT_GUID,
                                (wchar_t *)WS_PRODUCT_NAME_W L" v6 LAN permit on VPN for excluded apps",
                                &vpnLuid, &lanRangesV6, 0, 0, &blockAppsIds, false);
        if (!ok) {
            spdlog::error("CalloutFilter::addFilters(), v6 LAN PERMIT for excluded apps on VPN LUID failed");
            return false;
        }
    }

    return retValue;
}

bool CalloutFilter::deleteSublayer(HANDLE engineHandle)
{
    // The anti-leak filters live on ALE_AUTH_CONNECT_V4/V6 / ALE_AUTH_RECV_ACCEPT_V4/V6 (added by
    // Utils::addFilterV4/V6). Without explicit cleanup here FwpmSubLayerDeleteByKey0 would fail
    // with FWP_E_IN_USE on the next disable()/enable() cycle.
    const GUID layers[] = {FWPM_LAYER_ALE_BIND_REDIRECT_V4, FWPM_LAYER_ALE_CONNECT_REDIRECT_V4,
                           FWPM_LAYER_ALE_BIND_REDIRECT_V6, FWPM_LAYER_ALE_CONNECT_REDIRECT_V6,
                           FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                           FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4};
    bool areFiltersDeleted = true;
    for (const GUID &layer : layers) {
        Utils::deleteAllFiltersForSublayer(engineHandle, &SUBLAYER_CALLOUT_GUID, layer, &areFiltersDeleted);
    }
    DWORD dwRet = FwpmSubLayerDeleteByKey0(engineHandle, &SUBLAYER_CALLOUT_GUID);
    if (dwRet != NO_ERROR && dwRet != FWP_E_SUBLAYER_NOT_FOUND) {
        spdlog::error("CalloutFilter::deleteSublayer(), FwpmSubLayerDeleteByKey0 failed: {}", dwRet);
    }
    // Nothing there to delete counts as removed.
    return areFiltersDeleted && (dwRet == NO_ERROR || dwRet == FWP_E_SUBLAYER_NOT_FOUND);
}

bool CalloutFilter::removeAllFilters(FwpmWrapper &fwmpWrapper)
{
    // One transaction: committed only if every object went (or was not there), and read back; otherwise
    // aborted and reported, so a caller that claims the clean-up (the -firewall_off command) does not.
    Backend backend(fwmpWrapper);
    Backend::Lock lock(backend);
    const bool isRemoved = filter_transaction::run([&]() { return backend.begin(); }, [&]() { return backend.removeAll(); },
                                                   [&]() { return backend.commit(); }, [&]() { return backend.abort(); },
                                                   [&]() { return backend.isAllRemoved(); }) == filter_transaction::Result::kDone;
    if (!isRemoved) {
        spdlog::error("CalloutFilter::removeAllFilters(), the split tunnel callout objects could not all be removed");
    }
    return isRemoved;
}

bool CalloutFilter::removeAllObjectsLocked(HANDLE hEngine)
{
    bool isRemoved = deleteSublayer(hEngine);
    DWORD ret = ERROR_SUCCESS;

    ret = FwpmCalloutDeleteByKey(hEngine, &BIND_CALLOUT_GUID);
    if (ret != ERROR_SUCCESS && ret != FWP_E_CALLOUT_NOT_FOUND) {
        spdlog::error("CalloutFilter::removeAllFilters(), FwpmCalloutDeleteByKey (non-TCP) failed: {}", ret);
        isRemoved = false;
    }
    ret = FwpmCalloutDeleteByKey(hEngine, &TCP_CALLOUT_GUID);
    if (ret != ERROR_SUCCESS && ret != FWP_E_CALLOUT_NOT_FOUND) {
        spdlog::error("CalloutFilter::removeAllFilters(), FwpmCalloutDeleteByKey (TCP) failed: {}", ret);
        isRemoved = false;
    }
    ret = FwpmCalloutDeleteByKey(hEngine, &BIND_CALLOUT_V6_GUID);
    if (ret != ERROR_SUCCESS && ret != FWP_E_CALLOUT_NOT_FOUND) {
        spdlog::error("CalloutFilter::removeAllFilters(), FwpmCalloutDeleteByKey (non-TCP v6) failed: {}", ret);
        isRemoved = false;
    }
    ret = FwpmCalloutDeleteByKey(hEngine, &TCP_CALLOUT_V6_GUID);
    if (ret != ERROR_SUCCESS && ret != FWP_E_CALLOUT_NOT_FOUND) {
        spdlog::error("CalloutFilter::removeAllFilters(), FwpmCalloutDeleteByKey (TCP v6) failed: {}", ret);
        isRemoved = false;
    }
    ret = FwpmProviderContextDeleteByKey(hEngine, &CALLOUT_PROVIDER_CONTEXT_IP_GUID);
    if (ret != ERROR_SUCCESS && ret != FWP_E_PROVIDER_CONTEXT_NOT_FOUND) {
        spdlog::error("CalloutFilter::removeAllFilters(), FwpmProviderContextDeleteByKey (IPv4) failed: {}", ret);
        isRemoved = false;
    }
    ret = FwpmProviderContextDeleteByKey(hEngine, &CALLOUT_PROVIDER_CONTEXT_IPV6_GUID);
    if (ret != ERROR_SUCCESS && ret != FWP_E_PROVIDER_CONTEXT_NOT_FOUND) {
        spdlog::error("CalloutFilter::removeAllFilters(), FwpmProviderContextDeleteByKey (IPv6) failed: {}", ret);
        isRemoved = false;
    }
    return isRemoved;
}
