#include <Windows.h>
#include <Fwpmu.h>

#include <spdlog/spdlog.h>

#include "firewallfilter.h"
#include "utils.h"
#include "adapters_info.h"
#include "rules_migration.h"
#include "scoped_permit_plan.h"
#include "start_filters.h"


FirewallFilter::FirewallFilter(FwpmWrapper &fwpmWrapper) :
    fwpmWrapper_(fwpmWrapper), lastAllowLocalTraffic_(false)
{
    UuidFromString((RPC_WSTR)UUID_LAYER, &subLayerGUID_);
}

void FirewallFilter::release()
{
}

bool FirewallFilter::areSplitTunnelPermitsInSync()
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    return splitTunnel_.isInSync();
}

bool FirewallFilter::on(const wchar_t *connectingIp, const std::vector<std::wstring> &ips, const std::vector<std::wstring> &windscribeOnlyIps,
                        bool bAllowLocalTraffic, bool bIsCustomConfig, const lan_rules::Endpoints &endpoints,
                        bool bHoldLanPermit, bool requireComplete, bool *isCommitted)
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    if (isCommitted) {
        *isCommitted = false;
    }

    HANDLE hEngine = fwpmWrapper_.getHandleAndLock();

    // One transaction: the old rules out and the new in, committed only with both default blocks
    // added (scoped_permits::planFirewallApply); otherwise aborted, so the rules in place stay.
    const bool hasBegun = fwpmWrapper_.beginTransaction();
    if (!hasBegun) {
        spdlog::error("FirewallFilter::on(), could not begin the transaction; the rules in place stay");
        fwpmWrapper_.unlock();
        return false;
    }
    // offImpl/addFilters replace the recorded split-tunnel filter ids; kept as they were unless this
    // commits (Windows keeps the old filters then).
    scoped_permits::FilterIdsSnapshot<std::vector<UINT64>> ids(
        {&filterIdsApps_, &filterIdsSplitRoutingIps_, &filterIdsDefaultBlocks_, &filterIdsRequired_});
    const bool wasRuleSetKnown = isRuleSetKnown_;

    if (currentStatusImpl(hEngine) == true && !removeMainRules(hEngine)) {
        // Some of the old rules would stay in force beside the new ones: commit nothing.
        spdlog::error("FirewallFilter::on(), the rules in place could not all be removed; aborted, they stay");
        fwpmWrapper_.abortTransaction();
        ids.rollback();
        isRuleSetKnown_ = wasRuleSetKnown;
        fwpmWrapper_.unlock();
        return false;
    }
    filterIdsDefaultBlocks_.clear();
    filterIdsRequired_.clear();

    FWPM_SUBLAYER0 subLayer = {0};
    subLayer.subLayerKey = subLayerGUID_;
    subLayer.displayData.name = (wchar_t *)FIREWALL_SUBLAYER_NAMEW;
    std::wstring description = rules_migration::subLayerDescription(FIREWALL_SUBLAYER_NAMEW);
    subLayer.displayData.description = description.data();
    subLayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    subLayer.weight = 0xFFFF;

    bool areDefaultBlocksAdded[2] = {false, false};
    bool areOtherRulesComplete = false;
    bool isSplitTunnelComplete = false;
    DWORD dwRet = FwpmSubLayerAdd0(hEngine, &subLayer, NULL );
    if (dwRet == ERROR_SUCCESS) {
        areOtherRulesComplete = addFilters(hEngine, connectingIp, ips, windscribeOnlyIps, bAllowLocalTraffic, bIsCustomConfig, endpoints,
                                           bHoldLanPermit, areDefaultBlocksAdded, &isSplitTunnelComplete);
        // The blocks for the first seconds of Windows: not removed with the rules above, only put right if
        // they are not whole. If that fails, those that were there stay, and the firewall is still worth
        // having now, so it goes on; the request is reported incomplete and sent again.
        if (!start_filters::ensure(hEngine)) {
            spdlog::error("FirewallFilter::on(), the rules for the start of Windows are not complete");
            areOtherRulesComplete = false;
        }
    } else {
        spdlog::error("FirewallFilter::on(), FwpmSubLayerAdd0 failed: {}", dwRet);
    }

    const auto plan = scoped_permits::planFirewallApply(hasBegun, areDefaultBlocksAdded[0], areDefaultBlocksAdded[1],
                                                         areOtherRulesComplete, requireComplete);
    bool isComplete = false;
    if (plan.commit) {
        const bool isDone = fwpmWrapper_.endTransaction();
        if (isCommitted) {
            *isCommitted = isDone;
        }
        if (!isDone) {
            spdlog::error("FirewallFilter::on(), commit failed; the rules in place stay");
            ids.rollback();
            isRuleSetKnown_ = wasRuleSetKnown;
        } else {
            isRuleSetKnown_ = true;  // every filter of this build is recorded (verifyInstalledRules)
            // The split-tunnel filters now follow the latest request (rebuilt by the retry if a
            // permit is missing).
            splitTunnel_.onFirewallRebuilt(isSplitTunnelComplete);
        }
        isComplete = isDone && plan.isComplete;
    } else {
        spdlog::error("FirewallFilter::on(), a default block (v4 {}, v6 {}) or a required permit (complete {}) could not be added; "
                      "aborted, the rules in place stay",
                      areDefaultBlocksAdded[0], areDefaultBlocksAdded[1], areOtherRulesComplete);
        fwpmWrapper_.abortTransaction();
        ids.rollback();
        isRuleSetKnown_ = wasRuleSetKnown;
    }
    fwpmWrapper_.unlock();
    return isComplete;
}

bool FirewallFilter::addLinkLocalDnsBlock(HANDLE engineHandle, std::vector<UINT64> *filterIds)
{
    // IPv6 link-local stays permitted (weight 8) whatever the LAN setting, for neighbor discovery and
    // the like; DNS to it is not, while the DNS baseline is missing. Weight 9: above that permit.
    const std::vector<types::IpAddressRange> linkLocalV6 = { types::IpAddressRange("fe80::/10") };
    const bool ret = Utils::addFilterV6(engineHandle, filterIds, FWP_ACTION_BLOCK, 9, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW,
                                        nullptr, &linkLocalV6, 0, 53);
    if (!ret) {
        spdlog::error("Could not add the IPv6 link-local DNS block");
    }
    return ret;
}

bool FirewallFilter::holdLanPermit()
{
    // Service start, the firewall kept from before and no DNS baseline: without the client's request
    // the rules cannot be rebuilt, so remove the LAN permits (the weight-4 permits are exactly those)
    // and block DNS to IPv6 link-local. The client's next firewallOn rebuilds everything.
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    HANDLE hEngine = fwpmWrapper_.getHandleAndLock();
    bool isHeld = fwpmWrapper_.beginTransaction();
    if (isHeld) {
        const GUID layers[] = {FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                               FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6};
        std::vector<UINT64> lanPermits;
        for (const GUID &layer : layers) {
            FWPM_FILTER_ENUM_TEMPLATE0 enumTemplate;
            ZeroMemory(&enumTemplate, sizeof(enumTemplate));
            enumTemplate.layerKey = layer;
            enumTemplate.actionMask = 0xFFFFFFFF;
            HANDLE enumHandle = NULL;
            if (FwpmFilterCreateEnumHandle0(hEngine, &enumTemplate, &enumHandle) != ERROR_SUCCESS) {
                isHeld = false;
                continue;
            }
            FWPM_FILTER0 **filters = nullptr;
            UINT32 count = 0;
            DWORD enumRet = ERROR_SUCCESS;
            while ((enumRet = FwpmFilterEnum0(hEngine, enumHandle, INFINITE, &filters, &count)) == ERROR_SUCCESS && count > 0) {
                for (UINT32 k = 0; k < count; ++k) {
                    const FWPM_FILTER0 &f = *filters[k];
                    if (f.subLayerKey == subLayerGUID_ && f.action.type == FWP_ACTION_PERMIT &&
                        f.weight.type == FWP_UINT8 && f.weight.uint8 == 4) {
                        lanPermits.push_back(f.filterId);
                    }
                }
                FwpmFreeMemory0((void **)&filters);
            }
            if (enumRet != ERROR_SUCCESS) {
                // Not the end of the list: an error, so a LAN permit may have been missed.
                spdlog::error("FirewallFilter::holdLanPermit(), FwpmFilterEnum0 failed: {}", enumRet);
                isHeld = false;
            }
            FwpmFilterDestroyEnumHandle0(hEngine, enumHandle);
        }
        for (const UINT64 id : lanPermits) {
            if (FwpmFilterDeleteById0(hEngine, id) != ERROR_SUCCESS) {
                isHeld = false;
            }
        }
        isHeld = isHeld && addLinkLocalDnsBlock(hEngine, nullptr);
        if (isHeld) {
            isHeld = fwpmWrapper_.endTransaction();
            if (isHeld) {
                // Deliberately gone: not "missing" for verifyInstalledRules().
                for (const UINT64 id : lanPermits) {
                    filterIdsRequired_.erase(std::remove(filterIdsRequired_.begin(), filterIdsRequired_.end(), id),
                                             filterIdsRequired_.end());
                }
            }
        } else {
            fwpmWrapper_.abortTransaction();
        }
        spdlog::info("FirewallFilter::holdLanPermit(): {} LAN permit filter(s), held: {}", lanPermits.size(), isHeld);
    }
    fwpmWrapper_.unlock();
    return isHeld;
}

bool FirewallFilter::migrateObsoletePermits()
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    HANDLE hEngine = fwpmWrapper_.getHandleAndLock();
    using rules_migration::RulesOrigin;
    const RulesOrigin origin = rules_migration::origin(hEngine, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW);
    bool isDone = origin == RulesOrigin::kNone || origin == RulesOrigin::kCurrent;
    if (origin == RulesOrigin::kEarlier) {
        size_t removedCount = 0;
        isDone = runTransaction([&]() {
            return rules_migration::removeObsoletePermits(hEngine, subLayerGUID_, removedCount);
        });
        if (isDone) {
            spdlog::info("FirewallFilter: rules of an earlier version are in place; {} permit(s) for every program removed", removedCount);
        } else {
            spdlog::error("FirewallFilter: permits of an earlier version could not be removed; every rule stays, retrying");
        }
    }
    fwpmWrapper_.unlock();
    return isDone;
}

bool FirewallFilter::off()
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);

    HANDLE hEngine = fwpmWrapper_.getHandleAndLock();
    // Committed only if every filter and the sublayer went: a partial removal is aborted, so the
    // firewall stays whole (and its recorded ids with it) and the caller keeps the DNS baseline.
    const bool isOff = runTransaction([&]() { return offImpl(hEngine); });
    if (isOff) {
        splitTunnel_.onFirewallOff();
    }
    fwpmWrapper_.unlock();
    return isOff;
}

bool FirewallFilter::runTransaction(const std::function<bool()> &body)
{
    scoped_permits::FilterIdsSnapshot<std::vector<UINT64>> ids(
        {&filterIdsApps_, &filterIdsSplitRoutingIps_, &filterIdsDefaultBlocks_, &filterIdsRequired_});
    const bool wasRuleSetKnown = isRuleSetKnown_;
    if (!fwpmWrapper_.beginTransaction()) {
        spdlog::error("FirewallFilter: could not begin a transaction; nothing changed");
        return false;
    }
    if (!body()) {
        // A filter could not be deleted (it may still be in force) or added: commit nothing.
        spdlog::error("FirewallFilter: a step failed; aborted, the filters in place (and their recorded ids) stay");
        fwpmWrapper_.abortTransaction();
        ids.rollback();
        isRuleSetKnown_ = wasRuleSetKnown;
        return false;
    }
    if (fwpmWrapper_.endTransaction()) {
        return true;
    }
    spdlog::error("FirewallFilter: commit failed; the filters in place (and their recorded ids) stay");
    fwpmWrapper_.abortTransaction();
    ids.rollback();
    isRuleSetKnown_ = wasRuleSetKnown;
    return false;
}

void FirewallFilter::retryPendingSplitTunnelUpdate()
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    if (isSplitSyncHeld_ || !splitTunnel_.isPending()) {
        return;
    }
    spdlog::info("FirewallFilter: retrying the split-tunnel filters, not yet in line with the latest settings");
    syncSplitTunnelFilters();
}

bool FirewallFilter::currentStatus()
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    HANDLE hEngine = fwpmWrapper_.getHandleAndLock();
    bool bRet = currentStatusImpl(hEngine);
    fwpmWrapper_.unlock();
    return bRet;
}

scoped_permits::FirewallStatus FirewallFilter::firewallStatus()
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    HANDLE hEngine = fwpmWrapper_.getHandleAndLock();
    const scoped_permits::FirewallStatus status = firewallStatusImpl(hEngine);
    fwpmWrapper_.unlock();
    return status;
}

scoped_permits::RuleSetCheck FirewallFilter::checkBootBlocks()
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    HANDLE hEngine = fwpmWrapper_.getHandleAndLock();
    const scoped_permits::RuleSetCheck result = scoped_permits::classifyBootBlocks(readBootBlocks(hEngine));
    fwpmWrapper_.unlock();
    return result;
}

std::vector<scoped_permits::BootBlockLayer> FirewallFilter::readBootBlocks(HANDLE engineHandle)
{
    const std::pair<GUID, bool> layers[] = {{FWPM_LAYER_ALE_AUTH_CONNECT_V4, false}, {FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, false},
                                            {FWPM_LAYER_ALE_AUTH_CONNECT_V6, true}, {FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, true}};
    std::vector<scoped_permits::BootBlockLayer> result;
    for (const auto &[layer, isV6] : layers) {
        FWPM_FILTER_ENUM_TEMPLATE0 enumTemplate;
        ZeroMemory(&enumTemplate, sizeof(enumTemplate));
        enumTemplate.layerKey = layer;
        enumTemplate.actionMask = 0xFFFFFFFF;
        HANDLE enumHandle = NULL;
        bool isRead = FwpmFilterCreateEnumHandle0(engineHandle, &enumTemplate, &enumHandle) == ERROR_SUCCESS;
        bool isFound = false;
        while (isRead) {
            FWPM_FILTER0 **filters = nullptr;
            UINT32 count = 0;
            isRead = FwpmFilterEnum0(engineHandle, enumHandle, 256, &filters, &count) == ERROR_SUCCESS;
            for (UINT32 i = 0; isRead && i < count; ++i) {
                const FWPM_FILTER0 &f = *filters[i];
                isFound = isFound || (f.subLayerKey == subLayerGUID_ && f.action.type == FWP_ACTION_BLOCK &&
                                      f.numFilterConditions == 0 && (f.flags & FWPM_FILTER_FLAG_PERSISTENT) != 0);
            }
            FwpmFreeMemory0((void **)&filters);
            if (count == 0) {
                break;
            }
        }
        if (enumHandle) {
            FwpmFilterDestroyEnumHandle0(engineHandle, enumHandle);
        }
        result.push_back({isV6, isFound, isRead});
    }
    const std::vector<scoped_permits::BootBlockLayer> startRules = start_filters::readBlocks(engineHandle);
    result.insert(result.end(), startRules.begin(), startRules.end());
    return result;
}

bool FirewallFilter::restoreBootProtection(bool bHoldLanPermit)
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    HANDLE hEngine = fwpmWrapper_.getHandleAndLock();
    const scoped_permits::FirewallStatus status = firewallStatusImpl(hEngine);
    if (status == scoped_permits::FirewallStatus::kOff) {
        fwpmWrapper_.unlock();  // on() takes it (not recursive)
        if (!on(L"", {}, {}, false, false, {}, bHoldLanPermit)) {
            spdlog::error("FirewallFilter::restoreBootProtection(), the smallest firewall was not applied completely");
        }
        return checkBootBlocks() == scoped_permits::RuleSetCheck::kVerified;
    }
    if (status == scoped_permits::FirewallStatus::kOn) {
        const std::vector<scoped_permits::BootBlockLayer> layers = readBootBlocks(hEngine);
        const bool isV4Missing = scoped_permits::isBootBlockMissing(layers, false);
        const bool isV6Missing = scoped_permits::isBootBlockMissing(layers, true);
        if (isV4Missing || isV6Missing) {
            // Added beside what is there, all or nothing. The permits this computer cannot do without
            // come with the block (there may be none left); a second equal one changes nothing.
            const bool isDone = runTransaction([&]() {
                std::vector<UINT64> *ids = isRuleSetKnown_ ? &filterIdsDefaultBlocks_ : nullptr;
                return addEssentialPermits(hEngine, isRuleSetKnown_ ? &filterIdsRequired_ : nullptr) &&
                       (!isV4Missing || Utils::addFilterV4(hEngine, ids, FWP_ACTION_BLOCK, 0, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW)) &&
                       (!isV6Missing || Utils::addFilterV6(hEngine, ids, FWP_ACTION_BLOCK, 0, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW));
            });
            spdlog::info("FirewallFilter::restoreBootProtection(), missing default blocks (v4 {}, v6 {}) added: {}", isV4Missing, isV6Missing, isDone);
        }
        // On its own: a failure here must not take the blocks above back.
        if (scoped_permits::isStartRuleMissing(layers)) {
            const bool isDone = runTransaction([&]() {
                return start_filters::ensure(hEngine);
            });
            spdlog::info("FirewallFilter::restoreBootProtection(), rules for the start of Windows put right: {}", isDone);
        }
    }
    fwpmWrapper_.unlock();
    return checkBootBlocks() == scoped_permits::RuleSetCheck::kVerified;
}

bool FirewallFilter::currentStatusImpl(HANDLE engineHandle)
{
    return firewallStatusImpl(engineHandle) == scoped_permits::FirewallStatus::kOn;
}

scoped_permits::FirewallStatus FirewallFilter::firewallStatusImpl(HANDLE engineHandle)
{
    FWPM_SUBLAYER0 *subLayer;
    DWORD dwRet = FwpmSubLayerGetByKey0(engineHandle, &subLayerGUID_, &subLayer);
    if (dwRet == ERROR_SUCCESS) {
        FwpmFreeMemory0((void **)&subLayer);
        return scoped_permits::FirewallStatus::kOn;
    }
    if (dwRet == FWP_E_SUBLAYER_NOT_FOUND) {
        return scoped_permits::FirewallStatus::kOff;
    }
    spdlog::error("FirewallFilter::firewallStatusImpl(), FwpmSubLayerGetByKey0 failed: {}", dwRet);
    return scoped_permits::FirewallStatus::kUnknown;
}

bool FirewallFilter::removeMainRules(HANDLE engineHandle)
{
    // Cleared either way: on failure the caller aborts its transaction and puts the ids back.
    filterIdsApps_.clear();
    filterIdsSplitRoutingIps_.clear();
    filterIdsDefaultBlocks_.clear();
    filterIdsRequired_.clear();
    isRuleSetKnown_ = false;
    return Utils::deleteSublayerAndAllFilters(engineHandle, &subLayerGUID_);
}

bool FirewallFilter::offImpl(HANDLE engineHandle)
{
    if (removeMainRules(engineHandle) && start_filters::remove(engineHandle)) {
        spdlog::info("FirewallFilter::offImpl(), all filters deleted");
        return true;
    }
    spdlog::error("FirewallFilter::offImpl(), the filters could not all be deleted");
    return false;
}

void FirewallFilter::syncSplitTunnelFilters()
{
    // Called with mutex_ held. Brings the split-tunnel filters in line with the latest combined
    // request (mode, apps, IPs), whichever setter changed it; a failure leaves the filters in place
    // as they were and the request pending (retryPendingSplitTunnelUpdate).
    if (isSplitSyncHeld_) {
        // Rules kept for a client, or its restore in progress: the request is staged; the restore's
        // firewall build applies all of it in one transaction (or the kept permits stay).
        return;
    }
    HANDLE hEngine = fwpmWrapper_.getHandleAndLock();
    const scoped_permits::SplitTunnelStep step = splitTunnel_.step(firewallStatusImpl(hEngine));
    if (step == scoped_permits::SplitTunnelStep::kFirewallOff) {
        // No firewall sublayer, so none of its filters; the next on() builds them.
        filterIdsApps_.clear();
        filterIdsSplitRoutingIps_.clear();
    } else if (step == scoped_permits::SplitTunnelStep::kRetryLater) {
        spdlog::error("FirewallFilter: the firewall's state could not be read; the split-tunnel update stays pending");
    } else if (step == scoped_permits::SplitTunnelStep::kApply) {
        const bool isDone = runTransaction([&]() {
            return removeAllSplitTunnelingFilters(hEngine) && addSplitTunnelingFilters(hEngine);
        });
        if (isDone) {
            splitTunnel_.onApplied();
        } else {
            spdlog::error("FirewallFilter: split-tunnel filter update failed; the filters in place stay, retried");
            splitTunnel_.onFailed();
        }
    }
    fwpmWrapper_.unlock();
}

void FirewallFilter::setSplitTunnelingEnabled(bool isExclusiveMode)
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    auto &request = splitTunnel_.request();
    request.isEnabled = true;
    request.isExclusive = isExclusiveMode;
    syncSplitTunnelFilters();
}

void FirewallFilter::setSplitTunnelingDisabled()
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    splitTunnel_.request().isEnabled = false;
    syncSplitTunnelFilters();
}

void FirewallFilter::setWindscribeAppsIds(const AppsIds &appsIds)
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    windscribeAppsIds_ = appsIds;
}

void FirewallFilter::setVpnAppsIds(const AppsIds &appsIds)
{
    // Only used for the connecting IP's permit, which on() builds; the split-tunnel filters do not
    // depend on it.
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    vpnAppsIds_ = appsIds;
}

void FirewallFilter::setSplitTunnelingAppsIds(const AppsIds &appsIds)
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    splitTunnel_.request().apps = appsIds;
    syncSplitTunnelFilters();
}

void FirewallFilter::setSplitTunnelingWhitelistIps(const std::vector<types::IpAddressRange> &ips)
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    splitTunnel_.request().ips = ips;
    syncSplitTunnelFilters();
}

bool FirewallFilter::addFilters(HANDLE engineHandle, const wchar_t *connectingIp, const std::vector<std::wstring> &ips,
                                const std::vector<std::wstring> &windscribeOnlyIps, bool bAllowLocalTraffic, bool bIsCustomConfig,
                                const lan_rules::Endpoints &endpoints, bool bHoldLanPermit, bool areDefaultBlocksAdded[2], bool *isSplitTunnelComplete)
{
    // false when a permit the caller asked for is missing (the firewall is still on, blocking more).
    bool isComplete = true;
    const lan_rules::Request lanRequest{bAllowLocalTraffic, bIsCustomConfig, bHoldLanPermit};
    const std::vector<lan_rules::Rule> lanRules = lan_rules::mainFirewallRules(lanRequest);
    AdaptersInfo ai;
    std::vector<NET_IFINDEX> taps = ai.getTAPAdapters();
    if (!ai.isListed()) {
        // The tunnel adapter's permits may be missing: reported incomplete, so the client resends.
        spdlog::error("FirewallFilter::addFilters(), the adapters could not be listed");
        isComplete = false;
    }

    // add block filter for all IPs, for all adapters, IPv4.
    bool ret = Utils::addFilterV4(engineHandle, &filterIdsDefaultBlocks_, FWP_ACTION_BLOCK, 0, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW);
    areDefaultBlocksAdded[0] = ret;
    if (!ret) {
        spdlog::error("Could not add IPv4 block filter");
    }
    // add block filter for all IPs, for all adapters, IPv6.
    ret = Utils::addFilterV6(engineHandle, &filterIdsDefaultBlocks_, FWP_ACTION_BLOCK, 0, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW);
    areDefaultBlocksAdded[1] = ret;
    if (!ret) {
        spdlog::error("Could not add IPv6 block filter");
    }

    // The per-interface (tunnel-scoped) filters in this loop are added with persistent=false: they
    // are runtime-only and must NOT survive into the firewall-on-boot persisted ruleset, which should
    // be the curated minimal set (default block + server IPs + DHCP + loopback + link-local + NDP/MLD
    // + LAN carve-outs + the reserved-DNS block, all left persistent). The connecting-IP and
    // split-tunnel permits below are non-persistent for the same reason.
    // add permit filter for TAP-adapters
    for (std::vector<NET_IFINDEX>::iterator it = taps.begin(); it != taps.end(); ++it) {
        NET_LUID luid;
        NETIO_STATUS luidRet = ConvertInterfaceIndexToLuid(*it, &luid);
        if (luidRet != NO_ERROR) {
            // No interface-scoped rule with an unknown interface: the adapter gets no permits (its
            // traffic stays blocked) and the request is reported incomplete, so the client resends it.
            spdlog::error("FirewallFilter::addFilters(), ConvertInterfaceIndexToLuid failed for ifIndex {}: {}", *it, luidRet);
            isComplete = false;
            continue;
        }

        // Always allow 10.255.255.0/24 (Windscribe reserved) regardless of custom config,
        // because the Allow LAN flag later blocks the entire 10/8 range
        const std::vector<types::IpAddressRange> reserved = { types::IpAddressRange("10.255.255.0/24") };
        ret = Utils::addFilterV4(engineHandle, &filterIdsRequired_, FWP_ACTION_PERMIT, 8, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, &luid, &reserved, 0, 0, nullptr, false);
        if (!ret) {
            spdlog::error(L"Could not add reserved allow filter on VPN interface");
            isComplete = false;
        }

        // We want to allow access to local VPN interface addresses regardless of which interface the packet will go through, not just a VPN interface
        const std::vector<types::IpAddressRange> localAddrs = types::IpAddressRange::fromStrings(ai.getAdapterAddresses(*it));
        if (!localAddrs.empty()) {
            ret = Utils::addFilterV4(engineHandle, &filterIdsRequired_, FWP_ACTION_PERMIT, 8, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, nullptr, &localAddrs, 0, 0, nullptr, false);
            if (!ret) {
                spdlog::error("Could not add reserved allow filter on private address for VPN interface");
                isComplete = false;
            }
        }
        // The local network inside the tunnel: open for an imported profile (its provider's private
        // addresses), closed for Windscribe's servers (lan_rules.h).
        for (const auto &rule : lanRules) {
            if (rule.scope == lan_rules::Scope::kTunnelAdapter && !addLanRule(engineHandle, rule, &luid)) {
                spdlog::error("Could not add a local network filter on the VPN interface");
                isComplete = false;
            }
        }

        // Allow other IPv4 traffic on this interface
        ret = Utils::addFilterV4(engineHandle, &filterIdsRequired_, FWP_ACTION_PERMIT, 1, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, &luid, nullptr, 0, 0, nullptr, false);
        if (!ret) {
            spdlog::error("Could not add IPv4 allow filter on VPN interface");
            isComplete = false;
        }
        // Allow IPv6 traffic on this interface, but only when the tunnel actually carries a routable
        // (non-link-local) v6 address — mirrors the macOS/Linux hasV6Addr gate (probeInterfaceAddresses)
        // so v6 isn't blanket-permitted on a v4-only tunnel.
        if (ai.hasNonLinkLocalV6(*it)) {
            ret = Utils::addFilterV6(engineHandle, &filterIdsRequired_, FWP_ACTION_PERMIT, 1, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, &luid, nullptr, 0, 0, nullptr, false);
            if (!ret) {
                spdlog::error("Could not add IPv6 allow filter on VPN interface");
                isComplete = false;
            }
        }
    }

    // add permit filter for split tunneling app ids and ips (the latest request)
    // A missing split-tunnel permit fails closed (the excluded app is blocked); reported incomplete
    // and rebuilt by retryPendingSplitTunnelUpdate().
    *isSplitTunnelComplete = addSplitTunnelingFilters(engineHandle);
    if (!*isSplitTunnelComplete) {
        isComplete = false;
    }

    if (!addPermitFilterForVpnAndSystemServices(engineHandle, connectingIp, lanRequest)) {
        isComplete = false;
    }

    lan_rules::Endpoints localEndpoints = endpoints;
    localEndpoints.server = types::IpAddress(connectingIp != nullptr ? connectingIp : L"");
    if (!addLocalPermits(engineHandle, localEndpoints, lanRequest)) {
        isComplete = false;
    }

    // add permit filter for specific IPs
    for (size_t i = 0; i < ips.size(); ++i) {
        const std::vector<types::IpAddressRange> ipAddr = { types::IpAddressRange(ips[i]) };
        ret = Utils::addFilterV4(engineHandle, &filterIdsRequired_, FWP_ACTION_PERMIT, 2, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, nullptr, &ipAddr);
        if (!ret) {
            spdlog::error("Could not add " WS_PRODUCT_NAME " IPs allow filter");
            isComplete = false;
        }
    }

    // Addresses only Windscribe's own programs may reach (while not connected: the DNS servers and, without
    // a proxy, the API hosts and the locations' ping targets, measured over HTTP). Any port, like the filter
    // above, but only for these applications: another program's
    // ordinary DNS or DNS-over-HTTPS to them is blocked. Throne and other excluded apps keep their own
    // split-tunnel permit. If the programs could not be identified, no permit is added at all (a
    // permit without a program condition would apply to every program); the rest of the firewall
    // stays on and on() reports the failure.
    const std::vector<std::wstring> scopedIps = scoped_permits::windscribeOnlyPermits(windscribeOnlyIps, windscribeAppsIds_.count());
    if (!windscribeOnlyIps.empty() && scopedIps.empty()) {
        spdlog::error("FirewallFilter: Windscribe programs unknown, not permitting {} address(es) for any program",
                      windscribeOnlyIps.size());
        isComplete = false;
    }
    for (const auto &ip : scopedIps) {
        const std::vector<types::IpAddressRange> ipAddr = { types::IpAddressRange(ip) };
        ret = Utils::addFilterV4(engineHandle, &filterIdsRequired_, FWP_ACTION_PERMIT, 2, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, nullptr,
                                 &ipAddr, 0, 0, &windscribeAppsIds_);
        if (!ret) {
            spdlog::error("Could not add " WS_PRODUCT_NAME "-only IPs allow filter");
            isComplete = false;
        }
    }

    if (!addCustomRemotePermits(engineHandle, endpoints, lanRequest)) {
        isComplete = false;
    }
    if (!addCtrldBootstrapPermits(engineHandle, endpoints, lanRequest)) {
        isComplete = false;
    }

    if (!addEssentialPermits(engineHandle, &filterIdsRequired_)) {
        isComplete = false;
    }

    // The local network outside the tunnel (lan_rules.h): open with "Allow LAN traffic", blocked without
    // it, imported profiles included; the reserved in-tunnel addresses always blocked. Held back while the
    // DNS baseline is not in place: the permit would let any program query a router's DNS.
    // NOTE (#1687): while connected the Ipv6Firewall sublayer (ipv6_firewall.cpp) gates LAN v6 too, by
    // the same function.
    if (bHoldLanPermit && !addLinkLocalDnsBlock(engineHandle, &filterIdsRequired_)) {
        isComplete = false;
    }
    for (const auto &rule : lanRules) {
        if (rule.scope == lan_rules::Scope::kEveryAdapter && !addLanRule(engineHandle, rule, nullptr)) {
            spdlog::error("Could not add a local network allow/block filter.");
            isComplete = false;
        }
    }
    return isComplete;
}

// start_rules::rules() has the part of it that the first seconds of Windows need.
bool FirewallFilter::addEssentialPermits(HANDLE engineHandle, std::vector<UINT64> *filterIds)
{
    bool isComplete = true;
    // add permit filter for DHCP.
    // Weight must be higher than the LAN block below (weight 4): DHCP lease renewal is unicast to
    // the DHCP server, which usually lives in a private range. With a lower weight the veto LAN
    // block would override this permit when "Allow LAN" is off, breaking renewal and dropping Wi-Fi.
    bool ret = Utils::addFilterV4(engineHandle, filterIds, FWP_ACTION_PERMIT, 5, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, nullptr, nullptr, 68);
    if (!ret) {
        spdlog::error("Could not add DHCP allow filter (68)");
        isComplete = false;
    }
    // add permit filter for DHCP
    ret = Utils::addFilterV4(engineHandle, filterIds, FWP_ACTION_PERMIT, 5, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, nullptr, nullptr, 67);
    if (!ret) {
        spdlog::error("Could not add DHCP allow filter (67)");
        isComplete = false;
    }

    // DHCPv6: the exchange with the link's servers, for the program that hosts the DHCP client
    // (lan_rules.h). Above the local-network block, which covers the multicast address it is sent to.
    ret = Utils::addPermitFilterDhcpV6(engineHandle, 5, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, filterIds);
    if (!ret) {
        spdlog::error("Could not add DHCPv6 allow filter");
        isComplete = false;
    }

    // Always allow localhost
    const std::vector<types::IpAddressRange> localhostV4 = { types::IpAddressRange("127.0.0.0/8") };
    ret = Utils::addFilterV4(engineHandle, filterIds, FWP_ACTION_PERMIT, 8, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, nullptr, &localhostV4);
    if (!ret) {
        spdlog::error("Could not add localhost v4 allow filter");
        isComplete = false;
    }
    const std::vector<types::IpAddressRange> localhostV6 = { types::IpAddressRange("::1/128") };
    ret = Utils::addFilterV6(engineHandle, filterIds, FWP_ACTION_PERMIT, 8, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, nullptr, &localhostV6);
    if (!ret) {
        spdlog::error("Could not add localhost v6 allow filter.");
        isComplete = false;
    }

    // Always allow IPv6 link-local (required for neighbor discovery, Apple Continuity, etc.)
    const std::vector<types::IpAddressRange> linkLocalV6 = { types::IpAddressRange("fe80::/10") };
    ret = Utils::addFilterV6(engineHandle, filterIds, FWP_ACTION_PERMIT, 8, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, nullptr, &linkLocalV6);
    if (!ret) {
        spdlog::error("Could not add IPv6 link-local allow filter.");
        isComplete = false;
    }

    // ICMPv6 NDP/MLD (types 130-137, 143): always permit, independent of the Allow LAN setting, so
    // neighbor/router discovery and multicast-listener messages keep working even when LAN traffic
    // is blocked. NS/RS and MLD reports use ff02:: multicast destinations that would otherwise be
    // caught by the gated ff00::/8 rule (block when LAN off) or the weight-0 block-all. Weight 8,
    // like the other always-on essentials. Mirrors the Linux/macOS rulesets.
    ret = Utils::addPermitFilterV6IcmpTypeRange(engineHandle, 130, 137, 8, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, true, filterIds);
    if (!ret) {
        spdlog::error("Could not add ICMPv6 NDP/MLD (130-137) allow filter.");
        isComplete = false;
    }
    ret = Utils::addPermitFilterV6IcmpTypeRange(engineHandle, 143, 143, 8, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, true, filterIds);
    if (!ret) {
        spdlog::error("Could not add ICMPv6 MLDv2 (143) allow filter.");
        isComplete = false;
    }
    return isComplete;
}

bool FirewallFilter::addLanRule(HANDLE engineHandle, const lan_rules::Rule &rule, NET_LUID *luid)
{
    const FWP_ACTION_TYPE action = rule.isPermit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
    // Each takes the ranges of its own family (and adds nothing if there are none).
    const bool isV4Added = Utils::addFilterV4(engineHandle, &filterIdsRequired_, action, rule.weight, subLayerGUID_,
                                              FIREWALL_SUBLAYER_NAMEW, luid, &rule.ranges, 0, 0, nullptr, rule.isPersistent);
    const bool isV6Added = Utils::addFilterV6(engineHandle, &filterIdsRequired_, action, rule.weight, subLayerGUID_,
                                              FIREWALL_SUBLAYER_NAMEW, luid, &rule.ranges, 0, 0, nullptr, rule.isPersistent);
    return isV4Added && isV6Added;
}

bool FirewallFilter::addPermitFilterForVpnAndSystemServices(HANDLE engineHandle, const wchar_t *connectingIp,
                                                            const lan_rules::Request &lanRequest)
{
    if (connectingIp == nullptr || *connectingIp == 0) {
        return true;  // not connecting, or through a proxy (then the server is never reached directly)
    }
    const lan_rules::EndpointPermit permit = lan_rules::endpointPermit(lanRequest, types::IpAddress(connectingIp));
    if (permit == lan_rules::EndpointPermit::kNone) {
        spdlog::error("FirewallFilter: no permit for the VPN server's address (reserved or invalid, or the LAN is held)");
        return lanRequest.isHeld;  // held: reported incomplete by the caller already
    }

    if (permit == lan_rules::EndpointPermit::kLocal) {
        return true;  // addLocalPermits()
    }

    AppsIds allowedIds;
    std::wstring svchost = Utils::getSystemDir() + L"\\svchost.exe";
    allowedIds.setFromList({svchost, L"System"});
    allowedIds.addFrom(vpnAppsIds_);

    // add allow filter for connecting IP (IPv4-only — connectingIp is always IPv4)
    const std::vector<types::IpAddressRange> connectingIpAddr = { types::IpAddressRange(connectingIp) };
    const bool ret = Utils::addFilterV4(engineHandle, &filterIdsRequired_, FWP_ACTION_PERMIT, 2, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, nullptr, &connectingIpAddr, 0, 0, &allowedIds, false);
    if (!ret) {
        spdlog::error("Could not add connecting IP allow filter");
    }
    return ret;
}

bool FirewallFilter::addLocalPermits(HANDLE engineHandle, const lan_rules::Endpoints &endpoints, const lan_rules::Request &lanRequest)
{
    const std::vector<lan_rules::LocalPermit> permits = lan_rules::localPermits(lanRequest, endpoints);
    if (permits.empty()) {
        return true;  // public addresses have ordinary exceptions, one on this computer is loopback
    }
    // No service host.
    AppsIds vpnIds;
    vpnIds.setFromList({L"System"});
    vpnIds.addFrom(vpnAppsIds_);

    bool isComplete = true;
    for (const auto &permit : permits) {
        AppsIds &programs = permit.programs == lan_rules::Programs::kVpn ? vpnIds : windscribeAppsIds_;
        if (programs.count() == 0) {
            // Without a program condition the permit would apply to every program.
            spdlog::error("FirewallFilter: the programs are unknown, not permitting an address in the local network for any program");
            isComplete = false;
            continue;
        }
        const std::vector<types::IpAddressRange> range = { permit.range };
        // Each adds the range of its own family (and nothing if there is none).
        if (!Utils::addFilterV4(engineHandle, &filterIdsRequired_, FWP_ACTION_PERMIT, lan_rules::kLocalEndpointWeight, subLayerGUID_,
                                FIREWALL_SUBLAYER_NAMEW, nullptr, &range, 0, permit.remotePort, &programs, false, permit.protocol) ||
            !Utils::addFilterV6(engineHandle, &filterIdsRequired_, FWP_ACTION_PERMIT, lan_rules::kLocalEndpointWeight, subLayerGUID_,
                                FIREWALL_SUBLAYER_NAMEW, nullptr, &range, 0, permit.remotePort, &programs, false, permit.protocol)) {
            spdlog::error("Could not add the allow filter for one of the connection's addresses in the local network");
            isComplete = false;
        }
    }
    return isComplete;
}

bool FirewallFilter::addCtrldBootstrapPermits(HANDLE engineHandle, const lan_rules::Endpoints &endpoints, const lan_rules::Request &lanRequest)
{
    const std::vector<lan_rules::CtrldBootstrapPermit> permits = lan_rules::ctrldBootstrapPermits(lanRequest, endpoints);
    if (permits.empty()) {
        return true;
    }
    AppsIds programs;
    programs.setFromList({Utils::getExePath() + L"\\" WS_PRODUCT_NAME_LOWER_W L"ctrld.exe"});
    if (programs.count() == 0) {
        // Without a program condition the permit would apply to every program.
        spdlog::error("FirewallFilter: ctrld is unknown, not permitting its DNS server for any program");
        return false;
    }
    bool isComplete = true;
    for (const auto &permit : permits) {
        const std::vector<types::IpAddressRange> range = { permit.range };
        if (!Utils::addFilterV4(engineHandle, &filterIdsRequired_, FWP_ACTION_PERMIT, 2, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW,
                                nullptr, &range, 0, permit.remotePort, &programs, false, permit.protocol)) {
            spdlog::error("Could not add the allow filter for ctrld's DNS server");
            isComplete = false;
        }
    }
    return isComplete;
}

bool FirewallFilter::addCustomRemotePermits(HANDLE engineHandle, const lan_rules::Endpoints &endpoints, const lan_rules::Request &lanRequest)
{
    const std::vector<lan_rules::CustomRemotePermit> permits = lan_rules::customRemotePermits(lanRequest, endpoints);
    if (permits.empty()) {
        return true;
    }
    // OpenVPN, and the system's own for its driver (DCO). Not the service host.
    AppsIds programs;
    programs.setFromList({L"System", Utils::getExePath() + L"\\" WS_PRODUCT_NAME_LOWER_W L"openvpn.exe"});
    bool isComplete = programs.unresolved().empty();
    if (programs.count() == 0) {
        // Without a program condition the permit would apply to every program.
        spdlog::error("FirewallFilter: OpenVPN is unknown, not permitting the advanced parameters' remote for any program");
        return false;
    }
    for (const auto &permit : permits) {
        const std::vector<types::IpAddressRange> range = { permit.range };
        if (!Utils::addFilterV4(engineHandle, &filterIdsRequired_, FWP_ACTION_PERMIT, 2, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW,
                                nullptr, &range, 0, permit.remotePort, &programs, false, permit.protocol)) {
            spdlog::error("Could not add the allow filter for the advanced parameters' remote");
            isComplete = false;
        }
    }
    return isComplete;
}

bool FirewallFilter::addSplitTunnelingFilters(HANDLE engineHandle)
{
    const auto &requested = splitTunnel_.requested();
    if (!requested.isEnabled) {
        return true;
    }
    const bool isAppsAdded = addPermitFilterForAppsIds(engineHandle);
    const bool isIpsAdded = addPermitFilterForSplitRoutingWhitelistIps(engineHandle);
    return isAppsAdded && isIpsAdded;
}

bool FirewallFilter::addPermitFilterForAppsIds(HANDLE engineHandle)
{
    const auto &requested = splitTunnel_.requested();
    bool ret = true;
    if (requested.isExclusive) {
        if (requested.apps.count() > 0) {
            AppsIds apps = requested.apps;
            ret = Utils::addFilterV4(engineHandle, &filterIdsApps_, FWP_ACTION_PERMIT, 2, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, nullptr, nullptr, 0, 0, &apps, false);
            ret = Utils::addFilterV6(engineHandle, &filterIdsApps_, FWP_ACTION_PERMIT, 2, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, nullptr, nullptr, 0, 0, &apps, false) && ret;
        }
    } else {
        ret = Utils::addFilterV4(engineHandle, &filterIdsApps_, FWP_ACTION_PERMIT, 2, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, nullptr, nullptr, 0, 0, nullptr, false);
        ret = Utils::addFilterV6(engineHandle, &filterIdsApps_, FWP_ACTION_PERMIT, 2, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, nullptr, nullptr, 0, 0, nullptr, false) && ret;
    }

    if (!ret) {
        spdlog::error("Could not add split tunnel app filters");
    }
    return ret;
}

bool FirewallFilter::addPermitFilterForSplitRoutingWhitelistIps(HANDLE engineHandle)
{
    const auto &requested = splitTunnel_.requested();
    const std::vector<types::IpAddressRange> &ips = requested.ips;
    if (!requested.isExclusive || ips.empty()) {
        return true;
    }

    // addFilterV4/addFilterV6 internally filter the dual-stack vector by family and become
    // no-ops if no entries of their family are present. Pass the same container to both.
    bool ret = Utils::addFilterV4(engineHandle, &filterIdsSplitRoutingIps_, FWP_ACTION_PERMIT, 2, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, nullptr, &ips, 0, 0, nullptr, false);
    if (!ret) {
        spdlog::error("Could not add split tunnel IPv4 filters");
    }
    const bool isV4Added = ret;
    ret = Utils::addFilterV6(engineHandle, &filterIdsSplitRoutingIps_, FWP_ACTION_PERMIT, 2, subLayerGUID_, FIREWALL_SUBLAYER_NAMEW, nullptr, &ips, 0, 0, nullptr, false);
    if (!ret) {
        spdlog::error("Could not add split tunnel IPv6 filters");
    }
    return isV4Added && ret;
}

bool FirewallFilter::removeAllSplitTunnelingFilters(HANDLE engineHandle)
{
    const bool isAppsRemoved = removeAppsSplitTunnelingFilter(engineHandle);
    const bool isIpsRemoved = removeIpsSplitTunnelingFilter(engineHandle);
    return isAppsRemoved && isIpsRemoved;
}

namespace {
scoped_permits::DeleteResult deleteFilter(HANDLE engineHandle, UINT64 id, const char *what)
{
    const DWORD ret = FwpmFilterDeleteById0(engineHandle, id);
    if (ret == ERROR_SUCCESS) {
        return scoped_permits::DeleteResult::kDeleted;
    }
    if (ret == FWP_E_FILTER_NOT_FOUND) {
        return scoped_permits::DeleteResult::kNotFound;
    }
    spdlog::error("FirewallFilter: deleting a {} split-tunnel filter failed: {}", what, ret);
    return scoped_permits::DeleteResult::kFailed;
}
} // namespace

bool FirewallFilter::removeAppsSplitTunnelingFilter(HANDLE engineHandle)
{
    // Cleared even on failure: the caller then aborts the transaction and puts the ids back.
    const bool isRemoved = scoped_permits::deleteRecordedFilters(
        filterIdsApps_, [&](UINT64 id) { return deleteFilter(engineHandle, id, "app"); });
    filterIdsApps_.clear();
    return isRemoved;
}

bool FirewallFilter::removeIpsSplitTunnelingFilter(HANDLE engineHandle)
{
    const bool isRemoved = scoped_permits::deleteRecordedFilters(
        filterIdsSplitRoutingIps_, [&](UINT64 id) { return deleteFilter(engineHandle, id, "IP"); });
    filterIdsSplitRoutingIps_.clear();
    return isRemoved;
}

void FirewallFilter::setSplitSyncHeld(bool isHeld)
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    if (isSplitSyncHeld_ == isHeld) {
        return;
    }
    isSplitSyncHeld_ = isHeld;
    if (!isHeld && splitTunnel_.isPending()) {
        syncSplitTunnelFilters();
    }
}

bool FirewallFilter::isRemoved()
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    HANDLE hEngine = fwpmWrapper_.getHandleAndLock();
    bool isGone = false;
    const bool isRead = Utils::isSublayerGone(hEngine, subLayerGUID_, isGone);
    isGone = isGone && start_filters::isRemoved(hEngine);
    fwpmWrapper_.unlock();
    return isRead && isGone;
}

scoped_permits::RuleSetCheck FirewallFilter::verifyInstalledRules()
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    HANDLE hEngine = fwpmWrapper_.getHandleAndLock();
    scoped_permits::InstalledRules rules;
    rules.isKnown = isRuleSetKnown_;
    rules.defaultBlocks = filterIdsDefaultBlocks_.size();
    bool isSplitPermitMissing = false;
    const auto check = [&](const std::vector<UINT64> &ids, bool isSplit) {
        for (const UINT64 id : ids) {
            FWPM_FILTER0 *filter = nullptr;
            const DWORD ret = FwpmFilterGetById0(hEngine, id, &filter);
            if (ret == ERROR_SUCCESS) {
                FwpmFreeMemory0((void **)&filter);
            } else if (ret == FWP_E_FILTER_NOT_FOUND) {
                ++rules.missing;
                isSplitPermitMissing = isSplitPermitMissing || isSplit;
            } else {
                ++rules.unreadable;
            }
        }
    };
    if (rules.isKnown) {
        check(filterIdsDefaultBlocks_, false);
        check(filterIdsRequired_, false);
        check(filterIdsApps_, true);
        check(filterIdsSplitRoutingIps_, true);
    }
    // Those for the first seconds of Windows by what they are, not only by their existence.
    const scoped_permits::RuleSetCheck startRules = scoped_permits::classifyBootBlocks(start_filters::readBlocks(hEngine));
    rules.missing += startRules == scoped_permits::RuleSetCheck::kMissing ? 1 : 0;
    rules.unreadable += startRules == scoped_permits::RuleSetCheck::kUnreadable ? 1 : 0;
    fwpmWrapper_.unlock();
    const scoped_permits::RuleSetCheck result = scoped_permits::classifyInstalledRules(rules);
    if (result == scoped_permits::RuleSetCheck::kMissing) {
        spdlog::error("FirewallFilter: {} of the firewall's filters are no longer installed", rules.missing);
        if (isSplitPermitMissing) {
            splitTunnel_.onFiltersLost();  // no longer in sync: rebuilt by the retry
        }
    }
    return result;
}
