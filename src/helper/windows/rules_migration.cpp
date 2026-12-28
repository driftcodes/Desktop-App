#include "rules_migration.h"

#include <spdlog/spdlog.h>

#include "scoped_permit_plan.h"

namespace rules_migration {

namespace {

bool isLoopback(const FWP_CONDITION_VALUE0 &value)
{
    if (value.type == FWP_V4_ADDR_MASK) {
        return (value.v4AddrMask->mask & 0xFF000000u) == 0xFF000000u && (value.v4AddrMask->addr & 0xFF000000u) == 0x7F000000u;
    }
    return value.type == FWP_UINT32 && (value.uint32 & 0xFF000000u) == 0x7F000000u;
}

scoped_permits::InstalledPermit describe(const FWPM_FILTER0 &filter)
{
    scoped_permits::InstalledPermit permit;
    permit.isPersistent = (filter.flags & FWPM_FILTER_FLAG_PERSISTENT) != 0;
    permit.weight = filter.weight.type == FWP_UINT8 ? filter.weight.uint8 : uint8_t(0);
    size_t addresses = 0;
    size_t loopbackAddresses = 0;
    for (UINT32 i = 0; i < filter.numFilterConditions; ++i) {
        const FWPM_FILTER_CONDITION0 &c = filter.filterCondition[i];
        if (c.fieldKey == FWPM_CONDITION_ALE_APP_ID) {
            permit.isForPrograms = true;
        } else if (c.fieldKey == FWPM_CONDITION_IP_LOCAL_INTERFACE) {
            permit.isForInterface = true;
        } else if (c.fieldKey == FWPM_CONDITION_IP_REMOTE_ADDRESS) {
            ++addresses;
            loopbackAddresses += isLoopback(c.conditionValue) ? 1 : 0;
        }
    }
    permit.isLoopbackOnly = addresses > 0 && loopbackAddresses == addresses;
    return permit;
}

} // namespace

std::wstring subLayerDescription(const std::wstring &subLayerName)
{
    return subLayerName + L", rules version " + std::to_wstring(kRulesVersion);
}

RulesOrigin origin(HANDLE engineHandle, const GUID &subLayer, const std::wstring &subLayerName)
{
    FWPM_SUBLAYER0 *installed = nullptr;
    const DWORD ret = FwpmSubLayerGetByKey0(engineHandle, &subLayer, &installed);
    if (ret == FWP_E_SUBLAYER_NOT_FOUND) {
        return RulesOrigin::kNone;
    }
    if (ret != ERROR_SUCCESS) {
        spdlog::error("rules_migration: FwpmSubLayerGetByKey0 failed: {}", ret);
        return RulesOrigin::kUnreadable;
    }
    const wchar_t *description = installed->displayData.description;
    const bool isCurrent = description != nullptr && subLayerDescription(subLayerName) == description;
    FwpmFreeMemory0((void **)&installed);
    return isCurrent ? RulesOrigin::kCurrent : RulesOrigin::kEarlier;
}

bool findObsoletePermits(HANDLE engineHandle, const GUID &subLayer, std::vector<UINT64> &ids)
{
    ids.clear();
    const GUID layers[] = {FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                           FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6};
    for (const GUID &layer : layers) {
        FWPM_FILTER_ENUM_TEMPLATE0 enumTemplate = {};
        enumTemplate.layerKey = layer;
        enumTemplate.actionMask = 0xFFFFFFFF;
        enumTemplate.flags = FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED;
        HANDLE enumHandle = nullptr;
        DWORD ret = FwpmFilterCreateEnumHandle0(engineHandle, &enumTemplate, &enumHandle);
        if (ret != ERROR_SUCCESS) {
            spdlog::error("rules_migration: FwpmFilterCreateEnumHandle0 failed: {}", ret);
            return false;
        }
        while (true) {
            FWPM_FILTER0 **filters = nullptr;
            UINT32 count = 0;
            ret = FwpmFilterEnum0(engineHandle, enumHandle, 256, &filters, &count);
            if (ret != ERROR_SUCCESS) {
                break;
            }
            for (UINT32 i = 0; i < count; ++i) {
                const FWPM_FILTER0 &f = *filters[i];
                if (f.subLayerKey == subLayer && f.action.type == FWP_ACTION_PERMIT &&
                    scoped_permits::isObsoletePermit(describe(f))) {
                    ids.push_back(f.filterId);
                }
            }
            FwpmFreeMemory0((void **)&filters);
            if (count == 0) {
                break;
            }
        }
        FwpmFilterDestroyEnumHandle0(engineHandle, enumHandle);
        if (ret != ERROR_SUCCESS) {
            spdlog::error("rules_migration: FwpmFilterEnum0 failed: {}", ret);
            return false;
        }
    }
    return true;
}

bool removeObsoletePermits(HANDLE engineHandle, const GUID &subLayer, size_t &removedCount)
{
    removedCount = 0;
    std::vector<UINT64> ids;
    if (!findObsoletePermits(engineHandle, subLayer, ids)) {
        return false;
    }
    for (const UINT64 id : ids) {
        const DWORD ret = FwpmFilterDeleteById0(engineHandle, id);
        if (ret != ERROR_SUCCESS && ret != FWP_E_FILTER_NOT_FOUND) {
            spdlog::error("rules_migration: a permit of an earlier version could not be deleted: {}", ret);
            return false;
        }
    }
    removedCount = ids.size();
    // Read back: only then is it done.
    return findObsoletePermits(engineHandle, subLayer, ids) && ids.empty();
}

} // namespace rules_migration
