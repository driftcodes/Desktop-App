#include "start_filters.h"

#include <Fwpmu.h>

#include <functional>

#include <spdlog/spdlog.h>

#include "apps_ids.h"
#include "start_rules.h"
#include "utils.h"
#include "ws_branding.h"

namespace start_filters {

namespace {

// {2C0E7D51-8E0B-4B0C-9A55-6F1D3A0B7E24}
const GUID kSubLayer = {0x2c0e7d51, 0x8e0b, 0x4b0c, {0x9a, 0x55, 0x6f, 0x1d, 0x3a, 0x0b, 0x7e, 0x24}};
// Begins with the main firewall's name, so the two are found together in a list of filters.
wchar_t kName[] = WS_APP_IDENTIFIER_W L"FirewallStart";

struct LayerInfo
{
    GUID key;
    start_rules::Layer layer;
    bool isV6;
};

const std::vector<LayerInfo> &layers()
{
    using start_rules::Layer;
    static const std::vector<LayerInfo> all = {
        {FWPM_LAYER_ALE_AUTH_CONNECT_V4, Layer::kPrograms, false},
        {FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, Layer::kPrograms, false},
        {FWPM_LAYER_ALE_AUTH_CONNECT_V6, Layer::kPrograms, true},
        {FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, Layer::kPrograms, true},
        {FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD, Layer::kUnanswered, false},
        {FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD, Layer::kUnanswered, true}};
    return all;
}

// Calls visit for each of our filters in a layer, boot-time ones included; false if they could not all be
// listed.
bool forEachFilter(HANDLE engineHandle, const GUID &layer, const std::function<void(const FWPM_FILTER0 &)> &visit)
{
    FWPM_FILTER_ENUM_TEMPLATE0 enumTemplate = {};
    enumTemplate.layerKey = layer;
    enumTemplate.actionMask = 0xFFFFFFFF;
    enumTemplate.flags = FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME | FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED;
    HANDLE enumHandle = nullptr;
    DWORD ret = FwpmFilterCreateEnumHandle0(engineHandle, &enumTemplate, &enumHandle);
    if (ret != ERROR_SUCCESS) {
        spdlog::error("start_filters: FwpmFilterCreateEnumHandle0 failed: {}", ret);
        return false;
    }
    while (true) {
        FWPM_FILTER0 **filters = nullptr;
        UINT32 count = 0;
        ret = FwpmFilterEnum0(engineHandle, enumHandle, 256, &filters, &count);
        if (ret != ERROR_SUCCESS || count == 0) {
            if (ret == ERROR_SUCCESS) {
                FwpmFreeMemory0((void **)&filters);
            }
            break;
        }
        for (UINT32 i = 0; i < count; ++i) {
            if (filters[i]->subLayerKey == kSubLayer) {
                visit(*filters[i]);
            }
        }
        FwpmFreeMemory0((void **)&filters);
    }
    FwpmFilterDestroyEnumHandle0(engineHandle, enumHandle);
    if (ret != ERROR_SUCCESS) {
        spdlog::error("start_filters: FwpmFilterEnum0 failed: {}", ret);
    }
    return ret == ERROR_SUCCESS;
}

bool isCallout(const GUID &key)
{
    return key == FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP || key == FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP;
}

FWPM_FILTER_CONDITION0 condition(const GUID &field, FWP_DATA_TYPE type)
{
    FWPM_FILTER_CONDITION0 result = {};
    result.fieldKey = field;
    result.matchType = FWP_MATCH_EQUAL;
    result.conditionValue.type = type;
    return result;
}

bool addRule(HANDLE engineHandle, const start_rules::Rule &rule, const AppsIds &serviceHost, std::vector<UINT64> *filterIds)
{
    std::vector<FWPM_FILTER_CONDITION0> conditions;
    // What the conditions point to; none of it moves until the filters are added.
    std::vector<FWP_V4_ADDR_AND_MASK> masksV4;
    std::vector<FWP_V6_ADDR_AND_MASK> masksV6;
    FWP_RANGE0 icmpTypes = {};
    masksV4.reserve(rule.remotes.size());
    masksV6.reserve(rule.remotes.size());

    if (rule.protocol != 0) {
        conditions.push_back(condition(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8));
        conditions.back().conditionValue.uint8 = rule.protocol;
    }
    if (rule.localPort != 0) {
        conditions.push_back(condition(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16));
        conditions.back().conditionValue.uint16 = rule.localPort;
    }
    if (rule.remotePort != 0) {
        conditions.push_back(condition(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16));
        conditions.back().conditionValue.uint16 = rule.remotePort;
    }
    if (rule.icmpTypeHigh != 0) {
        icmpTypes.valueLow.type = FWP_UINT16;
        icmpTypes.valueLow.uint16 = rule.icmpTypeLow;
        icmpTypes.valueHigh.type = FWP_UINT16;
        icmpTypes.valueHigh.uint16 = rule.icmpTypeHigh;
        conditions.push_back(condition(FWPM_CONDITION_ICMP_TYPE, FWP_RANGE_TYPE));
        conditions.back().matchType = FWP_MATCH_RANGE;
        conditions.back().conditionValue.rangeValue = &icmpTypes;
    }
    if (rule.isServiceHostOnly) {
        if (serviceHost.count() == 0) {
            spdlog::error("start_filters: the service host's identity is unknown; no permit without it");
            return false;
        }
        conditions.push_back(condition(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE));
        conditions.back().conditionValue.byteBlob = const_cast<FWP_BYTE_BLOB *>(serviceHost.getAppId(0));
    }
    for (const types::IpAddressRange &range : rule.remotes) {  // several: any of them
        if (rule.isV6 ? !range.isV6() : !range.isV4()) {
            // Left out, the rule could apply to every address.
            spdlog::error("start_filters: a rule with an address of the other family");
            return false;
        }
        if (rule.isV6) {
            FWP_V6_ADDR_AND_MASK mask = {};
            memcpy(mask.addr, range.address().bytes(), sizeof(mask.addr));
            mask.prefixLength = range.prefixLength();
            masksV6.push_back(mask);
            conditions.push_back(condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V6_ADDR_MASK));
            conditions.back().conditionValue.v6AddrMask = &masksV6.back();
        } else {
            FWP_V4_ADDR_AND_MASK mask = {};
            mask.addr = range.address().ipv4HostOrder();
            mask.mask = range.ipv4MaskHostOrder();
            masksV4.push_back(mask);
            conditions.push_back(condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V4_ADDR_MASK));
            conditions.back().conditionValue.v4AddrMask = &masksV4.back();
        }
    }
    const bool isUnanswered = rule.layer == start_rules::Layer::kUnanswered;
    if (isUnanswered) {
        conditions.push_back(condition(FWPM_CONDITION_FLAGS, FWP_UINT32));
        conditions.back().matchType = FWP_MATCH_FLAGS_NONE_SET;
        conditions.back().conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
    }

    bool isDone = true;
    for (const LayerInfo &layer : layers()) {
        if (layer.layer != rule.layer || layer.isV6 != rule.isV6) {
            continue;
        }
        for (const bool isBootTime : {true, false}) {  // one filter cannot be both
            if (!isBootTime && !rule.isPersistentToo) {
                continue;
            }
            FWPM_FILTER0 filter = {};
            filter.subLayerKey = kSubLayer;
            filter.displayData.name = kName;
            filter.layerKey = layer.key;
            filter.flags = isBootTime ? FWPM_FILTER_FLAG_BOOTTIME : FWPM_FILTER_FLAG_PERSISTENT;
            if (isUnanswered) {
                filter.action.type = FWP_ACTION_CALLOUT_TERMINATING;
                filter.action.calloutKey = rule.isV6 ? FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP
                                                     : FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP;
            } else if (rule.isPermit) {
                filter.action.type = FWP_ACTION_PERMIT;
            } else {
                filter.action.type = FWP_ACTION_BLOCK;
                filter.flags |= FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;  // a veto, as in the main firewall
            }
            filter.weight.type = FWP_UINT8;
            filter.weight.uint8 = rule.weight;
            filter.filterCondition = conditions.data();
            filter.numFilterConditions = static_cast<UINT32>(conditions.size());
            UINT64 id = 0;
            const DWORD ret = FwpmFilterAdd0(engineHandle, &filter, nullptr, &id);
            if (ret != ERROR_SUCCESS) {
                spdlog::error("start_filters: a filter could not be added: {}", ret);
                isDone = false;
            } else if (filterIds != nullptr) {
                filterIds->push_back(id);
            }
        }
    }
    return isDone;
}

} // namespace

bool add(HANDLE engineHandle, std::vector<UINT64> *filterIds)
{
    if (!remove(engineHandle)) {
        return false;
    }
    FWPM_SUBLAYER0 subLayer = {};
    subLayer.subLayerKey = kSubLayer;
    subLayer.displayData.name = kName;
    subLayer.displayData.description = kName;
    subLayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    subLayer.weight = 0xFFFE;
    const DWORD ret = FwpmSubLayerAdd0(engineHandle, &subLayer, nullptr);
    if (ret != ERROR_SUCCESS) {
        spdlog::error("start_filters: FwpmSubLayerAdd0 failed: {}", ret);
        return false;
    }
    AppsIds serviceHost;
    serviceHost.setFromList({Utils::getSystemDir() + L"\\svchost.exe"});
    bool isComplete = true;
    for (const start_rules::Rule &rule : start_rules::rules()) {
        isComplete = addRule(engineHandle, rule, serviceHost, filterIds) && isComplete;
    }
    return isComplete;
}

bool remove(HANDLE engineHandle)
{
    bool areListed = true;
    std::vector<UINT64> ids;
    for (const LayerInfo &layer : layers()) {
        areListed = forEachFilter(engineHandle, layer.key, [&ids](const FWPM_FILTER0 &f) { ids.push_back(f.filterId); }) && areListed;
    }
    const auto classify = [](DWORD ret, DWORD notFound) {
        if (ret == ERROR_SUCCESS) {
            return scoped_permits::DeleteResult::kDeleted;
        }
        if (ret == notFound) {
            return scoped_permits::DeleteResult::kNotFound;
        }
        spdlog::error("start_filters: a filter or the sublayer could not be deleted: {}", ret);
        return scoped_permits::DeleteResult::kFailed;
    };
    return scoped_permits::removeSublayerAndFilters(
        areListed, ids,
        [&](UINT64 id) { return classify(FwpmFilterDeleteById0(engineHandle, id), FWP_E_FILTER_NOT_FOUND); },
        [&]() { return classify(FwpmSubLayerDeleteByKey0(engineHandle, &kSubLayer), FWP_E_SUBLAYER_NOT_FOUND); });
}

std::vector<scoped_permits::BootBlockLayer> readBlocks(HANDLE engineHandle)
{
    std::vector<scoped_permits::BootBlockLayer> result;
    for (const LayerInfo &layer : layers()) {
        const bool isUnanswered = layer.layer == start_rules::Layer::kUnanswered;
        bool hasBootTime = false;
        bool hasPersistent = false;
        const bool isRead = forEachFilter(engineHandle, layer.key, [&](const FWPM_FILTER0 &f) {
            const bool isBlock = isUnanswered ? f.action.type == FWP_ACTION_CALLOUT_TERMINATING && isCallout(f.action.calloutKey)
                                              : f.action.type == FWP_ACTION_BLOCK && f.numFilterConditions == 0;
            hasBootTime = hasBootTime || (isBlock && (f.flags & FWPM_FILTER_FLAG_BOOTTIME) != 0);
            hasPersistent = hasPersistent || (isBlock && (f.flags & FWPM_FILTER_FLAG_PERSISTENT) != 0);
        });
        scoped_permits::BootBlockLayer block;
        block.isV6 = layer.isV6;
        block.isFound = hasBootTime && (hasPersistent || !isUnanswered);
        block.isRead = isRead;
        block.isStartRule = true;
        result.push_back(block);
    }
    return result;
}

bool isRemoved(HANDLE engineHandle)
{
    bool isGone = false;
    return Utils::isSublayerGone(engineHandle, kSubLayer, isGone) && isGone;
}

} // namespace start_filters
