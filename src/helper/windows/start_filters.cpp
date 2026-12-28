#include "start_filters.h"

#include <algorithm>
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
        {FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD, Layer::kUnanswered, true},
        {FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4, Layer::kErrorReplies, false},
        {FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6, Layer::kErrorReplies, true}};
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

FWPM_FILTER_CONDITION0 condition(const GUID &field, FWP_DATA_TYPE type)
{
    FWPM_FILTER_CONDITION0 result = {};
    result.fieldKey = field;
    result.matchType = FWP_MATCH_EQUAL;
    result.conditionValue.type = type;
    return result;
}

// Calls visit for each filter a rule stands for; false if it cannot be expressed. What the filter points to
// is valid during the call only.
bool buildFilters(const start_rules::Rule &rule, const AppsIds &serviceHost, const std::function<void(FWPM_FILTER0 &)> &visit)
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
    if (rule.hasIcmpCode) {
        conditions.push_back(condition(FWPM_CONDITION_ICMP_CODE, FWP_UINT16));
        conditions.back().conditionValue.uint16 = rule.icmpCode;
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
    if (isUnanswered || (rule.layer == start_rules::Layer::kErrorReplies && !rule.isPermit)) {
        // Not for this computer's own connections: a program learns from the refusal that nobody listens.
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
            visit(filter);
        }
    }
    return true;
}

// Every filter that belongs there; false if one cannot be expressed (then no set is known).
bool buildAll(const std::function<void(FWPM_FILTER0 &)> &visit)
{
    AppsIds serviceHost;
    serviceHost.setFromList({Utils::getSystemDir() + L"\\svchost.exe"});
    bool isComplete = true;
    for (const start_rules::Rule &rule : start_rules::rules()) {
        isComplete = buildFilters(rule, serviceHost, visit) && isComplete;
    }
    return isComplete;
}

// The sublayer, made if it is not there.
bool ensureSubLayer(HANDLE engineHandle, bool &isNew)
{
    isNew = false;
    bool isGone = false;
    if (!Utils::isSublayerGone(engineHandle, kSubLayer, isGone)) {
        return false;
    }
    if (!isGone) {
        return true;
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
    isNew = true;
    return true;
}

bool listFilters(HANDLE engineHandle, std::vector<UINT64> &ids)
{
    bool areListed = true;
    for (const LayerInfo &layer : layers()) {
        areListed = forEachFilter(engineHandle, layer.key, [&ids](const FWPM_FILTER0 &f) { ids.push_back(f.filterId); }) && areListed;
    }
    return areListed;
}

scoped_permits::DeleteResult classifyDelete(DWORD ret, DWORD notFound)
{
    if (ret == ERROR_SUCCESS) {
        return scoped_permits::DeleteResult::kDeleted;
    }
    if (ret == notFound) {
        return scoped_permits::DeleteResult::kNotFound;
    }
    spdlog::error("start_filters: a filter or the sublayer could not be deleted: {}", ret);
    return scoped_permits::DeleteResult::kFailed;
}

std::string hex(const void *data, size_t size)
{
    std::string text;
    for (size_t i = 0; i < size; ++i) {
        text += fmt::format("{:02x}", static_cast<const unsigned char *>(data)[i]);
    }
    return text;
}

std::string describe(const FWP_VALUE0 &value)
{
    switch (value.type) {
    case FWP_UINT8:
        return fmt::format("u8 {}", value.uint8);
    case FWP_UINT16:
        return fmt::format("u16 {}", value.uint16);
    case FWP_UINT32:
        return fmt::format("u32 {}", value.uint32);
    default:
        return fmt::format("type {}", static_cast<int>(value.type));  // not one of ours
    }
}

std::string describe(const FWP_CONDITION_VALUE0 &value)
{
    switch (value.type) {
    case FWP_BYTE_BLOB_TYPE:
        return "blob " + hex(value.byteBlob->data, value.byteBlob->size);
    case FWP_RANGE_TYPE:
        return describe(value.rangeValue->valueLow) + " to " + describe(value.rangeValue->valueHigh);
    case FWP_V4_ADDR_MASK:
        return fmt::format("{:08x}/{:08x}", value.v4AddrMask->addr, value.v4AddrMask->mask);
    case FWP_V6_ADDR_MASK:
        return hex(value.v6AddrMask->addr, sizeof(value.v6AddrMask->addr)) + fmt::format("/{}", value.v6AddrMask->prefixLength);
    case FWP_UINT8:
        return fmt::format("u8 {}", value.uint8);
    case FWP_UINT16:
        return fmt::format("u16 {}", value.uint16);
    case FWP_UINT32:
        return fmt::format("u32 {}", value.uint32);
    default:
        return fmt::format("type {}", static_cast<int>(value.type));
    }
}

} // namespace

std::string describe(const FWPM_FILTER0 &filter)
{
    // Without the flag Windows sets itself (an index for its own use).
    std::string text = fmt::format("layer {} flags {:x} action {:x} weight {}", hex(&filter.layerKey, sizeof(GUID)),
                                   filter.flags & ~UINT32(FWPM_FILTER_FLAG_INDEXED), filter.action.type, describe(filter.weight));
    if ((filter.action.type & FWP_ACTION_FLAG_CALLOUT) != 0) {
        text += " callout " + hex(&filter.action.calloutKey, sizeof(GUID));
    }
    std::vector<std::string> conditions;
    for (UINT32 i = 0; i < filter.numFilterConditions; ++i) {
        const FWPM_FILTER_CONDITION0 &c = filter.filterCondition[i];
        conditions.push_back(fmt::format(" if {} match {} {}", hex(&c.fieldKey, sizeof(GUID)), static_cast<int>(c.matchType),
                                         describe(c.conditionValue)));
    }
    std::sort(conditions.begin(), conditions.end());
    for (const std::string &c : conditions) {
        text += c;
    }
    return text;
}

bool ensure(HANDLE engineHandle)
{
    const auto isWhole = [engineHandle]() {
        return scoped_permits::classifyBootBlocks(readBlocks(engineHandle)) == scoped_permits::RuleSetCheck::kVerified;
    };
    if (isWhole()) {
        return true;
    }
    std::vector<UINT64> oldIds;
    bool isNew = false;
    if (!listFilters(engineHandle, oldIds) || !ensureSubLayer(engineHandle, isNew)) {
        spdlog::error("start_filters: the filters could not be replaced; those in place stay");
        return false;
    }
    const auto addNew = [engineHandle](std::vector<UINT64> &newIds) {
        bool areAdded = true;
        const bool isBuilt = buildAll([&](FWPM_FILTER0 &filter) {
            UINT64 id = 0;
            const DWORD ret = areAdded ? FwpmFilterAdd0(engineHandle, &filter, nullptr, &id) : ERROR_CANCELLED;
            if (ret == ERROR_SUCCESS) {
                newIds.push_back(id);
            } else if (areAdded) {
                spdlog::error("start_filters: a filter could not be added: {}", ret);
                areAdded = false;
            }
        });
        return isBuilt && areAdded;
    };
    const bool isReplaced = scoped_permits::replaceFilters(oldIds, addNew, [engineHandle](UINT64 id) {
        return classifyDelete(FwpmFilterDeleteById0(engineHandle, id), FWP_E_FILTER_NOT_FOUND);
    });
    if (!isReplaced) {
        spdlog::error("start_filters: the filters could not be replaced as a whole; {} in place before stay", oldIds.size());
        if (isNew) {
            classifyDelete(FwpmSubLayerDeleteByKey0(engineHandle, &kSubLayer), FWP_E_SUBLAYER_NOT_FOUND);
        }
        return false;
    }
    if (!isWhole()) {
        spdlog::error("start_filters: the filters just added do not read back as written");
        return false;
    }
    return true;
}

bool remove(HANDLE engineHandle)
{
    std::vector<UINT64> ids;
    const bool areListed = listFilters(engineHandle, ids);
    return scoped_permits::removeSublayerAndFilters(
        areListed, ids,
        [&](UINT64 id) { return classifyDelete(FwpmFilterDeleteById0(engineHandle, id), FWP_E_FILTER_NOT_FOUND); },
        [&]() { return classifyDelete(FwpmSubLayerDeleteByKey0(engineHandle, &kSubLayer), FWP_E_SUBLAYER_NOT_FOUND); });
}

std::vector<scoped_permits::BootBlockLayer> readBlocks(HANDLE engineHandle)
{
    std::vector<std::pair<GUID, std::string>> expected;
    const bool isExpectedKnown = buildAll([&](FWPM_FILTER0 &filter) { expected.emplace_back(filter.layerKey, describe(filter)); });
    std::vector<scoped_permits::BootBlockLayer> result;
    for (const LayerInfo &layer : layers()) {
        std::vector<std::string> expectedHere;
        for (const auto &[key, text] : expected) {
            if (key == layer.key) {
                expectedHere.push_back(text);
            }
        }
        std::vector<std::string> installed;
        const bool isListed = forEachFilter(engineHandle, layer.key, [&](const FWPM_FILTER0 &f) { installed.push_back(describe(f)); });
        scoped_permits::BootBlockLayer block;
        block.isV6 = layer.isV6;
        // No filter at all is missing whatever was expected.
        block.isRead = isListed && (isExpectedKnown || installed.empty());
        block.isFound = isListed && isExpectedKnown && scoped_permits::isSameFilterSet(expectedHere, installed);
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
