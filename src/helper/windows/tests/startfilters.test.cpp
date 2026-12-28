// start_filters.cpp against Windows itself. Everything happens in one transaction that is aborted at the
// end, so nothing is ever in force and nothing stays. No external test framework; returns the number of
// failed checks, 77 (skipped) without elevation.

#include <Windows.h>
#include <Fwpmu.h>

#include <crtdbg.h>

#include <algorithm>
#include <cstdio>
#include <map>
#include <string>
#include <vector>

// The calls start_filters.cpp makes to Windows, so that one of them can be made to fail.
namespace {
int g_failAdd = -1;     // the number of the FwpmFilterAdd0 call that fails; -1: none
int g_failDelete = -1;  // the same for FwpmFilterDeleteById0
int g_adds = 0;
int g_deletes = 0;
DWORD testFilterAdd(HANDLE engine, const FWPM_FILTER0 *filter, PSECURITY_DESCRIPTOR sd, UINT64 *id)
{
    return g_adds++ == g_failAdd ? FWP_E_TXN_ABORTED : FwpmFilterAdd0(engine, filter, sd, id);
}
DWORD testFilterDelete(HANDLE engine, UINT64 id)
{
    return g_deletes++ == g_failDelete ? FWP_E_IN_USE : FwpmFilterDeleteById0(engine, id);
}
} // namespace
#define FwpmFilterAdd0 testFilterAdd
#define FwpmFilterDeleteById0 testFilterDelete
#include "../start_filters.cpp"
#undef FwpmFilterAdd0
#undef FwpmFilterDeleteById0

// The two functions of utils.cpp that start_filters.cpp uses; the rest of that file needs the whole helper.
namespace Utils {
std::wstring getSystemDir()
{
    wchar_t path[MAX_PATH] = {};
    const UINT length = GetSystemDirectoryW(path, MAX_PATH);
    return std::wstring(path, length);
}
bool isSublayerGone(HANDLE engineHandle, const GUID &subLayer, bool &isGone)
{
    FWPM_SUBLAYER0 *found = nullptr;
    const DWORD ret = FwpmSubLayerGetByKey0(engineHandle, &subLayer, &found);
    if (ret == ERROR_SUCCESS) {
        FwpmFreeMemory0((void **)&found);
    }
    isGone = ret == FWP_E_SUBLAYER_NOT_FOUND;
    return ret == ERROR_SUCCESS || isGone;
}
} // namespace Utils

namespace {

int g_failures = 0;

bool check(bool ok, const char *expr, int line)
{
    if (!ok) {
        ++g_failures;
        printf("FAIL (line %d): %s\n", line, expr);
    }
    return ok;
}

#define VERIFY(expr) check(!!(expr), #expr, __LINE__)

scoped_permits::RuleSetCheck state(HANDLE engine)
{
    return scoped_permits::classifyBootBlocks(start_filters::readBlocks(engine));
}

void failNone()
{
    g_failAdd = g_failDelete = -1;
    g_adds = g_deletes = 0;
}

// Every filter of ours, by id, boot-time ones included.
std::map<UINT64, std::string> installed(HANDLE engine)
{
    std::map<UINT64, std::string> result;
    for (const auto &layer : start_filters::layers()) {
        VERIFY(start_filters::forEachFilter(engine, layer.key,
                                            [&](const FWPM_FILTER0 &f) { result[f.filterId] = start_filters::describe(f); }));
    }
    return result;
}

// How many of ours an ordinary listing shows: the persistent ones only.
size_t ordinarilyListed(HANDLE engine)
{
    size_t count = 0;
    for (const auto &layer : start_filters::layers()) {
        FWPM_FILTER_ENUM_TEMPLATE0 enumTemplate = {};
        enumTemplate.layerKey = layer.key;
        enumTemplate.actionMask = 0xFFFFFFFF;
        HANDLE enumHandle = nullptr;
        if (!VERIFY(FwpmFilterCreateEnumHandle0(engine, &enumTemplate, &enumHandle) == ERROR_SUCCESS)) {
            continue;
        }
        FWPM_FILTER0 **filters = nullptr;
        UINT32 found = 0;
        VERIFY(FwpmFilterEnum0(engine, enumHandle, 100000, &filters, &found) == ERROR_SUCCESS);
        for (UINT32 i = 0; i < found; ++i) {
            count += filters[i]->subLayerKey == start_filters::kSubLayer;
        }
        FwpmFreeMemory0((void **)&filters);
        FwpmFilterDestroyEnumHandle0(engine, enumHandle);
    }
    return count;
}

// A copy of an installed filter with one thing changed, in its place.
bool replaceOne(HANDLE engine, UINT64 id, const std::function<void(FWPM_FILTER0 &)> &change)
{
    FWPM_FILTER0 *filter = nullptr;
    if (FwpmFilterGetById0(engine, id, &filter) != ERROR_SUCCESS) {
        return false;
    }
    FWPM_FILTER0 copy = *filter;
    copy.filterKey = GUID{};
    copy.filterId = 0;
    copy.effectiveWeight = FWP_VALUE0{};
    copy.flags &= ~UINT32(FWPM_FILTER_FLAG_INDEXED);
    change(copy);
    UINT64 newId = 0;
    const bool isDone = FwpmFilterDeleteById0(engine, id) == ERROR_SUCCESS &&
                        FwpmFilterAdd0(engine, &copy, nullptr, &newId) == ERROR_SUCCESS;
    FwpmFreeMemory0((void **)&filter);
    return isDone;
}

void runTests(HANDLE engine)
{
    using scoped_permits::RuleSetCheck;
    // Left by an installed Windscribe, for example: gone inside this transaction only.
    VERIFY(start_filters::remove(engine));
    VERIFY(start_filters::isRemoved(engine));
    VERIFY(state(engine) == RuleSetCheck::kMissing);
    VERIFY(start_filters::remove(engine));  // nothing there: still a success

    // Two layers for each rule about programs (connecting and accepting), one for an unanswered packet and for
    // an ICMP error; those are in force at the start and later.
    size_t expected = 0;
    size_t expectedPersistent = 0;
    for (const auto &rule : start_rules::rules()) {
        expected += (rule.layer == start_rules::Layer::kPrograms ? 2 : 1) * (rule.isPersistentToo ? 2 : 1);
        expectedPersistent += rule.isPersistentToo;
    }

    // With nothing there before: a filter that cannot be added leaves nothing behind.
    for (int i = 0; i < static_cast<int>(expected); ++i) {
        failNone();
        g_failAdd = i;
        VERIFY(!start_filters::ensure(engine));
        VERIFY(start_filters::isRemoved(engine) && installed(engine).empty());
    }
    failNone();
    VERIFY(start_filters::ensure(engine));
    VERIFY(g_adds == static_cast<int>(expected) && g_deletes == 0);
    VERIFY(state(engine) == RuleSetCheck::kVerified);
    VERIFY(start_filters::readBlocks(engine).size() == 8);
    VERIFY(!start_filters::isRemoved(engine));
    std::map<UINT64, std::string> whole = installed(engine);
    VERIFY(whole.size() == expected);

    // Whole: not touched again.
    failNone();
    VERIFY(start_filters::ensure(engine) && g_adds == 0 && g_deletes == 0 && installed(engine) == whole);

    // What Windows stored. Only the start of Windows is closed: nothing persistent but the silent drops and
    // what is about ICMP errors.
    size_t bootTimeBlocks = 0;
    size_t silentDrops = 0;
    size_t errorBlocks = 0;
    size_t errorPermits = 0;
    for (const auto &[id, text] : whole) {
        FWPM_FILTER0 *filter = nullptr;
        if (!VERIFY(FwpmFilterGetById0(engine, id, &filter) == ERROR_SUCCESS)) {
            continue;
        }
        const bool isBootTime = (filter->flags & FWPM_FILTER_FLAG_BOOTTIME) != 0;
        const bool isPersistent = (filter->flags & FWPM_FILTER_FLAG_PERSISTENT) != 0;
        const bool isSilentDrop = filter->action.type == FWP_ACTION_CALLOUT_TERMINATING;
        const bool isErrorV4 = filter->layerKey == FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4;
        const bool isError = isErrorV4 || filter->layerKey == FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6;
        VERIFY(isBootTime != isPersistent);
        VERIFY(!isPersistent || isSilentDrop || isError);
        VERIFY((filter->flags & FWPM_FILTER_FLAG_DISABLED) == 0);
        if (isError && filter->action.type == FWP_ACTION_PERMIT) {
            ++errorPermits;
            // One type and one code, never a whole type.
            UINT16 type = 0;
            int code = -1;
            for (UINT32 i = 0; i < filter->numFilterConditions; ++i) {
                const FWPM_FILTER_CONDITION0 &c = filter->filterCondition[i];
                if (c.fieldKey == FWPM_CONDITION_ICMP_TYPE && c.matchType == FWP_MATCH_RANGE &&
                    c.conditionValue.rangeValue->valueLow.uint16 == c.conditionValue.rangeValue->valueHigh.uint16) {
                    type = c.conditionValue.rangeValue->valueLow.uint16;
                } else if (c.fieldKey == FWPM_CONDITION_ICMP_CODE && c.matchType == FWP_MATCH_EQUAL) {
                    code = c.conditionValue.uint16;
                }
            }
            VERIFY(filter->numFilterConditions == 2);
            VERIFY(isErrorV4 ? (type == 3 && code == 4) || (type == 11 && code == 0) : (type == 2 || type == 3) && code == 0);
        }
        if (isSilentDrop || (isError && filter->action.type == FWP_ACTION_BLOCK)) {
            ++(isSilentDrop ? silentDrops : errorBlocks);
            // Never for this computer's own connections.
            VERIFY(filter->numFilterConditions == 1 && filter->filterCondition[0].fieldKey == FWPM_CONDITION_FLAGS &&
                   filter->filterCondition[0].matchType == FWP_MATCH_FLAGS_NONE_SET &&
                   filter->filterCondition[0].conditionValue.uint32 == FWP_CONDITION_FLAG_IS_LOOPBACK);
        }
        if (filter->action.type == FWP_ACTION_BLOCK) {
            VERIFY((filter->flags & FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT) != 0);
            bootTimeBlocks += filter->numFilterConditions == 0;
        }
        // Disabled, it would be taken for another filter.
        const std::string enabled = start_filters::describe(*filter);
        filter->flags |= FWPM_FILTER_FLAG_DISABLED;
        VERIFY(enabled == text && start_filters::describe(*filter) != enabled);
        FwpmFreeMemory0((void **)&filter);
    }
    VERIFY(bootTimeBlocks == 4 && silentDrops == 4 && errorBlocks == 4 && errorPermits == 8);

    // Each filter that goes missing, block or permit, is noticed; the next ensure() puts the whole set in.
    for (size_t i = 0; i < expected; ++i) {
        failNone();
        const auto before = installed(engine);
        if (!VERIFY(before.size() == expected && state(engine) == RuleSetCheck::kVerified)) {
            return;
        }
        const UINT64 id = std::next(before.begin(), i)->first;
        VERIFY(FwpmFilterDeleteById0(engine, id) == ERROR_SUCCESS);
        VERIFY(state(engine) == RuleSetCheck::kMissing);
        VERIFY(scoped_permits::isStartRuleMissing(start_filters::readBlocks(engine)));

        // Until it can be put right, what is left stays as it is: an add that fails...
        const auto damaged = installed(engine);
        g_failAdd = static_cast<int>(i);
        VERIFY(!start_filters::ensure(engine));
        VERIFY(installed(engine) == damaged);
        // ...or an old filter that cannot be deleted: the new set is in all the same, just not alone.
        failNone();
        g_failDelete = static_cast<int>(i % damaged.size());
        VERIFY(!start_filters::ensure(engine));
        VERIFY(installed(engine).size() == expected + 1);
        failNone();
        VERIFY(start_filters::ensure(engine) && state(engine) == RuleSetCheck::kVerified);
    }

    // So is each filter that is there but not as it must be.
    std::vector<FWPM_FILTER_CONDITION0> conditions;
    const std::vector<std::function<void(FWPM_FILTER0 &)>> changes = {
        [](FWPM_FILTER0 &f) { f.weight.uint8 = 3; },
        [](FWPM_FILTER0 &f) {  // the other way round
            f.action.type = f.action.type == FWP_ACTION_PERMIT ? FWP_ACTION_BLOCK : FWP_ACTION_PERMIT;
            f.action.filterType = GUID{};
            f.flags &= ~UINT32(FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT);
        },
        // Its conditions only, everything else as it was: one gone, or one that was not there...
        [&conditions](FWPM_FILTER0 &f) {
            conditions.assign(f.filterCondition, f.filterCondition + f.numFilterConditions);
            if (conditions.empty()) {
                conditions.push_back(start_filters::condition(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8));
                conditions.back().conditionValue.uint8 = 17;
            } else {
                conditions.pop_back();
            }
            f.filterCondition = conditions.data();
            f.numFilterConditions = static_cast<UINT32>(conditions.size());
        },
        // ...or another value in one (another port, protocol, range, address or program).
        [&conditions](FWPM_FILTER0 &f) {
            conditions.assign(f.filterCondition, f.filterCondition + f.numFilterConditions);
            if (conditions.empty()) {
                f.weight.uint8 = 2;  // a default block has none
                return;
            }
            FWP_CONDITION_VALUE0 &value = conditions.back().conditionValue;
            switch (value.type) {
            case FWP_UINT8:
                value.uint8 ^= 1;
                break;
            case FWP_UINT16:
                value.uint16 ^= 1;
                break;
            case FWP_UINT32:
                value.uint32 ^= 0x10;
                break;
            case FWP_RANGE_TYPE:
                --value.rangeValue->valueLow.uint16;
                break;
            case FWP_V4_ADDR_MASK:
                value.v4AddrMask->mask <<= 1;
                break;
            case FWP_V6_ADDR_MASK:
                --value.v6AddrMask->prefixLength;
                break;
            case FWP_BYTE_BLOB_TYPE:
                value.byteBlob->data[0] ^= 1;
                break;
            default:
                VERIFY(!"a condition this test does not know");
            }
            f.filterCondition = conditions.data();
        }};
    for (size_t i = 0; i < expected; ++i) {
        for (const auto &change : changes) {
            failNone();
            const auto before = installed(engine);
            if (!VERIFY(before.size() == expected)) {
                return;
            }
            if (!VERIFY(replaceOne(engine, std::next(before.begin(), i)->first, change))) {
                continue;
            }
            VERIFY(installed(engine).size() == expected && state(engine) == RuleSetCheck::kMissing);
            VERIFY(start_filters::ensure(engine) && state(engine) == RuleSetCheck::kVerified);
        }
    }
    // And one that does not belong there: a permit for everything, above the blocks.
    FWPM_FILTER0 hole = {};
    hole.subLayerKey = start_filters::kSubLayer;
    hole.displayData.name = start_filters::kName;
    hole.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    hole.flags = FWPM_FILTER_FLAG_BOOTTIME;
    hole.action.type = FWP_ACTION_PERMIT;
    hole.weight.type = FWP_UINT8;
    hole.weight.uint8 = 15;
    UINT64 holeId = 0;
    VERIFY(FwpmFilterAdd0(engine, &hole, nullptr, &holeId) == ERROR_SUCCESS);
    VERIFY(state(engine) == RuleSetCheck::kMissing);
    VERIFY(start_filters::ensure(engine) && state(engine) == RuleSetCheck::kVerified && installed(engine).count(holeId) == 0);

    // Only the boot-time filters left, as after a clean-up that did not know them: an ordinary listing shows
    // nothing, but they are found and removed.
    failNone();
    for (const auto &[id, text] : installed(engine)) {
        FWPM_FILTER0 *filter = nullptr;
        if (VERIFY(FwpmFilterGetById0(engine, id, &filter) == ERROR_SUCCESS)) {
            const bool isPersistent = (filter->flags & FWPM_FILTER_FLAG_PERSISTENT) != 0;
            FwpmFreeMemory0((void **)&filter);
            VERIFY(!isPersistent || FwpmFilterDeleteById0(engine, id) == ERROR_SUCCESS);
        }
    }
    VERIFY(ordinarilyListed(engine) == 0);
    whole = installed(engine);
    VERIFY(whole.size() == expected - expectedPersistent && !start_filters::isRemoved(engine));
    // A removal that leaves one is not taken for done (the caller aborts).
    g_failDelete = 0;
    VERIFY(!start_filters::remove(engine) && !start_filters::isRemoved(engine));
    failNone();
    VERIFY(start_filters::remove(engine));
    VERIFY(start_filters::isRemoved(engine) && installed(engine).empty());
    for (const auto &[id, text] : whole) {
        FWPM_FILTER0 *filter = nullptr;
        VERIFY(FwpmFilterGetById0(engine, id, &filter) == FWP_E_FILTER_NOT_FOUND);
    }
}

} // namespace

int main()
{
#ifdef _DEBUG
    // A failed runtime check ends the test instead of waiting in a dialog with the transaction open.
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
#endif
    HANDLE engine = nullptr;
    DWORD ret = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
    if (ret == ERROR_SUCCESS) {
        ret = FwpmTransactionBegin0(engine, 0);
    }
    if (ret == ERROR_ACCESS_DENIED) {
        printf("startfilters: skipped, needs elevation\n");
        return 77;
    }
    if (ret != ERROR_SUCCESS) {
        printf("startfilters: no transaction: %lu\n", ret);
        return 1;
    }
    runTests(engine);
    VERIFY(FwpmTransactionAbort0(engine) == ERROR_SUCCESS);
    FwpmEngineClose0(engine);
    printf("startfilters: %d failure(s)\n", g_failures);
    return g_failures;
}
