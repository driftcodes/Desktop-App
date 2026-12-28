// start_filters.cpp against Windows itself. Everything happens in one transaction that is aborted at the
// end, so nothing is ever in force and nothing stays. No external test framework; returns the number of
// failed checks, 77 (skipped) without elevation.

#include "start_filters.h"

#include <Fwpmu.h>

#include <crtdbg.h>

#include <algorithm>
#include <cstdio>
#include <vector>

#include "start_rules.h"
#include "utils.h"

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

void runTests(HANDLE engine)
{
    using scoped_permits::RuleSetCheck;
    // Left by an installed Windscribe, for example: gone inside this transaction only.
    VERIFY(start_filters::remove(engine));
    VERIFY(start_filters::isRemoved(engine));
    VERIFY(state(engine) == RuleSetCheck::kMissing);
    VERIFY(start_filters::remove(engine));  // nothing there: still a success

    std::vector<UINT64> ids;
    VERIFY(start_filters::add(engine, &ids));
    VERIFY(state(engine) == RuleSetCheck::kVerified);
    VERIFY(start_filters::readBlocks(engine).size() == 6);
    VERIFY(!start_filters::isRemoved(engine));

    // Two layers for each rule about programs (connecting and accepting), one for an unanswered packet, in
    // force at the start and later.
    size_t expected = 0;
    for (const auto &rule : start_rules::rules()) {
        expected += (rule.layer == start_rules::Layer::kPrograms ? 2 : 1) * (rule.isPersistentToo ? 2 : 1);
    }
    VERIFY(ids.size() == expected);

    // What Windows stored. Only the start of Windows is closed: nothing persistent but the silent drops.
    std::vector<UINT64> bootTimeBlocks;
    std::vector<UINT64> silentDrops;
    for (const UINT64 id : ids) {
        FWPM_FILTER0 *filter = nullptr;
        if (!VERIFY(FwpmFilterGetById0(engine, id, &filter) == ERROR_SUCCESS)) {
            continue;
        }
        const bool isBootTime = (filter->flags & FWPM_FILTER_FLAG_BOOTTIME) != 0;
        const bool isPersistent = (filter->flags & FWPM_FILTER_FLAG_PERSISTENT) != 0;
        const bool isSilentDrop = filter->action.type == FWP_ACTION_CALLOUT_TERMINATING;
        VERIFY(isBootTime != isPersistent);
        VERIFY(!isPersistent || isSilentDrop);
        if (isSilentDrop) {
            silentDrops.push_back(id);
            // Never for this computer's own connections.
            VERIFY(filter->numFilterConditions == 1 && filter->filterCondition[0].fieldKey == FWPM_CONDITION_FLAGS &&
                   filter->filterCondition[0].matchType == FWP_MATCH_FLAGS_NONE_SET &&
                   filter->filterCondition[0].conditionValue.uint32 == FWP_CONDITION_FLAG_IS_LOOPBACK);
        }
        if (filter->action.type == FWP_ACTION_BLOCK) {
            VERIFY((filter->flags & FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT) != 0);
            if (filter->numFilterConditions == 0) {
                bootTimeBlocks.push_back(id);
            }
        }
        FwpmFreeMemory0((void **)&filter);
    }
    VERIFY(bootTimeBlocks.size() == 4 && silentDrops.size() == 4);

    // Each block that goes missing is noticed, and add() replaces the whole set.
    for (size_t i = 0; i < bootTimeBlocks.size() + silentDrops.size(); ++i) {
        std::vector<UINT64> now;
        if (!VERIFY(start_filters::add(engine, &now) && now.size() == expected && ids.size() == expected)) {
            break;  // the ids below would not match
        }
        // The same order as above: the ids of one build map to those of the next.
        const UINT64 old = i < bootTimeBlocks.size() ? bootTimeBlocks[i] : silentDrops[i - bootTimeBlocks.size()];
        const size_t position = std::find(ids.begin(), ids.end(), old) - ids.begin();
        VERIFY(state(engine) == RuleSetCheck::kVerified);
        VERIFY(FwpmFilterDeleteById0(engine, now[position]) == ERROR_SUCCESS);
        VERIFY(state(engine) == RuleSetCheck::kMissing);
        VERIFY(scoped_permits::isStartRuleMissing(start_filters::readBlocks(engine)));
    }

    // Removal takes everything, the boot-time filters an ordinary listing leaves out included.
    VERIFY(start_filters::remove(engine));
    VERIFY(start_filters::isRemoved(engine));
    for (const UINT64 id : ids) {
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
