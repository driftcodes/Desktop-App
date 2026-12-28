// rules_migration.cpp against Windows itself, on rules like those an earlier version leaves behind (build
// #38, a fresh installation with Always On: 1.1.1.1:443 answered every program, over restarts). Everything
// happens in a sublayer of the test's own and in one transaction that is aborted at the end, so nothing is
// ever in force and nothing stays. No external test framework; returns the number of failed checks, 77
// (skipped) without elevation.

#include <Windows.h>
#include <Fwpmu.h>

#include <algorithm>
#include <cstdio>
#include <map>
#include <string>
#include <vector>

// The calls rules_migration.cpp makes to Windows, so that one of them can be made to fail.
namespace {
int g_failDelete = -1;  // the number of the FwpmFilterDeleteById0 call that fails; -1: none
int g_failEnum = -1;    // the same for FwpmFilterEnum0
int g_deletes = 0;
int g_enums = 0;
DWORD testFilterDelete(HANDLE engine, UINT64 id)
{
    return g_deletes++ == g_failDelete ? FWP_E_IN_USE : FwpmFilterDeleteById0(engine, id);
}
DWORD testFilterEnum(HANDLE engine, HANDLE enumHandle, UINT32 requested, FWPM_FILTER0 ***filters, UINT32 *count)
{
    return g_enums++ == g_failEnum ? FWP_E_TIMEOUT : FwpmFilterEnum0(engine, enumHandle, requested, filters, count);
}
void failNone()
{
    g_failDelete = g_failEnum = -1;
    g_deletes = g_enums = 0;
}
} // namespace
#define FwpmFilterDeleteById0 testFilterDelete
#define FwpmFilterEnum0 testFilterEnum
#include "../rules_migration.cpp"
#undef FwpmFilterDeleteById0
#undef FwpmFilterEnum0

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

using rules_migration::RulesOrigin;

// {A6B1E7D0-52C3-4C0E-9F1B-3D0C7A41E2F5}, {A6B1E7D1-...}
const GUID kSubLayer = {0xa6b1e7d0, 0x52c3, 0x4c0e, {0x9f, 0x1b, 0x3d, 0x0c, 0x7a, 0x41, 0xe2, 0xf5}};
const GUID kOtherSubLayer = {0xa6b1e7d1, 0x52c3, 0x4c0e, {0x9f, 0x1b, 0x3d, 0x0c, 0x7a, 0x41, 0xe2, 0xf5}};
wchar_t kName[] = L"WindscribeMigrationTest";

bool addSubLayer(HANDLE engine, const GUID &key, const std::wstring &description)
{
    std::wstring text = description;
    FWPM_SUBLAYER0 subLayer = {};
    subLayer.subLayerKey = key;
    subLayer.displayData.name = kName;
    subLayer.displayData.description = text.data();
    subLayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    subLayer.weight = 1;
    return VERIFY(FwpmSubLayerAdd0(engine, &subLayer, nullptr) == ERROR_SUCCESS);
}

struct Spec
{
    const char *what;
    bool isObsolete;
    bool isPermit = true;
    uint8_t weight = 2;
    bool isPersistent = true;
    std::vector<FWP_V4_ADDR_AND_MASK> addresses = {};
    bool isForProgram = false;
    bool isForInterface = false;
    uint16_t localPort = 0;
    bool isV6 = false;
    GUID subLayer = kSubLayer;
};

UINT64 add(HANDLE engine, const Spec &spec, const GUID &layer)
{
    std::vector<FWP_V4_ADDR_AND_MASK> addresses = spec.addresses;
    std::vector<FWPM_FILTER_CONDITION0> conditions;
    const auto push = [&conditions](const GUID &field, FWP_DATA_TYPE type) -> FWP_CONDITION_VALUE0 & {
        FWPM_FILTER_CONDITION0 c = {};
        c.fieldKey = field;
        c.matchType = FWP_MATCH_EQUAL;
        c.conditionValue.type = type;
        conditions.push_back(c);
        return conditions.back().conditionValue;
    };
    for (auto &address : addresses) {
        push(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V4_ADDR_MASK).v4AddrMask = &address;
    }
    wchar_t program[] = L"\\device\\harddiskvolume1\\windscribe\\windscribe.exe";
    FWP_BYTE_BLOB blob = {sizeof(program), reinterpret_cast<UINT8 *>(program)};
    if (spec.isForProgram) {
        push(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE).byteBlob = &blob;
    }
    UINT64 luid = 0x0035000000000000ull;
    if (spec.isForInterface) {
        push(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64).uint64 = &luid;
    }
    if (spec.localPort != 0) {
        push(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16).uint16 = spec.localPort;
    }
    FWPM_FILTER0 filter = {};
    filter.subLayerKey = spec.subLayer;
    filter.displayData.name = kName;
    filter.layerKey = layer;
    filter.flags = spec.isPersistent ? FWPM_FILTER_FLAG_PERSISTENT : 0;
    filter.action.type = spec.isPermit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
    filter.weight.type = FWP_UINT8;
    filter.weight.uint8 = spec.weight;
    filter.filterCondition = conditions.empty() ? nullptr : conditions.data();
    filter.numFilterConditions = static_cast<UINT32>(conditions.size());
    UINT64 id = 0;
    if (!VERIFY(FwpmFilterAdd0(engine, &filter, nullptr, &id) == ERROR_SUCCESS)) {
        printf("  %s\n", spec.what);
    }
    return id;
}

bool isInstalled(HANDLE engine, UINT64 id)
{
    FWPM_FILTER0 *filter = nullptr;
    const DWORD ret = FwpmFilterGetById0(engine, id, &filter);
    if (ret == ERROR_SUCCESS) {
        FwpmFreeMemory0((void **)&filter);
    }
    return ret == ERROR_SUCCESS;
}

FWP_V4_ADDR_AND_MASK v4(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint32_t mask = 0xFFFFFFFFu)
{
    return {(uint32_t(a) << 24) | (uint32_t(b) << 16) | (uint32_t(c) << 8) | d, mask};
}

std::vector<Spec> earlierRules()
{
    return {
        // What has to go: an address, several of them, or everything, for every program and for good.
        {"DNS server", true, true, 2, true, {v4(1, 1, 1, 1)}},
        {"API host or ping target", true, true, 2, true, {v4(203, 0, 113, 9)}},
        {"advanced remote", true, true, 2, true, {v4(198, 51, 100, 7)}},
        {"a proxy at another computer", true, true, 2, true, {v4(192, 168, 1, 20)}},
        {"several, loopback among them", true, true, 2, true, {v4(127, 0, 0, 1), v4(1, 0, 0, 1)}},
        {"one program's worth of weight, no condition", true, true, 1, true},
        {"every IPv6 address", true, true, 2, true, {}, false, false, 0, true},
        // What has to stay.
        {"default block", false, false, 0, true},
        {"default block, IPv6", false, false, 0, true, {}, false, false, 0, true},
        {"local network closed", false, false, 4, true, {v4(192, 168, 0, 0, 0xFFFF0000u)}},
        {"local network open", false, true, 4, true, {v4(10, 0, 0, 0, 0xFF000000u)}},
        {"DHCP", false, true, 5, true, {}, false, false, 68},
        {"loopback", false, true, 8, true, {v4(127, 0, 0, 0, 0xFF000000u)}},
        {"loopback as one address", false, true, 2, true, {v4(127, 0, 0, 1)}},
        {"DNS server, Windscribe's programs", false, true, 2, true, {v4(1, 1, 1, 1)}, true},
        {"the tunnel's adapter", false, true, 1, true, {}, false, true},
        {"an excluded address (an RDP client's)", false, true, 2, false, {v4(198, 51, 100, 50)}},
        {"another program's firewall", false, true, 2, true, {v4(1, 1, 1, 1)}, false, false, 0, false, kOtherSubLayer}};
}

void runTests(HANDLE engine)
{
    const std::wstring name = kName;
    // Nothing there: nothing to do.
    size_t removed = 0;
    std::vector<UINT64> found;
    VERIFY(rules_migration::origin(engine, kSubLayer, name) == RulesOrigin::kNone);
    VERIFY(rules_migration::findObsoletePermits(engine, kSubLayer, found) && found.empty());

    // The versions before put the bare name into the description.
    if (!addSubLayer(engine, kSubLayer, name) || !addSubLayer(engine, kOtherSubLayer, name)) {
        return;
    }
    VERIFY(rules_migration::origin(engine, kSubLayer, name) == RulesOrigin::kEarlier);

    std::vector<std::pair<Spec, UINT64>> rules;
    size_t obsolete = 0;
    for (const Spec &spec : earlierRules()) {
        const GUID layers[2][2] = {{FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4},
                                   {FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6}};
        for (const GUID &layer : layers[spec.isV6 ? 1 : 0]) {
            rules.push_back({spec, add(engine, spec, layer)});
            obsolete += spec.isObsolete ? 1 : 0;
        }
    }
    const auto installedCount = [&]() {
        return std::count_if(rules.begin(), rules.end(), [&](const auto &rule) { return isInstalled(engine, rule.second); });
    };

    // A listing that fails in any layer: not done, and nothing was deleted on the strength of half a list.
    failNone();
    VERIFY(rules_migration::findObsoletePermits(engine, kSubLayer, found) && found.size() == obsolete);
    const int listings = g_enums;
    VERIFY(listings >= 4);
    for (int i = 0; i < listings; ++i) {
        failNone();
        g_failEnum = i;
        VERIFY(!rules_migration::removeObsoletePermits(engine, kSubLayer, removed));
        VERIFY(g_deletes == 0 && installedCount() == static_cast<ptrdiff_t>(rules.size()));
    }
    // A deletion that fails: not done (the caller aborts, so what went before it comes back).
    failNone();
    g_failDelete = 0;
    VERIFY(!rules_migration::removeObsoletePermits(engine, kSubLayer, removed));
    VERIFY(installedCount() == static_cast<ptrdiff_t>(rules.size()));

    failNone();
    VERIFY(rules_migration::removeObsoletePermits(engine, kSubLayer, removed) && removed == obsolete);
    for (const auto &[spec, id] : rules) {
        if (!VERIFY(isInstalled(engine, id) != spec.isObsolete)) {
            printf("  %s\n", spec.what);
        }
    }
    // Again (every start of the service until the app has sent its own rules): nothing more goes.
    VERIFY(rules_migration::removeObsoletePermits(engine, kSubLayer, removed) && removed == 0);
    VERIFY(installedCount() == static_cast<ptrdiff_t>(rules.size() - obsolete));

    // The check after the deletion fails, in any layer: not known to be done, so the caller aborts.
    for (int i = listings; i < 2 * listings; ++i) {
        add(engine, earlierRules().front(), FWPM_LAYER_ALE_AUTH_CONNECT_V4);
        failNone();
        g_failEnum = i;
        VERIFY(!rules_migration::removeObsoletePermits(engine, kSubLayer, removed));
        VERIFY(g_deletes == 1);
    }
    failNone();

    // This version's rules are recognized, also read back from Windows.
    for (const auto &[spec, id] : rules) {
        if (isInstalled(engine, id)) {
            VERIFY(FwpmFilterDeleteById0(engine, id) == ERROR_SUCCESS);
        }
    }
    VERIFY(FwpmSubLayerDeleteByKey0(engine, &kSubLayer) == ERROR_SUCCESS);
    if (addSubLayer(engine, kSubLayer, rules_migration::subLayerDescription(name))) {
        VERIFY(rules_migration::origin(engine, kSubLayer, name) == RulesOrigin::kCurrent);
        VERIFY(rules_migration::origin(engine, kSubLayer, L"Another name") == RulesOrigin::kEarlier);
    }
}

} // namespace

int main()
{
    HANDLE engine = nullptr;
    DWORD ret = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
    if (ret == ERROR_SUCCESS) {
        ret = FwpmTransactionBegin0(engine, 0);
    }
    if (ret == ERROR_ACCESS_DENIED) {
        printf("rulesmigration: skipped, needs elevation\n");
        return 77;
    }
    if (ret != ERROR_SUCCESS) {
        printf("rulesmigration: no transaction: %lu\n", ret);
        return 1;
    }
    runTests(engine);
    VERIFY(FwpmTransactionAbort0(engine) == ERROR_SUCCESS);
    FwpmEngineClose0(engine);
    printf("rulesmigration: %d failure(s)\n", g_failures);
    return g_failures;
}
