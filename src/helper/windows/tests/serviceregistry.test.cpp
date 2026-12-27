// Tests for the helper's registry keys (service_registry.h) with the real registry, under a private key
// of the current user: which keys survive a restart is a property of the registry itself. No external
// test framework; returns the number of failed checks.

#include <cstdio>
#include <string>

#include "service_registry.h"

namespace {

int g_failures = 0;
#define VERIFY(expr) ((expr) ? true : (++g_failures, printf("FAIL (line %d): %s\n", __LINE__, #expr), false))

using scoped_permits::BootSetting;
using scoped_permits::StoredBootValue;
using service_registry::BootSettingRegistry;

const std::wstring kRoot = L"Software\\WsServiceRegistryTest";
const std::wstring kOwn = kRoot + L"\\Service";
const std::wstring kLegacyParent = kRoot + L"\\Org\\App";

void removeTree()
{
    ::RegDeleteTreeW(HKEY_CURRENT_USER, kRoot.c_str());
}

BootSettingRegistry makeRegistry()
{
    return BootSettingRegistry(HKEY_CURRENT_USER, kOwn, L"FirewallOnBoot", kLegacyParent, L"FirewallOnBoot");
}

// 1 volatile, 0 permanent, -1 not there (or not known).
int volatility(const std::wstring &name)
{
    HKEY key = nullptr;
    if (::RegOpenKeyExW(HKEY_CURRENT_USER, name.c_str(), 0, KEY_READ, &key) != ERROR_SUCCESS) {
        return -1;
    }
    bool isVolatile = false;
    const bool isKnown = service_registry::isVolatileKey(key, isVolatile);
    ::RegCloseKey(key);
    return isKnown ? isVolatile : -1;
}

void create(const std::wstring &name, DWORD options)
{
    HKEY key = nullptr;
    VERIFY(::RegCreateKeyExW(HKEY_CURRENT_USER, name.c_str(), 0, nullptr, options, KEY_ALL_ACCESS, nullptr, &key, nullptr) == ERROR_SUCCESS);
    ::RegCloseKey(key);
}

void setValue(const std::wstring &name, const wchar_t *value, DWORD type, const void *data, DWORD size)
{
    VERIFY(::RegSetKeyValueW(HKEY_CURRENT_USER, name.c_str(), value, type, data, size) == ERROR_SUCCESS);
}

bool hasValue(const std::wstring &name, const wchar_t *value)
{
    return ::RegGetValueW(HKEY_CURRENT_USER, name.c_str(), value, RRF_RT_ANY, nullptr, nullptr, nullptr) == ERROR_SUCCESS;
}

void recordOwner()
{
    HKEY key = nullptr;
    VERIFY(service_registry::createVolatileRecordKey(HKEY_CURRENT_USER, kLegacyParent, L"Record", KEY_READ | KEY_WRITE, &key) == ERROR_SUCCESS);
    if (key) {
        ::RegCloseKey(key);
    }
}

// How the earlier versions lost the setting: the record's key made its missing parents volatile.
void testTheEarlierDefect()
{
    removeTree();
    create(kRoot, REG_OPTION_NON_VOLATILE);
    create(kLegacyParent + L"\\Record", REG_OPTION_VOLATILE);
    VERIFY(volatility(kLegacyParent) == 1);
    VERIFY(volatility(kRoot + L"\\Org") == 1);
    VERIFY(volatility(kRoot) == 0);
}

void testRecordKeyLeavesPermanentParents()
{
    removeTree();
    recordOwner();
    VERIFY(volatility(kRoot + L"\\Org") == 0);
    VERIFY(volatility(kLegacyParent) == 0);
    VERIFY(volatility(kLegacyParent + L"\\Record") == 1);
    recordOwner();  // again, with everything there
    VERIFY(volatility(kLegacyParent + L"\\Record") == 1);
}

void testSettingSurvivesInBothOrders()
{
    // The record first, then the setting; and the other way round.
    for (const bool isRecordFirst : {true, false}) {
        removeTree();
        create(kRoot, REG_OPTION_NON_VOLATILE);
        auto registry = makeRegistry();
        scoped_permits::BootSettingStore store(registry);
        VERIFY(store.read() == BootSetting::kNotRecorded);
        if (isRecordFirst) {
            recordOwner();
        }
        VERIFY(store.write(true));
        if (!isRecordFirst) {
            recordOwner();
        }
        VERIFY(volatility(kOwn) == 0);
        VERIFY(store.read() == BootSetting::kEnabled);
        VERIFY(store.write(false));
        VERIFY(hasValue(kOwn, L"FirewallOnBoot"));  // "off" is a value, not its absence
        VERIFY(store.read() == BootSetting::kDisabled);
    }
}

void testMigrationFromAVolatileParent()
{
    // An affected machine before its next restart.
    removeTree();
    create(kRoot, REG_OPTION_NON_VOLATILE);
    create(kLegacyParent + L"\\Record", REG_OPTION_VOLATILE);
    const DWORD on = 1;
    setValue(kLegacyParent, L"FirewallOnBoot", REG_DWORD, &on, sizeof(on));
    setValue(kLegacyParent, L"Other", REG_DWORD, &on, sizeof(on));
    setValue(kLegacyParent + L"\\Record", L"Owner", REG_DWORD, &on, sizeof(on));
    auto registry = makeRegistry();
    scoped_permits::BootSettingStore store(registry);
    VERIFY(store.capture());  // the installer
    VERIFY(hasValue(kLegacyParent, L"FirewallOnBoot") && registry.readOwn() == StoredBootValue::kEnabled);
    VERIFY(store.read() == BootSetting::kEnabled);  // the service
    VERIFY(volatility(kOwn) == 0);
    VERIFY(!hasValue(kLegacyParent, L"FirewallOnBoot"));
    // Nothing else there was touched.
    VERIFY(hasValue(kLegacyParent, L"Other") && hasValue(kLegacyParent + L"\\Record", L"Owner"));
    // After the restart the volatile keys are gone; the setting is not.
    ::RegDeleteTreeW(HKEY_CURRENT_USER, (kRoot + L"\\Org").c_str());
    VERIFY(store.read() == BootSetting::kEnabled);
}

void testVolatileOwnKeyIsMadeAnew()
{
    removeTree();
    create(kRoot, REG_OPTION_NON_VOLATILE);
    create(kOwn, REG_OPTION_VOLATILE);
    auto registry = makeRegistry();
    VERIFY(registry.writeOwn(true));
    VERIFY(volatility(kOwn) == 0 && registry.readOwn() == StoredBootValue::kEnabled);
    // A volatile parent cannot hold a permanent key: reported as not saved.
    removeTree();
    create(kRoot, REG_OPTION_VOLATILE);
    VERIFY(!registry.writeOwn(true));
}

void testDamagedValues()
{
    removeTree();
    auto registry = makeRegistry();
    scoped_permits::BootSettingStore store(registry);
    VERIFY(registry.writeOwn(false));
    setValue(kOwn, L"FirewallOnBoot", REG_SZ, L"1", 4);
    VERIFY(registry.readOwn() == StoredBootValue::kDamaged);
    setValue(kOwn, L"FirewallOnBoot", REG_BINARY, L"longer than a number", 20);
    VERIFY(registry.readOwn() == StoredBootValue::kDamaged);
    const DWORD other = 7;
    setValue(kOwn, L"FirewallOnBoot", REG_DWORD, &other, sizeof(other));
    VERIFY(store.read() == BootSetting::kUnreadable);
    VERIFY(store.write(true) && store.read() == BootSetting::kEnabled);
}

void testUninstallRemovesOnlyTheSetting()
{
    removeTree();
    const DWORD on = 1;
    create(kLegacyParent, REG_OPTION_NON_VOLATILE);
    setValue(kLegacyParent, L"FirewallOnBoot", REG_DWORD, &on, sizeof(on));
    setValue(kLegacyParent, L"Other", REG_DWORD, &on, sizeof(on));
    auto registry = makeRegistry();
    VERIFY(registry.writeOwn(true));
    registry.removeAll();
    VERIFY(registry.readOwn() == StoredBootValue::kMissing && registry.readLegacy() == StoredBootValue::kMissing);
    VERIFY(volatility(kOwn) == -1 && hasValue(kLegacyParent, L"Other"));
}

} // namespace

int main()
{
    testTheEarlierDefect();
    testRecordKeyLeavesPermanentParents();
    testSettingSurvivesInBothOrders();
    testMigrationFromAVolatileParent();
    testVolatileOwnKeyIsMadeAnew();
    testDamagedValues();
    testUninstallRemovesOnlyTheSetting();
    removeTree();
    if (g_failures == 0) {
        printf("All service registry tests passed.\n");
    }
    return g_failures;
}
