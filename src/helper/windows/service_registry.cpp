#include "service_registry.h"

#include <sddl.h>
#include <winternl.h>

#include <spdlog/spdlog.h>

#include "ws_branding.h"

namespace service_registry {

namespace {
// KEY_INFORMATION_CLASS::KeyFlagsInformation (wdm.h); the headers for programs do not have it.
struct KeyFlagsInformation {
    ULONG userFlags;
    ULONG keyFlags;
    ULONG controlFlags;
};
constexpr int kKeyFlagsInformation = 5;
constexpr ULONG kRegFlagVolatile = 1;

// Full access for SYSTEM and administrators, read access for everyone else, nothing inherited.
constexpr const wchar_t *kSettingsKeySddl = L"D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)";

scoped_permits::RegistryRead toRead(LONG error)
{
    if (error == ERROR_SUCCESS) {
        return scoped_permits::RegistryRead::kOk;
    }
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND ? scoped_permits::RegistryRead::kNotFound
                                                                         : scoped_permits::RegistryRead::kFailed;
}
} // namespace

bool isVolatileKey(HKEY key, bool &isVolatile)
{
    using NtQueryKeyFunction = NTSTATUS(NTAPI *)(HANDLE, int, PVOID, ULONG, PULONG);
    const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
    const auto query = ntdll ? reinterpret_cast<NtQueryKeyFunction>(::GetProcAddress(ntdll, "NtQueryKey")) : nullptr;
    if (!query) {
        return false;
    }
    KeyFlagsInformation info = {};
    ULONG size = 0;
    if (query(key, kKeyFlagsInformation, &info, sizeof(info), &size) != 0 || size < sizeof(info)) {
        return false;
    }
    isVolatile = (info.keyFlags & kRegFlagVolatile) != 0;
    return true;
}

LONG createVolatileRecordKey(HKEY root, const std::wstring &parent, const std::wstring &name, REGSAM access, HKEY *key)
{
    HKEY parentKey = nullptr;
    LONG ret = ::RegCreateKeyExW(root, parent.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_CREATE_SUB_KEY, nullptr, &parentKey,
                                 nullptr);
    if (ret != ERROR_SUCCESS) {
        return ret;
    }
    ret = ::RegCreateKeyExW(parentKey, name.c_str(), 0, nullptr, REG_OPTION_VOLATILE, access, nullptr, key, nullptr);
    ::RegCloseKey(parentKey);
    return ret;
}

BootSettingRegistry::BootSettingRegistry(HKEY root, std::wstring ownKey, std::wstring ownValue, std::wstring legacyKey,
                                         std::wstring legacyValue)
    : root_(root), ownKey_(std::move(ownKey)), ownValue_(std::move(ownValue)), legacyKey_(std::move(legacyKey)),
      legacyValue_(std::move(legacyValue))
{
}

BootSettingRegistry BootSettingRegistry::service()
{
    return BootSettingRegistry(HKEY_LOCAL_MACHINE, L"SOFTWARE\\" WS_APP_IDENTIFIER_W L"Service", L"FirewallOnBoot",
                               L"SOFTWARE\\" WS_SETTINGS_ORG_W L"\\" WS_SETTINGS_APP_W, L"FirewallOnBoot");
}

scoped_permits::StoredBootValue BootSettingRegistry::read(const std::wstring &keyName, const std::wstring &valueName)
{
    using scoped_permits::RegistryRead;
    HKEY key = nullptr;
    LONG ret = ::RegOpenKeyExW(root_, keyName.c_str(), 0, KEY_QUERY_VALUE, &key);
    if (ret != ERROR_SUCCESS) {
        if (toRead(ret) == RegistryRead::kFailed) {
            spdlog::error(L"Always On setting: opening {} failed: {}", keyName, ret);
        }
        return scoped_permits::storedBootValue(toRead(ret), RegistryRead::kNotFound, false, 0);
    }
    DWORD type = 0;
    DWORD data = 0;
    DWORD size = sizeof(data);
    ret = ::RegQueryValueExW(key, valueName.c_str(), nullptr, &type, reinterpret_cast<BYTE *>(&data), &size);
    ::RegCloseKey(key);
    if (ret == ERROR_MORE_DATA) {
        return scoped_permits::storedBootValue(RegistryRead::kOk, RegistryRead::kOk, false, 0);  // no DWORD
    }
    if (toRead(ret) == RegistryRead::kFailed) {
        spdlog::error(L"Always On setting: reading {} in {} failed: {}", valueName, keyName, ret);
    }
    return scoped_permits::storedBootValue(RegistryRead::kOk, toRead(ret), type == REG_DWORD && size == sizeof(data), data);
}

scoped_permits::StoredBootValue BootSettingRegistry::readOwn()
{
    return read(ownKey_, ownValue_);
}

scoped_permits::StoredBootValue BootSettingRegistry::readLegacy()
{
    return read(legacyKey_, legacyValue_);
}

LONG BootSettingRegistry::openOwnForWriting(HKEY *key)
{
    SECURITY_ATTRIBUTES attributes = {sizeof(attributes), nullptr, FALSE};
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(kSettingsKeySddl, SDDL_REVISION_1, &attributes.lpSecurityDescriptor,
                                                                nullptr)) {
        return static_cast<LONG>(::GetLastError());
    }
    const auto create = [&]() {
        return ::RegCreateKeyExW(root_, ownKey_.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_QUERY_VALUE | KEY_SET_VALUE,
                                 &attributes, key, nullptr);
    };
    LONG ret = create();
    bool isVolatile = false;
    if (ret == ERROR_SUCCESS && isVolatileKey(*key, isVolatile) && isVolatile) {
        // Not made by this version. Nothing in it would survive a restart; it holds the setting only
        // (a key with keys below it is not deleted by this call).
        spdlog::warn(L"Always On setting: {} is volatile; creating it anew", ownKey_);
        DWORD type = 0;
        DWORD data = 0;
        DWORD size = sizeof(data);
        const bool hasValue = ::RegQueryValueExW(*key, ownValue_.c_str(), nullptr, &type, reinterpret_cast<BYTE *>(&data), &size) ==
                                  ERROR_SUCCESS && type == REG_DWORD;
        ::RegCloseKey(*key);
        *key = nullptr;
        ret = ::RegDeleteKeyExW(root_, ownKey_.c_str(), 0, 0);
        if (ret == ERROR_SUCCESS) {
            ret = create();
            if (ret != ERROR_SUCCESS && hasValue) {
                // Put back as it was: until the next restart it is still what the user chose.
                HKEY old = nullptr;
                if (::RegCreateKeyExW(root_, ownKey_.c_str(), 0, nullptr, REG_OPTION_VOLATILE, KEY_SET_VALUE, &attributes, &old,
                                      nullptr) == ERROR_SUCCESS) {
                    ::RegSetValueExW(old, ownValue_.c_str(), 0, REG_DWORD, reinterpret_cast<const BYTE *>(&data), sizeof(data));
                    ::RegCloseKey(old);
                }
            }
        }
    }
    ::LocalFree(attributes.lpSecurityDescriptor);
    return ret;
}

bool BootSettingRegistry::writeOwn(bool isEnabled)
{
    HKEY key = nullptr;
    LONG ret = openOwnForWriting(&key);
    if (ret != ERROR_SUCCESS) {
        spdlog::error(L"Always On setting: creating {} failed: {}", ownKey_, ret);
        return false;
    }
    const DWORD data = isEnabled ? 1 : 0;
    ret = ::RegSetValueExW(key, ownValue_.c_str(), 0, REG_DWORD, reinterpret_cast<const BYTE *>(&data), sizeof(data));
    if (ret == ERROR_SUCCESS) {
        ret = ::RegFlushKey(key);  // on disk now: a power cut must not bring the old setting back
    }
    bool isVolatile = true;
    const bool isDurable = isVolatileKey(key, isVolatile) && !isVolatile;
    ::RegCloseKey(key);
    if (ret != ERROR_SUCCESS) {
        spdlog::error(L"Always On setting: writing {} failed: {}", ownKey_, ret);
        return false;
    }
    if (!isDurable) {
        spdlog::error(L"Always On setting: {} would not survive a restart", ownKey_);
        return false;
    }
    const auto expected = isEnabled ? scoped_permits::StoredBootValue::kEnabled : scoped_permits::StoredBootValue::kDisabled;
    if (readOwn() != expected) {
        spdlog::error("Always On setting: it did not read back as written");
        return false;
    }
    return true;
}

bool BootSettingRegistry::clearLegacy()
{
    HKEY key = nullptr;
    LONG ret = ::RegOpenKeyExW(root_, legacyKey_.c_str(), 0, KEY_SET_VALUE, &key);
    if (ret == ERROR_SUCCESS) {
        ret = ::RegDeleteValueW(key, legacyValue_.c_str());
        if (ret == ERROR_SUCCESS) {
            // Before the setting's own "off" is written: the old "on" must not come back after a power cut.
            ret = ::RegFlushKey(key);
        }
        ::RegCloseKey(key);
    }
    if (toRead(ret) == scoped_permits::RegistryRead::kFailed) {
        spdlog::error(L"Always On setting: removing the old value in {} failed: {}", legacyKey_, ret);
        return false;
    }
    return true;
}

void BootSettingRegistry::removeAll()
{
    clearLegacy();
    const LONG ret = ::RegDeleteKeyExW(root_, ownKey_.c_str(), 0, 0);
    if (toRead(ret) == scoped_permits::RegistryRead::kFailed) {
        spdlog::error(L"Always On setting: removing {} failed: {}", ownKey_, ret);
    }
}

} // namespace service_registry
