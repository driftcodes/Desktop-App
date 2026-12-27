#pragma once

#include <Windows.h>

#include <string>

#include "boot_setting_store.h"

// The helper's registry keys. Volatile keys (gone at a restart) and keys that must survive one are
// created only through here.
namespace service_registry {

// Whether a key is volatile. false if that could not be determined.
bool isVolatileKey(HKEY key, bool &isVolatile);

// Creates or opens parent\name as a volatile key, for a record that must not survive a restart. The
// parent is created first, on its own, as a permanent key: RegCreateKeyEx would make every missing key
// of the path volatile, and with it whatever is stored there later. (A parent that is volatile
// already stays so until the next restart.)
LONG createVolatileRecordKey(HKEY root, const std::wstring &parent, const std::wstring &name, REGSAM access, HKEY *key);

// The Always On setting's two places, for scoped_permits::BootSettingStore.
class BootSettingRegistry
{
public:
    // The own key must be directly below a key of Windows (no parent of ours that could be volatile).
    BootSettingRegistry(HKEY root, std::wstring ownKey, std::wstring ownValue, std::wstring legacyKey, std::wstring legacyValue);

    // The helper's own places in HKEY_LOCAL_MACHINE.
    static BootSettingRegistry service();

    scoped_permits::StoredBootValue readOwn();
    scoped_permits::StoredBootValue readLegacy();
    bool writeOwn(bool isEnabled);
    bool clearLegacy();
    // An uninstall: both places (only what belongs to the setting; other data stays).
    void removeAll();

private:
    scoped_permits::StoredBootValue read(const std::wstring &key, const std::wstring &value);
    // Opens or creates the own key; one found volatile is made anew.
    LONG openOwnForWriting(HKEY *key);

    const HKEY root_;
    const std::wstring ownKey_;
    const std::wstring ownValue_;
    const std::wstring legacyKey_;
    const std::wstring legacyValue_;
};

} // namespace service_registry
