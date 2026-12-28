#pragma once

#include <cstdint>
#include <optional>

#include "scoped_permit_plan.h"

// Where the Always On ("firewall on boot") setting is kept, and how it moves there from the place
// earlier versions used. Portable: the registry itself is behind the Backend (boot_setting_registry.h).
//
// Earlier versions kept a value 1 (or nothing) under HKLM\SOFTWARE\<org>\<app>. The helper's own
// temporary records live below that key too, and RegCreateKeyEx makes every missing key of the path
// volatile with them: on a machine where the key did not exist yet, the setting was lost at every
// restart and the service opened the firewall. The setting now has a key of its own, with an explicit
// value for "on" and for "off", so a value that is missing is no longer the same as "off".
namespace scoped_permits {

// One stored copy of the setting.
enum class StoredBootValue {
    kMissing,     // no key or no value
    kEnabled,
    kDisabled,
    kDamaged,     // a value of another type or with another content
    kUnreadable   // the key or value could not be read
};

inline StoredBootValue storedBootValue(RegistryRead key, RegistryRead value, bool isDword, uint32_t data)
{
    if (key == RegistryRead::kFailed || (key == RegistryRead::kOk && value == RegistryRead::kFailed)) {
        return StoredBootValue::kUnreadable;
    }
    if (key == RegistryRead::kNotFound || value == RegistryRead::kNotFound) {
        return StoredBootValue::kMissing;
    }
    if (!isDword || data > 1) {
        return StoredBootValue::kDamaged;
    }
    return data == 1 ? StoredBootValue::kEnabled : StoredBootValue::kDisabled;
}

struct BootSettingPlan {
    BootSetting setting;
    std::optional<bool> write;     // to be written to the setting's own key first (and verified there)
    bool isLegacyToClear = false;  // then the old value goes, so it can never be read as newer
};

// Both copies read, before anything is decided about the firewall. In doubt the protection wins: an old
// value "on" beside a new "off" can only have been written by an earlier version run since. For the same
// reason "off" is an answer only with the old place known not to say otherwise: while that cannot be read
// or trusted the setting is unresolved (unreadable: the rules in place stay and it is read again), until
// the client saves its choice.
inline BootSettingPlan planBootSetting(StoredBootValue own, StoredBootValue legacy)
{
    if (own == StoredBootValue::kEnabled) {
        return {BootSetting::kEnabled, std::nullopt, legacy == StoredBootValue::kEnabled || legacy == StoredBootValue::kDisabled};
    }
    if (legacy == StoredBootValue::kEnabled) {
        return {BootSetting::kEnabled, true, true};  // known, whatever the other copy is
    }
    if (own == StoredBootValue::kUnreadable) {
        return {BootSetting::kUnreadable, std::nullopt, false};
    }
    if (own == StoredBootValue::kDisabled && (legacy == StoredBootValue::kDisabled || legacy == StoredBootValue::kMissing)) {
        return {BootSetting::kDisabled, std::nullopt, legacy == StoredBootValue::kDisabled};
    }
    if (own == StoredBootValue::kDamaged || legacy == StoredBootValue::kDamaged || legacy == StoredBootValue::kUnreadable) {
        return {BootSetting::kUnreadable, std::nullopt, false};
    }
    if (legacy == StoredBootValue::kDisabled) {
        return {BootSetting::kDisabled, false, true};
    }
    return {BootSetting::kNotRecorded, std::nullopt, false};
}

// What the installer's copy of the setting came to, before it replaces the version in place.
enum class BootCapture {
    kNoneOn,           // nothing saved, or "off": nothing that must not be lost
    kOnSaved,          // "on", and its copy was read back from a key that survives a restart
    kOnNotSaved,       // "on", and that copy could not be made
    kOldUnreadable,    // the earlier version's value could not be read: it may be "on", in a key that does not survive a restart
    kOwnUntrusted      // the setting's own value (or a damaged old one) could not be read or trusted; it stays where it is
};

// Whether the version in place may be stopped and removed after this. The service takes a value it cannot
// trust for unresolved and keeps the rules, so that is no obstacle; a known "on" without a durable copy, or
// an old value nobody has read, could be lost with the next restart.
inline bool mayReplaceAfter(BootCapture capture)
{
    return capture != BootCapture::kOnNotSaved && capture != BootCapture::kOldUnreadable;
}

// Backend:
//   StoredBootValue readOwn();
//   StoredBootValue readLegacy();
//   bool writeOwn(bool isEnabled);  // true only if it was read back from a key that survives a restart
//   bool clearLegacy();             // removes the old value only (true also if it was not there)
template <class Backend>
class BootSettingStore
{
public:
    explicit BootSettingStore(Backend &backend) : backend_(backend) {}

    // Reads the setting, moving an old value to its own key first. Can be repeated at any point: until
    // the new value is verified the old one stays, and it is what counts.
    BootSetting read()
    {
        const BootSettingPlan plan = planBootSetting(backend_.readOwn(), backend_.readLegacy());
        isMigrationPending_ = false;
        if (plan.write && !backend_.writeOwn(*plan.write)) {
            isMigrationPending_ = true;
            return plan.setting;
        }
        if (plan.isLegacyToClear && !backend_.clearLegacy()) {
            isMigrationPending_ = true;
        }
        return plan.setting;
    }

    // The installer, before anything of the earlier version is stopped or removed: the setting is
    // copied to its own key, and the old value stays for that version (an installation can still fail).
    // An "on" is written again even if its own key has it: only a write proves that the key survives a
    // restart. Can be repeated.
    BootCapture capture()
    {
        const StoredBootValue own = backend_.readOwn();
        const StoredBootValue legacy = backend_.readLegacy();
        const BootSettingPlan plan = planBootSetting(own, legacy);
        if (plan.setting == BootSetting::kEnabled) {
            return backend_.writeOwn(true) ? BootCapture::kOnSaved : BootCapture::kOnNotSaved;
        }
        if (legacy == StoredBootValue::kUnreadable) {
            return BootCapture::kOldUnreadable;
        }
        if (plan.setting == BootSetting::kUnreadable) {
            return BootCapture::kOwnUntrusted;
        }
        if (plan.write) {
            backend_.writeOwn(*plan.write);  // an "off": without its copy the service reads the old value
        }
        return BootCapture::kNoneOn;
    }

    // false: not saved, a restart could still follow the old setting (asked for again by the caller).
    bool write(bool isEnabled)
    {
        if (isEnabled) {
            if (!backend_.writeOwn(true)) {
                return false;
            }
            // Beside an own "on" an old value changes nothing: removed now or at the next read.
            isMigrationPending_ = !backend_.clearLegacy();
            return true;
        }
        // The old value first: left behind, it would turn the setting on again.
        if (!backend_.clearLegacy()) {
            return false;
        }
        isMigrationPending_ = false;
        return backend_.writeOwn(false);
    }

    // The old value could not be moved or removed yet: read() again tries it again.
    bool isMigrationPending() const { return isMigrationPending_; }

private:
    Backend &backend_;
    bool isMigrationPending_ = false;
};

} // namespace scoped_permits
