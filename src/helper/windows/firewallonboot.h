#pragma once

#include "boot_setting_store.h"
#include "service_registry.h"

class FirewallOnBootManager
{
public:
    static FirewallOnBootManager& instance()
    {
        static FirewallOnBootManager fobm;
        return fobm;
    }

    // false if the setting could not be saved so that it survives a restart.
    bool setEnabled(bool enabled);
    // The saved setting; one saved by an earlier version is moved to its place now first.
    scoped_permits::BootSetting setting();
    // Moving an earlier version's setting did not complete: tried again. Called periodically.
    void retryMigration();

private:
    FirewallOnBootManager();
    ~FirewallOnBootManager();

    service_registry::BootSettingRegistry registry_;
    scoped_permits::BootSettingStore<service_registry::BootSettingRegistry> store_;
};
