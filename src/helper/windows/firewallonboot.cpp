#include "firewallonboot.h"

#include <spdlog/spdlog.h>

FirewallOnBootManager::FirewallOnBootManager()
    : registry_(service_registry::BootSettingRegistry::service()), store_(registry_)
{
}

FirewallOnBootManager::~FirewallOnBootManager()
{
}

bool FirewallOnBootManager::setEnabled(bool enabled)
{
    if (!store_.write(enabled)) {
        spdlog::error("Firewall on boot could not be saved ({})", enabled ? "enabled" : "disabled");
        return false;
    }
    spdlog::info("Firewall on boot {}", enabled ? "enabled" : "disabled");
    return true;
}

scoped_permits::BootSetting FirewallOnBootManager::setting()
{
    const bool wasMigrationPending = store_.isMigrationPending();
    const scoped_permits::BootSetting setting = store_.read();
    if (store_.isMigrationPending() && !wasMigrationPending) {
        spdlog::error("Firewall on boot: an earlier version's setting could not be moved completely; retrying");
    }
    return setting;
}

void FirewallOnBootManager::retryMigration()
{
    if (store_.isMigrationPending()) {
        setting();
    }
}
