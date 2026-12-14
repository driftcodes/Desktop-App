#pragma once

#include <functional>

#include "types/firewallsettings.h"

// Phase 2.1 F5: what the preferences page does when the user picks a firewall mode. Turning an Always On
// mode on asks first (FirewallSettings::needsAlwaysOnConfirmation); nothing is saved until the user
// confirms, and the control shows the saved mode meanwhile.
//
// The requested settings are taken BY VALUE: the control emits its own member by reference, and
// showing the saved mode again (resetControl) overwrites that member. A reference would then hand
// the saved mode, not the requested one, to the confirmation (review of a6ffaec0, finding 3).
namespace always_on_confirmation {

struct Actions
{
    // Shows these settings in the control (the saved ones, while the user is asked).
    std::function<void(const types::FirewallSettings &)> resetControl;
    // Shows the confirmation (isPlus: the Always On+ text). accept runs only on the user's "Turn On";
    // cancelling or dismissing the dialog runs nothing.
    std::function<void(bool isPlus, std::function<void()> accept)> askConfirmation;
    // The existing caution for Always On+ (from the other Always On mode).
    std::function<void()> showPlusCaution;
    // Saves the settings.
    std::function<void(const types::FirewallSettings &)> apply;
};

inline void onUserChange(types::FirewallSettings requested, const types::FirewallSettings &saved, const Actions &actions)
{
    if (types::FirewallSettings::needsAlwaysOnConfirmation(saved, requested)) {
        actions.resetControl(saved);
        const auto apply = actions.apply;
        actions.askConfirmation(requested.mode == FIREWALL_MODE_ALWAYS_ON_PLUS, [apply, requested]() { apply(requested); });
        return;
    }
    if (requested.mode == FIREWALL_MODE_ALWAYS_ON_PLUS) {
        actions.showPlusCaution();
    }
    actions.apply(requested);
}

} // namespace always_on_confirmation
