#pragma once

#include <optional>

#include "loginproxypolicy.h"
#include "requestproxysettings.h"

namespace login_proxy {

// Review of cfbcb240 (F3): saved-session recovery follows the proxy the engine's requests actually use,
// not the preference. While a connection request keeps its proxy (RequestProxySettings), a preference
// change changes nothing for the API requests, so a retry waiting for the proxy is neither released
// nor sent (it would go through the old proxy and be used up). When the effective proxy does change
// (the preference with no request in progress, the session ending, a new request), the wait ends and
// the one retry is due with the new proxy. Returns the new effective proxy, if it changed.
inline std::optional<types::ProxySettings> applyEffectiveProxy(RequestProxySettings &request, SessionLoginRecovery &recovery,
                                                               const types::ProxySettings &preference)
{
    const std::optional<types::ProxySettings> update = request.engineTrafficUpdate(preference);
    if (update) {
        recovery.onProxySettingsChanged();
    }
    return update;
}

} // namespace login_proxy