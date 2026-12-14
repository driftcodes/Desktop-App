#pragma once

#include <QString>

// windscribe-cli disconnect: a connection (or a connection attempt) is ended whatever the login
// state. A session that is not logged in (the login failed, say because the proxy settings are
// invalid, or the session expired) can still have a tunnel up or a connection being retried, and
// the CLI is the way to end it without the GUI. The app's own IPC server takes the command from the
// same user's CLI only, as before.
namespace cli_disconnect {

enum class Action { kSendDisconnect, kAlreadyDisconnected };

inline Action decide(bool isLoggedIn, bool isDisconnected)
{
    (void)isLoggedIn;  // not a condition: see above
    return isDisconnected ? Action::kAlreadyDisconnected : Action::kSendDisconnect;
}

// What "disconnect" says when there is nothing to disconnect (Phase 2.1 F4). After a connection error
// the firewall stays on by design (no traffic leaves outside the VPN): the command does not release it,
// it says so and how to. A firewall-off request already sent counts as off.
inline QString alreadyDisconnectedMessage(bool isFirewallOn, bool isFirewallOffPending, bool isFirewallAlwaysOn)
{
    if (!isFirewallOn || isFirewallOffPending)
        return QStringLiteral("Already disconnected");
    if (isFirewallAlwaysOn)
        return QStringLiteral("Already disconnected. The firewall is still on (set to always on): traffic outside the VPN "
                              "stays blocked. Turn off \"Always On\" in the app's firewall preferences to restore direct "
                              "connectivity.");
    return QStringLiteral("Already disconnected. The firewall is still on: traffic outside the VPN stays blocked. Run "
                          "\"windscribe-cli firewall off\" to restore direct connectivity.");
}

} // namespace cli_disconnect
