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
// it says so and how to. It claims what "status" claims, no more (review of a6ffaec0, finding 7):
// - protectionNotConfirmed: the status command's Protection text (protectionStateString), empty once
//   the helper's protection is confirmed. Until then the firewall's state is not claimed either way;
// - a firewall change requested and not confirmed yet is reported as such, not as done.
inline QString alreadyDisconnectedMessage(bool isFirewallOn, bool isFirewallOffPending, bool isFirewallOnPending,
                                          bool isFirewallAlwaysOn, const QString &protectionNotConfirmed)
{
    if (!protectionNotConfirmed.isEmpty())
        return QStringLiteral("Already disconnected. The firewall's state is not confirmed (%1). Run \"windscribe-cli "
                              "status\" to check.").arg(protectionNotConfirmed);
    if (isFirewallOffPending)
        return QStringLiteral("Already disconnected. Firewall off was requested and the service has not confirmed it "
                              "yet: traffic outside the VPN may still be blocked. Run \"windscribe-cli status\" to check.");
    // Whatever was established last (review of 65da80a1, finding 4: confirmed on, an unconfirmed off,
    // then another on): until the service confirms it, the firewall's state is not claimed.
    if (isFirewallOnPending)
        return QStringLiteral("Already disconnected. Firewall on was requested and the service has not confirmed it "
                              "yet. Run \"windscribe-cli status\" to check.");
    if (!isFirewallOn)
        return QStringLiteral("Already disconnected");
    if (isFirewallAlwaysOn)
        return QStringLiteral("Already disconnected. The firewall is still on (set to always on): traffic outside the VPN "
                              "stays blocked. Turn off \"Always On\" in the app's firewall preferences to restore direct "
                              "connectivity.");
    return QStringLiteral("Already disconnected. The firewall is still on: traffic outside the VPN stays blocked. Run "
                          "\"windscribe-cli firewall off\" to restore direct connectivity.");
}

} // namespace cli_disconnect
