#pragma once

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

} // namespace cli_disconnect
