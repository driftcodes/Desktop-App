#pragma once

#include "types/enums.h"

// Whether a connection may be started for the account shown (the window's button never asked; the
// command line and the automatic connection do). Being logged in is enough. A saved account whose login
// failed only because the servers could not be reached stays usable: the VPN credentials are saved with
// it. Not when the account is missing, or was rejected, disabled, expired or deleted, nor after any
// other failure. Pure, tested in proxy/tests/proxyprotocols.test.cpp.
namespace saved_session {

class Tracker
{
public:
    // A login with credentials or a signup starts: an account shown before is not this one.
    void onCredentialsLogin() { hasAccount_ = false; }
    // The account is there: from the server, or the saved one before the server has answered.
    void onLoginFinished() { hasAccount_ = true; }
    void onLoginError(bool isConnectivityOnly)
    {
        if (!isConnectivityOnly) {
            hasAccount_ = false;
        }
    }
    // Logout, or the server deleted the session.
    void onAccountGone() { hasAccount_ = false; }

    bool isConnectAllowed(LOGIN_STATE state) const
    {
        return state == LOGIN_STATE_LOGGED_IN || (state == LOGIN_STATE_LOGIN_ERROR && hasAccount_);
    }

private:
    bool hasAccount_ = false;
};

} // namespace saved_session
