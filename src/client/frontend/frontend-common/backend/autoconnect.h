#pragma once

#include "types/enums.h"

// What the app does by itself about the connection when the network is detected, a login finishes or a
// preference changes (Backend::triggerAutoConnect). Pure, tested in proxy/tests/proxyprotocols.test.cpp.
namespace auto_connect {

enum class Action { kNone, kDisconnect, kConnect };

// isConnectAllowed: saved_session::Tracker. So a network change connects whether it comes before or
// after the error of a login that only lacked connectivity (T0 B3).
inline Action actionFor(bool isInterfaceActive, NETWORK_TRUST_TYPE trust, bool isConnectAllowed, bool isAutoConnect, bool isDisconnected)
{
    if (!isInterfaceActive || !isConnectAllowed) {
        return Action::kNone;
    }
    if (trust == NETWORK_TRUST_UNSECURED) {
        return isDisconnected ? Action::kNone : Action::kDisconnect;
    }
    return isAutoConnect && isDisconnected ? Action::kConnect : Action::kNone;
}

// Tells the connection the app makes when it starts from every later one. It is the first automatic
// connection of this run, if nothing of the connection was asked for or completed before. Marked where
// the connection is made, whichever event got there first: at a start with a failing login the network's
// detection arrives before the login's error.
class AppStart
{
public:
    // An automatic connection is being made: whether it is the app-start one.
    bool takeForAutomaticConnect()
    {
        const bool isAppStart = !isOver_;
        isOver_ = true;
        return isAppStart;
    }
    // A connect or disconnect from the user (window, tray, command line), or a completed connection.
    void onOver() { isOver_ = true; }

private:
    bool isOver_ = false;
};

} // namespace auto_connect
