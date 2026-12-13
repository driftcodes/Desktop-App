#include "firewallstatehelper.h"

FirewallStateHelper::FirewallStateHelper(QObject *parent) : QObject(parent),
    isEnabled_(false)
{

}

// A click is a request, not a state (review round 4, A1): the shown state changes when the engine
// reports it, so neither the GUI nor a CLI reading the state takes the request for done. The toggle is
// set back to what is established meanwhile.
void FirewallStateHelper::firewallOnClickFromGUI()
{
    emit firewallStateChanged(isEnabled_);
}

void FirewallStateHelper::firewallOffClickFromGUI()
{
    emit firewallStateChanged(isEnabled_);
}

void FirewallStateHelper::setFirewallPendingFromEngine(bool isOffPending, bool isOnPending)
{
    isOffPending_ = isOffPending;
    isOnPending_ = isOnPending;
    emit firewallStateChanged(isEnabled_);  // the toggle shows what is in place while it waits
}

void FirewallStateHelper::setFirewallStateFromEngine(bool isEnabled)
{
    if (isEnabled_ != isEnabled)
    {
        isEnabled_ = isEnabled;
        emit firewallStateChanged(isEnabled_);
    }
}

bool FirewallStateHelper::isEnabled() const
{
    return isEnabled_;
}
