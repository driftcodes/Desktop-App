#include "connectstatehelper.h"

#include <QPointer>

ConnectStateHelper::ConnectStateHelper(QObject *parent) : QObject(parent),
    isDisconnected_(true)
{

}

void ConnectStateHelper::connectClickFromUser()
{
    types::ConnectState cs;
    cs.connectState = CONNECT_STATE_CONNECTING;
    setState(cs, false);
}

void ConnectStateHelper::disconnectClickFromUser()
{
    types::ConnectState cs;
    cs.connectState = CONNECT_STATE_DISCONNECTING;
    setState(cs, false);
}

void ConnectStateHelper::setConnectStateFromEngine(const types::ConnectState &connectState)
{
    setState(connectState, connectState.connectState == CONNECT_STATE_DISCONNECTED);
}

bool ConnectStateHelper::isDisconnected() const
{
    return isDisconnected_;
}

types::ConnectState ConnectStateHelper::currentConnectState() const
{
    return curState_;
}

void ConnectStateHelper::disconnect(DISCONNECT_REASON reason)
{
    types::ConnectState cs;
    cs.connectState = CONNECT_STATE_DISCONNECTING;
    cs.disconnectReason = reason;
    setState(cs, true);
}

void ConnectStateHelper::setState(const types::ConnectState &connectState, bool isDisconnected)
{
    // The answers of this class change at once; the listeners hear it after the state before.
    isDisconnected_ = isDisconnected;
    curState_ = connectState;
    undelivered_.enqueue(connectState);
    if (isDelivering_) {
        return;
    }
    isDelivering_ = true;
    const QPointer<ConnectStateHelper> self(this);
    while (self && !undelivered_.isEmpty()) {
        emit connectStateChanged(undelivered_.dequeue());
    }
    if (self) {
        isDelivering_ = false;
    }
}
