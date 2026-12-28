#pragma once

#include <QObject>
#include <QQueue>
#include "types/connectstate.h"

class ConnectStateHelper : public QObject
{
    Q_OBJECT
public:
    explicit ConnectStateHelper(QObject *parent = nullptr);

    void connectClickFromUser();
    void disconnectClickFromUser();
    void disconnect(DISCONNECT_REASON reason);
    void setConnectStateFromEngine(const types::ConnectState &connectState);
    bool isDisconnected() const;
    types::ConnectState currentConnectState() const;

signals:
    // Every listener hears every state in the order they happened, also when a listener causes the next one
    // (the window connects to another location while it handles a failure). Before, the listeners after it
    // heard the new state first and the old one last: the command line then reported the old failure, and
    // did not send Disconnect, while the app was connecting (T0 section 5).
    void connectStateChanged(const types::ConnectState &connectState);

private:
    void setState(const types::ConnectState &connectState, bool isDisconnected);

    bool isDisconnected_;
    types::ConnectState curState_;
    QQueue<types::ConnectState> undelivered_;
    bool isDelivering_ = false;
};
