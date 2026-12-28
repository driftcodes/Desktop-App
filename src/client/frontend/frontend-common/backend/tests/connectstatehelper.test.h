#pragma once

#include <QObject>

// T0 section 5: "windscribe-cli disconnect" was ignored and "status" reported an old error while the app
// was connecting. The real ConnectStateHelper (Backend's connection state) with two listeners in the
// app's order: the window, which starts the next connection while it handles a failure, and the part
// that answers the command line.
class TestConnectStateHelper : public QObject
{
    Q_OBJECT

private slots:
    void testListenersHearTheStatesInOrder();
    void testDisconnectOfAReplacementConnectionIsSent();
    void testRepeatedFailuresInsideTheHandling();
    void testStateIsCurrentInsideTheHandling();
    void testPlainStatesAreDeliveredAtOnce();
    void testHelperDeletedByAListener();
};
