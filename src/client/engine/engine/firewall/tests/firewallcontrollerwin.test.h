#pragma once

#include <QObject>

// The real FirewallController_win, against a scripted helper (tools/fork-linux-tests/stubs/fwwin).
class TestFirewallControllerWin : public QObject
{
    Q_OBJECT

private slots:
    void testOffAfterUnconfirmedOnIsSent();
    void testSecondOffNotConfirmedStaysPending();
    void testRedundantConfirmedOffSkipsHelper();
    void testPortsDoNotRevalidateTheFirewall();
    void testScopedEndpointsAreSentWhenTheyChange();
};
