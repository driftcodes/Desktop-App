#pragma once

#include <QObject>

#include "types/firewallsettings.h"

class TestFirewallPolicy : public QObject
{
    Q_OBJECT

private slots:
    void testNotConnectedExceptionsUnderProxy();
    void testNotConnectedExceptionsWithoutProxy();
    void testEncryptedDnsExceptions();
    void testNoIcmpPingUnderTheFirewall();
    void testCustomRemoteOnlyForOpenVpnDuringASession();
    void testCtrldBootstrapOnlyDuringItsAttempts();
    void testCtrldRunsOnlyConfinedInProxiedSession();
    void testCustomRemoteTransport();
    void testLeaveConnectionForgetsEndpointAndKeepsFirewallOn();
    void testLeaveConnectionLeavesFirewallOff();
    void testAfterConnectedDecision();
    void testProxiedDnsLeakFilterSpansReconnect();
    void testDnsLeakFilterRebuiltOnNetworkChangeWhileConnecting();
    void testDnsLeakFilterUntouchedWithoutProxy();
    void testFirstConnectHeldUntilBlockConfirmed();
    void testStaleRetryDoesNotUndoUnproxiedSession();
    void testReconnectNeedsNotConnectedRules();
    void testLocationSwitchFromUnproxiedKeepsNewRules();
    void testNewUnproxiedSessionAfterErrorTakesOverFilter();
    void testProxiedRequestReplacingAttemptStillConnecting();
    void testDirectRequestReplacingProxiedSession();
    void testRequestKeepsProxyChosenAtSelection();
    void testDroppedHandOverHoldsDirectAttempt();
    void testEngineTrafficKeepsRequestProxy();
    void testDirectConnectorNeedsItsOwnRules();
    void testLocationSwitchAppliesNewRequestProxy();
    void testConnectedReportedOnlyWithConnectedRules();
    void testLostHandOverReplyReclaimsFilter();
    void testSecondFailedHandOverBeforeReclaimKeepsRules();
    void testDirectWireGuardOrIkev2AfterProxiedOpenVpn();
    void testIgnoredConnectorRequestIsNotInstalled();
    void testFailedBaselineHoldsConnectionDespiteSessionFilter();
    void testConnectedRetrySendsConnectedRules();
    void testConnectedReportNeedsConnectedRequest();
    void testRetryBacksOffAndStopsOnSuccess();
    void testDnsLeakFilterKeptAfterErrorUntilFirewallOff();
    void testIpv6BlockGatesConnected();
    void testProxiedSplitTunnelFailureEndsAttemptKeepsSettings();
    void testRestartedHelperSplitTunnelIsReapplied();
    void testUnresolvedExcludedAppIsNotConfirmed();
    void testChangedVlessIpIsConfirmed();
    void testMissingVlessRouteIsNotConfirmed();
    void testInvalidProxyKeepsProxiedExceptions();
    void testSocksProxyExceptions();
    void testCustomRemoteExceptionFollowsProxyAndConfig();
    void testProxyChangePublishesNoObsoleteRemote();
    // Phase 2.1
    void testProxiedSessionHasNoServerException();
    void testProxyEndpointForTheFirewall();
    void testScopedEndpointsNameNoDnsServerButTheLookups();
    void testScopedEndpointsEndWithTheConnection();
    void testLookupDnsServers();
    void testServerTransport();
    void testRelayPortToPermit();
    void testCliDisconnectIgnoresLoginState();
    void testCliAlreadyDisconnectedExplainsFirewall();
    void testAlwaysOnAsksBeforeTurningOn();
    void testAlwaysOnConfirmationKeepsRequestedMode();
    void testHelperRestartIsRestoredOnClient();
    // Review round 4
    void testPendingOffSurvivesRefreshAndTeardown();
    void testConfirmedOffCleansUpKeptDnsFilter();
    void testCliFirewallDecisionsUseEstablishedState();
    void testUnconfirmedOnIsNotShownOn();

signals:
    // Stands in for FirewallGroup::firewallPreferencesChanged (it emits its own member by reference).
    void controlChanged(const types::FirewallSettings &settings);
};
