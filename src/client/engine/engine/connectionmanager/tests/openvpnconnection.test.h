#pragma once

#include <QObject>
#include <QTest>

#include "engine/connectionmanager/connectors/iconnection.h"
#include "engine/helper/helper.h"
#include "types/protocol.h"

class OpenVPNConnection;

// Unit tests for the deterministic parts of OpenVPNConnection: prepare() (MSS calculation, ovpn
// config generation arguments, the credential pick), management-reply parsing, management-command
// sanitizing, and MakeOVPNFile generation. Wrapper (stunnel/wstunnel) spawning has no seam and
// stays integration-tested.
class TestOpenVPNConnection : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();
    void init();
    void cleanup();
    void testPrepareUdpUsesSessionCredentials();
    void testPrepareRefinesProtocolToDialedVariant();
    void testPrepareStaticIpUsesDescrCredentials();
    void testPrepareManualPacketSizeAddsMss();
    void testPrepareManualPacketSizeHonorsExtraConfigOffset();
    void testPrepareMssTooLowOmitsMssfix();
    void testPrepareAntiCensorshipAddsStuffing();
    void testPrepareCustomConfigInjectsDnsAndClearsCredentials();
    void testPrepareInvalidNodeIpFails();
    void testParsePushReplyRedirectGateway();
    void testParsePushReplyNoRedirectGateway();
    void testParsePushReplyIpv6Options();
    void testParsePushReplyMalformed();
    void testParseDeviceOpenedReply();
    void testParseDeviceOpenedReplyMalformed();
    void testParseConnectedSuccessReply();
    void testParseConnectedSuccessReplyMalformed();
    void testSanitizeString();
    void testRedactManagementLine();
    void testMakeOvpnFileStunnelUsesLocalWrapper();
    void testMakeOvpnFileRemoteIpSuppression();
    void testMakeOvpnFileExtraConfigAppend();
    void testMakeOvpnFileTcpBranch();
    void testMakeOvpnFileStunnelNoGatewayNoRoute();
    void testPrepareCustomConfigEmptyDnsNoInjection();
    void testOpenVpnCapabilities();
    void testRunOpenVpnCustomConfigDetailEmitsCustomConfigInvalid();
    void testRunOpenVpnEmptyDetailEmitsLaunchFailure();
    void testFirewallStaysOnWithLocalPrivateRoute();
    void testLoopbackProxyRouteFixKeepsRoutingPolicy();
    void testLoopbackProxyRouteFixDropsAutolocal();
    void testFirewallAfterConnectionFollowsConfigRouting();
    void testPrepareCustomTcpWithLoopbackProxyProbesAndAppliesFix();
    void testPrepareTcpWithUnreachableProxyFails();
    void testPrepareCustomUdpWithProxyDoesNotUseIt();
    void testPrepareEmergencyTcpIgnoresProxy();
    void testPrepareTcpWithSocksProxyNoAuth();
    void testPrepareTcpWithSocksProxyUserPass();
    void testPrepareTcpWithSocksProxyRefusals_data();
    void testPrepareTcpWithSocksProxyRefusals();
    void testSocksCredentialPromptAnswered();
    void testPrepareUdpWithSocksFlagOffDoesNotUseIt();
    void testPrepareUdpWithSocksProbesUdpAssociate();
    void testPrepareUdpWithSocksUdpRefused_data();
    void testPrepareUdpWithSocksUdpRefused();
    void testPrepareUdpWithSocksUdpRefusesHostname();
    void testPrepareUdpWithSocksUdpTimeout();
    void testPrepareUdpWithSocksLoginSilenceIsHandshakeFailure();
    void testSocksUdpNoResponseLine();
    void testSocksUdpRelayLine();
    void testSocksUdpRelayIsReported();
    void testSocksUdpIsOffByDefault();
    void testSocksUdpLaunchHasItsOwnCommand();
    void testSocksUdpOneReleasePerProcess();
    void testSocksUdpSecondPauseEndsProcess();
    void testOtherSessionsReleaseEveryPause();
    void testSocksUdpNewProcessIsReleasedAgain();
    void testSocksUdpHangIsKilled_data();
    void testSocksUdpHangIsKilled();
    void testLateKillTimerRequestsAreDropped();
    void testSocksUdpCancelAroundRestart_data();
    void testSocksUdpCancelAroundRestart();
    void testSocksUdpRestartWhileHelperRestarts();
    void testSocksUdpUnconfirmedKillPrecedesNextLaunch();
    void testSocksUdpWithOlderHelperIsNotLaunched();
    void testUnansweredKillEndsWorker_data();
    void testUnansweredKillEndsWorker();
    void testKilledRunLeavesNothingForTheNext();
    void testEndedRunIsNotRevived();
    void testUdpWriteErrorEndsRun();
    void testSleepDisconnectIsBounded();
    void testDeletionBeforeTheEndIsBounded();
    void testKillDuringLaunchEndsTheLateProcess();
    void testStopDuringManagementRetryEndsTheProcess_data();
    void testStopDuringManagementRetryEndsTheProcess();
    void testStopBetweenManagementRetries();
    void testKillTimerDuringTheUnreachableKill();
    void testUnansweredKillDuringManagementRetry();
    void testUnreachableManagementEndsTheProcess();
    void testStopDuringCleanupWins_data();
    void testStopDuringCleanupWins();
    void testStopAndFailureAtOnce();
    void testManagerStopDuringCleanupFinishes_data();
    void testManagerStopDuringCleanupFinishes();
    void testTcpRecoveryWaitsAndRetries();
    void testTcpRecoveryRetriesOnlySilentResets_data();
    void testTcpRecoveryRetriesOnlySilentResets();
    void testTcpRecoveryStopsOnPermanentError_data();
    void testTcpRecoveryStopsOnPermanentError();
    void testTcpRecoveryCancelledByDisconnect_data();
    void testTcpRecoveryCancelledByDisconnect();
    void testTcpRecoveryKeepsOneDeadline();
    void testTcpRecoveryTakesTheNextServer();
    void testTcpSilenceWaitsAndRetries_data();
    void testTcpSilenceWaitsAndRetries();
    void testTcpSilenceRetriesOnlyBeforeTheAnswer_data();
    void testTcpSilenceRetriesOnlyBeforeTheAnswer();
    void testTcpSilenceStopsOnPermanentError_data();
    void testTcpSilenceStopsOnPermanentError();
    void testTcpSilenceCancelledByDisconnect_data();
    void testTcpSilenceCancelledByDisconnect();
    void testTcpSilenceKeepsOneDeadline_data();
    void testTcpSilenceKeepsOneDeadline();
    void testTcpSilenceIgnoresLateEvents_data();
    void testTcpSilenceIgnoresLateEvents();
    void testAwaitingServerAnswer();
#ifdef Q_OS_WIN
    void testIncompleteKillReplyIsRetried_data();
    void testIncompleteKillReplyIsRetried();
    void testSocksUdpLaunchWhileHelperRestartsIsARecovery();
#else
    void testManagementSocketIsTheTestsOwn();
#endif
    void testGenuineEndsAreUnchanged_data();
    void testGenuineEndsAreUnchanged();
    void testAuthFailureIsUnchanged();
    void testSocksUdpReloadFailureEndsAttempt();
    void testRoutingNames();
    void testPushedNames();
    void testPrepareRefusesNames_data();
    void testPrepareRefusesNames();
    void testPushedNameEndsAttempt_data();
    void testPushedNameEndsAttempt();
    void testNameRefusedByOpenVpnEndsAttempt();
    void testGeneratedConfigTakesNoPushedNames();
public:
#ifndef Q_OS_WIN
    static void useManagementSocket(OpenVPNConnection &conn, const QString &path);
#endif

private:
    Helper *helper_ = nullptr;

    AttemptEnvironment makeEnv();
    // Starts conn as after a successful prepare().
    void dial(OpenVPNConnection &conn, types::Protocol protocol);
};
