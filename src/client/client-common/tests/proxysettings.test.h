#pragma once

#include <QObject>
#include <QTest>

// ProxySettings validation: a selected (HTTP/SOCKS) proxy with invalid settings is kept and marked
// invalid, never turned into "no proxy"; SOCKS is a supported option.
class TestProxySettings : public QObject
{
    Q_OBJECT

private slots:
    void testValidHttpKept();
    void testValidSocksKeptAndResolvesRemotely();
    void testInvalidAddressKeptAndBlocked_data();
    void testInvalidAddressKeptAndBlocked();
    void testInvalidPortKeptAndBlocked();
    void testCredentialOverflowKeptAndBlocked();
    void testCredentialNulKeptAndBlocked();
    void testSocksCredentialLimitIsUtf8Bytes();
    void testIpv6CurlAddressIsBracketed();
    void testOutOfRangeOptionReset();
    void testAutodetectReset();
    void testClearedWhenOptionNone();
    void testDisabledProxyIsValid();
    void testJsonRoundTripKeepsInvalidSocks();
    // A login blocked by an invalid proxy (login_proxy)
    void testInvalidProxyLoginIsNotAnSslError();
    void testSessionLoginRetriedOnceAfterFix();
    void testNoRetryWhileInvalidOrAfterLogout();
    void testCredentialLoginIsNotRetried();
    void testStaleBlockedResultIsIgnored();
    void testEarlyProxyCorrectionRetriesOnce();
    void testObsoleteCredentialCallbacksAreDiscarded();
    void testLogoutInvalidatesPendingLoginWork();
    void testStaleCaptchaCannotConsumeNewLogin();
    void testTokenRequestsGoOneAtATime();
    void testFailedLoginThenSignupUsesSignupCredentials();
    void testDiscardedTokenAttemptLeavesTheQueue();
    void testOverlappingLoginsKeepTheirOwnIdentity();
    void testBlockedResultUsesTheAttemptsProxy();
#ifdef CLI_ONLY
    void testIniValidEditApplied();
    void testIniInvalidEditKeepsPrevious();
    void testIniRoundTrip();
    void testIniModeSpellings();
    void testIniInvalidEditFromNoneFailsClosed();
    void testIniUnknownModeFailsClosed();
    void testIniRemovingTheProxyIsApplied();
#endif
    void testSavedSessionIsRetriedUntilServerConfirms();
    void testUnreachableProxyRetriedOnceWhenItAnswers();
    void testUnreachableProxyRetryEligibility();
    void testProxyCheckAddress();
    void testRetryKeepsItsIdentityWhileOffline();
    void testRetryIdentityCancelledByLogoutOrNewerLogin();
    void testStaleProxyCheckIsIgnored();
    void testInitialCheckBoundToLoginAndProxyRevision();
    void testSettingsChangedDuringInitialCheckRetriesOnce();
    void testPinnedRequestKeepsTheRetryForTheEffectiveProxy();
    void testPinnedRequestRetryRespectsLoginState();
    void testQueuedSessionRetryNeverRunsAfterShutdown();
    void testSessionLoginRetriedWhileProxyAnswers();
    void testTimedLoginRetriesEnd();
    void testTimedLoginRetryFindsProxyClosed();
    void testCredentialsNeverRetriedWhileProxyAnswers();
    void testLoginEndsWhenTheProxyChanges();
    void testLoginErrorsFitTheWindow();
};
