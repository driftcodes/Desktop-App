#include "proxysettings.test.h"

#include <QJsonObject>
#include <QSettings>
#include <QTemporaryDir>
#include <QtTest>
#include <string>

#include "types/proxysettings.h"
#include "../../engine/engine/loginproxypolicy.h"
#include "../../engine/engine/effectiveproxy.h"
#include "../../engine/engine/sessionretryscheduler.h"

namespace {
// One login alone in flight, its result "blocked by the proxy".
void blockOne(login_proxy::SessionLoginRecovery &recovery, login_proxy::LoginKind kind, bool isProxyBlocked,
              bool isRetry = false)
{
    recovery.onLoginStarted(kind, isProxyBlocked, isRetry);
    login_proxy::LoginAttempt attempt;
    bool isUnambiguous = false;
    QVERIFY(recovery.onResult(attempt, isUnambiguous));
    QVERIFY(isUnambiguous);
    recovery.onBlocked(attempt, isUnambiguous);
}

// One login alone in flight, its result "the proxy does not answer" (confirmed by the proxy check).
void unreachableOne(login_proxy::SessionLoginRecovery &recovery, login_proxy::LoginKind kind, bool isRetry = false)
{
    recovery.onLoginStarted(kind, false, isRetry);
    login_proxy::LoginAttempt attempt;
    bool isUnambiguous = false;
    QVERIFY(recovery.onResult(attempt, isUnambiguous));
    QVERIFY(isUnambiguous);
    recovery.onProxyUnreachable(attempt, isUnambiguous);
}

types::ProxySettings make(PROXY_OPTION option, const QString &address, uint port, const QString &username = QString(),
                          const QString &password = QString())
{
    return types::ProxySettings(option, address, port, password, username);
}

void verifyKeptAndBlocked(const types::ProxySettings &ps, PROXY_OPTION option, types::ProxySettings::Validity validity)
{
    QCOMPARE(ps.option(), option);
    QVERIFY(ps.isProxyEnabled());
    QVERIFY(!ps.isValid());
    QCOMPARE(ps.validity(), validity);
    // wsnet refuses this address: API requests are blocked, never sent direct
    QCOMPARE(ps.curlAddress(), types::ProxySettings::kBlockedCurlAddress);
}

} // namespace

void TestProxySettings::testValidHttpKept()
{
    types::ProxySettings ps = make(PROXY_OPTION_HTTP, "127.0.0.1", 2080, "user", "pass");
    ps.validate();
    QCOMPARE(ps.option(), PROXY_OPTION_HTTP);
    QCOMPARE(ps.address(), QString("127.0.0.1"));
    QCOMPARE(ps.getPort(), 2080u);
    QCOMPARE(ps.getUsername(), QString("user"));
    QCOMPARE(ps.getPassword(), QString("pass"));
    QVERIFY(ps.isValid());
    QCOMPARE(ps.curlAddress(), QString("http://127.0.0.1:2080"));
}

void TestProxySettings::testValidSocksKeptAndResolvesRemotely()
{
    types::ProxySettings ps = make(PROXY_OPTION_SOCKS, "127.0.0.1", 2080, "user", "pass");
    ps.validate();
    QCOMPARE(ps.option(), PROXY_OPTION_SOCKS);
    QCOMPARE(ps.address(), QString("127.0.0.1"));
    QCOMPARE(ps.getPort(), 2080u);
    QCOMPARE(ps.getUsername(), QString("user"));
    QCOMPARE(ps.getPassword(), QString("pass"));
    QVERIFY(ps.isValid());
    QVERIFY(ps.isProxyEnabled());
    // the proxy resolves host names (socks5h), not local DNS
    QCOMPARE(ps.curlAddress(), QString("socks5h://127.0.0.1:2080"));
}

void TestProxySettings::testInvalidAddressKeptAndBlocked_data()
{
    QTest::addColumn<int>("option");
    QTest::addColumn<QString>("address");
    for (PROXY_OPTION option : {PROXY_OPTION_HTTP, PROXY_OPTION_SOCKS}) {
        const QByteArray tag = option == PROXY_OPTION_HTTP ? "http " : "socks ";
        QTest::newRow(tag + "shell") << int(option) << QString("abc;rm -rf");
        QTest::newRow(tag + "domain") << int(option) << QString("proxy.example.com");
        QTest::newRow(tag + "empty") << int(option) << QString();
    }
}

void TestProxySettings::testInvalidAddressKeptAndBlocked()
{
    QFETCH(int, option);
    QFETCH(QString, address);
    types::ProxySettings ps = make(static_cast<PROXY_OPTION>(option), address, 8080, "user", "pass");
    ps.validate();
    verifyKeptAndBlocked(ps, static_cast<PROXY_OPTION>(option), types::ProxySettings::Validity::kInvalidAddress);
    QCOMPARE(ps.address(), address);
    QCOMPARE(ps.getPort(), 8080u);
    QCOMPARE(ps.getUsername(), QString("user"));
}

void TestProxySettings::testInvalidPortKeptAndBlocked()
{
    for (PROXY_OPTION option : {PROXY_OPTION_HTTP, PROXY_OPTION_SOCKS}) {
        for (uint port : {0u, 65536u}) {
            types::ProxySettings ps = make(option, "1.2.3.4", port);
            ps.validate();
            verifyKeptAndBlocked(ps, option, types::ProxySettings::Validity::kInvalidPort);
            QCOMPARE(ps.address(), QString("1.2.3.4"));
            QCOMPARE(ps.getPort(), port);
        }
    }
}

void TestProxySettings::testCredentialOverflowKeptAndBlocked()
{
    for (PROXY_OPTION option : {PROXY_OPTION_HTTP, PROXY_OPTION_SOCKS}) {
        types::ProxySettings ps = make(option, "1.2.3.4", 8080, "user", QString(300, 'x'));
        ps.validate();
        verifyKeptAndBlocked(ps, option, types::ProxySettings::Validity::kInvalidCredentials);
        QCOMPARE(ps.getPassword(), QString(300, 'x'));

        types::ProxySettings longUser = make(option, "1.2.3.4", 8080, QString(256, 'u'), "pw");
        longUser.validate();
        verifyKeptAndBlocked(longUser, option, types::ProxySettings::Validity::kInvalidCredentials);

        // 255 is the limit (RFC 1929 lengths are one byte)
        types::ProxySettings atLimit = make(option, "1.2.3.4", 8080, QString(255, 'u'), QString(255, 'p'));
        atLimit.validate();
        QVERIFY(atLimit.isValid());
    }
}

void TestProxySettings::testSocksCredentialLimitIsUtf8Bytes()
{
    // 128 two-byte characters: 128 characters but 256 UTF-8 bytes, one too many for SOCKS5
    const QString wide(128, QChar(0x0436));
    types::ProxySettings socks = make(PROXY_OPTION_SOCKS, "1.2.3.4", 1080, wide, "pw");
    socks.validate();
    verifyKeptAndBlocked(socks, PROXY_OPTION_SOCKS, types::ProxySettings::Validity::kInvalidCredentials);
    types::ProxySettings socksPassword = make(PROXY_OPTION_SOCKS, "1.2.3.4", 1080, "user", wide);
    QCOMPARE(socksPassword.validity(), types::ProxySettings::Validity::kInvalidCredentials);
    // 127 of them (254 bytes) fit
    types::ProxySettings fits = make(PROXY_OPTION_SOCKS, "1.2.3.4", 1080, QString(127, QChar(0x0436)), "pw");
    QVERIFY(fits.isValid());
    // HTTP keeps the character limit
    types::ProxySettings http = make(PROXY_OPTION_HTTP, "1.2.3.4", 8080, wide, "pw");
    QVERIFY(http.isValid());
}

void TestProxySettings::testIpv6CurlAddressIsBracketed()
{
    QCOMPARE(make(PROXY_OPTION_HTTP, "::1", 2080).curlAddress(), QString("http://[::1]:2080"));
    QCOMPARE(make(PROXY_OPTION_SOCKS, "::1", 2080).curlAddress(), QString("socks5h://[::1]:2080"));
    QCOMPARE(make(PROXY_OPTION_SOCKS, "2001:db8::10", 1080).curlAddress(), QString("socks5h://[2001:db8::10]:1080"));
    QCOMPARE(make(PROXY_OPTION_HTTP, "192.168.1.5", 3128).curlAddress(), QString("http://192.168.1.5:3128"));
    QVERIFY(make(PROXY_OPTION_SOCKS, "::1", 2080).isValid());
}

void TestProxySettings::testCredentialNulKeptAndBlocked()
{
    types::ProxySettings ps = make(PROXY_OPTION_SOCKS, "1.2.3.4", 8080, QString("us") + QChar(0) + "er", "pw");
    ps.validate();
    verifyKeptAndBlocked(ps, PROXY_OPTION_SOCKS, types::ProxySettings::Validity::kInvalidCredentials);
}

void TestProxySettings::testOutOfRangeOptionReset()
{
    types::ProxySettings ps;
    // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
    ps.setOption(static_cast<PROXY_OPTION>(999));
    ps.setAddress("proxy.example.com");
    ps.setPort(8080);
    ps.validate();
    QCOMPARE(ps.option(), PROXY_OPTION_NONE);
    QVERIFY(ps.address().isEmpty());
    QCOMPARE(ps.getPort(), 0u);
}

void TestProxySettings::testAutodetectReset()
{
    types::ProxySettings ps = make(PROXY_OPTION_AUTODETECT, "1.2.3.4", 8080, "user", "pass");
    ps.validate();
    QCOMPARE(ps.option(), PROXY_OPTION_NONE);
    QVERIFY(ps.address().isEmpty());
    QCOMPARE(ps.getPort(), 0u);
    QVERIFY(ps.getUsername().isEmpty());
    QVERIFY(ps.getPassword().isEmpty());
}

void TestProxySettings::testClearedWhenOptionNone()
{
    types::ProxySettings ps = make(PROXY_OPTION_NONE, "proxy.example.com", 8080, "user", "pass");
    ps.validate();
    QCOMPARE(ps.option(), PROXY_OPTION_NONE);
    QVERIFY(ps.address().isEmpty());
    QCOMPARE(ps.getPort(), 0u);
    QVERIFY(ps.getUsername().isEmpty());
    QVERIFY(ps.getPassword().isEmpty());
}

void TestProxySettings::testDisabledProxyIsValid()
{
    types::ProxySettings ps;
    QVERIFY(ps.isValid());
    QVERIFY(!ps.isProxyEnabled());
    QVERIFY(ps.curlAddress().isEmpty());
}

void TestProxySettings::testJsonRoundTripKeepsInvalidSocks()
{
    // settings saved while invalid load back invalid (and blocked), not as "no proxy"
    const types::ProxySettings saved = make(PROXY_OPTION_SOCKS, "not-an-ip", 2080, "user", "pass");
    types::ProxySettings loaded(saved.toJson(false));
    loaded.validate();
    verifyKeptAndBlocked(loaded, PROXY_OPTION_SOCKS, types::ProxySettings::Validity::kInvalidAddress);
    QCOMPARE(loaded.address(), QString("not-an-ip"));
    QCOMPARE(loaded.getPassword(), QString("pass"));
}

void TestProxySettings::testInvalidProxyLoginIsNotAnSslError()
{
    using login_proxy::NoApiConnectivityError;
    const types::ProxySettings invalid = make(PROXY_OPTION_SOCKS, "not-an-ip", 1080);
    QVERIFY(invalid.isProxyEnabled() && !invalid.isValid());
    // Before: the "ignore SSL errors" prompt, which cannot help.
    for (bool isRefused : {false, true}) {
        for (bool isIgnoring : {false, true}) {
            QVERIFY(login_proxy::mapNoApiConnectivity(invalid.isProxyEnabled(), invalid.isValid(), isRefused, isIgnoring) ==
                    NoApiConnectivityError::kBlockedByProxy);
        }
    }
    // A valid proxy, or none (review of c1c32a43, finding 3): the prompt only for a certificate that was
    // really refused, and only while certificate errors are not ignored yet.
    const types::ProxySettings valid = make(PROXY_OPTION_HTTP, "192.0.2.10", 8080);
    QVERIFY(valid.isValid());
    const types::ProxySettings none;
    for (const types::ProxySettings &proxy : {valid, none}) {
        const auto map = [&proxy](bool isRefused, bool isIgnoring) {
            return login_proxy::mapNoApiConnectivity(proxy.isProxyEnabled(), proxy.isValid(), isRefused, isIgnoring);
        };
        QVERIFY(map(false, false) == NoApiConnectivityError::kNoApiConnectivity);
        QVERIFY(map(false, true) == NoApiConnectivityError::kNoApiConnectivity);
        QVERIFY(map(true, false) == NoApiConnectivityError::kCertificateError);
        QVERIFY(map(true, true) == NoApiConnectivityError::kNoApiConnectivity);
    }
}

void TestProxySettings::testSessionLoginRetriedOnceAfterFix()
{
    login_proxy::SessionLoginRecovery recovery;
    blockOne(recovery, login_proxy::LoginKind::kSession, true);
    QVERIFY(recovery.isPending());
    QVERIFY(recovery.takeRetry(true, true, false));
    // Exactly once: further proxy changes make no more logins.
    QVERIFY(!recovery.takeRetry(true, true, false));
    // The retry itself blocked again (the proxy invalid again): not made a second time.
    blockOne(recovery, login_proxy::LoginKind::kSession, true, true);
    QVERIFY(!recovery.isPending());
    // Not without a saved session, nor once logged in.
    login_proxy::SessionLoginRecovery noHash;
    blockOne(noHash, login_proxy::LoginKind::kSession, true);
    QVERIFY(!noHash.takeRetry(true, false, false));
    login_proxy::SessionLoginRecovery loggedIn;
    blockOne(loggedIn, login_proxy::LoginKind::kSession, true);
    QVERIFY(!loggedIn.takeRetry(true, true, true));
}

void TestProxySettings::testNoRetryWhileInvalidOrAfterLogout()
{
    login_proxy::SessionLoginRecovery recovery;
    blockOne(recovery, login_proxy::LoginKind::kSession, true);
    // Still invalid: no request goes out, the retry waits.
    for (int i = 0; i < 5; ++i) {
        QVERIFY(!recovery.takeRetry(false, true, false));
    }
    QVERIFY(recovery.isPending());
    recovery.onLogout();
    QVERIFY(!recovery.takeRetry(true, true, false));
    // A login of the user's own replaces the one waiting.
    login_proxy::SessionLoginRecovery replaced;
    blockOne(replaced, login_proxy::LoginKind::kSession, true);
    replaced.onLoginStarted(login_proxy::LoginKind::kCredentials, false);
    QVERIFY(!replaced.takeRetry(true, true, false));
}

void TestProxySettings::testCredentialLoginIsNotRetried()
{
    // Credentials, 2FA and signup: never made again automatically (the engine clears them).
    login_proxy::SessionLoginRecovery recovery;
    blockOne(recovery, login_proxy::LoginKind::kCredentials, true);
    QVERIFY(!recovery.isPending());
    QVERIFY(!recovery.takeRetry(true, true, false));
}

// The reviewer's case: a session login, then a credential login before the first answered. Before,
// both shared one generation and the engine's current kind decided: the session login's blocked
// result could be taken for the credential login's (or the reverse). Now each result goes to the
// oldest attempt in flight, judged by its own kind and the proxy it started with, and only an
// unambiguous one (a single attempt in flight) arms the retry.
void TestProxySettings::testOverlappingLoginsKeepTheirOwnIdentity()
{
    login_proxy::SessionLoginRecovery recovery;
    const auto session = recovery.onLoginStarted(login_proxy::LoginKind::kSession, true);
    const auto credentials = recovery.onLoginStarted(login_proxy::LoginKind::kCredentials, true);
    QVERIFY(session.id != credentials.id);
    QCOMPARE(recovery.inFlight(), size_t(2));
    login_proxy::LoginAttempt first;
    bool isUnambiguous = true;
    QVERIFY(recovery.onResult(first, isUnambiguous));
    QCOMPARE(first.id, session.id);
    QVERIFY(first.kind == login_proxy::LoginKind::kSession);
    QVERIFY(!isUnambiguous);
    recovery.onBlocked(first, isUnambiguous);
    QVERIFY(!recovery.isPending());  // ambiguous: a missed retry at worst, never a replay
    login_proxy::LoginAttempt second;
    QVERIFY(recovery.onResult(second, isUnambiguous));
    QCOMPARE(second.id, credentials.id);
    QVERIFY(second.kind == login_proxy::LoginKind::kCredentials && isUnambiguous);
    recovery.onBlocked(second, isUnambiguous);
    QVERIFY(!recovery.isPending());  // credentials are never sent again
    QVERIFY(!recovery.onResult(second, isUnambiguous));  // nothing left in flight
}

// Judged by the proxy the attempt started with: an attempt that started with a valid proxy (fixed or
// changed since) arms no retry, and one that started with the invalid proxy does even if the proxy
// changed before its result.
void TestProxySettings::testBlockedResultUsesTheAttemptsProxy()
{
    login_proxy::SessionLoginRecovery valid;
    blockOne(valid, login_proxy::LoginKind::kSession, false);
    QVERIFY(!valid.isPending());
    login_proxy::SessionLoginRecovery invalid;
    blockOne(invalid, login_proxy::LoginKind::kSession, true);
    QVERIFY(invalid.isPending());
}

void TestProxySettings::testStaleBlockedResultIsIgnored()
{
    login_proxy::SessionLoginRecovery recovery;
    recovery.onLoginStarted(login_proxy::LoginKind::kSession, true);
    recovery.onLogout();
    // A result arriving after the logout is attributed to nothing.
    login_proxy::LoginAttempt attempt;
    bool isUnambiguous = false;
    QVERIFY(!recovery.onResult(attempt, isUnambiguous));
    QVERIFY(!recovery.isPending());
    QVERIFY(!recovery.takeRetry(true, true, false));
    // A login after the logout is not confused with the one before it.
    const auto after = recovery.onLoginStarted(login_proxy::LoginKind::kSession, false);
    QVERIFY(recovery.onResult(attempt, isUnambiguous));
    QCOMPARE(attempt.id, after.id);
    QVERIFY(isUnambiguous && !attempt.isProxyBlocked);
}

namespace {
// A final blocked result of the one attempt in flight.
struct LoginAttemptSink
{
    static void block(login_proxy::SessionLoginRecovery &recovery)
    {
        login_proxy::LoginAttempt attempt;
        bool isUnambiguous = false;
        if (recovery.onResult(attempt, isUnambiguous)) {
            recovery.onBlocked(attempt, isUnambiguous);
        }
    }
};
// Engine's login handling reduced to what the review checks: the session login's one retry (checked
// when the proxy changes and when the blocked result arrives), the credentials held for a login or
// signup waiting for its token (login_proxy::LoginWork, as Engine), and how many times credentials were
// sent. Logout is Engine::cancelLoginWork's LoginWork::cancel().
struct FakeLoginEngine
{
    login_proxy::SessionLoginRecovery recovery;
    login_proxy::LoginWork work{recovery};
    bool isProxyUsable = false;
    bool hasLoginCredentials = false;   // Engine's loginCredentials_ pointer
    bool hasSignupCredentials = false;  // Engine's signupCredentials_ pointer
    int sessionLoginsSent = 0;
    int credentialSends = 0;  // logins sent with credentials
    int signupSends = 0;
    int ignoredTokenResults = 0;
    int tokenRequestsSent = 0;  // to wsnet (one at a time: login_proxy::LoginWork::requestToken)
    std::string sentToken;      // the token the last login or signup went out with
    std::string heldToken;      // the token kept with the credentials for a captcha

    login_proxy::LoginAttempt startSession(bool isRetry = false)
    {
        ++sessionLoginsSent;
        return recovery.onLoginStarted(login_proxy::LoginKind::kSession, !isProxyUsable, isRetry);
    }
    // Engine::loginImpl with credentials: one kind per attempt (a signup's are dropped).
    void startCredentials()
    {
        hasSignupCredentials = false;
        hasLoginCredentials = true;  // held until the token result continues the login
        work.begin(login_proxy::TokenKind::kLogin);
        requestToken(login_proxy::TokenKind::kLogin);
    }
    // Engine::signupImpl (a login's credentials are dropped).
    void startSignup()
    {
        hasLoginCredentials = false;
        hasSignupCredentials = true;
        work.begin(login_proxy::TokenKind::kSignup);
        requestToken(login_proxy::TokenKind::kSignup);
    }
    // Engine::callAuthTokenLogin / callAuthTokenSignup.
    void requestToken(login_proxy::TokenKind kind = login_proxy::TokenKind::kLogin)
    {
        if (work.requestToken(kind)) {
            ++tokenRequestsSent;
            work.onTokenSent(recovery.onLoginStarted(login_proxy::LoginKind::kCredentials, !isProxyUsable).id);
        }
    }
    void retryIfUsable()
    {
        if (recovery.takeRetry(isProxyUsable, true, false)) {
            startSession(true);
        }
    }
    void onProxyChanged(bool usable)
    {
        isProxyUsable = usable;
        retryIfUsable();
    }
    // A final blocked result (handleLoginBlockedByProxy).
    void onBlockedResult()
    {
        login_proxy::LoginAttempt attempt;
        bool isUnambiguous = false;
        if (!recovery.onResult(attempt, isUnambiguous)) {
            return;
        }
        recovery.onBlocked(attempt, isUnambiguous);
        if (login_proxy::shouldDropCredentialsOnBlocked(attempt, isUnambiguous)) {
            hasLoginCredentials = false;
            hasSignupCredentials = false;
            work.onCredentialsUsed();
        }
        retryIfUsable();
    }
    // Engine::sendDeferredTokenRequest.
    void sendDeferred()
    {
        const login_proxy::TokenKind kind = work.takeDeferredToken();
        if ((kind == login_proxy::TokenKind::kLogin && hasLoginCredentials) ||
            (kind == login_proxy::TokenKind::kSignup && hasSignupCredentials)) {
            requestToken(kind);
        }
    }
    // The token result of the request in flight (onApiResourcesManagerAuthTokenFinished): an earlier
    // attempt's is ignored (its attempt retired) and the waiting request goes; the current attempt's
    // continues its own credentials, or opens a captcha challenge (its id returned; 0 otherwise).
    uint64_t onTokenResult(bool isCaptchaRequired = false, const std::string &token = "token")
    {
        const login_proxy::TokenKind continuation =
            work.onTokenResult() ? login_proxy::tokenContinuation(work, hasLoginCredentials, hasSignupCredentials)
                                 : login_proxy::TokenKind::kNone;
        if (continuation == login_proxy::TokenKind::kNone) {
            ++ignoredTokenResults;
            recovery.retire(work.finishedTokenAttempt());
            sendDeferred();
            return 0;
        }
        if (isCaptchaRequired) {
            heldToken = token;
            return work.onChallengeShown();
        }
        sentToken = token;
        send(continuation);
        return 0;
    }
    // A final failure of the current attempt's token (no connectivity, no API, a malformed or invalid
    // answer, rate limited): its result is taken and its credentials retired.
    void onTokenFailed()
    {
        if (!work.onTokenResult() ||
            login_proxy::tokenContinuation(work, hasLoginCredentials, hasSignupCredentials) == login_proxy::TokenKind::kNone) {
            ++ignoredTokenResults;
            recovery.retire(work.finishedTokenAttempt());
            sendDeferred();
            return;
        }
        login_proxy::LoginAttempt attempt;
        bool isUnambiguous = false;
        recovery.onResult(attempt, isUnambiguous);
        hasLoginCredentials = false;
        hasSignupCredentials = false;
        work.onFailed();
    }
    void send(login_proxy::TokenKind kind)
    {
        if (kind == login_proxy::TokenKind::kLogin) {
            ++credentialSends;
            hasLoginCredentials = false;  // sent once, then dropped
        } else {
            ++signupSends;
            hasSignupCredentials = false;
        }
        work.onCredentialsUsed();
    }
    // Engine::continueWithCaptchaImpl, the sender a fake.
    bool answerCaptcha(uint64_t challengeId)
    {
        return login_proxy::answerCaptcha(work, challengeId, hasLoginCredentials, hasSignupCredentials,
                                          [this]() {
                                              ++credentialSends;
                                              sentToken = heldToken;
                                              hasLoginCredentials = false;
                                          },
                                          [this]() {
                                              ++signupSends;
                                              sentToken = heldToken;
                                              hasSignupCredentials = false;
                                          });
    }
    // Engine::cancelLoginWork (LoginWork::cancel(), the recovery's reset included, then the pointers)
    // and, for a session that was logged in, wsnet's logout (which drops the requests in flight).
    void logout(bool isLoggedIn = false)
    {
        work.cancel();
        hasLoginCredentials = false;
        hasSignupCredentials = false;
        if (isLoggedIn) {
            work.onTokenRequestsDropped();
        }
    }
};
} // namespace

void TestProxySettings::testEarlyProxyCorrectionRetriesOnce()
{
    // The user fixes the proxy before the blocked result arrives: the retry goes when it arrives.
    FakeLoginEngine e;
    e.startSession();
    e.onProxyChanged(true);  // nothing pending yet
    QCOMPARE(e.sessionLoginsSent, 1);
    e.onBlockedResult();
    QCOMPARE(e.sessionLoginsSent, 2);
    QVERIFY(!e.recovery.isPending());
    // Consumed once: a later settings change sends nothing more.
    e.onProxyChanged(true);
    QCOMPARE(e.sessionLoginsSent, 2);
    // Fixed only after the result: the retry goes with the fix, once.
    FakeLoginEngine late;
    late.startSession();
    late.onBlockedResult();
    QCOMPARE(late.sessionLoginsSent, 1);
    QVERIFY(late.recovery.isPending());
    late.onProxyChanged(true);
    late.onProxyChanged(true);
    QCOMPARE(late.sessionLoginsSent, 2);
    // The retry blocked as well (the proxy turned invalid again): not made again.
    FakeLoginEngine again;
    again.startSession();
    again.isProxyUsable = true;
    again.onBlockedResult();
    QCOMPARE(again.sessionLoginsSent, 2);
    again.isProxyUsable = false;
    again.onBlockedResult();  // the retry's own result, judged by the proxy it started with
    again.onProxyChanged(true);
    QCOMPARE(again.sessionLoginsSent, 2);
}

void TestProxySettings::testObsoleteCredentialCallbacksAreDiscarded()
{
    // Overlapping: a session login blocked, a credentials login still waiting for its token. The
    // ambiguous blocked result keeps the newer attempt's credentials; its token result sends them once.
    FakeLoginEngine e;
    e.startSession();
    e.startCredentials();
    e.onBlockedResult();  // two in flight: ambiguous
    QVERIFY(e.hasLoginCredentials);
    e.onTokenResult();
    QCOMPARE(e.credentialSends, 1);
    e.onTokenResult();  // a late duplicate: nothing held, nothing sent
    QCOMPARE(e.credentialSends, 1);
    QCOMPARE(e.ignoredTokenResults, 1);
    // The credentials attempt itself blocked (unambiguous): dropped, and its late token result (or a
    // captcha left unanswered) sends nothing. The user sends them again.
    FakeLoginEngine c;
    c.startCredentials();
    c.onBlockedResult();
    QVERIFY(!c.hasLoginCredentials);
    c.onTokenResult();
    QCOMPARE(c.credentialSends, 0);
    QVERIFY(!c.recovery.isPending());
    c.onProxyChanged(true);
    QCOMPARE(c.credentialSends, 0);
    QCOMPARE(c.sessionLoginsSent, 0);
    // Logout while a credentials attempt waits (captcha abandoned): the late token result is discarded.
    FakeLoginEngine l;
    l.startCredentials();
    l.logout();
    l.onTokenResult();
    QCOMPARE(l.credentialSends, 0);
    QCOMPARE(l.ignoredTokenResults, 1);
    QVERIFY(!login_proxy::hasCredentialsForToken(false, false));
    login_proxy::LoginAttempt session;
    session.kind = login_proxy::LoginKind::kSession;
    login_proxy::LoginAttempt credentials;
    credentials.kind = login_proxy::LoginKind::kCredentials;
    QVERIFY(login_proxy::shouldDropCredentialsOnBlocked(credentials, true));
    QVERIFY(!login_proxy::shouldDropCredentialsOnBlocked(credentials, false));
    QVERIFY(!login_proxy::shouldDropCredentialsOnBlocked(session, true));
}

void TestProxySettings::testStaleCaptchaCannotConsumeNewLogin()
{
    // Login A gets a captcha; the user logs out.
    FakeLoginEngine e;
    e.startCredentials();
    const uint64_t challengeA = e.onTokenResult(true);
    QVERIFY(challengeA != 0);
    e.logout();
    // A late answer to A's challenge: nothing is sent.
    QVERIFY(!e.answerCaptcha(challengeA));
    QCOMPARE(e.credentialSends, 0);
    // Login B starts and waits for its token; the late answer to A arrives again.
    e.startCredentials();
    QVERIFY(!e.answerCaptcha(challengeA));
    QCOMPARE(e.credentialSends, 0);
    QVERIFY(e.hasLoginCredentials);  // B's credentials stay
    // An answer with no challenge open (B is waiting for its token) is not taken either.
    QVERIFY(!e.answerCaptcha(0));
    QVERIFY(!e.answerCaptcha(challengeA + 1));
    // B gets its own challenge: A's answer is still stale; B's answer is sent, once.
    const uint64_t challengeB = e.onTokenResult(true);
    QVERIFY(challengeB != 0 && challengeB != challengeA);
    QVERIFY(!e.answerCaptcha(challengeA));
    QCOMPARE(e.credentialSends, 0);
    QVERIFY(e.answerCaptcha(challengeB));
    QCOMPARE(e.credentialSends, 1);
    QVERIFY(!e.answerCaptcha(challengeB));
    QCOMPARE(e.credentialSends, 1);
    // A newer challenge for the same attempt replaces the one shown before.
    FakeLoginEngine f;
    f.startCredentials();
    const uint64_t first = f.onTokenResult(true);
    f.work.requestToken(login_proxy::TokenKind::kLogin);  // the token asked for again
    const uint64_t second = f.onTokenResult(true);
    QVERIFY(!f.answerCaptcha(first));
    QVERIFY(f.answerCaptcha(second));
    QCOMPARE(f.credentialSends, 1);
    // The once-only session retry is kept after a logout that ended a captcha.
    FakeLoginEngine h;
    h.startCredentials();
    QVERIFY(h.onTokenResult(true) != 0);
    h.logout();
    h.startSession();
    h.onBlockedResult();
    h.onProxyChanged(true);
    QCOMPARE(h.sessionLoginsSent, 2);
    h.onProxyChanged(true);
    QCOMPARE(h.sessionLoginsSent, 2);
}

void TestProxySettings::testTokenRequestsGoOneAtATime()
{
    // Login A's token request is in flight; logout (not logged in: wsnet keeps it); login B.
    FakeLoginEngine e;
    e.startCredentials();
    QCOMPARE(e.tokenRequestsSent, 1);
    e.logout();
    e.startCredentials();
    QCOMPARE(e.tokenRequestsSent, 1);  // B's waits: wsnet takes one at a time
    // A's result arrives: ignored (it is not B's), and B's request goes now.
    QCOMPARE(e.onTokenResult(), uint64_t(0));
    QCOMPARE(e.ignoredTokenResults, 1);
    QCOMPARE(e.credentialSends, 0);
    QVERIFY(e.hasLoginCredentials);
    QCOMPARE(e.tokenRequestsSent, 2);
    // B's result continues B, once.
    e.onTokenResult();
    QCOMPARE(e.credentialSends, 1);
    e.onTokenResult();  // a duplicate: ignored
    QCOMPARE(e.credentialSends, 1);
    // A session that was logged in: wsnet drops what was in flight, so the next request goes at once.
    FakeLoginEngine f;
    f.startCredentials();
    f.logout(true);
    f.startCredentials();
    QCOMPARE(f.tokenRequestsSent, 2);
    // A request left waiting by an attempt that is then logged out is not sent later.
    FakeLoginEngine g;
    g.startCredentials();
    g.logout();
    g.startCredentials();
    g.logout();
    g.onTokenResult();
    QCOMPARE(g.tokenRequestsSent, 1);
    QCOMPARE(g.credentialSends, 0);
}

void TestProxySettings::testFailedLoginThenSignupUsesSignupCredentials()
{
    // Review round 5, 3. A login whose token fails (no connectivity); the user goes back and signs up;
    // the signup's challenge is answered: the signup goes out, not the login.
    FakeLoginEngine e;
    e.startCredentials();
    e.onTokenFailed();
    QVERIFY(!e.hasLoginCredentials);  // retired with the failure
    e.startSignup();
    QCOMPARE(e.tokenRequestsSent, 2);
    const uint64_t challenge = e.onTokenResult(true, "signup-token");
    QVERIFY(challenge != 0);
    QVERIFY(e.answerCaptcha(challenge));
    QCOMPARE(e.credentialSends, 0);
    QCOMPARE(e.signupSends, 1);
    QCOMPARE(e.sentToken, std::string("signup-token"));
    QVERIFY(!e.answerCaptcha(challenge));  // once
    QCOMPARE(e.signupSends, 1);
    // Without a captcha: the signup goes out with the token just received.
    FakeLoginEngine n;
    n.startCredentials();
    n.onTokenFailed();
    n.startSignup();
    n.onTokenResult(false, "fresh-token");
    QCOMPARE(n.credentialSends, 0);
    QCOMPARE(n.signupSends, 1);
    QCOMPARE(n.sentToken, std::string("fresh-token"));
    // The reverse: a signup that failed, then a login, with and without a captcha.
    FakeLoginEngine r;
    r.startSignup();
    r.onTokenFailed();
    r.startCredentials();
    const uint64_t loginChallenge = r.onTokenResult(true, "login-token");
    QVERIFY(r.answerCaptcha(loginChallenge));
    QCOMPARE(r.credentialSends, 1);
    QCOMPARE(r.signupSends, 0);
    FakeLoginEngine q;
    q.startSignup();
    q.onTokenFailed();
    q.startCredentials();
    q.onTokenResult();
    QCOMPARE(q.credentialSends, 1);
    QCOMPARE(q.signupSends, 0);
    // A replacement before the first attempt's token returned: only the newer kind's credentials are
    // held, and the first result (the login's) continues nothing.
    FakeLoginEngine o;
    o.startCredentials();
    o.startSignup();
    QVERIFY(!o.hasLoginCredentials && o.hasSignupCredentials);
    QCOMPARE(o.onTokenResult(true), uint64_t(0));  // the login's token: ignored, the signup's request goes
    QCOMPARE(o.ignoredTokenResults, 1);
    QCOMPARE(o.tokenRequestsSent, 2);
    const uint64_t signupChallenge = o.onTokenResult(true);
    QVERIFY(o.answerCaptcha(signupChallenge));
    QCOMPARE(o.credentialSends, 0);
    QCOMPARE(o.signupSends, 1);
    // The policy itself: a token result continues the attempt's own kind only.
    login_proxy::SessionLoginRecovery recovery;
    login_proxy::LoginWork work(recovery);
    work.begin(login_proxy::TokenKind::kSignup);
    QVERIFY(login_proxy::tokenContinuation(work, true, false) == login_proxy::TokenKind::kNone);
    QVERIFY(login_proxy::tokenContinuation(work, true, true) == login_proxy::TokenKind::kSignup);
    work.onFailed();
    QVERIFY(login_proxy::tokenContinuation(work, true, true) == login_proxy::TokenKind::kNone);
}

void TestProxySettings::testDiscardedTokenAttemptLeavesTheQueue()
{
    // Review round 5, 3. A login is replaced while its token request is in flight; its result arrives
    // and is discarded. Its attempt leaves the queue: a session login after it is attributed alone
    // (unambiguous), so its once-only retry is kept.
    FakeLoginEngine e;
    e.startCredentials();            // attempt 1 in flight
    e.logout();                      // not logged in: wsnet keeps the request (the queue is reset)
    e.startCredentials();            // waits for 1's result
    e.onTokenResult();               // 1's result: discarded; the new request goes (attempt 2)
    QCOMPARE(e.ignoredTokenResults, 1);
    QCOMPARE(e.recovery.inFlight(), size_t(1));
    e.onTokenResult();               // 2 continues: its login is sent and stays in flight
    QCOMPARE(e.credentialSends, 1);
    // A replaced attempt still queued: retired by the discarded result.
    FakeLoginEngine f;
    f.startCredentials();            // attempt 1
    f.startSignup();                 // waits
    QCOMPARE(f.recovery.inFlight(), size_t(1));
    f.onTokenResult();               // 1's result: discarded and retired; the signup's request goes
    QCOMPARE(f.recovery.inFlight(), size_t(1));  // only the signup's
    f.onTokenFailed();               // the signup's final failure takes its own attempt
    QCOMPARE(f.recovery.inFlight(), size_t(0));
    f.startSession();
    f.onBlockedResult();             // alone: unambiguous, so the retry is kept
    QVERIFY(f.recovery.isPending());
    f.onProxyChanged(true);
    QCOMPARE(f.sessionLoginsSent, 2);
    // Retiring an attempt that already left is a no-op.
    QVERIFY(!f.recovery.retire(12345));
}

void TestProxySettings::testLogoutInvalidatesPendingLoginWork()
{
    // A login waiting for connectivity, logged out: its completion (connectivity back) is stale.
    login_proxy::SessionLoginRecovery recovery;
    login_proxy::LoginWork work(recovery);
    const uint64_t waiting = work.begin(login_proxy::TokenKind::kLogin);
    QVERIFY(work.isCurrent(waiting) && work.isHeld());
    recovery.onLoginStarted(login_proxy::LoginKind::kSession, true);
    LoginAttemptSink::block(recovery);
    QVERIFY(recovery.isPending());
    work.cancel();
    QVERIFY(!work.isCurrent(waiting));
    QVERIFY(!work.isHeld());               // the credentials are dropped
    QVERIFY(!recovery.isPending());        // the session retry is forgotten
    QCOMPARE(recovery.inFlight(), size_t(0));
    QVERIFY(!recovery.takeRetry(true, true, false));
    // A token or captcha completion without a generation: nothing held, nothing sent.
    QVERIFY(!login_proxy::hasCredentialsForToken(work.isHeld(), false));
    // A new attempt started before the old completion arrives: the old one stays stale.
    const uint64_t fresh = work.begin(login_proxy::TokenKind::kLogin);
    QVERIFY(!work.isCurrent(waiting));
    QVERIFY(work.isCurrent(fresh));
    // Its credentials sent: a late duplicate completion of it is stale too.
    work.onCredentialsUsed();
    QVERIFY(!work.isCurrent(fresh));
    // The once-only session retry still works after a logout.
    recovery.onLoginStarted(login_proxy::LoginKind::kSession, true);
    LoginAttemptSink::block(recovery);
    QVERIFY(recovery.takeRetry(true, true, false));
    QVERIFY(!recovery.takeRetry(true, true, false));
    // Through the fake engine: logout while a credentials attempt waits, then a late token.
    FakeLoginEngine e;
    e.startCredentials();
    e.logout();
    QVERIFY(!e.hasLoginCredentials);
    e.onTokenResult();
    QCOMPARE(e.credentialSends, 0);
}

#ifdef CLI_ONLY
namespace {
void writeProxyIni(QSettings &ini, const QString &mode, const QString &address, int port)
{
    ini.setValue("ProxyMode", mode);
    ini.setValue("ProxyAddress", address);
    ini.setValue("ProxyPort", port);
    ini.setValue("ProxyUsername", "");
    ini.setValue("ProxyPassword", "");
}
} // namespace

void TestProxySettings::testIniValidEditApplied()
{
    QTemporaryDir dir;
    QSettings ini(dir.filePath("cli.conf"), QSettings::IniFormat);
    writeProxyIni(ini, "SOCKS", "127.0.0.1", 2080);
    types::ProxySettings ps = make(PROXY_OPTION_HTTP, "10.0.0.1", 3128);
    ps.fromIni(ini);
    QCOMPARE(ps.option(), PROXY_OPTION_SOCKS);
    QCOMPARE(ps.address(), QString("127.0.0.1"));
    QCOMPARE(ps.getPort(), 2080u);
}

void TestProxySettings::testIniInvalidEditKeepsPrevious()
{
    QTemporaryDir dir;
    QSettings ini(dir.filePath("cli.conf"), QSettings::IniFormat);
    const types::ProxySettings previous = make(PROXY_OPTION_HTTP, "10.0.0.1", 3128);

    writeProxyIni(ini, "SOCKS", "proxy.example.com", 2080);
    types::ProxySettings badAddress = previous;
    badAddress.fromIni(ini);
    QVERIFY(badAddress == previous);

    writeProxyIni(ini, "HTTP", "127.0.0.1", 70000);
    types::ProxySettings badPort = previous;
    badPort.fromIni(ini);
    QVERIFY(badPort == previous);
}

void TestProxySettings::testIniModeSpellings()
{
    using types::ProxySettings;
    QCOMPARE(ProxySettings::proxyModeFromIni("SOCKS5"), std::optional<PROXY_OPTION>(PROXY_OPTION_SOCKS));
    QCOMPARE(ProxySettings::proxyModeFromIni("socks5"), std::optional<PROXY_OPTION>(PROXY_OPTION_SOCKS));
    QCOMPARE(ProxySettings::proxyModeFromIni("SOCKS"), std::optional<PROXY_OPTION>(PROXY_OPTION_SOCKS));
    QCOMPARE(ProxySettings::proxyModeFromIni(" Http "), std::optional<PROXY_OPTION>(PROXY_OPTION_HTTP));
    QCOMPARE(ProxySettings::proxyModeFromIni("None"), std::optional<PROXY_OPTION>(PROXY_OPTION_NONE));
    QCOMPARE(ProxySettings::proxyModeFromIni(""), std::optional<PROXY_OPTION>(PROXY_OPTION_NONE));
    QCOMPARE(ProxySettings::proxyModeFromIni("Auto-detect"), std::optional<PROXY_OPTION>(PROXY_OPTION_AUTODETECT));
    QVERIFY(!ProxySettings::proxyModeFromIni("SOCKS4").has_value());
    QVERIFY(!ProxySettings::proxyModeFromIni("socks 5").has_value());

    QTemporaryDir dir;
    QSettings ini(dir.filePath("cli.conf"), QSettings::IniFormat);
    writeProxyIni(ini, "SOCKS5", "127.0.0.1", 2080);
    types::ProxySettings ps;
    ps.fromIni(ini);
    QCOMPARE(ps.option(), PROXY_OPTION_SOCKS);
    QVERIFY(ps.isValid());
}

void TestProxySettings::testIniInvalidEditFromNoneFailsClosed()
{
    // First start (defaults) or a previous "none": an invalid proxy selection is kept and blocks.
    QTemporaryDir dir;
    QSettings ini(dir.filePath("cli.conf"), QSettings::IniFormat);
    writeProxyIni(ini, "SOCKS5", "proxy.example.com", 2080);
    types::ProxySettings ps;
    ps.fromIni(ini);
    ps.validate();
    verifyKeptAndBlocked(ps, PROXY_OPTION_SOCKS, types::ProxySettings::Validity::kInvalidAddress);

    writeProxyIni(ini, "HTTP", "127.0.0.1", 0);
    types::ProxySettings badPort;
    badPort.fromIni(ini);
    verifyKeptAndBlocked(badPort, PROXY_OPTION_HTTP, types::ProxySettings::Validity::kInvalidPort);

    // a previous selection that was itself invalid is replaced, still blocked
    types::ProxySettings previousInvalid = make(PROXY_OPTION_SOCKS, "nope", 1);
    writeProxyIni(ini, "HTTP", "also-nope", 3128);
    previousInvalid.fromIni(ini);
    verifyKeptAndBlocked(previousInvalid, PROXY_OPTION_HTTP, types::ProxySettings::Validity::kInvalidAddress);
}

void TestProxySettings::testIniUnknownModeFailsClosed()
{
    QTemporaryDir dir;
    QSettings ini(dir.filePath("cli.conf"), QSettings::IniFormat);
    writeProxyIni(ini, "SOCKS4", "127.0.0.1", 2080);

    types::ProxySettings fromNone;
    fromNone.fromIni(ini);
    QVERIFY(fromNone.isProxyEnabled());
    QVERIFY(!fromNone.isValid());
    QCOMPARE(fromNone.curlAddress(), types::ProxySettings::kBlockedCurlAddress);

    // a valid proxy already in place stays
    const types::ProxySettings previous = make(PROXY_OPTION_SOCKS, "127.0.0.1", 2080);
    types::ProxySettings kept = previous;
    kept.fromIni(ini);
    QVERIFY(kept == previous);
}

void TestProxySettings::testIniRemovingTheProxyIsApplied()
{
    // turning the proxy off on purpose is not an invalid edit
    QTemporaryDir dir;
    QSettings ini(dir.filePath("cli.conf"), QSettings::IniFormat);
    writeProxyIni(ini, "None", "", 0);
    types::ProxySettings ps = make(PROXY_OPTION_SOCKS, "127.0.0.1", 2080);
    ps.fromIni(ini);
    QCOMPARE(ps.option(), PROXY_OPTION_NONE);
}

void TestProxySettings::testIniRoundTrip()
{
    QTemporaryDir dir;
    QSettings ini(dir.filePath("cli.conf"), QSettings::IniFormat);
    const types::ProxySettings saved = make(PROXY_OPTION_SOCKS, "127.0.0.1", 2080, "user", "pass");
    saved.toIni(ini);
    types::ProxySettings loaded;
    loaded.fromIni(ini);
    QVERIFY(loaded == saved);
}
#endif

void TestProxySettings::testSavedSessionIsRetriedUntilServerConfirms()
{
    // Phase 2.1 F3 (R11): the app started from a saved session, so the account was shown at once
    // (the engine's logged-in state) before the server answered; the proxy blocked that session login.
    // The retry is refused only once the server confirmed the session, not because it was shown.
    login_proxy::SessionConfirmation confirmation;
    QVERIFY(!confirmation.isConfirmed());
    login_proxy::SessionLoginRecovery recovery;
    blockOne(recovery, login_proxy::LoginKind::kSession, true);
    QVERIFY(recovery.takeRetry(true, true, confirmation.isConfirmed()));
    QVERIFY(!recovery.takeRetry(true, true, confirmation.isConfirmed()));  // once

    // Confirmed by the server: nothing to retry.
    confirmation.onServerConfirmed();
    login_proxy::SessionLoginRecovery confirmed;
    blockOne(confirmed, login_proxy::LoginKind::kSession, true);
    QVERIFY(!confirmed.takeRetry(true, true, confirmation.isConfirmed()));
    // A logout ends the confirmation (the next session is unconfirmed until the server answers).
    confirmation.onLogout();
    QVERIFY(!confirmation.isConfirmed());
}

void TestProxySettings::testUnreachableProxyRetriedOnceWhenItAnswers()
{
    // Phase 2.1 (Throne stopped at boot): a valid proxy that does not answer.
    login_proxy::SessionLoginRecovery recovery;
    unreachableOne(recovery, login_proxy::LoginKind::kSession);
    QVERIFY(recovery.isPending());
    QVERIFY(recovery.isWaitingForReachable());
    // Not while it still does not answer, however often checked.
    for (int i = 0; i < 5; ++i) {
        QVERIFY(!recovery.takeRetry(true, true, false, false));
    }
    QVERIFY(recovery.isWaitingForReachable());
    // It answers: exactly one session login, and the checks stop.
    QVERIFY(recovery.takeRetry(true, true, false, true));
    QVERIFY(!recovery.isWaitingForReachable());
    QVERIFY(!recovery.takeRetry(true, true, false, true));
    // That retry fails the same way: not made a second time.
    unreachableOne(recovery, login_proxy::LoginKind::kSession, true);
    QVERIFY(!recovery.isPending());
    QVERIFY(!recovery.isWaitingForReachable());

    // The user changes the proxy settings meanwhile: the new ones are tried once, at once.
    login_proxy::SessionLoginRecovery changed;
    unreachableOne(changed, login_proxy::LoginKind::kSession);
    changed.onProxySettingsChanged();
    QVERIFY(!changed.isWaitingForReachable());
    QVERIFY(!changed.takeRetry(false, true, false, false));  // the new settings invalid: still waits
    QVERIFY(changed.takeRetry(true, true, false, false));
    QVERIFY(!changed.takeRetry(true, true, false, true));

    // Logout, or a login of the user's own: no retry, no more checks.
    login_proxy::SessionLoginRecovery loggedOut;
    unreachableOne(loggedOut, login_proxy::LoginKind::kSession);
    loggedOut.onLogout();
    QVERIFY(!loggedOut.isWaitingForReachable());
    QVERIFY(!loggedOut.takeRetry(true, true, false, true));
    login_proxy::SessionLoginRecovery replaced;
    unreachableOne(replaced, login_proxy::LoginKind::kSession);
    replaced.onLoginStarted(login_proxy::LoginKind::kCredentials, false);
    QVERIFY(!replaced.isWaitingForReachable());
    QVERIFY(!replaced.takeRetry(true, true, false, true));
    // Confirmed by the server meanwhile, or no saved session: nothing is sent.
    login_proxy::SessionLoginRecovery confirmed;
    unreachableOne(confirmed, login_proxy::LoginKind::kSession);
    QVERIFY(!confirmed.takeRetry(true, true, true, true));
    login_proxy::SessionLoginRecovery noHash;
    unreachableOne(noHash, login_proxy::LoginKind::kSession);
    QVERIFY(!noHash.takeRetry(true, false, false, true));
}

void TestProxySettings::testUnreachableProxyRetryEligibility()
{
    // Credentials (also 2FA) and signup are never sent again automatically.
    login_proxy::SessionLoginRecovery credentials;
    unreachableOne(credentials, login_proxy::LoginKind::kCredentials);
    QVERIFY(!credentials.isPending());
    QVERIFY(!credentials.takeRetry(true, true, false, true));

    // An ambiguous result (two logins in flight) makes no retry.
    login_proxy::SessionLoginRecovery ambiguous;
    ambiguous.onLoginStarted(login_proxy::LoginKind::kSession, false);
    ambiguous.onLoginStarted(login_proxy::LoginKind::kSession, false);
    login_proxy::LoginAttempt attempt;
    bool isUnambiguous = true;
    QVERIFY(ambiguous.onResult(attempt, isUnambiguous));
    QVERIFY(!isUnambiguous);
    ambiguous.onProxyUnreachable(attempt, isUnambiguous);
    QVERIFY(!ambiguous.isPending());

    // An attempt that started with an invalid proxy is the "blocked" case, not this one.
    login_proxy::SessionLoginRecovery blockedStart;
    blockedStart.onLoginStarted(login_proxy::LoginKind::kSession, true);
    QVERIFY(blockedStart.onResult(attempt, isUnambiguous));
    blockedStart.onProxyUnreachable(attempt, isUnambiguous);
    QVERIFY(!blockedStart.isPending());

    // Only a confirmed failure is reported as the proxy's: an answering proxy, or one not checked,
    // keeps the result as before (certificate errors still reach the SSL prompt).
    QVERIFY(login_proxy::isProxyUnreachableConfirmed(login_proxy::ProxyReachability::kUnreachable));
    QVERIFY(!login_proxy::isProxyUnreachableConfirmed(login_proxy::ProxyReachability::kReachable));
    QVERIFY(!login_proxy::isProxyUnreachableConfirmed(login_proxy::ProxyReachability::kNotChecked));
}

void TestProxySettings::testProxyCheckAddress()
{
    using login_proxy::proxyCheckAddress;
    QCOMPARE(proxyCheckAddress(true, true, "127.0.0.1", true), std::string("127.0.0.1"));
    QCOMPARE(proxyCheckAddress(true, true, "192.0.2.7", true), std::string("192.0.2.7"));
    QCOMPARE(proxyCheckAddress(true, true, "LocalHost", false), std::string("127.0.0.1"));
    // A host name is not resolved for the check (no direct DNS lookup): not checked.
    QCOMPARE(proxyCheckAddress(true, true, "proxy.example.com", false), std::string());
    // No proxy, or an invalid one (the "blocked" case): not checked.
    QCOMPARE(proxyCheckAddress(false, true, "127.0.0.1", true), std::string());
    QCOMPARE(proxyCheckAddress(true, false, "127.0.0.1", true), std::string());
}

namespace {
using AnswerAction = login_proxy::AnswerDecision::Action;
// One session login that fails although the proxy answers.
login_proxy::AnswerDecision failSessionLogin(login_proxy::SessionLoginRecovery &recovery, bool *isRetry = nullptr)
{
    recovery.onLoginStarted(login_proxy::LoginKind::kSession, false);
    login_proxy::LoginAttempt attempt;
    bool isUnambiguous = false;
    recovery.onResult(attempt, isUnambiguous);
    if (isRetry) {
        *isRetry = attempt.isRetry;
    }
    return recovery.onProxyAnswers(attempt, isUnambiguous);
}
} // namespace

void TestProxySettings::testSessionLoginRetriedWhileProxyAnswers()
{
    // T0 R3: Throne's port was closed for the login and open for the check. Three more tries, then a
    // connectivity error, never the SSL question.
    login_proxy::SessionLoginRecovery recovery;
    int expectedRetry = 0;
    for (int wait : {3000, 10000, 30000}) {
        bool isRetry = false;
        const login_proxy::AnswerDecision decision = failSessionLogin(recovery, &isRetry);
        QCOMPARE(isRetry, expectedRetry++ > 0);  // the retries reset the API failover first
        QVERIFY(decision.action == AnswerAction::kRetryLater);
        QCOMPARE(decision.waitMs, wait);
        QVERIFY(!recovery.isWaitingForReachable());  // no polling
        // not before the wait is over, and not without a saved session or with a confirmed one
        QVERIFY(!recovery.takeRetry(true, true, false));
        QVERIFY(!recovery.takeRetry(true, true, false, true));
        QVERIFY(!recovery.takeRetry(true, false, false, true, true));
        QVERIFY(!recovery.takeRetry(true, true, true, true, true));
        QVERIFY(recovery.takeRetry(true, true, false, true, true));
        QVERIFY(!recovery.takeRetry(true, true, false, true, true));
    }
    QVERIFY(failSessionLogin(recovery).action == AnswerAction::kReportNoApiConnectivity);
    QVERIFY(!recovery.isPending());
    QVERIFY(!recovery.takeRetry(true, true, false, true, true));
    // A new login (after a connection, or the user's) has its own three.
    QCOMPARE(failSessionLogin(recovery).waitMs, 3000);
}

void TestProxySettings::testTimedLoginRetriesEnd()
{
    // Logout, another login and a change of the proxy end the wait: the timer finds another epoch.
    for (int by = 0; by < 3; ++by) {
        login_proxy::SessionLoginRecovery recovery;
        failSessionLogin(recovery);
        QVERIFY(recovery.takeRetry(true, true, false, true, true));
        QCOMPARE(failSessionLogin(recovery).waitMs, 10000);
        const uint64_t epoch = recovery.epoch();
        if (by == 0) {
            recovery.onLogout();
            QVERIFY(!recovery.takeRetry(true, true, false, true, true));
        } else if (by == 1) {
            recovery.onLoginStarted(login_proxy::LoginKind::kCredentials, false);
            QVERIFY(!recovery.takeRetry(true, true, false, true, true));
        } else {
            recovery.onProxySettingsChanged();
            QVERIFY(recovery.takeRetry(true, true, false));  // the new settings are tried at once
        }
        QVERIFY(epoch != recovery.epoch());
        if (by != 1) {
            QCOMPARE(failSessionLogin(recovery).waitMs, 3000);
        }
    }
}

void TestProxySettings::testTimedLoginRetryFindsProxyClosed()
{
    // The proxy is closed again at a timed retry: the poll takes over, the count goes on.
    login_proxy::SessionLoginRecovery recovery;
    QCOMPARE(failSessionLogin(recovery).waitMs, 3000);
    for (int wait : {10000, 30000}) {
        QVERIFY(recovery.takeRetry(true, true, false, true, true));
        recovery.onLoginStarted(login_proxy::LoginKind::kSession, false);
        login_proxy::LoginAttempt attempt;
        bool isUnambiguous = false;
        QVERIFY(recovery.onResult(attempt, isUnambiguous));
        QVERIFY(attempt.isRetry);
        recovery.onProxyUnreachable(attempt, isUnambiguous);
        QVERIFY(recovery.isWaitingForReachable());
        QVERIFY(!recovery.takeRetry(true, true, false, false, true));  // closed still
        QVERIFY(recovery.takeRetry(true, true, false, true));          // the poll found it open
        QCOMPARE(failSessionLogin(recovery).waitMs, wait);
    }
    QVERIFY(recovery.takeRetry(true, true, false, true, true));
    QVERIFY(failSessionLogin(recovery).action == AnswerAction::kReportNoApiConnectivity);
}

// Build #43: Engine::endLoginBeforeProxyChange. Whatever a login or signup is doing when the proxy settings
// change, it ends, and nothing of it is sent afterwards; the user's next attempt is a new one.
void TestProxySettings::testLoginEndsWhenTheProxyChanges()
{
    // dropsRequests: wsnet's cancelLogin found something of the login (it knows it from the token request on).
    const auto change = [](FakeLoginEngine &e, bool dropsRequests) {
        if (!login_proxy::isLoginEndedByProxyChange(dropsRequests, e.work.isHeld(), e.work.isTokenRequestInFlight())) {
            return false;
        }
        if (dropsRequests) {
            e.work.onTokenRequestsDropped();
        }
        e.work.cancel();
        e.hasLoginCredentials = e.hasSignupCredentials = false;
        return true;
    };
    for (bool isSignup : {false, true}) {
        const auto start = [isSignup](FakeLoginEngine &e) { isSignup ? e.startSignup() : e.startCredentials(); };
        const auto sends = [](const FakeLoginEngine &e) { return e.credentialSends + e.signupSends; };
        {
            FakeLoginEngine e;  // the token request is under way; its result was on the way already
            e.isProxyUsable = true;
            start(e);
            QVERIFY(change(e, true));
            e.onTokenResult();
            QCOMPARE(sends(e), 0);
            QCOMPARE(e.tokenRequestsSent, 1);
            QCOMPARE(e.recovery.inFlight(), size_t(0));
            start(e);  // the user's next attempt is sent at once and continues
            QCOMPARE(e.tokenRequestsSent, 2);
            e.onTokenResult();
            QCOMPARE(sends(e), 1);
        }
        {
            FakeLoginEngine e;  // a captcha is shown: its answer sends nothing any more
            e.isProxyUsable = true;
            start(e);
            const uint64_t challenge = e.onTokenResult(true);
            QVERIFY(challenge != 0);
            QVERIFY(change(e, true));
            QVERIFY(!e.work.takeChallenge(challenge));
            QCOMPARE(sends(e), 0);
        }
        {
            FakeLoginEngine e;  // the login itself is sent, wsnet has it
            e.isProxyUsable = true;
            start(e);
            e.onTokenResult();
            QVERIFY(change(e, true));
            QCOMPARE(e.recovery.inFlight(), size_t(0));
            QCOMPARE(e.recovery.isPending(), false);
        }
        {
            FakeLoginEngine e;  // its result is already on the way: that stands
            e.isProxyUsable = true;
            start(e);
            e.onTokenResult();
            QVERIFY(!change(e, false));
            QCOMPARE(e.recovery.inFlight(), size_t(1));
        }
        {
            FakeLoginEngine e;  // the token's final result is on the way
            e.isProxyUsable = true;
            start(e);
            QVERIFY(!change(e, false));
        }
    }
    {
        FakeLoginEngine e;  // waiting for the network, nothing sent yet: it would go out with the new settings
        e.isProxyUsable = true;
        e.hasLoginCredentials = true;
        const uint64_t generation = e.work.begin(login_proxy::TokenKind::kLogin);
        QVERIFY(change(e, false));
        QVERIFY(!e.work.isCurrent(generation));
        QCOMPARE(e.tokenRequestsSent, 0);
    }
    {
        FakeLoginEngine e;  // no login: a saved session's request is not one, and keeps its own rules
        e.isProxyUsable = true;
        e.startSession();
        QVERIFY(!change(e, false));
        QCOMPARE(e.recovery.inFlight(), size_t(1));
    }
}

void TestProxySettings::testLoginErrorsFitTheWindow()
{
    for (const char *text : {login_proxy::kProxyInvalidMessage, login_proxy::kProxyUnreachableMessage,
                             login_proxy::kProxyNoApiMessage, login_proxy::kProxyChangedMessage}) {
        QVERIFY(QString(text).size() <= 90);
        QVERIFY(QString(text).contains("proxy", Qt::CaseInsensitive));
        QVERIFY(!QString(text).contains("password", Qt::CaseInsensitive));  // never taken for wrong credentials
    }
}

void TestProxySettings::testCredentialsNeverRetriedWhileProxyAnswers()
{
    login_proxy::LoginAttempt attempt;
    bool isUnambiguous = false;
    {
        login_proxy::SessionLoginRecovery recovery;  // a password, a 2FA code or a signup
        recovery.onLoginStarted(login_proxy::LoginKind::kCredentials, false);
        QVERIFY(recovery.onResult(attempt, isUnambiguous));
        // review of c1c32a43, finding 3: a connection error, not the certificate question
        QVERIFY(recovery.onProxyAnswers(attempt, isUnambiguous).action == AnswerAction::kReportNoApiConnectivity);
        QVERIFY(!recovery.isPending());
    }
    {
        login_proxy::SessionLoginRecovery recovery;  // two in flight: not known whose result it is
        recovery.onLoginStarted(login_proxy::LoginKind::kSession, false);
        recovery.onLoginStarted(login_proxy::LoginKind::kCredentials, false);
        QVERIFY(recovery.onResult(attempt, isUnambiguous));
        QVERIFY(recovery.onProxyAnswers(attempt, isUnambiguous).action == AnswerAction::kReportNoApiConnectivity);
        QVERIFY(!recovery.isPending());
    }
    {
        login_proxy::SessionLoginRecovery recovery;  // started with an invalid proxy
        recovery.onLoginStarted(login_proxy::LoginKind::kSession, true);
        QVERIFY(recovery.onResult(attempt, isUnambiguous));
        QVERIFY(recovery.onProxyAnswers(attempt, isUnambiguous).action == AnswerAction::kReportNoApiConnectivity);
        QVERIFY(!recovery.isPending());
    }
}

QTEST_MAIN(TestProxySettings)

namespace {
// The engine's session-retry flow around SessionLoginRecovery (Engine::retryBlockedSessionLogin,
// loginImpl, the deferred login on network return, VPN connect or disconnect), counting the session
// requests sent. Review of a6ffaec0, F3 finding 4.
struct RetryFlow
{
    login_proxy::SessionLoginRecovery recovery;
    bool isOnline = true;
    bool isDeferred = false;  // Engine::tryLoginNextConnectOrDisconnect_
    int sessionRequests = 0;
    login_proxy::LoginAttempt lastSent;

    void send()
    {
        lastSent = recovery.onLoginStarted(login_proxy::LoginKind::kSession, false);
        ++sessionRequests;
    }
    void retry(bool isProxyReachable)
    {
        if (!recovery.takeRetry(true, true, false, isProxyReachable)) {
            return;
        }
        if (isOnline) {
            send();
        } else {
            isDeferred = true;
        }
    }
    // Network return, VPN connected or disconnected: the deferred session login is sent.
    void dispatchDeferred()
    {
        if (isDeferred) {
            isDeferred = false;
            send();
        }
    }
    // The last request failed because the proxy did not answer (confirmed by the check).
    void failUnreachable()
    {
        login_proxy::LoginAttempt attempt;
        bool isUnambiguous = false;
        QVERIFY(recovery.onResult(attempt, isUnambiguous));
        recovery.onProxyUnreachable(attempt, isUnambiguous);
    }
};
} // namespace

void TestProxySettings::testRetryKeepsItsIdentityWhileOffline()
{
    // The reviewer's sequence: an unreachable-proxy failure, the proxy corrected while offline, the
    // network returns, and the retry fails the same way. One request after the correction, not two.
    for (int trigger = 0; trigger < 3; ++trigger) {  // network return, VPN connect, VPN disconnect
        RetryFlow flow;
        flow.send();
        flow.failUnreachable();
        QVERIFY(flow.recovery.isWaitingForReachable());

        flow.isOnline = false;
        flow.recovery.onProxySettingsChanged();
        flow.retry(false);
        QVERIFY(flow.isDeferred);
        QCOMPARE(flow.sessionRequests, 1);
        QVERIFY(flow.recovery.isRetryOutstanding());

        flow.isOnline = true;
        flow.dispatchDeferred();
        QCOMPARE(flow.sessionRequests, 2);
        QVERIFY(flow.lastSent.isRetry);  // still the retry once really sent
        QVERIFY(!flow.recovery.isRetryOutstanding());

        // The retry fails again: nothing more is made, whatever the proxy does next.
        flow.failUnreachable();
        QVERIFY(!flow.recovery.isPending());
        QVERIFY(!flow.recovery.isWaitingForReachable());
        flow.retry(true);
        flow.recovery.onProxySettingsChanged();
        flow.retry(false);
        flow.dispatchDeferred();
        QCOMPARE(flow.sessionRequests, 2);
    }
}

void TestProxySettings::testRetryIdentityCancelledByLogoutOrNewerLogin()
{
    // Logout while the retry waits for the network: it is not the retry any more (and the engine drops
    // the deferred login).
    {
        RetryFlow flow;
        flow.send();
        flow.failUnreachable();
        flow.isOnline = false;
        flow.recovery.onProxySettingsChanged();
        flow.retry(false);
        QVERIFY(flow.recovery.isRetryOutstanding());
        flow.recovery.onLogout();
        flow.isDeferred = false;  // Engine::cancelLoginWork
        QVERIFY(!flow.recovery.isRetryOutstanding());
        flow.isOnline = true;
        flow.dispatchDeferred();
        QCOMPARE(flow.sessionRequests, 1);
        // A later login of the saved session is an ordinary one.
        flow.send();
        QVERIFY(!flow.lastSent.isRetry);
    }
    // A newer login of the user's own replaces it.
    {
        RetryFlow flow;
        flow.send();
        flow.failUnreachable();
        flow.isOnline = false;
        flow.recovery.onProxySettingsChanged();
        flow.retry(false);
        const login_proxy::LoginAttempt own = flow.recovery.onLoginStarted(login_proxy::LoginKind::kCredentials, false);
        QVERIFY(!own.isRetry);
        QVERIFY(!flow.recovery.isRetryOutstanding());
    }
}

void TestProxySettings::testStaleProxyCheckIsIgnored()
{
    // Review of a6ffaec0, F3 finding 5: a periodic check's result counts only for the wait, login
    // generation and proxy it was started for.
    using login_proxy::ProxyCheckTicket;
    login_proxy::SessionLoginRecovery recovery;
    uint64_t generation = 1;
    std::string proxy = "2|127.0.0.1|2080";
    const auto ticket = [&]() {
        ProxyCheckTicket t;
        t.generation = generation;
        t.epoch = recovery.epoch();
        t.proxy = proxy;
        return t;
    };
    unreachableOne(recovery, login_proxy::LoginKind::kSession);
    const ProxyCheckTicket first = ticket();
    QVERIFY(login_proxy::isPollResultCurrent(first, ticket(), recovery.isWaitingForReachable()));

    // Logout and a newer session (a new proxy that never answered) waiting in turn: the earlier
    // session's delayed check must not make its retry.
    recovery.onLogout();
    ++generation;
    proxy = "1|127.0.0.1|3128";
    unreachableOne(recovery, login_proxy::LoginKind::kSession);
    QVERIFY(recovery.isWaitingForReachable());
    QVERIFY(!login_proxy::isPollResultCurrent(first, ticket(), recovery.isWaitingForReachable()));

    // The same proxy and generation, but a newer wait (another login failed meanwhile).
    const ProxyCheckTicket second = ticket();
    recovery.onLoginStarted(login_proxy::LoginKind::kSession, false);
    login_proxy::LoginAttempt attempt;
    bool isUnambiguous = false;
    QVERIFY(recovery.onResult(attempt, isUnambiguous));
    recovery.onProxyUnreachable(attempt, isUnambiguous);
    QVERIFY(!login_proxy::isPollResultCurrent(second, ticket(), recovery.isWaitingForReachable()));

    // The proxy settings change during the check (also to the same values: the epoch moves).
    unreachableOne(recovery, login_proxy::LoginKind::kSession);
    const ProxyCheckTicket third = ticket();
    recovery.onProxySettingsChanged();
    QVERIFY(!login_proxy::isPollResultCurrent(third, ticket(), recovery.isWaitingForReachable()));
    // A different proxy alone, or a different login generation alone, makes it stale as well.
    ProxyCheckTicket otherProxy = third;
    otherProxy.proxy = "2|127.0.0.1|2081";
    QVERIFY(!(otherProxy == third));
    ProxyCheckTicket otherGeneration = third;
    ++otherGeneration.generation;
    QVERIFY(!(otherGeneration == third));

    // Every change of the retry's state moves the epoch on its own.
    login_proxy::SessionLoginRecovery each;
    uint64_t epoch = each.epoch();
    const auto moved = [&]() {
        const bool isMoved = each.epoch() != epoch;
        epoch = each.epoch();
        return isMoved;
    };
    each.onLoginStarted(login_proxy::LoginKind::kSession, true);
    QVERIFY(moved());
    QVERIFY(each.onResult(attempt, isUnambiguous));
    QVERIFY(!moved());  // a result alone changes nothing
    each.onBlocked(attempt, isUnambiguous);
    QVERIFY(moved());
    each.onProxySettingsChanged();
    QVERIFY(moved());
    each.onLogout();
    QVERIFY(moved());
    each.onLoginStarted(login_proxy::LoginKind::kSession, false);
    QVERIFY(moved());
    QVERIFY(each.onResult(attempt, isUnambiguous));
    each.onProxyUnreachable(attempt, isUnambiguous);
    QVERIFY(moved());
    QVERIFY(each.takeRetry(true, true, false, true));
    QVERIFY(moved());
    // A taken retry: its check is over.
    login_proxy::SessionLoginRecovery taken;
    unreachableOne(taken, login_proxy::LoginKind::kSession);
    const uint64_t before = taken.epoch();
    QVERIFY(taken.takeRetry(true, true, false, true));
    QVERIFY(taken.epoch() != before);
    QVERIFY(!login_proxy::isPollResultCurrent(ProxyCheckTicket{1, before, proxy}, ProxyCheckTicket{1, taken.epoch(), proxy},
                                              taken.isWaitingForReachable()));
}

void TestProxySettings::testInitialCheckBoundToLoginAndProxyRevision()
{
    // Review of 65da80a1, F3 finding 3: validity is decided before either result is reported.
    using login_proxy::InitialCheckOutcome;
    using login_proxy::InitialCheckTicket;
    using login_proxy::ProxyReachability;
    const InitialCheckTicket started{3, 7, 10};
    for (const ProxyReachability r : {ProxyReachability::kReachable, ProxyReachability::kUnreachable}) {
        // 127.0.0.1:2080 -> 127.0.0.1:2090 during the check, a credentials-only change, or away and back
        // (each change moves the revision): neither the stale error nor the stale SSL report.
        for (const uint64_t revision : {uint64_t(11), uint64_t(12)}) {
            QVERIFY(login_proxy::initialCheckOutcome(started, InitialCheckTicket{3, 7, revision}, r) ==
                    InitialCheckOutcome::kSettingsChanged);
        }
        // A logout (new generation) or a newer login (new attempt) meanwhile: ignored.
        QVERIFY(login_proxy::initialCheckOutcome(started, InitialCheckTicket{4, 7, 10}, r) == InitialCheckOutcome::kIgnore);
        QVERIFY(login_proxy::initialCheckOutcome(started, InitialCheckTicket{3, 8, 10}, r) == InitialCheckOutcome::kIgnore);
        QVERIFY(login_proxy::initialCheckOutcome(started, InitialCheckTicket{3, 8, 11}, r) == InitialCheckOutcome::kIgnore);
    }
    // The periodic check too: a credentials-only change (same option, address and port) makes it stale.
    login_proxy::ProxyCheckTicket poll{3, 5, "2|127.0.0.1|2080", 10};
    login_proxy::ProxyCheckTicket afterCredentials = poll;
    afterCredentials.proxyRevision = 11;
    QVERIFY(!login_proxy::isPollResultCurrent(poll, afterCredentials, true));
    QVERIFY(login_proxy::isPollResultCurrent(poll, poll, true));
    // Unchanged: reported as before.
    QVERIFY(login_proxy::initialCheckOutcome(started, started, ProxyReachability::kUnreachable) ==
            InitialCheckOutcome::kReportUnreachable);
    QVERIFY(login_proxy::initialCheckOutcome(started, started, ProxyReachability::kReachable) ==
            InitialCheckOutcome::kProxyAnswers);
    QVERIFY(login_proxy::initialCheckOutcome(started, started, ProxyReachability::kNotChecked) ==
            InitialCheckOutcome::kReportNoApiConnectivity);
}

void TestProxySettings::testSettingsChangedDuringInitialCheckRetriesOnce()
{
    // The engine's handling of kSettingsChanged: one eligible saved-session retry at most, with the new
    // settings, whichever result the old proxy's check had.
    const auto failSession = [](login_proxy::SessionLoginRecovery &recovery, login_proxy::LoginKind kind, bool isRetry,
                                login_proxy::LoginAttempt &attempt, bool &isUnambiguous) {
        recovery.onLoginStarted(kind, false, isRetry);
        QVERIFY(recovery.onResult(attempt, isUnambiguous));
    };
    login_proxy::LoginAttempt attempt;
    bool isUnambiguous = false;
    {
        // The settings changed and are usable: one retry, then no more (another change, the proxy
        // answering, another failure of the retry).
        login_proxy::SessionLoginRecovery recovery;
        failSession(recovery, login_proxy::LoginKind::kSession, false, attempt, isUnambiguous);
        QVERIFY(!recovery.takeRetry(true, true, false));  // the change itself found nothing pending yet
        recovery.onProxyChangedDuringCheck(attempt, isUnambiguous);
        QVERIFY(!recovery.isWaitingForReachable());  // the old proxy is not polled
        QVERIFY(recovery.takeRetry(true, true, false));
        QVERIFY(!recovery.takeRetry(true, true, false));
        recovery.onProxySettingsChanged();
        QVERIFY(!recovery.takeRetry(true, true, false, true));
        const login_proxy::LoginAttempt retry = recovery.onLoginStarted(login_proxy::LoginKind::kSession, false);
        QVERIFY(retry.isRetry);
        QVERIFY(recovery.onResult(attempt, isUnambiguous));
        recovery.onProxyChangedDuringCheck(attempt, isUnambiguous);
        recovery.onProxyUnreachable(attempt, isUnambiguous);
        QVERIFY(!recovery.takeRetry(true, true, false, true));
    }
    {
        // The new settings are invalid: kept, made once they are usable.
        login_proxy::SessionLoginRecovery recovery;
        failSession(recovery, login_proxy::LoginKind::kSession, false, attempt, isUnambiguous);
        recovery.onProxyChangedDuringCheck(attempt, isUnambiguous);
        QVERIFY(!recovery.takeRetry(false, true, false));
        QVERIFY(recovery.takeRetry(true, true, false));
    }
    // Never for a credentials login (no password replay), a retry, an ambiguous result, or a session the
    // server confirmed.
    {
        login_proxy::SessionLoginRecovery recovery;
        failSession(recovery, login_proxy::LoginKind::kCredentials, false, attempt, isUnambiguous);
        recovery.onProxyChangedDuringCheck(attempt, isUnambiguous);
        QVERIFY(!recovery.takeRetry(true, true, false));
    }
    {
        login_proxy::SessionLoginRecovery recovery;
        failSession(recovery, login_proxy::LoginKind::kSession, true, attempt, isUnambiguous);
        recovery.onProxyChangedDuringCheck(attempt, isUnambiguous);
        QVERIFY(!recovery.takeRetry(true, true, false));
    }
    {
        login_proxy::SessionLoginRecovery recovery;
        failSession(recovery, login_proxy::LoginKind::kSession, false, attempt, isUnambiguous);
        recovery.onProxyChangedDuringCheck(attempt, false);
        QVERIFY(!recovery.takeRetry(true, true, false));
        recovery.onProxyChangedDuringCheck(attempt, true);
        QVERIFY(!recovery.takeRetry(true, true, true));
    }
}

namespace {
// The engine's wiring (review of cfbcb240, F3): every preference change, request and session end goes
// through applyEngineTrafficProxy -> login_proxy::applyEffectiveProxy; an effective change schedules
// retryBlockedSessionLogin, which takes the retry with the effective proxy's validity. Records the proxy
// each retry is sent through.
struct PinnedFlow
{
    RequestProxySettings request;
    login_proxy::SessionLoginRecovery recovery;
    types::ProxySettings preference;
    bool isSessionConfirmed = false;
    std::vector<types::ProxySettings> retriesSentVia;

    explicit PinnedFlow(const types::ProxySettings &initial) : preference(initial) { applyEngineTrafficProxy(); }
    void applyEngineTrafficProxy()
    {
        if (login_proxy::applyEffectiveProxy(request, recovery, preference)) {
            retryBlockedSessionLogin();
        }
    }
    void retryBlockedSessionLogin(bool isReachable = false)
    {
        const types::ProxySettings effective = request.get(preference);
        if (recovery.takeRetry(!effective.isProxyEnabled() || effective.isValid(), true, isSessionConfirmed, isReachable)) {
            retriesSentVia.push_back(effective);
        }
    }
    void changePreference(const types::ProxySettings &p) { preference = p; applyEngineTrafficProxy(); }
    void connectRequest() { request.onRequest(preference); applyEngineTrafficProxy(); }
    void sessionEnded() { request.onSessionEnded(); applyEngineTrafficProxy(); }
    // A session login (or the retry) whose initial proxy check found the proxy not answering.
    void sessionLoginFailsUnreachable(login_proxy::LoginKind kind = login_proxy::LoginKind::kSession)
    {
        recovery.onLoginStarted(kind, false);
        login_proxy::LoginAttempt attempt;
        bool isUnambiguous = false;
        QVERIFY(recovery.onResult(attempt, isUnambiguous));
        recovery.onProxyUnreachable(attempt, isUnambiguous);
    }
};
} // namespace

void TestProxySettings::testPinnedRequestKeepsTheRetryForTheEffectiveProxy()
{
    const types::ProxySettings old(PROXY_OPTION_HTTP, "127.0.0.1", 2080, "", "");
    const QList<types::ProxySettings> corrected = {
        types::ProxySettings(PROXY_OPTION_HTTP, "127.0.0.1", 2090, "", ""),        // port
        types::ProxySettings(PROXY_OPTION_HTTP, "127.0.0.1", 2080, "secret", "u"), // credentials only
        types::ProxySettings(PROXY_OPTION_SOCKS, "127.0.0.1", 2080, "", "")};      // HTTP to SOCKS5
    for (const types::ProxySettings &fixed : corrected) {
        // The reviewer's sequence, ended by the session's end and by a new request (replacement).
        for (const bool isEndedByReplacement : {false, true}) {
            PinnedFlow flow(old);
            flow.sessionLoginFailsUnreachable();
            QVERIFY(flow.recovery.isWaitingForReachable());
            flow.connectRequest();  // a VPN request keeps 2080
            flow.changePreference(fixed);
            // Nothing for the API changed: no retry through 2080, and the wait for 2080 continues.
            QVERIFY(flow.retriesSentVia.empty());
            QVERIFY(flow.recovery.isWaitingForReachable());
            if (isEndedByReplacement) {
                flow.connectRequest();
            } else {
                flow.sessionEnded();
            }
            // The corrected proxy is effective: the one retry goes through it.
            QCOMPARE(flow.retriesSentVia.size(), size_t(1));
            QVERIFY(flow.retriesSentVia.front() == fixed);
            // That retry fails as well: no further one (any later change).
            flow.sessionLoginFailsUnreachable();
            flow.changePreference(old);
            if (!isEndedByReplacement) {
                flow.connectRequest();
                flow.changePreference(fixed);
                flow.sessionEnded();
            }
            QCOMPARE(flow.retriesSentVia.size(), size_t(1));
        }
    }
    {
        // Without a request in progress the change is effective at once: one retry with it.
        PinnedFlow flow(old);
        flow.sessionLoginFailsUnreachable();
        flow.changePreference(corrected.first());
        QCOMPARE(flow.retriesSentVia.size(), size_t(1));
        QVERIFY(flow.retriesSentVia.front() == corrected.first());
    }
    {
        // Changed and changed back while pinned: the effective proxy never changed, nothing is used up,
        // and the wait for the old proxy continues (it answering still releases the retry).
        PinnedFlow flow(old);
        flow.sessionLoginFailsUnreachable();
        flow.connectRequest();
        flow.changePreference(corrected.first());
        flow.changePreference(old);
        flow.sessionEnded();
        QVERIFY(flow.retriesSentVia.empty());
        QVERIFY(flow.recovery.isWaitingForReachable());
        flow.retryBlockedSessionLogin(true);
        QCOMPARE(flow.retriesSentVia.size(), size_t(1));
        QVERIFY(flow.retriesSentVia.front() == old);
    }
    {
        // The new settings are invalid when they become effective: blocked, kept, made once they are
        // corrected.
        PinnedFlow flow(old);
        flow.sessionLoginFailsUnreachable();
        flow.connectRequest();
        flow.changePreference(types::ProxySettings(PROXY_OPTION_HTTP, "", 0, "", ""));
        flow.sessionEnded();
        QVERIFY(flow.retriesSentVia.empty());
        flow.changePreference(corrected.first());
        QCOMPARE(flow.retriesSentVia.size(), size_t(1));
        QVERIFY(flow.retriesSentVia.front() == corrected.first());
    }
}

void TestProxySettings::testPinnedRequestRetryRespectsLoginState()
{
    const types::ProxySettings old(PROXY_OPTION_HTTP, "127.0.0.1", 2080, "", "");
    const types::ProxySettings fixed(PROXY_OPTION_HTTP, "127.0.0.1", 2090, "", "");
    {
        // Logout while pinned: nothing when the proxy becomes effective.
        PinnedFlow flow(old);
        flow.sessionLoginFailsUnreachable();
        flow.connectRequest();
        flow.changePreference(fixed);
        flow.recovery.onLogout();
        flow.sessionEnded();
        QVERIFY(flow.retriesSentVia.empty());
    }
    {
        // A newer login (the user signs in with credentials) replaces the kept retry.
        PinnedFlow flow(old);
        flow.sessionLoginFailsUnreachable();
        flow.connectRequest();
        flow.changePreference(fixed);
        flow.recovery.onLoginStarted(login_proxy::LoginKind::kCredentials, false);
        flow.sessionEnded();
        QVERIFY(flow.retriesSentVia.empty());
    }
    {
        // Never for a credentials login (no password, 2FA or signup replay).
        PinnedFlow flow(old);
        flow.sessionLoginFailsUnreachable(login_proxy::LoginKind::kCredentials);
        flow.connectRequest();
        flow.changePreference(fixed);
        flow.sessionEnded();
        QVERIFY(flow.retriesSentVia.empty());
    }
    {
        // The server confirmed the session meanwhile: no retry.
        PinnedFlow flow(old);
        flow.sessionLoginFailsUnreachable();
        flow.connectRequest();
        flow.changePreference(fixed);
        flow.isSessionConfirmed = true;
        flow.sessionEnded();
        QVERIFY(flow.retriesSentVia.empty());
    }
    {
        // A proxy check made for the pinned proxy stays current across a pinned preference change (the
        // revision follows the effective proxy), and is stale once the new one is effective.
        PinnedFlow flow(old);
        uint64_t revision = 1;
        flow.sessionLoginFailsUnreachable();
        flow.connectRequest();
        const login_proxy::InitialCheckTicket started{1, 1, revision};
        if (login_proxy::applyEffectiveProxy(flow.request, flow.recovery, fixed)) {
            ++revision;
        }
        QVERIFY(login_proxy::initialCheckOutcome(started, {1, 1, revision}, login_proxy::ProxyReachability::kUnreachable) ==
                login_proxy::InitialCheckOutcome::kReportUnreachable);
        flow.request.onSessionEnded();
        if (login_proxy::applyEffectiveProxy(flow.request, flow.recovery, fixed)) {
            ++revision;
        }
        QVERIFY(login_proxy::initialCheckOutcome(started, {1, 1, revision}, login_proxy::ProxyReachability::kUnreachable) ==
                login_proxy::InitialCheckOutcome::kSettingsChanged);
    }
}

void TestProxySettings::testQueuedSessionRetryNeverRunsAfterShutdown()
{
    // Review of d12099f7, finding 1, with a real event loop: Engine::cleanupImpl shuts the scheduler down,
    // destroys WSNet, then pumps events while it disconnects (ConnectionManager::blockingDisconnect).
    QObject context;
    {
        // Normal: from the event loop, not at once; several requests, one call.
        SessionRetryScheduler scheduler;
        int calls = 0;
        scheduler.schedule(&context, [&]() { ++calls; });
        scheduler.schedule(&context, [&]() { ++calls; });
        QCOMPARE(calls, 0);
        QCoreApplication::processEvents();
        QCOMPARE(calls, 1);
        // Another one after it ran.
        scheduler.schedule(&context, [&]() { ++calls; });
        QCoreApplication::processEvents();
        QCOMPARE(calls, 2);
    }
    {
        // Queued before cleanup, events pumped after it started: dropped (the reviewer's 20/20 case).
        SessionRetryScheduler scheduler;
        bool isWsnetDestroyed = false;
        int callsAfterCleanup = 0;
        scheduler.schedule(&context, [&]() {
            if (isWsnetDestroyed) {
                ++callsAfterCleanup;
            }
        });
        scheduler.shutdown();
        isWsnetDestroyed = true;
        for (int i = 0; i < 10; ++i) {
            QCoreApplication::processEvents();  // the disconnect's pump
        }
        QCOMPARE(callsAfterCleanup, 0);
        // Requests made during cleanup (a state change while disconnecting): none.
        scheduler.schedule(&context, [&]() { ++callsAfterCleanup; });
        QCoreApplication::processEvents();
        QCOMPARE(callsAfterCleanup, 0);
        QVERIFY(scheduler.isShutDown());
    }
    {
        // The context is destroyed with a call queued (the engine deleted): nothing runs.
        SessionRetryScheduler scheduler;
        int calls = 0;
        {
            QObject shortLived;
            scheduler.schedule(&shortLived, [&]() { ++calls; });
        }
        QCoreApplication::processEvents();
        QCOMPARE(calls, 0);
    }
}
