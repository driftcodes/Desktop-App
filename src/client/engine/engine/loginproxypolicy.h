#pragma once

#include <cstdint>
#include <string>
#include <vector>

// A login that fails because the proxy setting is invalid (an enabled proxy wsnet refuses to use,
// types::ProxySettings::kBlockedCurlAddress): not an SSL problem, and the "ignore SSL errors" prompt
// would not fix it. The session login (with the saved auth hash) is made again, once, when the proxy
// is fixed; a login with credentials (also 2FA, signup) is not: they are not kept, the user sends
// them again.
namespace login_proxy {

enum class LoginKind { kSession, kCredentials };

// What a login that did not reach the servers is reported as. Review of c1c32a43, finding 3: the choice to
// ignore certificate errors is offered only when a server's certificate was really refused (wsnet says so
// since wsnet patch 0002), never for a failure whose cause is not known: after a yes the last login is
// sent again unprotected, a password, a 2FA code or a signup included.
enum class NoApiConnectivityError {
    kBlockedByProxy,      // the proxy setting is invalid: say so
    kCertificateError,    // a certificate was refused: offer to ignore certificate errors
    kNoApiConnectivity    // no connection to the servers
};

inline NoApiConnectivityError mapNoApiConnectivity(bool isProxyEnabled, bool isProxyValid, bool isCertificateRefused,
                                                   bool isIgnoringSslErrors)
{
    if (isProxyEnabled && !isProxyValid) {
        return NoApiConnectivityError::kBlockedByProxy;
    }
    return isCertificateRefused && !isIgnoringSslErrors ? NoApiConnectivityError::kCertificateError
                                                        : NoApiConnectivityError::kNoApiConnectivity;
}

// Phase 2.1 (from the reboot): a valid proxy that does not answer (not running, refused) gave the same
// "SSL error" prompt. Before a "no API connectivity" result through a valid proxy is reported, the
// engine checks whether the proxy accepts a TCP connection. Only a confirmed failure is reported as the
// proxy's; otherwise it stays a connection error.
enum class ProxyReachability {
    kNotChecked,    // no proxy, an invalid one, or one given by host name (not resolved directly)
    kReachable,     // it accepted a TCP connection
    kUnreachable    // refused, or no answer within the check's time limit
};

inline bool isProxyUnreachableConfirmed(ProxyReachability reachability)
{
    return reachability == ProxyReachability::kUnreachable;
}

// Which address the check connects to: the proxy's own IP address (or the loopback address for
// "localhost"); empty for a host name, which is not resolved for this (no direct DNS lookup).
inline std::string proxyCheckAddress(bool isProxyEnabled, bool isProxyValid, const std::string &address,
                                     bool isIpAddress)
{
    if (!isProxyEnabled || !isProxyValid) {
        return std::string();
    }
    if (isIpAddress) {
        return address;
    }
    std::string lower;
    for (char c : address) {
        lower += static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
    }
    return lower == "localhost" ? std::string("127.0.0.1") : std::string();
}

// Phase 2.1 F3: whether the session was confirmed by the server in this run. A saved session shows the
// cached account at once (the engine's logged-in state) before the server has answered; a retry after
// a proxy fix is for exactly that case, so it is refused only once the server confirmed the session.
class SessionConfirmation
{
public:
    void onServerConfirmed() { isConfirmed_ = true; }
    void onLogout() { isConfirmed_ = false; }
    bool isConfirmed() const { return isConfirmed_; }

private:
    bool isConfirmed_ = false;
};

// Review of a6ffaec0, F3 finding 5: what a proxy reachability check was started for. Its result is
// used only for that: the same login generation, the same retry state (SessionLoginRecovery::epoch)
// and the same proxy (option, address and port of the requests' proxy).
// proxyRevision: the engine's count of effective proxy changes (option, address, port or credentials;
// changing away and back counts twice). proxy: option, address and port only, never credentials.
struct ProxyCheckTicket
{
    uint64_t generation = 0;
    uint64_t epoch = 0;
    std::string proxy;
    uint64_t proxyRevision = 0;
    bool operator==(const ProxyCheckTicket &o) const
    {
        return generation == o.generation && epoch == o.epoch && proxy == o.proxy && proxyRevision == o.proxyRevision;
    }
};

// Review of 65da80a1, F3 finding 3: what the result of the initial check (made before a no-API login
// failure is reported) leads to. It is bound to the login (generation, last attempt) and to the
// effective proxy settings revision it was made for, and its validity is decided before either result
// is reported.
struct InitialCheckTicket
{
    uint64_t generation = 0;
    uint64_t lastAttempt = 0;
    uint64_t proxyRevision = 0;
};
enum class InitialCheckOutcome {
    kIgnore,             // a logout or a newer login meanwhile: it reports its own result
    kSettingsChanged,    // the proxy settings changed during the check: nothing about the old proxy
                         // is reported; the session login is tried once with the new settings
    kReportUnreachable,  // the proxy did not answer
    kProxyAnswers,       // the proxy answers now (T0 R3): a session login is tried again (onProxyAnswers)
    kReportNoApiConnectivity  // the check could not tell: no connection to the servers
};
inline InitialCheckOutcome initialCheckOutcome(const InitialCheckTicket &started, const InitialCheckTicket &now,
                                               ProxyReachability reachability)
{
    if (started.generation != now.generation || started.lastAttempt != now.lastAttempt) {
        return InitialCheckOutcome::kIgnore;
    }
    if (started.proxyRevision != now.proxyRevision) {
        return InitialCheckOutcome::kSettingsChanged;
    }
    if (isProxyUnreachableConfirmed(reachability)) {
        return InitialCheckOutcome::kReportUnreachable;
    }
    return reachability == ProxyReachability::kReachable ? InitialCheckOutcome::kProxyAnswers
                                                         : InitialCheckOutcome::kReportNoApiConnectivity;
}
// A periodic check's result may make the waiting retry now only when it is the current wait's.
inline bool isPollResultCurrent(const ProxyCheckTicket &started, const ProxyCheckTicket &now, bool isWaitingForReachable)
{
    return isWaitingForReachable && started == now;
}

// One login, signup or session login the engine started: what it was and the proxy it started with.
// Its result is judged by these, not by what the engine is doing (or how the proxy is set) when the
// result arrives.
struct LoginAttempt
{
    uint64_t id = 0;
    LoginKind kind = LoginKind::kSession;
    bool isProxyBlocked = false;  // the proxy was enabled and invalid when it started
    bool isRetry = false;         // the one session login made again after the proxy was fixed
};

// The logins in flight. wsnet's login callbacks carry no request identity, and a login cannot be
// cancelled except by a logout (which drops every callback of the logins before it). So a result is
// attributed to the oldest attempt in flight (wsnet answers them in the order they were made), and is
// trusted for a retry only when exactly one attempt was in flight: an ambiguous result can only miss a
// retry, never make one, and credentials or a signup are never sent again by a retry.
// A blocked result: the credentials held are dropped only when they are this attempt's own (a
// credentials login, attributed unambiguously). Otherwise they may be a newer attempt's.
inline bool shouldDropCredentialsOnBlocked(const LoginAttempt &attempt, bool isUnambiguous)
{
    return isUnambiguous && attempt.kind == LoginKind::kCredentials;
}
// A token result continues a login or signup only if its credentials are still held; one that
// arrives after they were dropped (logout, cancel, a blocked result, a failure) is discarded.
inline bool hasCredentialsForToken(bool hasLoginCredentials, bool hasSignupCredentials)
{
    return hasLoginCredentials || hasSignupCredentials;
}
// Run #32, N1: the login before the retry failed with kNoApiConnectivity. When no API request has
// succeeded in this run, wsnet's ServerAPI is then left "all failovers failed" (FailoverState::kFailed)
// and fails every later request at once, without sending it, until its failover state is reset. So
// the one session retry resets it just before it is sent: both calls are posted to wsnet's single
// thread in that order, so the reset is applied before the request is evaluated. Only that retry: a
// login of the user's own is never sent again automatically, and a login blocked by an invalid proxy
// sends nothing.
inline bool shouldResetFailoverBeforeSend(const LoginAttempt &attempt)
{
    return attempt.kind == LoginKind::kSession && attempt.isRetry && !attempt.isProxyBlocked;
}
// Build #43: a login or signup the user starts themselves is a new attempt: a search that failed before
// (that state would answer it at once without sending anything, until a restart) starts again just before
// it is sent; a server that works is kept (wsnet: ServerAPI::retryFailedDiscovery). Not for the saved
// session, whose retries stay limited as they were, nor when the invalid proxy lets nothing out.
inline bool shouldRetryFailedDiscoveryBeforeSend(const LoginAttempt &attempt)
{
    return attempt.kind == LoginKind::kCredentials && !attempt.isProxyBlocked;
}

// Build #43: the proxy settings are about to change while a login or signup with credentials is pending.
// It ends there: nothing of it (password, captcha answer, 2FA code) goes out under other settings than the
// ones it was started with, and it is never sent again by itself. isDroppedByWsnet: wsnet still had
// something of it (cancelLogin). Otherwise a token request in flight or a login already sent has its
// result on the way, which stands; work that only waits here (for the network, for its turn, for a
// captcha) ends.
inline bool isLoginEndedByProxyChange(bool isDroppedByWsnet, bool isHeld, bool isTokenRequestInFlight)
{
    return isDroppedByWsnet || (isHeld && !isTokenRequestInFlight);
}

// What is said about a login that did not go through because of the proxy. Two lines of the login window
// at most (about 90 characters). Only what is known: the invalid setting, a proxy that did not accept a
// connection, or one that did although no request through it reached the servers.
inline constexpr char kProxyInvalidMessage[] = "The proxy settings are invalid. Correct them in Proxy Settings.";
inline constexpr char kProxyUnreachableMessage[] = "The proxy does not answer. Check that it is running, and its address and port.";
inline constexpr char kProxyNoApiMessage[] = "The proxy answers, but Windscribe cannot be reached through it.";
inline constexpr char kEncryptedDnsFailedMessage[] = "The encrypted DNS server does not answer. Change App Internal DNS in Advanced Options.";
inline constexpr char kCustomDnsIncompleteMessage[] = "Custom DNS is not complete: enter its URL and IP address in Advanced Options.";
inline constexpr char kProxyChangedMessage[] = "The proxy settings changed, so the login was stopped. Try again.";

// What follows when no API request succeeded although the proxy answers.
struct AnswerDecision
{
    enum class Action {
        kReportNoApiConnectivity, // no connection to the servers: credentials, a result that is not known
                                  // to be the saved session's, or the retries are used up. Not a
                                  // certificate error: ignoring those is not offered for it
        kRetryLater               // the session login again after waitMs, nothing is reported yet
    };
    Action action = Action::kReportNoApiConnectivity;
    int waitMs = 0;
};

class SessionLoginRecovery
{
public:
    // A login starts. A login of the user's own replaces a session login waiting for the proxy fix.
    // Review of a6ffaec0, F3 finding 4: the retry takeRetry granted keeps its identity until its request
    // is really sent, also when it waits for the network: the next session login started is that
    // retry. Any login started first (the user's own) replaces it; a logout cancels it.
    LoginAttempt onLoginStarted(LoginKind kind, bool isProxyBlocked, bool isRetry = false)
    {
        isPending_ = false;
        ++epoch_;
        LoginAttempt a;
        a.id = ++lastId_;
        a.kind = kind;
        a.isProxyBlocked = isProxyBlocked;
        a.isRetry = isRetry || (isRetryOutstanding_ && kind == LoginKind::kSession);
        isRetryOutstanding_ = false;
        isWaitingForDelay_ = false;
        if (!a.isRetry) {
            timedRetries_ = 0;
        }
        inFlight_.push_back(a);
        return a;
    }
    // A login's final result arrived (success or failure). false: no attempt was in flight (one from
    // before a logout; ignored).
    bool onResult(LoginAttempt &attempt, bool &isUnambiguous)
    {
        if (inFlight_.empty()) {
            return false;
        }
        isUnambiguous = inFlight_.size() == 1;
        attempt = inFlight_.front();
        inFlight_.erase(inFlight_.begin());
        return true;
    }
    // The attributed attempt was blocked by the invalid proxy it started with. Only a session login is
    // made again later, only once (not a retry that is blocked again), and only for an unambiguous
    // result.
    void onBlocked(const LoginAttempt &attempt, bool isUnambiguous)
    {
        if (!isUnambiguous || attempt.kind != LoginKind::kSession || !attempt.isProxyBlocked || attempt.isRetry) {
            return;
        }
        isPending_ = true;
        isWaitingForReachable_ = false;
        ++epoch_;
    }
    // Phase 2.1: the attributed attempt failed because its (valid) proxy did not answer (confirmed by
    // the engine's check). The same rule: a session login only, once, unambiguous. It is made again
    // when the proxy answers, or as soon as the proxy settings change (the new ones are tried once).
    void onProxyUnreachable(const LoginAttempt &attempt, bool isUnambiguous)
    {
        // A retry of the timed ones (onProxyAnswers) that finds the proxy closed waits for it as well; the
        // count of those goes on.
        if (!isUnambiguous || attempt.kind != LoginKind::kSession || attempt.isProxyBlocked ||
            (attempt.isRetry && timedRetries_ == 0)) {
            return;
        }
        isPending_ = true;
        isWaitingForReachable_ = true;
        isWaitingForDelay_ = false;
        ++epoch_;
    }
    // T0 R3: the attributed attempt failed and its (valid) proxy answers: typically the proxy program
    // has just started. A session login is made again up to three times, after 3, 10 and 30 seconds, while
    // the login and the proxy settings stay the same. Credentials are never sent again.
    AnswerDecision onProxyAnswers(const LoginAttempt &attempt, bool isUnambiguous)
    {
        AnswerDecision decision;
        if (!isUnambiguous || attempt.kind != LoginKind::kSession || attempt.isProxyBlocked) {
            return decision;
        }
        constexpr int kWaitsMs[] = {3000, 10000, 30000};
        if (timedRetries_ >= 3) {
            return decision;
        }
        decision.action = AnswerDecision::Action::kRetryLater;
        decision.waitMs = kWaitsMs[timedRetries_++];
        isPending_ = true;
        isWaitingForReachable_ = false;
        isWaitingForDelay_ = true;
        ++epoch_;
        return decision;
    }
    // Review of 65da80a1, F3 finding 3: the attributed attempt's failure was being checked when the
    // proxy settings changed. The same rule (a session login only, once, unambiguous, not a retry):
    // it is made again with the new settings as soon as they are usable, not waiting for an answer.
    void onProxyChangedDuringCheck(const LoginAttempt &attempt, bool isUnambiguous)
    {
        if (!isUnambiguous || attempt.kind != LoginKind::kSession || attempt.isRetry) {
            return;
        }
        isPending_ = true;
        isWaitingForReachable_ = false;
        ++epoch_;
    }
    // The proxy settings changed (really changed): a retry waiting for the old proxy to answer waits
    // for the new settings to be usable instead.
    void onProxySettingsChanged()
    {
        isWaitingForReachable_ = false;
        isWaitingForDelay_ = false;
        timedRetries_ = 0;
        ++epoch_;
    }
    // Whether the engine should keep checking whether the proxy answers (no API request is made by it).
    bool isWaitingForReachable() const { return isPending_ && isWaitingForReachable_; }
    // Logout, or a login cancelled by the user: nothing is made again, and no result of a login
    // started before is attributed to anything (wsnet drops those callbacks as well).
    void onLogout()
    {
        isPending_ = false;
        isWaitingForReachable_ = false;
        isWaitingForDelay_ = false;
        timedRetries_ = 0;
        isRetryOutstanding_ = false;
        inFlight_.clear();
        ++epoch_;
    }
    // The proxy settings changed, or the proxy answers again: whether to make the one session login
    // now. isSessionConfirmed: confirmed by the server in this run (SessionConfirmation), not merely
    // shown from the saved session (Phase 2.1 F3). isProxyReachable matters only for a retry waiting
    // for the proxy to answer.
    bool takeRetry(bool isProxyUsable, bool hasAuthHash, bool isSessionConfirmed, bool isProxyReachable = false,
                   bool isDelayOver = false)
    {
        if (!isPending_ || !isProxyUsable || !hasAuthHash || isSessionConfirmed) {
            return false;  // still invalid: kept, no request is made with it
        }
        if (isWaitingForReachable_ && !isProxyReachable) {
            return false;  // the proxy still does not answer: kept
        }
        if (isWaitingForDelay_ && !isDelayOver) {
            return false;  // the wait of a timed retry is not over: kept
        }
        isPending_ = false;
        isWaitingForReachable_ = false;
        isWaitingForDelay_ = false;
        isRetryOutstanding_ = true;
        ++epoch_;
        return true;
    }
    // Review round 5, 3: an attempt whose result was discarded (a token result of an attempt that was
    // replaced) leaves the queue, so that it is not taken for the result of a later login (which would
    // make that one ambiguous, and its session retry missed). false: not in flight (already gone).
    bool retire(uint64_t id)
    {
        for (auto it = inFlight_.begin(); it != inFlight_.end(); ++it) {
            if (it->id == id) {
                inFlight_.erase(it);
                return true;
            }
        }
        return false;
    }
    bool isPending() const { return isPending_; }
    size_t inFlight() const { return inFlight_.size(); }
    // The id of the last login started (a reachability check's result is stale once it changes).
    uint64_t lastAttemptId() const { return lastId_; }
    // A retry granted by takeRetry whose request has not been sent yet (it waits for the network).
    bool isRetryOutstanding() const { return isRetryOutstanding_; }
    // Review of a6ffaec0, F3 finding 5: changes with every change of the retry's state (a wait begins,
    // the settings change, a retry is taken, a login starts, a logout). A proxy check started during
    // one wait is current only while it has not changed (ProxyCheckTicket).
    uint64_t epoch() const { return epoch_; }

private:
    bool isRetryOutstanding_ = false;
    uint64_t epoch_ = 0;
    bool isPending_ = false;
    bool isWaitingForReachable_ = false;
    bool isWaitingForDelay_ = false;
    int timedRetries_ = 0;  // since the last login that was not a retry, or change of the proxy
    uint64_t lastId_ = 0;
    std::vector<LoginAttempt> inFlight_;
};

// Review round 3, D: the login and signup work that outlives a call (credentials kept for the token
// result or a captcha, a wait for connectivity) belongs to one generation. cancel() (logout, or a
// cancelled login) ends it: the credentials are dropped, the session retry and the attempts in flight
// are forgotten (SessionLoginRecovery::onLogout), and a completion that arrives for it afterwards
// (token, captcha, connectivity) is ignored, also once a newer attempt has started.
// Which auth token request an attempt sends (login or signup).
enum class TokenKind { kNone, kLogin, kSignup };

class LoginWork
{
public:
    explicit LoginWork(SessionLoginRecovery &recovery) : recovery_(recovery) {}
    // A login or signup with credentials starts: its generation (completions carry it). It replaces
    // the one before: that one's captcha can no longer be answered, and a token request it left
    // waiting is not sent. Review round 5, 3: one kind of credentials per attempt; the engine drops the
    // other kind's (a login that failed, then a signup: the login's are not used for the signup's token
    // or captcha).
    uint64_t begin(TokenKind kind)
    {
        isHeld_ = true;
        kind_ = kind;
        challenge_ = 0;
        deferredToken_ = TokenKind::kNone;
        return ++generation_;
    }
    // Which credentials the current attempt holds (kNone once they were used, dropped or cancelled).
    TokenKind kind() const { return isHeld_ ? kind_ : TokenKind::kNone; }
    // Review round 5, 3: the attempt failed for good (no connectivity, no API, a malformed or invalid
    // token answer, rate limited): its credentials are retired; the user sends them again.
    void onFailed() { onCredentialsUsed(); }
    // The credentials were sent (or dropped by a blocked result): nothing of them is used again.
    void onCredentialsUsed()
    {
        isHeld_ = false;
        challenge_ = 0;
    }
    // Logout or cancel. A token request still in flight stays counted: its result arrives later and is
    // ignored (onTokenResult), unless wsnet drops it (onTokenRequestsDropped).
    void cancel()
    {
        ++generation_;
        isHeld_ = false;
        challenge_ = 0;
        deferredToken_ = TokenKind::kNone;
        recovery_.onLogout();
    }
    // Whether a completion of generation may still use the credentials.
    bool isCurrent(uint64_t generation) const { return isHeld_ && generation == generation_; }
    bool isHeld() const { return isHeld_; }
    uint64_t generation() const { return generation_; }

    // Review round 4, D: a captcha is bound to the challenge it answers. The token result that asks for
    // one opens a challenge for the current attempt (its id goes with the captcha to the GUI or CLI and
    // comes back with the answer); an answer is taken once, and only for the challenge still open: not
    // after a logout, nor for an attempt that replaced it (even one waiting for its own token), nor
    // after a newer challenge was shown.
    uint64_t onChallengeShown()
    {
        challenge_ = ++lastChallenge_;
        challengeGeneration_ = generation_;
        return challenge_;
    }
    bool takeChallenge(uint64_t challengeId)
    {
        if (challengeId == 0 || challengeId != challenge_ || challengeGeneration_ != generation_ || !isHeld_) {
            return false;
        }
        challenge_ = 0;
        return true;
    }

    // Review round 4, D: wsnet takes one auth token request at a time and its result carries no attempt.
    // So they go one at a time: a request while an earlier attempt's is in flight waits for that one's
    // result (which is then ignored) and is sent after it. true: send it now.
    bool requestToken(TokenKind kind)
    {
        if (tokenGeneration_ != 0) {
            deferredToken_ = kind;
            return false;
        }
        tokenGeneration_ = generation_;
        return true;
    }
    // The attempt (SessionLoginRecovery) the token request just sent counts as.
    void onTokenSent(uint64_t attemptId) { tokenAttempt_ = attemptId; }
    // A token result arrived: whether it is the current attempt's (with its credentials still held).
    // Otherwise its attempt is to be retired (finishedTokenAttempt()).
    bool onTokenResult()
    {
        const uint64_t requested = tokenGeneration_;
        tokenGeneration_ = 0;
        finishedTokenAttempt_ = tokenAttempt_;
        tokenAttempt_ = 0;
        return requested != 0 && requested == generation_ && isHeld_;
    }
    uint64_t finishedTokenAttempt() const { return finishedTokenAttempt_; }
    // The request to send now that the slot is free (after an ignored result), once.
    TokenKind takeDeferredToken()
    {
        const TokenKind kind = isHeld_ ? deferredToken_ : TokenKind::kNone;
        deferredToken_ = TokenKind::kNone;
        return kind;
    }
    // wsnet dropped the requests in flight (its logout ends the session epoch): no result comes.
    void onTokenRequestsDropped()
    {
        tokenGeneration_ = 0;
        tokenAttempt_ = 0;
    }
    bool isTokenRequestInFlight() const { return tokenGeneration_ != 0; }

private:
    SessionLoginRecovery &recovery_;
    uint64_t generation_ = 0;
    bool isHeld_ = false;
    uint64_t lastChallenge_ = 0;
    uint64_t challenge_ = 0;
    uint64_t challengeGeneration_ = 0;
    uint64_t tokenGeneration_ = 0;
    uint64_t tokenAttempt_ = 0;
    uint64_t finishedTokenAttempt_ = 0;
    TokenKind kind_ = TokenKind::kNone;
    TokenKind deferredToken_ = TokenKind::kNone;
};

// Review round 5, 3: which credentials a token result of the current attempt continues: that attempt's
// own kind, if they are still held. Never the other kind (they may be left from an earlier attempt).
inline TokenKind tokenContinuation(const LoginWork &work, bool hasLogin, bool hasSignup)
{
    switch (work.kind()) {
    case TokenKind::kLogin:
        return hasLogin ? TokenKind::kLogin : TokenKind::kNone;
    case TokenKind::kSignup:
        return hasSignup ? TokenKind::kSignup : TokenKind::kNone;
    default:
        return TokenKind::kNone;
    }
}

// Engine::continueWithCaptcha: the answer goes out with the current attempt's own credentials (its
// kind, review round 5, 3) only for the challenge still open; the credentials are used once. true: sent.
template <typename SendLogin, typename SendSignup>
bool answerCaptcha(LoginWork &work, uint64_t challengeId, bool hasLogin, bool hasSignup, SendLogin sendLogin,
                   SendSignup sendSignup)
{
    const TokenKind kind = tokenContinuation(work, hasLogin, hasSignup);
    if (kind == TokenKind::kNone || !work.takeChallenge(challengeId)) {
        return false;
    }
    if (kind == TokenKind::kLogin) {
        sendLogin();
    } else {
        sendSignup();
    }
    work.onCredentialsUsed();
    return true;
}

} // namespace login_proxy
