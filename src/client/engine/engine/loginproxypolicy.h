#pragma once

#include <cstdint>
#include <vector>

// A login that fails because the proxy setting is invalid (an enabled proxy wsnet refuses to use,
// types::ProxySettings::kBlockedCurlAddress): not an SSL problem, and the "ignore SSL errors" prompt
// would not fix it. The session login (with the saved auth hash) is made again, once, when the proxy
// is fixed; a login with credentials (also 2FA, signup) is not: they are not kept, the user sends
// them again.
namespace login_proxy {

enum class LoginKind { kSession, kCredentials };

// What a "no API connectivity" login result is reported as.
enum class NoApiConnectivityError {
    kBlockedByProxy,      // the proxy setting is invalid: say so (no SSL prompt)
    kSslError,            // as before: offer to ignore SSL errors
    kNoApiConnectivity    // as before, SSL errors already ignored
};

inline NoApiConnectivityError mapNoApiConnectivity(bool isProxyEnabled, bool isProxyValid, bool isIgnoringSslErrors)
{
    if (isProxyEnabled && !isProxyValid) {
        return NoApiConnectivityError::kBlockedByProxy;
    }
    return isIgnoringSslErrors ? NoApiConnectivityError::kNoApiConnectivity : NoApiConnectivityError::kSslError;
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
// arrives after they were dropped (logout, cancel, a blocked result) is discarded.
inline bool hasCredentialsForToken(bool hasLoginCredentials, bool hasSignupCredentials)
{
    return hasLoginCredentials || hasSignupCredentials;
}

class SessionLoginRecovery
{
public:
    // A login starts. A login of the user's own replaces a session login waiting for the proxy fix.
    LoginAttempt onLoginStarted(LoginKind kind, bool isProxyBlocked, bool isRetry = false)
    {
        isPending_ = false;
        LoginAttempt a;
        a.id = ++lastId_;
        a.kind = kind;
        a.isProxyBlocked = isProxyBlocked;
        a.isRetry = isRetry;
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
    }
    // Logout, or a login cancelled by the user: nothing is made again, and no result of a login
    // started before is attributed to anything (wsnet drops those callbacks as well).
    void onLogout()
    {
        isPending_ = false;
        inFlight_.clear();
    }
    // The proxy settings changed: whether to make the one session login now.
    bool takeRetry(bool isProxyUsable, bool hasAuthHash, bool isLoggedIn)
    {
        if (!isPending_ || !isProxyUsable || !hasAuthHash || isLoggedIn) {
            return false;  // still invalid: kept, no request is made with it
        }
        isPending_ = false;
        return true;
    }
    bool isPending() const { return isPending_; }
    size_t inFlight() const { return inFlight_.size(); }

private:
    bool isPending_ = false;
    uint64_t lastId_ = 0;
    std::vector<LoginAttempt> inFlight_;
};

// Review round 3, D: the login and signup work that outlives a call (credentials kept for the token
// result or a captcha, a wait for connectivity) belongs to one generation. cancel() (logout, or a
// cancelled login) ends it: the credentials are dropped, the session retry and the attempts in flight
// are forgotten (SessionLoginRecovery::onLogout), and a completion that arrives for it afterwards
// (token, captcha, connectivity) is ignored, also once a newer attempt has started.
class LoginWork
{
public:
    explicit LoginWork(SessionLoginRecovery &recovery) : recovery_(recovery) {}
    // A login or signup with credentials starts: its generation (completions carry it).
    uint64_t begin()
    {
        isHeld_ = true;
        return ++generation_;
    }
    // The credentials were sent (or dropped by a blocked result): nothing of them is used again.
    void onCredentialsUsed() { isHeld_ = false; }
    // Logout or cancel.
    void cancel()
    {
        ++generation_;
        isHeld_ = false;
        recovery_.onLogout();
    }
    // Whether a completion of generation may still use the credentials.
    bool isCurrent(uint64_t generation) const { return isHeld_ && generation == generation_; }
    // Whether a completion that carries no generation (wsnet's token and captcha results) may use the
    // credentials: only while some are held (a cancel drops them; wsnet drops the results of requests
    // made before a logout).
    bool isHeld() const { return isHeld_; }
    uint64_t generation() const { return generation_; }

private:
    SessionLoginRecovery &recovery_;
    uint64_t generation_ = 0;
    bool isHeld_ = false;
};

} // namespace login_proxy
