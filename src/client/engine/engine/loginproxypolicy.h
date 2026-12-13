#pragma once

#include <cstdint>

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

class SessionLoginRecovery
{
public:
    // A login starts; its result counts only while generation() is still the one it started with.
    uint64_t onLoginStarted()
    {
        isPending_ = false;  // a login of the user's own replaces the one waiting
        return generation_;
    }
    // A login started in loginGeneration was blocked by the invalid proxy. Only a session login is
    // made again later; a stale result (a logout since) changes nothing.
    void onBlocked(LoginKind kind, uint64_t loginGeneration)
    {
        if (loginGeneration != generation_) {
            return;
        }
        isPending_ = kind == LoginKind::kSession;
    }
    // Logout, or a login cancelled by the user: nothing is made again, and results of logins
    // started before are stale.
    void onLogout()
    {
        isPending_ = false;
        ++generation_;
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
    uint64_t generation() const { return generation_; }
    bool isCurrent(uint64_t loginGeneration) const { return loginGeneration == generation_; }

private:
    bool isPending_ = false;
    uint64_t generation_ = 0;
};

} // namespace login_proxy
