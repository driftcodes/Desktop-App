#pragma once

// When a connection through the user's proxy is tried again by itself, and when it stops. Pure (no
// clock, no timers: ConnectionManager owns those), unit-tested in proxy/tests/proxyprotocols.test.cpp.
//
// Only a failure of the proxy that can pass by itself is retried, always through the same proxy (the
// request's), and only for
//  - a session that was connected: its proxy lost its own connection for a while;
//  - the connection the app makes by itself when it starts, under Always On or Always On+: the proxy
//    program may start later than Windscribe.
// Everything else stops with its error, as before. All attempts of one outage share one deadline
// (ConnectionManager::timerReconnection_): it is set when the outage begins and a failed attempt never
// moves it.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <optional>

#include "types/enums.h"

namespace proxy_retry {

enum class FailureKind {
    kNotProxy,   // not a failure of the proxy: handled as before
    kTemporary,  // may pass by itself
    kPermanent   // the settings, the login or the proxy have to change; also every unknown reason
};

// How an OpenVPN TCP attempt that the proxy had accepted ended before the VPN server answered anything.
enum class Unanswered {
    kNo,      // it did not: the server had answered, or something else failed
    kReset,   // the connection was reset (IConnection::isResetBeforeServerAnswer)
    kSilence  // nothing came until the attempt's time was over (IConnection::isAwaitingServerAnswer)
};

// isReasonTemporary: what the connector says about the two errors that cover several reasons
// (IConnection::isProxyFailureTemporary).
// unanswered: such an end is how a proxy that lost its own connection looks from here. Any other failure
// of the tunnel is not the proxy's.
inline FailureKind kindOf(ConnectError err, bool isReasonTemporary, Unanswered unanswered = Unanswered::kNo)
{
    switch (err) {
    case ConnectError::kTransientTunnelFailure:
        return unanswered == Unanswered::kNo ? FailureKind::kNotProxy : FailureKind::kTemporary;
    case ConnectError::kProxyUnreachable:
    case ConnectError::kSocksUdpNoResponse:
        return FailureKind::kTemporary;
    case ConnectError::kProxyHandshakeFailed:
    case ConnectError::kSocksUdpUnavailable:
    case ConnectError::kProxiedLookupFailed:
    case ConnectError::kRouteLookupFailed:
        return isReasonTemporary ? FailureKind::kTemporary : FailureKind::kPermanent;
    case ConnectError::kProxySettingsInvalid:
    case ConnectError::kProxyRequiresTcp:
    case ConnectError::kProxyRequiresOpenVpn:
        return FailureKind::kPermanent;
    default:
        return FailureKind::kNotProxy;
    }
}

// The wait before attempt number `step` of an outage (0: the first retry).
inline int waitMs(std::size_t step)
{
    constexpr int kWaits[] = {5000, 10000, 20000, 30000};
    return kWaits[(std::min)(step, std::size(kWaits) - 1)];
}

// What changed while a connection is being retried.
struct Change
{
    bool isProxyChanged = false;          // the proxy setting is no longer the request's
    bool isProtocolChanged = false;       // the connection settings
    bool isFirewallAlwaysOn = true;       // Always On or Always On+ still selected
    bool isImportedProfileGone = false;   // the imported profile was changed or removed
};

class Sequence
{
public:
    void onRequest(bool isAppStart)
    {
        *this = Sequence();
        isAppStart_ = isAppStart;
    }
    // Ends the outage, and the start-up: later failures are those of a connected session.
    void onConnected()
    {
        *this = Sequence();
        wasConnected_ = true;
    }
    // The network is back (or the computer woke up): what failed before says nothing about now, so the
    // waits start again at the shortest. The deadline is not touched.
    void onNetworkReturned() { step_ = 0; }
    void onEnded() { *this = Sequence(); }

    // The wait before the next attempt, or nothing: stop with the error. remainingMs: until the outage's
    // deadline; an attempt is never started after it.
    std::optional<int> onFailure(ConnectError err, FailureKind kind, std::int64_t remainingMs)
    {
        if (kind != FailureKind::kTemporary || !(wasConnected_ || isAppStart_)) {
            return std::nullopt;
        }
        const int wait = waitMs(step_);
        if (wait >= remainingMs) {
            return std::nullopt;
        }
        ++step_;
        lastError_ = err;
        return wait;
    }

    // Since the first retry of an outage, until connected or ended.
    bool isActive() const { return lastError_ != ConnectError::kNoError; }
    // The reason of the last failure, to end with.
    ConnectError lastError() const { return lastError_; }
    bool isAppStart() const { return isAppStart_; }
    bool wasConnected() const { return wasConnected_; }

    // Whether the retries end, without a new attempt: a connection with the new settings is started the
    // way it always is, by the user or by what the app does for them.
    bool isEndedBy(const Change &change) const
    {
        return isActive() && (change.isProxyChanged || change.isProtocolChanged || change.isImportedProfileGone ||
                              (isAppStart_ && !change.isFirewallAlwaysOn));
    }

private:
    bool isAppStart_ = false;
    bool wasConnected_ = false;
    std::size_t step_ = 0;
    ConnectError lastError_ = ConnectError::kNoError;
};

} // namespace proxy_retry
