#pragma once

// When the program serving the local SOCKS5 proxy is exempted from the split tunnel driver's UDP redirect
// (helper/common/udp_redirect_exemption.h): only while the current attempt or session is OpenVPN UDP
// through that proxy, and only if the program is excluded (without the exclusion there is no redirect).
// Decided anew for every attempt, never replayed after a helper restart. It never holds an attempt or a
// session back: without it the UDP attempt fails as before, and nothing is sent outside the VPN.
//
// Pure (standard library only), unit-tested in proxy/tests/proxyowner.test.cpp.

#include <functional>
#include <string>
#include <utility>
#include <vector>

#include "../../../../helper/common/udp_redirect_exemption.h"

namespace proxy_owner {

class UdpExemption
{
public:
    using State = udp_redirect_exemption::State;
    using Apps = std::vector<std::wstring>;
    // Sends the programs to the helper (empty: none) and returns its answer (kUnknown: no answer).
    using Send = std::function<State(const Apps &)>;
    // The programs serving the proxy now if all of them are excluded, else empty.
    using FindApps = std::function<Apps()>;

    UdpExemption(Send send, FindApps findApps) : send_(std::move(send)), findApps_(std::move(findApps)) {}

    // Every attempt, before it reaches the proxy or the network.
    void onAttempt(bool isSocksUdp)
    {
        isSocksUdp_ = isSocksUdp;
        isConnected_ = false;
        decide();
    }

    // reported: the state in the helper's answer to the connected status.
    void onConnected(State reported)
    {
        isConnected_ = true;
        if (apps_.empty()) {
            // One is in place, or could not be removed, although none is wanted.
            mayBeHeld_ = mayBeHeld_ || reported == State::kApplied || reported == State::kFailed;
            clear();
            return;
        }
        state_ = reported;
        if (state_ != State::kApplied) {
            set(1);
        }
    }

    // Reconnecting: what is in place stays until the next attempt decides.
    void onTunnelLost() { isConnected_ = false; }

    // Cancel, disconnect or error.
    void onSessionEnded()
    {
        isSocksUdp_ = false;
        apps_.clear();
        clear();
    }

    // After new split tunneling settings were sent to the helper.
    void onSplitTunnelChanged() { decide(); }

    // A restarted helper took this client's state, which does not include the exemption. A tunnel that
    // survived needs it again; for one that is gone the next attempt decides.
    void onHelperRestored(bool isTunnelGone)
    {
        if (isTunnelGone) {
            isConnected_ = false;
        }
        if (isConnected_ && isSocksUdp_) {
            decide();
        }
    }

    // The programs the exemption is wanted for; empty: none.
    const Apps &apps() const { return apps_; }
    // The helper's last answer.
    State state() const { return state_; }
    // Wanted but not in place: OpenVPN UDP through the proxy is not expected to work.
    bool isMissing() const { return !apps_.empty() && state_ != State::kApplied; }

private:
    void decide()
    {
        apps_ = isSocksUdp_ ? findApps_() : Apps();
        if (apps_.empty()) {
            clear();
        } else {
            set(2);
        }
    }

    void set(int tries)
    {
        for (int i = 0; i < tries && (i == 0 || state_ != State::kApplied); ++i) {
            state_ = send_(apps_);
        }
        mayBeHeld_ = true;
    }

    // Sent only if the helper may hold a request, in place or not: one it could not apply yet it installs
    // with a later redirect. So a session without OpenVPN UDP through SOCKS5 never sends the command. Not
    // confirmed after a second try: tried again at the next event.
    void clear()
    {
        for (int i = 0; i < 2 && mayBeHeld_; ++i) {
            state_ = send_(Apps());
            mayBeHeld_ = state_ != State::kCleared;
        }
    }

    Send send_;
    FindApps findApps_;
    Apps apps_;
    State state_ = State::kCleared;
    bool mayBeHeld_ = false;
    bool isSocksUdp_ = false;
    bool isConnected_ = false;
};

} // namespace proxy_owner
