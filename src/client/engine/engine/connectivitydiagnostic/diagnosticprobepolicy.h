#pragma once

#include <cstdint>

#include "types/enums.h"

// When the kNoApiConnectivity diagnostic may use the network (Phase 2.1 finding F6).
//
// Its probes reach the network directly: DNS through wsnet's resolver and the OS getaddrinfo(), and
// HTTP through wsnet pinned to the addresses those lookups returned. None of them goes through the
// proxy the user selected, so with a proxy selected they are a leak (F6: after a reboot with the proxy
// not running yet, the diagnostic sent A and AAAA queries for the API host from the physical adapter
// to the network's resolver). With any proxy selected (HTTP or SOCKS5, valid or not, reachable or not,
// or Auto-detect, which may resolve to one) only the local snapshot is collected; nothing is sent.
namespace connectivity_diagnostic {

inline bool isProxySelected(PROXY_OPTION option)
{
    return option != PROXY_OPTION_NONE;
}

// The engine's three views of the proxy: the preference, the one a request in progress keeps
// (RequestProxySettings), and the one wsnet and the connections use (ProxyServerController, where
// Auto-detect is resolved). Any of them selecting a proxy closes the gate.
inline bool isAnyProxySelected(PROXY_OPTION preference, PROXY_OPTION request, PROXY_OPTION effective)
{
    return isProxySelected(preference) || isProxySelected(request) || isProxySelected(effective);
}

// The diagnostic's gate for network probes. Closed until the engine has reported the proxy state
// (nothing is known at construction: fail closed) and whenever a proxy is selected. Every change of
// state starts a new generation, so work launched under an earlier state (a lookup in flight, a
// callback queued) is recognised as stale and dropped instead of starting the next probe.
class ProbeGate
{
public:
    // true when this call changed the state (a new generation).
    bool setProxySelected(bool isSelected)
    {
        if (isKnown_ && isSelected == isSelected_) {
            return false;
        }
        isKnown_ = true;
        isSelected_ = isSelected;
        ++generation_;
        return true;
    }
    bool allowsNetworkProbes() const { return isKnown_ && !isSelected_; }
    std::uint64_t generation() const { return generation_; }
    // Work launched in generation `generation` may go on only while nothing changed since and the
    // gate is still open.
    bool isCurrent(std::uint64_t generation) const { return generation == generation_ && allowsNetworkProbes(); }

private:
    bool isKnown_ = false;
    bool isSelected_ = true;
    std::uint64_t generation_ = 0;
};

} // namespace connectivity_diagnostic
