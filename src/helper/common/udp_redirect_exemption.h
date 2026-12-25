#pragma once

// Windows: the local SOCKS5 proxy's exemption from the split tunnel driver's UDP redirect. An excluded
// program's UDP sockets are bound to the physical adapter, loopback ones too, which breaks the UDP relay
// OpenVPN needs. While OpenVPN UDP runs through that proxy the helper permits its program's UDP binds
// ahead of the redirect. Its TCP, every other program and the blocks on the VPN adapter are unchanged.
//
// The helper's answer to setUdpRedirectExemption, and the last field of its connect status answer:
// what is in place, read back from Windows. During a VPN session the helper keeps what was asked for
// whatever it answered, and installs it with a redirect that comes later. So only kCleared, as the answer
// to an empty list, ends a request.
namespace udp_redirect_exemption {

enum class State {
    kUnknown = 0,  // a commit, a rollback or the read-back failed; also: no answer, or not readable
    kApplied,      // every filter is in place
    kCleared,      // none is, as asked
    kNotActive,    // no redirect is installed, so there is nothing to exempt from
    kNotExcluded,  // not an excluded program, or not Exclusive mode: none is in place
    kFailed        // not changed: what was in place before still is
};

inline State fromWire(int value)
{
    return value > static_cast<int>(State::kUnknown) && value <= static_cast<int>(State::kFailed) ? static_cast<State>(value)
                                                                                                  : State::kUnknown;
}

// Known not to be in place now (it may still be asked for).
inline bool isKnownAbsent(State state)
{
    return state == State::kCleared || state == State::kNotActive || state == State::kNotExcluded;
}

inline const char *toString(State state)
{
    switch (state) {
    case State::kUnknown: return "unknown";
    case State::kApplied: return "applied";
    case State::kCleared: return "cleared";
    case State::kNotActive: return "not active";
    case State::kNotExcluded: return "not excluded";
    case State::kFailed: return "failed";
    }
    return "unknown";
}

} // namespace udp_redirect_exemption
