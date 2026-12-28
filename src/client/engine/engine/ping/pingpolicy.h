#pragma once

// How a location's latency is measured. Windows does not say which program sends an ICMP ping, so with the
// firewall on a ping could only be permitted for every program: any of them could then show the target this
// computer's own address. Over HTTP it is a connection of Windscribe's own, permitted for its programs only.
namespace ping_policy {

enum class Method { kNone, kHttp, kIcmp };

// isIcmpWanted: the target's own method, or the advanced parameters' for all of them. hasHttpHost: the target
// can be measured over HTTP (Windscribe's locations; not an imported profile's server). kNone: not measured
// now, and not counted as failed; the latency stays as it was, or unknown.
inline Method method(bool isIcmpWanted, bool hasHttpHost, bool isIcmpAllowed)
{
    if (!isIcmpWanted) {
        return Method::kHttp;
    }
    if (isIcmpAllowed) {
        return Method::kIcmp;
    }
    return hasHttpHost ? Method::kHttp : Method::kNone;
}

} // namespace ping_policy
