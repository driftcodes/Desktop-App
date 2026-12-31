#pragma once

// The OpenVPN command-line arguments for the user's HTTP/SOCKS proxy, and when the helper must refuse
// to start OpenVPN rather than drop them. Shared by the Windows, macOS and Linux helpers; pure, so it
// is unit-tested on its own (src/helper/windows/tests/openvpnproxyargs.test.cpp).
//
// OpenVPN offers a SOCKS proxy exactly one authentication method (socks.c): "no authentication"
// without an authfile, "username/password" with one. "stdin" (the credentials then come from the
// management interface) is passed only when the user configured a username; always passing it would
// break a proxy that accepts only "no authentication" (Throne's local port, for one).

#include <string>
#include <vector>

namespace openvpn_proxy_args {

// Which way the proxy arguments were refused (the helper logs it and does not start OpenVPN).
enum class Refusal {
    kNone,
    kInvalidAddress,   // not an IP literal (the client only ever sends one)
    kInvalidPort,      // 0 or above 65535
    kBothProxies,      // HTTP and SOCKS at once
    kDcoWithProxy,     // Windows: the DCO adapter was prepared, and DCO cannot carry a proxy
    kRestartGuardWithoutSocks,    // the UDP-over-SOCKS launch without a SOCKS proxy
    kSocksUdpWithoutRestartGuard, // a UDP config with a SOCKS proxy through the ordinary launch
    kHostnameWithProxy,           // a config with a proxy and a hostname (server, route or local address)
};

inline const char *toString(Refusal r)
{
    switch (r) {
    case Refusal::kNone: return "none";
    case Refusal::kInvalidAddress: return "the proxy address is not an IP address";
    case Refusal::kInvalidPort: return "the proxy port is not in 1-65535";
    case Refusal::kBothProxies: return "both an HTTP and a SOCKS proxy were given";
    case Refusal::kDcoWithProxy: return "the DCO driver cannot carry a proxy";
    case Refusal::kRestartGuardWithoutSocks: return "OpenVPN UDP over SOCKS was requested without a SOCKS proxy";
    case Refusal::kSocksUdpWithoutRestartGuard:
        return "OpenVPN UDP over SOCKS was requested without its restart protection (an app of another version?)";
    case Refusal::kHostnameWithProxy:
        return "the config has a hostname, or lets the server send one: OpenVPN would look it up outside the proxy, or leave the choice of the address to the proxy";
    }
    return "unknown";
}

inline bool isValidPort(unsigned int port)
{
    return port >= 1 && port <= 65535;
}

// isIpLiteral: the platform's IP validator (applied only to a non-empty address).
template <class Str, class IsIp>
Refusal check(const Str &httpProxy, unsigned int httpPort, const Str &socksProxy, unsigned int socksPort,
              bool useDco, IsIp isIpLiteral)
{
    if (!httpProxy.empty() && !socksProxy.empty())
        return Refusal::kBothProxies;
    const bool isHttp = !httpProxy.empty();
    const Str &address = isHttp ? httpProxy : socksProxy;
    if (address.empty())
        return Refusal::kNone;    // no proxy
    if (!isIpLiteral(address))
        return Refusal::kInvalidAddress;
    if (!isValidPort(isHttp ? httpPort : socksPort))
        return Refusal::kInvalidPort;
    // Never silently drop the proxy: OpenVPN would then dial the server directly.
    if (useDco)
        return Refusal::kDcoWithProxy;
    return Refusal::kNone;
}

// OpenVPN UDP through a SOCKS proxy is launched only with its restart protection (--remap-usr1 SIGHUP, see
// args()). isRestartGuarded: the client used the command for that launch
// (HelperCommand::executeOpenVPNSocksUdp). isUdpConfig: what the filtered config says
// (OvpnDirectiveWhitelist::usesUdp). A client of another version that sends such a session through the
// ordinary command is refused, not launched without the protection.
template <class Str>
Refusal checkRestartGuard(const Str &socksProxy, bool isRestartGuarded, bool isUdpConfig)
{
    if (isRestartGuarded && socksProxy.empty())
        return Refusal::kRestartGuardWithoutSocks;
    if (!isRestartGuarded && !socksProxy.empty() && isUdpConfig)
        return Refusal::kSocksUdpWithoutRestartGuard;
    return Refusal::kNone;
}

// With a proxy the client looks every name up itself, through the proxy, and sends addresses. hasHostname: the
// filtered config still has one (OvpnDirectiveWhitelist::hasNameToLookUp). For UDP OpenVPN would ask the system's
// DNS servers; for TCP it would give the name to the proxy, and the client could not refuse a reserved address.
template <class Str>
Refusal checkHostnames(const Str &httpProxy, const Str &socksProxy, bool hasHostname)
{
    return hasHostname && (!httpProxy.empty() || !socksProxy.empty()) ? Refusal::kHostnameWithProxy : Refusal::kNone;
}

namespace detail {
template <class Str>
Str lit(const char *s)
{
    Str out;
    for (; *s; ++s)
        out.push_back(static_cast<typename Str::value_type>(*s));
    return out;
}
} // namespace detail

// The arguments after a successful check(): --http-proxy addr port auto, or --socks-proxy addr port
// [stdin]; nothing without a proxy.
// isRestartGuarded (OpenVPN UDP over SOCKS only): --remap-usr1 SIGHUP. On a soft restart (SIGUSR1: ping
// timeout, TLS or proxy failure) OpenVPN keeps the address it last dialed, the VPN server's, and would
// open the SOCKS control connection to that address instead of the proxy: a direct TCP connection
// (OpenVPN issue 379). SIGHUP drops the remembered addresses, so a restart can only start at the proxy.
// It is on the command line because the config-file allowlists reject remap-usr1.
template <class Str>
std::vector<Str> args(const Str &httpProxy, unsigned int httpPort, const Str &socksProxy, unsigned int socksPort,
                      bool socksAuth, bool isRestartGuarded)
{
    using detail::lit;
    if (!httpProxy.empty())
        return {lit<Str>("--http-proxy"), httpProxy, lit<Str>(std::to_string(httpPort).c_str()), lit<Str>("auto")};
    if (!socksProxy.empty()) {
        std::vector<Str> out = {lit<Str>("--socks-proxy"), socksProxy, lit<Str>(std::to_string(socksPort).c_str())};
        if (socksAuth)
            out.push_back(lit<Str>("stdin"));
        if (isRestartGuarded) {
            out.push_back(lit<Str>("--remap-usr1"));
            out.push_back(lit<Str>("SIGHUP"));
        }
        return out;
    }
    return {};
}

// A loopback proxy needs "--redirect-private local" (see the helpers' writeOVPNFile).
template <class Str>
bool isLoopbackProxy(const Str &address)
{
    return address.rfind(detail::lit<Str>("127."), 0) == 0 || address == detail::lit<Str>("::1");
}

} // namespace openvpn_proxy_args
