#pragma once

#include <cstdint>
#include <vector>

#include "scoped_permit_plan.h"

// The local network in the main firewall and in the IPv6 block, decided in one place so the two cannot
// disagree. Portable: the callers turn the rules into Windows filters.
//
// An imported profile needs private addresses inside its tunnel (the provider's DNS, gateway, routes).
// That is a matter of the tunnel's adapter only: outside it, the local network is open with "Allow LAN
// traffic" and closed without it, whatever kind of location is selected, connected or not, and for
// adapters that appear later.
namespace lan_rules {

struct Request
{
    bool isLanAllowed = false;    // "Allow LAN traffic"
    bool isCustomConfig = false;  // an imported profile
    bool isHeld = false;          // the DNS baseline is not in place: nothing local is opened
};

inline bool isOpenOutsideTunnel(const Request &r)
{
    return r.isLanAllowed && !r.isHeld;
}

enum class Scope { kEveryAdapter, kTunnelAdapter };

struct Rule
{
    Scope scope;
    bool isPermit;
    uint8_t weight;  // within the main firewall's sublayer; the highest matching rule decides
    bool isPersistent;
    std::vector<types::IpAddressRange> ranges;
};

inline std::vector<types::IpAddressRange> ranges(const std::vector<std::string> &list)
{
    return types::IpAddressRange::fromStrings(list);
}

// Private and link-local IPv4 and IPv6 ULA (IPv6 link-local has its own rule: neighbor discovery).
inline std::vector<types::IpAddressRange> privateRanges()
{
    return ranges({"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7"});
}
inline std::vector<types::IpAddressRange> multicastRanges()
{
    return ranges({"224.0.0.0/4", "ff00::/8"});
}
inline types::IpAddressRange reservedRange()
{
    return types::IpAddressRange(std::string("10.255.255.0/24"));
}

// The main firewall's local-network rules. The other rules they compete with: every address blocked (0),
// the tunnel's own permit (1), exceptions (2), DHCP (5), the reserved range in the tunnel (8), loopback,
// link-local and neighbor discovery (8).
inline std::vector<Rule> mainFirewallRules(const Request &r)
{
    std::vector<types::IpAddressRange> local = privateRanges();
    const std::vector<types::IpAddressRange> multicast = multicastRanges();
    local.insert(local.end(), multicast.begin(), multicast.end());

    std::vector<Rule> rules;
    // An explicit block when closed: it also takes precedence over the split tunneling permits (2).
    rules.push_back(Rule{Scope::kEveryAdapter, isOpenOutsideTunnel(r), 4, true, local});
    // Windscribe's in-tunnel addresses never leave outside the tunnel, whatever the setting.
    rules.push_back(Rule{Scope::kEveryAdapter, false, 5, true, {reservedRange()}});
    if (r.isCustomConfig) {
        if (!r.isHeld) {
            rules.push_back(Rule{Scope::kTunnelAdapter, true, 6, false, local});
        }
    } else if (r.isLanAllowed) {
        // Windscribe's servers: the local network never enters the tunnel. (With it closed, the block
        // for every adapter does this too.)
        rules.push_back(Rule{Scope::kTunnelAdapter, false, 6, false, local});
    }
    return rules;
}

// An address the connection itself has to reach outside the tunnel (the VPN server of a session without
// a proxy, or the proxy). A public one has an ordinary exception; one in the local network needs a permit
// above the local-network block, for exactly that address and the programs that use it.
enum class EndpointPermit {
    kNone,      // no address, not a valid one, nothing local may be opened, or in the reserved range
    kOrdinary,  // the exception every endpoint has
    kLocal      // above the local-network block
};
constexpr uint8_t kLocalEndpointWeight = 6;

inline bool isReservedAddress(const types::IpAddress &address)
{
    return scoped_permits::rangeContains(reservedRange(), address);
}

inline EndpointPermit endpointPermit(const Request &r, const types::IpAddress &address)
{
    if (!address.isValid() || isReservedAddress(address)) {
        return EndpointPermit::kNone;
    }
    for (const auto &range : privateRanges()) {
        if (scoped_permits::rangeContains(range, address)) {
            return r.isHeld ? EndpointPermit::kNone : EndpointPermit::kLocal;
        }
    }
    return EndpointPermit::kOrdinary;
}

// The local DNS servers (port 53, Windscribe's own programs) for an imported profile's hostname, which is
// looked up before the tunnel is up, usually at the router. dnsServers: the servers the client names for
// that lookup, and only while it runs; no other exception is ever one (review of c1c32a43, finding 4: a
// proxy or a ping target in the local network had become a DNS server). Every other program stays out, as
// with "Allow LAN traffic" off.
inline std::vector<types::IpAddressRange> localDnsServers(const Request &r, const std::vector<types::IpAddress> &dnsServers)
{
    std::vector<types::IpAddressRange> servers;
    if (r.isCustomConfig && !isOpenOutsideTunnel(r)) {
        for (const auto &address : dnsServers) {
            if (endpointPermit(r, address) == EndpointPermit::kLocal) {
                servers.push_back(types::IpAddressRange(address, address.isV4() ? 32 : 128));
            }
        }
    }
    return servers;
}

constexpr uint8_t kTcp = 6;
constexpr uint8_t kUdp = 17;
constexpr uint16_t kDnsPort = 53;

// What the connection itself uses, as the client names it.
struct Endpoints
{
    types::IpAddress server;        // the VPN server, of a session without a proxy
    uint16_t serverPort = 0;        // 0: not known, any
    uint8_t serverProtocol = 0;     // kTcp, kUdp; 0: not known, any (then any port too)
    types::IpAddress proxy;
    uint16_t proxyPort = 0;         // TCP
    uint16_t proxyRelayPort = 0;    // the UDP relay the SOCKS5 proxy opened for this attempt; 0: none
    std::vector<types::IpAddress> dnsServers;  // see localDnsServers
    // The advanced parameters' "remote", which OpenVPN connects to in the place of the server; set while a
    // session does. See customRemotePermits.
    types::IpAddress customRemote;
    uint16_t customRemotePort = 0;     // 0: not known, any
    uint8_t customRemoteProtocol = 0;  // kTcp, kUdp; 0: not known, either
    // Where ctrld (Connected DNS) looks its upstream's name up before the tunnel is up. See ctrldBootstrapPermits.
    types::IpAddress ctrldBootstrapDns;
};

// A permit above the local-network block: one address, the programs that use it, and what they use it for.
enum class Programs {
    kVpn,        // the VPN programs and the system's own (WireGuard's driver)
    kWindscribe  // Windscribe's own programs
};
struct LocalPermit
{
    Programs programs;
    types::IpAddressRange range;
    uint8_t protocol;     // 0: any
    uint16_t remotePort;  // 0: any
};

inline std::vector<LocalPermit> localPermits(const Request &r, const Endpoints &e)
{
    std::vector<LocalPermit> permits;
    const auto only = [](const types::IpAddress &address) { return types::IpAddressRange(address, address.isV4() ? 32 : 128); };
    if (endpointPermit(r, e.server) == EndpointPermit::kLocal) {
        permits.push_back({Programs::kVpn, only(e.server), e.serverProtocol, e.serverProtocol != 0 ? e.serverPort : uint16_t(0)});
    }
    if (endpointPermit(r, e.proxy) == EndpointPermit::kLocal) {
        if (e.proxyPort != 0) {
            permits.push_back({Programs::kWindscribe, only(e.proxy), kTcp, e.proxyPort});
        }
        if (e.proxyRelayPort != 0) {
            permits.push_back({Programs::kWindscribe, only(e.proxy), kUdp, e.proxyRelayPort});
        }
    }
    for (const auto &server : localDnsServers(r, e.dnsServers)) {
        permits.push_back({Programs::kWindscribe, server, kUdp, kDnsPort});
        permits.push_back({Programs::kWindscribe, server, kTcp, kDnsPort});
    }
    return permits;
}

// The permits for the advanced parameters' remote, for OpenVPN only (WireGuard and IKEv2 connect to the
// session's server, which has its own). It was open to every program, at all times. Always TCP or UDP, never
// "any protocol": the programs include the system's own (OpenVPN's driver), and with it a ping would be
// covered whoever sends it. In the local network the "Allow LAN traffic" setting decides, as before.
struct CustomRemotePermit
{
    types::IpAddressRange range;
    uint8_t protocol;
    uint16_t remotePort;  // 0: any
};
inline std::vector<CustomRemotePermit> customRemotePermits(const Request &r, const Endpoints &e)
{
    std::vector<CustomRemotePermit> permits;
    if (!e.customRemote.isV4() || endpointPermit(r, e.customRemote) != EndpointPermit::kOrdinary) {
        return permits;
    }
    for (const uint8_t protocol : {kTcp, kUdp}) {
        if (e.customRemoteProtocol == 0 || e.customRemoteProtocol == protocol) {
            permits.push_back({types::IpAddressRange(e.customRemote, 32), protocol, e.customRemotePort});
        }
    }
    return permits;
}

// For ctrld only, and only a question to that one server: UDP, port 53. Two of Control D's servers were open to all of
// Windscribe's programs, on every port, whenever the VPN was not connected, whether ctrld ran or not.
struct CtrldBootstrapPermit
{
    types::IpAddressRange range;
    uint8_t protocol;
    uint16_t remotePort;
};
inline std::vector<CtrldBootstrapPermit> ctrldBootstrapPermits(const Request &r, const Endpoints &e)
{
    if (!e.ctrldBootstrapDns.isV4() || endpointPermit(r, e.ctrldBootstrapDns) != EndpointPermit::kOrdinary) {
        return {};
    }
    return {{types::IpAddressRange(e.ctrldBootstrapDns, 32), kUdp, kDnsPort}};
}

// DHCPv6: UDP from port 546 to a server's port 547 and its replies. Requests go to the link's servers and
// relays (ff02::1:2); the answers, and unicast requests a server allows, are link-local. The permit names
// the program, svchost.exe, not the service: any Windows service hosted by it could use these ports with
// these addresses, not the DHCP client alone.
constexpr uint16_t kDhcpV6ClientPort = 546;
constexpr uint16_t kDhcpV6ServerPort = 547;
inline std::vector<types::IpAddressRange> dhcpV6Peers()
{
    return ranges({"ff02::1:2/128", "fe80::/10"});
}

} // namespace lan_rules
