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

// Which of the listed exceptions are DNS servers in the local network that Windscribe itself may ask (port
// 53, its own programs only): an imported profile's hostname is looked up before the tunnel is up, usually
// at the router. Every other program stays out, as with "Allow LAN traffic" off.
inline std::vector<types::IpAddressRange> localDnsServers(const Request &r, const std::vector<types::IpAddress> &exceptions)
{
    std::vector<types::IpAddressRange> servers;
    if (r.isCustomConfig && !isOpenOutsideTunnel(r)) {
        for (const auto &address : exceptions) {
            if (endpointPermit(r, address) == EndpointPermit::kLocal) {
                servers.push_back(types::IpAddressRange(address, address.isV4() ? 32 : 128));
            }
        }
    }
    return servers;
}

// DHCPv6, for the DHCP client only: UDP from port 546 to a server's port 547 and its replies. Requests go
// to the link's servers and relays (ff02::1:2); the answers, and unicast requests a server allows, are
// link-local.
constexpr uint16_t kDhcpV6ClientPort = 546;
constexpr uint16_t kDhcpV6ServerPort = 547;
inline std::vector<types::IpAddressRange> dhcpV6Peers()
{
    return ranges({"ff02::1:2/128", "fe80::/10"});
}

} // namespace lan_rules
