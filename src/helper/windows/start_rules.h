#pragma once

#include <cstdint>
#include <vector>

#include "lan_rules.h"
#include "scoped_permit_plan.h"

// The first seconds of Windows. The main firewall's rules are persistent: Windows applies them once its
// filtering engine (the BFE service) runs, but its network is up shortly before. Seen with Always On on
// build #37: DNS questions and NetBIOS broadcasts at 3.4 s, the engine at 3.5 s.
//
// Windows has boot-time filters for that: in force as soon as the network driver runs, and switched off
// by Windows itself the moment the persistent ones apply, without a gap between them. So the firewall
// puts in a boot-time copy of its smallest set (the default blocks and FirewallFilter::addEssentialPermits)
// with its rules, and takes it out with them. It never affects a running Windows.
//
// Portable, so it can be tested: start_filters.cpp turns the rules into Windows filters.
namespace start_rules {

enum class Layer {
    kPrograms,    // what programs send, and what they accept
    kUnanswered   // what arrives for a port nobody listens on, before Windows refuses it. No program is
                  // involved, so the blocks above do not see the refusal it would send.
};

struct Rule
{
    Layer layer = Layer::kPrograms;
    bool isV6 = false;
    bool isPermit = false;
    uint8_t weight = 0;
    uint8_t protocol = 0;                       // 0: any
    uint16_t localPort = 0;                     // 0: any
    uint16_t remotePort = 0;                    // 0: any
    uint16_t icmpTypeLow = 0;                   // both 0: any (with protocol ICMPv6 only)
    uint16_t icmpTypeHigh = 0;
    bool isServiceHostOnly = false;             // svchost.exe, which hosts the DHCP client
    std::vector<types::IpAddressRange> remotes; // empty: any
    // Also in force once Windows runs. Only for kUnanswered: the main firewall has no such rule.
    bool isPersistentToo = false;

    bool isDefaultBlock() const
    {
        return !isPermit && protocol == 0 && localPort == 0 && remotePort == 0 && icmpTypeHigh == 0 &&
               !isServiceHostOnly && remotes.empty();
    }
};

// The values of IANA's protocol numbers (the Windows headers' names are not portable).
constexpr uint8_t kUdp = 17;
constexpr uint8_t kIcmpV6 = 58;

inline std::vector<Rule> rules()
{
    std::vector<Rule> result;
    const auto add = [&result](bool isV6, bool isPermit, uint8_t weight) -> Rule & {
        Rule rule;
        rule.isV6 = isV6;
        rule.isPermit = isPermit;
        rule.weight = weight;
        result.push_back(rule);
        return result.back();
    };
    add(false, false, 0);
    add(true, false, 0);

    // DHCP.
    for (const uint16_t port : {uint16_t(68), uint16_t(67)}) {
        Rule &dhcp = add(false, true, 5);
        dhcp.protocol = kUdp;
        dhcp.localPort = port;
    }
    // DHCPv6, with the link's own servers.
    Rule &dhcpV6 = add(true, true, 5);
    dhcpV6.protocol = kUdp;
    dhcpV6.localPort = lan_rules::kDhcpV6ClientPort;
    dhcpV6.remotePort = lan_rules::kDhcpV6ServerPort;
    dhcpV6.isServiceHostOnly = true;
    dhcpV6.remotes = lan_rules::dhcpV6Peers();

    // This computer itself.
    add(false, true, 8).remotes = {types::IpAddressRange("127.0.0.0/8")};
    add(true, true, 8).remotes = {types::IpAddressRange("::1/128")};

    // IPv6 link-local, but no DNS to it: a router can be a resolver, and the DNS baseline is not in force yet.
    add(true, true, 8).remotes = {types::IpAddressRange("fe80::/10")};
    Rule &linkLocalDns = add(true, false, 9);
    linkLocalDns.remotes = {types::IpAddressRange("fe80::/10")};
    linkLocalDns.remotePort = 53;

    // Neighbor and router discovery, multicast listeners.
    for (const auto &[low, high] : {std::pair<uint16_t, uint16_t>(130, 137), std::pair<uint16_t, uint16_t>(143, 143)}) {
        Rule &icmp = add(true, true, 8);
        icmp.protocol = kIcmpV6;
        icmp.icmpTypeLow = low;
        icmp.icmpTypeHigh = high;
    }

    // No refusal (TCP reset) for a closed port, except to this computer itself. Windows's own firewall does
    // the same, but not at the moment its rules replace the boot-time ones: seen once at each start.
    for (const bool isV6 : {false, true}) {
        Rule &quiet = add(isV6, false, 0);
        quiet.layer = Layer::kUnanswered;
        quiet.isPersistentToo = true;
    }
    return result;
}

} // namespace start_rules
