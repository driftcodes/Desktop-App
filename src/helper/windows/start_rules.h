#pragma once

#include <cstdint>
#include <utility>
#include <vector>

#include "lan_rules.h"
#include "scoped_permit_plan.h"

// The first seconds of Windows. The main firewall's rules are persistent: Windows applies them once its
// filtering engine (the BFE service) runs, but its network is up shortly before. Seen with Always On on
// build #37: DNS questions and NetBIOS broadcasts at 3.4 s, the engine at 3.5 s.
//
// Windows has boot-time filters for that: in force as soon as the network driver runs, and switched off
// by Windows itself the moment the persistent ones apply, without a gap between them. So the firewall
// puts in boot-time blocks with its rules, and takes them out with them. They never affect a running
// Windows, so they permit less than FirewallFilter::addEssentialPermits: only what gets the network up.
//
// Portable, so it can be tested: start_filters.cpp turns the rules into Windows filters.
namespace start_rules {

enum class Layer {
    kPrograms,    // what programs send, and what they accept
    kUnanswered,  // what arrives for a port nobody listens on, before Windows refuses it with a TCP reset.
                  // No program is involved, so the blocks above do not see the refusal it would send.
    kErrorReplies // the ICMP errors Windows itself sends, for example for a closed UDP port. The layer above
                  // does not stop these.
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
    uint16_t icmpTypeLow = 0;                   // both 0: any (with protocol ICMPv6 or kErrorReplies only)
    uint16_t icmpTypeHigh = 0;
    bool hasIcmpCode = false;                   // false: any (true with kErrorReplies only)
    uint16_t icmpCode = 0;
    bool isServiceHostOnly = false;             // svchost.exe, which hosts the DHCP client
    std::vector<types::IpAddressRange> remotes; // empty: any
    // Also in force once Windows runs. Not for kPrograms: the main firewall has rules for those only.
    bool isPersistentToo = false;

    bool isDefaultBlock() const
    {
        return !isPermit && protocol == 0 && localPort == 0 && remotePort == 0 && icmpTypeHigh == 0 && !hasIcmpCode &&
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

    // DHCP and DHCPv6, for Windows's own client (in svchost.exe) and towards a server's port only. A DHCP
    // server can have any address: the first requests are broadcast, but the answers come from its own.
    Rule &dhcp = add(false, true, 5);
    dhcp.protocol = kUdp;
    dhcp.localPort = 68;
    dhcp.remotePort = 67;
    dhcp.isServiceHostOnly = true;
    Rule &dhcpV6 = add(true, true, 5);
    dhcpV6.protocol = kUdp;
    dhcpV6.localPort = lan_rules::kDhcpV6ClientPort;
    dhcpV6.remotePort = lan_rules::kDhcpV6ServerPort;
    dhcpV6.isServiceHostOnly = true;
    dhcpV6.remotes = lan_rules::dhcpV6Peers();

    // This computer itself.
    add(false, true, 8).remotes = {types::IpAddressRange("127.0.0.0/8")};
    add(true, true, 8).remotes = {types::IpAddressRange("::1/128")};

    // Neighbor and router discovery, multicast listeners: all that IPv6 needs of the local network besides
    // DHCPv6. The rest of link-local stays closed, DNS to a router included.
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

    // Nor an ICMP error, whatever it is about, except to this computer itself. Seen with build #39: "port
    // unreachable" to two strangers' UDP packets, 16 s and 31 s after the start; Windows's own firewall had
    // not loaded its rules yet, and permits these errors until then.
    // Permitted are the two errors a router sends about a packet it passes on, for a computer that shares its
    // connection: without the first, the others' connections hang. What is addressed to this computer never
    // causes them.
    for (const bool isV6 : {false, true}) {
        Rule &silent = add(isV6, false, 0);
        silent.layer = Layer::kErrorReplies;
        silent.isPersistentToo = true;
        // Too big: 3/4 (fragmentation needed), ICMPv6 2/0. Hop limit reached on the way: 11/0, ICMPv6 3/0.
        for (const auto &[type, code] : {std::pair<uint16_t, uint16_t>(isV6 ? 2 : 3, isV6 ? 0 : 4),
                                         std::pair<uint16_t, uint16_t>(isV6 ? 3 : 11, 0)}) {
            Rule &router = add(isV6, true, 1);
            router.layer = Layer::kErrorReplies;
            router.isPersistentToo = true;
            router.icmpTypeLow = router.icmpTypeHigh = type;
            router.hasIcmpCode = true;
            router.icmpCode = code;
        }
    }
    return result;
}

} // namespace start_rules
