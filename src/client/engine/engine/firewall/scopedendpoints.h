#pragma once

#include <QSet>
#include <QString>

// The addresses the connection itself uses, each with what it is used for, for the firewall's permits in
// the local network (Windows, with "Allow LAN traffic" off: src/helper/windows/lan_rules.h). Kept apart
// from the lists of general exceptions: being in one of those never makes an address one of these.
struct ScopedEndpoints
{
    QString proxyIp;          // "" none
    uint proxyPort = 0;       // TCP
    uint proxyRelayPort = 0;  // UDP: the relay the SOCKS5 proxy opened for the current attempt; 0 none
    uint serverPort = 0;      // of the VPN server a session without a proxy connects to; 0 not known (any)
    uint serverProtocol = 0;  // IPPROTO_TCP, IPPROTO_UDP; 0 not known (any, and any port)
    QSet<QString> dnsServers; // for an imported profile's hostname, while it is looked up
    // Latency ping targets, without a proxy and while not connected: only the ping itself (an ICMP echo
    // request), for every program, because Windows does not attribute a ping to the program that sent it.
    // Their other ports are for Windscribe's programs only (getWindscribeOnlyIPAddressesForNotConnectedState).
    QSet<QString> pingTargets;

    bool operator==(const ScopedEndpoints &o) const
    {
        return proxyIp == o.proxyIp && proxyPort == o.proxyPort && proxyRelayPort == o.proxyRelayPort &&
               serverPort == o.serverPort && serverProtocol == o.serverProtocol && dnsServers == o.dnsServers &&
               pingTargets == o.pingTargets;
    }
    bool operator!=(const ScopedEndpoints &o) const { return !(*this == o); }
};
