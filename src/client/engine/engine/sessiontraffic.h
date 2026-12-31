#pragma once

#include <optional>

#include "adaptergatewayinfo.h"
#include "types/proxysettings.h"
#include "utils/dns_utils/dnsserversconfiguration.h"

#ifndef _WIN32
#include <net/if.h>
#endif

// How the app's own traffic (API requests, name lookups, the VPN exit check) travels in a VPN session.
//
// Without a proxy, as upstream: directly while not connected, by the system's routes while connected.
//
// In a session through a proxy, nothing of the app's own goes out directly, with the firewall on or off:
// - Ordinary requests use the session's proxy from its start to its end, connected or not. "Connected" does not mean
//   that the tunnel carries everything (an imported profile may route a few addresses only), so it is no reason to
//   leave the proxy.
// - What is about the VPN itself (the exit check, the bridge API, decoy traffic) and every name lookup use the tunnel's
//   adapter and nothing else while it is up. A profile that does not carry them makes them fail; the proxy never
//   answers in the tunnel's place.
// http, resolver: wsnet's WSNetHttpNetworkManager and WSNetDnsResolver (tests: recorders).
namespace session_traffic {

template <typename Http>
void applyProxy(Http &http, const types::ProxySettings &proxy)
{
    http.setProxySettings(proxy.curlAddress().toStdString(), proxy.getUsername().toStdString(), proxy.getPassword().toStdString());
}

inline VpnTunnelAdapter tunnelOf(const AdapterGatewayInfo &adapter)
{
    VpnTunnelAdapter tunnel;
    if (adapter.adapterIpV4().isValid()) {
        tunnel.ipv4 = adapter.adapterIpV4().toString();
    }
    if (adapter.adapterIpV6().isValid()) {
        tunnel.ipv6 = adapter.adapterIpV6().toString();
    }
    tunnel.interfaceName = adapter.adapterName().toStdString();
#ifdef _WIN32
    tunnel.interfaceIndex = static_cast<std::uint32_t>(adapter.ifIndex());
#else
    tunnel.interfaceIndex = if_nametoindex(tunnel.interfaceName.c_str());
#endif
    return tunnel;
}

// The tunnel is up. sessionProxy: the proxy that the connection was made with.
template <typename Http, typename Resolver>
void onTunnelUp(Http &http, Resolver &resolver, DnsServersConfiguration &dns, const types::ProxySettings &sessionProxy,
                const AdapterGatewayInfo &adapter)
{
    if (!sessionProxy.isProxyEnabled()) {
        applyProxy(http, types::ProxySettings());
        dns.setConnectedState(adapter.dnsServersAsStringList());
        dns.applyTo(resolver);
        return;
    }
    const VpnTunnelAdapter tunnel = tunnelOf(adapter);
    dns.setConnectedState(adapter.dnsServersAsStringList(), tunnel);
    dns.applyTo(resolver);  // before the requests in the tunnel, which look their names up there
    http.setTunnel(tunnel.ipv4, tunnel.ipv6, tunnel.interfaceIndex, tunnel.interfaceName);
}

// The tunnel is down (disconnected, or reconnecting).
template <typename Http, typename Resolver>
void onTunnelDown(Http &http, Resolver &resolver, DnsServersConfiguration &dns, const types::ProxySettings &sessionProxy)
{
    http.clearTunnel();  // before the lookups may use other servers
    applyProxy(http, sessionProxy);
    dns.setDisconnectedState();
    dns.applyTo(resolver);
}

// What measures the way to a server goes out directly: ICMP pings (Windows and wsnet know no proxy for them), the packet size
// detection, and the lookups of imported profiles' servers. Called with every change of a proxy setting, before anything uses
// the new one. When it returns nothing of the kind is sent any more, whatever was waiting for its turn included; without a
// proxy new ones start.
// icmp: wsnet's WSNetPingManager; packetSize, keepAlive, locations: the engine's PacketSizeController, KeepAliveManager and
// LocationsModel, null before they are created (tests: recorders).
// isAnyProxySelected: in the settings, or used by the session. isProxied: the requests use one now.
template <typename Icmp, typename PacketSize, typename KeepAlive, typename Locations>
void applyDirectProbes(Icmp &icmp, PacketSize *packetSize, KeepAlive *keepAlive, Locations *locations, bool isAnyProxySelected, bool isProxied)
{
    icmp.setIcmpAllowed(!isAnyProxySelected);
    if (packetSize) {
        packetSize->setDetectionAllowed(!isAnyProxySelected);
    }
    if (!isAnyProxySelected) {
        return;
    }
    if (keepAlive) {
        // Until the next connection: it has no address to ping without a lookup of its own.
        keepAlive->setTunnelLookupsOnly(true);
    }
    if (locations) {
        locations->cancelIcmpPings();
        if (isProxied) {
            locations->cancelCustomConfigLookups();
        }
    }
}

// How the exit address of the connected VPN may be found out.
enum class ExitCheck {
    kMyIpRequest,  // the API's my-ip request, as upstream
    kTunnelTest    // the tunnel test only: the my-ip request goes through the proxy and would show the proxy's exit
};
inline ExitCheck exitCheck(bool isProxiedSession)
{
    return isProxiedSession ? ExitCheck::kTunnelTest : ExitCheck::kMyIpRequest;
}

// What a finished tunnel test means for the user.
struct TestReport
{
    bool isSuccess;
    bool isExitUnverified;  // shown as "could not be verified", and no address is shown as the VPN's
    bool mayStartDecoyTraffic;
};
inline TestReport testReport(bool isSuccess, bool isProxiedSession)
{
    const bool isUnverified = !isSuccess && isProxiedSession;
    return {isSuccess, isUnverified, !isUnverified};
}

} // namespace session_traffic
