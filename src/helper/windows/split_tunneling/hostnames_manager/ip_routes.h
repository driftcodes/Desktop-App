#pragma once

#include <WinSock2.h>
#include <ws2ipdef.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>

#include <map>
#include <mutex>
#include <vector>

#include "types/ipaddress.h"
#include "route_set.h"

// Manages a set of system routes for split-tunneling host pinning.
// Dual-stack (IPv4 + IPv6) — uses the modern netioapi.h API (MIB_IPFORWARD_ROW2 /
// *IpForwardEntry2). Family is dispatched per route based on the destination's family;
// IPv4 destinations use gatewayIp, IPv6 destinations use gatewayIpV6.
class IpRoutes
{
public:
    IpRoutes();

    // isExclude: in exclude mode a destination that is already directly attached over a live
    // interface is left to its own on-link route instead of being pinned to the gateway — see
    // collectOnLinkRoutes() and route_set::directPath() (an on-link route on the Windscribe tunnel does not
    // count). Loopback is never routed. Inclusive mode otherwise always installs the route, since the point there
    // is to pull the destination into the tunnel.
    // false if a route could not be created, or one that should go could not be deleted (it stays
    // tracked and is deleted again on the next call).
    bool setIps(const types::IpAddress &gatewayIp,
                const types::IpAddress &gatewayIpV6,
                unsigned long ifIndex,
                const std::vector<types::IpAddressRange> &ips,
                bool isExclude);
    bool clear();
    // A route that should be gone could not be deleted yet.
    bool hasLeftovers();
    // Whether these destinations are in place (see route_set::RouteSet::isApplied).
    bool areApplied(const std::vector<types::IpAddressRange> &ips);

private:
    std::recursive_mutex mutex_;
    route_set::RouteSet<types::IpAddressRange, MIB_IPFORWARD_ROW2> routes_;
    // Deletes the route; its ownership record goes once the route is gone.
    static route_set::DeleteResult removeRoute(const MIB_IPFORWARD_ROW2 &row);
    // The routes a previous helper instance created (recorded) and that are still exactly in place:
    // owned again. Records of routes that are gone are dropped; one whose lookup failed (or a read of
    // the records that failed) is tried again on the next route change.
    void adoptRecordedRoutes();
    bool isLedgerAdoptionPending_ = false;
};
