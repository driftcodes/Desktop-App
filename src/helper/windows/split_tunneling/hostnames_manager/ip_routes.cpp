#include <WinSock2.h>
#include <ws2ipdef.h>

#include "ip_routes.h"
#include "../../adapters_info.h"
#include "../../scoped_permit_plan.h"
#include "../../service_registry.h"

#include <cstring>
#include <set>
#include <string>
#include <spdlog/spdlog.h>

#include "ws_branding.h"

namespace {

// Fill a SOCKADDR_INET from types::IpAddress. Family is taken from ip.
void fillSockaddrInet(SOCKADDR_INET *out, const types::IpAddress &ip)
{
    std::memset(out, 0, sizeof(SOCKADDR_INET));
    if (ip.isV4()) {
        out->Ipv4.sin_family = AF_INET;
        std::memcpy(&out->Ipv4.sin_addr, ip.bytes(), 4);
    } else if (ip.isV6()) {
        out->Ipv6.sin6_family = AF_INET6;
        std::memcpy(&out->Ipv6.sin6_addr, ip.bytes(), 16);
    }
}

// Returns interface metric for the given family/ifIndex; 0 on error.
ULONG getInterfaceMetric(unsigned long ifIndex, ADDRESS_FAMILY family)
{
    MIB_IPINTERFACE_ROW interfaceRow;
    std::memset(&interfaceRow, 0, sizeof(interfaceRow));
    interfaceRow.Family = family;
    interfaceRow.InterfaceIndex = ifIndex;
    DWORD dwErr = GetIpInterfaceEntry(&interfaceRow);
    if (dwErr != NO_ERROR) {
        spdlog::error("IpRoutes: GetIpInterfaceEntry(family={}) failed with error: {}",
                      static_cast<int>(family), dwErr);
        return 0;
    }
    return interfaceRow.Metric;
}

// True when the row is directly attached (unspecified next hop).
bool isOnLink(const MIB_IPFORWARD_ROW2 &row)
{
    static const IN6_ADDR kZeroV6 = {};
    if (row.NextHop.si_family == AF_INET)
        return row.NextHop.Ipv4.sin_addr.S_un.S_addr == 0;
    if (row.NextHop.si_family == AF_INET6)
        return std::memcmp(&row.NextHop.Ipv6.sin6_addr, &kZeroV6, sizeof(kZeroV6)) == 0;
    return false;
}

route_set::InterfaceState interfaceState(unsigned long ifIndex, ADDRESS_FAMILY family)
{
    MIB_IPINTERFACE_ROW interfaceRow;
    std::memset(&interfaceRow, 0, sizeof(interfaceRow));
    interfaceRow.Family = family;
    interfaceRow.InterfaceIndex = ifIndex;
    DWORD dwErr = GetIpInterfaceEntry(&interfaceRow);
    if (dwErr == ERROR_NOT_FOUND) {
        // The interface disappeared mid-scan: its routes no longer apply.
        spdlog::debug("IpRoutes: GetIpInterfaceEntry(ifIndex={}, family={}) not found", ifIndex, static_cast<int>(family));
        return route_set::InterfaceState::kDisconnected;
    }
    if (dwErr != NO_ERROR) {
        spdlog::warn("IpRoutes: GetIpInterfaceEntry(ifIndex={}, family={}) failed with error: {}",
                     ifIndex, static_cast<int>(family), dwErr);
        return route_set::InterfaceState::kUnknown;
    }
    return interfaceRow.Connected ? route_set::InterfaceState::kConnected : route_set::InterfaceState::kDisconnected;
}

types::IpAddressRange toRange(const IP_ADDRESS_PREFIX &prefix)
{
    if (prefix.Prefix.si_family == AF_INET) {
        return types::IpAddressRange(
            types::IpAddress(types::IpAddress::IPv4,
                             reinterpret_cast<const uint8_t *>(&prefix.Prefix.Ipv4.sin_addr), 4),
            static_cast<uint8_t>(prefix.PrefixLength));
    }
    if (prefix.Prefix.si_family == AF_INET6) {
        return types::IpAddressRange(
            types::IpAddress(types::IpAddress::IPv6,
                             reinterpret_cast<const uint8_t *>(&prefix.Prefix.Ipv6.sin6_addr), 16),
            static_cast<uint8_t>(prefix.PrefixLength));
    }
    return types::IpAddressRange();
}

// Destinations the OS can already reach without a gateway over a live interface.
// Windows resolves equal-prefix routes by effective metric (RouteMetric + InterfaceMetric), and the
// exclusion rows below carry the physical interface metric in both terms, so they can outrank a
// directly attached subnet's on-link row (metric 256 + interface metric) and hijack its traffic.
// Each route keeps whether its adapter may carry an exclusion (not the Windscribe tunnel), and each
// family whether its table could be read at all.
struct OnLinkScan {
    std::vector<route_set::OnLinkRoute<types::IpAddressRange>> routes;
    bool isReadV4 = false;
    bool isReadV6 = false;
};

OnLinkScan collectOnLinkRoutes(unsigned long intendedIfIndex)
{
    OnLinkScan result;
    AdaptersInfo adapters;
    static const ADDRESS_FAMILY kFamilies[] = { AF_INET, AF_INET6 };
    for (const ADDRESS_FAMILY family : kFamilies) {
        PMIB_IPFORWARD_TABLE2 table = nullptr;
        DWORD dwErr = GetIpForwardTable2(family, &table);
        if (dwErr != NO_ERROR || table == nullptr) {
            spdlog::warn("IpRoutes: GetIpForwardTable2(family={}) failed with error: {}", static_cast<int>(family), dwErr);
            continue;
        }
        (family == AF_INET ? result.isReadV4 : result.isReadV6) = true;
        for (ULONG i = 0; i < table->NumEntries; ++i) {
            const MIB_IPFORWARD_ROW2 &row = table->Table[i];
            if (!isOnLink(row))
                continue;
            const auto dest = toRange(row.DestinationPrefix);
            if (!dest.isValid())
                continue;
            const route_set::OnLinkUse use = route_set::classifyOnLinkRoute(
                interfaceState(row.InterfaceIndex, family), row.InterfaceIndex == intendedIfIndex, adapters.isListed(),
                adapters.contains(row.InterfaceIndex), adapters.isAppVpnAdapter(row.InterfaceIndex));
            if (use != route_set::OnLinkUse::kSkip) {
                result.routes.push_back({dest, use});
            }
        }
        FreeMibTable(table);
    }
    return result;
}

bool isLoopbackDestination(const types::IpAddressRange &ip)
{
    const types::IpAddress address = ip.address();
    if (!address.isV4() && !address.isV6()) {
        return false;
    }
    return route_set::isLoopbackRange(address.isV4(), address.bytes(), ip.prefixLength());
}


// Ownership records of the routes this helper created, so a restarted helper (the service restarted,
// or crashed and started again) still deletes them when an exclusion is removed or the session ends,
// rather than taking them for someone else's (route_set: a route already there is never deleted).
// Kept in a volatile registry key under the helper's HKLM key (writable by administrators and SYSTEM
// only): like the routes, which are not persistent, it is gone after a reboot. One value per route,
// named after it; its data is the route's identity (prefix, interface, next hop).
namespace route_ledger {

const wchar_t *kParentKey = L"SOFTWARE\\" WS_SETTINGS_ORG_W L"\\" WS_SETTINGS_APP_W;
const wchar_t *kKeyName = L"HelperOwnedRoutes";
const wchar_t *kKey = L"SOFTWARE\\" WS_SETTINGS_ORG_W L"\\" WS_SETTINGS_APP_W L"\\HelperOwnedRoutes";

struct Record {
    uint32_t family;
    uint8_t prefix[16];
    uint32_t prefixLength;
    uint32_t interfaceIndex;  // the route is created by index; its LUID is not always filled in
    uint8_t nextHop[16];
};

Record toRecord(const MIB_IPFORWARD_ROW2 &row)
{
    Record r;
    std::memset(&r, 0, sizeof(r));
    r.family = row.DestinationPrefix.Prefix.si_family;
    if (r.family == AF_INET) {
        std::memcpy(r.prefix, &row.DestinationPrefix.Prefix.Ipv4.sin_addr, 4);
        std::memcpy(r.nextHop, &row.NextHop.Ipv4.sin_addr, 4);
    } else {
        std::memcpy(r.prefix, &row.DestinationPrefix.Prefix.Ipv6.sin6_addr, 16);
        std::memcpy(r.nextHop, &row.NextHop.Ipv6.sin6_addr, 16);
    }
    r.prefixLength = row.DestinationPrefix.PrefixLength;
    r.interfaceIndex = row.InterfaceIndex;
    return r;
}

MIB_IPFORWARD_ROW2 toRow(const Record &r)
{
    MIB_IPFORWARD_ROW2 row;
    InitializeIpForwardEntry(&row);
    row.InterfaceLuid.Value = 0;  // looked up by index
    row.InterfaceIndex = r.interfaceIndex;
    row.DestinationPrefix.PrefixLength = static_cast<UINT8>(r.prefixLength);
    row.DestinationPrefix.Prefix.si_family = static_cast<ADDRESS_FAMILY>(r.family);
    row.NextHop.si_family = static_cast<ADDRESS_FAMILY>(r.family);
    if (r.family == AF_INET) {
        std::memcpy(&row.DestinationPrefix.Prefix.Ipv4.sin_addr, r.prefix, 4);
        std::memcpy(&row.NextHop.Ipv4.sin_addr, r.nextHop, 4);
    } else {
        std::memcpy(&row.DestinationPrefix.Prefix.Ipv6.sin6_addr, r.prefix, 16);
        std::memcpy(&row.NextHop.Ipv6.sin6_addr, r.nextHop, 16);
    }
    return row;
}

std::wstring valueName(const Record &r)
{
    static const wchar_t *kHex = L"0123456789abcdef";
    std::wstring name;
    const uint8_t *bytes = reinterpret_cast<const uint8_t *>(&r);
    for (size_t i = 0; i < sizeof(r); ++i) {
        name += kHex[bytes[i] >> 4];
        name += kHex[bytes[i] & 0xF];
    }
    return name;
}

HKEY openKey(bool create)
{
    HKEY key = nullptr;
    LONG ret;
    if (create) {
        ret = service_registry::createVolatileRecordKey(HKEY_LOCAL_MACHINE, kParentKey, kKeyName, KEY_READ | KEY_WRITE, &key);
    } else {
        ret = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kKey, 0, KEY_READ | KEY_WRITE, &key);
    }
    if (ret != ERROR_SUCCESS) {
        if (create || ret != ERROR_FILE_NOT_FOUND) {
            spdlog::error("IpRoutes: the route ownership records could not be opened: {}", ret);
        }
        return nullptr;
    }
    return key;
}

bool record(const MIB_IPFORWARD_ROW2 &row)
{
    HKEY key = openKey(true);
    if (key == nullptr) {
        return false;
    }
    const Record r = toRecord(row);
    const LONG ret = RegSetValueExW(key, valueName(r).c_str(), 0, REG_BINARY, reinterpret_cast<const BYTE *>(&r), sizeof(r));
    RegCloseKey(key);
    if (ret != ERROR_SUCCESS) {
        spdlog::error("IpRoutes: the route's ownership could not be recorded: {}", ret);
        return false;
    }
    return true;
}

void forget(const MIB_IPFORWARD_ROW2 &row)
{
    HKEY key = openKey(false);
    if (key == nullptr) {
        return;
    }
    const LONG ret = RegDeleteValueW(key, valueName(toRecord(row)).c_str());
    RegCloseKey(key);
    if (ret != ERROR_SUCCESS && ret != ERROR_FILE_NOT_FOUND) {
        // A record left behind is checked against the routing table before it is adopted again.
        spdlog::warn("IpRoutes: a route's ownership record could not be deleted: {}", ret);
    }
}

// isComplete: false if the records could not all be read (retried).
std::vector<Record> readAll(bool &isComplete)
{
    std::vector<Record> records;
    isComplete = true;
    HKEY key = nullptr;
    const LONG openRet = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kKey, 0, KEY_READ | KEY_WRITE, &key);
    if (openRet == ERROR_FILE_NOT_FOUND) {
        return records;  // nothing recorded
    }
    if (openRet != ERROR_SUCCESS) {
        spdlog::error("IpRoutes: the route ownership records could not be opened: {}", openRet);
        isComplete = false;
        return records;
    }
    unsigned consecutiveErrors = 0;
    for (DWORD i = 0;; ++i) {
        wchar_t name[256];
        DWORD nameLength = 256;
        Record r;
        DWORD size = sizeof(r);
        DWORD type = 0;
        const LONG ret = RegEnumValueW(key, i, name, &nameLength, nullptr, &type, reinterpret_cast<BYTE *>(&r), &size);
        if (ret == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (ret != ERROR_SUCCESS) {
            // ERROR_MORE_DATA: a value that is not a record (too long), skipped. Others: an error.
            if (ret != ERROR_MORE_DATA) {
                isComplete = false;
                if (++consecutiveErrors >= scoped_permits::kMaxConsecutiveLedgerErrors) {
                    spdlog::error("IpRoutes: the route ownership records could not be read: {}", ret);
                    break;
                }
            }
            continue;
        }
        consecutiveErrors = 0;
        if (type == REG_BINARY && size == sizeof(r) && (r.family == AF_INET || r.family == AF_INET6)) {
            records.push_back(r);
        }
    }
    RegCloseKey(key);
    return records;
}

} // namespace route_ledger

} // namespace

IpRoutes::IpRoutes()
{
    adoptRecordedRoutes();
}

void IpRoutes::adoptRecordedRoutes()
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    bool isComplete = true;
    bool isRetryNeeded = false;
    for (const auto &record : route_ledger::readAll(isComplete)) {
        MIB_IPFORWARD_ROW2 row = route_ledger::toRow(record);
        MIB_IPFORWARD_ROW2 existing = row;
        const DWORD ret = GetIpForwardEntry2(&existing);
        // Exactly the recorded route (family, prefix, interface, next hop address): created by this
        // helper before.
        const route_ledger::Record found = route_ledger::toRecord(existing);
        const types::IpAddressRange key = toRange(existing.DestinationPrefix);
        scoped_permits::RecordedRouteLookup lookup = scoped_permits::RecordedRouteLookup::kFailed;
        if (ret == NO_ERROR) {
            const bool isSame = existing.InterfaceIndex == record.interfaceIndex && found.family == record.family &&
                                found.prefixLength == record.prefixLength &&
                                std::memcmp(found.prefix, record.prefix, sizeof(found.prefix)) == 0 &&
                                std::memcmp(found.nextHop, record.nextHop, sizeof(found.nextHop)) == 0 && key.isValid();
            lookup = isSame ? scoped_permits::RecordedRouteLookup::kSameRoute : scoped_permits::RecordedRouteLookup::kOtherRoute;
        } else if (ret == ERROR_NOT_FOUND || ret == ERROR_FILE_NOT_FOUND || ret == ERROR_INVALID_PARAMETER) {
            // No such route, no such interface (the adapter went), or a record that is no route.
            lookup = scoped_permits::RecordedRouteLookup::kGone;
        }
        switch (scoped_permits::planRecordedRoute(lookup)) {
        case scoped_permits::RecordedRouteAction::kAdopt:
            if (routes_.isActive(key)) {
                break;  // owned already (adopted on an earlier try, or created since)
            }
            spdlog::info("IpRoutes: owning again the route for {} created before the restart", key.toString());
            routes_.adopt(key, existing);
            break;
        case scoped_permits::RecordedRouteAction::kForget:
            route_ledger::forget(row);
            break;
        case scoped_permits::RecordedRouteAction::kRetry:
            spdlog::warn("IpRoutes: a recorded route could not be looked up ({}); its record is kept and tried again", ret);
            isRetryNeeded = true;
            break;
        }
    }
    // Tried again on the next route change (setIps / clear).
    isLedgerAdoptionPending_ = isRetryNeeded || !isComplete;
}

bool IpRoutes::setIps(const types::IpAddress &gatewayIp,
                      const types::IpAddress &gatewayIpV6,
                      unsigned long ifIndex,
                      const std::vector<types::IpAddressRange> &ips,
                      bool isExclude)
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    if (isLedgerAdoptionPending_) {
        adoptRecordedRoutes();
    }

    // Fetched lazily: only exclude mode can collide with an existing on-link route, and only
    // when there is at least one new destination to install.
    bool haveOnLinkRoutes = false;
    OnLinkScan onLink;
    // Exclude mode: whether the destination is reached directly (see route_set::directPath).
    const auto directPath = [&](const types::IpAddressRange &ip) {
        if (!isExclude) {
            return isLoopbackDestination(ip) ? route_set::DirectPath::kDirect : route_set::DirectPath::kNotDirect;
        }
        if (!haveOnLinkRoutes) {
            onLink = collectOnLinkRoutes(ifIndex);
            haveOnLinkRoutes = true;
        }
        return route_set::directPath(ip, isLoopbackDestination(ip), ip.isV6() ? onLink.isReadV6 : onLink.isReadV4,
                                     onLink.routes);
    };

    // Cache per-family metric — fetched lazily on first need.
    bool haveMetricV4 = false, haveMetricV6 = false;
    ULONG metricV4 = 0, metricV6 = 0;

    // Deduplicate input.
    std::set<types::IpAddressRange> ipsSet;
    for (const auto &ip : ips) {
        if (ip.isValid())
            ipsSet.insert(ip);
    }

    const auto needsNoRoute = [&](const types::IpAddressRange &ip) {
        if (directPath(ip) == route_set::DirectPath::kDirect) {
            // Already reached without a gateway (the local subnet, loopback): the intended path.
            spdlog::info("IpRoutes::setIps(), {} is directly attached, keeping the existing on-link route", ip.toString());
            return true;
        }
        const bool hasGatewayV4 = gatewayIp.isValid() && gatewayIp.isV4();
        const bool hasGatewayV6 = gatewayIpV6.isValid() && gatewayIpV6.isV6();
        if (route_set::needsNoRouteForFamily(ip.isV6(), hasGatewayV4, hasGatewayV6)) {
            spdlog::warn("IpRoutes::setIps(), no IPv6 on this network for v6 destination {}", ip.toString());
            return true;
        }
        return false;
    };

    const auto create = [&](const types::IpAddressRange &ip, MIB_IPFORWARD_ROW2 &row) {
        const types::IpAddress *gw = nullptr;
        ULONG metric = 0;
        if (directPath(ip) == route_set::DirectPath::kUnknown) {
            // The routing table could not be read: it may be a directly attached subnet, which a
            // gateway route would hijack. Not in place; retried with the next update.
            spdlog::error("IpRoutes::setIps(), the routing table could not be read; not routing {}", ip.toString());
            return route_set::CreateResult::kFailed;
        }
        if ((ip.isV4() && !(gatewayIp.isValid() && gatewayIp.isV4())) ||
            (ip.isV6() && !(gatewayIpV6.isValid() && gatewayIpV6.isV6())) || (!ip.isV4() && !ip.isV6())) {
            // No gateway to route it through: not in place (retried with the next update).
            spdlog::error("IpRoutes::setIps(), no gateway of its family for {}", ip.toString());
            return route_set::CreateResult::kFailed;
        }
        if (ip.isV4()) {
            gw = &gatewayIp;
            if (!haveMetricV4) {
                metricV4 = getInterfaceMetric(ifIndex, AF_INET);
                haveMetricV4 = true;
            }
            metric = metricV4;
        } else {
            gw = &gatewayIpV6;
            if (!haveMetricV6) {
                metricV6 = getInterfaceMetric(ifIndex, AF_INET6);
                haveMetricV6 = true;
            }
            metric = metricV6;
        }

        InitializeIpForwardEntry(&row);
        row.InterfaceIndex = ifIndex;
        row.DestinationPrefix.PrefixLength = ip.prefixLength();
        fillSockaddrInet(&row.DestinationPrefix.Prefix, ip.address());
        fillSockaddrInet(&row.NextHop, *gw);
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.Metric = metric;

        const DWORD status = CreateIpForwardEntry2(&row);
        if (status == NO_ERROR) {
            if (!route_ledger::record(row)) {
                // Not recorded: a restarted helper would take it for someone else's and never delete
                // it. Not created, then (not in place; retried with the next update).
                MIB_IPFORWARD_ROW2 copy = row;
                const DWORD undo = DeleteIpForwardEntry2(&copy);
                if (undo != NO_ERROR) {
                    spdlog::error("IpRoutes::setIps(), the unrecorded route for {} could not be deleted: {}", ip.toString(), undo);
                    row = copy;
                    return route_set::CreateResult::kCreated;  // tracked, so deleted again with the next update
                }
                return route_set::CreateResult::kFailed;
            }
            return route_set::CreateResult::kCreated;
        }
        if (status == ERROR_OBJECT_ALREADY_EXISTS) {
            // A route for this prefix on this interface exists; it is the intended path only through
            // the same next hop. Read back by prefix, interface and next hop: found means exactly ours.
            MIB_IPFORWARD_ROW2 existing = row;
            const DWORD lookup = GetIpForwardEntry2(&existing);
            if (lookup == NO_ERROR && existing.InterfaceIndex == row.InterfaceIndex &&
                existing.DestinationPrefix.PrefixLength == row.DestinationPrefix.PrefixLength &&
                std::memcmp(&existing.NextHop, &row.NextHop, sizeof(row.NextHop)) == 0) {
                spdlog::info("IpRoutes::setIps(), the route for {} already exists", ip.toString());
                return route_set::CreateResult::kAlreadyThere;
            }
            // Through another next hop: someone else's, left alone; not in place.
            spdlog::error("IpRoutes::setIps(), a route for {} through another next hop exists (lookup {}); not ours to replace",
                          ip.toString(), lookup);
            return route_set::CreateResult::kFailed;
        }
        spdlog::error("IpRoutes::setIps(), CreateIpForwardEntry2 failed for {}: {}", ip.toString(), status);
        return route_set::CreateResult::kFailed;
    };

    const bool isApplied = routes_.apply(ipsSet, needsNoRoute, create, &IpRoutes::removeRoute);
    if (!isApplied) {
        spdlog::error("IpRoutes::setIps(), not every route is in place ({} left to delete)", routes_.staleCount());
    }
    return isApplied;
}

bool IpRoutes::areApplied(const std::vector<types::IpAddressRange> &ips)
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    std::set<types::IpAddressRange> ipsSet;
    for (const auto &ip : ips) {
        if (ip.isValid())
            ipsSet.insert(ip);
    }
    return routes_.isApplied(ipsSet);
}

route_set::DeleteResult IpRoutes::removeRoute(const MIB_IPFORWARD_ROW2 &row)
{
    MIB_IPFORWARD_ROW2 copy = row;
    const DWORD status = DeleteIpForwardEntry2(&copy);
    if (status == NO_ERROR) {
        route_ledger::forget(row);
        return route_set::DeleteResult::kDeleted;
    }
    if (status == ERROR_NOT_FOUND) {
        spdlog::info("IpRoutes: DeleteIpForwardEntry2 did not find the route");
        route_ledger::forget(row);
        return route_set::DeleteResult::kNotFound;
    }
    // Kept and deleted again on the next update or clear.
    spdlog::error("IpRoutes: DeleteIpForwardEntry2 failed: {}", status);
    return route_set::DeleteResult::kFailed;
}

bool IpRoutes::hasLeftovers()
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    return routes_.hasLeftovers();
}

bool IpRoutes::clear()
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    if (isLedgerAdoptionPending_) {
        adoptRecordedRoutes();
    }
    return routes_.clear(&IpRoutes::removeRoute);
}
