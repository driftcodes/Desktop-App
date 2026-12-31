#include "ws_branding.h"
#include "close_tcp_connections.h"
#include "openvpn/openvpncontroller.h"
#include "tcp_connections_plan.h"

#include <algorithm>
#include <cwctype>
#include <string>
#include <vector>

#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <Psapi.h>

#include <spdlog/spdlog.h>

namespace
{

using tcp_connections::Connection;

tcp_connections::State stateFromTable(DWORD state)
{
    return state == MIB_TCP_STATE_LISTEN ? tcp_connections::State::kListen
         : state == MIB_TCP_STATE_ESTAB  ? tcp_connections::State::kEstablished
                                         : tcp_connections::State::kOther;
}

tcp_connections::Endpoint endpoint(types::IpAddress::Family family, const void *address, DWORD port)
{
    const size_t size = family == types::IpAddress::IPv4 ? 4 : 16;
    return { types::IpAddress(family, static_cast<const uint8_t *>(address), size), ntohs(static_cast<u_short>(port)) };
}

// get(table, &size): GetTcpTable2 or GetTcp6Table2.
template <typename Get>
DWORD readTable(std::vector<BYTE> &buffer, Get get)
{
    DWORD size = 16 * 1024;
    DWORD result = ERROR_INSUFFICIENT_BUFFER;
    for (int attempt = 0; attempt < 5 && result == ERROR_INSUFFICIENT_BUFFER; ++attempt) {
        buffer.assign(size, 0);
        result = get(buffer.data(), &size);
    }
    return result;
}

std::string processName(uint32_t pid)
{
    std::string name = "?";
    if (HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)) {
        char path[1024];
        DWORD length = sizeof(path);
        if (QueryFullProcessImageNameA(process, 0, path, &length)) {
            name.assign(path, length);
        }
        CloseHandle(process);
    }
    return name;
}

}  // namespace

// static
bool CloseTcpConnections::closeAllTcpConnections(bool keepLocalSockets, bool isExclude /*= true*/, const std::vector<std::wstring> &apps/* = std::vector<std::wstring>()*/)
{
    std::vector<BYTE> buffer;
    const DWORD result = readTable(buffer, [](BYTE *table, DWORD *size) {
        return GetTcpTable2(reinterpret_cast<PMIB_TCPTABLE2>(table), size, TRUE);
    });
    if (result != NO_ERROR) {
        spdlog::error("CloseTcpConnections::closeAllTcpConnections, GetTcpTable2 failed: {}", result);
        return false;
    }

    // The IPv4 connections first, in the table's order: only these are ended, as before.
    auto *table = reinterpret_cast<PMIB_TCPTABLE2>(buffer.data());
    std::vector<Connection> connections;
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const MIB_TCPROW2 &row = table->table[i];
        connections.push_back({ stateFromTable(row.dwState), endpoint(types::IpAddress::IPv4, &row.dwLocalAddr, row.dwLocalPort),
                                endpoint(types::IpAddress::IPv4, &row.dwRemoteAddr, row.dwRemotePort), row.dwOwningPid });
    }

    // The IPv6 ones too: a proxy can be at ::1 and have an IPv4 connection to its server.
    const auto session = OpenVPNController::instance().sessionProxy();
    std::vector<BYTE> buffer6;
    const DWORD result6 = readTable(buffer6, [](BYTE *t, DWORD *size) {
        return GetTcp6Table2(reinterpret_cast<PMIB_TCP6TABLE2>(t), size, TRUE);
    });
    const bool isIpv6Known = result6 == NO_ERROR;
    const auto *table6 = reinterpret_cast<const MIB_TCP6TABLE2 *>(buffer6.data());
    for (DWORD i = 0; isIpv6Known && i < table6->dwNumEntries; ++i) {
        const MIB_TCP6ROW2 &row = table6->table[i];
        connections.push_back({ stateFromTable(row.State), endpoint(types::IpAddress::IPv6, &row.LocalAddr, row.dwLocalPort),
                                endpoint(types::IpAddress::IPv6, &row.RemoteAddr, row.dwRemotePort), row.dwOwningPid });
    }

    using Status = tcp_connections::Transport::Status;
    auto transport = tcp_connections::findTransport(connections, session);
    if (session && !isIpv6Known && session->proxy.ip.isV6()) {
        transport.status = Status::kUnidentified;
    }
    if (!session && tcp_connections::isSessionForgotten(
                        connections, [](uint32_t pid) { return isAppSocket(pid, WS_PRODUCT_NAME_LOWER_W L"openvpn.exe"); },
                        [](uint32_t pid) { return isAppProcessName(pid); })) {
        spdlog::warn("closeAllTcpConnections: an OpenVPN process from before this service started is connected to a proxy on this computer");
        transport.status = Status::kUnidentified;
    }
    if (transport.status == Status::kVerified) {
        for (const uint32_t pid : transport.owners) {
            spdlog::info("closeAllTcpConnections: the VPN runs through the proxy of process {} ({}); its connections to elsewhere stay",
                         pid, processName(pid));
        }
    } else if (transport.status == Status::kUnidentified) {
        spdlog::error("closeAllTcpConnections: the VPN runs through a proxy on this computer whose process could not be identified; "
                      "connections are not ended, since one of them carries the VPN");
    } else if (transport.status == Status::kAmbiguous) {
        spdlog::error("closeAllTcpConnections: the VPN runs through a proxy on this computer that hands connections over to another "
                      "program here; which of them carries the VPN is not known, connections are not ended");
    }

    int setTcpEntryFailures = 0;
    int ended = 0;
    DWORD lastSetTcpEntryError = NO_ERROR;
    const auto indexes = tcp_connections::connectionsToEnd(
        connections, transport, keepLocalSockets, isExclude,
        [](const types::IpAddress &ip) { return ip.isV4() && isLocalAddress(ip.ipv4NetworkOrder()); },
        [](uint32_t pid) { return isCtrldProcessName(pid); },
        [](uint32_t pid) { return isAppProcessName(pid); },
        [&apps](uint32_t pid) {
            return std::any_of(apps.begin(), apps.end(), [pid](const std::wstring &app) { return isAppSocket(pid, app); });
        });
    for (const size_t i : indexes) {
        if (i >= table->dwNumEntries) {
            break;  // IPv6: SetTcpEntry has no means for it
        }
        auto *entry = &table->table[i];
        entry->dwState = MIB_TCP_STATE_DELETE_TCB;
        const DWORD setRet = SetTcpEntry(reinterpret_cast<MIB_TCPROW *>(entry));
        if (setRet != NO_ERROR) {
            setTcpEntryFailures++;
            lastSetTcpEntryError = setRet;
        } else {
            ended++;
        }
    }

    spdlog::info("closeAllTcpConnections: {} connection(s) ended", ended);
    if (setTcpEntryFailures > 0) {
        spdlog::debug("CloseTcpConnections::closeAllTcpConnections, SetTcpEntry failed for {} connection(s), last error: {}",
                      setTcpEntryFailures, lastSetTcpEntryError);
    }
    return !tcp_connections::isCleanupSkipped(transport.status);
}

// static
bool CloseTcpConnections::isAppProcessName(DWORD dwPid)
{
    return isAppSocket(dwPid, WS_PRODUCT_NAME_LOWER_W);
}

bool CloseTcpConnections::isCtrldProcessName(DWORD dwPid)
{
    return isAppSocket(dwPid, WS_PRODUCT_NAME_LOWER_W L"ctrld");
}

//static
bool CloseTcpConnections::isAppSocket(DWORD dwPid, const std::wstring &app)
{
    std::wstring lowerApp = app;
    std::transform(lowerApp.begin(), lowerApp.end(), lowerApp.begin(),
        [](wchar_t c) {return static_cast<wchar_t>(std::towlower(c)); });

    std::replace(lowerApp.begin(), lowerApp.end(), L'/', L'\\');

    bool bRet = false;
    HANDLE processHandle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, dwPid);
    if (processHandle != NULL) {
        TCHAR filename[MAX_PATH];
        if (GetModuleFileNameEx(processHandle, NULL, filename, MAX_PATH) != 0) {
            _wcslwr(filename);
            if (wcsstr(filename, lowerApp.c_str()/* WS_PRODUCT_NAME_LOWER_W)*/) != 0) {
                bRet = true;
            }
        }
        CloseHandle(processHandle);
    }

    return bRet;
}

namespace
{
    // Helper class to generate a 32-bit IP address from bytes in network order.
    template<int A, int B, int C, int D>
    struct AddressFromBytes {
        constexpr DWORD operator()() const { return ((static_cast<DWORD>(A) & 0xff) << 24) |
                                                    ((static_cast<DWORD>(B) & 0xff) << 16) |
                                                    ((static_cast<DWORD>(C) & 0xff) << 8)  |
                                                     (static_cast<DWORD>(D) & 0xff); }
    };

    // Helper function to generate a pair of IP addresses in network order, with checking the range
    // validity at compile time.
    template<typename A1, typename A2>
    constexpr auto MakeIpAddressRange(A1 a1, A2 a2) {
        static_assert(a1() <= a2(), "MakeIpAddressRange: min > max");
        return std::make_pair(a1(), a2());
    };
}  // namespace

// static
bool CloseTcpConnections::isLocalAddress(DWORD address)
{
    const std::pair<DWORD,DWORD> kLocalAddressRanges[] = {
        MakeIpAddressRange(AddressFromBytes<127,0,0,0>(), AddressFromBytes<127,255,255,255>()),
        MakeIpAddressRange(AddressFromBytes<10,0,0,0>(), AddressFromBytes<10,255,255,255>()),
        MakeIpAddressRange(AddressFromBytes<169,254,0,0>(), AddressFromBytes<169,254,255,255>()),
        MakeIpAddressRange(AddressFromBytes<172,16,0,0>(), AddressFromBytes<172,31,255,255>()),
        MakeIpAddressRange(AddressFromBytes<192,168,0,0>(), AddressFromBytes<192,168,255,255>()),
        MakeIpAddressRange(AddressFromBytes<224,0,0,0>(), AddressFromBytes<239,255,255,255>()),
    };

    // Addresses are in the host order, convert it to the network order.
    const auto network_address = htonl(address);

    for (const auto &local_address_range : kLocalAddressRanges)
        if (network_address >= local_address_range.first &&
            network_address <= local_address_range.second)
            return true;

    return false;
}
