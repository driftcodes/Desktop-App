#pragma once

#include <Windows.h>

#include <string>
#include <vector>

class CloseTcpConnections
{
public:
    // What the VPN runs over stays (tcp_connections_plan.h). false: nothing was ended, since what that is could not be told,
    // or the connections could not be read.
    static bool closeAllTcpConnections(bool keepLocalSockets, bool isExclude = true, const std::vector<std::wstring> &apps = std::vector<std::wstring>());
private:
    static bool isAppProcessName(DWORD dwPid);
    static bool isCtrldProcessName(DWORD dwPid);
    static bool isAppSocket(DWORD dwPid, const std::wstring &app);
    static bool isLocalAddress(DWORD address);
};
