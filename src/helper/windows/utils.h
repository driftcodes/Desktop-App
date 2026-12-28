#pragma once

#include <windows.h>
#include <ifdef.h>

#include <string>

#include "apps_ids.h"
#include "scoped_permit_plan.h"
#include "types/ipaddress.h"

namespace Utils
{
    bool deleteSublayerAndAllFilters(HANDLE engineHandle, const GUID *subLayerGUID);
    // Counts the block filters of a sublayer at the ALE connect and receive layers (both families) as
    // installed now; false if they could not all be listed.
    // Looks each filter id up: missing counts the ones Windows does not have, unreadable the lookups
    // that failed otherwise.
    void lookupFilterIds(HANDLE engineHandle, const std::vector<UINT64> &ids, size_t &missing, size_t &unreadable);
    // Whether a sublayer is gone (Windows deletes a sublayer only with every filter in it gone).
    // false: it could not be read.
    bool isSublayerGone(HANDLE engineHandle, const GUID &subLayer, bool &isGone);
    // allDeleted (optional): set to false if any filter could not be enumerated or deleted.
    bool deleteAllFiltersForSublayer(HANDLE engineHandle, const GUID *subLayerGUID, GUID layerKey, bool *allDeleted = nullptr);

    std::string readAllFromPipe(HANDLE hPipe);
    std::wstring guidToStr(const GUID &guid);
    std::wstring getExePath();
    std::wstring getDirPathFromFullPath(std::wstring &fullPath);
    std::wstring getConfigPath();
    // create=true ensures the directory exists (for staging); cleanup callers should
    // pass false so they don't recreate the dir on the same call that removes it.
    std::wstring getUpdatePath(bool create = true);
    std::wstring getSystemDir();
    bool isValidFileName(std::wstring &filename);
    bool isFileExists(const wchar_t *path);
    // Creates an empty file (replacing any existing one) whose DACL grants access only to SYSTEM and
    // Administrators, for secrets written under Program Files where files otherwise inherit read access for all users.
    bool createRestrictedFile(const std::wstring &path);
    // Same as createRestrictedFile, plus FILE_GENERIC_READ for userSid (the helper's pipe client).
    // userSid must be a valid SID; it is converted to SDDL and must not be a Users/Everyone group.
    bool createRestrictedFileForUser(const std::wstring &path, PSID userSid);
    // Folder the client writes its log to: %LOCALAPPDATA%\<WS_SETTINGS_ORG>\<WS_SETTINGS_APP>
    // for the user that owns userToken. The helper runs as SYSTEM, so the token is required.
    // Empty on failure.
    std::wstring getClientLogFolder(HANDLE userToken);
    bool verifyAppProcessPath(HANDLE hPipe);
    // Primary token of the process connected to hPipe (the GUI/engine). Fails for Session 0.
    // On success, outToken receives a TokenPrimary handle the caller must CloseHandle.
    bool getPipeClientPrimaryToken(HANDLE hPipe, HANDLE *outToken);
    bool iequals(const std::wstring &a, const std::wstring &b);

    bool setNetworkAdapterState(ULONG ifIndex, bool enable);
    GUID guidFromString(const std::wstring &str);

    // Both addFilterV4/addFilterV6 accept dual-stack types::IpAddressRange ranges; entries that
    // don't match the filter's family are skipped with a debug log. Callers may pass mixed
    // containers without pre-splitting (the common case being already-typed input).
    // protocol: an IPPROTO_ value, 0 any.
    bool addFilterV4(HANDLE engineHandle, std::vector<UINT64> *filterId, FWP_ACTION_TYPE type, UINT8 weight,
                     GUID subLayerKey, wchar_t *subLayerName, PNET_LUID pluid = nullptr,
                     const std::vector<types::IpAddressRange> *range = nullptr,
                     uint16_t localPort = 0, uint16_t remotePort = 0, AppsIds *appsIds = nullptr, bool persistent = true,
                     uint8_t protocol = 0);
    bool addFilterV6(HANDLE engineHandle, std::vector<UINT64> *filterId, FWP_ACTION_TYPE type, UINT8 weight,
                     GUID subLayerKey, wchar_t *subLayerName, PNET_LUID pluid = nullptr,
                     const std::vector<types::IpAddressRange> *range = nullptr,
                     uint16_t localPort = 0, uint16_t remotePort = 0, AppsIds *appsIds = nullptr, bool persistent = true,
                     uint8_t protocol = 0);

    // Permit ICMPv6 messages whose type is in [typeLow, typeHigh] (inclusive) at both ALE v6 layers.
    // Used for NDP/MLD (types 130-137 and 143), which must be allowed regardless of the Allow LAN
    // setting. FWPM_CONDITION_ICMP_TYPE aliases IP_LOCAL_PORT at the ALE layers, so it is paired with
    // an IP_PROTOCOL == IPPROTO_ICMPV6 condition to avoid matching non-ICMP traffic on the same field.
    // DHCPv6 for svchost.exe (every service it hosts, the DHCP client among them): UDP from
    // lan_rules::kDhcpV6ClientPort to kDhcpV6ServerPort, with dhcpV6Peers(), and the replies. Persistent.
    bool addPermitFilterDhcpV6(HANDLE engineHandle, UINT8 weight, GUID subLayerKey, wchar_t *subLayerName, std::vector<UINT64> *filterIds);
    bool addPermitFilterV6IcmpTypeRange(HANDLE engineHandle, uint16_t typeLow, uint16_t typeHigh, UINT8 weight,
                     GUID subLayerKey, wchar_t *subLayerName, bool persistent = true,
                     std::vector<UINT64> *filterIds = nullptr);

    std::string ssidFromInterfaceGUID(const std::wstring &interfaceGUID);

    void debugOut(const char* format, ...);
    // Whether every rule was removed (the -firewall_off command's exit code).
    bool disableFirewall();
    // Only the rules for the first seconds of Windows (start_filters.h); the firewall stays as it is.
    bool removeStartRules();

    // Whether the Windscribe client that owns the rules is running: the client process recorded by
    // recordClientOwner() (by id and creation time, kept in a volatile registry value across helper
    // restarts, gone at reboot) if there is one, otherwise any client from the helper's own install
    // directory (see scoped_permits::ownerPresence and classifyClientPresence).
    scoped_permits::ClientPresence clientPresence();
    // The client process connected to the helper's pipe (verified as the installed client): the owner
    // of the rules its commands build.
    void recordClientOwner(HANDLE clientPipe);
    // Ends every process whose full image path is exeName in the helper's install directory (a
    // Windscribe program; never a process of the same name elsewhere). The path is read from the same
    // handle the process is ended through. Returns false if one of them could not be ended, checked,
    // or confirmed ended.
    bool terminateInstalledProcesses(const std::wstring &exeName);
}
