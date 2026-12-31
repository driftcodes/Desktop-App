#include "ws_branding.h"
#include "process_command.h"

#include <aclapi.h>
#include <objbase.h>
#include <chrono>
#include <codecvt>
#include <condition_variable>
#include <filesystem>
#include <locale>
#include <mutex>
#include <optional>
#include <spdlog/spdlog.h>
#include <sstream>
#include <thread>

#include <WinSock2.h>
#include <ws2ipdef.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>

#include "active_processes.h"
#include "changeics/icsmanager.h"
#include "clear_wifi_history/clear_wifi_history.h"
#include "close_tcp_connections.h"
#include "dns_firewall.h"
#include "dohdata.h"
#include "executecmd.h"
#include "firewallfilter.h"
#include "firewallonboot.h"
#include "hostsedit.h"
#include "ikev2ipsec.h"
#include "ikev2route.h"
#include "network_validation.h"
#include "../common/protection_report.h"
#include "../common/protection_report_io.h"
#include "../common/openvpn_proxy_args.h"
#include "ipv6_firewall.h"
#include "macaddressspoof.h"
#include "openvpn/openvpncontroller.h"
#include "reinstall_wan_ikev2.h"
#include "remove_app_network_profiles.h"
#include "split_tunneling/split_tunneling.h"
#include "utils.h"
#include "utils/executable_signature/executable_signature.h"
#include "utils/log/debug_trace.h"
#include "utils/servicecontrolmanager.h"
#include "utils/systemlibloader.h"
#include "utils/win32handle.h"
#include "wireguard/wireguardcontroller.h"
#include "wmi_utils.h"

struct SPLIT_TUNNELING_PARS
{
    bool isEnabled;
    bool isExclude;
    std::vector<std::wstring> apps;
    bool isVpnConnected;

    SPLIT_TUNNELING_PARS() : isEnabled(false), isExclude(true), isVpnConnected(false) {}
} g_SplitTunnelingPars;

bool isCommandAllowedNow(HelperCommand cmdId);
// What each restorable command last applied completely (see ProtectionReport::appliedDigests).
void recordApplied(int step, HelperCommand cmdId, const std::string &pars, bool isApplied);
std::string connectStatusAnswer(bool success);

std::string processCommand(HelperCommand cmdId, const std::string &pars, HANDLE clientPipe)
{
    // After a restart that kept a client's rules, only its restore (or firewallOff) and queries are
    // taken until it restores (see scoped_permits::isAllowedWhileKeeping).
    if (!isCommandAllowedNow(cmdId)) {
        return std::string();
    }
    // These commands need the caller's pipe so they can act as that user. Dispatched directly
    // rather than through kCommands (whose handlers take only the serialized parameters).
    if (cmdId == HelperCommand::executeOpenVPN || cmdId == HelperCommand::executeOpenVPNSocksUdp) {
        return executeOpenVPN(pars, clientPipe, cmdId == HelperCommand::executeOpenVPNSocksUdp);
    }
    if (cmdId == HelperCommand::setIKEv2IPSecParameters) {
        return setIKEv2IPSecParameters(pars, clientPipe);
    }

    const auto command = kCommands.find(cmdId);
    if (command == kCommands.end()) {
        spdlog::error("Unknown command id: {}", (int)cmdId);
        return std::string();
    }

    return (command->second)(pars);
}

std::string setSplitTunnelingSettings(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("setSplitTunnelingSettings");

    bool isActive, isExclude, isAllowLanTraffic;
    std::vector<std::wstring> files, ips, hosts_wstr;
    deserializePars(pars, isActive, isExclude, isAllowLanTraffic, files, ips, hosts_wstr);
    // The lists as received, for the confirmation (sendConnectStatus): they identify the request; a
    // malformed entry dropped below is no exclusion to apply.
    SplitTunneling::instance().setReceivedLists(ips, hosts_wstr);

    // Rather than reject the whole request on bad input, sanitize it: drop any invalid IP/CIDR
    // and hostname entries and apply the valid remainder. This keeps split tunneling functional
    // for the well-formed entries instead of silently failing the entire operation.
    ips.erase(std::remove_if(ips.begin(), ips.end(),
                             [](const std::wstring &ip) {
                                 if (NetworkValidation::isValidIpOrCidr(ip)) {
                                     return false;
                                 }
                                 spdlog::error(L"setSplitTunnelingSettings: dropping invalid IP/CIDR: \"{}\"", ip);
                                 return true;
                             }),
              ips.end());

    hosts_wstr.erase(std::remove_if(hosts_wstr.begin(), hosts_wstr.end(),
                                    [](const std::wstring &hostname) {
                                        if (NetworkValidation::isValidHostname(hostname)) {
                                            return false;
                                        }
                                        spdlog::error(L"setSplitTunnelingSettings: dropping invalid hostname: \"{}\"", hostname);
                                        return true;
                                    }),
                     hosts_wstr.end());

    // convert hosts_wstr to UTF8 hosts vector
    std::vector<std::string> hosts;
    hosts.reserve(hosts_wstr.size());
    using Converter = std::wstring_convert<std::codecvt_utf8_utf16<wchar_t>>;
    Converter converter;
    std::transform(hosts_wstr.begin(), hosts_wstr.end(), std::back_inserter(hosts),
                   [&converter](const std::wstring& wstr) {
                       return converter.to_bytes(wstr);
                   });

    spdlog::info("setSplitTunnelingSettings, isEnabled: {}, isExclude: {}, isAllowLanTraffic: {}, cntApps: {}",
                 isActive, isExclude, isAllowLanTraffic, files.size());

    for (size_t i = 0; i < files.size(); ++i) {
        spdlog::info(L"setSplitTunnelingSettings: {}", files[i].substr(files[i].find_last_of(L"/\\") + 1));
    }

    for (size_t i = 0; i < ips.size(); ++i) {
        spdlog::info(L"setSplitTunnelingSettings: {}", ips[i]);
    }

    for (size_t i = 0; i < hosts.size(); ++i) {
        spdlog::info("setSplitTunnelingSettings: {}", hosts[i]);
    }

    const bool isUpdated = SplitTunneling::instance().setSettings(isActive, isExclude, files, ips, hosts, isAllowLanTraffic);
    g_SplitTunnelingPars.isEnabled = isActive;
    g_SplitTunnelingPars.isExclude = isExclude;
    g_SplitTunnelingPars.apps = files;
    // An excluded program that exists but could not be identified has no permit: not applied, so a
    // restore does not rebuild the firewall (and replace the kept rules) with a set missing it.
    const bool areAppsResolved = SplitTunneling::instance().confirmation().areAppsResolved;
    const bool isApplied = scoped_permits::isSplitStepApplied(isUpdated, isActive, areAppsResolved);
    if (!isUpdated) {
        spdlog::error("setSplitTunnelingSettings: not applied completely (the split tunnel state could not be updated)");
    } else if (!isApplied) {
        spdlog::error("setSplitTunnelingSettings: not applied completely (an excluded program could not be identified)");
    }
    recordApplied(protection_report::kStepSplitTunnel, HelperCommand::setSplitTunnelingSettings, pars, isApplied);
    // false: not applied completely (a restore does not rebuild the firewall then; see RestoreProgress).
    return serializeResult(isApplied);
}

std::string sendConnectStatus(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("sendConnectStatus");

    ConnectStatus connectStatus;
    deserializePars(pars, connectStatus.isConnected, connectStatus.isTerminateSocket, connectStatus.isKeepLocalSocket,
                    connectStatus.protocol, connectStatus.defaultAdapter, connectStatus.vpnAdapter,
                    connectStatus.connectedIp, connectStatus.remoteIp, connectStatus.isVpnSessionActive);

    bool success = SplitTunneling::instance().setConnectStatus(connectStatus);
    g_SplitTunnelingPars.isVpnConnected = connectStatus.isConnected;
    recordApplied(protection_report::kStepConnectStatus, HelperCommand::sendConnectStatus, pars, success);
    return connectStatusAnswer(success);
}

// The connect status answer: its result, followed by the split tunneling settings this helper applies
// now (see SplitTunneling::Confirmation) and the UDP redirect exemption's state (udp_redirect_exemption.h).
std::string connectStatusAnswer(bool success)
{
    const SplitTunneling::Confirmation applied = SplitTunneling::instance().confirmation();
    return serializeResult(success, applied.isEnabled, applied.isExclude, applied.apps, applied.areAppsResolved, applied.ips,
                           applied.hosts, applied.areRoutesApplied,
                           static_cast<int>(SplitTunneling::instance().udpRedirectExemptionState()));
}

std::string setUdpRedirectExemption(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("setUdpRedirectExemption");

    std::vector<std::wstring> apps;
    deserializePars(pars, apps);
    const auto state = SplitTunneling::instance().setUdpRedirectExemption(apps);
    for (const auto &app : apps) {
        spdlog::info(L"setUdpRedirectExemption: {}", app.substr(app.find_last_of(L"/\\") + 1));
    }
    spdlog::info("setUdpRedirectExemption, cntApps: {}, state: {}", apps.size(), udp_redirect_exemption::toString(state));
    return serializeResult(static_cast<int>(state));
}

std::string changeMtu(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("changeMtu");

    std::wstring adapterName;
    int mtu;
    deserializePars(pars, adapterName, mtu);

    // mtu arrives as a signed int over IPC; the caller only checks mtu > 0. Range-check here
    // before the static_cast<ULONG> below so a negative or absurd value can't wrap into a huge
    // NlMtu. Bound to the IPv4 range: RFC 791 minimum (68) up to a jumbo frame (9000), which
    // covers every legitimate value the client sends.
    // Note: SetIpInterfaceEntry will still reject anything the kernel considers too small.
    if (mtu < 68 || mtu > 9000) {
        spdlog::error(L"changeMtu: rejecting out-of-range mtu={} for '{}'", mtu, adapterName);
        return std::string();
    }

    NET_LUID luid = {};
    DWORD ret = ConvertInterfaceAliasToLuid(adapterName.c_str(), &luid);
    if (ret != NO_ERROR) {
        spdlog::error(L"changeMtu: ConvertInterfaceAliasToLuid failed for '{}' ({})", adapterName, ret);
        return std::string();
    }

    MIB_IPINTERFACE_ROW row = {};
    row.Family = AF_INET;
    row.InterfaceLuid = luid;
    ret = GetIpInterfaceEntry(&row);
    if (ret != NO_ERROR) {
        spdlog::error(L"changeMtu: GetIpInterfaceEntry failed for '{}' ({})", adapterName, ret);
        return std::string();
    }

    row.NlMtu = static_cast<ULONG>(mtu);
    // SetIpInterfaceEntry rejects SitePrefixLength > 32 for IPv4, but GetIpInterfaceEntry can return 64.
    row.SitePrefixLength = 0;
    ret = SetIpInterfaceEntry(&row);
    if (ret != NO_ERROR) {
        spdlog::error(L"changeMtu: SetIpInterfaceEntry failed for '{}' mtu={} ({})", adapterName, mtu, ret);
        return std::string();
    }

    spdlog::info(L"changeMtu: adapter='{}' mtu={}", adapterName, mtu);
    return std::string();
}

std::string executeOpenVPN(const std::string &pars, HANDLE clientPipe, bool isRestartGuarded)
{
    WS_DEBUG_TRACE_SCOPE("executeOpenVPN");

    std::wstring config, httpProxy, socksProxy;
    unsigned int httpPort, socksPort;
    bool socksAuth = false;
    deserializePars(pars, config, httpProxy, httpPort, socksProxy, socksPort, socksAuth);

    // The proxy address must be an IP literal: the GUI restricts it to one (NetworkingValidation::
    // isIp) and no other path sets it. Validate here too rather than trust the client. An invalid
    // proxy refuses the start: dropping it would make OpenVPN dial the server directly. The proxy
    // arguments are passed after --config, so they aren't otherwise filtered.
    const auto refusal = openvpn_proxy_args::check(httpProxy, httpPort, socksProxy, socksPort, false,
                                                   [](const std::wstring &ip) { return NetworkValidation::isValidIpAddress(ip); });
    if (refusal != openvpn_proxy_args::Refusal::kNone) {
        spdlog::error("executeOpenVPN: refusing to start OpenVPN: {}", openvpn_proxy_args::toString(refusal));
        return serializeResult(false, 0u, 0ul, std::string());
    }

    unsigned int port = 0;
    std::string detail;
    const auto res = OpenVPNController::instance().runOpenvpn(config, httpProxy, httpPort, socksProxy, socksPort, socksAuth,
                                                              isRestartGuarded, clientPipe, port, detail);
    // Return the OS-assigned management port and the OpenVPN PID so the engine can verify it
    // connects to the genuine, helper-spawned OpenVPN process. detail is set only when OpenVPN
    // exits before binding that port.
    return serializeResult(res.success, port, static_cast<unsigned long>(res.processId), detail);
}

std::string executeTaskKill(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("executeTaskKill");

    CmdKillTarget target;
    deserializePars(pars, target);

    ExecuteCmdResult res;
    if (target == kTargetOpenVpn) {
        if (OpenVPNController::instance().terminateProcess()) {
            res.success = true;
            return serializeResult(res.success, res.exitCode, res.output);
        }
        // Fallback for an orphaned daemon whose handle we no longer hold (e.g. after a helper restart
        // or crash: nothing ends OpenVPN with the helper), and for one that did not end in time on the
        // handle (terminateProcess false; success here only once every such process has exited). Only Windscribe's own OpenVPN, by its full
        // path in the install directory; a process of the same name elsewhere is not ours.
        res.success = Utils::terminateInstalledProcesses(WS_PRODUCT_NAME_LOWER_W L"openvpn.exe");
    }
    else {
        spdlog::error(L"executeTaskKill, invalid ID received {}", (int)target);
    }

    return serializeResult(res.success, res.exitCode, res.output);
}

std::string startWireGuard(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("startWireGuard");
    bool useAmneziaWG;
    deserializePars(pars, useAmneziaWG);
    bool success = WireGuardController::instance().installService(useAmneziaWG);
    spdlog::info("startWireGuard: useAmneziaWG = {}, success = {}", useAmneziaWG, success);
    return serializeResult(success);
}

std::string stopWireGuard(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("stopWireGuard");
    bool success = WireGuardController::instance().deleteService();
    return serializeResult(success);
}

std::string configureWireGuard(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("configureWireGuard");

    std::wstring clientPrivateKey, clientIpAddress, clientDnsAddress, clientListenPort, peerPublicKey,
                 peerPresharedKey, peerEndpoint, allowedIps, persistentKeepalive;
    AmneziawgConfig amneziawgConfig;
    deserializePars(pars, clientPrivateKey, clientIpAddress, clientDnsAddress, clientListenPort, peerPublicKey,
                    peerPresharedKey, peerEndpoint, allowedIps, persistentKeepalive, amneziawgConfig);
    bool success = WireGuardController::instance().configure(
        clientPrivateKey, clientIpAddress, clientDnsAddress, clientListenPort, peerPublicKey,
        peerPresharedKey, peerEndpoint, allowedIps, persistentKeepalive, amneziawgConfig);
    spdlog::info("configureWireGuard: success = {}", success);
    return serializeResult(success);
}

std::string getWireGuardStatus(const std::string &pars)
{
    ULONG64 lastHandshake, txBytes, rxBytes;
    bool success = (WireGuardController::instance().getStatus(lastHandshake, txBytes, rxBytes) != kWgStateError);
    return serializeResult(success, lastHandshake, txBytes, rxBytes);
}

namespace {

// A firewallOn applied without its LAN permit while the DNS baseline was not in place.
struct FirewallOnRequest
{
    std::wstring connectingIp;
    std::vector<std::wstring> ips;
    std::vector<std::wstring> windscribeOnlyIps;
    bool allowLanTraffic;
    bool isCustomConfig;
    lan_rules::Endpoints endpoints;  // server: from connectingIp
};
// Recursive: the startup and retry paths below call startStartupLanHold() with it held.
std::recursive_mutex g_firewallOnMutex;
std::optional<FirewallOnRequest> g_lanHeldRequest;
// The startup decision while the firewall's state could not be read, and a removal of the main
// firewall that failed; retried by retryPendingFirewallWork().
scoped_permits::PendingFirewallWork g_pendingFirewallWork;
// Review round 5, 2: an off whose removal is still being retried (scoped_permits::PendingOffRecord).
scoped_permits::PendingOffRecord g_pendingOff;
// With g_firewallOnMutex held, after a retry.
void publishCompletedOff()
{
    if (const auto pars = g_pendingOff.takeCompleted(g_pendingFirewallWork.isPending())) {
        recordApplied(protection_report::kStepFirewall, HelperCommand::firewallOff, *pars, true);
        spdlog::info("firewallOff: the removal completed on retry");
    }
}
// The client's Always On setting, until written to the registry.
scoped_permits::BootSettingWrites g_bootSettingWrites;
// Service start without a DNS baseline: the firewall kept from before must lose its LAN permit until
// the client's next firewallOn/Off (which clear this).
bool g_isStartupLanHoldPending = false;
// This helper process, for the client to tell a restarted helper (whose state starts empty) from the
// one it has been talking to. Set once at service start.
std::string g_helperInstanceId;
// A restoreClientState in progress: split tunneling changes are staged until its firewall step.
bool g_isRestoring = false;
// See ProtectionReport::appliedDigests; under g_firewallOnMutex.
std::vector<uint64_t> g_appliedDigests(protection_report::kStepCount, 0);

// With g_firewallOnMutex held: split tunneling changes are staged while rules are kept for a client
// (or its restore runs), so none is applied to the kept rules on its own (FirewallFilter::setSplitSyncHeld).
void updateSplitSyncHold()
{
    FirewallFilter::instance().setSplitSyncHeld(g_pendingFirewallWork.isKeepingForClient() || g_isRestoring);
}

// The Always On setting a decision without a client goes by: unresolved while a write the client asked
// for is pending (scoped_permits::effectiveBootSetting). With g_firewallOnMutex held.
scoped_permits::BootSetting effectiveBootSetting()
{
    scoped_permits::BootSetting setting = FirewallOnBootManager::instance().setting();
    if (setting == scoped_permits::BootSetting::kNotRecorded) {
        setting = scoped_permits::resolveNotRecorded(setting, FirewallFilter::instance().firewallStatus());
    }
    return scoped_permits::effectiveBootSetting(setting, g_bootSettingWrites.isPending());
}

bool applyFirewallOn(const FirewallOnRequest &request, bool holdLanPermit, bool requireComplete = false, bool *isCommitted = nullptr)
{
    return FirewallFilter::instance().on(request.connectingIp.c_str(), request.ips, request.windscribeOnlyIps,
                                         request.allowLanTraffic, request.isCustomConfig, request.endpoints, holdLanPermit,
                                         requireComplete, isCommitted);
}

void registerBaselineReadyCallback()
{
    static bool isRegistered = false;
    if (isRegistered) {
        return;
    }
    isRegistered = true;
    DnsFirewall::instance().setBaselineReadyCallback([]() {
        std::lock_guard<std::recursive_mutex> guard(g_firewallOnMutex);
        // Rechecked here, under the lock: this may come from an earlier activation, and the firewall
        // may have been turned off and on again since, with a baseline that failed this time.
        if (scoped_permits::shouldRestoreLanPermit(g_lanHeldRequest.has_value(), FirewallFilter::instance().currentStatus(),
                                                   DnsFirewall::instance().isBaselineInPlace())) {
            spdlog::info("DNS baseline in place; restoring the firewall's LAN permit");
            applyFirewallOn(*g_lanHeldRequest, false);
            g_lanHeldRequest.reset();
        }
    });
}

// With g_firewallOnMutex held.
void runFirewallAction(scoped_permits::PendingFirewallWork::Action action)
{
    using Action = scoped_permits::PendingFirewallWork::Action;
    if (action == Action::kTurnOff) {
        const bool isOff = FirewallFilter::instance().off();
        if (!isOff) {
            spdlog::error("The firewall could not be removed completely; it stays whole, and so does its DNS baseline; retrying");
        }
        action = g_pendingFirewallWork.onTurnedOff(isOff);
    }
    if (action == Action::kRemoveBaseline || action == Action::kRetryBaselineRemoval) {
        // Review round 5, 2: both baseline sublayers must go; until they do the removal is pending
        // (the off is not reported done, nor recorded as applied) and retried.
        const bool isBaselineRemoved = DnsFirewall::instance().setBaselineEnabled(false);
        if (!isBaselineRemoved) {
            spdlog::error("The DNS baseline could not be removed completely; the firewall off stays pending, retrying");
        }
        g_pendingFirewallWork.onBaselineRemoved(isBaselineRemoved);
    }
    if (action == Action::kRemoveBaseline) {
        // No client owns the session's rules any more (a keep that ended without a client, or a
        // start without one): the session DNS filter and the IPv6 block go after the firewall.
        if (g_pendingFirewallWork.isSessionCleanupDue()) {
            const bool isDnsRemoved = DnsFirewall::instance().disable(DnsLeakFilterOwner::kAny);
            if (!Ipv6Firewall::instance().enableIPv6()) {
                spdlog::error("No client: the IPv6 block could not be lifted yet; retrying");
            }
            if (!isDnsRemoved) {
                spdlog::error("No client: the session DNS filter could not be removed yet; retrying");
            }
            g_pendingFirewallWork.onSessionCleanedUp(isDnsRemoved);
        }
    } else if (action == Action::kAdoptBaseline) {
        // The firewall kept from before (Always On): so is its DNS baseline, if it is verifiably
        // there; otherwise one is built, and if that fails the firewall's LAN permit is held back
        // until the client's next firewallOn.
        if (!DnsFirewall::instance().adoptBaselineAtStart()) {
            spdlog::error("No DNS baseline at service start; holding the firewall's LAN permit");
            startStartupLanHold();
        }
    } else if (action == Action::kRestoreProtection) {
        // Always On is enabled and its blocks are not in force. The DNS baseline first, as in firewallOn;
        // without it the local network stays closed to DNS as well.
        const bool isBaselineIn = DnsFirewall::instance().isBaselineInPlace() || DnsFirewall::instance().adoptBaselineAtStart();
        const bool isRestored = FirewallFilter::instance().restoreBootProtection(!isBaselineIn);
        if (!isBaselineIn) {
            spdlog::error("Always On: no DNS baseline yet; holding the firewall's LAN permit");
            startStartupLanHold();
        }
        if (isRestored) {
            spdlog::warn("Always On: its blocks were not in force; the service has put them back. Traffic could pass until now");
        } else {
            spdlog::error("Always On: its blocks are not in force and could not be put back yet; retrying");
        }
        g_pendingFirewallWork.onProtectionRestored(isRestored);
    }
}

// The default blocks as installed now, and the time, for a decision with Always On enabled. With
// g_firewallOnMutex held.
scoped_permits::PendingFirewallWork::Enforcement enforcementNow(scoped_permits::BootSetting setting, scoped_permits::FirewallStatus status)
{
    scoped_permits::PendingFirewallWork::Enforcement now;
    now.nowMs = ::GetTickCount64();
    if (setting == scoped_permits::BootSetting::kEnabled && status == scoped_permits::FirewallStatus::kOn) {
        now.blocks = FirewallFilter::instance().checkBootBlocks();
    }
    return now;
}

// With g_firewallOnMutex held. Whether the client's Always On setting is written (nothing pending).
bool writePendingBootSetting()
{
    const std::optional<bool> next = g_bootSettingWrites.next();
    if (!next) {
        return true;
    }
    const bool isWritten = FirewallOnBootManager::instance().setEnabled(*next);
    if (!isWritten) {
        spdlog::error("Could not save the Always On setting ({}); retrying", *next);
    }
    g_bootSettingWrites.onWritten(*next, isWritten);
    return !g_bootSettingWrites.isPending();
}

// The setting was not recorded at the service start and no rules were in place: if the client then says
// it is on, it had been lost.
bool g_wasBootSettingMissing = false;

// Permits an earlier version left behind, until they are known to be gone (rules_migration.h). With
// g_firewallOnMutex held.
bool g_isRulesMigrationPending = false;
void migrateObsoletePermits()
{
    if (g_isRulesMigrationPending) {
        g_isRulesMigrationPending = !FirewallFilter::instance().migrateObsoletePermits();
    }
}

// What the start found; PendingFirewallWork acts on it.
void logBootEnforcement(scoped_permits::FirewallStatus status, scoped_permits::RuleSetCheck blocks)
{
    if (status == scoped_permits::FirewallStatus::kOff) {
        spdlog::error("Service start: Always On is enabled but its firewall is not in place");
        return;
    }
    switch (blocks) {
    case scoped_permits::RuleSetCheck::kVerified:
        spdlog::info("Service start: Always On is enabled and its default blocks are in place");
        break;
    case scoped_permits::RuleSetCheck::kMissing:
        spdlog::error("Service start: Always On is enabled but a default block of its firewall is missing");
        break;
    default:
        spdlog::error("Service start: Always On is enabled; whether its default blocks are in place could not be read");
        break;
    }
}

} // namespace

void applyFirewallStateAtStart()
{
    std::lock_guard<std::recursive_mutex> guard(g_firewallOnMutex);
    const scoped_permits::BootSetting saved = FirewallOnBootManager::instance().setting();
    const scoped_permits::FirewallStatus status = FirewallFilter::instance().firewallStatus();
    const scoped_permits::BootSetting setting = scoped_permits::resolveNotRecorded(saved, status);
    g_wasBootSettingMissing = saved == scoped_permits::BootSetting::kNotRecorded;
    const scoped_permits::PendingFirewallWork::Enforcement now = enforcementNow(setting, status);
    scoped_permits::ClientPresence presence = scoped_permits::ClientPresence::kAbsent;
    if (setting == scoped_permits::BootSetting::kUnreadable) {
        // Not taken for "disabled": that would turn the saved Always On firewall off, DNS block included.
        // It stays until the client's saved preference settles it (setFirewallOnBoot).
        presence = Utils::clientPresence();
        spdlog::error("Service start: the Always On setting {}; the saved rules stay until the app confirms it",
                      saved == scoped_permits::BootSetting::kNotRecorded ? "is missing although firewall rules are (or may be) in place"
                                                                         : "could not be read or is damaged");
    } else if (setting == scoped_permits::BootSetting::kEnabled && status != scoped_permits::FirewallStatus::kUnknown) {
        logBootEnforcement(status, now.blocks);
        if (status == scoped_permits::FirewallStatus::kOff) {
            presence = Utils::clientPresence();  // one that runs restores its own rules first
        }
    } else if (setting == scoped_permits::BootSetting::kDisabled) {
        // A client already running means this is a restart of the helper inside its session (a
        // service restart, or a crash and a new start), not a boot: what it had in place is kept for
        // it to restore. Unknown counts as running.
        presence = Utils::clientPresence();
        if (presence == scoped_permits::ClientPresence::kAbsent) {
            spdlog::info("Firewall on boot is not enabled, turning off firewall");
        } else {
            spdlog::info("Firewall on boot is not enabled, but a client is running ({}): the firewall and the session's "
                         "rules are kept for it to restore",
                         presence == scoped_permits::ClientPresence::kPresent ? "found" : "cannot be ruled out");
        }
    } else if (status == scoped_permits::FirewallStatus::kUnknown) {
        // Not read as "off": that would remove the DNS baseline while the saved firewall, LAN
        // permit included, may still be in force.
        spdlog::error("Service start: the firewall's state could not be read; the saved rules stay, retrying");
    }
    runFirewallAction(g_pendingFirewallWork.atStart(setting, status, presence, now));
    // After the blocks have been seen to, whatever the setting: rules that stay lose an earlier version's
    // permits for every program now, not when the app starts.
    g_isRulesMigrationPending = true;
    migrateObsoletePermits();
    updateSplitSyncHold();
    if (g_pendingFirewallWork.isKeepingForClient()) {
        startClientKeepWatcher();
    }
}

namespace {
std::mutex g_keepWatcherMutex;
std::condition_variable g_keepWatcherCondition;
bool g_isKeepWatcherStopping = false;
// Cleared by the watcher under g_firewallOnMutex as it ends: a caller holding that mutex reads it
// right (and may join the ended thread without waiting on that mutex).
bool g_isKeepWatcherRunning = false;
std::thread g_keepWatcher;
} // namespace

// Called with g_firewallOnMutex held (the start decision, its retry, a restore that keeps).
void startClientKeepWatcher()
{
    std::lock_guard<std::mutex> lock(g_keepWatcherMutex);
    if (g_isKeepWatcherRunning || g_isKeepWatcherStopping) {
        return;
    }
    if (g_keepWatcher.joinable()) {
        g_keepWatcher.join();  // ended (it cleared the flag under g_firewallOnMutex, which is held here)
    }
    g_isKeepWatcherRunning = true;
    // While the rules are kept for a client: every 5 s, whether it is still running. Only a client
    // found absent ends the keep from here (unknown never does, however long it lasts); the client's
    // restore or firewallOff end it otherwise.
    g_keepWatcher = std::thread([]() {
        scoped_permits::ClientPresence last = scoped_permits::ClientPresence::kPresent;
        int unknownChecks = 0;
        for (;;) {
            {
                std::unique_lock<std::mutex> lock(g_keepWatcherMutex);
                if (g_keepWatcherCondition.wait_for(lock, std::chrono::seconds(5), []() { return g_isKeepWatcherStopping; })) {
                    g_isKeepWatcherRunning = false;
                    return;
                }
            }
            std::lock_guard<std::recursive_mutex> guard(g_firewallOnMutex);
            const auto stopRunning = []() {
                std::lock_guard<std::mutex> lock(g_keepWatcherMutex);
                g_isKeepWatcherRunning = false;
            };
            if (!g_pendingFirewallWork.isKeepingForClient()) {
                spdlog::info("Keep for client: ended by the client");
                stopRunning();
                return;
            }
            const scoped_permits::ClientPresence presence = Utils::clientPresence();
            if (presence == scoped_permits::ClientPresence::kUnknown) {
                if (unknownChecks++ % 12 == 0) {
                    spdlog::warn("Keep for client: whether the client runs cannot be read; the rules stay");
                }
            } else {
                unknownChecks = 0;
            }
            if (presence != last) {
                spdlog::info("Keep for client: client presence {}", static_cast<int>(presence));
                last = presence;
            }
            // Read under the same lock as the decision: a client found gone removes nothing unless
            // Always On is known to be disabled (and no write of it is pending).
            const scoped_permits::BootSetting setting = presence == scoped_permits::ClientPresence::kAbsent
                ? effectiveBootSetting() : scoped_permits::BootSetting::kUnreadable;
            runFirewallAction(g_pendingFirewallWork.onPresenceChecked(presence, setting));
            updateSplitSyncHold();
            if (!g_pendingFirewallWork.isKeepingForClient()) {
                if (setting == scoped_permits::BootSetting::kEnabled) {
                    spdlog::info("Keep for client: no client is running; Always On is enabled, so every rule stays");
                } else {
                    spdlog::info("Keep for client: no client is running; the firewall and the session's rules are removed");
                }
                stopRunning();
                return;
            }
            if (presence == scoped_permits::ClientPresence::kAbsent && unknownChecks++ % 12 == 0) {
                spdlog::warn("Keep for client: no client is running, but the Always On setting is not known (unreadable, "
                             "or a write pending); the rules stay");
            }
        }
    });
}

void stopClientKeepWatcher()
{
    {
        std::lock_guard<std::mutex> lock(g_keepWatcherMutex);
        g_isKeepWatcherStopping = true;
    }
    g_keepWatcherCondition.notify_all();
    if (g_keepWatcher.joinable()) {
        g_keepWatcher.join();
    }
}

void initHelperInstanceId()
{
    GUID guid;
    if (::CoCreateGuid(&guid) == S_OK) {
        const std::wstring id = Utils::guidToStr(guid);
        g_helperInstanceId.clear();
        for (const wchar_t c : id) {
            g_helperInstanceId.push_back(static_cast<char>(c));  // a GUID string is ASCII
        }
    } else {
        // Still unique enough to tell two instances apart.
        g_helperInstanceId = std::to_string(::GetCurrentProcessId()) + "-" + std::to_string(::GetTickCount64());
    }
    spdlog::info("Helper instance {}", g_helperInstanceId);
}

void retryPendingFirewallWork()
{
    std::lock_guard<std::recursive_mutex> guard(g_firewallOnMutex);
    writePendingBootSetting();
    FirewallOnBootManager::instance().retryMigration();
    migrateObsoletePermits();
    if (!g_pendingFirewallWork.isPending()) {
        return;
    }
    // A write still pending counts as unreadable: a removal decided without a client waits for it.
    const scoped_permits::BootSetting setting = effectiveBootSetting();
    // Read only when it can matter, with Always On disabled: a start decision still pending, or a
    // removal or clean-up decided without a client, revalidated before every attempt (a client back,
    // or one that cannot be ruled out, stops it).
    // With Always On enabled: when its firewall is missing (a client that runs restores its own first).
    const scoped_permits::FirewallStatus status = FirewallFilter::instance().firewallStatus();
    const bool isPresenceNeeded = setting == scoped_permits::BootSetting::kDisabled ||
        (setting == scoped_permits::BootSetting::kEnabled && status == scoped_permits::FirewallStatus::kOff);
    const scoped_permits::ClientPresence presence = isPresenceNeeded
        ? Utils::clientPresence() : scoped_permits::ClientPresence::kUnknown;
    const bool wasKeeping = g_pendingFirewallWork.isKeepingForClient();
    runFirewallAction(g_pendingFirewallWork.retry(setting, status, presence, enforcementNow(setting, status)));
    publishCompletedOff();
    updateSplitSyncHold();
    if (!wasKeeping && g_pendingFirewallWork.isKeepingForClient()) {
        startClientKeepWatcher();
    }
}

bool retryStartupLanHold()
{
    // Under the same lock as firewallOn/Off, and only while still wanted: a firewallOn that restored
    // the LAN permit in the meantime must not have it removed by a late retry.
    std::lock_guard<std::recursive_mutex> guard(g_firewallOnMutex);
    if (!g_isStartupLanHoldPending) {
        return true;  // nothing (left) to do
    }
    if (FirewallFilter::instance().holdLanPermit()) {
        g_isStartupLanHoldPending = false;
        return true;
    }
    return false;
}

void startStartupLanHold()
{
    {
        std::lock_guard<std::recursive_mutex> guard(g_firewallOnMutex);
        g_isStartupLanHoldPending = true;
    }
    if (!retryStartupLanHold()) {
        spdlog::error("Could not hold the firewall's LAN permit; retrying");
        DnsFirewall::instance().setPendingLanHold(&retryStartupLanHold);
    }
}

namespace {
// With g_firewallOnMutex held.
struct FirewallOnBackend
{
    const FirewallOnRequest &request;

    bool enableBaseline() { return DnsFirewall::instance().setBaselineEnabled(true); }
    scoped_permits::FirewallOnApplied apply(bool holdLanPermit, bool requireComplete)
    {
        bool isCommitted = false;
        const bool isComplete = applyFirewallOn(request, holdLanPermit, requireComplete, &isCommitted);
        return {isCommitted, isComplete};
    }
    void endStartupLanHold()
    {
        g_isStartupLanHoldPending = false;
        DnsFirewall::instance().clearPendingLanHold();
    }
    scoped_permits::FirewallOnObserved observe()
    {
        scoped_permits::FirewallOnObserved observed;
        observed.setting = effectiveBootSetting();
        observed.status = FirewallFilter::instance().firewallStatus();
        observed.now.nowMs = ::GetTickCount64();
        if (observed.setting != scoped_permits::BootSetting::kDisabled && observed.status == scoped_permits::FirewallStatus::kOn) {
            observed.now.blocks = FirewallFilter::instance().checkBootBlocks();
        }
        return observed;
    }
};

// requireComplete: the client's restore after a helper restart (see FirewallFilter::on).
bool firewallOnImpl(const std::string &pars, bool requireComplete)
{
    WS_DEBUG_TRACE_SCOPE("firewallOn");

    std::wstring connectingIp;
    std::vector<std::wstring> ips;
    std::vector<std::wstring> windscribeOnlyIps;
    bool bAllowLanTraffic;
    bool bIsCustomConfig;
    std::wstring proxyIp;
    unsigned int proxyPort = 0;
    unsigned int proxyRelayPort = 0;
    unsigned int serverPort = 0;
    unsigned int serverProtocol = 0;
    std::vector<std::wstring> dnsServers;
    std::wstring customRemote;
    unsigned int customRemotePort = 0;
    unsigned int customRemoteProtocol = 0;
    std::wstring ctrldBootstrapDns;
    deserializePars(pars, connectingIp, ips, windscribeOnlyIps, bAllowLanTraffic, bIsCustomConfig, proxyIp, proxyPort, proxyRelayPort,
                    serverPort, serverProtocol, dnsServers, customRemote, customRemotePort, customRemoteProtocol, ctrldBootstrapDns);

    // connectingIp may be empty (always-on firewall before any connection); when present it must
    // be a single IP. Rather than reject the whole request on bad input, sanitize it: drop an
    // invalid connectingIp and any invalid IP/CIDR entries from the list. This keeps the firewall
    // enabled (fail-closed) instead of leaving the user unprotected.
    if (!connectingIp.empty() && !NetworkValidation::isValidIpAddress(connectingIp)) {
        spdlog::error(L"firewallOn: clearing invalid connectingIp: \"{}\"", connectingIp);
        connectingIp.clear();
    }
    lan_rules::Endpoints endpoints;
    if (!proxyIp.empty()) {
        if (NetworkValidation::isValidIpAddress(proxyIp) && proxyPort <= 65535 && proxyRelayPort <= 65535) {
            endpoints.proxy = types::IpAddress(proxyIp);
            endpoints.proxyPort = static_cast<uint16_t>(proxyPort);
            endpoints.proxyRelayPort = static_cast<uint16_t>(proxyRelayPort);
        } else {
            spdlog::error("firewallOn: dropping an invalid proxy address");
        }
    }
    if (serverPort <= 65535 && (serverProtocol == 0 || serverProtocol == lan_rules::kTcp || serverProtocol == lan_rules::kUdp)) {
        endpoints.serverPort = static_cast<uint16_t>(serverPort);
        endpoints.serverProtocol = static_cast<uint8_t>(serverProtocol);
    } else {
        // Not "any": a server in the local network gets no permit then.
        spdlog::error("firewallOn: dropping connectingIp, its port or protocol is invalid");
        connectingIp.clear();
    }
    for (const auto &server : dnsServers) {
        if (NetworkValidation::isValidIpAddress(server)) {
            endpoints.dnsServers.push_back(types::IpAddress(server));
        } else {
            spdlog::error("firewallOn: dropping an invalid DNS server");
        }
    }
    if (!customRemote.empty()) {
        if (NetworkValidation::isValidIpAddress(customRemote) && customRemotePort <= 65535 &&
            (customRemoteProtocol == 0 || customRemoteProtocol == lan_rules::kTcp || customRemoteProtocol == lan_rules::kUdp)) {
            endpoints.customRemote = types::IpAddress(customRemote);
            endpoints.customRemotePort = static_cast<uint16_t>(customRemotePort);
            endpoints.customRemoteProtocol = static_cast<uint8_t>(customRemoteProtocol);
        } else {
            spdlog::error("firewallOn: dropping an invalid advanced-parameters remote");
        }
    }
    if (!ctrldBootstrapDns.empty()) {
        if (NetworkValidation::isValidIpAddress(ctrldBootstrapDns)) {
            endpoints.ctrldBootstrapDns = types::IpAddress(ctrldBootstrapDns);
        } else {
            spdlog::error("firewallOn: dropping an invalid DNS server for ctrld");
        }
    }

    const auto isInvalid = [](const std::wstring &ip) {
        if (NetworkValidation::isValidIpOrCidr(ip)) {
            return false;
        }
        spdlog::error(L"firewallOn: dropping invalid IP/CIDR: \"{}\"", ip);
        return true;
    };
    ips.erase(std::remove_if(ips.begin(), ips.end(), isInvalid), ips.end());
    windscribeOnlyIps.erase(std::remove_if(windscribeOnlyIps.begin(), windscribeOnlyIps.end(), isInvalid), windscribeOnlyIps.end());

    if (!windscribeOnlyIps.empty() || !proxyIp.empty() || !endpoints.dnsServers.empty()) {
        // The scoped permits need Windscribe's programs; look again if none were found at start.
        SplitTunneling::instance().redetectWindscribeAppsIfMissing();
    }
    std::lock_guard<std::recursive_mutex> guard(g_firewallOnMutex);
    registerBaselineReadyCallback();
    g_pendingOff.onFirewallOn();  // superseded
    bool prevStatus = FirewallFilter::instance().currentStatus();
    // The DNS baseline follows the main firewall and goes in first: no program but Windscribe's and
    // excluded apps sends DNS outside the tunnel while it is on, whatever the LAN permit allows.
    // Without it in place the firewall goes on without its LAN permit (so the LAN DNS path stays
    // closed) until the baseline gets in, and the request is reported as incomplete.
    // (The order, and what stays pending if it fails: scoped_permits::runFirewallOn.)
    const FirewallOnRequest request{connectingIp, ips, windscribeOnlyIps, bAllowLanTraffic, bIsCustomConfig, endpoints};
    FirewallOnBackend backend{request};
    const scoped_permits::FirewallOnResult result = scoped_permits::runFirewallOn(g_pendingFirewallWork, backend, requireComplete);
    updateSplitSyncHold();
    const bool isBaselineInPlace = result.isBaselineInPlace;
    const bool isFirewallComplete = result.applied.isComplete;
    if (g_pendingFirewallWork.isRestorePending()) {
        spdlog::error("firewallOn: Always On's default blocks are not verified after this request (applied: {}); the service "
                      "goes on restoring them, with or without the app", result.applied.isCommitted);
    }
    if (requireComplete && !isFirewallComplete) {
        // Aborted: the rules kept from the previous instance stay in force, permits included; nothing
        // is held for a later rebuild (that would apply this incomplete set).
        g_lanHeldRequest.reset();
        spdlog::error("firewallOn (restore): not every permit could be added; the rules in place stay");
        return false;
    }
    const auto plan = scoped_permits::planFirewallOn(isBaselineInPlace, isFirewallComplete);
    if (plan.holdLanPermit) {
        g_lanHeldRequest = request;
        spdlog::error("firewallOn: DNS baseline not in place; LAN permit held back until it is");
    } else {
        g_lanHeldRequest.reset();
    }
    if (!prevStatus) {
        SplitTunneling::instance().updateState();
    }
    spdlog::info("firewallOn: allowLanTraffic = {}, isCustomConfig = {}, complete = {}", bAllowLanTraffic, bIsCustomConfig, plan.isComplete);
    // false: the firewall is on but some requested permits (or the DNS baseline) are missing; the
    // client reports it and sends it again.
    return plan.isComplete;
}
} // namespace

std::string firewallOn(const std::string &pars)
{
    const bool isComplete = firewallOnImpl(pars, false);
    recordApplied(protection_report::kStepFirewall, HelperCommand::firewallOn, pars, isComplete);
    return serializeResult(isComplete);
}

std::string firewallOff(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("firewallOff");

    std::lock_guard<std::recursive_mutex> guard(g_firewallOnMutex);
    g_lanHeldRequest.reset();
    g_isStartupLanHoldPending = false;
    DnsFirewall::instance().clearPendingLanHold();
    const scoped_permits::FirewallStatus prevStatus = FirewallFilter::instance().firewallStatus();
    // The DNS baseline goes only once the main firewall is off; a removal that failed leaves both
    // (the firewall whole) and is retried.
    runFirewallAction(g_pendingFirewallWork.requestTurnOff());
    updateSplitSyncHold();
    const bool isOff = !g_pendingFirewallWork.isPending();
    recordApplied(protection_report::kStepFirewall, HelperCommand::firewallOff, pars, isOff);
    g_pendingOff.onOffAnswered(pars, isOff);  // if not off: recorded when a retry completes it
    if (prevStatus != scoped_permits::FirewallStatus::kOff) {
        SplitTunneling::instance().updateState();
    }
    spdlog::info("firewallOff: off = {}", isOff);
    return serializeResult(isOff);
}

namespace {
scoped_permits::CommandKind commandKind(HelperCommand cmdId)
{
    switch (cmdId) {
    case HelperCommand::getHelperVersion:
    case HelperCommand::firewallActualState:
    case HelperCommand::getWireGuardStatus:
    case HelperCommand::isWanIkev2AdapterDisabled:
    case HelperCommand::isIcsSupported:
    case HelperCommand::queryBFEStatus:
    case HelperCommand::queryRASStatus:
    case HelperCommand::getProcessesList:
    case HelperCommand::ssidFromInterfaceGUID:
    case HelperCommand::getHelperInstanceId:
    case HelperCommand::getProtectionReport:
        return scoped_permits::CommandKind::kReadOnly;
    case HelperCommand::restoreClientState:
        return scoped_permits::CommandKind::kRestore;
    case HelperCommand::firewallOff:
        return scoped_permits::CommandKind::kFirewallOff;
    default:
        return scoped_permits::CommandKind::kMutating;
    }
}

scoped_permits::RestoreStep restoreStep(HelperCommand cmdId)
{
    switch (cmdId) {
    case HelperCommand::setFirewallOnBoot:
        return scoped_permits::RestoreStep::kAlwaysOn;
    case HelperCommand::sendConnectStatus:
        return scoped_permits::RestoreStep::kConnectStatus;
    case HelperCommand::setSplitTunnelingSettings:
        return scoped_permits::RestoreStep::kSplitTunnel;
    case HelperCommand::firewallOn:
    case HelperCommand::firewallOff:
        return scoped_permits::RestoreStep::kFirewall;
    case HelperCommand::enableDnsLeaksProtection:
    case HelperCommand::disableDnsLeaksProtection:
        return scoped_permits::RestoreStep::kSessionDns;
    case HelperCommand::setIPv6EnabledInFirewall:
        return scoped_permits::RestoreStep::kIpv6;
    default:
        return scoped_permits::RestoreStep::kInvalid;
    }
}

static_assert(static_cast<int>(scoped_permits::FirewallStatus::kOff) == protection_report::kFirewallStatusOff &&
                  static_cast<int>(scoped_permits::FirewallStatus::kUnknown) == protection_report::kFirewallStatusUnknown,
              "the report's firewall status is FirewallStatus");

protection_report::Check firewallRulesCheck(scoped_permits::FirewallStatus status)
{
    return protection_report::firewallRulesCheckForStatus(static_cast<int>(status), []() {
        switch (FirewallFilter::instance().verifyInstalledRules()) {
        case scoped_permits::RuleSetCheck::kVerified:
            return protection_report::Check::kVerified;
        case scoped_permits::RuleSetCheck::kMissing:
            return protection_report::Check::kMissing;
        case scoped_permits::RuleSetCheck::kUnreadable:
            return protection_report::Check::kUnreadable;
        case scoped_permits::RuleSetCheck::kUnknownSet:
        default:
            return protection_report::Check::kUnknownSet;
        }
    });
}

ProtectionReport protectionReport()
{
    std::lock_guard<std::recursive_mutex> guard(g_firewallOnMutex);
    ProtectionReport report;
    report.instanceId = g_helperInstanceId;
    report.isKeepingForClient = g_pendingFirewallWork.isKeepingForClient();
    report.firewall = static_cast<int>(FirewallFilter::instance().firewallStatus());
    report.areSplitTunnelPermitsInSync = FirewallFilter::instance().areSplitTunnelPermitsInSync();
    report.isFirewallWorkPending = g_pendingFirewallWork.isPending() || g_lanHeldRequest.has_value() || g_isStartupLanHoldPending;
    report.isDnsBaselineInPlace = DnsFirewall::instance().isBaselineInPlace();
    const DnsFirewall::State dns = DnsFirewall::instance().state();
    report.isSessionDnsOn = dns.isOn;
    report.isSessionDnsComplete = dns.isComplete;
    report.sessionDnsOwner = static_cast<int>(dns.owner);
    report.isIpv6BlockInstalled = Ipv6Firewall::instance().isBlockInstalled();
    report.isIpv6Pending = Ipv6Firewall::instance().isPending();
    const SplitTunneling::Confirmation splitTunnel = SplitTunneling::instance().confirmation();
    report.isSplitTunnelEnabled = splitTunnel.isEnabled;
    report.areSplitTunnelAppsResolved = splitTunnel.areAppsResolved;
    report.areSplitTunnelRoutesApplied = splitTunnel.areRoutesApplied;
    // Checked against what Windows has installed now, not only the records above.
    report.firewallRules = static_cast<int>(firewallRulesCheck(static_cast<scoped_permits::FirewallStatus>(report.firewall)));
    report.dnsBaselineRules = static_cast<int>(DnsFirewall::instance().verifyBaseline());
    report.sessionDnsRules = static_cast<int>(DnsFirewall::instance().verifySessionRules());
    report.ipv6Rules = static_cast<int>(Ipv6Firewall::instance().verifyBlock());
    report.appliedDigests = g_appliedDigests;
    return report;
}

std::string serializeReport(const ProtectionReport &r)
{
    return protection_report::writeReport(r, [](const auto &...fields) { return serializeResult(fields...); });
}
} // namespace

namespace {
// Whether a restore step's answer (its handler's usual answer) says it applied completely.
bool isStepAnswerDone(HelperCommand cmdId, const std::string &answer)
{
    if (answer.empty()) {
        return false;
    }
    switch (cmdId) {
    case HelperCommand::enableDnsLeaksProtection:
    case HelperCommand::disableDnsLeaksProtection: {
        int result = static_cast<int>(DnsLeakFilterResult::kFailed);
        deserializePars(answer, result);
        return result == static_cast<int>(DnsLeakFilterResult::kApplied);
    }
    default: {
        // setFirewallOnBoot, sendConnectStatus, setSplitTunnelingSettings, setIPv6EnabledInFirewall:
        // their answers start with that result.
        bool isDone = false;
        deserializePars(answer, isDone);
        return isDone;
    }
    }
}
} // namespace

void recordApplied(int step, HelperCommand cmdId, const std::string &pars, bool isApplied)
{
    std::lock_guard<std::recursive_mutex> guard(g_firewallOnMutex);
    if (step >= 0 && step < static_cast<int>(g_appliedDigests.size())) {
        g_appliedDigests[step] = isApplied ? protection_report::stepDigest(static_cast<int>(cmdId), pars) : 0;
    }
}

bool isCommandAllowedNow(HelperCommand cmdId)
{
    std::lock_guard<std::recursive_mutex> guard(g_firewallOnMutex);
    if (!g_pendingFirewallWork.isKeepingForClient() || scoped_permits::isAllowedWhileKeeping(commandKind(cmdId))) {
        return true;
    }
    spdlog::warn("Command {} refused: the client must restore its state after the helper restart first", static_cast<int>(cmdId));
    return false;
}

std::string getHelperInstanceId(const std::string &pars)
{
    std::lock_guard<std::recursive_mutex> guard(g_firewallOnMutex);
    return serializeResult(g_helperInstanceId, g_pendingFirewallWork.isKeepingForClient());
}

std::string getProtectionReport(const std::string &pars)
{
    return serializeReport(protectionReport());
}

std::string restoreClientState(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("restoreClientState");

    std::string expectedInstanceId;
    std::vector<int> commandIds;
    std::vector<std::string> commandPars;
    deserializePars(pars, expectedInstanceId, commandIds, commandPars);

    std::lock_guard<std::recursive_mutex> guard(g_firewallOnMutex);
    std::vector<std::string> answers;
    if (expectedInstanceId != g_helperInstanceId) {
        // Built for another instance (this one restarted again since): the client starts over.
        spdlog::warn("restoreClientState: built for helper instance {}, this is {}; refused", expectedInstanceId, g_helperInstanceId);
        return serializeResult(false, answers, serializeReport(protectionReport()), false, std::string());
    }
    std::vector<scoped_permits::RestoreStep> steps;
    for (int id : commandIds) {
        steps.push_back(restoreStep(static_cast<HelperCommand>(id)));
    }
    if (commandIds.size() != commandPars.size() || !scoped_permits::isValidRestoreSequence(steps)) {
        spdlog::error("restoreClientState: the steps are not a valid restore; refused");
        return serializeResult(false, answers, serializeReport(protectionReport()), false, std::string());
    }

    // Each step runs through its usual handler (same validation), in the order checked above, and
    // reports whether it applied completely. Split tunneling changes are staged meanwhile (not applied
    // to the rules in place on their own): the firewall step builds them with everything else in one
    // transaction, only if every step before it applied, and only if every permit gets in
    // (requireComplete); otherwise the rules in place stay, permits included.
    bool hasFirewallStep = false;
    for (const auto step : steps) {
        hasFirewallStep = hasFirewallStep || step == scoped_permits::RestoreStep::kFirewall;
    }
    const bool wasKeeping = g_pendingFirewallWork.isKeepingForClient();
    g_isRestoring = true;
    updateSplitSyncHold();
    scoped_permits::RestoreProgress progress(hasFirewallStep);
    for (size_t i = 0; i < commandIds.size(); ++i) {
        const auto cmdId = static_cast<HelperCommand>(commandIds[i]);
        std::string answer;
        bool isDone = false;
        try {
            if (steps[i] == scoped_permits::RestoreStep::kFirewall &&
                !progress.shouldRunFirewall(cmdId == HelperCommand::firewallOff)) {
                spdlog::error("restoreClientState: a step before the firewall did not apply; the firewall in place stays");
                answer = serializeResult(false);
            } else if (cmdId == HelperCommand::firewallOn) {
                isDone = firewallOnImpl(commandPars[i], true);
                recordApplied(protection_report::kStepFirewall, cmdId, commandPars[i], isDone);
                answer = serializeResult(isDone);
            } else if (cmdId == HelperCommand::firewallOff) {
                answer = firewallOff(commandPars[i]);
                isDone = !g_pendingFirewallWork.isPending();
            } else {
                answer = kCommands.at(cmdId)(commandPars[i]);
                isDone = isStepAnswerDone(cmdId, answer);
            }
        } catch (const std::exception &ex) {
            spdlog::error("restoreClientState: step {} failed: {}", static_cast<int>(cmdId), ex.what());
            isDone = false;
        }
        if (!isDone) {
            spdlog::error("restoreClientState: step {} did not apply completely", static_cast<int>(cmdId));
        }
        progress.onStep(steps[i], isDone);
        answers.push_back(answer);
    }
    const scoped_permits::RestoreOutcome outcome = progress.outcome();
    if (outcome.endsKeep) {
        g_pendingFirewallWork.onRestored();
    } else if (wasKeeping) {
        // The rules kept from before stay in force; so does the keep, and the client retries.
        g_pendingFirewallWork.keepForClient();
    }
    g_isRestoring = false;
    updateSplitSyncHold();
    if (g_pendingFirewallWork.isKeepingForClient()) {
        startClientKeepWatcher();
    }
    if (outcome.isComplete) {
        spdlog::info("restoreClientState: the client's state is restored");
    } else if (outcome.endsKeep) {
        spdlog::error("restoreClientState: the firewall is restored, but not every step applied; the client repairs it");
    } else {
        spdlog::error("restoreClientState: not restored; the rules in place stay{}", wasKeeping ? ", kept for the client to retry" : "");
    }
    // Followed by the report and the split tunneling confirmation as they are after every step.
    return serializeResult(outcome.isComplete, answers, serializeReport(protectionReport()), outcome.endsKeep,
                           connectStatusAnswer(true));
}

std::string firewallActualState(const std::string &pars)
{
    bool state = FirewallFilter::instance().currentStatus();
    return serializeResult(state);
}

std::string setCustomDnsWhileConnected(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("setCustomDnsWhileConnected");

    unsigned long ifIndex;
    std::wstring overrideDnsIpAddress;
    deserializePars(pars, ifIndex, overrideDnsIpAddress);

    if (!NetworkValidation::isValidIpAddress(overrideDnsIpAddress)) {
        spdlog::error(L"setCustomDnsWhileConnected: invalid IP address: \"{}\"", overrideDnsIpAddress);
        return serializeResult(false);
    }

    // Prefer the structured SetInterfaceDnsSettings API (Win10 2004+) so the IP is passed
    // through a typed field instead of being interpolated into a command line. The IP is
    // validated above, so command injection isn't reachable today, but the typed call
    // closes the netsh parsing sink entirely as defense-in-depth.
    //
    // Resolve the symbol at runtime rather than calling it directly: it exists only on
    // build 19041+, and a static import would prevent the service from starting on the
    // older Windows 10 builds we still support. The netsh path below is the downlevel fallback.
    try {
        wsl::SystemLibLoader iphlpapi("iphlpapi.dll");
        const auto pSetInterfaceDnsSettings = iphlpapi.getFunction<DWORD WINAPI(GUID, const DNS_INTERFACE_SETTINGS *)>("SetInterfaceDnsSettings");

        NET_LUID luid = {};
        DWORD ret = ::ConvertInterfaceIndexToLuid(ifIndex, &luid);
        if (ret != NO_ERROR) {
            spdlog::error("setCustomDnsWhileConnected: ConvertInterfaceIndexToLuid failed ({})", ret);
            return serializeResult(false);
        }

        GUID guid = {};
        ret = ::ConvertInterfaceLuidToGuid(&luid, &guid);
        if (ret != NO_ERROR) {
            spdlog::error("setCustomDnsWhileConnected: ConvertInterfaceLuidToGuid failed ({})", ret);
            return serializeResult(false);
        }

        IN6_ADDR addr6;
        const bool isV6 = (::InetPtonW(AF_INET6, overrideDnsIpAddress.c_str(), &addr6) == 1);

        // DNS_INTERFACE_SETTINGS::NameServer is PWSTR; copy into a non-const buffer so we
        // don't const_cast away the std::wstring's immutability.
        std::wstring nameServer = overrideDnsIpAddress;
        DNS_INTERFACE_SETTINGS settings = {};
        settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
        settings.Flags = DNS_SETTING_NAMESERVER | (isV6 ? DNS_SETTING_IPV6 : 0);
        settings.NameServer = nameServer.data();

        ret = pSetInterfaceDnsSettings(guid, &settings);
        if (ret != NO_ERROR) {
            spdlog::error(L"setCustomDnsWhileConnected: SetInterfaceDnsSettings failed for ifIndex={} dns=\"{}\" ({})", ifIndex, overrideDnsIpAddress, ret);
            return serializeResult(false);
        }

        spdlog::info(L"setCustomDnsWhileConnected: ifIndex={} dns={}", ifIndex, overrideDnsIpAddress);
        return serializeResult(true);
    }
    catch (const std::system_error &ex) {
        // SetInterfaceDnsSettings unavailable on this OS — fall through to the netsh path below.
        spdlog::info("setCustomDnsWhileConnected: SetInterfaceDnsSettings API unavailable ({}), falling back to netsh", ex.what());
    }

    std::wstring netshCmd = Utils::getSystemDir() + L"\\netsh.exe interface ipv4 set dns \"" + std::to_wstring(ifIndex) + L"\" static " + overrideDnsIpAddress;
    auto res = ExecuteCmd::instance().executeBlockingCmd(netshCmd);
    if (res.exitCode != 0) {
        std::wstring logBuf = L"setCustomDnsWhileConnected: " + netshCmd + L" failed with exit code " + std::to_wstring(res.exitCode);
        spdlog::error(L"{}", logBuf);
    } else {
        spdlog::info(L"setCustomDnsWhileConnected: ifIndex={} dns={} (netsh)", ifIndex, overrideDnsIpAddress);
    }
    return serializeResult(res.exitCode == 0);
}

std::string executeSetMetric(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("executeSetMetric");

    ADDRESS_FAMILY family;
    std::wstring interfaceName;
    ULONG metric;
    deserializePars(pars, family, interfaceName, metric);

    if (family != AF_INET && family != AF_INET6) {
        spdlog::error("executeSetMetric: invalid address family ({})", family);
        return serializeResult(false);
    }

    NET_LUID luid = {};
    DWORD ret = ConvertInterfaceAliasToLuid(interfaceName.c_str(), &luid);
    if (ret != NO_ERROR) {
        spdlog::error(L"executeSetMetric: ConvertInterfaceAliasToLuid failed for '{}' ({})", interfaceName, ret);
        return serializeResult(false);
    }

    MIB_IPINTERFACE_ROW row = {};
    row.Family = family;
    row.InterfaceLuid = luid;
    ret = GetIpInterfaceEntry(&row);
    if (ret != NO_ERROR) {
        spdlog::error(L"executeSetMetric: GetIpInterfaceEntry failed for '{}' ({})", interfaceName, ret);
        return serializeResult(false);
    }

    row.Metric = metric;
    row.UseAutomaticMetric = FALSE;
    if (family == AF_INET) {
        // SetIpInterfaceEntry rejects SitePrefixLength > 32 for IPv4, but GetIpInterfaceEntry can return 64.
        row.SitePrefixLength = 0;
    }
    ret = SetIpInterfaceEntry(&row);
    if (ret != NO_ERROR) {
        spdlog::error(L"executeSetMetric: SetIpInterfaceEntry failed for '{}' metric={} ({})", interfaceName, metric, ret);
        return serializeResult(false);
    }

    spdlog::info(L"executeSetMetric: family={} adapter='{}' metric={}", family, interfaceName, metric);
    return serializeResult(true);
}

std::string isWanIkev2AdapterDisabled(const std::string &pars)
{
    return serializeResult(WmiUtils::isWanIkev2AdapterDisabled());
}

std::string isIcsSupported(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("isIcsSupported");
    bool supported = IcsManager::instance().isSupported();
    return serializeResult(supported);
}

std::string startIcs(const std::string &pars)
{
    // do nothing in the current implementation
    return serializeResult(true);
}

std::string changeIcs(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("changeIcs");

    std::wstring adapterName;
    deserializePars(pars, adapterName);

    bool success = IcsManager::instance().change(adapterName);
    return serializeResult(success);
}

std::string stopIcs(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("stopIcs");
    bool success = IcsManager::instance().stop();
    return serializeResult(success);
}

std::string enableBFE(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("enableBFE");
    bool success = false;
    try {
        wsl::ServiceControlManager scm;
        scm.openSCM(SC_MANAGER_CONNECT);
        scm.openService(L"BFE", SERVICE_QUERY_STATUS | SERVICE_START);
        scm.startService(6000);
        success = true;
    }
    catch (std::system_error& ex) {
        spdlog::error("enableBFE - {}", ex.what());
    }

    return serializeResult(success);
}

std::string queryBFEStatus(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("queryBFEStatus");
    DWORD status = 0;
    try {
        wsl::ServiceControlManager scm;
        scm.openSCM(SC_MANAGER_CONNECT);
        scm.openService(L"BFE", SERVICE_QUERY_STATUS);
        status = scm.queryServiceStatus();
    }
    catch (std::system_error& ex) {
        spdlog::error("queryBFEStatus - {}", ex.what());
    }

    return serializeResult(status);
}

std::string queryRASStatus(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("queryRASStatus");
    DWORD status = 0;
    try {
        wsl::ServiceControlManager scm;
        scm.openSCM(SC_MANAGER_CONNECT);
        scm.openService(L"RasMan", SERVICE_QUERY_STATUS);
        status = scm.queryServiceStatus();
    }
    catch (std::system_error& ex) {
        spdlog::error("queryRASStatus - {}", ex.what());
    }

    return serializeResult(status);
}

std::string enableRAS(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("enableRAS");

    // The client blocks on this command, so keep the SCM waits short.  A RasMan that has not stopped or
    // started within this window is wedged badly enough that waiting longer will not help.
    constexpr int kTimeoutMs = 5000;

    bool success = false;
    try {
        wsl::ServiceControlManager scm;
        scm.openSCM(SC_MANAGER_CONNECT);
        scm.openService(L"RasMan", SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP);
        if (scm.queryServiceStatus() != SERVICE_STOPPED) {
            try {
                scm.stopService(kTimeoutMs);
            }
            catch (std::system_error &ex) {
                spdlog::warn("enableRAS: could not stop RasMan, starting it anyway - {}", ex.what());
            }
        }

        scm.startService(kTimeoutMs);
        success = true;
    }
    catch (std::system_error &ex) {
        spdlog::error("enableRAS - {}", ex.what());
    }

    if (!success) {
        wsl::ServiceControlManager::logServiceStatusAndConfig(L"RasMan", true, [](const std::string &message) {
            spdlog::error("enableRAS: {}", message);
        });
    }

    return serializeResult(success);
}

std::string setIPv6EnabledInFirewall(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("setIPv6EnabledInFirewall");

    bool bEnable, bAllowLanTraffic, bIsCustomConfig;
    deserializePars(pars, bEnable, bAllowLanTraffic, bIsCustomConfig);
    spdlog::info("setIPv6EnabledInFirewall: enable = {}, allowLanTraffic = {}, isCustomConfig = {}", bEnable, bAllowLanTraffic, bIsCustomConfig);
    // false: not committed (the IPv6 rules in place stay as they were); retried periodically.
    const bool isDone = bEnable ? Ipv6Firewall::instance().enableIPv6()
                                : Ipv6Firewall::instance().disableIPv6(bAllowLanTraffic, bIsCustomConfig);
    recordApplied(protection_report::kStepIpv6, HelperCommand::setIPv6EnabledInFirewall, pars, isDone);
    return serializeResult(isDone);
}

std::string setFirewallOnBoot(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("setFirewallOnBoot");

    bool bEnable;
    deserializePars(pars, bEnable);

    spdlog::info("setFirewallOnBoot: {}", bEnable ? "enabled" : "disabled");
    std::lock_guard<std::recursive_mutex> guard(g_firewallOnMutex);
    g_bootSettingWrites.request(bEnable);
    // false: not saved yet (a reboot now would follow the old setting); retried periodically.
    const bool isWritten = writePendingBootSetting();
    if (g_wasBootSettingMissing) {
        g_wasBootSettingMissing = false;
        if (bEnable) {
            spdlog::warn("The Always On setting was not recorded when the service started, but the app has it enabled: the "
                         "start may not have been protected. It is {} now", isWritten ? "saved" : "still not saved");
        }
    }
    if (!g_isRestoring) {
        // Not in a restore: its own steps decide about the firewall.
        const scoped_permits::FirewallStatus status = FirewallFilter::instance().firewallStatus();
        runFirewallAction(g_pendingFirewallWork.onClientSetting(
            bEnable, status, enforcementNow(bEnable ? scoped_permits::BootSetting::kEnabled : scoped_permits::BootSetting::kDisabled, status)));
    }
    recordApplied(protection_report::kStepAlwaysOn, HelperCommand::setFirewallOnBoot, pars, isWritten);
    return serializeResult(isWritten);
}

std::string clearWifiHistoryData(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("clearWifiHistoryData");
    bool success = ClearWiFiHistory::clear();
    return serializeResult(success);
}

std::string addHosts(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("addHosts");

    std::wstring ip, hostname;
    deserializePars(pars, ip, hostname);

    if (!NetworkValidation::isValidIpAddress(ip)) {
        spdlog::error(L"addHosts invalid IP address: \"{}\"", ip);
        return serializeResult(false);
    }
    if (!NetworkValidation::isValidHostname(hostname)) {
        spdlog::error(L"addHosts invalid hostname: \"{}\"", hostname);
        return serializeResult(false);
    }

    bool success = HostsEdit::instance().addHosts(ip, hostname);
    return serializeResult(success);
}

std::string removeHosts(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("removeHosts");
    bool success = HostsEdit::instance().removeHosts();
    return serializeResult(success);
}

std::string closeAllTcpConnections(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("closeAllTcpConnections");

    bool isKeepLocalSockets;
    deserializePars(pars, isKeepLocalSockets);

    spdlog::info("closeAllTcpConnections: keepLocalSockets = {}", isKeepLocalSockets);
    bool isDone;
    if (g_SplitTunnelingPars.isEnabled && g_SplitTunnelingPars.isVpnConnected) {
        isDone = CloseTcpConnections::closeAllTcpConnections(isKeepLocalSockets, g_SplitTunnelingPars.isExclude, g_SplitTunnelingPars.apps);
    } else {
        isDone = CloseTcpConnections::closeAllTcpConnections(isKeepLocalSockets);
    }
    return serializeResult(isDone);
}

std::string getProcessesList(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("getProcessesList");
    std::vector<std::wstring> list = ActiveProcesses::instance().getList();
    return serializeResult(list);
}

std::string whitelistPorts(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("whitelistPorts");

    std::wstring ports;
    deserializePars(pars, ports);

    if (!NetworkValidation::isValidPortList(ports)) {
        spdlog::error(L"whitelistPorts: invalid port list: \"{}\"", ports);
        return serializeResult(false);
    }

    // Design note: replacing this netsh call with structured APIs requires too much code and no extra protection.
    std::wstring strCmd = Utils::getSystemDir() + L"\\netsh.exe advfirewall firewall add rule name=\"" WS_APP_IDENTIFIER_W L"StaticIpTcp\" protocol=TCP dir=in localport=\"";
    strCmd += ports;
    strCmd += L"\" action=allow";
    auto res1 = ExecuteCmd::instance().executeBlockingCmd(strCmd);
    if (res1.exitCode != 0) {
        std::wstring logBuf = L"whitelistPorts: " + strCmd + L" failed with exit code " + std::to_wstring(res1.exitCode);
        spdlog::error(L"{}", logBuf);
    }

    strCmd = Utils::getSystemDir() + L"\\netsh.exe advfirewall firewall add rule name=\"" WS_APP_IDENTIFIER_W L"StaticIpUdp\" protocol=UDP dir=in localport=\"";
    strCmd += ports;
    strCmd += L"\" action=allow";
    auto res2 = ExecuteCmd::instance().executeBlockingCmd(strCmd);
    if (res2.exitCode != 0) {
        std::wstring logBuf = L"whitelistPorts: " + strCmd + L" failed with exit code " + std::to_wstring(res2.exitCode);
        spdlog::error(L"{}", logBuf);
    }
    return serializeResult(res1.success && res2.success);
}

std::string deleteWhitelistPorts(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("deleteWhitelistPorts");

    // Design note: replacing this netsh call with structured APIs requires too much code and no extra protection.
    std::wstring strCmd = Utils::getSystemDir() + L"\\netsh.exe advfirewall firewall delete rule name=\"" WS_APP_IDENTIFIER_W L"StaticIpTcp\" dir=in";
    auto res1 = ExecuteCmd::instance().executeBlockingCmd(strCmd);
    if (res1.exitCode != 0) {
        std::wstring logBuf = L"deleteWhitelistPorts: " + strCmd + L" failed with exit code " + std::to_wstring(res1.exitCode);
        spdlog::error(L"{}", logBuf);
    }

    strCmd = Utils::getSystemDir() + L"\\netsh.exe advfirewall firewall delete rule name=\"" WS_APP_IDENTIFIER_W L"StaticIpUdp\" dir=in";
    auto res2 =  ExecuteCmd::instance().executeBlockingCmd(strCmd);
    if (res2.exitCode != 0) {
        std::wstring logBuf = L"deleteWhitelistPorts: " + strCmd + L" failed with exit code " + std::to_wstring(res2.exitCode);
        spdlog::error(L"{}", logBuf);
    }

    return serializeResult(res1.success && res2.success);
}

namespace {
DnsLeakFilterOwner toDnsLeakFilterOwner(int value)
{
    switch (value) {
    case static_cast<int>(DnsLeakFilterOwner::kProxiedSession):
        return DnsLeakFilterOwner::kProxiedSession;
    case static_cast<int>(DnsLeakFilterOwner::kAny):
        return DnsLeakFilterOwner::kAny;
    default:
        return DnsLeakFilterOwner::kConnection;
    }
}
} // namespace

std::string enableDnsLeaksProtection(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("enableDnsLeaksProtection");

    std::vector<std::wstring> customDnsIp;
    bool permitWindscribeApps = false;
    int owner = static_cast<int>(DnsLeakFilterOwner::kConnection);
    deserializePars(pars, customDnsIp, permitWindscribeApps, owner);

    // Rather than reject the whole request on bad input, sanitize it: drop any invalid IP entries
    // and apply the valid remainder. These IPs are only excluded from the DNS firewall block, so
    // dropping a malformed one fails closed (that IP simply stays blocked).
    customDnsIp.erase(std::remove_if(customDnsIp.begin(), customDnsIp.end(),
                                     [](const std::wstring &ip) {
                                         if (NetworkValidation::isValidIpAddress(ip)) {
                                             return false;
                                         }
                                         spdlog::error(L"enableDnsLeaksProtection: dropping invalid IP address: \"{}\"", ip);
                                         return true;
                                     }),
                      customDnsIp.end());

    std::set<types::IpAddress> excludeIps;
    for (const auto &ip : customDnsIp) {
        types::IpAddress addr(ip);
        if (addr.isValid()) {
            excludeIps.insert(addr);
        }
    }
    // The exceptions go in with the request, so one the owner check rejects cannot replace them.
    // kFailed: the previous rules stay; kIncomplete: blocks in, the helper retries the rest.
    const DnsLeakFilterResult result = DnsFirewall::instance().enable(permitWindscribeApps, toDnsLeakFilterOwner(owner), excludeIps);
    if (result != DnsLeakFilterResult::kIgnored) {
        // Ignored: the rules in place are another owner's, and so is what was applied last.
        recordApplied(protection_report::kStepSessionDns, HelperCommand::enableDnsLeaksProtection, pars,
                      result == DnsLeakFilterResult::kApplied);
    }
    return serializeResult(static_cast<int>(result));
}

std::string disableDnsLeaksProtection(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("disableDnsLeaksProtection");
    int owner = static_cast<int>(DnsLeakFilterOwner::kConnection);
    bool keepRules = false;
    deserializePars(pars, owner, keepRules);
    bool isIgnored = false;
    const bool isDone = DnsFirewall::instance().disable(toDnsLeakFilterOwner(owner), keepRules, &isIgnored);
    if (isIgnored) {
        // Another owner's filter: nothing changed, and what was applied last is still that owner's.
        // Answered as such (the client tells its caller there is nothing of its own to remove).
        return serializeResult(static_cast<int>(DnsLeakFilterResult::kIgnored));
    }
    recordApplied(protection_report::kStepSessionDns, HelperCommand::disableDnsLeaksProtection, pars, isDone);
    return serializeResult(static_cast<int>(isDone ? DnsLeakFilterResult::kApplied : DnsLeakFilterResult::kFailed));
}

std::string confirmDnsProxyRestricted(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("confirmDnsProxyRestricted");
    SplitTunneling::instance().redetectDnsProxyIfMissing();
    return serializeResult(DnsFirewall::instance().confirmDnsProxyRestricted());
}

std::string reinstallWanIkev2(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("reinstallWanIkev2");
    ReinstallWanIkev2::uninstallDevice();
    ReinstallWanIkev2::scanForHardwareChanges();
    return std::string();
}

std::string enableWanIkev2(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("enableWanIkev2");
    ReinstallWanIkev2::enableDevice();
    return std::string();
}

std::string setMacAddressSpoof(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("setMacAddressSpoof");
    std::wstring interfaceName, value;
    deserializePars(pars, interfaceName, value);
    MacAddressSpoof::set(interfaceName, value);
    return std::string();
}

std::string removeMacAddressSpoof(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("removeMacAddressSpoof");
    std::wstring interfaceName;
    deserializePars(pars, interfaceName);
    MacAddressSpoof::remove(interfaceName);
    return std::string();
}

std::string resetNetworkAdapter(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("resetNetworkAdapter");

    ULONG ifIndex;
    bool bringBackUp;
    deserializePars(pars, ifIndex, bringBackUp);

    spdlog::info("resetNetworkAdapter: ifIndex = {}, bringBackUp = {}", ifIndex, bringBackUp);
    Utils::setNetworkAdapterState(ifIndex, false);

    if (bringBackUp) {
        Utils::setNetworkAdapterState(ifIndex, true);
    }
    return std::string();
}

std::string addIKEv2DefaultRoute(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("addIKEv2DefaultRoute");
    IKEv2Route::addRouteForIKEv2();
    return std::string();
}

std::string removeAppNetworkProfiles(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("removeAppNetworkProfiles");
    RemoveAppNetworkProfiles::remove();
    return std::string();
}

std::string setIKEv2IPSecParameters(const std::string &pars, HANDLE clientPipe)
{
    WS_DEBUG_TRACE_SCOPE("setIKEv2IPSecParameters");
    IKEv2IPSec::setIKEv2IPSecParameters(clientPipe);
    return std::string();
}

std::string createOpenVpnAdapter(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("createOpenVpnAdapter");

    bool useDCODriver;
    deserializePars(pars, useDCODriver);

    spdlog::info(L"createOpenVpnAdapter: creating '{}' adapter", (useDCODriver ? L"ovpn-dco" : L"tap-windows6"));
    bool success = OpenVPNController::instance().createAdapter(useDCODriver);
    return serializeResult(success);
}

std::string removeOpenVpnAdapter(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("removeOpenVpnAdapter");
    OpenVPNController::instance().removeAdapter();
    return std::string();
}

std::string disableDohSettings(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("disableDohSettings");
    DohData::instance().disableDohSettings();
    return std::string();
}

std::string enableDohSettings(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("enableDohSettings");
    DohData::instance().enableDohSettings();
    return std::string();
}

std::string ssidFromInterfaceGUID(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("ssidFromInterfaceGUID");

    std::wstring interfaceGUID;
    deserializePars(pars, interfaceGUID);

    if (!NetworkValidation::isValidGuid(interfaceGUID)) {
        spdlog::error(L"ssidFromInterfaceGUID: invalid GUID: \"{}\"", interfaceGUID);
        return serializeResult(false, static_cast<unsigned long>(ERROR_INVALID_PARAMETER), std::string());
    }

    std::string output;
    bool success = false;
    unsigned long exitCode = 0;

    try {
        output = Utils::ssidFromInterfaceGUID(interfaceGUID);
        success = true;
    }
    catch (std::system_error &ex) {
        exitCode = ex.code().value();
        if (exitCode != ERROR_ACCESS_DENIED && exitCode != ERROR_NOT_FOUND && exitCode != ERROR_INVALID_STATE) {
            // Only log 'abnormal' errors so we do not spam the log.  We'll receive ERROR_ACCESS_DENIED if location services
            // are blocked on the computer, and the other two when an adapter is being reset.
            spdlog::warn("ssidFromInterfaceGUID - {}", ex.what());
        }
    }

    return serializeResult(success, exitCode, output);
}

std::string installerStageAndVerify(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("installerStageAndVerify");

    std::wstring srcPath;
    deserializePars(pars, srcPath);

    // The NUL check has to come first, because CreateFileW below stops at the first NUL: a path
    // such as L"C:/Users/other/secret.docx\0/installer.exe" satisfies the next two checks while
    // opening a different file.
    if (srcPath.find(L'\0') != std::wstring::npos) {
        spdlog::error("installerStageAndVerify: refusing source path with an embedded NUL");
        return serializeResult(std::wstring(), false);
    }

    // Require a drive-rooted local path ("C:\..." or "C:/..."). This rejects UNC and the device
    // namespace, along with drive-relative and CWD-relative paths. UNC is the case that matters: it
    // would make the helper authenticate outbound to a caller-chosen SMB server as the machine
    // account, a coercion primitive a local caller cannot obtain on its own.
    bool isLocalPath = false;
    if (srcPath.size() >= 3 && srcPath[1] == L':' && (srcPath[2] == L'\\' || srcPath[2] == L'/')) {
        isLocalPath = (srcPath[0] >= L'A' && srcPath[0] <= L'Z') || (srcPath[0] >= L'a' && srcPath[0] <= L'z');
    }
    if (!isLocalPath) {
        spdlog::error(L"installerStageAndVerify: refusing non-local source path: {}", srcPath);
        return serializeResult(std::wstring(), false);
    }

    // Require the exact file name the engine downloads, compared on the final path component only.
    // The caller picks the path but not the name of a file it might want the helper to read, and the
    // reparse-point and hard-link rejections below block the two ways an arbitrary target could be
    // aliased behind an accepted name - so pinning the name is what keeps this from being a general
    // "read any file SYSTEM can reach" primitive. Tighter than an ".exe" suffix test, which would also
    // accept an alternate data stream ("...\secret.docx:installer.exe"). Split on both separators:
    // the engine builds the path with Qt, so it arrives with forward slashes. The drive-rooted check
    // above guarantees a separator, and find_last_of returning npos would still yield the whole
    // string here, so no additional guard is needed.
    const std::wstring fileName = srcPath.substr(srcPath.find_last_of(L"/\\") + 1);
    if (!Utils::iequals(fileName, L"installer.exe")) {
        spdlog::error(L"installerStageAndVerify: refusing unexpected source file name: {}", srcPath);
        return serializeResult(std::wstring(), false);
    }

    // Open the downloaded installer once and bind every subsequent check and the copy itself to
    // this exact handle. FILE_FLAG_OPEN_REPARSE_POINT opens a reparse-point source as the reparse
    // point itself instead of following it, so we can reject symlinks/junctions on the handle.
    // This closes a source-side TOCTOU: srcPath lives in the per-user, user-writable download dir,
    // so a same-user attacker could otherwise swap it for a symlink between a path-based attribute
    // check and a path-based CopyFileW, redirecting the SYSTEM helper into reading an arbitrary
    // file it can access but the user cannot — and staging it where Users have read access.
    // FILE_SHARE_READ only (no write/delete) pins the object for the lifetime of the copy.
    wsl::Win32Handle srcHandle(::CreateFileW(srcPath.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL,
                                             OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, NULL));
    if (!srcHandle.isValid()) {
        spdlog::error("installerStageAndVerify: failed to open source ({})", ::GetLastError());
        return serializeResult(std::wstring(), false);
    }

    BY_HANDLE_FILE_INFORMATION srcInfo;
    if (!::GetFileInformationByHandle(srcHandle.getHandle(), &srcInfo)) {
        spdlog::error("installerStageAndVerify: GetFileInformationByHandle failed ({})", ::GetLastError());
        return serializeResult(std::wstring(), false);
    }
    if (srcInfo.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        spdlog::error("installerStageAndVerify: refusing reparse-point source");
        return serializeResult(std::wstring(), false);
    }
    // A hard link is not a reparse point, so the attribute check above does not catch it. A
    // freshly downloaded installer always has exactly one link; anything more means the source
    // name is an extra link aliasing a file we wouldn't otherwise read (the classic hard-link
    // redirect). Modern Windows already blocks creating a hard link to a file the caller can't
    // write, but this keeps the guarantee independent of OS version.
    if (srcInfo.nNumberOfLinks != 1) {
        spdlog::error("installerStageAndVerify: refusing multi-link source ({} links)", srcInfo.nNumberOfLinks);
        return serializeResult(std::wstring(), false);
    }
    // The caller can create their own installer.exe in a directory they own, and nothing stops them
    // making it enormous cheaply: FSCTL_SET_SPARSE plus a large SetEndOfFile needs no privilege on
    // NTFS in your own directory. GetFileInformationByHandle then reports the logical size, the copy
    // loop reads zeros for the unallocated ranges, and WriteFile turns them into real allocated bytes
    // in Program Files.  A cheap, repeatable way to fill the system volume as SYSTEM, immune to the
    // user's disk quota.
    constexpr ULONGLONG kMaxInstallerSize = 128ull * 1024 * 1024;
    const ULONGLONG srcSize = (static_cast<ULONGLONG>(srcInfo.nFileSizeHigh) << 32) | srcInfo.nFileSizeLow;
    if (srcSize == 0 || srcSize > kMaxInstallerSize) {
        spdlog::error("installerStageAndVerify: refusing source of size {} (limit {})", srcSize, kMaxInstallerSize);
        return serializeResult(std::wstring(), false);
    }

    // Resolve the protected update dir once (SHGetKnownFolderPath isn't free), then
    // wipe and recreate. This clears any prior staging state — symmetric with
    // installerCleanupStaged below — and is also the primary self-healing path if
    // the engine ever crashed before persisting the pendingInstallerCleanup flag.
    const std::wstring updateDir = Utils::getUpdatePath(false);
    if (updateDir.empty()) {
        spdlog::error("installerStageAndVerify: failed to obtain protected update dir");
        return serializeResult(std::wstring(), false);
    }
    std::error_code dirEc;
    std::filesystem::remove_all(updateDir, dirEc);
    if (dirEc) {
        spdlog::warn("installerStageAndVerify: failed to wipe update dir: {}", dirEc.message());
    }
    std::filesystem::create_directories(updateDir, dirEc);
    if (dirEc) {
        spdlog::error("installerStageAndVerify: failed to recreate update dir: {}", dirEc.message());
        return serializeResult(std::wstring(), false);
    }

    const std::wstring stagedPath = updateDir + L"\\installer.tmp";
    const std::wstring installerPath = updateDir + L"\\installer.exe";

    // Copy bytes from the validated handle rather than re-opening srcPath by name, which would reintroduce the swap window
    // the handle above closes. Until the signature check passes, the copy is readable only by SYSTEM and Administrators: the
    // source was read as SYSTEM, so a caller could otherwise use it to read files they have no access to.
    if (!Utils::createRestrictedFile(stagedPath)) {
        return serializeResult(std::wstring(), false);
    }
    bool copyOk = false;
    {
        wsl::Win32Handle dstHandle(::CreateFileW(stagedPath.c_str(), GENERIC_WRITE, 0, NULL,
                                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL));
        if (!dstHandle.isValid()) {
            spdlog::error("installerStageAndVerify: failed to open staged file ({})", ::GetLastError());
            return serializeResult(std::wstring(), false);
        }

        copyOk = true;
        std::vector<BYTE> buf(64 * 1024);
        for (;;) {
            DWORD bytesRead = 0;
            if (!::ReadFile(srcHandle.getHandle(), buf.data(), static_cast<DWORD>(buf.size()), &bytesRead, NULL)) {
                spdlog::error("installerStageAndVerify: ReadFile failed ({})", ::GetLastError());
                copyOk = false;
                break;
            }
            if (bytesRead == 0) {
                break;
            }
            DWORD offset = 0;
            while (offset < bytesRead) {
                DWORD bytesWritten = 0;
                if (!::WriteFile(dstHandle.getHandle(), buf.data() + offset, bytesRead - offset, &bytesWritten, NULL)) {
                    spdlog::error("installerStageAndVerify: WriteFile failed ({})", ::GetLastError());
                    copyOk = false;
                    break;
                }
                offset += bytesWritten;
            }
            if (!copyOk) {
                break;
            }
        }
    }

    if (!copyOk) {
        ::DeleteFileW(stagedPath.c_str());
        return serializeResult(std::wstring(), false);
    }

    ExecutableSignature sigCheck;
    if (!sigCheck.verify(stagedPath)) {
        spdlog::error("installerStageAndVerify: signature verification failed: {}", sigCheck.lastError());
        ::DeleteFileW(stagedPath.c_str());
        return serializeResult(std::wstring(), false);
    }

    // Now verified, let the file inherit the update dir's ACL: Users RX so the non-elevated client can launch it through UAC,
    // but no write, so the bytes cannot change before the launch. An empty DACL here, not a null one, which would grant everyone.
    ACL emptyAcl;
    const DWORD aclErr = ::InitializeAcl(&emptyAcl, sizeof(emptyAcl), ACL_REVISION)
        ? ::SetNamedSecurityInfoW(const_cast<LPWSTR>(stagedPath.c_str()), SE_FILE_OBJECT,
                                  DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, &emptyAcl, NULL)
        : ::GetLastError();
    if (aclErr != ERROR_SUCCESS) {
        spdlog::error("installerStageAndVerify: failed to reset staged file ACL ({})", aclErr);
        ::DeleteFileW(stagedPath.c_str());
        return serializeResult(std::wstring(), false);
    }

    // The engine launches only installer.exe, so unverified bytes must never be written under that name. Replace an existing
    // one because the update dir wipe above is best-effort.
    if (!::MoveFileExW(stagedPath.c_str(), installerPath.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        spdlog::error("installerStageAndVerify: failed to move staged file ({})", ::GetLastError());
        ::DeleteFileW(stagedPath.c_str());
        return serializeResult(std::wstring(), false);
    }
    return serializeResult(installerPath, true);
}

std::string installerCleanupStaged(const std::string &pars)
{
    WS_DEBUG_TRACE_SCOPE("installerCleanupStaged");

    // Pass create=false: we're about to remove the directory, so recreating it first
    // would be pointless and racey.
    const std::wstring updateDir = Utils::getUpdatePath(false);
    if (!updateDir.empty()) {
        std::error_code ec;
        std::filesystem::remove_all(updateDir, ec);
        if (ec) {
            spdlog::info("installerCleanupStaged: {}", ec.message());
        }
    }
    return std::string();
}
