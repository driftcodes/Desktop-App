#include "helper_win.h"

#include <basetsd.h>
#include <winsock2.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <netioapi.h>  // MIB_IF_ROW2, GetIfEntry2 (not pulled in by iphlpapi.h under these flags)

#include "../../../../helper/common/helper_commands.h"
#include "convert_utils.h"
#include "openvpn_launch.h"
#include "engine/adaptergatewayinfo.h"
#include "engine/wireguardconfig/wireguardconfig.h"
#include "types/wireguardtypes.h"
#include "utils/log/categories.h"
#include "utils/winutils.h"
#include "utils/ws_assert.h"
#include "../../../../helper/common/protection_report_io.h"

using namespace convert_utils;

namespace {
// The helper's restore steps (scoped_permits::RestoreStep), in the order it requires.
enum RestoreStep { kStepAlwaysOn = 0, kStepConnectStatus, kStepSplitTunnel, kStepFirewall, kStepSessionDns, kStepIpv6 };
}

Helper_win::Helper_win(std::unique_ptr<IHelperBackend> backend, spdlog::logger *logger) : HelperBase(std::move(backend), logger)
{
}

QString Helper_win::getHelperVersion()
{
    QString version = WinUtils::getVersionInfoItem(QCoreApplication::applicationDirPath() + "/" WS_APP_IDENTIFIER "Service.exe", "ProductVersion");
    if (version.isEmpty()) {
        version = "Failed to extract ProductVersion from executable";
    }
    return version;
}

void Helper_win::setSplitTunnelingSettings(bool isActive, bool isExclude, bool isAllowLanTraffic,
                                           const QStringList &files, const QStringList &ips,
                                           const QStringList &hosts)
{
    const std::string pars = serializeCommandPars(isActive, isExclude, isAllowLanTraffic, toStdVector(files),
                                                  toStdVector(ips), toStdVector(hosts));
    recordSent(kStepSplitTunnel, HelperCommand::setSplitTunnelingSettings, pars);
    {
        std::lock_guard<std::mutex> lock(sentStateMutex_);
        wanted_.isSplitTunnelEnabled = isActive;
    }
    sendSerialized(HelperCommand::setSplitTunnelingSettings, pars);
}

bool Helper_win::sendConnectStatus(bool isConnected, bool isTerminateSocket, bool isKeepLocalSocket, const AdapterGatewayInfo &defaultAdapter, const AdapterGatewayInfo &vpnAdapter,
                               const QString &connectedIp, const types::Protocol &protocol, const QStringList &dnsWhitelistIps,
                               bool isVpnSessionActive)
{
    // Windows carries the DNS-leak whitelist through setCustomDnsWhileConnected (see
    // ConnectionManager::doConnect / Helper_win::setCustomDnsIps), so the whitelist is intentionally
    // not appended to the ConnectStatus wire format here — keeping it unchanged for Windows.
    Q_UNUSED(dnsWhitelistIps);

    auto fillAdapterInfo = [](const AdapterGatewayInfo &a, ADAPTER_GATEWAY_INFO &out) {
        out.adapterName   = a.adapterName().toStdString();
        out.adapterNameV6 = a.adapterNameV6().toStdString();
        out.adapterIp   = a.adapterIpV4();
        out.adapterIpV6 = a.adapterIpV6();
        out.gatewayIp   = a.gatewayV4();
        out.gatewayIpV6 = a.gatewayV6();
        out.ifIndex     = a.ifIndex();
        const auto dns = a.dnsServers();
        for (const auto &ip : dns) {
            out.dnsServers.push_back(ip);
        }
    };

    ADAPTER_GATEWAY_INFO defaultAdapterInfo, vpnAdapterInfo;
    CmdProtocolType cmdProtocol;
    if (isConnected) {
        if (protocol.isStunnelOrWStunnelProtocol())
            cmdProtocol = kCmdProtocolStunnelOrWstunnel;
        else if (protocol.isIkev2Protocol())
            cmdProtocol = kCmdProtocolIkev2;
        else if (protocol.isWireGuardProtocol())
            cmdProtocol = kCmdProtocolWireGuard;
        else if (protocol.isOpenVpnProtocol())
            cmdProtocol = kCmdProtocolOpenvpn;
        else
            WS_ASSERT(false);

        fillAdapterInfo(vpnAdapter, vpnAdapterInfo);
    }

    fillAdapterInfo(defaultAdapter, defaultAdapterInfo);
    const std::string pars = serializeCommandPars(isConnected, isTerminateSocket, isKeepLocalSocket, cmdProtocol,
                                                  defaultAdapterInfo, vpnAdapterInfo,
                                                  types::IpAddress(connectedIp.toStdString()), vpnAdapter.remoteIp(),
                                                  isConnected || isVpnSessionActive);
    // Restored without closing the TCP connections: that happens on connecting only, and a restore
    // would otherwise drop every connection open since (RDP included).
    recordSent(kStepConnectStatus, HelperCommand::sendConnectStatus,
               serializeCommandPars(isConnected, false, isKeepLocalSocket, cmdProtocol, defaultAdapterInfo, vpnAdapterInfo,
                                    types::IpAddress(connectedIp.toStdString()), vpnAdapter.remoteIp(),
                                    isConnected || isVpnSessionActive),
               pars);
    {
        std::lock_guard<std::mutex> lock(sentStateMutex_);
        recordedTunnel_ = RecordedTunnel();
        recordedTunnel_.isConnected = isConnected;
        if (isConnected) {
            recordedTunnel_.ifIndex = vpnAdapter.ifIndex();
            recordedTunnel_.description = vpnAdapter.adapterName().toStdString();
            // The session stays in progress (its DNS filter and firewall stay); no tunnel rule.
            recordedTunnel_.disconnectedPars =
                serializeCommandPars(false, false, isKeepLocalSocket, cmdProtocol, defaultAdapterInfo, ADAPTER_GATEWAY_INFO(),
                                     types::IpAddress(std::string()), types::IpAddress(std::string()), true);
        }
    }
    auto result = sendSerialized(HelperCommand::sendConnectStatus, pars);

    bool success = false;
    parseConnectStatusAnswer(result, success);
    return success;
}

void Helper_win::parseConnectStatusAnswer(const std::string &result, bool &success)
{
    success = false;
    bool isEnabled = false;
    bool isExclude = false;
    std::vector<std::wstring> apps;
    bool areAppsResolved = false;  // no report: not confirmed
    std::vector<std::wstring> ips;
    std::vector<std::wstring> hosts;
    bool areRoutesApplied = false;
    int udpExemption = 0;
    deserializeAnswer(result, success, isEnabled, isExclude, apps, areAppsResolved, ips, hosts, areRoutesApplied, udpExemption);
    lastUdpRedirectExemption_ = udp_redirect_exemption::fromWire(udpExemption);
    lastAppliedSplitTunnel_ = firewall_policy::SplitTunnelState();
    lastAppliedSplitTunnel_.isActive = isEnabled;
    lastAppliedSplitTunnel_.isExclusive = isExclude;
    for (const auto &app : apps) {
        lastAppliedSplitTunnel_.apps << QString::fromStdWString(app);
    }
    lastAppliedSplitTunnel_.areAppsResolved = areAppsResolved;
    lastAppliedSplitTunnel_.areRoutesApplied = areRoutesApplied;
    for (const auto &ip : ips) {
        lastAppliedSplitTunnel_.ips << QString::fromStdWString(ip);
    }
    for (const auto &host : hosts) {
        lastAppliedSplitTunnel_.hosts << QString::fromStdWString(host);
    }
}

udp_redirect_exemption::State Helper_win::setUdpRedirectExemption(const std::vector<std::wstring> &apps)
{
    int state = 0;
    deserializeAnswer(sendCommand(HelperCommand::setUdpRedirectExemption, apps), state);
    return udp_redirect_exemption::fromWire(state);
}

void Helper_win::changeMtu(const QString &adapter, int mtu)
{
    sendCommand(HelperCommand::changeMtu, toStdString(adapter), mtu);
}

bool Helper_win::executeTaskKill(CmdKillTarget target)
{
    const std::string reply = sendCommand(HelperCommand::executeTaskKill, (int)target);
    unsigned long exitCode = 0;
    universal_string log;
    // Stage 2 review, P2: only a complete reply that says it succeeded is a kill. A truncated or damaged one is
    // not confirmed, as no answer is not.
    const auto kill = openvpn_launch::readKillReply(reply, exitCode, log);
    const bool success = kill == protection_report::KillReply::kDone;
    if (!success) {
        qCWarning(LOG_BASIC) << QString("executeTaskKill(%1) not confirmed:").arg(target)
                             << (kill == protection_report::KillReply::kNoAnswer ? "no answer" : "failed, or a reply that cannot be read")
                             << "(" << reply.size() << "bytes )";
    }

#ifdef Q_OS_WIN
    if (success && exitCode != 0) {
        QString result = toQString(log).trimmed();
        if (!result.startsWith("ERROR: The process") && !result.endsWith("not found.")) {
            qCWarning(LOG_BASIC) << QString("executeTaskKill(%1) failed: %2").arg(target).arg(result);
        }
    }
#endif
    if (target == kTargetOpenVpn && !success) {
        std::lock_guard<std::mutex> locker(launchOutcomeMutex_);
        launchOutcome_.onKillUnconfirmed();
    }
    return success;
}

bool Helper_win::executeOpenVPN(const QString &config, const QString &httpProxy, unsigned int httpPort,
                                const QString &socksProxy, unsigned int socksPort, bool socksAuth, bool isSocksUdp,
                                unsigned int &outPort, unsigned long &outPid, QString &outDetail, bool &outIsAnswered,
                                const std::function<bool()> &isCancelled)
{
    using protection_report::KillReply;
    using protection_report::LaunchReply;
    outDetail.clear();
    // One lock over the cleanup, the launch and recording its outcome (review of 2a44341b, finding 1):
    // no other launch can run between a confirmed cleanup and this launch, or record its outcome over
    // this one's.
    std::lock_guard<std::mutex> locker(launchOutcomeMutex_);
    const openvpn_launch::Result r = openvpn_launch::run(
        launchOutcome_, [&]() { return isCancelled && isCancelled(); },
        [this]() { return sendCommand(HelperCommand::executeTaskKill, (int)kTargetOpenVpn); },
        [&](bool &isNotSent) {
            // Review of 59c7e723: the stop is checked again under the backend's lock, immediately before
            // the command is written (after any reconnect and instance probe).
            // OpenVPN UDP over SOCKS: a command an older helper does not know, so a helper of another version
            // cannot launch it without the restart protection.
            const auto command = isSocksUdp ? HelperCommand::executeOpenVPNSocksUdp : HelperCommand::executeOpenVPN;
            return sendCommandUnlessCancelled(command, isCancelled, isNotSent, config.toStdWString(),
                                              httpProxy.toStdWString(), httpPort, socksProxy.toStdWString(), socksPort,
                                              socksAuth);
        });
    // The helper answers every command; an empty reply is a lost pipe or a refusal before the restore
    // (HelperBackend_win::sendCmdLocked): the helper's recovery.
    outIsAnswered = r.isAnswered();
    if (isSocksUdp && r.isLaunchSent && !outIsAnswered) {
        const std::string instanceReply = sendCommand(HelperCommand::getHelperInstanceId);
        if (openvpn_launch::isLaunchCommandUnknown(instanceReply, backend()->restoredInstanceId(),
                                                   backend()->isRestoreRequired())) {
            outIsAnswered = true;
            qCCritical(LOG_BASIC) << "The helper does not know the launch of OpenVPN UDP over SOCKS (another version of the "
                                     "helper is running); no OpenVPN is launched";
        }
    }
    if (r.isCancelled) {
        qCInfo(LOG_BASIC) << "The connection is stopping; no OpenVPN is launched";
        return false;
    }
    if (r.isKillNeeded) {
        if (r.kill == KillReply::kDone) {
            qCInfo(LOG_BASIC) << "An earlier OpenVPN launch's outcome was unknown; the helper confirmed ending any OpenVPN it left";
        } else {
            // Answered and not confirmed: an answered failure (the connector's bounded retries, then an
            // error), so a healthy helper that cannot end the process does not hold the session forever.
            qCWarning(LOG_BASIC) << "An earlier OpenVPN launch's outcome is unknown and ending any OpenVPN it left is"
                                 << (r.kill == KillReply::kNoAnswer ? "not answered" : "not confirmed (answered: not done)")
                                 << "; no OpenVPN is launched";
        }
    }
    if (r.isStarted()) {
        outPort = r.port;
        outPid = r.pid;
        return true;
    }
    if (r.isLaunchSent && (r.launch == LaunchReply::kFailed || r.launch == LaunchReply::kFailedProcessMayRun)) {
        outDetail = QString::fromStdString(r.detail);
        if (r.launch == LaunchReply::kFailedProcessMayRun) {
            qCWarning(LOG_BASIC) << "The OpenVPN launch failed and the helper did not confirm its process ended; the next "
                                    "launch ends it first";
        }
    } else if (r.isLaunchSent && r.launch == LaunchReply::kUnknown) {
        qCWarning(LOG_BASIC) << "The helper's reply to the OpenVPN launch could not be read completely or has no port or PID ("
                             << r.launchReplySize << "bytes); a failure whose outcome is unknown";
    }
    return false;
}

bool Helper_win::startWireGuard(bool useAmneziaWG)
{
    auto result = sendCommand(HelperCommand::startWireGuard, useAmneziaWG);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_win::stopWireGuard()
{
    auto result = sendCommand(HelperCommand::stopWireGuard);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_win::configureWireGuard(const WireGuardConfig &config)
{
    if (!config.hasValidAmneziawgParams()) {
        return false;
    }
    if (!config.hasValidServerValues()) {
        return false;
    }
    // The helper validates these fields again and is the only author of the service .conf.
    // Keys stay base64: wireguard-windows reads a config file, not the hex UAPI form POSIX uses.
    auto result = sendCommand(HelperCommand::configureWireGuard,
                              config.clientPrivateKey().toStdWString(),
                              config.clientIpAddress().toStdWString(),
                              config.clientDnsAddress().toStdWString(),
                              config.clientListenPort().toStdWString(),
                              config.peerPublicKey().toStdWString(),
                              config.peerPresharedKey().toStdWString(),
                              config.peerEndpoint().toStdWString(),
                              config.peerAllowedIps().toStdWString(),
                              config.peerPersistentKeepalive().toStdWString(),
                              config.amneziawgParamToHelperConfig());
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_win::getWireGuardStatus(types::WireGuardStatus *status)
{
    auto result = sendCommand(HelperCommand::getWireGuardStatus);
    UINT64 lastHandshake = 0, txBytes = 0, rxBytes = 0;
    bool success = false;
    deserializeAnswer(result, success, lastHandshake, txBytes, rxBytes);
    if (!success) {
        status->state = types::WireGuardState::FAILURE;
        status->lastHandshake = 0;
        status->bytesReceived = 0;
        status->bytesTransmitted = 0;
    }
    else {
        status->state = types::WireGuardState::ACTIVE;
        status->lastHandshake = lastHandshake;
        status->bytesTransmitted = txBytes;
        status->bytesReceived = rxBytes;
    }
    return true;
}

bool Helper_win::firewallOn(const QString &connectingIp, const QStringList &ips, const QStringList &windscribeOnlyIps, bool bAllowLanTraffic, bool bIsCustomConfig,
                            const ScopedEndpoints &endpoints)
{
    const std::string pars = serializeCommandPars(connectingIp.toStdWString(), toStdVector(ips),
                                                  toStdVector(windscribeOnlyIps), bAllowLanTraffic, bIsCustomConfig,
                                                  endpoints.proxyIp.toStdWString(), endpoints.proxyPort, endpoints.proxyRelayPort,
                                                  endpoints.serverPort, endpoints.serverProtocol,
                                                  toStdVector(QStringList(endpoints.dnsServers.begin(), endpoints.dnsServers.end())),
                                                  endpoints.customRemoteIp.toStdWString(), endpoints.customRemotePort, endpoints.customRemoteProtocol,
                                                  endpoints.ctrldBootstrapDns.toStdWString());
    recordSent(kStepFirewall, HelperCommand::firewallOn, pars);
    {
        std::lock_guard<std::mutex> lock(sentStateMutex_);
        wanted_.isFirewallOn = true;
    }
    auto result = sendSerialized(HelperCommand::firewallOn, pars);
    bool isComplete = false;
    deserializeAnswer(result, isComplete);
    return isComplete;
}

protection_report::FirewallOffResult Helper_win::firewallOff()
{
    const std::string pars = serializeCommandPars();
    recordSent(kStepFirewall, HelperCommand::firewallOff, pars);
    {
        std::lock_guard<std::mutex> lock(sentStateMutex_);
        wanted_.isFirewallOn = false;
    }
    auto result = sendSerialized(HelperCommand::firewallOff, pars);
    bool isOff = false;
    const bool isParsed = deserializeAnswer(result, isOff);
    const auto offResult = protection_report::firewallOffResult(isParsed, isOff);
    if (offResult == protection_report::FirewallOffResult::kNotSent) {
        // Refused before this client's restore (or the pipe broke): recorded above, so the restore
        // carries it to the current instance.
        qCCritical(LOG_BASIC) << "firewallOff: not sent (no answer); the restore carries it";
    } else if (offResult == protection_report::FirewallOffResult::kPending) {
        // The helper keeps the firewall whole (and its DNS baseline) and retries the removal.
        qCCritical(LOG_BASIC) << "firewallOff: the helper could not remove the firewall completely; it retries";
    }
    return offResult;
}

bool Helper_win::firewallActualState()
{
    auto result = sendCommand(HelperCommand::firewallActualState);
    bool state = false;
    deserializeAnswer(result, state);
    return state;
}

bool Helper_win::setCustomDnsWhileConnected(unsigned long ifIndex, const QString &overrideDnsIpAddress)
{
    auto result = sendCommand(HelperCommand::setCustomDnsWhileConnected, ifIndex, overrideDnsIpAddress.toStdWString());
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_win::executeSetMetric(ADDRESS_FAMILY family, const QString &interfaceName, ULONG metric)
{
    auto result = sendCommand(HelperCommand::executeSetMetric, family, interfaceName.toStdWString(), metric);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_win::isWanIkev2AdapterDisabled()
{
    auto result = sendCommand(HelperCommand::isWanIkev2AdapterDisabled);
    bool disabled = false;
    deserializeAnswer(result, disabled);
    return disabled;
}

bool Helper_win::isIcsSupported()
{
    auto result = sendCommand(HelperCommand::isIcsSupported);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_win::startIcs()
{
    auto result = sendCommand(HelperCommand::startIcs);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_win::changeIcs(const QString &adapterName)
{
    auto result = sendCommand(HelperCommand::changeIcs, adapterName.toStdWString());
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_win::stopIcs()
{
    auto result = sendCommand(HelperCommand::stopIcs);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

unsigned long Helper_win::queryBFEStatus()
{
    auto result = sendCommand(HelperCommand::queryBFEStatus);
    unsigned long status = 0;
    deserializeAnswer(result, status);
    return status;
}

bool Helper_win::enableBFE()
{
    auto result = sendCommand(HelperCommand::enableBFE);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

unsigned long Helper_win::queryRASStatus()
{
    auto result = sendCommand(HelperCommand::queryRASStatus);
    unsigned long status = 0;
    deserializeAnswer(result, status);
    return status;
}

bool Helper_win::enableRAS()
{
    auto result = sendCommand(HelperCommand::enableRAS);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_win::setIPv6EnabledInFirewall(bool b, bool bAllowLanTraffic, bool bIsCustomConfig)
{
    const std::string pars = serializeCommandPars(b, bAllowLanTraffic, bIsCustomConfig);
    recordSent(kStepIpv6, HelperCommand::setIPv6EnabledInFirewall, pars);
    {
        std::lock_guard<std::mutex> lock(sentStateMutex_);
        wanted_.isIpv6Blocked = !b;
    }
    auto result = sendSerialized(HelperCommand::setIPv6EnabledInFirewall, pars);
    bool isDone = false;  // no answer: not confirmed
    deserializeAnswer(result, isDone);
    if (!isDone) {
        // The helper keeps the IPv6 rules in place as they were and retries.
        qCCritical(LOG_BASIC) << "setIPv6EnabledInFirewall(" << b << "): not applied yet; the helper retries";
    }
    return isDone;
}

bool Helper_win::setFirewallOnBoot(bool b)
{
    const std::string pars = serializeCommandPars(b);
    recordSent(kStepAlwaysOn, HelperCommand::setFirewallOnBoot, pars);
    auto result = sendSerialized(HelperCommand::setFirewallOnBoot, pars);
    bool isSaved = false;
    deserializeAnswer(result, isSaved);
    return isSaved;
}

bool Helper_win::clearWifiHistoryData()
{
    auto result = sendCommand(HelperCommand::clearWifiHistoryData);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_win::addHosts(const QString &ip, const QString &hostname)
{
    auto result = sendCommand(HelperCommand::addHosts, ip.toStdWString(), hostname.toStdWString());
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_win::removeHosts()
{
    auto result = sendCommand(HelperCommand::removeHosts);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_win::closeAllTcpConnections(bool isKeepLocalSockets)
{
    auto result = sendCommand(HelperCommand::closeAllTcpConnections, isKeepLocalSockets);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

QStringList Helper_win::getProcessesList()
{
    auto result = sendCommand(HelperCommand::getProcessesList);
    std::vector<std::wstring> list;
    deserializeAnswer(result, list);
    return toStringList(list);
}

bool Helper_win::whitelistPorts(const QString &ports)
{
    auto result = sendCommand(HelperCommand::whitelistPorts, ports.toStdWString());
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_win::deleteWhitelistPorts()
{
    auto result = sendCommand(HelperCommand::deleteWhitelistPorts);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

DnsLeakFilterResult Helper_win::enableDnsLeaksProtection(bool permitWindscribeApps, DnsLeakFilterOwner owner)
{
    const std::string pars = serializeCommandPars(toStdVector(customDnsIp_), permitWindscribeApps, static_cast<int>(owner));
    auto result = sendSerialized(HelperCommand::enableDnsLeaksProtection, pars);
    int answer = static_cast<int>(DnsLeakFilterResult::kFailed);
    deserializeAnswer(result, answer);
    bool isOwners = false;
    {
        std::lock_guard<std::mutex> lock(sentStateMutex_);
        isOwners = sessionDnsIntent_.onEnable(owner);
    }
    if (isOwners) {
        // The owner's request (by the client's own view, whatever the helper answered, refused or
        // lost included): this is what the session DNS filter should be.
        recordSent(kStepSessionDns, HelperCommand::enableDnsLeaksProtection, pars);
        std::lock_guard<std::mutex> lock(sentStateMutex_);
        wanted_.isSessionDnsOn = true;
        wanted_.sessionDnsOwner = static_cast<int>(owner == DnsLeakFilterOwner::kAny ? DnsLeakFilterOwner::kConnection : owner);
    }
    return static_cast<DnsLeakFilterResult>(answer);
}

DnsProxyRestriction Helper_win::confirmDnsProxyRestricted()
{
    const auto result = sendCommand(HelperCommand::confirmDnsProxyRestricted);
    bool isRestricted = false;
    if (!deserializeAnswer(result, isRestricted)) {
        return DnsProxyRestriction::kNoAnswer;
    }
    return isRestricted ? DnsProxyRestriction::kConfirmed : DnsProxyRestriction::kNotConfirmed;
}

DnsLeakFilterResult Helper_win::disableDnsLeaksProtection(DnsLeakFilterOwner owner, bool keepRules)
{
    const std::string pars = serializeCommandPars(static_cast<int>(owner), keepRules);
    auto result = sendSerialized(HelperCommand::disableDnsLeaksProtection, pars);
    int answer = static_cast<int>(DnsLeakFilterResult::kFailed);
    deserializeAnswer(result, answer);
    bool isOwners = false;
    {
        std::lock_guard<std::mutex> lock(sentStateMutex_);
        isOwners = sessionDnsIntent_.onDisable(owner);
    }
    if (isOwners) {
        // A hand-over (keepRules) leaves the rules for the next owner's enable: nothing to restore.
        recordSent(kStepSessionDns, HelperCommand::disableDnsLeaksProtection, pars);
        std::lock_guard<std::mutex> lock(sentStateMutex_);
        wanted_.isSessionDnsOn = false;
    } else {
        // A release that was not this owner's to make (a previous connector ending late): the saved
        // enable, its digest and the wanted owner stay; a restore replays the owner's filter.
        qCInfo(LOG_BASIC) << "disableDnsLeaksProtection from" << static_cast<int>(owner) << "is not the owner's; not recorded";
    }
    // Ignored by the helper: nothing of the caller's is left to remove (its usual answer).
    if (static_cast<DnsLeakFilterResult>(answer) == DnsLeakFilterResult::kIgnored) {
        return DnsLeakFilterResult::kApplied;
    }
    return static_cast<DnsLeakFilterResult>(answer);
}

void Helper_win::reinstallWanIkev2()
{
    sendCommand(HelperCommand::reinstallWanIkev2);
}

void Helper_win::enableWanIkev2()
{
    sendCommand(HelperCommand::enableWanIkev2);
}

void Helper_win::setMacAddressRegistryValueSz(const QString &subkeyInterfaceName, const QString &value)
{
    sendCommand(HelperCommand::setMacAddressRegistryValueSz, subkeyInterfaceName.toStdWString(), value.toStdWString());
}

void Helper_win::removeMacAddressRegistryProperty(const QString &subkeyInterfaceName)
{
    sendCommand(HelperCommand::removeMacAddressRegistryProperty, subkeyInterfaceName.toStdWString());
}

void Helper_win::resetNetworkAdapter(int ifIndex, bool bringAdapterBackUp)
{
    sendCommand(HelperCommand::resetNetworkAdapter, static_cast<ULONG>(ifIndex), bringAdapterBackUp);
}

void Helper_win::addIKEv2DefaultRoute()
{
    sendCommand(HelperCommand::addIKEv2DefaultRoute);
}

void Helper_win::removeAppNetworkProfiles()
{
    sendCommand(HelperCommand::removeAppNetworkProfiles);
}

void Helper_win::setIKEv2IPSecParameters()
{
    sendCommand(HelperCommand::setIKEv2IPSecParameters);
}

void Helper_win::setCustomDnsIps(const QStringList &ips)
{
    customDnsIp_ = ips;
}

protection_report::AdapterSetup Helper_win::createOpenVpnAdapter(bool useDCODriver)
{
    return openvpn_launch::readAdapterSetup(sendCommand(HelperCommand::createOpenVpnAdapter, useDCODriver));
}

void Helper_win::removeOpenVpnAdapter()
{
    sendCommand(HelperCommand::removeOpenVpnAdapter);
}

void Helper_win::disableDohSettings()
{
    sendCommand(HelperCommand::disableDohSettings);
}

void Helper_win::enableDohSettings()
{
    sendCommand(HelperCommand::enableDohSettings);
}

unsigned long Helper_win::ssidFromInterfaceGUID(const QString &interfaceGUID, QString &ssid)
{
    auto result = sendCommand(HelperCommand::ssidFromInterfaceGUID, interfaceGUID.toStdWString());
    unsigned long exitCode = 0;
    bool success = false;
    std::string temp;
    deserializeAnswer(result, success, exitCode, temp);
    if (success) {
        ssid = QString::fromStdString(temp);
        return 0;
    }
    return exitCode;
}

void Helper_win::installerCleanupStaged()
{
    sendCommand(HelperCommand::installerCleanupStaged);
}

void Helper_win::recordSent(int step, HelperCommand cmdId, const std::string &restorePars, const std::string &livePars)
{
    std::lock_guard<std::mutex> lock(sentStateMutex_);
    sentState_[step] = {cmdId, restorePars};
    if (wanted_.digests.size() != protection_report::kStepCount) {
        wanted_.digests.assign(protection_report::kStepCount, 0);
    }
    wanted_.digests[step] = protection_report::stepDigest(static_cast<int>(cmdId), livePars.empty() ? restorePars : livePars);
}

namespace {
// Whether the adapter at ifIndex is up, and still the one recorded (by its description).
void checkTunnelAdapter(unsigned long ifIndex, const std::string &description, bool &isPresent, bool &isSame)
{
    isPresent = false;
    isSame = false;
    MIB_IF_ROW2 row{};
    row.InterfaceIndex = ifIndex;
    if (ifIndex == 0 || ::GetIfEntry2(&row) != NO_ERROR) {
        return;
    }
    isPresent = row.OperStatus == IfOperStatusUp;
    isSame = description.empty() || QString::fromWCharArray(row.Description).toStdString() == description;
}
} // namespace

bool Helper_win::getHelperInstanceId(std::string &id, bool &isKeepingForClient)
{
    auto result = sendCommand(HelperCommand::getHelperInstanceId);
    id.clear();
    isKeepingForClient = false;
    deserializeAnswer(result, id, isKeepingForClient);
    return !id.empty();
}

using protection_report::readReport;  // the report's one field order (protection_report_io.h)

bool Helper_win::getProtectionReport(ProtectionReport &report)
{
    const auto result = sendCommand(HelperCommand::getProtectionReport);
    return readReport(result, report, [this](const std::string &d, auto &...args) { return deserializeAnswer(d, args...); });
}

protection_report::Wanted Helper_win::wantedProtection()
{
    std::lock_guard<std::mutex> lock(sentStateMutex_);
    return wanted_;
}

std::string Helper_win::knownInstanceId()
{
    std::lock_guard<std::mutex> lock(sentStateMutex_);
    return knownInstanceId_;
}

void Helper_win::setKnownInstanceId(const std::string &id)
{
    std::lock_guard<std::mutex> lock(sentStateMutex_);
    knownInstanceId_ = id;
}

Helper_win::RestoreResult Helper_win::restoreClientState(const std::string &instanceId)
{
    RestoreResult out;
    std::vector<int> commandIds;
    std::vector<std::string> commandPars;
    std::map<int, std::pair<HelperCommand, std::string>> steps;
    {
        std::lock_guard<std::mutex> lock(sentStateMutex_);
        // No firewall command sent in this session: none is restored, so the firewall in place (kept
        // by the helper, or Always On's) stays as it is.
        steps = sentState_;
        if (recordedTunnel_.isConnected && steps.count(kStepConnectStatus) != 0) {
            bool isPresent = false;
            bool isSame = false;
            checkTunnelAdapter(recordedTunnel_.ifIndex, recordedTunnel_.description, isPresent, isSame);
            if (protection_report::shouldReplayAsDisconnected(true, isPresent, isSame)) {
                // The helper's restart ended this tunnel (OpenVPN is its child process), or its index is
                // another adapter's now: no rule is built for it; the engine reconnects.
                steps[kStepConnectStatus].second = recordedTunnel_.disconnectedPars;
                out.isTunnelGone = true;
            }
        }
        for (const auto &step : steps) {  // ordered by step
            commandIds.push_back(static_cast<int>(step.second.first));
            commandPars.push_back(step.second.second);
        }
    }
    const auto result = sendCommand(HelperCommand::restoreClientState, instanceId, commandIds, commandPars);
    if (result.empty()) {
        return out;
    }
    std::vector<std::string> answers;
    std::string reportData;
    std::string confirmation;
    if (!deserializeAnswer(result, out.isComplete, answers, reportData, out.isTaken, confirmation)) {
        out.isComplete = false;
        out.isTaken = false;
        return out;
    }
    out.isAnswered = true;
    // What split tunneling applies after every step (not the connect status answer, which came before
    // the split tunneling step): lastAppliedSplitTunnel().
    if (!confirmation.empty()) {
        bool success = false;
        parseConnectStatusAnswer(confirmation, success);
    }
    out.hasReport = readReport(reportData, out.report,
                               [this](const std::string &d, auto &...args) { return deserializeAnswer(d, args...); });
    if (out.isTaken) {
        // What is in place now is what the restore replayed, where nothing newer was sent meanwhile.
        std::lock_guard<std::mutex> lock(sentStateMutex_);
        for (const auto &step : steps) {
            const auto now = sentState_.find(step.first);
            if (now != sentState_.end() && now->second == step.second) {
                wanted_.digests[step.first] = protection_report::stepDigest(static_cast<int>(step.second.first), step.second.second);
            }
        }
        if (out.isTunnelGone) {
            // The tunnel is gone; until the engine reconnects, the connect status in place is "not
            // connected" (replayed above).
            recordedTunnel_.isConnected = false;
            sentState_[kStepConnectStatus].second = recordedTunnel_.disconnectedPars;
            wanted_.digests[kStepConnectStatus] =
                protection_report::stepDigest(static_cast<int>(HelperCommand::sendConnectStatus), recordedTunnel_.disconnectedPars);
        }
    }
    return out;
}
