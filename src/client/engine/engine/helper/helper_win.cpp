#include "helper_win.h"

#include <basetsd.h>

#include "../../../../helper/common/helper_commands.h"
#include "convert_utils.h"
#include "engine/adaptergatewayinfo.h"
#include "engine/wireguardconfig/wireguardconfig.h"
#include "types/wireguardtypes.h"
#include "utils/log/categories.h"
#include "utils/winutils.h"
#include "utils/ws_assert.h"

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
                                    isConnected || isVpnSessionActive));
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
    deserializeAnswer(result, success, isEnabled, isExclude, apps, areAppsResolved, ips, hosts, areRoutesApplied);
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

void Helper_win::changeMtu(const QString &adapter, int mtu)
{
    sendCommand(HelperCommand::changeMtu, toStdString(adapter), mtu);
}

bool Helper_win::executeTaskKill(CmdKillTarget target)
{
    auto result = sendCommand(HelperCommand::executeTaskKill, (int)target);
    bool success = false;
    unsigned long exitCode = 0;
    universal_string log;
    deserializeAnswer(result, success, exitCode, log);

#ifdef Q_OS_WIN
    if (success && exitCode != 0) {
        QString result = toQString(log).trimmed();
        if (!result.startsWith("ERROR: The process") && !result.endsWith("not found.")) {
            qCWarning(LOG_BASIC) << QString("executeTaskKill(%1) failed: %2").arg(target).arg(result);
        }
    }
#endif
    return success;
}

bool Helper_win::executeOpenVPN(const QString &config, const QString &httpProxy, unsigned int httpPort,
                                const QString &socksProxy, unsigned int socksPort, bool socksAuth, unsigned int &outPort,
                                unsigned long &outPid, QString &outDetail)
{
    outDetail.clear();
    auto result = sendCommand(HelperCommand::executeOpenVPN, config.toStdWString(), httpProxy.toStdWString(), httpPort,
                              socksProxy.toStdWString(), socksPort, socksAuth);
    bool success = false;
    unsigned int port = 0;
    unsigned long pid = 0;
    std::string detail;
    deserializeAnswer(result, success, port, pid, detail);
    outDetail = QString::fromStdString(detail);
    // Only surface the port/pid on success; on failure the helper may still return a non-zero pid
    // (e.g. a process it spawned then killed), which must not be treated as a live OpenVPN.
    if (success) {
        outPort = port;
        outPid = pid;
    }
    return success;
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

bool Helper_win::firewallOn(const QString &connectingIp, const QStringList &ips, const QStringList &windscribeOnlyIps, bool bAllowLanTraffic, bool bIsCustomConfig)
{
    const std::string pars = serializeCommandPars(connectingIp.toStdWString(), toStdVector(ips),
                                                  toStdVector(windscribeOnlyIps), bAllowLanTraffic, bIsCustomConfig);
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

void Helper_win::firewallOff()
{
    const std::string pars = serializeCommandPars();
    recordSent(kStepFirewall, HelperCommand::firewallOff, pars);
    {
        std::lock_guard<std::mutex> lock(sentStateMutex_);
        wanted_.isFirewallOn = false;
    }
    auto result = sendSerialized(HelperCommand::firewallOff, pars);
    bool isOff = true;
    deserializeAnswer(result, isOff);
    if (!isOff) {
        // The helper keeps the firewall whole (and its DNS baseline) and retries the removal.
        qCCritical(LOG_BASIC) << "firewallOff: the helper could not remove the firewall completely; it retries";
    }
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

void Helper_win::closeAllTcpConnections(bool isKeepLocalSockets)
{
    sendCommand(HelperCommand::closeAllTcpConnections, isKeepLocalSockets);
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
    if (static_cast<DnsLeakFilterResult>(answer) != DnsLeakFilterResult::kIgnored) {
        // Not another owner's: this is what the session DNS filter should be.
        recordSent(kStepSessionDns, HelperCommand::enableDnsLeaksProtection, pars);
        std::lock_guard<std::mutex> lock(sentStateMutex_);
        wanted_.isSessionDnsOn = true;
        wanted_.sessionDnsOwner = static_cast<int>(owner);
    }
    return static_cast<DnsLeakFilterResult>(answer);
}

DnsLeakFilterResult Helper_win::disableDnsLeaksProtection(DnsLeakFilterOwner owner, bool keepRules)
{
    const std::string pars = serializeCommandPars(static_cast<int>(owner), keepRules);
    auto result = sendSerialized(HelperCommand::disableDnsLeaksProtection, pars);
    int answer = static_cast<int>(DnsLeakFilterResult::kFailed);
    deserializeAnswer(result, answer);
    if (static_cast<DnsLeakFilterResult>(answer) != DnsLeakFilterResult::kIgnored) {
        // A hand-over (keepRules) leaves the rules for the next owner's enable: nothing to restore.
        recordSent(kStepSessionDns, HelperCommand::disableDnsLeaksProtection, pars);
        std::lock_guard<std::mutex> lock(sentStateMutex_);
        wanted_.isSessionDnsOn = false;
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

bool Helper_win::createOpenVpnAdapter(bool useDCODriver)
{
    auto result = sendCommand(HelperCommand::createOpenVpnAdapter, useDCODriver);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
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

QString Helper_win::installerStageAndVerify(const QString &srcPath)
{
    auto result = sendCommand(HelperCommand::installerStageAndVerify, srcPath.toStdWString());
    std::wstring stagedPath;
    bool success = false;
    deserializeAnswer(result, stagedPath, success);
    if (!success) {
        return QString();
    }
    return QString::fromStdWString(stagedPath);
}

void Helper_win::installerCleanupStaged()
{
    sendCommand(HelperCommand::installerCleanupStaged);
}

void Helper_win::recordSent(int step, HelperCommand cmdId, const std::string &pars)
{
    std::lock_guard<std::mutex> lock(sentStateMutex_);
    sentState_[step] = {cmdId, pars};
}

bool Helper_win::getHelperInstanceId(std::string &id, bool &isKeepingForClient)
{
    auto result = sendCommand(HelperCommand::getHelperInstanceId);
    id.clear();
    isKeepingForClient = false;
    deserializeAnswer(result, id, isKeepingForClient);
    return !id.empty();
}

namespace {
template <typename Deserialize>
bool readReport(const std::string &data, ProtectionReport &r, Deserialize deserialize)
{
    r = ProtectionReport();
    if (data.empty()) {
        return false;
    }
    deserialize(data, r.instanceId, r.isKeepingForClient, r.firewall, r.areSplitTunnelPermitsInSync,
                r.isFirewallWorkPending, r.isDnsBaselineInPlace, r.isSessionDnsOn, r.isSessionDnsComplete,
                r.sessionDnsOwner, r.isIpv6BlockInstalled, r.isIpv6Pending, r.isSplitTunnelEnabled,
                r.areSplitTunnelAppsResolved, r.areSplitTunnelRoutesApplied);
    return !r.instanceId.empty();
}
} // namespace

bool Helper_win::getProtectionReport(ProtectionReport &report)
{
    const auto result = sendCommand(HelperCommand::getProtectionReport);
    return readReport(result, report, [this](const std::string &d, auto &...args) { deserializeAnswer(d, args...); });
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

bool Helper_win::restoreClientState(const std::string &instanceId, ProtectionReport &report, bool &hasReport)
{
    std::vector<int> commandIds;
    std::vector<std::string> commandPars;
    {
        std::lock_guard<std::mutex> lock(sentStateMutex_);
        // No firewall command sent in this session: the firewall controller's state is its initial
        // "off" (it sends nothing while that is what it wants), so that is what is restored. Without
        // it the helper would keep refusing this client's commands.
        const auto firewall = sentState_.count(kStepFirewall) != 0
            ? sentState_.at(kStepFirewall)
            : std::make_pair(HelperCommand::firewallOff, serializeCommandPars());
        std::map<int, std::pair<HelperCommand, std::string>> steps = sentState_;
        steps[kStepFirewall] = firewall;
        for (const auto &step : steps) {  // ordered by step
            commandIds.push_back(static_cast<int>(step.second.first));
            commandPars.push_back(step.second.second);
        }
    }
    const auto result = sendCommand(HelperCommand::restoreClientState, instanceId, commandIds, commandPars);
    hasReport = false;
    if (result.empty()) {
        return false;
    }
    bool isRestored = false;
    std::vector<std::string> answers;
    std::string reportData;
    deserializeAnswer(result, isRestored, answers, reportData);
    // The connect status answer carries what split tunneling applies (lastAppliedSplitTunnel()).
    for (size_t i = 0; i < answers.size() && i < commandIds.size(); ++i) {
        if (commandIds[i] == static_cast<int>(HelperCommand::sendConnectStatus) && !answers[i].empty()) {
            bool success = false;
            parseConnectStatusAnswer(answers[i], success);
        }
    }
    hasReport = readReport(reportData, report, [this](const std::string &d, auto &...args) { deserializeAnswer(d, args...); });
    return isRestored;
}
