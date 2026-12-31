#pragma once

#include <Windows.h>
#include <string>
#include <map>
#include <functional>
#include "../common/helper_commands.h"

std::string setSplitTunnelingSettings(const std::string &pars);
std::string sendConnectStatus(const std::string &pars);
std::string changeMtu(const std::string &pars);
std::string executeOpenVPN(const std::string &pars, HANDLE clientPipe, bool isRestartGuarded);
std::string executeTaskKill(const std::string &pars);
std::string startWireGuard(const std::string &pars);
std::string stopWireGuard(const std::string &pars);
std::string configureWireGuard(const std::string &pars);
std::string getWireGuardStatus(const std::string &pars);
std::string firewallOn(const std::string &pars);
std::string firewallOff(const std::string &pars);
std::string firewallActualState(const std::string &pars);
std::string setCustomDnsWhileConnected(const std::string &pars);
std::string executeSetMetric(const std::string &pars);
std::string isWanIkev2AdapterDisabled(const std::string &pars);
std::string isIcsSupported(const std::string &pars);
std::string startIcs(const std::string &pars);
std::string changeIcs(const std::string &pars);
std::string stopIcs(const std::string &pars);
std::string queryBFEStatus(const std::string &pars);
std::string enableBFE(const std::string &pars);
std::string queryRASStatus(const std::string &pars);
std::string enableRAS(const std::string &pars);
std::string setIPv6EnabledInFirewall(const std::string &pars);
std::string setFirewallOnBoot(const std::string &pars);
std::string clearWifiHistoryData(const std::string &pars);
std::string addHosts(const std::string &pars);
std::string removeHosts(const std::string &pars);
std::string closeAllTcpConnections(const std::string &pars);
std::string getProcessesList(const std::string &pars);
std::string whitelistPorts(const std::string &pars);
std::string deleteWhitelistPorts(const std::string &pars);
std::string enableDnsLeaksProtection(const std::string &pars);
// Service start without a DNS baseline: removes the kept firewall's LAN permit, retried by the DNS
// firewall's monitor until it works or the client's firewallOn/Off takes over.
void startStartupLanHold();
bool retryStartupLanHold();
// Service start: keeps, removes or turns off the firewall kept from before, as the Always On setting
// says. While the setting or the firewall's state cannot be read nothing is touched (the saved DNS
// baseline stays); retried, like a removal of the firewall or a write of the setting that failed,
// by retryPendingFirewallWork() (periodic) until it works or the client takes over.
void applyFirewallStateAtStart();
void retryPendingFirewallWork();
// While the rules are kept for a client after a restart: checks every 5 s whether it still runs
// (stopped with the service).
void startClientKeepWatcher();
void stopClientKeepWatcher();
// Service start: this process's instance id (getHelperInstanceId).
void initHelperInstanceId();
// The client's view of a restarted helper (see ProtectionReport and restoreClientState).
std::string getHelperInstanceId(const std::string &pars);
std::string getProtectionReport(const std::string &pars);
std::string restoreClientState(const std::string &pars);
std::string disableDnsLeaksProtection(const std::string &pars);
std::string confirmDnsProxyRestricted(const std::string &pars);
std::string reinstallWanIkev2(const std::string &pars);
std::string enableWanIkev2(const std::string &pars);
std::string setMacAddressSpoof(const std::string &pars);
std::string removeMacAddressSpoof(const std::string &pars);
std::string resetNetworkAdapter(const std::string &pars);
std::string addIKEv2DefaultRoute(const std::string &pars);
std::string removeAppNetworkProfiles(const std::string &pars);
std::string setIKEv2IPSecParameters(const std::string &pars, HANDLE clientPipe);
std::string createOpenVpnAdapter(const std::string &pars);
std::string removeOpenVpnAdapter(const std::string &pars);
std::string disableDohSettings(const std::string &pars);
std::string enableDohSettings(const std::string &pars);
std::string ssidFromInterfaceGUID(const std::string &pars);
std::string installerStageAndVerify(const std::string &pars);
std::string installerCleanupStaged(const std::string &pars);
std::string setUdpRedirectExemption(const std::string &pars);

static const std::map<const HelperCommand, std::function<std::string(const std::string &)>> kCommands = {
    { HelperCommand::setSplitTunnelingSettings, setSplitTunnelingSettings },
    { HelperCommand::sendConnectStatus, sendConnectStatus },
    { HelperCommand::changeMtu, changeMtu },
    // executeOpenVPN is dispatched directly by processCommand (needs the client pipe handle).
    { HelperCommand::executeTaskKill, executeTaskKill },
    { HelperCommand::startWireGuard, startWireGuard },
    { HelperCommand::stopWireGuard, stopWireGuard },
    { HelperCommand::configureWireGuard, configureWireGuard },
    { HelperCommand::getWireGuardStatus, getWireGuardStatus },
    { HelperCommand::firewallOn, firewallOn },
    { HelperCommand::firewallOff, firewallOff },
    { HelperCommand::firewallActualState, firewallActualState },
    { HelperCommand::setCustomDnsWhileConnected, setCustomDnsWhileConnected },
    { HelperCommand::executeSetMetric, executeSetMetric },
    { HelperCommand::isWanIkev2AdapterDisabled, isWanIkev2AdapterDisabled },
    { HelperCommand::isIcsSupported, isIcsSupported },
    { HelperCommand::startIcs, startIcs },
    { HelperCommand::changeIcs, changeIcs },
    { HelperCommand::stopIcs, stopIcs },
    { HelperCommand::queryBFEStatus, queryBFEStatus },
    { HelperCommand::enableBFE, enableBFE },
    { HelperCommand::queryRASStatus, queryRASStatus },
    { HelperCommand::enableRAS, enableRAS },
    { HelperCommand::setIPv6EnabledInFirewall, setIPv6EnabledInFirewall },
    { HelperCommand::setFirewallOnBoot, setFirewallOnBoot },
    { HelperCommand::clearWifiHistoryData, clearWifiHistoryData },
    { HelperCommand::addHosts, addHosts },
    { HelperCommand::removeHosts, removeHosts },
    { HelperCommand::closeAllTcpConnections, closeAllTcpConnections },
    { HelperCommand::getProcessesList, getProcessesList },
    { HelperCommand::whitelistPorts, whitelistPorts },
    { HelperCommand::deleteWhitelistPorts, deleteWhitelistPorts },
    { HelperCommand::enableDnsLeaksProtection, enableDnsLeaksProtection },
    { HelperCommand::disableDnsLeaksProtection, disableDnsLeaksProtection },
    { HelperCommand::reinstallWanIkev2, reinstallWanIkev2 },
    { HelperCommand::enableWanIkev2, enableWanIkev2 },
    { HelperCommand::setMacAddressRegistryValueSz, setMacAddressSpoof },
    { HelperCommand::removeMacAddressRegistryProperty, removeMacAddressSpoof },
    { HelperCommand::resetNetworkAdapter, resetNetworkAdapter },
    { HelperCommand::addIKEv2DefaultRoute, addIKEv2DefaultRoute },
    { HelperCommand::removeAppNetworkProfiles, removeAppNetworkProfiles },
    // setIKEv2IPSecParameters is dispatched directly by processCommand (needs the client pipe handle).
    { HelperCommand::createOpenVpnAdapter, createOpenVpnAdapter },
    { HelperCommand::removeOpenVpnAdapter, removeOpenVpnAdapter },
    { HelperCommand::disableDohSettings, disableDohSettings },
    { HelperCommand::enableDohSettings, enableDohSettings },
    { HelperCommand::ssidFromInterfaceGUID, ssidFromInterfaceGUID },
    // installerStageAndVerify is not taken: this fork does not install the official updates (see
    // client-common/utils/forkupdates.h). What an earlier version staged is still removed.
    { HelperCommand::installerCleanupStaged, installerCleanupStaged },
    { HelperCommand::getHelperInstanceId, getHelperInstanceId },
    { HelperCommand::getProtectionReport, getProtectionReport },
    { HelperCommand::restoreClientState, restoreClientState },
    { HelperCommand::setUdpRedirectExemption, setUdpRedirectExemption },
    { HelperCommand::confirmDnsProxyRestricted, confirmDnsProxyRestricted },
};

std::string processCommand(HelperCommand cmdId, const std::string &pars, HANDLE clientPipe);
