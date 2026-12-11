#pragma once

#include <Windows.h>
#include <ws2def.h>

#include "helper_base.h"
#include "../firewall/firewallpolicy.h"
#include "types/protocol.h"

class AdapterGatewayInfo;
class WireGuardConfig;
namespace types
{
    struct WireGuardStatus;
}

// Windows commands
class Helper_win : public HelperBase
{
public:
    explicit Helper_win(std::unique_ptr<IHelperBackend> backend, spdlog::logger *logger);
    virtual ~Helper_win() {}

    QString getHelperVersion();

    void setSplitTunnelingSettings(bool isActive, bool isExclude, bool isKeepLocalSockets,
                                   const QStringList &files, const QStringList &ips,
                                   const QStringList &hosts);
    bool sendConnectStatus(bool isConnected, bool isTerminateSocket, bool isKeepLocalSocket,
                           const AdapterGatewayInfo &defaultAdapter, const AdapterGatewayInfo &vpnAdapter,
                           const QString &connectedIp, const types::Protocol &protocol,
                           const QStringList &dnsWhitelistIps = QStringList(),
                           bool isVpnSessionActive = false);
    // The split tunneling settings the helper reported applying with the last sendConnectStatus.
    firewall_policy::SplitTunnelState lastAppliedSplitTunnel() const { return lastAppliedSplitTunnel_; }
    void changeMtu(const QString &adapter, int mtu);
    // OpenVPN chooses its own management port; on success outPort/outPid receive the OS-assigned
    // management port and the OpenVPN PID, which the engine uses to verify the management peer.
    // outDetail receives the daemon's fatal text when OpenVPN exits before binding its management
    // port. It is empty for every other failure. outPort and outPid are set only on success.
    // socksAuth: a SOCKS username is set; OpenVPN gets "stdin" and asks the engine for the credentials.
    bool executeOpenVPN(const QString &config, const QString &httpProxy, unsigned int httpPort,
                        const QString &socksProxy, unsigned int socksPort, bool socksAuth, unsigned int &outPort,
                        unsigned long &outPid, QString &outDetail);

    bool executeTaskKill(CmdKillTarget target);

    bool startWireGuard(bool useAmneziaWG);
    bool stopWireGuard();
    bool configureWireGuard(const WireGuardConfig &config);
    bool getWireGuardStatus(types::WireGuardStatus *status);

    // false: the helper turned the firewall on without some requested permits (e.g. Windscribe's
    // programs unknown, so windscribeOnlyIps are not permitted at all), or did not answer.
    bool firewallOn(const QString &connectingIp, const QStringList &ips, const QStringList &windscribeOnlyIps, bool bAllowLanTraffic, bool bIsCustomConfig);
    void firewallOff();
    bool firewallActualState();

    bool setCustomDnsWhileConnected(unsigned long ifIndex, const QString &overrideDnsIpAddress);

    bool executeSetMetric(ADDRESS_FAMILY family, const QString &interfaceName, ULONG metric);
    bool isWanIkev2AdapterDisabled();

    bool isIcsSupported();
    bool startIcs();
    bool changeIcs(const QString &adapterName);
    bool stopIcs();

    unsigned long queryBFEStatus();
    bool enableBFE();
    unsigned long queryRASStatus();
    bool enableRAS();

    // bAllowLanTraffic/bIsCustomConfig are only meaningful when disabling IPv6 (b == false):
    // they gate the LAN (fc00::/7, ff00::/8) permits in the helper's Ipv6Firewall sublayer.
    // b false: block IPv6 outside the tunnel (true once its blocks are in); b true: lift the block.
    // false: not applied yet (the helper keeps the rules in place as they were and retries).
    bool setIPv6EnabledInFirewall(bool b, bool bAllowLanTraffic = false, bool bIsCustomConfig = false);
    // false if the helper could not save it (it retries; a reboot meanwhile follows the old setting).
    bool setFirewallOnBoot(bool b);

    bool clearWifiHistoryData();

    bool addHosts(const QString &ip, const QString &hostname);
    bool removeHosts();

    void closeAllTcpConnections(bool isKeepLocalSockets);
    QStringList getProcessesList();

    bool whitelistPorts(const QString &ports);
    bool deleteWhitelistPorts();

    // permitWindscribeApps: also let Windscribe's programs and Exclusive-mode excluded apps reach the
    // adapters' DNS servers (a proxied session that is not connected). Re-enabling replaces the rules
    // atomically. kFailed when the helper could not apply the change (it then keeps the previous
    // rules) or did not answer; kIncomplete when the blocks are in but something else is missing.
    // owner: connectors use the default; the engine's proxied session and cleanup say so. The helper
    // ignores requests that are not the current owner's (see DnsLeakFilterOwnership).
    DnsLeakFilterResult enableDnsLeaksProtection(bool permitWindscribeApps = false,
                                                 DnsLeakFilterOwner owner = DnsLeakFilterOwner::kConnection);
    // keepRules: only let go of the filter; its rules stay until the next owner replaces them.
    DnsLeakFilterResult disableDnsLeaksProtection(DnsLeakFilterOwner owner = DnsLeakFilterOwner::kConnection,
                                                  bool keepRules = false);

    void reinstallWanIkev2();
    void enableWanIkev2();

    void setMacAddressRegistryValueSz(const QString &subkeyInterfaceName, const QString &value);
    void removeMacAddressRegistryProperty(const QString &subkeyInterfaceName);
    void resetNetworkAdapter(int ifIndex, bool bringAdapterBackUp);

    void addIKEv2DefaultRoute();
    void removeAppNetworkProfiles();
    void setIKEv2IPSecParameters();

    void setCustomDnsIps(const QStringList& ips);

    bool createOpenVpnAdapter(bool useDCODriver);
    void removeOpenVpnAdapter();

    void disableDohSettings();
    void enableDohSettings();

    unsigned long ssidFromInterfaceGUID(const QString &interfaceGUID, QString &ssid);

    QString installerStageAndVerify(const QString &srcPath);
    void installerCleanupStaged();

private:
    firewall_policy::SplitTunnelState lastAppliedSplitTunnel_;
    QStringList customDnsIp_;
};
