#pragma once

#include <Windows.h>
#include <ws2def.h>

#include <map>
#include <functional>
#include <mutex>

#include "helper_base.h"
#include "../firewall/firewallpolicy.h"
#include "../firewall/scopedendpoints.h"
#include "../../../../helper/common/protection_report.h"
#include "../../../../helper/common/udp_redirect_exemption.h"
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
    // The programs exempted from the split tunnel UDP redirect (udp_redirect_exemption.h); empty: none.
    // What is in place then; kUnknown: also no answer. Not recorded, so a restore never replays it.
    udp_redirect_exemption::State setUdpRedirectExemption(const std::vector<std::wstring> &apps);
    // Its state the helper reported with the last sendConnectStatus.
    udp_redirect_exemption::State lastUdpRedirectExemption() const { return lastUdpRedirectExemption_; }
    void changeMtu(const QString &adapter, int mtu);
    // OpenVPN chooses its own management port; on success outPort/outPid receive the OS-assigned
    // management port and the OpenVPN PID, which the engine uses to verify the management peer.
    // outDetail receives the daemon's fatal text when OpenVPN exits before binding its management
    // port. It is empty for every other failure. outPort and outPid are set only on success.
    // socksAuth: a SOCKS username is set; OpenVPN gets "stdin" and asks the engine for the credentials.
    // outIsAnswered: false when the helper gave no answer (its pipe lost, or a refusal before this
    // client's restore): the launch's outcome is unknown (run #32, N2; protection_report::LaunchOutcome).
    // A reply that cannot be read completely, or "started" without a port or PID, is an answered failure
    // whose outcome is unknown; so is a required cleanup the helper answered and did not confirm (review
    // of 2a44341b, finding 1). Cleanup, launch and recording the outcome run under one lock.
    bool executeOpenVPN(const QString &config, const QString &httpProxy, unsigned int httpPort,
                        const QString &socksProxy, unsigned int socksPort, bool socksAuth, bool isSocksUdp, unsigned int &outPort,
                        unsigned long &outPid, QString &outDetail, bool &outIsAnswered,
                        const std::function<bool()> &isCancelled);

    bool executeTaskKill(CmdKillTarget target);

    bool startWireGuard(bool useAmneziaWG);
    bool stopWireGuard();
    bool configureWireGuard(const WireGuardConfig &config);
    bool getWireGuardStatus(types::WireGuardStatus *status);

    // false: the helper turned the firewall on without some requested permits (e.g. Windscribe's
    // programs unknown, so windscribeOnlyIps are not permitted at all), or did not answer.
    bool firewallOn(const QString &connectingIp, const QStringList &ips, const QStringList &windscribeOnlyIps, bool bAllowLanTraffic, bool bIsCustomConfig,
                    const ScopedEndpoints &endpoints);
    // Removed, pending (the helper retries) or not sent (no answer: refused before a restore, or lost).
    protection_report::FirewallOffResult firewallOff();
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

    // false: none was ended (the helper could not tell which of them carry the VPN, or did not answer).
    bool closeAllTcpConnections(bool isKeepLocalSockets);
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

    // Whether ctrld is confined to the tunnel and this computer in the proxied session, as installed in Windows now.
    DnsProxyRestriction confirmDnsProxyRestricted();

    void reinstallWanIkev2();
    void enableWanIkev2();

    void setMacAddressRegistryValueSz(const QString &subkeyInterfaceName, const QString &value);
    void removeMacAddressRegistryProperty(const QString &subkeyInterfaceName);
    void resetNetworkAdapter(int ifIndex, bool bringAdapterBackUp);

    void addIKEv2DefaultRoute();
    void removeAppNetworkProfiles();
    void setIKEv2IPSecParameters();

    void setCustomDnsIps(const QStringList& ips);

    // Review of 2a44341b, finding 3: kHelperRecovering when the helper gave no answer (its pipe lost, or
    // a refusal before this client's restore); kFailed for a failure it reported or a reply that cannot
    // be read.
    protection_report::AdapterSetup createOpenVpnAdapter(bool useDCODriver);
    void removeOpenVpnAdapter();

    void disableDohSettings();
    void enableDohSettings();

    unsigned long ssidFromInterfaceGUID(const QString &interfaceGUID, QString &ssid);

    void installerCleanupStaged();

    // After a helper restart (see ProtectionReport): the new instance's id, and whether it keeps
    // the rules from before for this client to restore. false: no answer.
    bool getHelperInstanceId(std::string &id, bool &isKeepingForClient);
    // false: no answer (not confirmed either way).
    bool getProtectionReport(ProtectionReport &report);
    // What this client asked for last, as the report's terms.
    protection_report::Wanted wantedProtection();
    // Sends again, as one restoreClientState for instance instanceId, the last state this client
    // sent of each restorable command (the Always On setting, the connect status, the split
    // tunneling settings, the firewall, the session DNS filter, the IPv6 block), in the order the
    // helper requires. A firewall step only if this client sent one (none: the firewall in place
    // stays). Every step reports whether it applied; the helper builds the firewall only after the
    // steps it builds from applied, and keeps the rules in place otherwise.
    struct RestoreResult
    {
        bool isAnswered = false;   // an answer came (false: not sent, refused by the gate, or lost)
        bool isComplete = false;   // every step applied
        bool isTaken = false;      // the helper took it (its keep for this client ended)
        bool hasReport = false;
        ProtectionReport report;   // the helper's state after every step
        bool isTunnelGone = false; // the tunnel recorded as connected is gone: replayed as not connected
    };
    RestoreResult restoreClientState(const std::string &instanceId);
    // The helper instance this client's state is known to be in (empty: not known yet).
    std::string knownInstanceId();
    void setKnownInstanceId(const std::string &id);

private:
    // The last parameters sent of each restorable command (by its restore step), and what they mean.
    std::mutex sentStateMutex_;
    std::map<int, std::pair<HelperCommand, std::string>> sentState_;
    protection_report::Wanted wanted_;
    std::string knownInstanceId_;
    protection_report::SessionDnsIntent sessionDnsIntent_;
    // restorePars: what a restore replays; livePars: what was sent now (the helper's applied digest is
    // of these until a restore replays restorePars). Empty livePars: the same.
    void recordSent(int step, HelperCommand cmdId, const std::string &restorePars, const std::string &livePars = std::string());
    // The connect status recorded as connected: its VPN adapter, and the same status replayed as not
    // connected (for a tunnel that is gone by the time of a restore).
    struct RecordedTunnel
    {
        bool isConnected = false;
        unsigned long ifIndex = 0;
        std::string description;
        std::string disconnectedPars;
    };
    RecordedTunnel recordedTunnel_;
    void parseConnectStatusAnswer(const std::string &result, bool &success);

    firewall_policy::SplitTunnelState lastAppliedSplitTunnel_;
    udp_redirect_exemption::State lastUdpRedirectExemption_ = udp_redirect_exemption::State::kUnknown;
    // Run #32, N2: an unanswered OpenVPN launch, ended before the next one (used from connector threads).
    std::mutex launchOutcomeMutex_;
    protection_report::LaunchOutcome launchOutcome_;
    QStringList customDnsIp_;
};
