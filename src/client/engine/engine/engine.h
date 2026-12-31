#pragma once

#include <atomic>
#include <optional>
#include <functional>
#include <memory>

#include <QElapsedTimer>
#include <QObject>
#include <QTimer>
#include <QSet>
#include <QWaitCondition>
#include "firewall/firewallexceptions.h"
#include "helper/helper.h"
#include "helper/initializehelper.h"
#include "networkdetectionmanager/inetworkdetectionmanager.h"
#include "networkdetectionmanager/waitfornetworkconnectivity.h"
#include "firewall/firewallcontroller.h"
#include "firewall/firewallpolicy.h"
#include "loginproxypolicy.h"
#include "effectiveproxy.h"
#include "sessionretryscheduler.h"
#include "requestproxysettings.h"
#include "proxy/proxyowner.h"
#include "proxy/proxyudpexemption.h"
#include "shutdownawarewait.h"
#include "api_responses/notification.h"
#include "bridgeapi/bridgeapimanager.h"
#include "locationsmodel/enginelocationsmodel.h"
#include "locationsmodel/mutablelocationinfo.h"
#include "connectionmanager/connectionmanager.h"
#include "connectstatecontroller/connectstatecontroller.h"
#include "engine/vpnshare/vpnsharecontroller.h"
#include "apiresources/myipmanager.h"
#include "types/enginesettings.h"
#include "engine/customconfigs/customconfigs.h"
#include "engine/customconfigs/customovpnauthcredentialsstorage.h"
#include <atomic>
#include "engine/macaddresscontroller/imacaddresscontroller.h"
#include "engine/ping/keepalivemanager.h"
#include "packetsizecontroller.h"
#include "autoupdater/downloadhelper.h"
#include "autoupdater/autoupdaterhelper_mac.h"
#include "api_responses/robertfilter.h"
#include "api_responses/checkupdate.h"
#include "api_responses/sessionstatus.h"
#include "api_responses/serverlist.h"

#if defined(Q_OS_WIN)
    #include "measurementcpuusage.h"
    #include "proxy/proxyowner_win.h"
    #include "utils/crashhandler.h"
#elif defined(Q_OS_MACOS)
    #include "autoupdater/autoupdaterhelper_mac.h"
    #include "splittunnelextension/systemextensions_mac.h"
#elif defined(Q_OS_LINUX)
    #include <QProcess>
#endif

// all the functionality of the connections, firewall, helper, etc
// need create in separate QThread

class ConnectivityDiagnostic;
class DnsConfigurator;
class IDnsConfigurator;
class TestVPNTunnel;

class Engine : public QObject
{
    Q_OBJECT
public:
    explicit Engine();
    virtual ~Engine();

    void setSettings(const types::EngineSettings &engineSettings);

    void cleanup(bool isUpdating);
    bool isCleanupFinished();

    bool isInitialized();
    void enableBFE_win();

    void loginWithAuthHash();
    void loginWithUsernameAndPassword(const QString &username, const QString &password, const QString &code2fa);
    // challengeId: the one captchaRequired gave (the answer is taken for that challenge only).
    void continueWithCaptcha(quint64 challengeId, const QString &captchaSolution, const std::vector<float> &captchaTrailX,
                             const std::vector<float> &captchaTrailY);
    bool isApiSavedSettingsExists();

    void signup(const QString &username, const QString &password, const QString &referringUsername, const QString &email, const QString &voucherCode);

    void logout(bool keepFirewallOn);

    void gotoCustomOvpnConfigMode();

    void continueWithUsernameAndPassword(const QString &username, const QString &password, bool bSave);
    void continueWithPassword(const QString &password, bool bSave);
    void continueWithPrivKeyPassword(const QString &password, bool bSave);

    void sendDebugLog();
    void getWebSessionToken(WEB_SESSION_PURPOSE purpose);
    void getRobertFilters();
    void setRobertFilter(const api_responses::RobertFilter &filter);
    void syncRobert();

    locationsmodel::LocationsModel *getLocationsModel();
    IConnectStateController *getConnectStateController();

    bool isFirewallEnabled();
    // requestSequence: the frontend's number for the request (firewall_request::RequestTracker), reported
    // back with firewallRequestProcessed once handled (run #32, N3).
    bool firewallOn(quint64 requestSequence = 0);
    bool firewallOff(quint64 requestSequence = 0);

    // isAppStart: the connection the app makes by itself when it starts (ConnectRequest::isAppStart).
    void connectClick(const LocationID &locationId, const types::ConnectionSettings &connectionSettings, const QPair<QString, QString> &pinnedNode = QPair<QString, QString>(),
                      bool isAppStart = false);
    void disconnectClick(DISCONNECT_REASON reason);

    bool isBlockConnect() const;
    void setBlockConnect(bool isBlockConnect);

    void recordInstall();
    void sendConfirmEmail();

    void updateCurrentInternetConnectivity();

    // emergency connect functions
    void emergencyConnectClick();
    void emergencyDisconnectClick();
    bool isEmergencyDisconnected();

    // vpn sharing functions
    bool isWifiSharingSupported();
    void startWifiSharing(const QString &ssid, const QString &password);
    void stopWifiSharing();
    void startProxySharing(const types::ShareProxyGateway &settings);
    void stopProxySharing();
    QString getProxySharingAddress();
    QString getSharingCaption();

    void applicationActivated();

    void detectAppropriatePacketSize();
    void setSettingsMacAddressSpoofing(const types::MacAddrSpoofing &macAddrSpoofing);
    void setSplitTunnelingSettings(bool isActive, bool isExclude, const QStringList &files,
                                   const QStringList &ips, const QStringList &hosts);
    // Sets whether SSL certificate errors are ignored for wsnet API/bridge requests. This is a
    // session-only runtime value (never persisted); it resets to false on the next app launch. Enabled
    // by the user after a login/failover failure prompts the SSL-error dialog.
    void setIgnoreSslErrors(bool bIgnore);

    void updateWindowInfo(qint32 windowCenterX, qint32 windowCenterY);
    void updateVersion(qint64 windowHandle);
    void stopUpdateVersion();

    void updateCurrentNetworkInterface();
    void reconnect();

    void rotateIp();
    void fetchControldDevices(const QString &apiKey);

    void clearWifiHistory();

public slots:
    void init();
    void stopPacketDetection();
    void onWireGuardKeyLimitUserResponse(bool deleteOldestKey);

signals:
    void initFinished(ENGINE_INIT_RET_CODE retCode, bool isCanLoginWithAuthHash, const types::EngineSettings &engineSettings);
    void bfeEnableFinished(ENGINE_INIT_RET_CODE retCode, bool isCanLoginWithAuthHash, const types::EngineSettings &engineSettings);
    void cleanupFinished();
    void captchaRequired(bool isAsciiCaptcha, const QString &asciiArt, const QString &background, const QString &slider, int top,
                         quint64 challengeId);
    void loginFinished(const api_responses::PortMap &portMap);
    void tryingBackupEndpoint();
    void loginError(wsnet::LoginResult retCode, const QString &errorMessage);
    void sessionDeleted();
    void sessionStatusUpdated(const api_responses::SessionStatus &sessionStatus);
    void notificationsUpdated(const QVector<api_responses::Notification> &notifications);
    void checkUpdateUpdated(const api_responses::CheckUpdate &checkUpdate);
    void updateVersionChanged(uint progressPercent, const UPDATE_VERSION_STATE &state, const UPDATE_VERSION_ERROR &error);
    void updateDownloaded(const QString &path);
    void myIpUpdated(const QString &ip, bool isDisconnected);
    void statisticsUpdated(quint64 bytesIn, quint64 bytesOut, bool isTotalBytes);
    void protocolPortChanged(const types::Protocol &protocol, const uint port);
    void robertFiltersUpdated(bool success, const QVector<api_responses::RobertFilter> &filters);
    void setRobertFilterFinished(bool success);
    void syncRobertFinished(bool success);

    void requestUsernameAndPassword(const QString &username);
    void requestPrivKeyPassword();

    void emergencyConnected();
    void emergencyDisconnected();
    void emergencyConnectError(ConnectError err);

    void sendDebugLogFinished(bool bSuccess);
    void confirmEmailFinished(bool bSuccess);
    void webSessionToken(WEB_SESSION_PURPOSE purpose, const QString &tempSessionToken);
    void firewallStateChanged(bool isEnabled);
    // Windows: a firewall request this client made is not confirmed yet; firewallStateChanged keeps what
    // was last established meanwhile. isOffPending: an off (review round 4, A1); isOnPending: an on the
    // helper did not confirm as applied completely (review round 5, 1). At most one at a time.
    void firewallPendingChanged(bool isOffPending, bool isOnPending);
    // Run #32, N3: firewallOn/firewallOff with this sequence was handled; emitted after the state and
    // pending reports it caused.
    void firewallRequestProcessed(quint64 requestSequence);
    // isExitUnverified: a proxied session whose tunnel did not carry the test (it is not made another way).
    void testTunnelResult(bool bSuccess, bool isExitUnverified);
    void lostConnectionToHelper();
    // Windows: after a helper restart, whether the protection this client asked for could not be
    // confirmed restored (true: the restore rounds are over; false: confirmed again).
    // What the client shows about the helper's protection (protection_report::State, as int):
    // confirmed, restoring, or not confirmed.
    void helperProtectionStateChanged(int state);
    void proxySharingStateChanged(bool bEnabled, PROXY_SHARING_TYPE proxySharingType, const QString &address, int usersCount);
    void wifiSharingStateChanged(bool bEnabled, const QString &ssid, int usersCount);
    void wifiSharingFailed(WIFI_SHARING_ERROR error);
    void proxySharingFailed(PROXY_SHARING_ERROR error);

    void logoutFinished();

    void gotoCustomOvpnConfigModeFinished();

    void detectionCpuUsageAfterConnected(const QStringList processesList);

    void networkChanged(types::NetworkInterface networkInterface);

    void macAddrSpoofingChanged(const types::EngineSettings &engineSettings);
    void sendUserWarning(USER_WARNING_TYPE userWarningType);
    void internetConnectivityChanged(bool connectivity);
    void packetSizeChanged(const types::EngineSettings &engineSettings);
    void packetSizeDetectionStateChanged(bool on, bool isError);

    void wireGuardAtKeyLimit();
    void protocolStatusChanged(const QVector<types::ProtocolStatus> status, bool isAutomaticMode);
    void initCleanup(bool isUpdating);

    void splitTunnelingStartFailed(SPLIT_TUNNEL_START_FAIL_REASON reason = SPLIT_TUNNEL_START_FAIL_REASON_DEFAULT);
    // Windows: the program serving the local SOCKS5 proxy is excluded in Exclusive split tunneling and its
    // UDP could not be exempted from the redirect to the physical adapter, so OpenVPN UDP through it is
    // not expected to work. Emitted once per distinct finding; informational.
    void socksUdpProxyOwnerExcluded(const QString &ownerPath);
    // Windows: "Terminate Sockets" is on and the connections opened before the VPN go on outside it.
    void socketsNotTerminated();
    void systemExtensionAvailabilityChanged(bool available);

    void connectionIdChanged(const QString &connId);

    void bridgeApiAvailabilityChanged(bool isAvailable);
    void ipRotateResult(bool success);
    void connectingHostnameChanged(const QString &hostname);
    void controldDevicesFetched(CONTROLD_FETCH_RESULT result, const QList<QPair<QString, QString>> &devices);

    void clearWifiHistoryFinished(bool success);

    void amneziawgPresetsUpdated(const QStringList &presets);
    void apiSuggestedAmneziawgPresetChanged(const QString &preset);

private slots:
    void onLostConnectionToHelper();
    void onHelperReconnected();
    void onInitializeHelper(INIT_HELPER_RET ret);

    void cleanupImpl(bool isUpdating);
    void enableBFE_winImpl();
    void recordInstallImpl();
    void sendConfirmEmailImpl();
    // A new request from the user (or auto-connect): takes the proxy settings it is made with, then
    // connectImpl().
    void connectClickImpl(const LocationID &locationId, const types::ConnectionSettings &connectionSettings, const QPair<QString, QString> &pinnedNode, bool isAppStart);
    void disconnectClickImpl(DISCONNECT_REASON reason);
    void sendDebugLogImpl();
    void getWebSessionTokenImpl(WEB_SESSION_PURPOSE purpose);
    void logoutImpl(bool keepFirewallOn);
    void logoutImplAfterDisconnect(bool keepFirewallOn);
    void continueWithUsernameAndPasswordImpl(const QString &username, const QString &password, bool bSave);
    void continueWithPasswordImpl(const QString &password, bool bSave);
    void continueWithPrivKeyPasswordImpl(const QString &password, bool bSave);

    void gotoCustomOvpnConfigModeImpl();

    void updateCurrentInternetConnectivityImpl();
    void reconnectImpl();
    void updateCurrentNetworkInterfaceImpl();

    void firewallOnImpl();

    // After an on request (the user's, Automatic mode's): what the app shows (review round 5, 1).

    void reportFirewallOnRequested();
    void firewallOffImpl();
    void setSettingsImpl(const types::EngineSettings &engineSettings);
    void startProxySharingImpl(const types::ShareProxyGateway &settings);
    void stopProxySharingImpl();

    void startWifiSharingImpl(const QString &ssid, const QString &password);
    void stopWifiSharingImpl();

    void setSettingsMacAddressSpoofingImpl(const types::MacAddrSpoofing &macAddrSpoofing);
    void setSplitTunnelingSettingsImpl(bool isActive, bool isExclude, const QStringList &files,
                                       const QStringList &ips, const QStringList &hosts);

    void onApiResourcesManagerReadyForLogin(bool isLoginFromSavedSettings);
    void onApiResourcesManagerLoginFailed(wsnet::LoginResult loginResult, const QString &errorMessage);
    void onApiResourcesManagerLocationsUpdated();
    void onApiResourcesManagerServerCredentialsFetched();
    void onApiResourcesManagerAuthTokenFinished(wsnet::LoginResult loginResult);
    void onApiResourcesManagerAmneziawgUnblockParamsFetched();
    void onApiResourcesManagerAmneziawgConfigIdUpdated();

    void onApiResourceManagerCallback(wsnet::ApiResourcesManagerNotification notification, wsnet::LoginResult loginResult, const std::string &errorMessage);

    void onFailOverTryingBackupEndpoint();

    void onCheckUpdateUpdated(const api_responses::CheckUpdate &checkUpdate);
    void onHostIPsChanged(const QSet<QString> &hostIps);
    void onMyIpManagerIpChanged(const QString &ip, bool isFromDisconnectedState);

    void onConnectionManagerConnected();
    void onConnectionManagerDisconnected(DISCONNECT_REASON reason);
    void onConnectionManagerReconnecting();
    void onConnectionManagerError(ConnectError err, const CurrentConnectionDescr &descr, const QString &errorDetail);
    void onAttemptStarting(bool isSocksUdp);
    void onSocksUdpRelayNegotiated(const QString &ip, uint port);
    void onHostnameLookupChanged(bool isActive);
    void onConnectionManagerInternetConnectivityChanged(bool connectivity);
    void onConnectionManagerStatisticsUpdated(quint64 bytesIn, quint64 bytesOut, bool isTotalBytes);
    void onConnectionManagerInterfaceUpdated(const QString &interfaceName);
    void onConnectionManagerConnectingToHostname(const QString &hostname, const QString &ip, const QStringList &dnsServers, int nodeId);
    void onConnectionManagerProtocolPortChanged(const types::Protocol &protocol, const uint port);
    void onConnectionManagerTestTunnelResult(bool success, const QString & ipAddress);
    void onConnectionManagerWireGuardAtKeyLimit();
    void onConnectionManagerConnectionEnded();
#ifdef Q_OS_WIN
    void onConnectionManagerDefaultAdapterDetected(const AdapterGatewayInfo &defaultAdapter);
#endif

    void onConnectionManagerRequestUsername();
    void onConnectionManagerRequestPassword();
    void onConnectionManagerRequestPrivKeyPassword();

    void emergencyConnectClickImpl();
    void emergencyDisconnectClickImpl();

    void detectAppropriatePacketSizeImpl();

    void updateWindowInfoImpl(qint32 windowCenterX, qint32 windowCenterY);
    void updateVersionImpl(qint64 windowHandle);
    void stopUpdateVersionImpl();
    void updateAdvancedParamsImpl();
#ifndef Q_OS_WIN  // no official updates (see forkupdates.h)
    void onDownloadHelperProgressChanged(uint progressPercent);
    void onDownloadHelperFinished(const DownloadHelper::DownloadState &state);
    void updateRunInstaller(qint32 windowCenterX, qint32 windowCenterY);
#endif
#ifdef Q_OS_LINUX
    void onInstallUpdateFinished(int exitCode, QProcess::ExitStatus exitStatus);
#endif

    void onEmergencyConnectionConnected();
    void onEmergencyConnectionDisconnected(DISCONNECT_REASON reason);
    void onEmergencyConnectionReconnecting();
    void onEmergencyConnectionError(ConnectError err, const CurrentConnectionDescr &descr, const QString &errorDetail);

    void getRobertFiltersImpl();
    void setRobertFilterImpl(const api_responses::RobertFilter &filter);
    void syncRobertImpl();

    void onCustomConfigsChanged();

    void onLocationsModelWhitelistIpsChanged(const QStringList &ips);
    void onLocationsModelWhitelistCustomConfigIpsChanged(const QStringList &ips);

    void onNetworkOnlineStateChange(bool isOnline);
    void onNetworkChange(const types::NetworkInterface &networkInterface);
    void onPacketSizeControllerPacketSizeChanged(bool isAuto, int mtu);
    void onPacketSizeControllerFinishedSizeDetection(bool isError);

    void onMacAddressSpoofingChanged(const types::MacAddrSpoofing &macAddrSpoofing);
    void onMacAddressControllerSendUserWarning(USER_WARNING_TYPE userWarningType);

    void stopPacketDetectionImpl();

    void onConnectStateChanged(CONNECT_STATE state, DISCONNECT_REASON reason, ConnectError err, const QString &errorDetail, const LocationID &location);

#ifdef Q_OS_MACOS
    void onSystemExtensionStateChanged(SystemExtensions_mac::SystemExtensionState newState);
#endif

    void rotateIpImpl();
    void terminateSockets();
    void onIpRotateFinished(bool success);
    void onIpPinFinished(const QString &ip);
    void fetchControldDevicesImpl(const QString &apiKey);

private:
    void initPart2();
    void updateProxySettings();
    // isProxyReachable: the proxy check just found it answering (a retry waiting for that).
    // true: the one session retry was made now (sent, or deferred until online).
    bool retryBlockedSessionLogin(bool isProxyReachable = false, bool isDelayOver = false);
    void scheduleSessionRetry();
    SessionRetryScheduler sessionRetryScheduler_;
    // firewallController_->firewallOff() and the state it came to (Windows: "off" only once removed).
    void turnFirewallOff();
    // The connected state's firewall request (firewall_policy::applyConnectedState).
    // Ends the connection manager's retries through the proxy if the settings they belong to changed.
    void endProxyRetryIfNeeded(bool isProtocolChanged);
    QString importedProfileText(const QString &filename) const;
    bool isFirewallAlwaysOnMode() const;
    bool isAppStartRequest_ = false;       // the current request, until the next one
    QString requestProfileText_;           // the imported profile it was made with ("" none)
    QString serverExceptionIp(const QString &serverIp) const;  // for this request (none through a proxy)
    void updateScopedEndpoints();  // before every firewallOn the engine sends itself
    void useCustomRemoteForEmergencyConnect(bool isUsed);
    void applyConnectedFirewall();
    // Points the engine's own traffic (API, firewall proxy exception, imported-server probes) at
    // requestProxySettings() when that changed.
    void applyEngineTrafficProxy();
    // Phase 2.1 F6: any proxy selected (the preference, the request's, or the effective one).
    bool isAnyProxySelected() const;
    // Tells the connectivity diagnostic whether it may send its network probes (not while a proxy is
    // selected; connectivitydiagnostic/diagnosticprobepolicy.h).
    void updateDiagnosticProxyState();
    // Pings, and the names looked up for them, go out directly: none while a proxy is selected. Those under way or waiting
    // for their turn are stopped when this returns.
    void updateDirectProbes();
    // Gives wsnet the DNS that App Internal DNS stands for in the current state (DnsServersConfiguration).
    void applyDnsServers();
    // What the user is told with "no API connectivity" when the cause is known, else empty.
    QString noApiConnectivityReason() const;
    // The body of connectClickImpl; re-entered for the same request (after the previous session has
    // ended, after a node evacuation) without taking the proxy settings again.
    void connectImpl(const LocationID &locationId, const types::ConnectionSettings &connectionSettings, const QPair<QString, QString> &pinnedNode);
    // The proxy settings of the request in progress (see RequestProxySettings), else the preference.
    types::ProxySettings requestProxySettings() const;
    // The connection (being made, or up) goes through a proxy.
    bool isProxiedSession() const;
    RequestProxySettings requestProxySettings_;
    bool isEmergencyRequest_ = false;  // requestProxySettings_ are kept for an emergency connection
    void endEmergencyRequest();
    // The split tunneling settings last sent to the helper (setSplitTunnelingSettingsImpl).
    bool isSplitTunnelActive_ = false;
    bool isSplitTunnelExclude_ = false;
    QStringList splitTunnelFiles_;
    QStringList splitTunnelIps_;
    QStringList splitTunnelHosts_;
#ifdef Q_OS_WIN
    // The local proxy's exemption from the split tunnel UDP redirect, for OpenVPN UDP through it.
    std::unique_ptr<proxy_owner::UdpExemption> udpExemption_;
    // The programs to exempt: those serving the request's proxy, if all of them are excluded.
    proxy_owner::UdpExemption::Apps findExcludedProxyApps();
    bool isSocketsNotTerminatedReported_ = false;
    // What the last lookup found; no value: it does not apply (no local SOCKS5 proxy, or no exclusions).
    std::optional<proxy_owner::Finding> proxyOwnerFinding_;
    // Findings of the proxy-owner check already reported (see onAttemptStarting).
    proxy_owner::OnceGate proxyOwnerReported_;
#endif
    // Set when the engine stops a session itself with an error (see onConnectionManagerConnected).
    ConnectError pendingDisconnectError_ = ConnectError::kNoError;

#ifdef Q_OS_WIN
    // A helper restart (see ProtectionReport): the periodic check of what the helper has in place,
    // the restore of this client's state into a new instance, and the grace period for a lost pipe.
    QTimer *protectionCheckTimer_ = nullptr;
    protection_report::HealthCheck protectionHealth_;
    bool isRestoreScheduled_ = false;
    // A tunnel lost with the helper's restart: reconnected only once the restore is confirmed.
    protection_report::ReconnectAfterRestore reconnectAfterRestore_;
    void reconnectIfRestoreConfirmed();
    // The helper unreachable, a restore required, or the protection not confirmed: automatic attempts wait.
    bool isHelperRecoveryOutstanding() const;
    // A firewallOff the helper did not confirm: claimed only once a report finds the firewall gone.
    protection_report::FirewallOffConfirmation firewallOffConfirmation_;
    void confirmFirewallOffIfDone(bool hasReport, const ProtectionReport &report);
    // An on request the helper did not confirm: claimed only once an update applies completely or a
    // report verifies it (review round 5, 1).
    protection_report::FirewallOnConfirmation firewallOnConfirmation_;
    void confirmFirewallOnIfDone(bool hasReport, const ProtectionReport &report);
    void confirmFirewallOnIfApplied();
    void updateFirewallPending();
    bool isFirewallOffPendingShown_ = false;
    bool isFirewallOnPendingShown_ = false;
    // Bumped when another instance answers and with every restore scheduled: a timer of an older
    // generation does nothing when it fires.
    quint64 restoreGeneration_ = 0;
    std::string lastSeenInstanceId_;
    int shownProtectionState_ = 0;  // protection_report::State::kConfirmed
    void updateProtectionState();
    void onInstanceSeen(const std::string &instanceId);
    bool isRecoveringHelperConnection_ = false;
    QElapsedTimer lostHelperConnectionTimer_;
    void startProtectionCheck();
    void checkHelperProtection();
    // ctrld in a session through a proxy: see firewall_policy::mustStopDnsProxy().
    void checkDnsProxyRestriction(bool isRecoveryOver);
    void scheduleRestore(const std::string &instanceId, int delayMs);
    void restoreHelperState(const std::string &instanceId);
    void probeLostHelper();
    // Phase 2.1 F1: asked by the connection manager at a tunnel loss and when the attempt gate refuses:
    // the helper is probed at once; one that does not answer starts its recovery now. true: the helper
    // is restarting (protection_report::isHelperRestarting).
    bool checkHelperAfterTunnelLoss();

    void enableDohSettings();
    void sendVpnSessionStatusToHelper(const AdapterGatewayInfo &defaultAdapter);
    // With a proxy set, the DNS leak filter (port 53 to the physical adapters' DNS servers) stays on
    // from the start of connecting to the final disconnect, including the gaps between OpenVPN
    // processes, instead of following each OpenVPN process.
    void updateProxiedDnsLeakProtection(CONNECT_STATE state, DISCONNECT_REASON reason);
    firewall_policy::DnsLeakFilterSendResult sendProxiedDnsLeakFilter(firewall_policy::DnsLeakFilter filter);
    // With the firewall on: whether the helper applied it completely, DNS baseline included (resent
    // once if not). Connecting, each attempt and reporting connected wait for it.
    // resend: how to send the firewall again if it is not ready (default: the generic update, right
    // for the not-connected state).
    bool isFirewallDnsProtected(const std::function<void()> &resend = {});
    std::unique_ptr<firewall_policy::ProxiedDnsLeakFilter> proxiedDnsLeakFilter_;
#endif

    types::EngineSettings engineSettings_;
    // Session-only "ignore SSL errors" state (never persisted). Mirrors what we last pushed to wsnet so the
    // login-failure path can tell a genuine no-connectivity failure from one worth re-prompting about.
    bool ignoreSslErrors_ = false;
    Helper *helper_;
    FirewallController *firewallController_;
    DnsConfigurator *dnsConfigurator_;
    ConnectionManager *connectionManager_;
    TestVPNTunnel *testVPNTunnel_ = nullptr;
    ConnectStateController *connectStateController_;
    VpnShareController *vpnShareController_;
    // Emergency connect runs through its own ConnectionManager instance: same state machine and
    // connector lifecycle, but an endpoint-list policy, its own default-configured DnsConfigurator
    // (no ctrld/custom DNS) and no sleep handling.
    ConnectionManager *emergencyConnectionManager_;
    IDnsConfigurator *emergencyDnsConfigurator_;
    ConnectStateController *emergencyConnectStateController_;
    customconfigs::CustomConfigs *customConfigs_;
    CustomOvpnAuthCredentialsStorage *customOvpnAuthCredentialsStorage_;
    INetworkDetectionManager *networkDetectionManager_;
    IMacAddressController *macAddressController_;
    KeepAliveManager *keepAliveManager_;
    PacketSizeController *packetSizeController_;

    api_resources::MyIpManager *myIpManager_;

    // The rotate API acknowledges before the new WAN IP is observable, so the first sample after it
    // often still reports the old address. Resample until it changes or the window closes.
    static constexpr int kRotateResampleWindowMs = 2000;
    static constexpr int kRotateResampleIntervalMs = 500;
    QString lastMyIp_;
    QElapsedTimer rotateResampleTimer_;
    bool rotateResampling_ = false;
    int rotateResampleAttempts_ = 0;

#ifdef Q_OS_WIN
    MeasurementCpuUsage *measurementCpuUsage_;
    QScopedPointer<Debug::CrashHandlerForThread> crashHandler_;
#endif

    InitializeHelper *inititalizeHelper_;
    bool bInitialized_;

    FirewallExceptions firewallExceptions_;

    locationsmodel::LocationsModel *locationsModel_;

    DownloadHelper *downloadHelper_;
#ifdef Q_OS_MACOS
    AutoUpdaterHelper_mac *autoUpdaterHelper_;
    // Last reported split tunnel extension availability, so unchanged availability is not re-emitted
    // on every recheck.
    std::optional<bool> lastSystemExtensionAvailability_;
#endif

    QMutex mutex_;

    // wsnet's whitelist-IPs callback waits here for the engine thread's firewall update; cleanupImpl()
    // releases it before WSNet::cleanup() joins wsnet's thread (see shutdownawarewait.h).
    ShutdownAwareWait hostIpsHandOff_;

    std::atomic<bool> isBlockConnect_;
    std::atomic<bool> isCleanupFinished_;
    bool isCleanup_ = false;

    LocationID locationId_;
    QString locationName_;

    types::Protocol lastConnectingProtocol_;
    uint lastConnectingPort_ = 0;
    QString lastConnectingHostname_;
    int lastConnectingNodeId_ = 0;
    // Nodes the last server list marked force-disconnect, kept so an attempt that names its node
    // after that update is still checked against it.
    QSet<int> forceDisconnectNodeIds_;

    bool isNeedReconnectAfterRequestAuth_;

    bool online_;

    types::PacketSize packetSize_;
    QThread *packetSizeControllerThread_;
    bool runningPacketDetection_;

    struct LoginCredentials {
        QString username;
        QString password;
        QString code2fa;
        QString authToken;
    };
    std::unique_ptr<LoginCredentials> loginCredentials_;

    struct SignupCredentials {
        QString username;
        QString password;
        QString referringUsername;
        QString email;
        QString voucherCode;
        QString authToken;
    };
    std::unique_ptr<SignupCredentials> signupCredentials_;
    // A login blocked by an invalid proxy setting (see login_proxy).
    login_proxy::SessionLoginRecovery sessionLoginRecovery_;
    // Generation of the credentials work; cancelLoginWork() ends it (logout).
    login_proxy::LoginWork loginWork_{sessionLoginRecovery_};
    void cancelLoginWork();
    // Before the requests' proxy changes: ends a login or signup with credentials that is under way, so
    // that it neither goes out with the new settings (e.g. directly) nor is sent again. true: one ended.
    bool endLoginBeforeProxyChange();
    void continueWithCaptchaImpl(quint64 challengeId, const QString &captchaSolution, const std::vector<float> &captchaTrailX,
                                 const std::vector<float> &captchaTrailY);
    void sendDeferredTokenRequest();
    // The next session login is the one retry after the proxy was fixed (see SessionLoginRecovery).
    // A login request goes out now: recorded with its kind and the proxy it starts with.
    login_proxy::LoginAttempt onLoginRequestSent(login_proxy::LoginKind kind);
    // A token result that ended its attempt for good: its credentials are retired (review round 5, 3).
    void retireLoginCredentials();
    // A login's final result arrived: the attempt it is attributed to.
    bool takeLoginResult(login_proxy::LoginAttempt &attempt, bool &isUnambiguous);
    // true: the failure was reported as blocked by the proxy.
    bool handleLoginBlockedByProxy(bool isResultTaken, const login_proxy::LoginAttempt &attempt, bool isUnambiguous);
    // Phase 2.1: a "no API connectivity" result that was not blocked by an invalid proxy. Through a
    // valid proxy given by IP address, the proxy is checked first (a TCP connection, nothing else): one
    // that does not answer is reported as such, and the session login is made again once when it
    // answers. Otherwise a connection error. isLoginFailedPath: from onApiResourcesManagerLoginFailed (not
    // the auth token result).
    void reportNoApiConnectivity(bool isResultTaken, const login_proxy::LoginAttempt &attempt, bool isUnambiguous,
                                 bool isLoginFailedPath);
    // A server's certificate was refused: the only result for which ignoring that is offered.
    void reportCertificateError();
    // The address the proxy check connects to (empty: not checked; see login_proxy::proxyCheckAddress).
    QString proxyCheckAddress() const;
    // One TCP connection attempt to the proxy, bounded; done is called once, on the engine thread.
    void checkProxyReachability(const QString &address, uint port, std::function<void(login_proxy::ProxyReachability)> done);
    // While a session retry waits for the proxy to answer: the proxy is checked every few seconds.
    void onProxyReachabilityPoll();
    // What a proxy check is made for (login_proxy::ProxyCheckTicket).
    login_proxy::ProxyCheckTicket proxyCheckTicket() const;
    login_proxy::InitialCheckTicket initialCheckTicket() const;
    uint64_t proxyRevision_ = 0;
    QTimer *proxyReachabilityTimer_ = nullptr;
    bool isProxyCheckInFlight_ = false;
    // Phase 2.1 F3: the session confirmed by the server in this run (not just shown from the saved one).
    login_proxy::SessionConfirmation sessionConfirmation_;

    void doCheckUpdate();
    void loginImpl(bool isUseAuthHash, const QString &username, const QString &password, const QString &code2fa);
    void signupImpl(const QString &username, const QString &password, const QString &referringUsername, const QString &email, const QString &voucherCode);
    void updateServerLocations(const api_responses::ServerList &serverLocations, const api_responses::StaticIps &staticIps);
    // Called with every server list update, carrying the ids of the nodes it marks force-disconnect
    // (fd=1). If the connection in flight is on one of them, that node is being drained and we leave
    // it now instead of waiting for it to disappear from the list or for the tunnel to time out. The
    // reconnect goes through connectClickImpl, so the location info is rebuilt from the list that just
    // arrived -- the drained node is no longer in it and another one is picked.
    void evacuateForceDisconnectedNode(const QSet<int> &drainedNodeIds);
    void updateFirewallSettings(bool forceTurnOn = false);
    bool isApiAccessBlockedByAlwaysOnPlusFirewall() const;
    void updateWsnetConnectivityState();

    void addCustomRemoteIpToFirewallIfNeed();
    // Recomputes the advanced-parameters remote's firewall exception (firewall_policy::
    // customRemoteException); isLookupAllowed: at connect only. Refreshes the firewall when it changed.
    void reconcileCustomRemoteException(bool isLookupAllowed);
    // The exception's address now (stores the decision; does not touch the firewall).
    QString customRemoteExceptionIp(bool isLookupAllowed);
    firewall_policy::CustomRemoteException customRemoteException_;
    void doConnect(bool bEmitAuthError);
    void doDisconnectRestoreStuff();
    // The app's own traffic with the tunnel down: the request's proxy (none: directly), the DNS setting's servers.
    void onTunnelDownForOwnTraffic();
    // Firewall exceptions while not connected; see FirewallExceptions::getIPAddressesForNotConnectedState.
    // The first is permitted for every program, the second only for Windscribe's own (Windows).
    QSet<QString> firewallIpsWhileNotConnected() const;
    QSet<QString> firewallWindscribeOnlyIpsWhileNotConnected() const;

    void stopFetchingServerCredentials();

    void updateSessionStatus(const std::string &json);
    void saveWsnetSettings();

    bool isResamplingRotatedIp(const QString &ip) const;
    void resampleRotatedIp(const QString &ip);
    void acceptMyIp(const QString &ip, bool isFromDisconnectedState);

    uint lastDownloadProgress_;
    QString installerUrl_;
    QString installerPath_;
    qint64 guiWindowHandle_;
#ifdef Q_OS_LINUX
    QProcess *installUpdateProcess_ = nullptr;
#endif

    bool overrideUpdateChannelWithInternal_;
    bool bPrevNetworkInterfaceInitialized_;
    types::NetworkInterface prevNetworkInterface_;

    types::ConnectionSettings connectionSettingsOverride_;
    QPair<QString, QString> pinnedNode_;  // hostname, ip

    bool isLoggedIn_ = false;
    bool isFetchingServerCredentials_ = false;
    bool tryLoginNextConnectOrDisconnect_ = false;

    QString lastUsernameForCustomConfig_;
    // Filename of the custom-OVPN config currently being prompted for; the key for saving the
    // credentials the user enters (set whenever a custom-OVPN prompt is raised).
    QString pendingCustomOvpnConfigFilename_;
    // Snapshot of the connect target's custom config, taken at each doConnect (empty/true when
    // the target is not a custom config).
    QString customConfigFilename_;
    bool customConfigAllowFirewall_ = true;
    std::optional<bool> wasPremium_;
    // What this instance last wrote to the settings file.
    std::optional<std::string> savedWsnetSettings_;
    std::optional<QString> savedUserId_;

    api_responses::AmneziawgUnblockParams amneziawgParams_;
    QString apiSuggestedAmneziawgPreset_;
    QString apiSuggestedCustomSni_;

    static constexpr int kLoginWaitTimeForNoNetwork = 10000;    // 10 sec
    WaitForNetworkConnectivity *loginWaitForNetworkConnectivity_;

    // Identifier for current connection.  This identifier changes when a new connect request is made to the engine.
    // This is also used for logging to separate logs for different connections.
    QString connId_;
    QString createConnectionId();

    void updateFirewallOnBoot();
    void callAuthTokenLogin(const QString &username);
    void callAuthTokenSignup(const QString &username);
    void updateApiResolutionSettingsInWsnet();
    void applyServerRoutingMethod();

    // Returns the AmneziaWG preset to apply for the next/current connection attempt,
    // resolved from protocolTweaksMethod() and the API suggestion. An empty string
    // means AmneziaWG should NOT be applied (i.e., regular WireGuard).
    QString effectiveAmneziawgPreset() const;

    // Returns the effective custom SNI domain to use for stunnel/wstunnel.
    // User-configured value takes precedence over API suggestion. Empty string
    // means no custom SNI should be used.
    QString effectiveCustomSni() const;

    BridgeApiManager *bridgeApiManager_;

    // Diagnostic probes run on kNoApiConnectivity login failures. Fire-and-forget,
    // self-rate-limited, logs to the local debug log only.
    ConnectivityDiagnostic *connectivityDiagnostic_;
};
