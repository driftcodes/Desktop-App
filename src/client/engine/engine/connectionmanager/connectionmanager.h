#pragma once

#include "../../../../helper/common/protection_report.h"
#include <functional>

#include <QElapsedTimer>
#include <QObject>
#include <QTimer>

#include "engine/connectionmanager/connectors/iconnection.h"
#include "attemptstrategy/iconnectionattemptstrategy.h"
#include "connectrequest.h"
#include "engine/locationsmodel/baselocationinfo.h"
#include "engine/proxy/proxyretry.h"
#include "types/connectionsettings.h"
#include "types/enums.h"
#include "types/packetsize.h"
#include "types/protocol.h"
#include "api_responses/portmap.h"

class IConnectionFactory;
class IConnectionPlatformPolicy;
class IConnectionAttemptStrategyFactory;
class IDnsConfigurator;
class INetworkDetectionManager;
class ISleepEvents;

// manage openvpn connection, reconnects, sleep mode, network change, automatic/manual connection mode

class ConnectionManager : public QObject
{
    Q_OBJECT
public:
    // dnsConfigurator is owned by the caller (Engine) and must outlive the ConnectionManager.
    // The caller supplies the seam implementations (Engine passes the production ones, tests pass
    // fakes); ConnectionManager takes ownership, so they must be heap-allocated. sleepEvents may be
    // null (platforms without sleep handling).
    explicit ConnectionManager(QObject *parent, INetworkDetectionManager *networkDetectionManager,
                               IDnsConfigurator *dnsConfigurator,
                               IConnectionFactory *connectionFactory,
                               IConnectionPlatformPolicy *platformPolicy,
                               IConnectionAttemptStrategyFactory *attemptStrategyFactory,
                               ISleepEvents *sleepEvents);
    ~ConnectionManager() override;

    void clickConnect(const ConnectRequest &req);

    // Asked before every attempt, including the retries and reconnects this class starts on its own,
    // with whether the attempt uses the proxy (from the request being dialed). false ends the session
    // with ConnectError::kDnsLeakProtectionFailed. Engine uses it on Windows to require the proxied
    // DNS leak filter's not-connected rules.
    void setAttemptGate(std::function<bool(bool isProxied)> gate) { attemptGate_ = std::move(gate); }
    // Asked before an attempt this class starts on its own (not one of the user's connect requests):
    // true holds it, before anything reaches the network, until resumeDeferredAttempt(). Engine uses it
    // on Windows while the helper's recovery after a restart is outstanding.
    void setRecoveryHold(std::function<bool()> hold) { recoveryHold_ = std::move(hold); }
    // Ends the retries through the proxy with the last failure's error, without a new attempt, if the
    // change calls for it (proxy_retry::Sequence::isEndedBy). true if it did.
    bool endProxyRetryIfNeeded(const proxy_retry::Change &change);
    bool isRetryingThroughProxy() const { return proxyRetry_.isActive() && isAttemptActive(); }
    // Phase 2.1 F1: called when the tunnel ends without a stop being requested (connected, connecting or
    // reconnecting), before anything else is decided. true: the helper is restarting (Engine checks it
    // at once, since the pipe loss is otherwise seen only at the next command); the session is then held
    // in reconnecting and resumed by resumeDeferredAttempt() (protection_report::isHelperRestarting).
    void setTunnelLossCheck(std::function<bool()> check) { tunnelLossCheck_ = std::move(check); }
    // Starts the held attempt, once; false if none is held (a disconnect or a new request cancels it).
    bool resumeDeferredAttempt();

    void clickDisconnect(DISCONNECT_REASON reason = DISCONNECTED_BY_USER);
    // false: nothing to reconnect (no dialed connector).
    bool reconnect();
    void blockingDisconnect(bool isSleepEvent);
    bool isDisconnected();
    // The connector was asked to go down and its disconnected() has not arrived yet -- a window in
    // which isDisconnected() is false. Error stops are excluded: they end in errorDuringConnection,
    // not in the disconnect handler.
    bool isDisconnectInFlight() const {
        return state_ == State::kStopping && pendingOutcome_.type == PendingOutcome::Type::Disconnect;
    }

    QString getLastConnectedIp();
    const AdapterGatewayInfo &getDefaultAdapterInfo() const;
    const AdapterGatewayInfo &getVpnAdapterInfo() const;

    void removeIkev2ConnectionFromOS();
    void removeStoredConfig();

    void continueWithUsernameAndPassword(const QString &username, const QString &password, bool bNeedReconnect);
    void continueWithPassword(const QString &password);
    void continueWithPrivKeyPassword(const QString &password, bool bNeedReconnect);

    bool isStaticIpsLocation() const;
    api_responses::StaticIpPortsVector getStatisIps();

    void onWireGuardKeyLimitUserResponse(bool deleteOldestKey);

    // Delivers the outcome of the tunnel test the caller (Engine) ran after connect; ignored unless
    // still connected, so a result racing in behind a drop/disconnect can't drive failover.
    void onTunnelTestResult(bool success, const QString &ipAddress);

    void setPacketSize(types::PacketSize ps);

    bool isAllowFirewallAfterConnectionRuntime() const;

    types::Protocol currentProtocol() const;
    int currentNodeId() const { return currentConnectionDescr_.nodeId; }

    void updateConnectionSettings(
        const types::ConnectionSettings &connectionSettings,
        const api_responses::PortMap &portMap,
        const types::ProxySettings &proxySettings);

    void setFirewallAlwaysOnPlusEnabled(bool isEnabled);

signals:
    // Emitted from startAttempt() once the physical default adapter is captured and before the
    // connector is created, i.e. before the attempt can bring up tunnel routes.
    void defaultAdapterDetected(const AdapterGatewayInfo &defaultAdapter);
    void connected();
    void connectingToHostname(const QString &hostname, const QString &ip, const QStringList &dnsServers, int nodeId);
    void disconnected(DISCONNECT_REASON reason);
    void errorDuringConnection(ConnectError errorCode, const CurrentConnectionDescr &descr, const QString &errorDetail);
    // Every attempt, before its connector is prepared: before anything of it reaches the proxy or the
    // server. isSocksUdp: OpenVPN UDP through the SOCKS5 proxy.
    void attemptStarting(bool isSocksUdp);
    // The attempt's OpenVPN is about to send to this UDP relay of the SOCKS5 proxy.
    void socksUdpRelayNegotiated(const QString &ip, uint port);
    // An imported profile's hostname is looked up: true right before, false once it is over or the attempt is.
    void hostnameLookupChanged(bool isActive);
    void reconnecting();
    void statisticsUpdated(quint64 bytesIn, quint64 bytesOut, bool isTotalBytes);
    void interfaceUpdated(const QString &interfaceName);  // WireGuard-specific.
    void testTunnelResult(bool success, const QString &ipAddress);
    void internetConnectivityChanged(bool connectivity);
    void protocolPortChanged(const types::Protocol &protocol, const uint port);
    void wireGuardAtKeyLimit();
    void protocolStatusChanged(const QVector<types::ProtocolStatus> &status, bool isAutomaticMode);

    void requestUsername();
    void requestPassword();
    void requestPrivKeyPassword();

    void connectionEnded();

private slots:
    void onConnectionConnected(const AdapterGatewayInfo &connectionAdapterInfo);
    void onConnectionDisconnected();
    void onConnectionReconnecting();
    void onConnectionError(ConnectError err);
    void onConnectionStatisticsUpdated(quint64 bytesIn, quint64 bytesOut, bool isTotalBytes);
    void onConnectionInterfaceUpdated(const QString &interfaceName);

    void onConnectionPrepared();
    void onConnectionPrepareFailed(ConnectError err);
    void onConnectionUserInputRequired(UserInputType type);

    void onSleepMode();
    void onWakeMode();

    void onNetworkOnlineStateChanged(bool isAlive);

    void onTimerReconnection();
    void onConnectTrigger();
    void onConnectingTimeout();

    void onTimerWaitNetworkConnectivity();

    void onHostnamesResolved();

private:
    std::function<bool(bool isProxied)> attemptGate_;
    std::function<bool()> recoveryHold_;
    std::function<bool()> tunnelLossCheck_;
    protection_report::DeferredAttempt deferredAttempt_;
#ifdef WINDSCRIBE_BUILD_TESTS
    // Tests use real QTimers: they read timer state directly and simulate expiry by invoking the
    // timeout slots (stopping single-shot timers first, matching what a real expiry leaves behind).
    friend class TestConnectionManager;
    friend class TestOpenVPNConnection;
#endif

    enum class State {
        kDisconnected,
        kConnecting, // an attempt is live (prepare or dial)
        kConnected,
        kReconnecting, // between attempts / failover; reconnectCause_ distinguishes a wake-initiated one
        kWaitingForNetwork,
        kSleeping,
        kStopping // connector teardown in progress; the outcome to surface is in pendingOutcome_
    };
    Q_ENUM(State)

    // How Reconnecting was entered; meaningful only while state_ is Reconnecting. setState() is the
    // only writer.
    enum class ReconnectCause { Regular, Wake };

    // What to emit once the connector confirms it stopped (consumed in the Stopping case of
    // onConnectionDisconnected).
    struct PendingOutcome {
        enum class Type { Disconnect, Error };
        Type type = Type::Disconnect;
        DISCONNECT_REASON reason = DISCONNECTED_ITSELF;
        ConnectError error = ConnectError::kNoError;
        // Daemon fatal text for this error. Empty for every other outcome.
        QString errorDetail;
        // A user-initiated stop resets the strategy walk on completion and wins over a repeat click.
        bool isUserInitiated = false;
    };

    INetworkDetectionManager *networkDetectionManager_;
    IDnsConfigurator *dnsConfigurator_;

    QScopedPointer<IConnectionFactory> connectionFactory_;
    QScopedPointer<IConnectionPlatformPolicy> platformPolicy_;
    QScopedPointer<IConnectionAttemptStrategyFactory> attemptStrategyFactory_;

    IConnection *connector_;
    // Under early creation the connector exists before the dial; external entry points that used
    // "connector_ != nullptr" to mean "attempt has dialed" must check this instead.
    bool isConnectorDialed_ = false;
    ISleepEvents *sleepEvents_;

    QScopedPointer<IConnectionAttemptStrategy> attemptStrategy_;

    QString lastIp_;

    ConnectRequest lastRequest_;

    QTimer timerWaitNetworkConnectivity_;

    bool bIgnoreConnectionErrors_;

    QTimer timerReconnection_;
    enum { MAX_RECONNECTION_TIME = 60 * 60 * 1000 };  // 1 hour

    // this timer is used to 'rest' between protocol failovers
    QTimer connectTimer_;
    static constexpr int kConnectionWaitTimeMsec = 10 * 1000;

    // Retries through the user's proxy after a failure that may pass. The wait runs on connectTimer_,
    // so whatever stops or starts an attempt also ends the wait; the shared deadline is
    // timerReconnection_.
    proxy_retry::Sequence proxyRetry_;
    int nextAttemptWaitMs_ = 0;  // taken by connectOrStartConnectTimer(); 0: none
    // The failure being handled, for an attempt walk that gives up.
    ConnectError lastAttemptError_ = ConnectError::kNoError;
    bool isLastFailureTemporary_ = false;  // IConnection::isProxyFailureTemporary
    proxy_retry::Unanswered lastFailureUnanswered_ = proxy_retry::Unanswered::kNo;

    // this timer is used to cap the login attempt time; the interval comes from the connector's
    // capabilities
    QTimer connectingTimer_;

    State state_;
    PendingOutcome pendingOutcome_;
    // Wake: the reconnect was initiated by wake-restore and hasn't recorded a failure yet — the
    // attempt gets a fresh reconnection budget and connector-level failures don't consume an endpoint.
    ReconnectCause reconnectCause_ = ReconnectCause::Regular;
    bool bLastIsOnline_;
    bool bWakeSignalReceived_;
    bool isFirewallAlwaysOnPlusEnabled_ = false;
    // Session fact, not walk state: survives strategy recreation, cleared on a fresh connect and on
    // a credential-reprompt reconnect. An exhausted walk restarts instead of giving up when set.
    bool bAttemptSucceeded_ = false;

    types::Protocol currentProtocol_;

    CurrentConnectionDescr currentConnectionDescr_;

    QString usernameForCustomOvpn_;     // can be empty
    QString passwordForCustomOvpn_;     // can be empty

    types::PacketSize packetSize_;

    AdapterGatewayInfo defaultAdapterInfo_;
    AdapterGatewayInfo vpnAdapterInfo_;

    bool isSenderCurrentConnector() const;
    bool isAttemptActive() const;
    void forwardUserInputOrReconnect(const UserInputResponse &response, bool bNeedReconnect);
    void setState(State state, ReconnectCause cause = ReconnectCause::Regular);
    void enterStopping();
    void stopWithDisconnect(DISCONNECT_REASON reason, bool isUserInitiated);
    void stopWithError(ConnectError err, const QString &errorDetail = QString());

    void startAttempt();
    void handleAttemptFailed(bool bDisconnectConnector);
    void handleReconnecting();
    // An OpenVPN TCP attempt through the proxy, made to recover a session that was connected.
    bool isProxiedTcpRecovery() const;
    // Such an attempt restarts. true: its connection was reset before the VPN server answered, and the next
    // attempt, or the end, is arranged.
    bool handleProxiedTcpRestart();
    // The attempt whose failure was just recorded got no answer from the VPN server. true as above.
    bool retryUnansweredAttempt();

    void enterReconnecting();
    void applyGaiIpv4Priority();
    void startReconnectionTimer();
    void waitForNetworkConnectivity();
    void recreateConnector(types::Protocol protocol);
    void restoreConnectionAfterWakeUp();
    void recreateAttemptStrategy(
        const types::ConnectionSettings &connectionSettings,
        const api_responses::PortMap &portMap,
        const types::ProxySettings &proxySettings);
    void connectOrStartConnectTimer();
    // The attempt failed with err: another one, through the same proxy, is scheduled (true), or not.
    bool retryThroughProxy(ConnectError err, proxy_retry::FailureKind kind);
    void recordAttemptError(ConnectError err, proxy_retry::Unanswered unanswered = proxy_retry::Unanswered::kNo);
    void endWithLastProxyError();
    void clearCachedConfigIfExhausted(bool isCachedConfigFailure);
    void startFailoverReconnect();
    // Ends the session if either names an address no VPN server may have; true if it did.
    bool refuseReservedEndpoint(const QString &ip, const QString &hostname);
    void failWithError(ConnectError err);
    // The refusal for an attempt the request's proxy cannot carry (proxy_carriage::refusalFor).
    ConnectError proxyRefusal() const;
    // OpenVPN UDP through a SOCKS5 proxy failed (kSocksUdpUnavailable before dialing, kSocksUdpNoResponse
    // after): move on to OpenVPN TCP through the same proxy when the walk has it, else stop with the
    // error. Returns false for any other error.
    bool handleSocksUdpFailure(ConnectError err, bool isRuntime);
    bool isSocksUdpAttempt() const;
    bool isProxiedTcpAttempt() const;
    void setHostnameLookup(bool isActive);
    bool isHostnameLookup_ = false;

    void disconnect();
};
