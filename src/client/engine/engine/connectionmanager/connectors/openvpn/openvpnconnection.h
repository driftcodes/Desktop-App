#pragma once

#include <QThread>
#include <QElapsedTimer>
#include <QPointer>
#include <QTcpSocket>
#include <QTimer>

#include <atomic>
#include <memory>
#include <mutex>
#include <string>

#include "engine/connectionmanager/connectors/iconnection.h"
#include "engine/connectionmanager/connectors/openvpn/openvpnsessionparams.h"
#include "engine/connectionmanager/connectors/openvpn/stunnelmanager.h"
#include "engine/connectionmanager/connectors/openvpn/wstunnelmanager.h"
#include "engine/customconfigs/ovpnroutingpolicy.h"
#include "engine/helper/helper.h"
#include "engine/proxy/socks5handshake.h"
#include "types/protocol.h"
#include "utils/boost_includes.h"

class OpenVPNConnection : public IConnection
{
    Q_OBJECT

public:
    explicit OpenVPNConnection(QObject *parent, Helper *helper, types::Protocol protocol, const OpenVpnSessionParams &sessionParams);
    ~OpenVPNConnection() override;

    void teardown() override;

    void startConnect() override;
    void startDisconnect() override;
    bool isDisconnected() const override;
    void waitForDisconnect() override;
    bool isAllowFirewallAfterConnectionRuntime() const override;

    void continueWithUserInput(const UserInputResponse &response) override;

protected:
    void prepareImpl() override;
    void run() override;

private slots:
    void onKillControllerTimer();
    void onWrapperStarted();

private:
#ifdef WINDSCRIBE_BUILD_TESTS
    friend class TestOpenVPNConnection;
#endif
    static constexpr int MAX_WAIT_OPENVPN_ON_START = 20000;
    static constexpr int MANAGEMENT_SOCKET_RETRY_DELAY_MS = 100;

    Helper *helper_;
    OpenVpnSessionParams sessionParams_;
    StunnelManager *stunnelManager_;
    WstunnelManager *wstunnelManager_;
    std::atomic<bool> bStopThread_;
    // Held while a stop is requested (startDisconnect()) and while the run's end is set (reportRunEnded()), so
    // that one of the two sees the other: a stop always ends with disconnected().
    std::mutex runEndMutex_;
    // A kill was requested in this run, by the kill timer or endProcess(); set before it is sent.
    std::atomic<bool> isKillRequested_{false};

    // The event loop of one run (startConnect()) and its timers. A new run gets a new one, created while no
    // connection thread runs: whatever the previous run left queued or pending is discarded with its loop and
    // never runs in a later run. Never restarted: once stopped (reportRunEnded()) the run is over, also when
    // the connection thread had not entered the loop yet.
    struct RunLoop
    {
        boost::asio::io_context io;
        boost::asio::steady_timer connectRetryTimer{io};
#ifdef Q_OS_WIN
        // Holds connected() back until the adapter address is Preferred; see NetworkUtils_win::kAddressPreferredMaxWaitMs.
        boost::asio::steady_timer adapterReadyTimer{io};
#endif
    };
    std::unique_ptr<RunLoop> runLoop_;
#ifdef Q_OS_WIN
    QElapsedTimer adapterReadyElapsed_;
#else
    // OpenVPN's management socket. A member so that the tests use one of their own, never the installed app's.
    std::string managementSocketPath_ = WS_OVPN_MGMT_SOCKET;
#endif

    QString config_;
    QString username_;
    QString password_;
    QString privKeyPassword_;
    bool isCustomConfig_;
    QString connectErrorDetail_;
    // Run #32, N2: false when the last launch command got no answer from the helper (Windows).
    bool isLaunchAnswered_ = true;
    // Review of 2a44341b, finding 2: this attempt ended because the helper did not answer a step of it
    // (IConnection::isEndedByHelperRecovery). Written on the connector's thread before disconnected().
    std::atomic<bool> isEndedByHelperRecovery_{false};
    // Review of 2a44341b, finding 3: the adapter creation got no answer from the helper (Windows).
    bool isAdapterSetupUnanswered_ = false;
    // Set once startConnect() runs; teardown() must not issue the mac route delete for a connector
    // that never dialed (the helper would be hit with another session's ip).
    bool isDialed_ = false;

    enum CONNECTION_STATUS {STATUS_DISCONNECTED, STATUS_CONNECTING, STATUS_CONNECTED_TO_SOCKET, STATUS_CONNECTED};
    std::atomic<CONNECTION_STATUS> currentState_;

    void setCurrentState(CONNECTION_STATUS state);
    // The connection thread's transitions within a run. false, and no change, when the run was reported as
    // ended meanwhile (the kill timer, on the owner's thread): the caller returns.
    bool advanceState(CONNECTION_STATUS state);
    // Sets STATUS_DISCONNECTED and stops the run's loop, so that the connection thread ends whether or not
    // OpenVPN closes its management connection. false: this run's end was reported before.
    // isStopRequested: whether a stop was requested before the end; a later one is answered by startDisconnect().
    bool reportRunEnded(bool *isStopRequested = nullptr);
    // Ends the connection thread, in a bounded time, and discards what the run left (owner's thread).
    void endRun();
    void discardRunLoop();
    void setCurrentStateAndEmitDisconnected(CONNECTION_STATUS state);
    // disconnected() instead of the error when a stop was requested meanwhile: ConnectionManager ignores errors
    // while it stops, and waits for disconnected().
    void setCurrentStateAndEmitError(CONNECTION_STATUS state, ConnectError err);
    CONNECTION_STATUS getCurrentState() const;
    bool runOpenVPN();
    ConnectError launchFailureError() const;

    // Whether this attempt is dialed through the user's HTTP/SOCKS proxy: OpenVPN TCP, or OpenVPN UDP
    // through SOCKS5 when enabled (proxy_carriage::canCarry); never for the emergency session.
    // Imported (custom) configs are included.
    bool isProxyForwarded() const;
    // OpenVPN UDP through the SOCKS5 proxy (isProxyForwarded() for a UDP attempt).
    bool isSocksUdpForwarded() const;
    // With a proxy or an encrypted App Internal DNS OpenVPN must not look any name up by itself.
    bool areNamesProtected() const;
    // Reports prepareFailed if the config still has a name OpenVPN would look up.
    bool refuseNamesInConfig();
    // Ends the attempt with kHostnameNotAllowed, once.
    void reportPushedName(const QString &option);
    // The OpenVPN log line that means "no answer from the server" (TLS negotiation timeout).
    static bool isSocksUdpNoResponseLine(const QString &logLine);
    // OpenVPN's own report of the relay the SOCKS5 proxy gave it; false for any other line.
    static bool parseSocksUdpRelayLine(const QString &logLine, QString &outIp, uint &outPort);
    bool isLoopbackProxy() const;
    // Final prepare step: when the proxy will be used, confirm it accepts a TCP connection before
    // OpenVPN is launched, so an unavailable proxy is reported instead of hanging in reconnect. A
    // SOCKS5 proxy must also complete the handshake OpenVPN will use (its one method, and the
    // username/password when set); the probe connection is closed before OpenVPN starts.
    void finishPrepare();
    // err: kNoError when the proxy can be used, else kProxyUnreachable, kProxyHandshakeFailed or
    // kSocksUdpUnavailable (UDP attempt: UDP ASSOCIATE refused or the relay unusable).
    // isTemporary: IConnection::isProxyFailureTemporary.
    void onProxyProbeFinished(ConnectError err, const QString &reason, bool isTemporary = false);
    void onProxyProbeSilentEnd(const QString &reason, bool isTimeout);
    void onSocksProbeData(QTcpSocket *socket);
    void closeProxyProbe();
    // The error for a probe that ended without a reply (timeout, closed or reset), by how far it got.
    ConnectError probeSilentEndError() const;

    static constexpr int kProxyProbeTimeoutMs = 3000;
    QPointer<QTcpSocket> proxyProbeSocket_;
    QTimer proxyProbeTimer_;
    std::unique_ptr<socks5::Handshake> socksHandshake_;
    bool isProxyProbeConnected_ = false;
    bool isProxyFailureTemporary_ = false;
    // What the final config itself says about default-gateway redirection; combined with the server's
    // push to decide whether the tunnel carries all IPv4 traffic (automatic firewall).
    customconfigs::OvpnRoutingPolicy routingPolicy_;
    QString takeConnectErrorDetail() override;
    bool isEndedByHelperRecovery() const override { return isEndedByHelperRecovery_.load(); }
    bool isProxyFailureTemporary() const override { return isProxyFailureTemporary_; }
    // Written on the connection thread before reconnecting().
    std::atomic<bool> isResetBeforeServerAnswer_{false};
    bool isResetBeforeServerAnswer() const override { return isResetBeforeServerAnswer_.load(); }
    // Written on the connection thread while it runs, cleared by startConnect() while none does.
    std::atomic<bool> isAwaitingServerAnswer_{false};
    bool isAwaitingServerAnswer() const override { return isAwaitingServerAnswer_.load(); }

#ifdef Q_OS_WIN
    using ManagementSocket = boost::asio::ip::tcp::socket;
#else
    using ManagementSocket = boost::asio::local::stream_protocol::socket;
#endif

    struct StateVariables
    {
        boost::scoped_ptr<ManagementSocket> socket;
        boost::scoped_ptr<boost::asio::streambuf> buffer;
        bool bTapErrorEmited;
        bool bWasStateNotification;
        bool bWasSecondAttemptToStartOpenVpn;
        bool bWasSocketConnected;

        bool isAcceptSigTermCommand_;
        bool bSigTermSent;
        bool bNeedSendSigTerm;

        // OpenVPN UDP over SOCKS: this process got its one "hold release", and was told to stop at the
        // pause of a restart. They belong to the process: only a new launch clears them.
        bool isHoldReleased;
        bool isRestartStopSent;

        bool bFirstCalcStat;
        quint64 prevBytesRcved;
        quint64 prevBytesXmited;

        unsigned int openVpnPort;
        unsigned long openVpnPid;

        QElapsedTimer elapsedTimer;

        StateVariables()
        {
            reset();
        }

        void reset()
        {
            socket.reset();
            buffer.reset();

            bSigTermSent = false;
            bTapErrorEmited = false;
            bWasStateNotification = false;
            bWasSecondAttemptToStartOpenVpn = false;
            bFirstCalcStat = true;
            prevBytesRcved = 0;
            prevBytesXmited = 0;
            openVpnPort = 0;
            openVpnPid = 0;
            bWasSocketConnected = false;
            bNeedSendSigTerm = false;
            isAcceptSigTermCommand_ = false;
            isHoldReleased = false;
            isRestartStopSent = false;
        }
    };

    StateVariables stateVariables_;
    // Every option line the server pushed this session (connection thread only), and whether the
    // tunnel then carries all IPv4 traffic, published for the engine thread.
    QStringList pushedOptions_;
    bool isPushedNameReported_ = false;
    std::atomic<bool> isFullIpv4Tunnel_{false};

    static constexpr int KILL_TIMEOUT = 10000;
    // Lives on, and is only touched from, the thread that owns this object; the connection thread uses
    // armKillTimer() and disarmKillTimer(), which queue there.
    QTimer killControllerTimer_;
    // Counts the runs of this connector (startConnect()). A queued timer request carries the run it was made
    // in and is dropped in any other: a late one must not reach a newer OpenVPN process.
    std::atomic<quint64> runNumber_{0};
    void armKillTimer();
    void disarmKillTimer();

    AdapterGatewayInfo connectionAdapterInfo_;

    void funcRunOpenVPN();
#ifdef Q_OS_WIN
    void funcFailAdapterSetup();
    void funcFailDnsLeakFilter();
    void waitForAdapterReady(const boost::system::error_code &err);
#endif
    void asyncConnectToManagementSocket();
    void retryConnectToManagementSocket(const boost::system::error_code& err);
    // Ends the launched process from the connection thread when the run ends without asking it to stop, before
    // the end is reported. Nothing does that afterwards.
    void endProcess();
#ifdef Q_OS_WIN
    bool verifyOpenVpnPeer();
#endif
    void funcConnectToOpenVPN(const boost::system::error_code& err);
    void handleRead(const boost::system::error_code& err, size_t bytes_transferred);
    void funcDisconnect();
    // The only place that sends "hold release" (see stopAtRestartPause()).
    void sendHoldRelease(boost::system::error_code &write_error);
    void stopAtRestartPause(boost::system::error_code &write_error);

    void checkErrorAndContinue(boost::system::error_code &write_error, bool bWithAsyncReadCall);
    void emitAuthErrorAndSigTerm(boost::system::error_code &write_error);
    void continueWithUsernameAndPassword(const QString &username, const QString &password);
    void continueWithPassword(const QString &password);
    void continueWithPrivKeyPassword(const QString &password);
    void continueWithUsernameImpl();
    void continueWithPasswordImpl();
    void continueWithPrivKeyPasswordImpl();

    static QString sanitizeString(const QString &s);
    static QString redactManagementLine(const QString &line);

    bool parsePushReply(const QString &reply, AdapterGatewayInfo &outConnectionAdapterInfo, bool &outRedirectDefaultGateway);
    bool parseDeviceOpenedReply(const QString &reply, QString &outDeviceName);
    bool parseConnectedSuccessReply(const QString &reply, QString &outRemoteIp);
};
