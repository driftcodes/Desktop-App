#include "openvpnconnection.h"

#include <QHostAddress>
#include <QNetworkProxy>
#include <QRegularExpression>

#include <chrono>

#include "makeovpnfile.h"
#include "proxycredentialprompt.h"
#include "../../../../../../helper/common/protection_report.h"
#include "engine/proxy/proxycarriage.h"
#include "types/enums.h"
#include "types/global_consts.h"
#include "utils/crashhandler.h"
#include "utils/dns_utils/dnsserversconfiguration.h"
#include "utils/extraconfig.h"
#include "utils/log/categories.h"
#include "utils/networkingvalidation.h"
#include "utils/utils.h"
#include "utils/ws_assert.h"
#include "version/ws_version.h"

#ifdef Q_OS_WIN
    #include "engine/adapterutils_win.h"
    #include "utils/network_utils/network_utils_win.h"
    #include "utils/winutils.h"
#elif defined (Q_OS_LINUX)
    #include <sys/socket.h>
    #include "engine/helper/helper_posix.h"
    #include "engine/helper/helper_linux.h"
#elif defined (Q_OS_MACOS)
    #include <sys/types.h>
    #include <unistd.h>
    #include "engine/helper/helper_posix.h"
#endif


OpenVPNConnection::OpenVPNConnection(QObject *parent, Helper *helper, types::Protocol protocol, const OpenVpnSessionParams &sessionParams) :
    IConnection(parent, protocol), helper_(helper), sessionParams_(sessionParams),
    bStopThread_(false), runLoop_(std::make_unique<RunLoop>()),
    currentState_(STATUS_DISCONNECTED),
    privKeyPassword_("")
{
    capabilities_ = openVpnConnectorCapabilities();

    connect(&killControllerTimer_, &QTimer::timeout, this, &OpenVPNConnection::onKillControllerTimer);

    proxyProbeTimer_.setSingleShot(true);
    connect(&proxyProbeTimer_, &QTimer::timeout, this, [this]() {
        const QString reason = "no answer within " + QString::number(kProxyProbeTimeoutMs) + " ms";
        onProxyProbeSilentEnd(reason, true);
    });

    stunnelManager_ = new StunnelManager(this, helper);
    connect(stunnelManager_, &StunnelManager::stunnelStarted, this, &OpenVPNConnection::onWrapperStarted);

    wstunnelManager_ = new WstunnelManager(this, helper);
    connect(wstunnelManager_, &WstunnelManager::wstunnelStarted, this, &OpenVPNConnection::onWrapperStarted);
}

OpenVPNConnection::~OpenVPNConnection()
{
    // Nobody listens to a connector being deleted.
    blockSignals(true);
    endRun();
    // Backstop for a connector deleted without teardown(); killProcess is a no-op if nothing was spawned.
    stunnelManager_->killProcess();
    wstunnelManager_->killProcess();
}

void OpenVPNConnection::prepareImpl()
{
    routingPolicy_ = customconfigs::OvpnRoutingPolicy();
    if (descr_.connectionNodeType == CONNECTION_NODE_CUSTOM_CONFIG) {
        isCustomConfig_ = true;
        // Credentials for custom configs arrive through the user-input path when OpenVPN asks for them.
        username_.clear();
        password_.clear();

        config_ = descr_.openVpn.customConfig;
        if (!env_.primaryDnsServer.isEmpty()) {
            MakeOVPNFile::appendDnsOverride(config_, env_.primaryDnsServer);
        }
        if (areNamesProtected()) {
            config_ = customconfigs::withoutPushedNames(config_);
        }
        routingPolicy_ = customconfigs::analyzeOvpnRouting(config_);
        isFullIpv4Tunnel_ = routingPolicy_.sendsAllIpv4ThroughTunnel(QStringList());
        if (isProxyForwarded() && isLoopbackProxy()) {
            MakeOVPNFile::removeAutolocalForLoopbackProxy(config_);
        }
        if (refuseNamesInConfig()) {
            return;
        }
        finishPrepare();
        return;
    }

    isCustomConfig_ = false;
    if (descr_.connectionNodeType == CONNECTION_NODE_STATIC_IPS) {
        username_ = descr_.staticIps.credentials.username();
        password_ = descr_.staticIps.credentials.password();
    } else {
        username_ = sessionParams_.serverCredentials.username();
        password_ = sessionParams_.serverCredentials.password();
    }

    int mss = 0;
    if (!env_.packetSize.isAutomatic) {
        bool advParamsOpenVpnExists = false;
        int openVpnOffset = ExtraConfig::instance().getMtuOffsetOpenVpn(advParamsOpenVpnExists);
        if (!advParamsOpenVpnExists) {
            openVpnOffset = MTU_OFFSET_OPENVPN;
        }

        mss = env_.packetSize.mtu - openVpnOffset;

        if (mss <= 0) {
            mss = 0;
            qCInfo(LOG_PACKET_SIZE) << "Using default MSS - OpenVpn ConnectionManager MSS too low: " << mss;
        } else {
            qCInfo(LOG_PACKET_SIZE) << "OpenVpn connection MSS: " << mss;
        }
    } else {
        qCInfo(LOG_PACKET_SIZE) << "Packet size mode auto - using default MSS (ConnectionManager)";
    }

    uint localPort = 0;
    if (descr_.protocol.isStunnelOrWStunnelProtocol()) {
        if (descr_.protocol == types::Protocol::STUNNEL) {
            localPort = stunnelManager_->getPort();
        } else {
            localPort = wstunnelManager_->getPort();
        }
    }

    MakeOVPNFile makeOVPNFile;
    const bool bOvpnSuccess = makeOVPNFile.generate(
        sessionParams_.ovpnConfig, descr_.ip, descr_.protocol, descr_.port, localPort, mss,
        QString::fromStdString(env_.defaultAdapterInfo.gatewayV4().toString()), descr_.verifyX509name,
        env_.primaryDnsServer, !sessionParams_.amneziawgPreset.isEmpty() || sessionParams_.isAntiCensorship,
        sessionParams_.amneziawgPreset);
    if (!bOvpnSuccess) {
        qCCritical(LOG_CONNECTION) << "Failed create ovpn config";
        emit prepareFailed(ConnectError::kLocalProcessLaunchFailure);
        return;
    }
    config_ = makeOVPNFile.config();
    if (areNamesProtected()) {
        config_ = customconfigs::withoutPushedNames(config_);
    }
    if (refuseNamesInConfig()) {
        return;
    }
    routingPolicy_ = customconfigs::analyzeOvpnRouting(config_);
    isFullIpv4Tunnel_ = routingPolicy_.sendsAllIpv4ThroughTunnel(QStringList());
    if (isProxyForwarded() && isLoopbackProxy()) {
        MakeOVPNFile::removeAutolocalForLoopbackProxy(config_);
    }

    if (descr_.protocol == types::Protocol::STUNNEL) {
        if (!stunnelManager_->runProcess(descr_.ip, descr_.port,
                                         ExtraConfig::instance().getStealthExtraTLSPadding() || !sessionParams_.amneziawgPreset.isEmpty(),
                                         sessionParams_.customSni)) {
            emit prepareFailed(ConnectError::kLocalProcessLaunchFailure);
        }
        // prepared() is emitted from onWrapperStarted once the wrapper is up.
        return;
    } else if (descr_.protocol == types::Protocol::WSTUNNEL) {
        if (!wstunnelManager_->runProcess(descr_.ip, descr_.port, sessionParams_.customSni)) {
            emit prepareFailed(ConnectError::kLocalProcessLaunchFailure);
        }
        return;
    }

    finishPrepare();
}

bool OpenVPNConnection::isProxyForwarded() const
{
    if (sessionParams_.isEmergencyConnect) {
        return false;
    }
    // OpenVPN TCP through HTTP or SOCKS5; OpenVPN UDP through SOCKS5 when that is enabled for this
    // request (the same decision ConnectionManager's gate and the attempt walk use).
    return proxy_carriage::canCarry(sessionParams_.proxySettings.option(), descr_.protocol, sessionParams_.isSocksUdpEnabled,
                                    proxy_carriage::isIpv4Address(sessionParams_.proxySettings.address()));
}

bool OpenVPNConnection::isSocksUdpNoResponseLine(const QString &logLine)
{
    // OpenVPN ssl.c: "TLS Error: TLS key negotiation failed to occur within %d seconds (check your
    // network connectivity)", logged when no TLS packet came back in time (then "TLS handshake failed").
    return logLine.contains("TLS key negotiation failed to occur", Qt::CaseInsensitive);
}

bool OpenVPNConnection::parseSocksUdpRelayLine(const QString &logLine, QString &outIp, uint &outPort)
{
    // socks.c: ">LOG:<time>,<flags>,SOCKS proxy wants us to send UDP to [AF_INET]<ip>:<port>". The whole line:
    // text a server sends is logged too, but never as a message of its own in this form.
    static const QRegularExpression re(QStringLiteral(
        "^>LOG:\\d+,[A-Za-z]*,SOCKS proxy wants us to send UDP to \\[AF_INET\\](\\d{1,3}(?:\\.\\d{1,3}){3}):(\\d{1,5})$"));
    const QRegularExpressionMatch match = re.match(logLine);
    if (!match.hasMatch()) {
        return false;
    }
    const QHostAddress ip(match.captured(1));
    const uint port = match.captured(2).toUInt();
    if (ip.isNull() || port == 0 || port > 65535) {
        return false;
    }
    outIp = ip.toString();
    outPort = port;
    return true;
}

bool OpenVPNConnection::isSocksUdpForwarded() const
{
    return isProxyForwarded() && descr_.protocol == types::Protocol::OPENVPN_UDP;
}

bool OpenVPNConnection::areNamesProtected() const
{
    return !sessionParams_.isEmergencyConnect && (isProxyForwarded() || DnsServersConfiguration::instance().isEncryptedSelected());
}

// Only the advanced parameters can still bring one in (an imported profile's were looked up). OpenVPN would look it
// up in plain DNS, outside the proxy; a TCP server's name the proxy would, and dial an address nobody checked.
bool OpenVPNConnection::refuseNamesInConfig()
{
    if (!areNamesProtected()) {
        return false;
    }
    const customconfigs::OvpnRoutingNames names = customconfigs::routingNames(config_);
    if (!customconfigs::hasHostnameRemote(config_) && names.routeNames.isEmpty() && names.unsupportedLine.isEmpty()) {
        return false;
    }
    qCWarning(LOG_CONNECTION) << "The OpenVPN configuration has a hostname in a remote, route or local line (advanced parameters?)."
                                 " Refused with a proxy or an encrypted App Internal DNS; use an IP address";
    emit prepareFailed(ConnectError::kHostnameNotAllowed);
    return true;
}

void OpenVPNConnection::reportPushedName(const QString &option)
{
    // OpenVPN looks nothing up (withoutPushedNames()) and would connect without that route.
    if (isPushedNameReported_) {
        return;
    }
    isPushedNameReported_ = true;
    qCCritical(LOG_CONNECTION) << "The VPN server sent an option with a hostname, which is not looked up here:" << option;
    emit error(ConnectError::kHostnameNotAllowed);
}

bool OpenVPNConnection::isLoopbackProxy() const
{
    return QHostAddress(sessionParams_.proxySettings.address()).isLoopback();
}

void OpenVPNConnection::finishPrepare()
{
    if (!isProxyForwarded()) {
        emit prepared();
        return;
    }

    closeProxyProbe();

    const QString address = sessionParams_.proxySettings.address();
    const quint16 port = static_cast<quint16>(sessionParams_.proxySettings.getPort());
    const bool isSocks = sessionParams_.proxySettings.option() == PROXY_OPTION_SOCKS;
    qCInfo(LOG_CONNECTION) << "Checking that the proxy at" << address << "port" << port << "accepts connections"
                           << (isSocks ? "and the SOCKS5 handshake" : "");

    if (isSocks) {
        // The same single method (and credentials) OpenVPN will use; see socks5handshake.h. For OpenVPN
        // UDP also a UDP association, whose relay must be usable the way OpenVPN requires.
        socksHandshake_ = std::make_unique<socks5::Handshake>(sessionParams_.proxySettings.getUsername().toStdString(),
                                                              sessionParams_.proxySettings.getPassword().toStdString(),
                                                              isSocksUdpForwarded());
    }

    QTcpSocket *socket = new QTcpSocket(this);
    // Probe the proxy itself, never through an application-wide proxy.
    socket->setProxy(QNetworkProxy::NoProxy);
    proxyProbeSocket_ = socket;
    connect(socket, &QTcpSocket::connected, this, [this, socket]() {
        if (socket != proxyProbeSocket_) {
            return;
        }
        isProxyProbeConnected_ = true;
        if (!socksHandshake_) {
            onProxyProbeFinished(ConnectError::kNoError, QString());
            return;
        }
        const socks5::Bytes greeting = socksHandshake_->start();
        socket->write(reinterpret_cast<const char *>(greeting.data()), static_cast<qint64>(greeting.size()));
    });
    connect(socket, &QTcpSocket::readyRead, this, [this, socket]() {
        if (socket == proxyProbeSocket_) {
            onSocksProbeData(socket);
        }
    });
    connect(socket, &QAbstractSocket::errorOccurred, this, [this, socket](QAbstractSocket::SocketError) {
        if (socket == proxyProbeSocket_) {
            // Closed or reset after connecting: during the greeting or login the proxy refused the
            // handshake; while the UDP association was awaited it cannot carry UDP.
            onProxyProbeSilentEnd(socket->errorString(), false);
        }
    });
    proxyProbeTimer_.start(kProxyProbeTimeoutMs);
    socket->connectToHost(QHostAddress(address), port);
}

void OpenVPNConnection::onSocksProbeData(QTcpSocket *socket)
{
    if (!socksHandshake_ || socksHandshake_->isDone()) {
        return;
    }
    const QByteArray data = socket->readAll();
    const socks5::Bytes reply = socksHandshake_->onReceived(socks5::Bytes(data.begin(), data.end()));
    if (!reply.empty()) {
        socket->write(reinterpret_cast<const char *>(reply.data()), static_cast<qint64>(reply.size()));
    }
    if (!socksHandshake_->isDone()) {
        return;
    }
    const socks5::Outcome outcome = socksHandshake_->outcome();
    if (outcome == socks5::Outcome::kOk) {
        if (isSocksUdpForwarded()) {
            const socks5::UdpRelay relay = socksHandshake_->udpRelay();
            // OpenVPN asks for its own association (its relay port may differ) and logs
            // "SOCKS proxy wants us to send UDP to <addr>".
            qCInfo(LOG_CONNECTION) << "The SOCKS5 proxy offers a UDP relay at"
                                   << QHostAddress(relay.ipv4).toString() + ":" + QString::number(relay.port);
            // A clue, not a decision: this probe's association is not OpenVPN's (it asks for its own),
            // so nothing is skipped or changed here.
            if (QHostAddress(sessionParams_.proxySettings.address()).isLoopback() && !QHostAddress(relay.ipv4).isLoopback()) {
                qCWarning(LOG_CONNECTION) << "The local SOCKS5 proxy offered a relay on a non-loopback address. With Exclusive"
                                             " split tunneling this can mean the proxy program is excluded as an app, which keeps"
                                             " OpenVPN UDP through it from working.";
            }
            // TODO(fork, phase 3 firewall permit), parked: the VM test (docs/fork-handoff.md 11.3) found the
            // relay on 127.0.0.1, covered by the localhost permit, whenever the proxy program is not an
            // excluded app; when it is, its UDP is broken by the split-tunnel bind redirect and a permit
            // would not help. If ever needed: windscribeopenvpn.exe only, outbound UDP IPv4, loopback-
            // flagged, ALE_AUTH_CONNECT_V4, only during a SOCKS UDP session, removed with it.
        }
        onProxyProbeFinished(ConnectError::kNoError, QString());
    } else if (outcome == socks5::Outcome::kUdpRefused || outcome == socks5::Outcome::kUdpRelayUnusable) {
        onProxyProbeFinished(ConnectError::kSocksUdpUnavailable, QString::fromLatin1(socks5::toString(outcome)),
                             socksHandshake_->isTemporaryFailure());
    } else {
        onProxyProbeFinished(ConnectError::kProxyHandshakeFailed, QString::fromLatin1(socks5::toString(outcome)));
    }
}

void OpenVPNConnection::onProxyProbeSilentEnd(const QString &reason, bool isTimeout)
{
    onProxyProbeFinished(probeSilentEndError(), reason,
                         socks5::isTemporarySilentEnd(isProxyProbeConnected_, socksHandshake_.get(), isTimeout));
}

ConnectError OpenVPNConnection::probeSilentEndError() const
{
    switch (socks5::silentEnd(isProxyProbeConnected_, socksHandshake_.get())) {
    case socks5::SilentEnd::kUnreachable:
        return ConnectError::kProxyUnreachable;
    case socks5::SilentEnd::kHandshakeFailed:
        return ConnectError::kProxyHandshakeFailed;
    case socks5::SilentEnd::kUdpUnavailable:
        // ConnectionManager moves on to OpenVPN TCP when the walk has it
        return ConnectError::kSocksUdpUnavailable;
    }
    return ConnectError::kProxyUnreachable;
}

void OpenVPNConnection::closeProxyProbe()
{
    proxyProbeTimer_.stop();
    if (proxyProbeSocket_) {
        // deleteLater: this may run inside one of the socket's own signals.
        proxyProbeSocket_->disconnect(this);
        proxyProbeSocket_->abort();
        proxyProbeSocket_->deleteLater();
        proxyProbeSocket_.clear();
    }
    socksHandshake_.reset();
    isProxyProbeConnected_ = false;
}

void OpenVPNConnection::onProxyProbeFinished(ConnectError err, const QString &reason, bool isTemporary)
{
    isProxyFailureTemporary_ = isTemporary;
    // The probe connection is closed before OpenVPN starts.
    closeProxyProbe();

    if (err == ConnectError::kNoError) {
        qCInfo(LOG_CONNECTION) << "Proxy accepted the connection; launching OpenVPN through it";
        emit prepared();
    } else if (err == ConnectError::kProxyHandshakeFailed) {
        qCWarning(LOG_CONNECTION) << "The proxy at" << sessionParams_.proxySettings.address() << "port"
                                  << sessionParams_.proxySettings.getPort() << "refused the SOCKS5 handshake:" << reason;
        emit prepareFailed(ConnectError::kProxyHandshakeFailed);
    } else if (err == ConnectError::kSocksUdpUnavailable) {
        qCWarning(LOG_CONNECTION) << "The SOCKS5 proxy at" << sessionParams_.proxySettings.address() << "port"
                                  << sessionParams_.proxySettings.getPort() << "cannot carry OpenVPN UDP:" << reason;
        emit prepareFailed(ConnectError::kSocksUdpUnavailable);
    } else {
        qCWarning(LOG_CONNECTION) << "The proxy at" << sessionParams_.proxySettings.address() << "port"
                                  << sessionParams_.proxySettings.getPort() << "is not reachable:" << reason;
        emit prepareFailed(ConnectError::kProxyUnreachable);
    }
}

void OpenVPNConnection::teardown()
{
    closeProxyProbe();

#ifdef Q_OS_MACOS
    if (isDialed_) {
        helper_->deleteRoute(descr_.ip, 32, QString::fromStdString(env_.defaultAdapterInfo.gatewayV4().toString()));
        isDialed_ = false;
    }
#endif
    stunnelManager_->killProcess();
    wstunnelManager_->killProcess();
}

void OpenVPNConnection::onWrapperStarted()
{
    emit prepared();
}

void OpenVPNConnection::startConnect()
{
    WS_ASSERT(getCurrentState() == STATUS_DISCONNECTED);

    qCDebug(LOG_CONNECTION) << "connectOVPN";

    bStopThread_ = true;
    endRun();
    runLoop_ = std::make_unique<RunLoop>();
    bStopThread_ = false;
    isKillRequested_ = false;
    // Whatever the previous run queued or started for its own process ends here.
    ++runNumber_;
    killControllerTimer_.stop();

    setCurrentState(STATUS_CONNECTING);
    // The connection state (config, credentials, proxy) was populated by prepare().
    pushedOptions_.clear();
    isPushedNameReported_ = false;
    isFullIpv4Tunnel_ = routingPolicy_.sendsAllIpv4ThroughTunnel(QStringList());
    isDialed_ = true;

    stateVariables_.reset();
    isAwaitingServerAnswer_ = false;
    connectionAdapterInfo_.clear();
    start(LowPriority);
}

void OpenVPNConnection::startDisconnect()
{
    bool isEnded = false;
    {
        std::lock_guard<std::mutex> lock(runEndMutex_);
        isEnded = isDisconnected();
        if (!isEnded) {
            bStopThread_ = true;
        }
    }
    if (isEnded)
    {
        emit disconnected();
    }
    else
    {
        if (!killControllerTimer_.isActive())
        {
            killControllerTimer_.start(KILL_TIMEOUT);
        }

        boost::asio::post(runLoop_->io, boost::bind( &OpenVPNConnection::funcDisconnect, this));
    }
}

void OpenVPNConnection::waitForDisconnect()
{
    // ConnectionManager polls this without an event loop while the computer goes to sleep, so the kill timer
    // cannot fire: a process that ignores the stop is ended here once its time is up.
    if (killControllerTimer_.isActive() && killControllerTimer_.remainingTime() == 0) {
        onKillControllerTimer();
    }
}

void OpenVPNConnection::endRun()
{
    if (isRunning() && !isDisconnected()) {
        // Deleted before the run ended (ConnectionManager::blockingDisconnect gave up waiting): the process is
        // asked to stop and gets the rest of the kill timer's time, which cannot fire while this thread waits.
        startDisconnect();
        if (!wait(QDeadlineTimer(qBound(0, killControllerTimer_.remainingTime(), KILL_TIMEOUT)))) {
            onKillControllerTimer();
        }
    }
    // The loop is stopped or has nothing left to do; what remains is the run's cleanup with the helper, whose
    // calls are bounded by the helper backend.
    wait();
    discardRunLoop();
}

void OpenVPNConnection::discardRunLoop()
{
    // In this order: the socket's pending operations use the loop and the buffer.
    stateVariables_.socket.reset();
    runLoop_.reset();
    stateVariables_.buffer.reset();
}

bool OpenVPNConnection::isDisconnected() const
{
    return getCurrentState() == STATUS_DISCONNECTED;
}

bool OpenVPNConnection::isAllowFirewallAfterConnectionRuntime() const
{
    // The config's own redirect-gateway or 0.0.0.0/1 + 128.0.0.0/1 routes count as well as what the
    // server pushed and the config lets through (route-nopull / pull-filter), with OpenVPN's rules.
    return isFullIpv4Tunnel_;
}

void OpenVPNConnection::continueWithUserInput(const UserInputResponse &response)
{
    if (const auto *usernameResponse = std::get_if<UsernameResponse>(&response)) {
        continueWithUsernameAndPassword(usernameResponse->username, usernameResponse->password);
    } else if (const auto *passwordResponse = std::get_if<PasswordResponse>(&response)) {
        continueWithPassword(passwordResponse->password);
    } else if (const auto *privKeyPasswordResponse = std::get_if<PrivKeyPasswordResponse>(&response)) {
        continueWithPrivKeyPassword(privKeyPasswordResponse->password);
    }
    // A response meant for another attempt's connector (e.g. a stale reply answered after a
    // reconnect changed the protocol) is silently ignored.
}

void OpenVPNConnection::continueWithUsernameAndPassword(const QString &username, const QString &password)
{
    username_ = username;
    password_ = password;
    boost::asio::post(runLoop_->io, boost::bind( &OpenVPNConnection::continueWithUsernameImpl, this));
}

void OpenVPNConnection::continueWithPassword(const QString &password)
{
    password_ = password;
    boost::asio::post(runLoop_->io, boost::bind( &OpenVPNConnection::continueWithPasswordImpl, this));
}

void OpenVPNConnection::continueWithPrivKeyPassword(const QString &password)
{
    privKeyPassword_ = password;
    boost::asio::post(runLoop_->io, boost::bind( &OpenVPNConnection::continueWithPrivKeyPasswordImpl, this));
}

void OpenVPNConnection::setCurrentState(CONNECTION_STATUS state)
{
    currentState_ = state;
}

void OpenVPNConnection::setCurrentStateAndEmitDisconnected(OpenVPNConnection::CONNECTION_STATUS state)
{
    WS_ASSERT(state == STATUS_DISCONNECTED);
    if (reportRunEnded()) {
        disarmKillTimer();
        emit disconnected();
    }
}

bool OpenVPNConnection::advanceState(CONNECTION_STATUS state)
{
    CONNECTION_STATUS current = currentState_.load();
    while (current != STATUS_DISCONNECTED) {
        if (currentState_.compare_exchange_weak(current, state)) {
            return true;
        }
    }
    return false;
}

bool OpenVPNConnection::reportRunEnded(bool *isStopRequested)
{
    {
        std::lock_guard<std::mutex> lock(runEndMutex_);
        if (currentState_.exchange(STATUS_DISCONNECTED) == STATUS_DISCONNECTED) {
            return false;
        }
        if (isStopRequested) {
            *isStopRequested = bStopThread_;
        }
    }
    // From either thread. The connection thread finishes the handler it is in and leaves the loop.
    runLoop_->io.stop();
    return true;
}

void OpenVPNConnection::armKillTimer()
{
    QMetaObject::invokeMethod(this, [this, run = runNumber_.load()]() {
        if (run == runNumber_ && !isDisconnected() && !killControllerTimer_.isActive()) {
            killControllerTimer_.start(KILL_TIMEOUT);
        }
    }, Qt::QueuedConnection);
}

void OpenVPNConnection::disarmKillTimer()
{
    QMetaObject::invokeMethod(this, [this, run = runNumber_.load()]() {
        if (run == runNumber_) {
            killControllerTimer_.stop();
        }
    }, Qt::QueuedConnection);
}

void OpenVPNConnection::setCurrentStateAndEmitError(OpenVPNConnection::CONNECTION_STATUS state, ConnectError err)
{
    WS_ASSERT(state == STATUS_DISCONNECTED);
    bool isStopRequested = false;
    if (!reportRunEnded(&isStopRequested)) {
        return;
    }
    if (isStopRequested) {
        qCInfo(LOG_CONNECTION) << "The connection was asked to stop while it failed, error =" << static_cast<int>(err);
        disarmKillTimer();
        emit disconnected();
        return;
    }
    emit error(err);
}

QString OpenVPNConnection::takeConnectErrorDetail()
{
    QString detail;
    detail.swap(connectErrorDetail_);
    return detail;
}

OpenVPNConnection::CONNECTION_STATUS OpenVPNConnection::getCurrentState() const
{
    return currentState_.load();
}

ConnectError OpenVPNConnection::launchFailureError() const
{
    // A custom config the daemon rejected carries the fatal line. An official config keeps the
    // launch-failure code: the custom-config dialog switches the selected location.
    if (isCustomConfig_ && !connectErrorDetail_.isEmpty()) {
        return ConnectError::kCustomConfigInvalid;
    }
    return ConnectError::kLocalProcessLaunchFailure;
}

bool OpenVPNConnection::runOpenVPN()
{
    QString httpProxy, socksProxy;
    unsigned int httpPort = 0, socksPort = 0;
    // OpenVPN offers the SOCKS proxy one method: username/password only when one is set (it then
    // asks for it over the management interface), otherwise no authentication.
    bool socksAuth = false;

    // OpenVPN uses an HTTP proxy for TCP only, a SOCKS5 proxy for TCP and UDP. Only send the proxy to the
    // helper when this attempt goes through it (isProxyForwarded: OpenVPN UDP only through SOCKS5 and
    // only when enabled). Imported (custom) configs use the proxy too; the emergency session never does.
    if (isProxyForwarded()) {
        if (sessionParams_.proxySettings.option() == PROXY_OPTION_HTTP) {
            httpProxy = sessionParams_.proxySettings.address();
            httpPort = sessionParams_.proxySettings.getPort();
        } else if (sessionParams_.proxySettings.option() == PROXY_OPTION_SOCKS) {
            socksProxy = sessionParams_.proxySettings.address();
            socksPort = sessionParams_.proxySettings.getPort();
            socksAuth = !sessionParams_.proxySettings.getUsername().isEmpty();
        } else if (sessionParams_.proxySettings.option() == PROXY_OPTION_AUTODETECT) {
            WS_ASSERT(false);
        }
    }

    qCInfo(LOG_CONNECTION) << "OpenVPN version:" << WS_OPENVPN_VERSION;

#ifdef Q_OS_WIN
    // OpenVPN selects its own management port; the helper reports the resolved port and the OpenVPN
    // PID so we can verify the management peer once connected.
    unsigned int port = 0;
    unsigned long pid = 0;
    // Review of d0b6d0ab, finding 2: a stop seen after the helper's cleanup sends no launch.
    const bool ok = helper_->executeOpenVPN(config_, httpProxy, httpPort, socksProxy, socksPort, socksAuth, isSocksUdpForwarded(),
                                            port, pid, connectErrorDetail_, isLaunchAnswered_, [this]() { return bStopThread_.load(); });
    if (ok) {
        stateVariables_.openVpnPort = port;
        stateVariables_.openVpnPid = pid;
    }
    return ok;
#else
    // On POSIX the management interface is a root-owned unix domain socket (fixed path); no port.
    return helper_->executeOpenVPN(config_, httpProxy, httpPort, socksProxy, socksPort, socksAuth, isSocksUdpForwarded(),
                                   connectErrorDetail_);
#endif
}

void OpenVPNConnection::run()
{
    BIND_CRASH_HANDLER_FOR_THREAD();
    isEndedByHelperRecovery_ = false;
    isResetBeforeServerAnswer_ = false;
#ifdef Q_OS_WIN
    // NOTE: The emergency connect OpenVPN server is old-old and generates data packets not supported by the DCO driver.
    // DCO cannot carry OpenVPN's proxy support, so a proxied attempt always uses the regular adapter.
    const bool useDCODriver = !isCustomConfig_ && !sessionParams_.isEmergencyConnect && ExtraConfig::instance().useOpenVpnDCO() && !isProxyForwarded();
    const auto adapterSetup = helper_->createOpenVpnAdapter(useDCODriver);
    const bool adapterCreated = adapterSetup == protection_report::AdapterSetup::kCreated;
    isAdapterSetupUnanswered_ = adapterSetup == protection_report::AdapterSetup::kHelperRecovering;
    // A proxied session's DNS leak filter is owned by the engine (Engine::updateProxiedDnsLeakProtection),
    // which keeps it on from connect to final disconnect, including between OpenVPN processes.
    // Without a proxy this connection installs its own and does not start without it: the rules left
    // in place could be the engine's from a proxied session (which let Windscribe and excluded apps
    // reach the adapters' DNS servers) or none.
    bool isDnsLeakFilterInPlace = true;
    if (!isProxyForwarded()) {
        isDnsLeakFilterInPlace = isDnsLeakFilterInstalled(helper_->enableDnsLeaksProtection());
    }
#elif defined (Q_OS_LINUX)
    // NOTE: The emergency connect OpenVPN server is old-old and generates data packets not supported by the DCO driver.
    // DCO cannot carry OpenVPN's proxy support, so a proxied attempt (custom configs included) disables it.
    const bool useDCODriver = !sessionParams_.isEmergencyConnect && ExtraConfig::instance().useOpenVpnDCO() &&
                              !isProxyForwarded();
    helper_->setOpenVpnDcoMode(useDCODriver);
#endif

#ifdef Q_OS_WIN
    if (!adapterCreated) {
        // Fail through the io_context instead of returning, so the teardown below still runs and
        // removes anything tapctl may have half-created.
        boost::asio::post(runLoop_->io, boost::bind(&OpenVPNConnection::funcFailAdapterSetup, this));
    } else if (!isDnsLeakFilterInPlace) {
        boost::asio::post(runLoop_->io, boost::bind(&OpenVPNConnection::funcFailDnsLeakFilter, this));
    } else {
        boost::asio::post(runLoop_->io, boost::bind(&OpenVPNConnection::funcRunOpenVPN, this));
    }
#else
    boost::asio::post(runLoop_->io, boost::bind( &OpenVPNConnection::funcRunOpenVPN, this));
#endif
    runLoop_->io.run();
    // The run is over: OpenVPN's end of the management connection sees it close now.
    stateVariables_.socket.reset();
    isAwaitingServerAnswer_ = false;

#ifdef Q_OS_WIN
    if (!isProxyForwarded()) {
        helper_->disableDnsLeaksProtection();
    }
    helper_->removeOpenVpnAdapter();
    // This prevents the adapter/network number from increasing on each connection.
    helper_->removeAppNetworkProfiles();
#endif
}

void OpenVPNConnection::onKillControllerTimer()
{
    if (isDisconnected()) {
        // This run has ended (its stop of the timer is still queued). The helper's kill ends whatever OpenVPN
        // it runs, which may be a newer connector's by now.
        killControllerTimer_.stop();
        return;
    }
    killControllerTimer_.stop();
    if (isKillRequested_.exchange(true)) {
        return;  // endProcess() is sending it, and the end is reported after it
    }
    qCInfo(LOG_CONNECTION) << "openvpn process not finished after " << KILL_TIMEOUT << "ms";
    qCInfo(LOG_CONNECTION) << "kill the openvpn process";
#ifdef Q_OS_WIN
    helper_->executeTaskKill(kTargetOpenVpn);
#else
    Helper_posix *helper_posix = dynamic_cast<Helper_posix *>(helper_);
    helper_posix->executeTaskKill(kTargetOpenVpn);
#endif

    // Also when the kill was not confirmed: the connection thread must not wait for a process that may never
    // close its management connection. The next launch ends that process first (the helper's launch outcome).
    setCurrentStateAndEmitDisconnected(STATUS_DISCONNECTED);
}

void OpenVPNConnection::funcRunOpenVPN()
{
    stateVariables_.elapsedTimer.start();

    // run openvpn process. On Windows this also populates stateVariables_.openVpnPort/openVpnPid
    // (OpenVPN picks its own management port and the helper reports it back).
    // The helper sets the detail only when OpenVPN exited before binding its management socket and the
    // log has a fatal line (rejected directive, Options error). The same config fails the same way, so
    // the remaining attempts are skipped. An empty detail is a launch failure that may be transient, and
    // keeps two retries, 1 s apart.
    // Run #32, N2: a launch the helper did not answer is not retried here: the connector ends as a tunnel
    // loss, which the connection manager holds while the helper restarts and resumes once after the
    // confirmed restore (R3, R6a at 0.2 s).
    // Review of d0b6d0ab, finding 2: a stop is checked before every launch, including after the retry
    // delay, which a stop cuts short (protection_report::runLaunchAttempts).
    const auto end = protection_report::runLaunchAttempts(
        [this]() { return bStopThread_.load(); },
        [this]() {
            isLaunchAnswered_ = true;
            protection_report::LaunchTry attempt;
            attempt.isStarted = runOpenVPN();
            if (!attempt.isStarted) {
                qCDebug(LOG_CONNECTION) << "Can't run OpenVPN";
            }
            attempt.isAnswered = isLaunchAnswered_;
            attempt.hasFatalDetail = !connectErrorDetail_.isEmpty();
            return attempt;
        },
        [this]() {
            for (int waited = 0; waited < 1000 && !bStopThread_; waited += 50) {
                msleep(50);
            }
        },
        2);
    switch (end) {
    case protection_report::LaunchEnd::kStarted:
        break;
    case protection_report::LaunchEnd::kStopping:
        setCurrentStateAndEmitDisconnected(STATUS_DISCONNECTED);
        return;
    case protection_report::LaunchEnd::kHelperRecovering:
        qCWarning(LOG_CONNECTION) << "The OpenVPN launch got no answer from the helper (restarting or not restored yet); "
                                     "ending this attempt as a tunnel loss";
        isEndedByHelperRecovery_ = true;  // read with the disconnected event (review of 2a44341b, finding 2)
        setCurrentStateAndEmitDisconnected(STATUS_DISCONNECTED);
        return;
    case protection_report::LaunchEnd::kRejectedConfig:
        qCCritical(LOG_CONNECTION) << "OpenVPN failed to start due to a rejected directive or options error";
        setCurrentStateAndEmitError(STATUS_DISCONNECTED, launchFailureError());
        return;
    case protection_report::LaunchEnd::kGiveUp:
        qCCritical(LOG_CONNECTION) << "Can't run openvpn process";
        setCurrentStateAndEmitError(STATUS_DISCONNECTED, launchFailureError());
        return;
    }

#ifdef Q_OS_WIN
    qCInfo(LOG_CONNECTION) << "ran openvpn process, management port:" << stateVariables_.openVpnPort;
#else
    // POSIX using domain sockets, so no port to report..
    qCInfo(LOG_CONNECTION) << "ran openvpn process";
#endif

    if (isKillRequested_) {
        // The kill timer ended this run while the launch was under way; its kill may have come before the launch.
        qCInfo(LOG_CONNECTION) << "The connection ended during the launch; ending the OpenVPN it started";
        helper_->executeTaskKill(kTargetOpenVpn);
        return;
    }

    asyncConnectToManagementSocket();
}

#ifdef Q_OS_WIN
void OpenVPNConnection::funcFailAdapterSetup()
{
    if (bStopThread_) {
        setCurrentStateAndEmitDisconnected(STATUS_DISCONNECTED);
        return;
    }

    if (isAdapterSetupUnanswered_) {
        // Review of 2a44341b, finding 3: the helper did not answer (restarting, or refusing before this
        // client's restore): not a missing adapter. Ended as a helper-recovery loss, which the connection
        // manager holds and resumes once after the confirmed restore (as an unanswered launch).
        qCWarning(LOG_CONNECTION) << "The OpenVPN adapter creation got no answer from the helper (restarting or not "
                                     "restored yet); ending this attempt as a tunnel loss";
        isEndedByHelperRecovery_ = true;
        setCurrentStateAndEmitDisconnected(STATUS_DISCONNECTED);
        return;
    }
    qCCritical(LOG_CONNECTION) << "Could not create the OpenVPN adapter";
    setCurrentStateAndEmitError(STATUS_DISCONNECTED, ConnectError::kAdapterNotInstalled);
}

void OpenVPNConnection::funcFailDnsLeakFilter()
{
    if (bStopThread_) {
        setCurrentStateAndEmitDisconnected(STATUS_DISCONNECTED);
        return;
    }

    qCCritical(LOG_CONNECTION) << "Could not install the DNS leak filter; not starting OpenVPN";
    setCurrentStateAndEmitError(STATUS_DISCONNECTED, ConnectError::kDnsLeakProtectionFailed);
}
#endif

#ifdef Q_OS_WIN
void OpenVPNConnection::waitForAdapterReady(const boost::system::error_code &err)
{
    // Every path that supersedes this wait (a newer CONNECTED, RECONNECTING, a disconnect) cancels the
    // timer on this io_context thread; the checks below cover a completion already queued at that point.
    if (err || bStopThread_ || getCurrentState() != STATUS_CONNECTED) {
        return;
    }

    const bool isPreferred = NetworkUtils_win::isIpv4AddressPreferred(connectionAdapterInfo_.ifIndex(),
                                                                      connectionAdapterInfo_.adapterIpV4());
    if (!isPreferred && adapterReadyElapsed_.elapsed() < NetworkUtils_win::kAddressPreferredMaxWaitMs) {
        runLoop_->adapterReadyTimer.expires_after(std::chrono::milliseconds(NetworkUtils_win::kAddressPreferredPollMs));
        runLoop_->adapterReadyTimer.async_wait(boost::bind(&OpenVPNConnection::waitForAdapterReady, this, boost::asio::placeholders::error));
        return;
    }

    qCInfo(LOG_CONNECTION) << "OpenVPN adapter" << (isPreferred ? "address preferred" : "wait timed out")
                           << "after" << adapterReadyElapsed_.elapsed() << "ms";
    emit connected(connectionAdapterInfo_);
}
#endif

void OpenVPNConnection::asyncConnectToManagementSocket()
{
#ifdef Q_OS_WIN
    boost::asio::ip::tcp::endpoint endpoint;
    endpoint.port(stateVariables_.openVpnPort);
    endpoint.address(boost::asio::ip::make_address("127.0.0.1"));
#else
    boost::asio::local::stream_protocol::endpoint endpoint(managementSocketPath_);
#endif
    stateVariables_.socket.reset(new ManagementSocket(runLoop_->io));
    stateVariables_.socket->async_connect(endpoint, boost::bind(&OpenVPNConnection::funcConnectToOpenVPN, this,
                                                                boost::asio::placeholders::error));
}

#ifdef Q_OS_WIN
bool OpenVPNConnection::verifyOpenVpnPeer()
{
    if (!stateVariables_.socket) {
        return false;
    }

    boost::system::error_code ec;
    const auto localEp = stateVariables_.socket->local_endpoint(ec);
    if (ec) {
        qCCritical(LOG_CONNECTION) << "verifyOpenVpnPeer: local_endpoint failed:" << QString::fromStdString(ec.message());
        return false;
    }

    const quint16 localPort = localEp.port();                                          // engine end (E)
    const quint16 managementPort = static_cast<quint16>(stateVariables_.openVpnPort);  // OpenVPN end (P)

    // The OpenVPN-side connection entry has local port == management port (P) and remote port == our
    // local port (E). Its owning PID must match the PID the helper reported for the process it
    // spawned (whose binary the helper signature-verified before launch, and whose handle the helper
    // keeps open so the PID cannot be reused while OpenVPN runs).
    DWORD ownerPid = 0;
    if (!WinUtils::getTcpConnectionOwnerPid(managementPort, localPort, ownerPid)) {
        qCCritical(LOG_CONNECTION) << "verifyOpenVpnPeer: could not find owner PID for the management connection";
        return false;
    }

    if (stateVariables_.openVpnPid == 0 || ownerPid != stateVariables_.openVpnPid) {
        qCCritical(LOG_CONNECTION) << "verifyOpenVpnPeer: management peer PID mismatch, expected"
                                   << stateVariables_.openVpnPid << "got" << ownerPid;
        return false;
    }

    qCInfo(LOG_CONNECTION) << "OpenVPN management peer verified (pid" << ownerPid << ", port" << managementPort << ")";
    return true;
}
#endif

void OpenVPNConnection::funcConnectToOpenVPN(const boost::system::error_code& err)
{
    if (err.value() == 0) {
        // Before exchanging anything (credentials, control commands) over the management interface,
        // verify the peer is the genuine, helper-spawned OpenVPN. This defeats a local attacker that
        // grabbed/co-bound the management socket to impersonate OpenVPN and harvest credentials or
        // spoof connection state.
#ifdef Q_OS_WIN
        if (!verifyOpenVpnPeer())
        {
            qCCritical(LOG_CONNECTION) << "OpenVPN management peer verification failed; aborting connection";
            stateVariables_.socket.reset();
            endProcess();
            setCurrentStateAndEmitError(STATUS_DISCONNECTED, ConnectError::kLocalProcessNotResponding);
            return;
        }
#endif
        qCInfo(LOG_CONNECTION) << "Program connected to openvpn socket";
        if (!advanceState(STATUS_CONNECTED_TO_SOCKET)) {
            return;
        }
        stateVariables_.buffer.reset(new boost::asio::streambuf());
        boost::asio::async_read_until(*stateVariables_.socket, *stateVariables_.buffer, "\n",
                boost::bind(&OpenVPNConnection::handleRead, this,
                  boost::asio::placeholders::error, boost::asio::placeholders::bytes_transferred));

        if (bStopThread_)
        {
            funcDisconnect();
        }
    }
    else
    {
        stateVariables_.socket.reset();

        // Before the timeout: a stop is neither retried nor logged as one.
        if (bStopThread_) {
            qCInfo(LOG_CONNECTION) << "Stopped before the openvpn socket was reached";
            endProcess();
            setCurrentStateAndEmitDisconnected(STATUS_DISCONNECTED);
            return;
        }

        // check timeout
        if (stateVariables_.elapsedTimer.elapsed() > MAX_WAIT_OPENVPN_ON_START)
        {
            qCCritical(LOG_CONNECTION) << "Can't connect to openvpn socket during"
                                    << (MAX_WAIT_OPENVPN_ON_START/1000) << "secs";
            endProcess();
            setCurrentStateAndEmitError(STATUS_DISCONNECTED, ConnectError::kLocalProcessNotResponding);
            return;
        }

        // Back off before retrying. The connect can fail immediately (in particular a POSIX
        // unix-domain connect() while OpenVPN is still binding its socket), so re-arming with no
        // delay would busy-spin the io_context thread until the timeout above. Use an async timer
        // rather than a blocking sleep so the event loop stays responsive.
        runLoop_->connectRetryTimer.expires_after(std::chrono::milliseconds(MANAGEMENT_SOCKET_RETRY_DELAY_MS));
        runLoop_->connectRetryTimer.async_wait(boost::bind(&OpenVPNConnection::retryConnectToManagementSocket, this,
                                                           boost::asio::placeholders::error));
    }
}

void OpenVPNConnection::retryConnectToManagementSocket(const boost::system::error_code& err)
{
    // Timer cancelled (teardown) — do not re-arm the connect.
    if (err == boost::asio::error::operation_aborted) {
        return;
    }

    if (bStopThread_) {
        // Not left to the kill timer: this thread ends here, and the connector may be deleted before it fires.
        qCInfo(LOG_CONNECTION) << "Stopped before the openvpn socket was reached";
        endProcess();
        setCurrentStateAndEmitDisconnected(STATUS_DISCONNECTED);
        return;
    }

    asyncConnectToManagementSocket();
}

void OpenVPNConnection::endProcess()
{
    disarmKillTimer();
    if (isKillRequested_.exchange(true)) {
        return;  // by the kill timer, after this launch (funcRunOpenVPN())
    }
    // The run's end is reported after this kill, not before, so no newer process exists yet. A kill that is not
    // confirmed is repeated before the next launch (the helper's launch outcome).
    qCInfo(LOG_CONNECTION) << "ending the openvpn process";
    helper_->executeTaskKill(kTargetOpenVpn);
}

void OpenVPNConnection::handleRead(const boost::system::error_code &err, size_t bytes_transferred)
{
    Q_UNUSED(bytes_transferred);
    if (isDisconnected()) {
        return;  // this run's end was reported while the line was on its way
    }
    if (err.value() == 0)
    {
        std::istream is(stateVariables_.buffer.get());
        std::string resultLine;
        std::getline(is, resultLine);

        QString serverReply = QString::fromStdString(resultLine).trimmed();

        boost::system::error_code write_error;
        // skip log out BYTECOUNT
        if (!serverReply.contains(">BYTECOUNT:", Qt::CaseInsensitive))
        {
            qCInfo(LOG_OPENVPN) << redactManagementLine(serverReply);
        }
        if (serverReply.contains("HOLD:Waiting for hold release", Qt::CaseInsensitive))
        {
            if (isSocksUdpForwarded() && stateVariables_.isHoldReleased)
            {
                stopAtRestartPause(write_error);
            }
            else
            {
                boost::asio::write(*stateVariables_.socket, boost::asio::buffer("state on all\n"), boost::asio::transfer_all(), write_error);
            }
        }
        else if (serverReply.startsWith("END") && stateVariables_.bWasStateNotification)
        {
            boost::asio::write(*stateVariables_.socket, boost::asio::buffer("log on\n"), boost::asio::transfer_all(), write_error);
        }
        else if (serverReply.contains("SUCCESS: real-time state notification set to ON", Qt::CaseInsensitive))
        {
            stateVariables_.bWasStateNotification = true;
            stateVariables_.isAcceptSigTermCommand_ = true;
        }
        else if (serverReply.contains("SUCCESS: real-time log notification set to ON", Qt::CaseInsensitive))
        {
            boost::asio::write(*stateVariables_.socket, boost::asio::buffer("bytecount 1\n"), boost::asio::transfer_all(), write_error);
        }
        else if (serverReply.contains("SUCCESS: bytecount interval changed", Qt::CaseInsensitive))
        {
            sendHoldRelease(write_error);
        }
        else if (serverReply.contains("PASSWORD:Need 'Auth' username/password", Qt::CaseInsensitive))
        {
            if (!username_.isEmpty())
            {
                char message[1024];
                snprintf(message, 1024, "username \"Auth\" \"%s\"\n", sanitizeString(username_).toUtf8().data());
                boost::asio::write(*stateVariables_.socket, boost::asio::buffer(message,strlen(message)), boost::asio::transfer_all(), write_error);
            }
            else if (isCustomConfig_)
            {
                emit userInputRequired(UserInputType::Username);
            }
            else
            {
                // Only custom configs prompt for credentials; for API/static IP locations a missing one is an auth failure.
                emitAuthErrorAndSigTerm(write_error);
            }
        }
        else if (serverReply.contains("PASSWORD:Need 'Private Key' password", Qt::CaseInsensitive))
        {
            if (!privKeyPassword_.isEmpty())
            {
                char message[1024];
                snprintf(message, 1024, "password \"Private Key\" \"%s\"\n", sanitizeString(privKeyPassword_).toUtf8().data());
                boost::asio::write(*stateVariables_.socket, boost::asio::buffer(message,strlen(message)), boost::asio::transfer_all(), write_error);
            }
            else
            {
                emit userInputRequired(UserInputType::PrivKeyPassword);
            }
        }
        else if (const QByteArray proxyReply = proxy_credential_prompt::reply(serverReply, sessionParams_.proxySettings.getUsername(),
                                                                              sessionParams_.proxySettings.getPassword()).toUtf8();
                 !proxyReply.isEmpty())
        {
            // 'HTTP Proxy' or 'SOCKS Proxy' username, then password (never logged).
            boost::asio::write(*stateVariables_.socket, boost::asio::buffer(proxyReply.constData(), static_cast<size_t>(proxyReply.size())),
                               boost::asio::transfer_all(), write_error);
        }
        else if (serverReply.contains("'Auth' username entered, but not yet verified", Qt::CaseInsensitive))
        {
            if (!password_.isEmpty())
            {
                // See Command Parsing paragraph in management-notes.txt file of openvpn sources.
                // There are escaping rules for the openvpn password command.
                char message[1024];
                snprintf(message, 1024, "password \"Auth\" \"%s\"\n", sanitizeString(password_).toUtf8().data());
                boost::asio::write(*stateVariables_.socket, boost::asio::buffer(message, strlen(message)), boost::asio::transfer_all(), write_error);
            }
            else if (isCustomConfig_)
            {
                emit userInputRequired(UserInputType::Password);
            }
            else
            {
                // Only custom configs prompt for credentials; for API/static IP locations a missing one is an auth failure.
                emitAuthErrorAndSigTerm(write_error);
            }
        }
        else if (serverReply.contains("PASSWORD:Verification Failed: 'Auth'", Qt::CaseInsensitive))
        {
            emitAuthErrorAndSigTerm(write_error);
        }
        else if (serverReply.contains("FATAL:Error: private key password verification failed", Qt::CaseInsensitive))
        {
            emit error(ConnectError::kPrivKeyPasswordFailure);
            if (!stateVariables_.bSigTermSent)
            {
                boost::asio::write(*stateVariables_.socket, boost::asio::buffer("signal SIGTERM\n"), boost::asio::transfer_all(), write_error);
                stateVariables_.bSigTermSent = true;
            }
        }
        // OpenVPN 2.7 fails the dev-node lookup with "Adapter 'Windscribe' not found" (or
        // "TAP-Windows adapter '...' not found"); only the no-adapters-at-all fatal kept the 2.6 wording.
        else if ((serverReply.contains("There are no TAP-Windows", Qt::CaseInsensitive) &&
                  serverReply.contains("adapters on this system", Qt::CaseInsensitive)) ||
                 serverReply.contains(QRegularExpression("adapter '[^']*' not found", QRegularExpression::CaseInsensitiveOption)))
        {
            if (!stateVariables_.bTapErrorEmited)
            {
                emit error(ConnectError::kAdapterNotInstalled);
                stateVariables_.bTapErrorEmited = true;
                if (!stateVariables_.bSigTermSent)
                {
                    boost::asio::write(*stateVariables_.socket, boost::asio::buffer("signal SIGTERM\n"), boost::asio::transfer_all(), write_error);
                    stateVariables_.bSigTermSent = true;
                }
            }
        }
        else if (serverReply.startsWith(">BYTECOUNT:", Qt::CaseInsensitive))
        {
            QStringList pars = serverReply.split(":");
            if (pars.count() > 1)
            {
                QStringList pars2 = pars[1].split(",");
                if (pars2.count() == 2)
                {
                    quint64 l1 = pars2[0].toULongLong();
                    quint64 l2 = pars2[1].toULongLong();
                    if (stateVariables_.bFirstCalcStat)
                    {
                        stateVariables_.prevBytesRcved = l1;
                        stateVariables_.prevBytesXmited = l2;
                        emit statisticsUpdated(stateVariables_.prevBytesRcved, stateVariables_.prevBytesXmited, false);
                        stateVariables_.bFirstCalcStat = false;
                    }
                    else
                    {
                        emit statisticsUpdated(l1 - stateVariables_.prevBytesRcved, l2 - stateVariables_.prevBytesXmited, false);
                        stateVariables_.prevBytesRcved = l1;
                        stateVariables_.prevBytesXmited = l2;
                    }
                }
            }
        }
        else if (serverReply.startsWith(">STATE:", Qt::CaseInsensitive))
        {
            // >STATE:<time>,<name>,<detail>,... WAIT: connected, waiting for the server's first answer.
            const bool wasAwaitingServer = isAwaitingServerAnswer_;
            isAwaitingServerAnswer_ = serverReply.section(',', 1, 1) == "WAIT";
            if (serverReply.contains("CONNECTED,SUCCESS", Qt::CaseInsensitive))
            {
#ifdef Q_OS_WIN
                AdapterGatewayInfo vpnAdapter = AdapterUtils_win::getConnectedAdapterInfo(QString::fromWCharArray(kOpenVPNAdapterIdentifier));
                if (!vpnAdapter.isEmpty())
                {
                    if (connectionAdapterInfo_.adapterIpV4() != vpnAdapter.adapterIpV4())
                    {
                        qCCritical(LOG_CONNECTION) << "Error: Adapter IP detected from openvpn log not equal to the adapter IP from AdapterUtils_win::getConnectedAdapterInfo()";
                        WS_ASSERT(false);
                    }
                    connectionAdapterInfo_.setAdapterName(vpnAdapter.adapterName());
                    connectionAdapterInfo_.setDnsServers(vpnAdapter.dnsServers());
                    connectionAdapterInfo_.setIfIndex(vpnAdapter.ifIndex());
                }
                else
                {
                    qCCritical(LOG_CONNECTION) << "Can't detect connected VPN adapter";
                }
#endif

                QString remoteIp;
                if (parseConnectedSuccessReply(serverReply, remoteIp))
                {
                    connectionAdapterInfo_.setRemoteIp(types::IpAddress(remoteIp.toStdString()));
                }
                else
                {
                    qCCritical(LOG_CONNECTION) << "Can't parse CONNECTED,SUCCESS control message";
                }
                if (!advanceState(STATUS_CONNECTED)) {
                    return;
                }
#ifdef Q_OS_WIN
                runLoop_->adapterReadyTimer.cancel();
                adapterReadyElapsed_.start();
                waitForAdapterReady(boost::system::error_code());
#else
                emit connected(connectionAdapterInfo_);
#endif
            }
            else if (serverReply.contains("CONNECTED,ERROR", Qt::CaseInsensitive))
            {
                if (!advanceState(STATUS_CONNECTED)) {
                    return;
                }
                emit error(ConnectError::kTransientTunnelFailure);
            }
            else if (serverReply.contains("CONNECTED,ROUTE_ERROR", Qt::CaseInsensitive))
            {
                // The tunnel is up but OpenVPN could not install its routes, so traffic would not go
                // where the user expects. Without this branch the attempt waited for the connect
                // timeout, and a custom config (which has none) waited forever.
                qCCritical(LOG_CONNECTION) << "OpenVPN connected but could not add its routes (CONNECTED,ROUTE_ERROR)";
                if (!advanceState(STATUS_CONNECTED)) {
                    return;
                }
                emit error(ConnectError::kRouteSetupFailure);
            }
            else if (serverReply.contains("RECONNECTING", Qt::CaseInsensitive))
            {
                // The server pushes its options again on the next session.
                pushedOptions_.clear();
                isFullIpv4Tunnel_ = routingPolicy_.sendsAllIpv4ThroughTunnel(QStringList());
                stateVariables_.isAcceptSigTermCommand_ = false;
                stateVariables_.bWasStateNotification = false;
                if (!advanceState(STATUS_CONNECTED_TO_SOCKET)) {
                    return;
                }
#ifdef Q_OS_WIN
                runLoop_->adapterReadyTimer.cancel();
#endif
                if (isSocksUdpForwarded())
                {
                    // This process ends at its next pause (stopAtRestartPause()). Bounded from here, so that
                    // one that hangs before the pause ends too, and also after a wake, when ConnectionManager
                    // leaves the connector alone.
                    armKillTimer();
                }
                isResetBeforeServerAnswer_ = wasAwaitingServer && isProxyForwarded() &&
                                             descr_.protocol == types::Protocol::OPENVPN_TCP &&
                                             serverReply.section(',', 2, 2) == "connection-reset";
                emit reconnecting();
            }
        }
        else if (serverReply.startsWith(">LOG:", Qt::CaseInsensitive))
        {
            // Something answered: the server, or what is no OpenVPN server (OpenVPN then reports a reset too).
            if (serverReply.contains("TLS: Initial packet from") || serverReply.contains("Bad encapsulated packet length from peer"))
            {
                isAwaitingServerAnswer_ = false;
            }
            QString relayIp;
            uint relayPort = 0;
            if (isSocksUdpForwarded() && getCurrentState() != STATUS_CONNECTED && parseSocksUdpRelayLine(serverReply, relayIp, relayPort))
            {
                // Its own association, not the probe's: only now is the relay's port known.
                emit socksUdpRelayNegotiated(relayIp, relayPort);
            }
            bool bContainsUDPWord = serverReply.contains("UDP", Qt::CaseInsensitive);
            if (bContainsUDPWord && serverReply.contains("No buffer space available (WSAENOBUFS) (code=10055)", Qt::CaseInsensitive))
            {
                emit error(ConnectError::kTransientTunnelFailure);
            }
            else if (bContainsUDPWord && serverReply.contains("No Route to Host (WSAEHOSTUNREACH) (code=10065)", Qt::CaseInsensitive))
            {
                emit error(ConnectError::kTransientTunnelFailure);
            }
            else if (bContainsUDPWord && serverReply.contains("Can't assign requested address (code=49)", Qt::CaseInsensitive))
            {
                emit error(ConnectError::kTransientTunnelFailure);
            }
            else if (bContainsUDPWord && serverReply.contains("No buffer space available (code=55)", Qt::CaseInsensitive))
            {
                emit error(ConnectError::kTransientTunnelFailure);
            }
            else if (bContainsUDPWord && serverReply.contains("Network is down (code=50)", Qt::CaseInsensitive))
            {
                emit error(ConnectError::kTransientTunnelFailure);
            }
            else if (serverReply.contains("TCP:", Qt::CaseInsensitive) && serverReply.contains("failed", Qt::CaseInsensitive))
            {
                emit error(ConnectError::kTransientTunnelFailure);
            }
            else if (serverReply.contains("connect to [AF_INET]127.0.0.1", Qt::CaseInsensitive) &&
                     serverReply.contains("Connection refused", Qt::CaseInsensitive))
            {
                qCInfo(LOG_CONNECTION) << "Localhost proxy (stunnel/wstunnel) connection refused, force-killing OpenVPN immediately";
                endProcess();
                setCurrentStateAndEmitDisconnected(STATUS_DISCONNECTED);
                return;
            }
            else if (serverReply.contains("Initialization Sequence Completed With Errors", Qt::CaseInsensitive))
            {
                emit error(ConnectError::kTransientTunnelFailure);
            }
            else if (isSocksUdpForwarded() && getCurrentState() != STATUS_CONNECTED &&
                     isSocksUdpNoResponseLine(serverReply))
            {
                // OpenVPN UDP through the SOCKS5 relay got no answer from the server: the relay (or the
                // proxy's upstream) does not carry UDP. ConnectionManager moves on to OpenVPN TCP when the
                // walk or profile has it, else stops with the error.
                // Only the negotiation timeout counts: "TLS handshake failed" also follows certificate
                // and other TLS errors, which are not about UDP.
                qCWarning(LOG_CONNECTION) << "No answer from the server through the SOCKS5 proxy over UDP";
                emit error(ConnectError::kSocksUdpNoResponse);
            }
#if defined (Q_OS_MACOS)
            else if (serverReply.contains("Opened") && serverReply.contains("device"))
#elif defined (Q_OS_LINUX)
            else if (serverReply.contains("TUN/TAP device") || serverReply.contains("DCO device"))
#endif
#if defined (Q_OS_MACOS) || defined (Q_OS_LINUX)
            {
                QString deviceName;
                if (parseDeviceOpenedReply(serverReply, deviceName))
                {
                    connectionAdapterInfo_.setAdapterName(deviceName);
                }
            }
#endif
            else if (serverReply.contains("PUSH: Received control message:", Qt::CaseInsensitive))
            {
                bool isRedirectDefaultGateway = true;
                if (!parsePushReply(serverReply, connectionAdapterInfo_, isRedirectDefaultGateway))
                {
                    qCCritical(LOG_CONNECTION) << "Can't parse PUSH Received control message";
                }

                // A push can span several messages (push-continuation); judge them together with
                // the config, which may filter or override what the server sends.
                pushedOptions_ << customconfigs::pushReplyOptions(serverReply);
                isFullIpv4Tunnel_ = routingPolicy_.sendsAllIpv4ThroughTunnel(pushedOptions_);

                const QString withName = areNamesProtected() ? customconfigs::pushedOptionWithName(routingPolicy_, pushedOptions_) : QString();
                if (!withName.isEmpty()) {
                    reportPushedName(withName);
                }
            } else if (customconfigs::isRefusedNameLine(serverReply)) {
                // OpenVPN has the last word on what is an address, also in what a server sends later (PUSH_UPDATE).
                reportPushedName(serverReply);
            } else if (serverReply.contains("write UDP: Unknown error (code=10065)") || serverReply.contains("write UDP: Unknown error (code=10054)")) {
                // These errors indicate socket was closed or otherwise unavailable for writing. The run ends here,
                // so its process, which was not asked to stop, is ended too.
                endProcess();
                setCurrentStateAndEmitDisconnected(STATUS_DISCONNECTED);
                return;
            }
        }
        checkErrorAndContinue(write_error, true);
    }
    else
    {
        qCInfo(LOG_CONNECTION) << "Read from openvpn socket connection failed, error:" << QString::fromStdString(err.message());
        setCurrentStateAndEmitDisconnected(STATUS_DISCONNECTED);
    }
}

void OpenVPNConnection::sendHoldRelease(boost::system::error_code &write_error)
{
    // OpenVPN UDP over SOCKS: one release per process, however often its trigger is answered (repeated, or
    // late, in the pause of a restart), and none once the connection is stopping.
    if (isSocksUdpForwarded())
    {
        if (stateVariables_.isHoldReleased)
        {
            qCWarning(LOG_CONNECTION) << "OpenVPN UDP over SOCKS: this process was already released once; not releasing it again";
            return;
        }
        if (bStopThread_ || stateVariables_.bSigTermSent)
        {
            qCInfo(LOG_CONNECTION) << "OpenVPN UDP over SOCKS: the connection is stopping; not releasing the process";
            return;
        }
    }
    stateVariables_.isHoldReleased = true;
    boost::asio::write(*stateVariables_.socket, boost::asio::buffer("hold release\n"), boost::asio::transfer_all(), write_error);
}

void OpenVPNConnection::stopAtRestartPause(boost::system::error_code &write_error)
{
    // OpenVPN UDP over SOCKS never restarts within one process: OpenVPN's soft restart can open the SOCKS
    // control connection to the VPN server's own address (OpenVPN issue 379). The helper's --remap-usr1
    // SIGHUP prevents that too; either one is enough. ConnectionManager reconnects with a new process.
    armKillTimer();
    if (stateVariables_.isRestartStopSent)
    {
        return;
    }
    qCInfo(LOG_CONNECTION) << "OpenVPN UDP over SOCKS: OpenVPN paused to restart; ending the process instead";
    // Sent even if a stop was sent before: that one may have been taken before the restart.
    boost::asio::write(*stateVariables_.socket, boost::asio::buffer("signal SIGTERM\n"), boost::asio::transfer_all(), write_error);
    stateVariables_.isRestartStopSent = true;
    stateVariables_.bSigTermSent = true;
}

void OpenVPNConnection::funcDisconnect()
{
#ifdef Q_OS_WIN
    runLoop_->adapterReadyTimer.cancel();
#endif
    int curState = getCurrentState();
    if (!stateVariables_.bSigTermSent && (curState == STATUS_CONNECTED_TO_SOCKET || curState == STATUS_CONNECTED))
    {
        if (stateVariables_.isAcceptSigTermCommand_)
        {
            boost::system::error_code write_error;
            boost::asio::write(*stateVariables_.socket, boost::asio::buffer("signal SIGTERM\n"), boost::asio::transfer_all(), write_error);
            stateVariables_.bSigTermSent = true;
        }
        else
        {
            stateVariables_.bNeedSendSigTerm = true;
        }
    }
}

void OpenVPNConnection::checkErrorAndContinue(boost::system::error_code &write_error, bool bWithAsyncReadCall)
{
    if (write_error.value() != 0)
    {
        qCWarning(LOG_CONNECTION) << "Write to openvpn socket connection failed, error:" << QString::fromStdString(write_error.message());
        setCurrentStateAndEmitDisconnected(STATUS_DISCONNECTED);
    }
    else
    {
        if (bWithAsyncReadCall)
        {
            boost::asio::async_read_until(*stateVariables_.socket, *stateVariables_.buffer, "\n",
                boost::bind(&OpenVPNConnection::handleRead, this,
                  boost::asio::placeholders::error, boost::asio::placeholders::bytes_transferred));
        }
    }

    if (stateVariables_.bNeedSendSigTerm && stateVariables_.isAcceptSigTermCommand_ && !stateVariables_.bSigTermSent)
    {
        boost::system::error_code new_write_error;
        boost::asio::write(*stateVariables_.socket, boost::asio::buffer("signal SIGTERM\n"), boost::asio::transfer_all(), new_write_error);
        stateVariables_.bSigTermSent = true;
    }
}

void OpenVPNConnection::emitAuthErrorAndSigTerm(boost::system::error_code &write_error)
{
    emit error(ConnectError::kAuthFailure);
    if (!stateVariables_.bSigTermSent)
    {
        boost::asio::write(*stateVariables_.socket, boost::asio::buffer("signal SIGTERM\n"), boost::asio::transfer_all(), write_error);
        stateVariables_.bSigTermSent = true;
    }
}

void OpenVPNConnection::continueWithUsernameImpl()
{
    boost::system::error_code write_error;
    char message[1024];
    snprintf(message, 1024, "username \"Auth\" \"%s\"\n", sanitizeString(username_).toUtf8().data());
    boost::asio::write(*stateVariables_.socket, boost::asio::buffer(message,strlen(message)), boost::asio::transfer_all(), write_error);

    checkErrorAndContinue(write_error, false);
}

void OpenVPNConnection::continueWithPasswordImpl()
{
    boost::system::error_code write_error;
    char message[1024];
    snprintf(message, 1024, "password \"Auth\" \"%s\"\n", sanitizeString(password_).toUtf8().data());
    boost::asio::write(*stateVariables_.socket, boost::asio::buffer(message, strlen(message)), boost::asio::transfer_all(), write_error);

    checkErrorAndContinue(write_error, false);
}

void OpenVPNConnection::continueWithPrivKeyPasswordImpl()
{
    boost::system::error_code write_error;
    char message[1024];
    snprintf(message, 1024, "password \"Private Key\" \"%s\"\n", sanitizeString(privKeyPassword_).toUtf8().data());
    boost::asio::write(*stateVariables_.socket, boost::asio::buffer(message, strlen(message)), boost::asio::transfer_all(), write_error);

    checkErrorAndContinue(write_error, false);
}

// Sanitize a string for use in an OpenVPN management interface command.
// Newlines and carriage returns are stripped (they would break the line-oriented protocol),
// and backslashes, double-quotes, and tabs are escaped per the OpenVPN management-notes.txt
// "Command Parsing" rules.  The result is safe to embed inside a quoted argument.
QString OpenVPNConnection::sanitizeString(const QString &s)
{
    return proxy_credential_prompt::sanitize(s);
}

QString OpenVPNConnection::redactManagementLine(const QString &line)
{
    // OpenVPN echoes management commands into its log: it masks the password itself, but not the username.
    static const QRegularExpression re(R"re(MANAGEMENT: CMD 'username "Auth" "((?:[^"\\]|\\.)*)")re");
    const QRegularExpressionMatch match = re.match(line);
    if (!match.hasMatch()) {
        return line;
    }
    QString result = line;
    return result.replace(match.capturedStart(1), match.capturedLength(1), Utils::redactCredential(match.captured(1)));
}

bool OpenVPNConnection::parsePushReply(const QString &reply, AdapterGatewayInfo &outConnectionAdapterInfo, bool &outRedirectDefaultGateway)
{
    int firstQuote = reply.indexOf('\'');
    int lastQuote = reply.lastIndexOf('\'');
    if (firstQuote == -1 || lastQuote == -1)
    {
        return false;
    }

    const QString str2 = reply.mid(firstQuote + 1, lastQuote - firstQuote - 1);
    const QStringList values = str2.split(',');

    // OpenVPN's rules for the pushed redirect alone: no def1 still redirects, "!ipv4" does not. The
    // connection combines this with the config's own routing (routingPolicy_).
    outRedirectDefaultGateway = customconfigs::OvpnRoutingPolicy().sendsAllIpv4ThroughTunnel(customconfigs::pushReplyOptions(reply));
    outConnectionAdapterInfo.clear();

    for (auto it : values)
    {
        // Match the option name exactly: a substring test makes "ifconfig-ipv6" hit the "ifconfig"
        // branch and fail IPv4 validation on its v6 argument, aborting the whole reply.
        const QStringList v = it.split(' ');
        const QString &option = v.first();

        if (option.compare("route-gateway", Qt::CaseInsensitive) == 0)
        {
            if (v.count() != 2)
            {
                qCCritical(LOG_CONNECTION) << "Can't parse route-gateway message";
                return false;
            }
            else
            {
                const QString ipStr = v[1];
                if (!NetworkingValidation::isIp(ipStr))
                {
                    qCCritical(LOG_CONNECTION) << "Can't parse route-gateway message (incorrect IPv4 address)";
                    return false;
                }
                else
                {
                    outConnectionAdapterInfo.addGatewayIp(types::IpAddress(ipStr.toStdString()));
                }
            }
        }
        else if (option.compare("ifconfig", Qt::CaseInsensitive) == 0)
        {
            if (v.count() != 3)
            {
                qCCritical(LOG_CONNECTION) << "Can't parse ifconfig message";
                return false;
            }
            else
            {
                const QString ipStr = v[1];
                if (!NetworkingValidation::isIp(ipStr))
                {
                    qCCritical(LOG_CONNECTION) << "Can't parse ifconfig message (incorrect IPv4 address)";
                    return false;
                }
                else
                {
                    outConnectionAdapterInfo.addAdapterIp(types::IpAddress(ipStr.toStdString()));
                }
            }
        }
        else if (option.compare("dhcp-option", Qt::CaseInsensitive) == 0)
        {
            if (v.count() != 3)
            {
                qCCritical(LOG_CONNECTION) << "Can't parse dhcp-option message";
                return false;
            }
            else
            {
                if (v[1] == QLatin1String("DNS"))
                {
                    const QString ipStr = v[2];
                    if (!NetworkingValidation::isIp(ipStr))
                    {
                        qCCritical(LOG_CONNECTION) << "Can't parse dhcp-option DNS message (incorrect IPv4 address)";
                        return false;
                    }
                    else
                    {
                        outConnectionAdapterInfo.addDnsServer(types::IpAddress(ipStr.toStdString()));
                    }
                }
            }
        }
    }
    return true;
}

bool OpenVPNConnection::parseDeviceOpenedReply(const QString &reply, QString &outDeviceName)
{
    const QStringList v = reply.split(',');
    if (v.count() < 3)
    {
        qCCritical(LOG_CONNECTION) << "Can't parse opened device message";
        return false;
    }
    const QStringList words = v.last().split(' ');
    int deviceIdx = words.indexOf("device");
    if (deviceIdx < 0) {
        deviceIdx = words.indexOf("Device");
    }
    if (deviceIdx < 0 || deviceIdx + 1 >= words.count())
    {
        qCCritical(LOG_CONNECTION) << "Can't find 'device' keyword in opened device message";
        return false;
    }
    outDeviceName = words[deviceIdx + 1];

    WS_ASSERT(outDeviceName.contains("tun"));
    return !outDeviceName.isEmpty();
}

bool OpenVPNConnection::parseConnectedSuccessReply(const QString &reply, QString &outRemoteIp)
{
    const QStringList v = reply.split(',');
    if (v.count() < 5)
    {
        qCCritical(LOG_CONNECTION) << "Can't parse CONNECT SUCCESS message (incorrect number of fields:" << v.count() << ")";
        return false;
    }
    else
    {
        outRemoteIp = v[4];
        if (outRemoteIp.isEmpty())
        {
            qCCritical(LOG_CONNECTION) << "Can't parse CONNECT SUCCESS message (remote ip is empty)";
            return false;
        }
    }
    return true;
}

