#include "engine.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QFileInfo>
#include <QHostAddress>
#include <QNetworkProxy>
#include <QPointer>
#include <QTcpSocket>
#include <QTimer>
#include <spdlog/spdlog.h>
#include <wsnet/WSNet.h>

#include "api_responses/amneziawgunblockparams.h"
#include "api_responses/authtoken.h"
#include "api_responses/controlddevices.h"
#include "api_responses/debuglog.h"
#include "api_responses/websession.h"
#include "apiresources/apiutils.h"
#include "connectionmanager/attemptstrategy/connectionattemptstrategyfactory.h"
#include "connectionmanager/attemptstrategy/emergencyconnectionattemptstrategy.h"
#include "connectionmanager/connectionmanager.h"
#include "connectionmanager/connectors/connectionfactory.h"
#include "connectionmanager/connectors/connectionplatformpolicy.h"
#include "connectivitydiagnostic/connectivitydiagnostic.h"
#include "connectstatecontroller/connectstatecontroller.h"
#include "crossplatformobjectfactory.h"
#include "dns/dnsconfigurator.h"
#include "dns/internaldns.h"
#include "firewall/firewallexceptions.h"
#include "firewall/firewallpolicy.h"
#include "getdeviceid.h"
#include "customconfigs/ovpncustomconfig.h"
#include "locationsmodel/customconfiglocationinfo.h"
#include "proxy/proxyservercontroller.h"
#include "sessiontraffic.h"
#include "testvpntunnel.h"
#include "types/global_consts.h"
#include "utils/dns_utils/dnsserversconfiguration.h"
#include "utils/dns_utils/dnsutils.h"
#include "utils/executable_signature/executable_signature.h"
#include "utils/extraconfig.h"
#include "utils/hardcodedsettings.h"
#include "utils/log/categories.h"
#include "utils/log/debug_trace.h"
#include "utils/log/logger.h"
#include "utils/log/mergelog.h"
#include "utils/network_utils/dnschecker.h"
#include "utils/networkingvalidation.h"
#include "utils/utils.h"
#include "utils/ws_assert.h"
#include "version/appversion.h"
#include "version/ws_version.h"
#include "wireguardconfig/getwireguardconfig.h"

#ifdef Q_OS_WIN
    #include <Objbase.h>
    #include "engine/adaptermetricscontroller_win.h"
    #include "engine/dnsinfo_win.h"
    #include <QHostAddress>
    #include "utils/bfe_service_win.h"
    #include "utils/executable_signature/executable_signature.h"
    #include "utils/network_utils/network_utils_win.h"
    #include "utils/network_utils/wlan_utils_win.h"
    #include "utils/winutils.h"
#elif defined Q_OS_MACOS
    #include "networkdetectionmanager/networkdetectionmanager_mac.h"
    #include "networkdetectionmanager/reachabilityevents.h"
    #include "splittunnelextension/splittunnelextensionmanager_mac.h"
    #include "splittunnelextension/systemextensions_mac.h"
    #include "utils/macutils.h"
    #include "utils/network_utils/network_utils_mac.h"
#elif defined Q_OS_LINUX
    #include "utils/dnsscripts_linux.h"
    #include "utils/executable_signature/executablesignature_linux.h"
    #include "utils/linuxutils.h"
    #include "utils/network_utils/network_utils_linux.h"
#endif

using namespace wsnet;

#if defined(Q_OS_MACOS) && !defined(WINDSCRIBE_DEV_MODE)
namespace {
// The helper runs these from outside the app bundle, and only the installer puts them there. An .app
// restored from the Trash or copied by hand has none of them, and nothing here can refill it. The
// directory is world-traversable by design, so this needs no elevation.
QStringList missingHelperBinFiles()
{
    QStringList missing;
    for (const QString &name : QString(WS_MAC_HELPER_BIN_FILES).split(' ', Qt::SkipEmptyParts)) {
        if (!QFileInfo::exists(QString(WS_MAC_HELPER_BIN_DIR) + "/" + name)) {
            missing.append(name);
        }
    }
    return missing;
}
} // namespace
#endif

Engine::Engine() : QObject(nullptr),
    helper_(nullptr),
    firewallController_(nullptr),
    dnsConfigurator_(nullptr),
    connectionManager_(nullptr),
    connectStateController_(nullptr),
    vpnShareController_(nullptr),
    emergencyConnectionManager_(nullptr),
    emergencyDnsConfigurator_(nullptr),
    customConfigs_(nullptr),
    customOvpnAuthCredentialsStorage_(nullptr),
    networkDetectionManager_(nullptr),
    macAddressController_(nullptr),
    keepAliveManager_(nullptr),
    packetSizeController_(nullptr),
    myIpManager_(nullptr),
#ifdef Q_OS_WIN
    measurementCpuUsage_(nullptr),
#endif
    inititalizeHelper_(nullptr),
    bInitialized_(false),
    locationsModel_(nullptr),
    downloadHelper_(nullptr),
#ifdef Q_OS_MACOS
    autoUpdaterHelper_(nullptr),
#endif
    isBlockConnect_(false),
    isCleanupFinished_(false),
    isNeedReconnectAfterRequestAuth_(false),
    online_(false),
    packetSizeControllerThread_(nullptr),
    runningPacketDetection_(false),
    lastDownloadProgress_(0),
    installerUrl_(""),
    guiWindowHandle_(0),
    overrideUpdateChannelWithInternal_(false),
    bPrevNetworkInterfaceInitialized_(false),
    connectionSettingsOverride_(types::Protocol(types::Protocol::TYPE::UNINITIALIZED), 0, true),
    loginWaitForNetworkConnectivity_(nullptr),
    connectivityDiagnostic_(nullptr)
{

    if (!engineSettings_.loadFromSettings()) {
        qCInfo(LOG_BASIC) << "Use default engine settings since the previous ones were not loaded";
    }
    qCInfo(LOG_BASIC) << "Engine settings" << engineSettings_;

    auto wsnetLoggerCallback = [](const std::string &logStr) {
        // log wsnet outputs without formatting
        auto logger = spdlog::get("raw");
        if (logger) {
            logger->info(logStr);
        }
    };

    // Design Note:
    // Hardcoding the AmneziaWG protocol version since we cannot retrieve it from the AmneziaWG binary.
    // WS_OPENVPN_VERSION is derived at configure time from vcpkg's installed-package record, so it
    // tracks the pinned port without executing the binary at runtime.
    QSettings settings;
    std::string wsnetSettings = settings.value("wsnetSettings").toString().toStdString();
    bool bWsnetSuccess = WSNet::initialize(Utils::getBasePlatformName().toStdString(), Utils::getPlatformNameSafe().toStdString(),
                                           AppVersion::instance().semanticVersionString().toStdString(),
                                           GetDeviceId::instance().getDeviceId().toStdString(),
                                           std::string(WS_OPENVPN_VERSION),
                                           "3", // must supply session_type_id where 3 = DESKTOP
                                           AppVersion::instance().isStaging(), engineSettings_.language().toStdString(), wsnetSettings,
                                           wsnetLoggerCallback, false, "2.0.0");
    WS_ASSERT(bWsnetSuccess);

    WSNet::instance()->apiResourcersManager()->setCallback([this](ApiResourcesManagerNotification notification, LoginResult loginResult, const std::string &errorMessage) {
        QMetaObject::invokeMethod(this, [this, notification, loginResult, errorMessage] {
            onApiResourceManagerCallback(notification, loginResult, errorMessage);
        });
    });

    // To correctly upgrade from older versions of the client where auth_hash was stored in QSettings
    if (settings.contains("authHash")) {
        WSNet::instance()->apiResourcersManager()->setAuthHash(settings.value("authHash").toString().toStdString());
    }

    WSNet::instance()->advancedParameters()->setAPIExtraTLSPadding(engineSettings_.isAPIAntiCensorship());

    connect(&ExtraConfig::instance(), &ExtraConfig::changed, this, &Engine::updateAdvancedParamsImpl);

    connectStateController_ = new ConnectStateController(nullptr);
    connect(connectStateController_, &ConnectStateController::stateChanged, this, &Engine::onConnectStateChanged);
    emergencyConnectStateController_ = new ConnectStateController(nullptr);
#ifdef Q_OS_LINUX
    DnsScripts_linux::instance().setDnsManager(engineSettings_.dnsManager());
#endif
}

Engine::~Engine()
{
    SAFE_DELETE(connectStateController_);
    SAFE_DELETE(emergencyConnectStateController_);
    if (packetSizeControllerThread_) {
        packetSizeControllerThread_->exit();
        packetSizeControllerThread_->wait();
        packetSizeControllerThread_->deleteLater();
    }
    if (packetSizeController_) {
        packetSizeController_->deleteLater();
    }
    qCDebug(LOG_BASIC) << "Engine destructor finished";
}

void Engine::setSettings(const types::EngineSettings &engineSettings)
{
    QMutexLocker locker(&mutex_);
    QMetaObject::invokeMethod(this, "setSettingsImpl", Q_ARG(types::EngineSettings, engineSettings));
}

void Engine::cleanup(bool isUpdating)
{
    // Cannot use invokeMethod("cleanupImpl") here.  Any code called by cleanupImpl causing the message queue
    // to be processed (e.g. qApp->processEvents() in ConnectionManager::blockingDisconnect) would then cause
    // cleanupImpl to be invoked repeatedly before the initial call has completed.  One of the cleanupImpl calls
    // would SAFE_DELETE all the pointers, thereby causing the other pending calls to segfault.
    emit initCleanup(isUpdating);
}

bool Engine::isCleanupFinished()
{
    return isCleanupFinished_;
}

bool Engine::isInitialized()
{
    QMutexLocker locker(&mutex_);
    return bInitialized_;
}

void Engine::enableBFE_win()
{
    QMutexLocker locker(&mutex_);
    WS_ASSERT(bInitialized_);
    QMetaObject::invokeMethod(this, "enableBFE_winImpl");
}

void Engine::loginWithAuthHash()
{
    QMetaObject::invokeMethod(this, [this]() {
        loginImpl(true, QString(), QString(), QString());
    }, Qt::QueuedConnection);
}

void Engine::loginWithUsernameAndPassword(const QString &username, const QString &password, const QString &code2fa)
{
    QMetaObject::invokeMethod(this, [this, username, password, code2fa]() {
        loginImpl(false, username, password, code2fa);
    }, Qt::QueuedConnection);
}

void Engine::continueWithCaptcha(quint64 challengeId, const QString &captchaSolution, const std::vector<float> &captchaTrailX,
                                 const std::vector<float> &captchaTrailY)
{
    // On the engine's thread, in order with the login work (as login and signup are).
    QMetaObject::invokeMethod(this, [this, challengeId, captchaSolution, captchaTrailX, captchaTrailY]() {
        continueWithCaptchaImpl(challengeId, captchaSolution, captchaTrailX, captchaTrailY);
    }, Qt::QueuedConnection);
}

void Engine::continueWithCaptchaImpl(quint64 challengeId, const QString &captchaSolution, const std::vector<float> &captchaTrailX,
                                     const std::vector<float> &captchaTrailY)
{
    // Only for the challenge still open (review round 4, D): not after a logout, nor for a newer attempt
    // (one waiting for its token included), nor once a newer challenge was shown.
    const bool isSent = login_proxy::answerCaptcha(
        loginWork_, challengeId, loginCredentials_ != nullptr, signupCredentials_ != nullptr,
        [&]() {
            WSNet::instance()->apiResourcersManager()->login(loginCredentials_->username.toStdString(), loginCredentials_->password.toStdString(), loginCredentials_->code2fa.toStdString(),
                                                             loginCredentials_->authToken.toStdString(), captchaSolution.toStdString(), captchaTrailX, captchaTrailY);
            loginCredentials_.reset();  // no longer required
        },
        [&]() {
            WSNet::instance()->apiResourcersManager()->signup(signupCredentials_->username.toStdString(), signupCredentials_->password.toStdString(),
                                                              signupCredentials_->referringUsername.toStdString(), signupCredentials_->email.toStdString(),
                                                              signupCredentials_->voucherCode.toStdString(), signupCredentials_->authToken.toStdString(),
                                                              captchaSolution.toStdString(), captchaTrailX, captchaTrailY);
            signupCredentials_.reset();  // no longer required
        });
    if (!isSent) {
        qCInfo(LOG_BASIC) << "A captcha answer for a challenge that is no longer open; ignored";
    }
}

void Engine::signup(const QString &username, const QString &password, const QString &referringUsername, const QString &email, const QString &voucherCode)
{
    QMetaObject::invokeMethod(this, [this, username, password, referringUsername, email, voucherCode]() {
        signupImpl(username, password, referringUsername, email, voucherCode);
    }, Qt::QueuedConnection);
}

bool Engine::isApiSavedSettingsExists()
{
    return WSNet::instance()->apiResourcersManager()->isExist();
}

void Engine::logout(bool keepFirewallOn)
{
    QMetaObject::invokeMethod(this, "logoutImpl", Q_ARG(bool, keepFirewallOn));
}

void Engine::gotoCustomOvpnConfigMode()
{
    QMetaObject::invokeMethod(this, "gotoCustomOvpnConfigModeImpl");
}

void Engine::continueWithUsernameAndPassword(const QString &username, const QString &password, bool bSave)
{
    QMetaObject::invokeMethod(this, "continueWithUsernameAndPasswordImpl", Q_ARG(QString, username),
                              Q_ARG(QString, password), Q_ARG(bool, bSave));
}

void Engine::continueWithPassword(const QString &password, bool bSave)
{
    QMetaObject::invokeMethod(this, "continueWithPasswordImpl", Q_ARG(QString, password), Q_ARG(bool, bSave));
}

void Engine::continueWithPrivKeyPassword(const QString &password, bool bSave)
{
    QMetaObject::invokeMethod(this, "continueWithPrivKeyPasswordImpl", Q_ARG(QString, password), Q_ARG(bool, bSave));
}

void Engine::sendDebugLog()
{
    QMetaObject::invokeMethod(this, "sendDebugLogImpl");
}

void Engine::getWebSessionToken(WEB_SESSION_PURPOSE purpose)
{
    QMetaObject::invokeMethod(this, "getWebSessionTokenImpl", Q_ARG(WEB_SESSION_PURPOSE, purpose));
}

locationsmodel::LocationsModel *Engine::getLocationsModel()
{
    WS_ASSERT(locationsModel_ != NULL);
    return locationsModel_;
}

IConnectStateController *Engine::getConnectStateController()
{
    WS_ASSERT(connectStateController_ != NULL);
    return connectStateController_;
}

bool Engine::isFirewallEnabled()
{
    QMutexLocker locker(&mutex_);
    WS_ASSERT(bInitialized_);
    if (bInitialized_)
    {
        return firewallController_->firewallActualState();
    }
    else
    {
        return false;
    }
}

bool Engine::firewallOn(quint64 requestSequence)
{
    QMutexLocker locker(&mutex_);
    WS_ASSERT(bInitialized_);
    // Run #32, N3: once handled (its state and pending reports emitted), the request is reported back,
    // in order after them, so the frontend stops treating it as outstanding.
    QMetaObject::invokeMethod(this, [this, requestSequence]() {
        firewallOnImpl();
        emit firewallRequestProcessed(requestSequence);
    });
    return true;
}

bool Engine::firewallOff(quint64 requestSequence)
{
    QMutexLocker locker(&mutex_);
    WS_ASSERT(bInitialized_);
    QMetaObject::invokeMethod(this, [this, requestSequence]() {
        firewallOffImpl();
        emit firewallRequestProcessed(requestSequence);
    });
    return true;
}

void Engine::connectClick(const LocationID &locationId, const types::ConnectionSettings &connectionSettings, const QPair<QString, QString> &pinnedNode,
                          bool isAppStart)
{
    QMutexLocker locker(&mutex_);
    if (bInitialized_)
    {
        locationId_ = locationId;
        connectStateController_->setConnectingState(locationId_);
        // Use typedef to avoid comma issue in Q_ARG macro
        typedef QPair<QString, QString> StringPair;
        QMetaObject::invokeMethod(this, "connectClickImpl", Q_ARG(LocationID, locationId), Q_ARG(types::ConnectionSettings, connectionSettings), Q_ARG(StringPair, pinnedNode),
                                  Q_ARG(bool, isAppStart));
    }
}

void Engine::disconnectClick(DISCONNECT_REASON reason)
{
    QMutexLocker locker(&mutex_);
    if (bInitialized_)
    {
        if (connectStateController_->currentState() == CONNECT_STATE_CONNECTED || connectStateController_->currentState() == CONNECT_STATE_CONNECTING)
        {
            connectStateController_->setDisconnectingState();
            QMetaObject::invokeMethod(this, "disconnectClickImpl", Q_ARG(DISCONNECT_REASON, reason));
        }
    }
}

bool Engine::isBlockConnect() const
{
    return isBlockConnect_;
}

void Engine::setBlockConnect(bool isBlockConnect)
{
    isBlockConnect_ = isBlockConnect;
}

void Engine::recordInstall()
{
    QMutexLocker locker(&mutex_);
    QMetaObject::invokeMethod(this, "recordInstallImpl");
}

void Engine::sendConfirmEmail()
{
    QMutexLocker locker(&mutex_);
    QMetaObject::invokeMethod(this, "sendConfirmEmailImpl");
}

void Engine::emergencyConnectClick()
{
    QMutexLocker locker(&mutex_);
    if (bInitialized_)
    {
        emergencyConnectStateController_->setConnectingState(LocationID());
        QMetaObject::invokeMethod(this, "emergencyConnectClickImpl");
    }
    else
    {
        emergencyConnectStateController_->setDisconnectedState(DISCONNECTED_ITSELF, ConnectError::kNoError);
        emit emergencyDisconnected();
    }
}

void Engine::emergencyDisconnectClick()
{
    QMutexLocker locker(&mutex_);
    if (bInitialized_)
    {
        emergencyConnectStateController_->setDisconnectingState();
        QMetaObject::invokeMethod(this, "emergencyDisconnectClickImpl");
    }
    else
    {
        emergencyConnectStateController_->setDisconnectedState(DISCONNECTED_ITSELF, ConnectError::kNoError);
        emit emergencyDisconnected();
    }
}

bool Engine::isEmergencyDisconnected()
{
    QMutexLocker locker(&mutex_);
    return emergencyConnectStateController_->currentState() == CONNECT_STATE_DISCONNECTED;
}

bool Engine::isWifiSharingSupported()
{
    QMutexLocker locker(&mutex_);
    WS_ASSERT(bInitialized_);
    if (bInitialized_)
    {
        return vpnShareController_->isWifiSharingSupported();
    }
    else
    {
        return false;
    }
}

void Engine::startWifiSharing(const QString &ssid, const QString &password)
{
    QMutexLocker locker(&mutex_);
    WS_ASSERT(bInitialized_);
    if (bInitialized_)
    {
        QMetaObject::invokeMethod(this, "startWifiSharingImpl", Q_ARG(QString, ssid), Q_ARG(QString, password));
    }
}

void Engine::stopWifiSharing()
{
    QMutexLocker locker(&mutex_);
    WS_ASSERT(bInitialized_);
    if (bInitialized_)
    {
        QMetaObject::invokeMethod(this, "stopWifiSharingImpl");
    }
}

void Engine::startProxySharing(const types::ShareProxyGateway &settings)
{
    QMutexLocker locker(&mutex_);
    WS_ASSERT(bInitialized_);
    if (bInitialized_) {
        QMetaObject::invokeMethod(this, "startProxySharingImpl", Q_ARG(types::ShareProxyGateway, settings));
    }
}

void Engine::stopProxySharing()
{
    QMutexLocker locker(&mutex_);
    WS_ASSERT(bInitialized_);
    if (bInitialized_)
    {
        QMetaObject::invokeMethod(this, "stopProxySharingImpl");
    }
}

QString Engine::getProxySharingAddress()
{
    QMutexLocker locker(&mutex_);
    WS_ASSERT(bInitialized_);
    if (bInitialized_)
    {
        return vpnShareController_->getProxySharingAddress();
    }
    else
    {
        return "";
    }
}

QString Engine::getSharingCaption()
{
    QMutexLocker locker(&mutex_);
    WS_ASSERT(bInitialized_);
    if (bInitialized_)
    {
        return vpnShareController_->getCurrentCaption();
    }
    else
    {
        return "";
    }
}

void Engine::applicationActivated()
{
    QMetaObject::invokeMethod(this, [this]() { // NOLINT
        // WSNet will have already been released if we are cleaning up (e.g. exiting due to an OS restart).
        if (isLoggedIn_ && WSNet::isValid()) {
            WSNet::instance()->apiResourcersManager()->fetchSession();
        }
    }, Qt::QueuedConnection);
}

void Engine::updateCurrentInternetConnectivity()
{
    QMetaObject::invokeMethod(this, "updateCurrentInternetConnectivityImpl");
}

void Engine::detectAppropriatePacketSize()
{
    QMetaObject::invokeMethod(this, "detectAppropriatePacketSizeImpl");
}

void Engine::setSettingsMacAddressSpoofing(const types::MacAddrSpoofing &macAddrSpoofing)
{
    QMetaObject::invokeMethod(this, "setSettingsMacAddressSpoofingImpl", Q_ARG(types::MacAddrSpoofing, macAddrSpoofing));
}

void Engine::setSplitTunnelingSettings(bool isActive, bool isExclude, const QStringList &files,
                                       const QStringList &ips, const QStringList &hosts)
{
    QMetaObject::invokeMethod(this, "setSplitTunnelingSettingsImpl", Q_ARG(bool, isActive),
                              Q_ARG(bool, isExclude), Q_ARG(QStringList, files),
                              Q_ARG(QStringList, ips), Q_ARG(QStringList, hosts));
}

void Engine::updateWindowInfo(qint32 windowCenterX, qint32 windowCenterY)
{
    QMetaObject::invokeMethod(this, "updateWindowInfoImpl",
                              Q_ARG(qint32, windowCenterX), Q_ARG(qint32, windowCenterY));
}

void Engine::updateVersion(qint64 windowHandle)
{
    QMetaObject::invokeMethod(this, "updateVersionImpl", Q_ARG(qint64, windowHandle));
}

void Engine::stopUpdateVersion()
{
    QMetaObject::invokeMethod(this, "stopUpdateVersionImpl");
}

void Engine::updateCurrentNetworkInterface()
{
    QMetaObject::invokeMethod(this, "updateCurrentNetworkInterfaceImpl");
}

void Engine::reconnect()
{
    QMetaObject::invokeMethod(this, "reconnectImpl");
}

void Engine::init()
{
    WS_DEBUG_TRACE_SCOPE("Engine::init");
#ifdef Q_OS_WIN
    crashHandler_.reset(new Debug::CrashHandlerForThread());

    HRESULT hr = CoInitializeEx(0, COINIT_MULTITHREADED);
    if (FAILED(hr)) {
        qCCritical(LOG_BASIC) << "Error: CoInitializeEx failed:" << hr;
    }
#endif

    isCleanupFinished_ = false;
    connect(this, &Engine::initCleanup, this, &Engine::cleanupImpl);

    helper_ = CrossPlatformObjectFactory::createHelper(this);
    // Queued: the backend emits them from inside a command, and a handler that talks to the helper
    // again must not run inside that call.
    connect(helper_->backend(), &IHelperBackend::lostConnectionToHelper, this, &Engine::onLostConnectionToHelper,
            Qt::QueuedConnection);
    connect(helper_->backend(), &IHelperBackend::helperReconnected, this, &Engine::onHelperReconnected,
            Qt::QueuedConnection);

#if defined(Q_OS_MACOS) && !defined(WINDSCRIBE_DEV_MODE)
    // Before startInstallHelper(): blessing the helper prompts for admin credentials, and a new helper
    // cannot repopulate the directory either. A missing helper with an intact one still installs.
    const QStringList missingBinFiles = missingHelperBinFiles();
    if (!missingBinFiles.isEmpty()) {
        qCCritical(LOG_BASIC) << "Installation incomplete:" << WS_MAC_HELPER_BIN_DIR << "is missing"
                              << missingBinFiles;
        emit initFinished(ENGINE_INIT_INCOMPLETE_INSTALL,
                          !WSNet::instance()->apiResourcersManager()->authHash().empty(),
                          engineSettings_);
        return;
    }
#endif

    {
        WS_DEBUG_TRACE_SCOPE("Engine::init startInstallHelper");
        helper_->backend()->startInstallHelper();
    }

    inititalizeHelper_ = new InitializeHelper(this, helper_->backend());
    connect(inititalizeHelper_, &InitializeHelper::finished, this, &Engine::onInitializeHelper);
    inititalizeHelper_->start();
}

// init part2 (after helper initialized)
void Engine::initPart2()
{
    WS_DEBUG_TRACE_SCOPE("Engine::initPart2");
#if defined(Q_OS_WIN)
    WlanUtils_win::setHelper(helper_);
#elif defined(Q_OS_MACOS)
    ReachAbilityEvents::instance().init();
#endif

    // Owned by the ConnectionManager built below, which reparents it; both consumers only subscribe.
    ISleepEvents *sleepEvents = CrossPlatformObjectFactory::createSleepEvents(this);
    networkDetectionManager_ = CrossPlatformObjectFactory::createNetworkDetectionManager(this, helper_, sleepEvents);

    internal_dns::store(engineSettings_, DnsServersConfiguration::instance(), firewallExceptions_);
    applyDnsServers();

    types::MacAddrSpoofing macAddrSpoofing = engineSettings_.macAddrSpoofing();
    //todo refactor
#if defined Q_OS_WIN
    macAddrSpoofing.networkInterfaces = NetworkUtils_win::spoofableNetworkInterfaces(NetworkUtils_win::currentNetworkInterfaces(true));
#elif defined Q_OS_LINUX
    macAddrSpoofing.networkInterfaces = NetworkUtils_linux::currentNetworkInterfaces(true);
#endif
    setSettingsMacAddressSpoofing(macAddrSpoofing);

    connect(networkDetectionManager_, &INetworkDetectionManager::onlineStateChanged, this, &Engine::onNetworkOnlineStateChange);
    connect(networkDetectionManager_, &INetworkDetectionManager::networkChanged, this, &Engine::onNetworkChange);

#ifndef Q_OS_MACOS
    macAddressController_ = CrossPlatformObjectFactory::createMacAddressController(this, networkDetectionManager_, helper_);
    connect(macAddressController_, &IMacAddressController::macAddrSpoofingChanged, this, &Engine::onMacAddressSpoofingChanged);
    connect(macAddressController_, &IMacAddressController::sendUserWarning, this, &Engine::onMacAddressControllerSendUserWarning);
    // Init after the connects: initMacAddrSpoofing applies the spoof synchronously and can emit
    // (e.g. an init-time hard-disable on failure).
    macAddressController_->initMacAddrSpoofing(macAddrSpoofing);
#endif

    packetSizeControllerThread_ = new QThread(this);

    types::PacketSize packetSize = engineSettings_.packetSize();
    packetSizeController_ = new PacketSizeController(nullptr);
    packetSizeController_->setPacketSize(packetSize);
    packetSize_ = packetSize;
    connect(packetSizeController_, &PacketSizeController::packetSizeChanged, this, &Engine::onPacketSizeControllerPacketSizeChanged);
    connect(packetSizeController_, &PacketSizeController::finishedPacketSizeDetection, this, &Engine::onPacketSizeControllerFinishedSizeDetection);
    packetSizeController_->moveToThread(packetSizeControllerThread_);
    connect(packetSizeControllerThread_, &QThread::started, packetSizeController_, &PacketSizeController::init);
    connect(packetSizeControllerThread_, &QThread::finished, packetSizeController_, &PacketSizeController::finish);
    packetSizeControllerThread_->start(QThread::LowPriority);

    firewallController_ = CrossPlatformObjectFactory::createFirewallController(this, helper_);
    updateScopedEndpoints();
    updateFirewallOnBoot();

    // Push the initial connectivity state to wsnet now that the firewall controller exists, so that an
    // active Always On+ (on-boot) firewall is reflected as "offline" before any API request is made.
    updateWsnetConnectivityState();

    // do not return from this function until Engine::onHostIPsChanged() is finished
    // callback comes from another thread, so synchronization is needed
    WSNet::instance()->httpNetworkManager()->setWhitelistIpsCallback([this](const std::set<std::string> &ips) {
        // No hand-off once cleanup started; a wait already under way is released by cleanupImpl(), which
        // then joins this (wsnet's) thread: otherwise the work queued here, behind the cleanup, would
        // never run and the join would never end.
        const auto ticket = hostIpsHandOff_.begin();
        if (!ticket) {
            return;
        }
        QPointer<Engine> self(this);
        QMetaObject::invokeMethod(this, [self, ips, ticket] {
            if (!self) {
                return;   // cleanupImpl() released the waiter before the engine went away
            }
            if (!self->hostIpsHandOff_.isShutdown()) {
                QSet<QString> hostIps;
                for (const auto &ip : ips) {
                    hostIps.insert(QString::fromStdString(ip));
                }
                self->onHostIPsChanged(hostIps);
            }
            // resume callback from wsnet
            self->hostIpsHandOff_.finish(ticket);
        });
        hostIpsHandOff_.wait(ticket);
    });

    WSNet::instance()->serverAPI()->setTryingBackupEndpointCallback([this]() {
        QMetaObject::invokeMethod(this, [this] {
            onFailOverTryingBackupEndpoint();
        });
    });
    WSNet::instance()->serverAPI()->setIgnoreSslErrors(ignoreSslErrors_);
    WSNet::instance()->bridgeAPI()->setIgnoreSslErrors(ignoreSslErrors_);
    updateApiResolutionSettingsInWsnet();

    applyServerRoutingMethod();

    myIpManager_ = new api_resources::MyIpManager(this, networkDetectionManager_, connectStateController_);
    // Connected through a proxy, its request would show the proxy's exit address as the VPN's.
    myIpManager_->setVpnExitLookupAllowed([this]() {
        return session_traffic::exitCheck(isProxiedSession()) == session_traffic::ExitCheck::kMyIpRequest;
    });
    connect(myIpManager_, &api_resources::MyIpManager::myIpChanged, this, &Engine::onMyIpManagerIpChanged);

    customOvpnAuthCredentialsStorage_ = new CustomOvpnAuthCredentialsStorage();

    dnsConfigurator_ = new DnsConfigurator(this, helper_);
    dnsConfigurator_->setConnectedDnsInfo(engineSettings_.connectedDnsInfo());
#ifdef Q_OS_WIN
    dnsConfigurator_->setDnsProxyGuard([this]() {
        return firewall_policy::mayStartDnsProxy(isProxiedSession(), [this]() { return helper_->confirmDnsProxyRestricted(); });
    });
#endif

    connectionManager_ = new ConnectionManager(this, networkDetectionManager_, dnsConfigurator_,
                                               new ConnectionFactory(helper_), new ConnectionPlatformPolicy(helper_),
                                               new ConnectionAttemptStrategyFactory(),
                                               sleepEvents);
    connectionManager_->setPacketSize(packetSize_);
    connectionManager_->setFirewallAlwaysOnPlusEnabled(engineSettings_.firewallSettings().mode == FIREWALL_MODE_ALWAYS_ON_PLUS);

    // The post-connect tunnel test is engine-owned; ConnectionManager only consumes the result.
    testVPNTunnel_ = new TestVPNTunnel(this);
    connect(testVPNTunnel_, &TestVPNTunnel::testsFinished, connectionManager_, &ConnectionManager::onTunnelTestResult);
#ifdef Q_OS_WIN
    udpExemption_ = std::make_unique<proxy_owner::UdpExemption>(
        [this](const proxy_owner::UdpExemption::Apps &apps) {
            const auto state = helper_->setUdpRedirectExemption(apps);
            const bool isDone = state == (apps.empty() ? udp_redirect_exemption::State::kCleared : udp_redirect_exemption::State::kApplied);
            if (isDone) {
                qCInfo(LOG_CONNECTION) << "UDP redirect exemption for" << apps.size() << "program(s):"
                                       << udp_redirect_exemption::toString(state);
            } else {
                qCWarning(LOG_CONNECTION) << "UDP redirect exemption for" << apps.size() << "program(s) not confirmed:"
                                          << udp_redirect_exemption::toString(state);
            }
            return state;
        },
        [this]() { return findExcludedProxyApps(); });
    proxiedDnsLeakFilter_ = std::make_unique<firewall_policy::ProxiedDnsLeakFilter>(
        [this](firewall_policy::DnsLeakFilter filter) { return sendProxiedDnsLeakFilter(filter); },
        [this](quint64 token, int delayMs) {
            QTimer::singleShot(delayMs, this, [this, token]() {
                if (proxiedDnsLeakFilter_ && !isCleanupFinished_) {
                    proxiedDnsLeakFilter_->onRetry(token);
                }
            });
        });
    connectionManager_->setAttemptGate([this](bool isProxied) {
        if (proxiedDnsLeakFilter_->mayStartAttempt(isProxied) && isFirewallDnsProtected()) {
            return true;
        }
        // Refused: if that is because the helper is gone, its recovery starts now, so that the
        // connection manager holds an automatic attempt for it (Phase 2.1 F1).
        checkHelperAfterTunnelLoss();
        return false;
    });
    connectionManager_->setRecoveryHold([this]() { return isHelperRecoveryOutstanding(); });
    connectionManager_->setTunnelLossCheck([this]() { return checkHelperAfterTunnelLoss(); });
    // A DNS leak filter kept after a proxied session ended goes off with the firewall.
    connect(this, &Engine::firewallStateChanged, this, [this](bool isEnabled) {
        if (!isEnabled) {
            proxiedDnsLeakFilter_->onFirewallOff(connectStateController_->currentState());
        }
    });
#endif
    connect(connectionManager_, &ConnectionManager::connected, this, &Engine::onConnectionManagerConnected);
    connect(connectionManager_, &ConnectionManager::disconnected, this, &Engine::onConnectionManagerDisconnected);
    connect(connectionManager_, &ConnectionManager::reconnecting, this, &Engine::onConnectionManagerReconnecting);
    connect(connectionManager_, &ConnectionManager::errorDuringConnection, this, &Engine::onConnectionManagerError);
    connect(connectionManager_, &ConnectionManager::attemptStarting, this, &Engine::onAttemptStarting);
    connect(connectionManager_, &ConnectionManager::socksUdpRelayNegotiated, this, &Engine::onSocksUdpRelayNegotiated);
    connect(connectionManager_, &ConnectionManager::hostnameLookupChanged, this, &Engine::onHostnameLookupChanged);
    connect(connectionManager_, &ConnectionManager::statisticsUpdated, this, &Engine::onConnectionManagerStatisticsUpdated);
    connect(connectionManager_, &ConnectionManager::interfaceUpdated, this, &Engine::onConnectionManagerInterfaceUpdated);
    connect(connectionManager_, &ConnectionManager::testTunnelResult, this, &Engine::onConnectionManagerTestTunnelResult);
    connect(connectionManager_, &ConnectionManager::connectingToHostname, this, &Engine::onConnectionManagerConnectingToHostname);
    connect(connectionManager_, &ConnectionManager::protocolPortChanged, this, &Engine::onConnectionManagerProtocolPortChanged);
    connect(connectionManager_, &ConnectionManager::internetConnectivityChanged, this, &Engine::onConnectionManagerInternetConnectivityChanged);
    connect(connectionManager_, &ConnectionManager::wireGuardAtKeyLimit, this, &Engine::onConnectionManagerWireGuardAtKeyLimit);
    connect(connectionManager_, &ConnectionManager::requestUsername, this, &Engine::onConnectionManagerRequestUsername);
    connect(connectionManager_, &ConnectionManager::requestPassword, this, &Engine::onConnectionManagerRequestPassword);
    connect(connectionManager_, &ConnectionManager::requestPrivKeyPassword, this, &Engine::onConnectionManagerRequestPrivKeyPassword);
    connect(connectionManager_, &ConnectionManager::protocolStatusChanged, this, &Engine::protocolStatusChanged);
    connect(connectionManager_, &ConnectionManager::connectionEnded, this, &Engine::onConnectionManagerConnectionEnded);
#ifdef Q_OS_WIN
    // Direct: the helper must have the split tunnel redirect in place before startAttempt() goes on
    // to create the connector and bring up tunnel routes.
    connect(connectionManager_, &ConnectionManager::defaultAdapterDetected, this, &Engine::onConnectionManagerDefaultAdapterDetected, Qt::DirectConnection);
#endif

    locationsModel_ = new locationsmodel::LocationsModel(this, connectStateController_, networkDetectionManager_);
#ifdef Q_OS_WIN
    // With the firewall on no ICMP ping leaves this computer: it could only be permitted for every program
    // (ping_policy).
    locationsModel_->setIcmpAllowed([this]() { return !firewallController_->isFirewallWanted() && !isAnyProxySelected(); });
#else
    // With a proxy selected no ping leaves directly.
    locationsModel_->setIcmpAllowed([this]() { return !isAnyProxySelected(); });
#endif
    connect(locationsModel_, &locationsmodel::LocationsModel::whitelistLocationsIpsChanged, this, &Engine::onLocationsModelWhitelistIpsChanged);
    connect(locationsModel_, &locationsmodel::LocationsModel::whitelistCustomConfigsIpsChanged, this, &Engine::onLocationsModelWhitelistCustomConfigIpsChanged);

    vpnShareController_ = new VpnShareController(this, helper_, networkDetectionManager_);
    connect(vpnShareController_, &VpnShareController::connectedWifiUsersChanged, this, &Engine::wifiSharingStateChanged);
    connect(vpnShareController_, &VpnShareController::connectedProxyUsersChanged, this, &Engine::proxySharingStateChanged);
    connect(vpnShareController_, &VpnShareController::wifiSharingFailed, this, &Engine::wifiSharingFailed);
    connect(vpnShareController_, &VpnShareController::proxySharingFailed, this, &Engine::proxySharingFailed);

    keepAliveManager_ = new KeepAliveManager(this, connectStateController_);
    keepAliveManager_->setEnabled(engineSettings_.isKeepAliveEnabled());
    updateDirectProbes();  // a proxy may be set since before; what is created above does not know it yet

    // Left at defaults (auto mode): no ctrld and no custom DNS during emergency connect; the macOS
    // system DNS restore still works.
    emergencyDnsConfigurator_ = new DnsConfigurator(this, helper_);
    // Null sleep events keep the emergency instance out of sleep/wake handling; the main
    // ConnectionManager owns those transitions.
    emergencyConnectionManager_ = new ConnectionManager(this, networkDetectionManager_,
                                                        emergencyDnsConfigurator_, new ConnectionFactory(helper_),
                                                        new ConnectionPlatformPolicy(helper_),
                                                        new EmergencyConnectionAttemptStrategyFactory(), nullptr);
    emergencyConnectionManager_->setPacketSize(packetSize_);
    connect(emergencyConnectionManager_, &ConnectionManager::connected, this, &Engine::onEmergencyConnectionConnected);
    connect(emergencyConnectionManager_, &ConnectionManager::disconnected, this, &Engine::onEmergencyConnectionDisconnected);
    // Queued: the slot re-enters the ConnectionManager (clickDisconnect) and must not run inside its emit.
    connect(emergencyConnectionManager_, &ConnectionManager::reconnecting, this, &Engine::onEmergencyConnectionReconnecting, Qt::QueuedConnection);
    connect(emergencyConnectionManager_, &ConnectionManager::errorDuringConnection, this, &Engine::onEmergencyConnectionError);

    customConfigs_ = new customconfigs::CustomConfigs(this);
    customConfigs_->changeDir(engineSettings_.customOvpnConfigsPath());
    connect(customConfigs_, &customconfigs::CustomConfigs::changed, this, &Engine::onCustomConfigsChanged);

    downloadHelper_ = new DownloadHelper(this, Utils::getPlatformName());
#ifndef Q_OS_WIN  // there only to remove an installer that the official updater left
    connect(downloadHelper_, &DownloadHelper::finished, this, &Engine::onDownloadHelperFinished);
    connect(downloadHelper_, &DownloadHelper::progressChanged, this, &Engine::onDownloadHelperProgressChanged);
#endif

    bridgeApiManager_ = new BridgeApiManager(this);
    connect(bridgeApiManager_, &BridgeApiManager::ipPinFinished, this, &Engine::onIpPinFinished);
    connect(bridgeApiManager_, &BridgeApiManager::ipRotateFinished, this, &Engine::onIpRotateFinished);
    connect(bridgeApiManager_, &BridgeApiManager::apiAvailabilityChanged, this, &Engine::bridgeApiAvailabilityChanged);

    connectivityDiagnostic_ = new ConnectivityDiagnostic(this,
                                                         CrossPlatformObjectFactory::createConnectivityDiagnosticCollector(this, firewallController_),
                                                         networkDetectionManager_,
                                                         firewallController_);

#ifdef Q_OS_MACOS
    autoUpdaterHelper_ = new AutoUpdaterHelper_mac();

    // Connect system extension state change signal
    connect(SystemExtensions_mac::instance(), &SystemExtensions_mac::stateChanged, this, &Engine::onSystemExtensionStateChanged);

    // Preserve the distinction between a failed start and a session that stopped after starting.
    connect(&SplitTunnelExtensionManager::instance(), &SplitTunnelExtensionManager::startFailed, this,
            [this](SPLIT_TUNNEL_START_FAIL_REASON reason) {
        if (SplitTunnelExtensionManager::instance().isActive()) {
            emit splitTunnelingStartFailed(reason);
        }
    }, Qt::QueuedConnection);
#endif

#ifdef Q_OS_WIN
    measurementCpuUsage_ = new MeasurementCpuUsage(this, helper_, connectStateController_);
    connect(measurementCpuUsage_, &MeasurementCpuUsage::detectionCpuUsageAfterConnected, this, &Engine::detectionCpuUsageAfterConnected);
    measurementCpuUsage_->setEnabled(engineSettings_.isTerminateSockets());
#endif

    updateProxySettings();
    updateAdvancedParamsImpl();

    QMetaObject::invokeMethod(this, &Engine::onApiResourcesManagerAmneziawgUnblockParamsFetched);
}

void Engine::onLostConnectionToHelper()
{
#ifdef Q_OS_WIN
    // A service restart (or a stop and start, an upgrade's helper step) also breaks the pipe: keep
    // trying to reach it for a while, then restore this client's state into the new instance. Only a
    // helper that stays unreachable is a lost service (the app exits, as before).
    if (isCleanup_) {
        emit lostConnectionToHelper();
        return;
    }
    if (isRecoveringHelperConnection_) {
        return;
    }
    qCWarning(LOG_BASIC) << "Lost connection to the helper; trying to reach it again";
    isRecoveringHelperConnection_ = true;
    // At once: the protection is not confirmed while the helper cannot be asked, and a restore planned
    // for the instance that answered before is void (the next check decides again).
    protectionHealth_.onConnectionLost();
    ++restoreGeneration_;
    isRestoreScheduled_ = false;
    updateProtectionState();
    lostHelperConnectionTimer_.start();
    QTimer::singleShot(2000, this, &Engine::probeLostHelper);
#else
    emit lostConnectionToHelper();
#endif
}

void Engine::onHelperReconnected()
{
#ifdef Q_OS_WIN
    qCInfo(LOG_BASIC) << "Reconnected to the helper; checking its state";
    QTimer::singleShot(0, this, &Engine::checkHelperProtection);
#endif
}

#ifdef Q_OS_WIN
void Engine::probeLostHelper()
{
    if (!isRecoveringHelperConnection_ || isCleanup_) {
        isRecoveringHelperConnection_ = false;
        return;
    }
    std::string id;
    bool isKeeping = false;
    if (helper_->getHelperInstanceId(id, isKeeping)) {
        qCInfo(LOG_BASIC) << "The helper answers again after" << lostHelperConnectionTimer_.elapsed() << "ms";
        isRecoveringHelperConnection_ = false;
        checkHelperProtection();
        return;
    }
    if (protection_report::shouldGiveUpOnHelper(lostHelperConnectionTimer_.elapsed())) {
        qCCritical(LOG_BASIC) << "The helper could not be reached for" << lostHelperConnectionTimer_.elapsed() << "ms";
        isRecoveringHelperConnection_ = false;
        emit lostConnectionToHelper();
        return;
    }
    QTimer::singleShot(2000, this, &Engine::probeLostHelper);
}

void Engine::startProtectionCheck()
{
    if (protectionCheckTimer_ != nullptr) {
        return;
    }
    protectionCheckTimer_ = new QTimer(this);
    protectionCheckTimer_->setInterval(5000);
    connect(protectionCheckTimer_, &QTimer::timeout, this, &Engine::checkHelperProtection);
    protectionCheckTimer_->start();
}

void Engine::updateProtectionState()
{
    const int state = static_cast<int>(protectionHealth_.state());
    if (state != shownProtectionState_) {
        shownProtectionState_ = state;
        qCInfo(LOG_BASIC) << "The helper's protection state:" << state << "(0 confirmed, 1 restoring, 2 not confirmed)";
        emit helperProtectionStateChanged(state);
    }
}

void Engine::onInstanceSeen(const std::string &instanceId)
{
    if (instanceId.empty() || instanceId == lastSeenInstanceId_) {
        return;
    }
    const bool isRestart = !lastSeenInstanceId_.empty();
    lastSeenInstanceId_ = instanceId;
    if (!isRestart) {
        return;
    }
    // Another instance: the rounds counted, the restore timers and the firewall committed are the old one's.
    qCWarning(LOG_BASIC) << "Another helper instance answers:" << QString::fromStdString(instanceId);
    protectionHealth_.onInstanceChanged();
    ++restoreGeneration_;
    isRestoreScheduled_ = false;
    if (firewallController_) {
        firewallController_->invalidateCommittedState();
    }
    updateProtectionState();
}

void Engine::checkHelperProtection()
{
    if (isCleanup_ || !bInitialized_ || isRestoreScheduled_ || isRecoveringHelperConnection_) {
        return;
    }
    ProtectionReport report;
    const bool hasReport = helper_->getProtectionReport(report);
    if (hasReport) {
        onInstanceSeen(report.instanceId);
    }
    if (hasReport && helper_->knownInstanceId().empty() && !report.isKeepingForClient &&
        !helper_->backend()->isRestoreRequired() && helper_->backend()->restoredInstanceId() == report.instanceId) {
        // First contact: the instance the first connection's handshake found (before any command of
        // this client went to it) is the one this report is from. Another one (the helper restarted
        // in between) gets this client's restore instead.
        helper_->setKnownInstanceId(report.instanceId);
    }
    // Initialized (checked above): this client's state can be restored.
    const auto decision = protectionHealth_.onReport(helper_->knownInstanceId(), hasReport, report,
                                                     helper_->wantedProtection(), true);
    if (decision == protection_report::HealthCheck::Decision::kRestore) {
        qCWarning(LOG_BASIC) << "The helper (instance" << QString::fromStdString(report.instanceId) << ", keeping"
                             << report.isKeepingForClient << ") does not have this client's protection; restoring it";
        scheduleRestore(report.instanceId, protectionHealth_.restoreDelayMs());
    } else if (decision == protection_report::HealthCheck::Decision::kNone && !hasReport) {
        qCWarning(LOG_BASIC) << "No (or a malformed) protection report from the helper: not confirmed";
    }
    confirmFirewallOffIfDone(hasReport, report);
    confirmFirewallOnIfDone(hasReport, report);
    reconnectIfRestoreConfirmed();
    updateProtectionState();
    if (hasReport && !isRestoreScheduled_ && !isRecoveringHelperConnection_) {
        checkDnsProxyRestriction(false);
    }
}

void Engine::checkDnsProxyRestriction(bool isRecoveryOver)
{
    const CONNECT_STATE state = connectStateController_->currentState();
    if (!dnsConfigurator_ || !connectionManager_ || !dnsConfigurator_->isDnsProxyStarted() || !isProxiedSession() ||
        (state != CONNECT_STATE_CONNECTED && state != CONNECT_STATE_CONNECTING) ||
        !firewall_policy::mustStopDnsProxy(helper_->confirmDnsProxyRestricted(), isRecoveryOver)) {
        return;
    }
    qCCritical(LOG_CONNECTION) << "ctrld is not confirmed to be confined to the tunnel any more; it is stopped, and the connection made again";
    dnsConfigurator_->stopDnsProxy();
    if (!connectionManager_->reconnect()) {
        qCWarning(LOG_CONNECTION) << "No dialed connector to reconnect";
    }
}

void Engine::confirmFirewallOffIfDone(bool hasReport, const ProtectionReport &report)
{
    // From the report's own firewall fields (review round 4, A1), not the overall protection verdict:
    // an excluded program that cannot be identified keeps that warning, not the firewall on.
    if (protection_report::onFirewallOffReport(firewallOffConfirmation_, helper_->knownInstanceId(), hasReport, report,
                                               helper_->wantedProtection())) {
        qCInfo(LOG_BASIC) << "The helper confirms the firewall is off";
        emit firewallStateChanged(false);
    }
    updateFirewallPending();
}

void Engine::confirmFirewallOnIfDone(bool hasReport, const ProtectionReport &report)
{
    // Review round 5, 1: an on whose answer was false or lost, verified from the current instance's
    // report (an answer lost after the helper applied it, or a restore that replayed it).
    if (protection_report::onFirewallOnReport(firewallOnConfirmation_, helper_->knownInstanceId(), hasReport, report,
                                              helper_->wantedProtection())) {
        qCInfo(LOG_BASIC) << "The helper confirms the firewall is on";
        emit firewallStateChanged(true);
    }
    updateFirewallPending();
}

bool Engine::checkHelperAfterTunnelLoss()
{
    // A graceful stop of the helper closes this client's pipe before it ends OpenVPN, so at the tunnel
    // loss the pipe is already gone; the broken pipe would otherwise be noticed only at the next
    // command (after the redial had failed). The probe returns at once while the service is down.
    bool doesHelperAnswer = isRecoveringHelperConnection_;  // not probed again while it is recovered
    if (!isCleanup_ && !isRecoveringHelperConnection_) {
        std::string id;
        bool isKeeping = false;
        doesHelperAnswer = helper_->getHelperInstanceId(id, isKeeping);
    }
    if (protection_report::shouldStartHelperRecoveryAfterTunnelLoss(isCleanup_, isRecoveringHelperConnection_, doesHelperAnswer)) {
        qCWarning(LOG_BASIC) << "The tunnel ended and the helper does not answer: it is restarting";
        onLostConnectionToHelper();
    }
    return protection_report::isHelperRestarting(isRecoveringHelperConnection_, helper_->backend()->isRestoreRequired());
}

void Engine::confirmFirewallOnIfApplied()
{
    // A later update (a resend, a refresh) the helper applied completely confirms an on waiting.
    if (firewallOnConfirmation_.onConfirmation(firewall_policy::isOnApplied(*firewallController_),
                                               !firewallController_->isFirewallOffRequested())) {
        qCInfo(LOG_BASIC) << "The firewall update applied completely: the firewall is on";
        emit firewallStateChanged(true);
    }
    updateFirewallPending();
}

void Engine::updateFirewallPending()
{
    if (firewallController_ && !firewallController_->isFirewallOffRequested()) {
        firewallOffConfirmation_.onFirewallOnRequested();  // an on request since supersedes it
    }
    if (firewallController_ && firewallController_->isFirewallOffRequested()) {
        firewallOnConfirmation_.onFirewallOffRequested();  // an off request since supersedes it
    }
    const bool isOffPending = firewallOffConfirmation_.isAwaiting();
    const bool isOnPending = firewallOnConfirmation_.isAwaiting();
    if (isOffPending != isFirewallOffPendingShown_ || isOnPending != isFirewallOnPendingShown_) {
        isFirewallOffPendingShown_ = isOffPending;
        isFirewallOnPendingShown_ = isOnPending;
        emit firewallPendingChanged(isOffPending, isOnPending);
    }
}

bool Engine::isHelperRecoveryOutstanding() const
{
    return protection_report::shouldDeferAutomaticAttempt(true, isRecoveringHelperConnection_,
                                                          helper_->backend()->isRestoreRequired(), protectionHealth_.state());
}

void Engine::reconnectIfRestoreConfirmed()
{
    if (!connectionManager_ || isHelperRecoveryOutstanding()) {
        return;
    }
    // An attempt held while the recovery was outstanding (the connector had exited): started once.
    if (connectionManager_->resumeDeferredAttempt()) {
        reconnectAfterRestore_.cancel();
        return;
    }
    if (reconnectAfterRestore_.onState(protectionHealth_.state())) {
        qCWarning(LOG_BASIC) << "The restore is confirmed; reconnecting the tunnel that did not survive the helper's restart";
        if (!connectionManager_->reconnect()) {
            qCWarning(LOG_BASIC) << "No dialed connector to reconnect (it ended; its redial, if any, was held and started above)";
        }
    }
}

void Engine::scheduleRestore(const std::string &instanceId, int delayMs)
{
    isRestoreScheduled_ = true;
    const quint64 generation = ++restoreGeneration_;
    QTimer::singleShot(delayMs, this, [this, instanceId, generation]() {
        if (generation != restoreGeneration_) {
            return;  // another instance answered, or another restore was scheduled since
        }
        restoreHelperState(instanceId);
    });
}

void Engine::restoreHelperState(const std::string &instanceId)
{
    isRestoreScheduled_ = false;
    if (isCleanup_) {
        return;
    }
    // The instance may have changed again since: the restore is refused then, and counted as a
    // failed round; the next check restores into the new one.
    const auto result = helper_->restoreClientState(instanceId);
    if (result.hasReport) {
        onInstanceSeen(result.report.instanceId);
    }
    const bool isRetargeted = protection_report::isRestoreAnsweredByAnotherInstance(instanceId, result.hasReport,
                                                                                    result.report.instanceId);
    if (isRetargeted || (result.isTaken && !helper_->backend()->onInstanceRestored(instanceId))) {
        // Another instance answers now (it restarted again): not a failed round of this one, and no
        // success for it is published. The next check targets the instance that answers, now.
        qCWarning(LOG_BASIC) << "The restore for helper instance" << QString::fromStdString(instanceId)
                             << "is stale; retargeting the instance that answers now";
        QTimer::singleShot(0, this, &Engine::checkHelperProtection);
        updateProtectionState();
        return;
    }
    if (result.isTaken) {
        // The helper's keep for this client ended; commands go to this instance again.
        helper_->setKnownInstanceId(instanceId);
        if (result.isTunnelGone && connectionManager_) {
            // Not before the restore is confirmed: a reconnect would dial out through rules that may
            // be incomplete (the session stays fail-closed until then; disconnect stays available).
            qCWarning(LOG_BASIC) << "The tunnel did not survive the helper's restart; reconnecting once the restore is confirmed";
            reconnectAfterRestore_.onTunnelGone();
        }
        if (udpExemption_) {
            udpExemption_->onHelperRestored(result.isTunnelGone);
        }
    }
    const int nextDelayMs = protectionHealth_.onRestoreResult(instanceId, result.isTaken, result.hasReport, result.report,
                                                              helper_->wantedProtection());
    confirmFirewallOffIfDone(result.hasReport, result.report);
    confirmFirewallOnIfDone(result.hasReport, result.report);
    reconnectIfRestoreConfirmed();
    if (protectionHealth_.state() == protection_report::State::kConfirmed) {
        qCInfo(LOG_BASIC) << "This client's state is restored into helper instance" << QString::fromStdString(instanceId)
                          << "and confirmed";
    } else if (nextDelayMs >= 0) {
        qCWarning(LOG_BASIC) << "Restore into the helper not confirmed (answered" << result.isAnswered << ", complete"
                             << result.isComplete << ", taken" << result.isTaken << "); retrying in" << nextDelayMs << "ms";
        scheduleRestore(instanceId, nextDelayMs);
    } else {
        // The rules in place stay (a restore that fails changes nothing); what this client asked for is
        // not confirmed. Late restores follow from the periodic check.
        qCCritical(LOG_BASIC) << "This client's state could not be confirmed in the helper; protection not confirmed";
    }
    updateProtectionState();
    if (!isRestoreScheduled_) {
        checkDnsProxyRestriction(true);
    }
}
#endif

void Engine::onInitializeHelper(INIT_HELPER_RET ret)
{
    // Covers the wait between Engine::init returning and the helper being ready.
    WS_DEBUG_TRACE_SCOPE("Engine::onInitializeHelper");
    bool isAuthHashExists =  !WSNet::instance()->apiResourcersManager()->authHash().empty();
    if (ret == INIT_HELPER_SUCCESS)
    {
        // If a previous run staged an installer (and we never got a chance to clean it
        // up — e.g. the installer ran successfully and we're now the post-update launch,
        // or the user cancelled, or we crashed between stage and launch), wipe the
        // helper-protected staging dir now. Tracking this with a "did we stage" flag
        // rather than a version compare so it survives downgrades to pre-fix versions
        // that don't maintain the flag. Done outside mutex_ so an unhealthy helper here
        // does not block the rest of engine init.
        {
            QSettings s;
            if (s.value("engine/pendingInstallerCleanup", false).toBool()) {
                helper_->installerCleanupStaged();
                s.setValue("engine/pendingInstallerCleanup", false);
            }
        }

        QMutexLocker locker(&mutex_);
        qCInfo(LOG_BASIC) << "Helper version" << helper_->getHelperVersion();
        bInitialized_ = true;

        // Must run before initPart2() to avoid a deadlock: initPart2() queues the
        // autoEnableAntiCensorship signal to the GUI thread, which may call back into
        // setSettings() and block on mutex_.  finishActiveConnections() blocks waiting
        // for IKEv2 completion handlers that run on the main/GUI queue, so if the GUI
        // thread is already blocked on mutex_, neither thread can make progress.
        ConnectionFactory::finishActiveConnections(helper_);
        DnsConfigurator::finishActiveDns(helper_);

        initPart2();

        // turn off split tunneling (for case the state remains from the last launch)
        helper_->sendConnectStatus(false, engineSettings_.isTerminateSockets(), engineSettings_.isAllowLanTraffic(), AdapterGatewayInfo::detectAndCreateDefaultAdapterInfo(), AdapterGatewayInfo(), QString(), types::Protocol());

        helper_->setSplitTunnelingSettings(false, false, false, QStringList(), QStringList(), QStringList());

    #ifdef Q_OS_WIN
        startProtectionCheck();
        // check BFE service status
        if (!BFEService::isRunning(helper_))
        {
            emit initFinished(ENGINE_INIT_BFE_SERVICE_FAILED, isAuthHashExists, engineSettings_);
        }
        else
        {
            emit initFinished(ENGINE_INIT_SUCCESS, isAuthHashExists, engineSettings_);
        }
    #else
        emit initFinished(ENGINE_INIT_SUCCESS, isAuthHashExists, engineSettings_);
    #endif
    }
    else if (ret == INIT_HELPER_FAILED)
    {
        emit initFinished(ENGINE_INIT_HELPER_FAILED, isAuthHashExists, engineSettings_);
    }
    else if (ret == INIT_HELPER_USER_CANCELED)
    {
        emit initFinished(ENGINE_INIT_HELPER_USER_CANCELED, isAuthHashExists, engineSettings_);
    }
    else
    {
        WS_ASSERT(false);
    }
}

void Engine::cleanupImpl(bool isUpdating)
{
    // Ensure this slot only gets invoked once.
    disconnect(this, &Engine::initCleanup, nullptr, nullptr);

    if (isCleanupFinished_) {
        qCCritical(LOG_BASIC) << "WARNING - Engine::cleanupImpl called repeatedly. Verify code logic as this should not happen.";
        return;
    }

    qCDebug(LOG_BASIC) << "Cleanup started";

    isCleanup_ = true;
    // Review of d12099f7, finding 1: WSNet is destroyed below and events are pumped while the tunnel
    // disconnects; no saved-session retry or proxy check may run then.
    sessionRetryScheduler_.shutdown();
    if (proxyReachabilityTimer_ != nullptr) {
        proxyReachabilityTimer_->stop();
    }
#ifdef Q_OS_WIN
    if (protectionCheckTimer_ != nullptr) {
        protectionCheckTimer_->stop();
    }
#endif
    // Before WSNet::cleanup() joins wsnet's thread: a whitelist callback waiting for the engine thread
    // (busy here) must return first.
    hostIpsHandOff_.shutdown();
    saveWsnetSettings();
    // stop all network requests here, because we won't have callback's called for deleted objects
    WSNet::cleanup();

#ifdef Q_OS_MACOS
    // Before the blocking disconnects: the proxy must stop before the tunnel drops (as on reconnect),
    // and the stop is queued to the macOS main queue, which only pumps until cleanup finishes.
    SplitTunnelExtensionManager::instance().stopExtension();
#endif

    if (emergencyConnectionManager_) {
        emergencyConnectionManager_->blockingDisconnect(false);
    }

    if (connectionManager_) {
        testVPNTunnel_->stopTests();
        bool bWasIsConnected = !connectionManager_->isDisconnected();
        connectionManager_->blockingDisconnect(false);
        if (bWasIsConnected) {
#ifdef Q_OS_WIN
            enableDohSettings();
#endif
            qCInfo(LOG_BASIC) << "Cleanup, connection manager disconnected";
        } else {
            qCInfo(LOG_BASIC) << "Cleanup, connection manager no need disconnect";
        }

        connectionManager_->removeIkev2ConnectionFromOS();
    }
#ifdef Q_OS_WIN
    // The proxied DNS leak filter is not persistent; don't leave it behind the app either.
    if (proxiedDnsLeakFilter_) {
        proxiedDnsLeakFilter_->onShutdown();
    }
#endif

    // turn off split tunneling
    if (helper_) {
        helper_->sendConnectStatus(false, engineSettings_.isTerminateSockets(), engineSettings_.isAllowLanTraffic(), AdapterGatewayInfo::detectAndCreateDefaultAdapterInfo(), AdapterGatewayInfo(), QString(), types::Protocol());
        helper_->setSplitTunnelingSettings(false, false, false, QStringList(), QStringList(), QStringList());
    }

#ifdef Q_OS_WIN
    helper_->removeAppNetworkProfiles();
#endif

    if (vpnShareController_) {
        vpnShareController_->stopWifiSharing();
        vpnShareController_->userStopProxySharing();
    }

    if (helper_ && firewallController_) {
        if (firewallController_->firewallActualState() && !isUpdating && !engineSettings_.firewallSettings().isAlwaysOnMode()) {
            qCInfo(LOG_BASIC) << "Turning firewall off for non-always-on, non-upgrade app shutdown";
            firewallController_->firewallOff();
        }

        if (isUpdating) {
            // If we're updating, we temporarily enable firewall on boot.  This tells the helper (once it relaunches)
            // that it should keep the firewall on.  If we don't do this, the firewall blips out briefly when the new helper starts,
            // until the app re-enables the firewall.
            qCInfo(LOG_BASIC) << "Turning on firewall on boot for update";
            // The boot rules cannot scope by program, so they get both lists.
            firewallController_->setFirewallOnBoot(true, firewallIpsWhileNotConnected() + firewallWindscribeOnlyIpsWhileNotConnected(),
                                                   engineSettings_.isAllowLanTraffic());
        }
    }

#ifdef Q_OS_WIN
    helper_->setIPv6EnabledInFirewall(true);
#endif

    SAFE_DELETE(loginWaitForNetworkConnectivity_);
    SAFE_DELETE(connectivityDiagnostic_);
    SAFE_DELETE(vpnShareController_);
    SAFE_DELETE(emergencyConnectionManager_);
    SAFE_DELETE(connectionManager_);
    SAFE_DELETE(dnsConfigurator_);
    SAFE_DELETE(emergencyDnsConfigurator_);
    SAFE_DELETE(customConfigs_);
    SAFE_DELETE(customOvpnAuthCredentialsStorage_);
    SAFE_DELETE(firewallController_);
    SAFE_DELETE(keepAliveManager_);
    SAFE_DELETE(inititalizeHelper_);
#ifdef Q_OS_WIN
    SAFE_DELETE(measurementCpuUsage_);
#endif
    SAFE_DELETE(helper_);
    SAFE_DELETE(myIpManager_);
    SAFE_DELETE(locationsModel_);
    SAFE_DELETE(networkDetectionManager_);
    SAFE_DELETE(downloadHelper_);
    isCleanupFinished_ = true;
    qCInfo(LOG_BASIC) << "Cleanup finished";

#ifdef Q_OS_WIN
    crashHandler_.reset();
#endif

    // Do not accept any new events.
    disconnect(this);
    // Clear any existing events.
    QCoreApplication::removePostedEvents(this);
    // Quit this thread.
    thread()->quit();
}

void Engine::enableBFE_winImpl()
{
#ifdef Q_OS_WIN
    bool success = BFEService::start(helper_);
    if (success) {
        emit bfeEnableFinished(ENGINE_INIT_SUCCESS, !WSNet::instance()->apiResourcersManager()->authHash().empty(), engineSettings_);
    } else {
        emit bfeEnableFinished(ENGINE_INIT_BFE_SERVICE_FAILED, !WSNet::instance()->apiResourcersManager()->authHash().empty(), engineSettings_);
    }
#endif
}

void Engine::recordInstallImpl()
{
    WSNet::instance()->serverAPI()->recordInstall(true, [](ServerApiRetCode serverApiRetCode, const std::string &jsonData) {
        // nothing to do in callback, just log message
        qCInfo(LOG_BASIC) << "The recordInstall request finished with an answer:" << jsonData;
    });
}

void Engine::sendConfirmEmailImpl()
{
    if (isLoggedIn_) {
        WSNet::instance()->serverAPI()->confirmEmail(WSNet::instance()->apiResourcersManager()->authHash(),
                                                            [this](ServerApiRetCode serverApiRetCode, const std::string &jsonData) {
            emit confirmEmailFinished(serverApiRetCode == ServerApiRetCode::kSuccess);
        });
    }
}

void Engine::connectClickImpl(const LocationID &locationId, const types::ConnectionSettings &connectionSettings, const QPair<QString, QString> &pinnedNode,
                              bool isAppStart)
{
    isAppStartRequest_ = isAppStart;
    pendingDisconnectError_ = ConnectError::kNoError;
#ifdef Q_OS_WIN
    reconnectAfterRestore_.cancel();  // this request supersedes it
#endif
    // The proxy settings this request is made with, kept until the session ends.
    isEmergencyRequest_ = false;
    requestProxySettings_.onRequest(ProxyServerController::instance().getCurrentProxySettings());
    // A location switch never passes through DISCONNECTED: point the API, the firewall's proxy
    // exception and imported-server probes at this request's proxy now (e.g. a direct session, then
    // Throne turned on and an imported profile picked: no more direct lookups or pings of it).
    applyEngineTrafficProxy();
    connectImpl(locationId, connectionSettings, pinnedNode);
}

#ifdef Q_OS_WIN
proxy_owner::UdpExemption::Apps Engine::findExcludedProxyApps()
{
    proxyOwnerFinding_.reset();
    if (!isSplitTunnelActive_ || !isSplitTunnelExclude_ || splitTunnelFiles_.isEmpty()) {
        return {};
    }
    const types::ProxySettings proxy = requestProxySettings();
    const QHostAddress address(proxy.address());
    if (proxy.option() != PROXY_OPTION_SOCKS || address.protocol() != QAbstractSocket::IPv4Protocol || !address.isLoopback()) {
        return {};
    }
    proxyOwnerFinding_ = proxy_owner::findProxyOwner(proxy.address(), static_cast<quint16>(proxy.getPort()), splitTunnelFiles_);
    if (proxyOwnerFinding_->verdict != proxy_owner::Verdict::kExcluded) {
        return {};
    }
    QStringList paths = proxyOwnerFinding_->ownerPaths;
    paths.removeDuplicates();
    proxy_owner::UdpExemption::Apps apps;
    for (const QString &path : std::as_const(paths)) {
        apps.push_back(path.toStdWString());
    }
    return apps;
}
#endif

void Engine::updateScopedEndpoints()
{
    firewallController_->setScopedEndpoints(firewallExceptions_.getScopedEndpoints(
        connectStateController_->currentState() == CONNECT_STATE_CONNECTED,
        engineSettings_.firewallSettings().mode == FIREWALL_MODE_ALWAYS_ON_PLUS));
}

void Engine::onSocksUdpRelayNegotiated(const QString &ip, uint port)
{
    const QString proxy = requestProxySettings().address();
    const uint permitted = firewall_policy::relayPortToPermit(proxy, ip, port);
    if (permitted == 0 && firewall_policy::isInLocalNetwork(ip) && !engineSettings_.isAllowLanTraffic()) {
        qCWarning(LOG_CONNECTION) << "The SOCKS5 proxy's UDP relay is at another address in the local network than the proxy."
                                     " The firewall does not open it; without an answer over UDP the connection goes on to"
                                     " OpenVPN TCP through the proxy where the connection settings or profile permit it.";
    }
    bool isChanged = false;
    firewallExceptions_.setSocksRelayPort(permitted, isChanged);
    if (isChanged) {
        updateFirewallSettings();
    }
}

void Engine::onHostnameLookupChanged(bool isActive)
{
    bool isChanged = false;
    firewallExceptions_.setHostnameLookup(isActive, isChanged);
    if (isChanged) {
        updateFirewallSettings();
    }
}

void Engine::onAttemptStarting(bool isSocksUdp)
{
    // The previous attempt's relay; this one's is not known before OpenVPN has asked for it.
    onSocksUdpRelayNegotiated(QString(), 0);
    bool isChanged = false;
    firewallExceptions_.setCtrldBootstrap(dnsConfigurator_->needsDnsProxyBootstrap(), isChanged);
    if (isChanged) {
        updateFirewallSettings();  // before ctrld starts
    }
#ifdef Q_OS_WIN
    // Decided, and confirmed by the helper, before the attempt opens anything at the proxy; for any other
    // attempt (the TCP fallback included) an exemption left from before is removed here.
    udpExemption_->onAttempt(isSocksUdp);
    if (!isSocksUdp || !proxyOwnerFinding_) {
        return;
    }

    // Diagnostics only: Exclusive split tunneling rebinds every non-TCP socket of an excluded program to
    // the physical adapter, which breaks a local proxy's UDP relay (docs/fork-windows-build.md). Tell the
    // user once if the program serving the proxy is excluded and not exempted from that. Nothing about the
    // attempt or the exclusions changes: the attempt goes ahead as configured (whether a TCP fallback follows depends on
    // the connection mode or profile; manual UDP and UDP-only profiles stop with the UDP error).
    const types::ProxySettings proxy = requestProxySettings();
    const proxy_owner::Finding finding = *proxyOwnerFinding_;
    const QString owners = finding.ownerPaths.join(", ");
    const bool isMissing = udpExemption_->isMissing();
    const QString key = QString::fromLatin1(proxy_owner::toString(finding.verdict)) + "|" + QString::number(proxy.getPort()) + "|" + owners +
                        (isMissing ? "|not exempted" : "");
    if (!proxyOwnerReported_.firstTime(key.toStdWString())) {
        return;   // repeated attempts and retries: reported already
    }
    switch (finding.verdict) {
    case proxy_owner::Verdict::kExcluded:
        if (!isMissing) {
            qCInfo(LOG_CONNECTION) << "SOCKS5 proxy served by" << owners << "- excluded in split tunneling, its UDP sockets are not moved"
                                      " to the physical adapter during this attempt";
            break;
        }
        qCWarning(LOG_CONNECTION) << "The SOCKS5 proxy at" << proxy.address() + ":" + QString::number(proxy.getPort())
                                  << "is served by" << owners
                                  << "which is excluded in split tunneling (Exclusive). Its UDP sockets are moved to the physical"
                                     " adapter, and the exemption from that is not in place ("
                                  << udp_redirect_exemption::toString(udpExemption_->state())
                                  << "), so OpenVPN UDP through this proxy is not expected to work. The attempt goes ahead"
                                     " unchanged; TCP fallback follows only where the connection settings or profile permit it.";
        emit socksUdpProxyOwnerExcluded(finding.ownerPaths.value(0));
        break;
    case proxy_owner::Verdict::kNotExcluded:
        qCInfo(LOG_CONNECTION) << "SOCKS5 proxy served by" << owners << "- not excluded in split tunneling";
        break;
    default:
        qCInfo(LOG_CONNECTION) << "SOCKS5 proxy owner check:" << proxy_owner::toString(finding.verdict) << owners << finding.detail;
        break;
    }
#endif
}

types::ProxySettings Engine::requestProxySettings() const
{
    return requestProxySettings_.get(ProxyServerController::instance().getCurrentProxySettings());
}

void Engine::connectImpl(const LocationID &locationId, const types::ConnectionSettings &connectionSettings, const QPair<QString, QString> &pinnedNode)
{
    locationId_ = locationId;
    connectionSettingsOverride_ = connectionSettings;
    pinnedNode_ = pinnedNode;
#ifdef Q_OS_WIN
    // Decide who holds the DNS leak filter from this request's proxy setting (doConnect() builds the
    // request with it) before an earlier session is told to stop: its connector's teardown must not
    // leave a proxied replacement without the filter. Runs again when this is re-entered after that
    // session has ended.
    if (proxiedDnsLeakFilter_) {
        proxiedDnsLeakFilter_->onConnectRequest(requestProxySettings().isProxyEnabled(),
                                                !connectionManager_->isDisconnected());
    }
#endif
    // with bridge API token requests suppressed, pinIp is a successful no-op that would report an unverified IP, so drop the pin
    if (ExtraConfig::instance().getSuppressApiToken()) {
        pinnedNode_.second.clear();
    }

    // if connected, then first disconnect
    if (!connectionManager_->isDisconnected())
    {
        connectionManager_->setProperty("senderSource", "reconnect");
        connectionManager_->clickDisconnect();
        return;
    }

    if (isBlockConnect_ && !locationId_.isCustomConfigsLocation())
    {
        connectStateController_->setDisconnectedState(DISCONNECTED_WITH_ERROR, ConnectError::kAccountBlocked);
        myIpManager_->getIP(1);
        return;
    }

    addCustomRemoteIpToFirewallIfNeed();

#ifdef Q_OS_WIN
    DnsInfo_win::outputDebugDnsInfo();
#endif

    stopFetchingServerCredentials();

    // Before turning on the firewall, check that the local DNS server is available, if set to local.
    // We do this here because once the firewall is enabled, it may block the local DNS from functioning briefly,
    // which can cause bad detection results.
    if (engineSettings_.connectedDnsInfo().type == CONNECTED_DNS_TYPE_LOCAL) {
        // This should succeed very quickly usually, so it's fine to block here
        if (!NetworkUtils::DnsChecker::checkAvailabilityBlocking()) {
            qCWarning(LOG_CONNECTION) << "Local DNS server is not available, abort connection";
            // The frontend error handler shows the message and reverts Connected DNS to Auto. On
            // macOS this transition also tears down the split tunnel extension.
            connectStateController_->setDisconnectedState(DISCONNECTED_WITH_ERROR, ConnectError::kLocalDnsServerNotAvailable);
            myIpManager_->getIP(1);
            return;
        }
    }

    if (engineSettings_.firewallSettings().mode == FIREWALL_MODE_AUTOMATIC && engineSettings_.firewallSettings().when == FIREWALL_WHEN_BEFORE_CONNECTION)
    {
        // An off still waiting counts as off: Automatic mode's firewall before connecting supersedes it.
        bool bFirewallStateOn = firewallController_->isOnForRefresh();
        if (!bFirewallStateOn) {
            qCInfo(LOG_BASIC) << "Automatic enable firewall before connection";
            updateScopedEndpoints();
            firewallController_->firewallOn(
                firewallExceptions_.connectingIp(),
                firewallIpsWhileNotConnected(),
                engineSettings_.isAllowLanTraffic(),
                locationId_.isCustomConfigsLocation(),
                false,
                firewallWindscribeOnlyIpsWhileNotConnected());
            reportFirewallOnRequested();
        }
    }
#ifdef Q_OS_WIN
    // With a proxy set, connecting starts only once the helper has confirmed the DNS leak filter's
    // blocks: otherwise a router acting as DNS stays reachable through the LAN permit. The filter keeps
    // being retried in the background.
    // doConnect() builds the request with these proxy settings.
    if ((proxiedDnsLeakFilter_ && !proxiedDnsLeakFilter_->mayConnect(requestProxySettings().isProxyEnabled())) ||
        !isFirewallDnsProtected()) {
        qCCritical(LOG_CONNECTION) << "DNS leak protection could not be set up, abort connection";
        connectStateController_->setDisconnectedState(DISCONNECTED_WITH_ERROR, ConnectError::kDnsLeakProtectionFailed);
        myIpManager_->getIP(1);
        return;
    }
#endif
    doConnect(true);
}

void Engine::disconnectClickImpl(DISCONNECT_REASON reason)
{
#ifdef Q_OS_WIN
    reconnectAfterRestore_.cancel();  // the user's disconnect stands
#endif
    stopFetchingServerCredentials();
    connectionManager_->setProperty("senderSource", QVariant());
    connectionManager_->clickDisconnect(reason);
}

void Engine::sendDebugLogImpl()
{
    QString userName;
    api_responses::SessionStatus ss(WSNet::instance()->apiResourcersManager()->sessionStatus());
    userName = ss.getUsername();

    QString log = log_utils::MergeLog::mergePrevLogs();
    log += "================================================================================================================================================================================================\n";
    log += "================================================================================================================================================================================================\n";
    log += log_utils::MergeLog::mergeLogs();

    WSNet::instance()->serverAPI()->debugLog(userName.toStdString(), log.toStdString(),
        [this](ServerApiRetCode serverApiRetCode, const std::string &jsonData) {

            if (serverApiRetCode != ServerApiRetCode::kSuccess) {
                qCWarning(LOG_BASIC) << "DebugLog returned failed error code:" << (int)serverApiRetCode;
                emit sendDebugLogFinished(false);
                return;
            }

            api_responses::DebugLog debugLog(jsonData);
            if (debugLog.isSuccess()) {
                qCInfo(LOG_BASIC) << "DebugLog sent";
                emit sendDebugLogFinished(true);
            } else {
                qCWarning(LOG_BASIC) << "DebugLog returned error in json:" << QString::fromStdString(jsonData);
                emit sendDebugLogFinished(false);
            }
    });
}

void Engine::getWebSessionTokenImpl(WEB_SESSION_PURPOSE purpose)
{
    WSNet::instance()->serverAPI()->webSession(WSNet::instance()->apiResourcersManager()->authHash(),
                                             [this, purpose](ServerApiRetCode serverApiRetCode, const std::string &jsonData) {
        if (serverApiRetCode == ServerApiRetCode::kSuccess) {
            api_responses::WebSession webSession(jsonData);
            emit webSessionToken(purpose, webSession.token());
        } else {
            // Failure indicated by empty token
            emit webSessionToken(purpose, "");
        }
    });
}

// function consists of two parts (first - disconnect if need, second - do other logout stuff)
void Engine::logoutImpl(bool keepFirewallOn)
{
    if (!connectionManager_->isDisconnected())
    {
        connectionManager_->setProperty("senderSource", (keepFirewallOn ? "logoutImplKeepFirewallOn" : "logoutImpl"));
        connectionManager_->clickDisconnect();
    }
    else
    {
        logoutImplAfterDisconnect(keepFirewallOn);
    }
}

void Engine::cancelLoginWork()
{
    // The work of every login and signup started before: its credentials, its connectivity wait, the
    // session retry and the attempts in flight. Completions that arrive for it later are ignored.
    // wsnet's part of it as well: its own retries of a login would otherwise go on.
    if (WSNet::instance()->apiResourcersManager()->cancelLogin()) {
        loginWork_.onTokenRequestsDropped();
    }
    loginWork_.cancel();
    loginCredentials_.reset();
    signupCredentials_.reset();
    if (loginWaitForNetworkConnectivity_) {
        loginWaitForNetworkConnectivity_->disconnect(this);
        SAFE_DELETE_LATER(loginWaitForNetworkConnectivity_);
    }
    tryLoginNextConnectOrDisconnect_ = false;  // a session login deferred until online, even before login
}

bool Engine::endLoginBeforeProxyChange()
{
    const bool isDropped = WSNet::instance()->apiResourcersManager()->cancelLogin();
    if (!login_proxy::isLoginEndedByProxyChange(isDropped, loginWork_.isHeld(), loginWork_.isTokenRequestInFlight())) {
        return false;
    }
    qCInfo(LOG_BASIC) << "The proxy settings changed during a login; it was stopped and is not sent again";
    if (isDropped) {
        loginWork_.onTokenRequestsDropped();
    }
    cancelLoginWork();
    return true;
}

void Engine::logoutImplAfterDisconnect(bool keepFirewallOn)
{
    cancelLoginWork();
    locationsModel_->clear();

#if defined(Q_OS_MACOS) || defined(Q_OS_LINUX)
    firewallController_->setFirewallOnBoot(false);
#endif

    if (isLoggedIn_) {
        WSNet::instance()->apiResourcersManager()->logout();
        loginWork_.onTokenRequestsDropped();  // wsnet drops the results of requests made before (its epoch)
        isLoggedIn_ = false;
        tryLoginNextConnectOrDisconnect_ = false;
    }
    sessionConfirmation_.onLogout();

    if (connectionManager_) {
        connectionManager_->removeStoredConfig();
        connectionManager_->removeIkev2ConnectionFromOS();
    }

    if (!keepFirewallOn)
    {
        turnFirewallOff();
    }

    emit logoutFinished();
}

void Engine::continueWithUsernameAndPasswordImpl(const QString &username, const QString &password, bool bSave)
{
    // if username and password is empty, then disconnect
    if (username.isEmpty() && password.isEmpty()) {
        connectionManager_->clickDisconnect();
    } else {
        if (bSave) {
            customOvpnAuthCredentialsStorage_->setAuthCredentials(pendingCustomOvpnConfigFilename_, username, password);
        }
        lastUsernameForCustomConfig_ = username;
        connectionManager_->continueWithUsernameAndPassword(username, password, isNeedReconnectAfterRequestAuth_);
    }
}

void Engine::continueWithPasswordImpl(const QString &password, bool bSave)
{
    // if password is empty, then disconnect
    if (password.isEmpty()) {
        connectionManager_->clickDisconnect();
    } else {
        if (bSave) {
            customOvpnAuthCredentialsStorage_->setAuthCredentials(pendingCustomOvpnConfigFilename_, "", password);
        }
        connectionManager_->continueWithPassword(password);
    }
}

void Engine::continueWithPrivKeyPasswordImpl(const QString &password, bool bSave)
{
    // if password is empty, then disconnect
    if (password.isEmpty()) {
        connectionManager_->clickDisconnect();
    } else {
        if (bSave) {
            customOvpnAuthCredentialsStorage_->setPrivKeyPassword(pendingCustomOvpnConfigFilename_, password);
        }
        connectionManager_->continueWithPrivKeyPassword(password, isNeedReconnectAfterRequestAuth_);
    }
}

void Engine::gotoCustomOvpnConfigModeImpl()
{
    api_responses::ServerList serverLocations(WSNet::instance()->apiResourcersManager()->serverLocations());
    api_responses::StaticIps staticIps(WSNet::instance()->apiResourcersManager()->staticIps());
    updateServerLocations(serverLocations, staticIps);
    myIpManager_->getIP(1);
    doCheckUpdate();
    emit gotoCustomOvpnConfigModeFinished();
}

void Engine::updateCurrentInternetConnectivityImpl()
{
    online_ = networkDetectionManager_->isOnline();
    emit internetConnectivityChanged(online_);
}

void Engine::reconnectImpl()
{
    connectionManager_->reconnect();
}

void Engine::updateCurrentNetworkInterfaceImpl()
{
    if (!networkDetectionManager_ || !helper_) {
        return;
    }

    types::NetworkInterface networkInterface;
    networkDetectionManager_->getCurrentNetworkInterface(networkInterface, true);

    if (!bPrevNetworkInterfaceInitialized_ || networkInterface != prevNetworkInterface_)
    {
        prevNetworkInterface_ = networkInterface;
        bPrevNetworkInterfaceInitialized_ = true;

        if (helper_ && connectStateController_->currentState() == CONNECT_STATE_DISCONNECTED) {
            helper_->sendConnectStatus(false,
                                       engineSettings_.isTerminateSockets(),
                                       engineSettings_.isAllowLanTraffic(),
                                       AdapterGatewayInfo::detectAndCreateDefaultAdapterInfo(),
                                       AdapterGatewayInfo(),
                                       QString(),
                                       types::Protocol());
        }

        if (vpnShareController_) {
            vpnShareController_->onNetworkChange(networkInterface);
        }

        emit networkChanged(networkInterface);
    }
}

void Engine::firewallOnImpl()
{
    updateFirewallSettings(true);
    reportFirewallOnRequested();
    updateFirewallOnBoot();
}

void Engine::reportFirewallOnRequested()
{
#ifdef Q_OS_WIN
    // Review round 5, 1: on only once the helper applied it completely; otherwise (false: absent, partly
    // installed, the DNS baseline or a permit missing; or a lost answer) what was last established stays
    // shown, with the on requested and not confirmed, until an update applies it completely or a report
    // from the current instance verifies it. Not guessed off either. A request again resends it.
    firewallOffConfirmation_.onFirewallOnRequested();  // an off still waiting is superseded
    if (firewallOnConfirmation_.onRequested(firewall_policy::isOnApplied(*firewallController_))) {
        emit firewallStateChanged(true);
    } else {
        qCWarning(LOG_BASIC) << "Firewall on requested, not confirmed by the helper; shown as requested until it is";
        QTimer::singleShot(0, this, &Engine::checkHelperProtection);
    }
    updateFirewallPending();
#else
    emit firewallStateChanged(true);
#endif
}

void Engine::firewallOffImpl()
{
    turnFirewallOff();
    updateFirewallOnBoot();
}

void Engine::turnFirewallOff()
{
    firewallController_->firewallOff();
#ifdef Q_OS_WIN
    const auto result = firewallController_->lastFirewallOffResult();
    if (!firewallOffConfirmation_.onRequested(result)) {
        // Still on (or not known to be off): said so, and claimed off only once a confirmed report finds
        // it gone. Refused before this client's restore: the restore carries the request, now.
        qCWarning(LOG_BASIC) << "Firewall off requested, not confirmed yet (" << static_cast<int>(result)
                             << "); shown as requested until a check confirms it is gone";
        // What was last established stays shown (review round 5, 1: not claimed on either: an on that
        // was never confirmed stays unconfirmed).
        updateFirewallPending();
        if (result == protection_report::FirewallOffResult::kNotSent) {
            // Ahead of the restore rounds' delays and the late-restore spacing (review round 4, A2):
            // a restore already scheduled is replaced by one now. A lost helper keeps its own recovery.
            protectionHealth_.onRemovalRequested();
            if (isRestoreScheduled_ && !isRecoveringHelperConnection_) {
                ++restoreGeneration_;
                isRestoreScheduled_ = false;
            }
            QTimer::singleShot(0, this, &Engine::checkHelperProtection);
        }
        return;
    }
#endif
#ifdef Q_OS_WIN
    updateFirewallPending();
#endif
    emit firewallStateChanged(false);
}

void Engine::setSettingsImpl(const types::EngineSettings &engineSettings)
{
    if (engineSettings_ == engineSettings)
        return;

    bool isAllowLanTrafficChanged = engineSettings_.isAllowLanTraffic() != engineSettings.isAllowLanTraffic();
    bool isUpdateChannelChanged = engineSettings_.updateChannel() != engineSettings.updateChannel();
    bool isTerminateSocketsChanged = engineSettings_.isTerminateSockets() != engineSettings.isTerminateSockets();
    bool isDnsPolicyChanged = engineSettings_.dnsPolicy() != engineSettings.dnsPolicy() ||
                              engineSettings_.customEncryptedDnsUrl() != engineSettings.customEncryptedDnsUrl() ||
                              engineSettings_.customEncryptedDnsIp() != engineSettings.customEncryptedDnsIp();
    bool isCustomOvpnConfigsPathChanged = engineSettings_.customOvpnConfigsPath() != engineSettings.customOvpnConfigsPath();
    bool isMACSpoofingChanged = engineSettings_.macAddrSpoofing() != engineSettings.macAddrSpoofing();
    bool isPacketSizeChanged =  engineSettings_.packetSize() != engineSettings.packetSize();
    bool isDnsWhileConnectedChanged = engineSettings_.connectedDnsInfo() != engineSettings.connectedDnsInfo();
    bool isDecoyTrafficSettingsChanged = engineSettings_.decoyTrafficSettings() != engineSettings.decoyTrafficSettings();
    bool isFirewallSettingsChanged = engineSettings_.firewallSettings() != engineSettings.firewallSettings();
    bool isServerRoutingMethodChanged = engineSettings_.serverRoutingMethod() != engineSettings.serverRoutingMethod();
    bool isLanguageChanged = engineSettings_.language() != engineSettings.language();
    const bool isProtocolChanged = engineSettings_.connectionSettings() != engineSettings.connectionSettings() ||
                                   engineSettings_.networkPreferredProtocols() != engineSettings.networkPreferredProtocols();

    engineSettings_ = engineSettings;
    engineSettings_.saveToSettings();

#ifdef Q_OS_LINUX
    DnsScripts_linux::instance().setDnsManager(engineSettings.dnsManager());
#endif

    if (isDnsWhileConnectedChanged) {
        // tell the DNS configurator about new settings (it will use them onConnect)
        dnsConfigurator_->setConnectedDnsInfo(engineSettings.connectedDnsInfo());
    }

    connectionManager_->setFirewallAlwaysOnPlusEnabled(engineSettings.firewallSettings().mode == FIREWALL_MODE_ALWAYS_ON_PLUS);

    if (isDnsPolicyChanged) {
        internal_dns::change(engineSettings_, DnsServersConfiguration::instance(), firewallExceptions_, *WSNet::instance()->dnsResolver(),
                             [this] { updateFirewallOnBoot(); }, [this] { updateFirewallSettings(); });
        locationsModel_->onDnsSettingChanged();
        updateDiagnosticProxyState();
    } else {
        updateFirewallOnBoot();
        if (isAllowLanTrafficChanged || isFirewallSettingsChanged)
            updateFirewallSettings();
    }

#ifdef Q_OS_WIN
    // The Ipv6Firewall sublayer is engaged whenever connected (even with the firewall off) and
    // bakes in the Allow LAN setting at filter-add time, so re-push it or it goes stale when the
    // user toggles Allow LAN while connected.
    if (isAllowLanTrafficChanged && connectStateController_->currentState() == CONNECT_STATE_CONNECTED) {
        helper_->setIPv6EnabledInFirewall(false, engineSettings_.isAllowLanTraffic(), locationId_.isCustomConfigsLocation());
    }
#endif

    if (isFirewallSettingsChanged) {
        // Always On+ blocks API access, so a firewall mode change can flip the effective connectivity
        // that wsnet sees.
        updateWsnetConnectivityState();

        // If a login was deferred because the Always On+ firewall was blocking API access, retry it now
        // that the firewall settings changed and access is no longer blocked.
        if (tryLoginNextConnectOrDisconnect_ && !isApiAccessBlockedByAlwaysOnPlusFirewall()) {
            tryLoginNextConnectOrDisconnect_ = false;
            loginImpl(true, QString(), QString(), QString());
        }
    }

    if (isUpdateChannelChanged)
        doCheckUpdate();

    if (isTerminateSocketsChanged) {
    #ifdef Q_OS_WIN
        measurementCpuUsage_->setEnabled(engineSettings_.isTerminateSockets());
    #endif
    }

#ifndef Q_OS_MACOS
    if (isMACSpoofingChanged) {
        qCDebug(LOG_BASIC) << "Set MAC Spoofing (Engine)";
        macAddressController_->setMacAddrSpoofing(engineSettings_.macAddrSpoofing());
    }
#endif

    if (isPacketSizeChanged) {
        qCDebug(LOG_BASIC) << "Engine updating packet size controller";
        packetSizeController_->setPacketSize(engineSettings_.packetSize());
    }

    if (isLanguageChanged) {
        WSNet::instance()->setLanguage(engineSettings_.language().toStdString());
    }

    WSNet::instance()->advancedParameters()->setAPIExtraTLSPadding(engineSettings_.isAPIAntiCensorship());

    if (isServerRoutingMethodChanged) {
        applyServerRoutingMethod();
    }

    if (isCustomOvpnConfigsPathChanged) {
        customConfigs_->changeDir(engineSettings_.customOvpnConfigsPath());
        if (engineSettings_.customOvpnConfigsPath().isEmpty()) {
            customOvpnAuthCredentialsStorage_->clearCredentials();
        }
    }

    if (isDecoyTrafficSettingsChanged) {
        WSNet::instance()->decoyTraffic()->setFakeTrafficVolume((int)engineSettings_.decoyTrafficSettings().volume());
        if (engineSettings_.decoyTrafficSettings().isEnabled() && (!connectionManager_->isDisconnected())) {
            WSNet::instance()->decoyTraffic()->start();
        } else {
            WSNet::instance()->decoyTraffic()->stop();
        }
    }

    keepAliveManager_->setEnabled(engineSettings_.isKeepAliveEnabled());

    updateApiResolutionSettingsInWsnet();
    updateProxySettings();
    endProxyRetryIfNeeded(isProtocolChanged);
}

bool Engine::isFirewallAlwaysOnMode() const
{
    const FIREWALL_MODE mode = engineSettings_.firewallSettings().mode;
    return mode == FIREWALL_MODE_ALWAYS_ON || mode == FIREWALL_MODE_ALWAYS_ON_PLUS;
}

QString Engine::importedProfileText(const QString &filename) const
{
    for (const auto &config : customConfigs_->getConfigs()) {
        const auto ovpn = qSharedPointerDynamicCast<const customconfigs::OvpnCustomConfig>(config);
        if (ovpn && ovpn->filename() == filename) {
            return ovpn->getOvpnData();
        }
    }
    return QString();
}

void Engine::endProxyRetryIfNeeded(bool isProtocolChanged)
{
    if (!connectionManager_ || !connectionManager_->isRetryingThroughProxy()) {
        return;
    }
    proxy_retry::Change change;
    change.isProxyChanged = !(ProxyServerController::instance().getCurrentProxySettings() == requestProxySettings());
    change.isProtocolChanged = isProtocolChanged;
    change.isFirewallAlwaysOn = isFirewallAlwaysOnMode();
    change.isImportedProfileGone = !requestProfileText_.isEmpty() && importedProfileText(customConfigFilename_) != requestProfileText_;
    connectionManager_->endProxyRetryIfNeeded(change);
}

void Engine::onFailOverTryingBackupEndpoint()
{
    emit tryingBackupEndpoint();
}

void Engine::onCheckUpdateUpdated(const api_responses::CheckUpdate &checkUpdate)
{
    qCDebug(LOG_BASIC) << "Received Check Update Answer";

#ifdef Q_OS_WIN
    // Used only to learn whether the service still supports this version (see forkupdates.h).
    emit checkUpdateUpdated(checkUpdate.withoutInstaller());
#else
    installerUrl_ = checkUpdate.url();
    if (checkUpdate.isAvailable()) {
        qCDebug(LOG_BASIC) << "Installer URL: " << installerUrl_;
    }
    emit checkUpdateUpdated(checkUpdate);
#endif
}


void Engine::onHostIPsChanged(const QSet<QString> &hostIps)
{
    firewallExceptions_.setHostIPs(hostIps);
    updateFirewallSettings();
    qCDebug(LOG_BASIC) << "Engine::onHostIPsChanged, ips count:" << hostIps.count();
}

void Engine::onMyIpManagerIpChanged(const QString &ip, bool isFromDisconnectedState)
{
    if (isResamplingRotatedIp(ip)) {
        resampleRotatedIp(ip);
        return;
    }
    acceptMyIp(ip, isFromDisconnectedState);
}

bool Engine::isResamplingRotatedIp(const QString &ip) const
{
    // Only while still connected: a disconnect legitimately reports a different address, and the
    // rotated one is no longer worth waiting for.
    return rotateResampling_ && ip == lastMyIp_ && connectStateController_->currentState() == CONNECT_STATE_CONNECTED
           && rotateResampleTimer_.elapsed() < kRotateResampleWindowMs;
}

void Engine::resampleRotatedIp(const QString &ip)
{
    rotateResampleAttempts_++;
    qCInfo(LOG_CONNECTION) << "Rotated IP still" << ip << "after" << rotateResampleTimer_.elapsed() << "ms, resampling";
    if (session_traffic::exitCheck(isProxiedSession()) == session_traffic::ExitCheck::kTunnelTest) {
        QTimer::singleShot(kRotateResampleIntervalMs, this, [this]() {
            if (rotateResampling_ && connectStateController_->currentState() == CONNECT_STATE_CONNECTED) {
                testVPNTunnel_->startTests(!locationId_.isCustomConfigsLocation());
            }
        });
        return;
    }
    myIpManager_->getIP(kRotateResampleIntervalMs);
}

void Engine::acceptMyIp(const QString &ip, bool isFromDisconnectedState)
{
    if (rotateResampling_) {
        qCInfo(LOG_CONNECTION) << "Rotated IP" << (ip == lastMyIp_ ? "unchanged at" : "changed to") << ip << "after"
                               << rotateResampleAttempts_ << "resample(s)," << rotateResampleTimer_.elapsed() << "ms";
        rotateResampling_ = false;
    }
    lastMyIp_ = ip;
    emit myIpUpdated(ip, isFromDisconnectedState);
}

void Engine::onConnectionManagerConnected()
{
#ifdef Q_OS_WIN
    // A proxied session is reported connected only with the connected DNS rules confirmed: until then
    // the not-connected ones are in place, which let Windscribe and excluded apps (Throne) reach the
    // adapters' DNS servers.
    if (proxiedDnsLeakFilter_ && !proxiedDnsLeakFilter_->mayReportConnected()) {
        qCCritical(LOG_CONNECTION) << "The connected DNS leak rules could not be installed; disconnecting";
        pendingDisconnectError_ = ConnectError::kDnsLeakProtectionFailed;
        connectionManager_->clickDisconnect(DISCONNECTED_WITH_ERROR);
        return;
    }
#endif
    QString adapterName = connectionManager_->getVpnAdapterInfo().adapterName();

#ifdef Q_OS_WIN
    // wireguard-nt and AmneziaWG services monitor adapter metrics.
    if (!connectionManager_->currentProtocol().isWireGuardProtocol()) {
        AdapterMetricsController_win::updateMetrics(adapterName, helper_);
    }
#elif defined (Q_OS_MACOS) || defined (Q_OS_LINUX)
    firewallController_->setVpnInterface_posix(adapterName);
#endif
#ifdef Q_OS_LINUX
    // Record the tunnel's interface and DNS so the OS default DNS read (firewall exceptions, including the
    // boot ruleset that can be written while connected) scopes them out and returns the physical resolvers.
    DnsUtils::setVpnContext(adapterName, connectionManager_->getVpnAdapterInfo().dnsServersAsStringList());
#endif

    bool isFirewallAlreadyEnabled = false;
    {
        // customConfigAllowFirewall_ is always true for OpenVPN custom configs; the connection's runtime
        // answer (config + accepted push) decides. API locations always count as a full tunnel.
        const bool tunnelCarriesAllTraffic =
            customConfigAllowFirewall_ && connectionManager_->isAllowFirewallAfterConnectionRuntime();
        switch (firewall_policy::afterConnected(engineSettings_.firewallSettings().mode,
                                                engineSettings_.firewallSettings().when,
                                                firewallController_->isOnForRefresh(), tunnelCarriesAllTraffic)) {
            case firewall_policy::AutomaticAction::TurnOn:
                qCDebug(LOG_BASIC) << "Automatic enable firewall after connection";
                applyConnectedFirewall();
                reportFirewallOnRequested();
                isFirewallAlreadyEnabled = true;
                break;
            case firewall_policy::AutomaticAction::TurnOff:
                qCDebug(LOG_BASIC) << "Automatic disable firewall after connection";
                turnFirewallOff();
                break;
            case firewall_policy::AutomaticAction::None:
                break;
        }
    }

    dnsConfigurator_->applyWhileConnected(connectionManager_->getVpnAdapterInfo(),
                                          connectionManager_->currentProtocol() == types::Protocol::WIREGUARD);
#ifdef Q_OS_WIN
    // In place from now on, through the changes below (with an IPv4-only tunnel and the firewall off,
    // nothing else keeps ordinary traffic off the physical adapter's IPv6). Its result is not what
    // decides connected: the connect status sent below makes split tunneling rebuild these rules, and
    // the final check confirms them as rebuilt.
    helper_->setIPv6EnabledInFirewall(false, engineSettings_.isAllowLanTraffic(), locationId_.isCustomConfigsLocation());
#endif

    // IPv6 summary for split tunneling leak analysis. Both adapters are already dumped in full
    // elsewhere ("Default adapter and gateway:" in ConnectionManager::doConnect, "VPN adapter
    // and gateway:" in onConnectionConnected); this one-liner classifies the v6 state so user
    // debug logs directly answer "does this machine have IPv6 on the physical adapter".
    {
        auto v6State = [](const types::IpAddress &ip) -> QString {
            if (!ip.isValid() || !ip.isV6())
                return "none";
            const uint8_t *b = ip.bytes();
            if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80)   // fe80::/10
                return "link-local only";
            return "global";
        };
        qCInfo(LOG_CONNECTION) << "IPv6 on default adapter:" << v6State(connectionManager_->getDefaultAdapterInfo().adapterIpV6())
                               << "; IPv6 on VPN adapter:" << (connectionManager_->getVpnAdapterInfo().adapterIpV6().isValid() ? "yes" : "no")
                               << "; IpStack mode:" << enumToString(engineSettings_.ipStackEgress());
    }

    const auto sendConnectedStatus = [this]() {
        return helper_->sendConnectStatus(true, engineSettings_.isTerminateSockets(), engineSettings_.isAllowLanTraffic(),
                                          connectionManager_->getDefaultAdapterInfo(), connectionManager_->getVpnAdapterInfo(),
                                          connectionManager_->getLastConnectedIp(), lastConnectingProtocol_,
                                          dnsConfigurator_->dnsWhitelistIps());
    };
    bool result = sendConnectedStatus();
#ifdef Q_OS_WIN
    const bool mustConfirmExclusions = requestProxySettings().isProxyEnabled();
    if (mustConfirmExclusions && isSplitTunnelActive_ && isSplitTunnelExclude_) {
        // Throne and its core depend on their exclusions: the helper must report applying exactly
        // these settings, every program identified. A helper that restarted runs on its defaults and
        // still reports the status applied; the settings are sent again once, then it is checked again.
        firewall_policy::SplitTunnelState requested;
        requested.isActive = isSplitTunnelActive_;
        requested.isExclusive = isSplitTunnelExclude_;
        requested.apps = splitTunnelFiles_;
        requested.ips = splitTunnelIps_;
        requested.hosts = splitTunnelHosts_;
        result = firewall_policy::ensureSplitTunnelConfirmed(
            result, requested, [this]() { return helper_->lastAppliedSplitTunnel(); },
            [this, &sendConnectedStatus]() {
                qCWarning(LOG_CONNECTION) << "The helper does not report the requested split tunneling settings; sending them again";
                helper_->setSplitTunnelingSettings(isSplitTunnelActive_, isSplitTunnelExclude_, engineSettings_.isAllowLanTraffic(),
                                                   splitTunnelFiles_, splitTunnelIps_, splitTunnelHosts_);
                return sendConnectedStatus();
            });
    }
#else
    const bool mustConfirmExclusions = false;  // upstream handling
#endif
    switch (firewall_policy::splitTunnelStartAction(result, mustConfirmExclusions, isSplitTunnelActive_, isSplitTunnelExclude_)) {
    case firewall_policy::SplitTunnelStartAction::kEndAttempt:
        // Built-in and imported OpenVPN TCP profiles alike: not reported connected, and the split
        // tunneling preference is not turned off (no splitTunnelingStartFailed), so the next attempt
        // uses the exclusions again. The firewall stays as it is.
        qCCritical(LOG_CONNECTION) << "Split tunneling could not be applied for the proxied session; disconnecting";
        pendingDisconnectError_ = ConnectError::kSplitTunnelingFailed;
        connectionManager_->clickDisconnect(DISCONNECTED_WITH_ERROR);
        return;
    case firewall_policy::SplitTunnelStartAction::kWarnAndDisable:
        emit splitTunnelingStartFailed();
        break;
    case firewall_policy::SplitTunnelStartAction::kContinue:
        break;
    }
#ifdef Q_OS_WIN
    // From the connected status answer above. Not in place after a second try: only logged, since the
    // sockets the relay already has keep working.
    udpExemption_->onConnected(helper_->lastUdpRedirectExemption());
#endif

    // Wanted on is enough: a status query that fails just now must not skip the connected rules.
    if (firewall_policy::shouldApplyConnectedFirewall(firewallController_->isFirewallWanted(),
                                                      firewallController_->isOnForRefresh()) &&
        !isFirewallAlreadyEnabled)
    {
        applyConnectedFirewall();
    }


    if (packetSize_.isAutomatic) {
        qCDebug(LOG_PACKET_SIZE) << "Packet size mode auto - using default MTU (Engine)";
    } else {
        int mtu = -1;

        if (connectionManager_->currentProtocol().isIkev2Protocol()) {
            bool advParamIkevMtuOffset = false;
            int ikev2offset = ExtraConfig::instance().getMtuOffsetIkev2(advParamIkevMtuOffset);
            if (!advParamIkevMtuOffset) ikev2offset = MTU_OFFSET_IKEV2;

            mtu = packetSize_.mtu - ikev2offset;
            if (mtu > 0) {
                qCDebug(LOG_PACKET_SIZE) << "Applying MTU on " << adapterName << ": " << mtu;
                helper_->changeMtu(adapterName, mtu);
            } else {
                qCDebug(LOG_PACKET_SIZE) << "Using default MTU, mtu minus overhead is too low: " << mtu;
            }
        } else if (connectionManager_->currentProtocol().isWireGuardProtocol()) {
            bool advParamWireguardMtuOffset = false;
            int wgoffset = ExtraConfig::instance().getMtuOffsetWireguard(advParamWireguardMtuOffset);
            if (!advParamWireguardMtuOffset) wgoffset = MTU_OFFSET_WG;
            mtu = packetSize_.mtu - wgoffset;
            if (mtu > 0) {
                qCDebug(LOG_PACKET_SIZE) << "Applying MTU on " WS_PRODUCT_NAME "Wireguard: " << mtu;
                // For WireGuard, this function needs the subinterface name, e.g. always WS_APP_IDENTIFIER "Wireguard"
#ifdef Q_OS_WIN
                helper_->changeMtu(QString::fromStdWString(kWireGuardAdapterIdentifier), mtu);
#else
                helper_->changeMtu(adapterName, mtu);
#endif
            } else {
                qCDebug(LOG_PACKET_SIZE) << "Using default MTU, mtu minus overhead is too low: " << mtu;
            }
        }
    }

    if (connectionManager_->isStaticIpsLocation())
    {
        firewallController_->whitelistPorts(connectionManager_->getStatisIps());
        qCDebug(LOG_CONNECTION) << "the firewall rules are added for static IPs location, ports:" << connectionManager_->getStatisIps().getAsStringWithDelimiters();
    }

    // The app's own traffic from here on (F5: in a proxied session never directly, see session_traffic).
    session_traffic::onTunnelUp(*WSNet::instance()->httpNetworkManager(), *WSNet::instance()->dnsResolver(), DnsServersConfiguration::instance(),
                                requestProxySettings(), connectionManager_->getVpnAdapterInfo());
    keepAliveManager_->setTunnelLookupsOnly(isProxiedSession() || isAnyProxySelected());

    terminateSockets();

    // Update ICS sharing. The operation may take a few seconds.
    vpnShareController_->onConnectedToVPNEvent(adapterName);

#ifdef Q_OS_MACOS
    if (SplitTunnelExtensionManager::instance().isActive()) {
        // Verify the extension is actually enabled before starting it (it may have been disabled in
        // System Settings).  The async result is delivered via onSystemExtensionStateChanged.
        SystemExtensions_mac::instance()->checkSystemExtensionState(false);
    }
#endif

#ifdef Q_OS_WIN
    // After every firewall change above (Automatic / After Connection turns it on only now): a firewall
    // that should be on must be completely applied, DNS baseline included, before this is published.
    // The connected-state request itself must be confirmed (not the complete connecting-state one); a
    // retry sends it again (the connect state still says CONNECTING, so the generic update would send
    // the not-connected rules).
    if (firewallController_ &&
        !firewall_policy::ensureConnectedFirewallReady(*firewallController_, [this]() { applyConnectedFirewall(); })) {
        qCCritical(LOG_CONNECTION) << "The firewall could not be applied completely; disconnecting";
        pendingDisconnectError_ = ConnectError::kDnsLeakProtectionFailed;
        connectionManager_->clickDisconnect(DISCONNECTED_WITH_ERROR);
        return;
    }
    // The IPv6 block for the final split tunneling settings (the connect status above may have
    // rebuilt it, and a rebuild that failed keeps the earlier rules): requested again now, and its
    // blocks confirmed, not an earlier success.
    const auto blockIpv6 = [this]() {
        return helper_->setIPv6EnabledInFirewall(false, engineSettings_.isAllowLanTraffic(),
                                                 locationId_.isCustomConfigsLocation());
    };
    if (!firewall_policy::ensureStepApplied(blockIpv6(), blockIpv6)) {
        qCCritical(LOG_CONNECTION) << "The IPv6 block could not be applied; disconnecting";
        pendingDisconnectError_ = ConnectError::kDnsLeakProtectionFailed;
        connectionManager_->clickDisconnect(DISCONNECTED_WITH_ERROR);
        return;
    }
#endif
    connectStateController_->setConnectedState(locationId_);
    if (isProxiedSession()) {
        // The address shown so far is not the VPN's; the tunnel test finds that one, or it stays unknown.
        emit myIpUpdated(QString(), false);
    }
    // If IP is pinned for this location, skip tunnel tests; it will be done once the IP is pinned in onConnectedStateChanged()
    if (pinnedNode_.second.isEmpty()) {
        testVPNTunnel_->startTests(!locationId_.isCustomConfigsLocation()); // It is important that the tunnel tests start after setConnectedState().
    }

    if (tryLoginNextConnectOrDisconnect_) {
        tryLoginNextConnectOrDisconnect_ = false;
        loginImpl(true, QString(), QString(), QString());
    }
}

void Engine::onConnectionManagerDisconnected(DISCONNECT_REASON reason)
{
    qCDebug(LOG_CONNECTION) << "on disconnected event";

    testVPNTunnel_->stopTests();

#if defined(Q_OS_WIN)
    enableDohSettings();
#endif

    if (connectionManager_->isStaticIpsLocation())
    {
        qCDebug(LOG_CONNECTION) << "the firewall rules are removed for static IPs location";
        firewallController_->deleteWhitelistPorts();
    }

    // get sender source for additional actions in this handler
    QString senderSource;
    if (connectionManager_->property("senderSource").isValid())
    {
        senderSource = connectionManager_->property("senderSource").toString();
        connectionManager_->setProperty("senderSource", QVariant());
    }

    doDisconnectRestoreStuff();
    WSNet::instance()->decoyTraffic()->stop();

#ifdef Q_OS_WIN
    DnsInfo_win::outputDebugDnsInfo();
#endif

    if (senderSource == "logoutImpl")
    {
        logoutImplAfterDisconnect(false);
    }
    else if (senderSource == "logoutImplKeepFirewallOn")
    {
        logoutImplAfterDisconnect(true);
    }
    else if (senderSource == "reconnect")
    {
#ifdef Q_OS_MACOS
        // A reconnect (e.g. a protocol switch) re-enters connectClickImpl without ever passing through
        // CONNECT_STATE_DISCONNECTED, so the proxy is not torn down by onConnectStateChanged.  Stop it
        // here: a live proxy with stale interfaces hijacks the new connection's own setup traffic, which
        // delays the UDP-based protocols and breaks IKEv2.  It restarts once reconnected.
        SplitTunnelExtensionManager::instance().stopExtension();
#endif
        connectImpl(locationId_, connectionSettingsOverride_, pinnedNode_);
        return;
    }
    else
    {
        myIpManager_->getIP(1);
        if (reason == DISCONNECTED_BY_USER && engineSettings_.firewallSettings().mode == FIREWALL_MODE_AUTOMATIC &&
            firewallController_->firewallActualState())
        {
            turnFirewallOff();
        }
    }

    // Connection Settings override is one-time only, reset it
    connectionSettingsOverride_ = types::ConnectionSettings(types::Protocol(types::Protocol::TYPE::UNINITIALIZED), 0, true);

    // An engine-initiated stop after the tunnel came up (e.g. the connected DNS rules could not be
    // installed) reports its error here.
    const ConnectError disconnectError = pendingDisconnectError_;
    pendingDisconnectError_ = ConnectError::kNoError;
    connectStateController_->setDisconnectedState(
        disconnectError == ConnectError::kNoError ? reason : DISCONNECTED_WITH_ERROR, disconnectError);
}

void Engine::onConnectionManagerReconnecting()
{
    qCDebug(LOG_BASIC) << "on reconnecting event";

    testVPNTunnel_->stopTests();

#ifdef Q_OS_MACOS
    // An automatic reconnect keeps the connect state out of DISCONNECTED, so stop the proxy here: a live
    // proxy with stale interfaces hijacks the reconnect's own setup traffic.  It restarts once reconnected.
    SplitTunnelExtensionManager::instance().stopExtension();
#endif

    // The tunnel is down: API requests go through the user's proxy again, as when disconnected, instead
    // of directly over the physical network.
    onTunnelDownForOwnTraffic();
    connectStateController_->setConnectingState(LocationID());
    // Re-applied for the not-connected state; with a proxy set that is the narrow list.
    updateFirewallSettings();
    WSNet::instance()->decoyTraffic()->stop();
}

void Engine::onConnectionManagerError(ConnectError err, const CurrentConnectionDescr &descr, const QString &errorDetail)
{
    testVPNTunnel_->stopTests();

    if (err == ConnectError::kAuthFailure)
    {
        doDisconnectRestoreStuff();

        if (descr.connectionNodeType == CONNECTION_NODE_CUSTOM_CONFIG && descr.protocol.isOpenVpnProtocol())
        {
            qCWarning(LOG_BASIC) << "Incorrect username or password for custom ovpn config";
            pendingCustomOvpnConfigFilename_ = customConfigFilename_;
            auto credentials = customOvpnAuthCredentialsStorage_->getAuthCredentials(pendingCustomOvpnConfigFilename_);
            customOvpnAuthCredentialsStorage_->removeCredentials(pendingCustomOvpnConfigFilename_);

            isNeedReconnectAfterRequestAuth_ = true;
            emit requestUsernameAndPassword(credentials.username.isEmpty() ? lastUsernameForCustomConfig_ : credentials.username);
        }
        else if (descr.connectionNodeType == CONNECTION_NODE_STATIC_IPS)
        {
            // Static IP credentials come from the StaticIps API resource, which the client cannot
            // force-refetch, so refetching server credentials won't help. Surface the auth error.
            qCWarning(LOG_BASIC) << "Incorrect username or password for static IP location";
            connectStateController_->setDisconnectedState(DISCONNECTED_WITH_ERROR, ConnectError::kAuthFailure);
        }
        else
        {
            qCWarning(LOG_BASIC) << "Incorrect username or password, refetch server credentials";
            if (isLoggedIn_) {
                // force update session status (for check blocked, banned account state)
                WSNet::instance()->apiResourcersManager()->fetchSession();
                // update server credentials and try connect again after update
                isFetchingServerCredentials_ = true;
                WSNet::instance()->apiResourcersManager()->fetchServerCredentials();
            }
        }
        return;
    }
    else if (err == ConnectError::kPrivKeyPasswordFailure)
    {
        qCWarning(LOG_BASIC) << "Incorrect priv key password";
        doDisconnectRestoreStuff();

        pendingCustomOvpnConfigFilename_ = customConfigFilename_;
        customOvpnAuthCredentialsStorage_->removePrivKeyPassword(pendingCustomOvpnConfigFilename_);
        isNeedReconnectAfterRequestAuth_ = true;
        emit requestPrivKeyPassword();
        return;
    }
    else if (err == ConnectError::kRouteSetupFailure)
    {
        // OpenVPN reached CONNECTED before its routes failed, so this ends a dialed connection like a
        // disconnect: restore the proxy and DNS, forget the server's firewall exception, and keep the
        // firewall in whatever state it was (on stays on). Other errors keep their existing handling.
        qCWarning(LOG_BASIC) << "Route setup failed after connecting; restoring the disconnected state";
        doDisconnectRestoreStuff();
    }
    else if (err == ConnectError::kDnsLeakProtectionFailed)
    {
        // A reconnect of a connected session can stop here: restore the disconnected state as above.
        qCWarning(LOG_BASIC) << "DNS leak protection could not be set up for the attempt; restoring the disconnected state";
        doDisconnectRestoreStuff();
    }
    /*else if (err == IKEV_FAILED_REINSTALL_WAN_WIN)
    {
        qCDebug(LOG_BASIC) << "RAS error other than ERROR_AUTHENTICATION_FAILURE (691)";
        getMyIPController_->getIPFromDisconnectedState(1);
        connectStateController_->setDisconnectedState();
        emit connectError(IKEV_FAILED_REINSTALL_WAN_WIN);
    }*/
    else
    {
        //emit connectError(err);
    }

    connectStateController_->setDisconnectedState(DISCONNECTED_WITH_ERROR, err, errorDetail);
}

void Engine::onConnectionManagerInternetConnectivityChanged(bool connectivity)
{
    online_ = connectivity;
    emit internetConnectivityChanged(connectivity);
}

void Engine::onConnectionManagerStatisticsUpdated(quint64 bytesIn, quint64 bytesOut, bool isTotalBytes)
{
    emit statisticsUpdated(bytesIn, bytesOut, isTotalBytes);
}

void Engine::onConnectionManagerInterfaceUpdated(const QString &interfaceName)
{
#if defined (Q_OS_MACOS) || defined(Q_OS_LINUX)
    firewallController_->setVpnInterface_posix(interfaceName);
    updateFirewallSettings();
#else
    Q_UNUSED(interfaceName);
#endif
}

void Engine::onConnectionManagerConnectingToHostname(const QString &hostname, const QString &ip, const QStringList &dnsServers, int nodeId)
{
    lastConnectingHostname_ = hostname;
    lastConnectingNodeId_ = nodeId;

    // The pin names a node the attempt did not take -- selectNodeForAttempt could not find it (it
    // left the list, drained or otherwise) and fell back to a weighted pick. Left standing, its
    // address would be reported as this connection's pinned IP and would skip the tunnel test on a
    // node nothing verified. A pin with no hostname cannot be matched either: an import keeps the IP
    // when the hostname is invalid. isSubdomainsEqual is false for an empty hostname, so that pin is
    // dropped here too. The persisted pin is deliberately untouched: the node may come back, and only
    // this connection's copy is wrong.
    if (nodeId != 0 && !pinnedNode_.second.isEmpty() &&
        !Utils::isSubdomainsEqual(pinnedNode_.first, hostname)) {
        qCInfo(LOG_CONNECTION) << "Pinned node" << pinnedNode_.first
                               << "is not the node being dialed, dropping the pin for this connection";
        pinnedNode_ = {};
    }

    emit connectingHostnameChanged(hostname);
    connectStateController_->setConnectingState(locationId_);

    if (serverExceptionIp(ip).isEmpty()) {
        qCDebug(LOG_CONNECTION) << "No firewall exception for the VPN server: it is reached through the proxy only";
    } else {
        qCDebug(LOG_CONNECTION) << "Whitelist connecting ip:" << ip;
    }
    if (!dnsServers.isEmpty())
    {
        qCDebug(LOG_CONNECTION) << "Whitelist DNS-server ip:" << dnsServers;
    }

    bool bChanged1 = false;
    firewallExceptions_.setConnectingIp(serverExceptionIp(ip), bChanged1);
    bool bChanged2 = false;
    firewallExceptions_.setDNSServers(dnsServers, bChanged2);
    bool bChanged3 = false;
    const firewall_policy::ServerTransport transport = firewall_policy::serverTransport(
        lastConnectingProtocol_, lastConnectingPort_, requestProfileText_, ExtraConfig::instance().getExtraConfigForOpenVpn());
    firewallExceptions_.setServerTransport(transport.port, transport.protocol, bChanged3);
    bool bChanged4 = false;
    const firewall_policy::CustomRemoteTransport remote = firewall_policy::customRemoteTransport(
        lastConnectingProtocol_, lastConnectingPort_, locationId_.isCustomConfigsLocation(),
        ExtraConfig::instance().getExtraConfigForOpenVpn());
    firewallExceptions_.setCustomRemoteTransport(remote.isUsed, remote.port, remote.protocol, bChanged4);
    if (bChanged1 || bChanged2 || bChanged3 || bChanged4)
    {
        updateFirewallSettings();
    }

    // The only point where a node picked off a stale snapshot -- selected before the update that
    // drained it, or re-selected by failover from the same snapshot -- becomes matchable. Posted:
    // the emitter dials the connector right after this returns, so the stop must not nest into it.
    if (nodeId != 0 && forceDisconnectNodeIds_.contains(nodeId)) {
        QMetaObject::invokeMethod(this, [this] {
            if (!isCleanup_) {
                evacuateForceDisconnectedNode(forceDisconnectNodeIds_);
            }
        }, Qt::QueuedConnection);
    }
}

void Engine::onConnectionManagerProtocolPortChanged(const types::Protocol &protocol, const uint port)
{
    lastConnectingProtocol_ = protocol;
    lastConnectingPort_ = port;
    emit protocolPortChanged(protocol, port);
}

void Engine::onConnectionManagerTestTunnelResult(bool success, const QString &ipAddress)
{
    const session_traffic::TestReport report = session_traffic::testReport(success, isProxiedSession());
    if (report.isExitUnverified) {
        qCWarning(LOG_CONNECTION) << "The VPN's exit address could not be verified through the tunnel (a profile that does not carry"
                                     " this traffic, or a tunnel that does not work); it was not checked another way";
        emit myIpUpdated(QString(), false);
    }
    emit testTunnelResult(report.isSuccess, report.isExitUnverified); // stops protocol/port flashing
    if (!ipAddress.isEmpty()) {
        if (isResamplingRotatedIp(ipAddress)) {
            resampleRotatedIp(ipAddress);
        } else {
            acceptMyIp(ipAddress, false); // sends IP address to UI // test should only occur in connected state
        }
    } else {
        // A failed test reports no address, so no further sample is coming to close the rotate window.
        rotateResampling_ = false;
    }
    if (engineSettings_.decoyTrafficSettings().isEnabled() && report.mayStartDecoyTraffic) {
        WSNet::instance()->decoyTraffic()->setFakeTrafficVolume((int)engineSettings_.decoyTrafficSettings().volume());
        WSNet::instance()->decoyTraffic()->start();
    }
}

void Engine::onConnectionManagerWireGuardAtKeyLimit()
{
    emit wireGuardAtKeyLimit();
}

void Engine::onConnectionManagerRequestUsername()
{
    pendingCustomOvpnConfigFilename_ = customConfigFilename_;
    CustomOvpnAuthCredentialsStorage::Credentials c = customOvpnAuthCredentialsStorage_->getAuthCredentials(pendingCustomOvpnConfigFilename_);

    if (!c.username.isEmpty() && !c.password.isEmpty()) {
        connectionManager_->continueWithUsernameAndPassword(c.username, c.password, false);
    } else {
        isNeedReconnectAfterRequestAuth_ = false;
        emit requestUsernameAndPassword(c.username);
    }
}

void Engine::onConnectionManagerRequestPassword()
{
    pendingCustomOvpnConfigFilename_ = customConfigFilename_;
    CustomOvpnAuthCredentialsStorage::Credentials c = customOvpnAuthCredentialsStorage_->getAuthCredentials(pendingCustomOvpnConfigFilename_);

    if (!c.password.isEmpty()) {
        connectionManager_->continueWithPassword(c.password);
    } else {
        isNeedReconnectAfterRequestAuth_ = false;
        emit requestUsernameAndPassword(c.username);
    }
}

void Engine::onConnectionManagerRequestPrivKeyPassword()
{
    pendingCustomOvpnConfigFilename_ = customConfigFilename_;
    CustomOvpnAuthCredentialsStorage::Credentials c = customOvpnAuthCredentialsStorage_->getAuthCredentials(pendingCustomOvpnConfigFilename_);

    if (!c.privKeyPassword.isEmpty()) {
        connectionManager_->continueWithPrivKeyPassword(c.privKeyPassword, false);
    } else {
        isNeedReconnectAfterRequestAuth_ = false;
        emit requestPrivKeyPassword();
    }
}

void Engine::emergencyConnectClickImpl()
{
    // Like connectClickImpl: the proxy it is made with is the app's own traffic's until it ends.
    requestProxySettings_.onRequest(ProxyServerController::instance().getCurrentProxySettings());
    isEmergencyRequest_ = true;
    applyEngineTrafficProxy();
    ConnectRequest req;
    req.bli = QSharedPointer<EmergencyLocationInfo>::create();
    req.proxySettings = ProxyServerController::instance().getCurrentProxySettings();
    req.openVpn.ovpnConfig = QString::fromStdString(WSNet::instance()->emergencyConnect()->ovpnConfig());
    req.openVpn.serverCredentials = api_responses::ServerCredentials(
        QString::fromStdString(WSNet::instance()->emergencyConnect()->username()),
        QString::fromStdString(WSNet::instance()->emergencyConnect()->password()));
    req.openVpn.proxySettings = req.proxySettings;
    req.openVpn.isEmergencyConnect = true;
    // Consider the isAPIAntiCensorship(ExtraTLSPadding) option for openvpn connections
    req.openVpn.isAntiCensorship = engineSettings_.isAPIAntiCensorship();
    // It has its own servers and ports; the advanced-parameters remote replaces them too (MakeOVPNFile).
    useCustomRemoteForEmergencyConnect(true);
    emergencyConnectionManager_->clickConnect(req);
}

void Engine::useCustomRemoteForEmergencyConnect(bool isUsed)
{
    bool isChanged = false;
    firewallExceptions_.setCustomRemoteTransport(isUsed, 0, 0, isChanged);
    if (isChanged) {
        updateFirewallSettings();
    }
}

void Engine::endEmergencyRequest()
{
    // Not when an ordinary connection request was made meanwhile: the proxy kept is that one's.
    if (isEmergencyRequest_) {
        isEmergencyRequest_ = false;
        requestProxySettings_.onSessionEnded();
        applyEngineTrafficProxy();
    }
}

void Engine::emergencyDisconnectClickImpl()
{
    emergencyConnectionManager_->clickDisconnect();
}

void Engine::detectAppropriatePacketSizeImpl()
{
    if (isAnyProxySelected()) {
        // It looks a name up and pings its address, both directly.
        qCWarning(LOG_PACKET_SIZE) << "A proxy is selected: the packet size is not detected (it needs direct pings). Using:" << packetSize_.mtu;
        emit packetSizeDetectionStateChanged(false, true);
        return;
    }
    if (networkDetectionManager_->isOnline())
    {
        qCDebug(LOG_PACKET_SIZE) << "Detecting appropriate packet size";
        runningPacketDetection_ = true;
        emit packetSizeDetectionStateChanged(true, false);
        packetSizeController_->detectAppropriatePacketSize(HardcodedSettings::instance().windscribeHost());
    }
    else
    {
        qCWarning(LOG_PACKET_SIZE) << "No internet, cannot detect appropriate packet size. Using: " << QString::number(packetSize_.mtu);
    }
}

#ifdef Q_OS_WIN
// No official installer is downloaded, staged or started, whoever asks (see forkupdates.h): the code
// that does it is not part of the Windows build.
void Engine::updateWindowInfoImpl(qint32 windowCenterX, qint32 windowCenterY)
{
    Q_UNUSED(windowCenterX);
    Q_UNUSED(windowCenterY);
}

void Engine::updateVersionImpl(qint64 windowHandle)
{
    Q_UNUSED(windowHandle);
    qCInfo(LOG_BASIC) << "An update was asked for, refused: this build is upgraded by hand";
    // Reported, or whoever asked would wait on it forever.
    emit updateVersionChanged(0, UPDATE_VERSION_STATE_DONE, UPDATE_VERSION_ERROR_MANUAL_ONLY);
}

void Engine::stopUpdateVersionImpl()
{
}
#else
void Engine::updateWindowInfoImpl(qint32 windowCenterX, qint32 windowCenterY)
{
    if (installerPath_ != "" && lastDownloadProgress_ == 100)
    {
        lastDownloadProgress_ = 0;
        updateRunInstaller(windowCenterX, windowCenterY);
    }
}

void Engine::updateVersionImpl(qint64 windowHandle)
{
    guiWindowHandle_ = windowHandle;

    if (installerUrl_ != "")
    {
        QMap<QString, QString> downloads;
        const QString installerPath = downloadHelper_->downloadInstallerPath();
        downloads.insert(installerUrl_, installerPath);
#if defined(Q_OS_LINUX)
        // The helper-side signature check (Engine::updateDownloaded) requires the public
        // key alongside every package, plus a detached signature so verification is uniform
        // across all formats (.asc for .deb and .rpm, .sig for .pkg.tar.zst). The install
        // step passes --nogpgcheck/--no-gpg-checks, so RPM's embedded header signature is
        // never verified natively at install time; the helper's detached-.asc check is the
        // only signature verification, sharing one gpgv-based code path with the other
        // formats. DownloadHelper fails as a whole if any of these fetches fails, so a
        // server that omits a required sibling cannot sneak an unsigned package past the
        // in-app updater.
        downloads.insert(installerUrl_ + ".pub", installerPath + ".pub");
        if (installerPath.endsWith(".deb") || installerPath.endsWith(".rpm")) {
            downloads.insert(installerUrl_ + ".asc", installerPath + ".asc");
        } else if (installerPath.endsWith(".pkg.tar.zst")) {
            downloads.insert(installerUrl_ + ".sig", installerPath + ".sig");
        }
#endif
        downloadHelper_->get(downloads);
    } else {
        // Reported, or whoever asked for the download would wait on it forever.
        qCWarning(LOG_BASIC) << "No installer URL to download the update from";
        emit updateVersionChanged(0, UPDATE_VERSION_STATE_DONE, UPDATE_VERSION_ERROR_DL_FAIL);
    }
}

void Engine::stopUpdateVersionImpl()
{
    // Reported so that anyone else waiting on the download, such as the command line, learns it has ended.
    if (downloadHelper_->stop()) {
        emit updateVersionChanged(0, UPDATE_VERSION_STATE_DONE, UPDATE_VERSION_ERROR_CANCELLED);
    }
}

#endif // Q_OS_WIN

void Engine::updateAdvancedParamsImpl()
{
    // The ExtraConfig connection is made in the constructor, so a watcher event can land here before
    // initPart2()'s baseline call; drop it -- that call picks up the current values anyway.
    if (!bInitialized_ || isCleanup_) {
        return;
    }

    // A removed or changed advanced-parameters remote drops its old exception now (no lookup here).
    reconcileCustomRemoteException(false);

    bool newOverrideUpdateChannel = ExtraConfig::instance().getOverrideUpdateChannelToInternal();

    // only trigger the check update if override changed
    if (overrideUpdateChannelWithInternal_ != newOverrideUpdateChannel)
    {
        overrideUpdateChannelWithInternal_ = newOverrideUpdateChannel;
        doCheckUpdate();
    }

    // send some parameters to wsnet
    WSNet::instance()->advancedParameters()->setLogApiResponce(ExtraConfig::instance().getLogAPIResponse());
    std::optional<QString> countryOverride = ExtraConfig::instance().serverlistCountryOverride();
    WSNet::instance()->advancedParameters()->setCountryOverrideValue(countryOverride.has_value() ? countryOverride->toStdString() : "");
    WSNet::instance()->advancedParameters()->setIgnoreCountryOverride(ExtraConfig::instance().serverListIgnoreCountryOverride());
    WSNet::instance()->advancedParameters()->setSuppressBridgeApiTokenRequest(ExtraConfig::instance().getSuppressApiToken());
}

#ifndef Q_OS_WIN
void Engine::onDownloadHelperProgressChanged(uint progressPercent)
{
    if (lastDownloadProgress_ != progressPercent)
    {
        lastDownloadProgress_ = progressPercent;
        emit updateVersionChanged(progressPercent, UPDATE_VERSION_STATE_DOWNLOADING, UPDATE_VERSION_ERROR_NO_ERROR);
    }
}

void Engine::onDownloadHelperFinished(const DownloadHelper::DownloadState &state)
{
    lastDownloadProgress_ = 100;
    installerPath_ = downloadHelper_->downloadInstallerPath();

    if (state != DownloadHelper::DOWNLOAD_STATE_SUCCESS)
    {
        qCInfo(LOG_DOWNLOADER) << "Removing incomplete installer";
        QFile::remove(installerPath_);
#ifdef Q_OS_LINUX
        QFile::remove(installerPath_ + ".pub");
        QFile::remove(installerPath_ + ".asc");
        QFile::remove(installerPath_ + ".sig");
#endif
        emit updateVersionChanged(0, UPDATE_VERSION_STATE_DONE, UPDATE_VERSION_ERROR_DL_FAIL);
        return;
    }
    qCInfo(LOG_DOWNLOADER) << "Successful download";

#ifdef Q_OS_MACOS

    // Hand the downloaded DMG straight to the helper, which verifies the whole image's signature and
    // extracts the installer from a read-only mount as root. Extracting to a user-writable temp first
    // would let a same-user attacker tamper the tree before the helper reads it. Verifying the image
    // (not the extracted bundle) covers every byte, and the root-owned stage closes the TOCTOU window
    // between verification and posix_spawn: the user cannot swap the bytes before approving the
    // installer's auth prompt, which is the only thing standing between them and elevated execution.
    // Persist the cleanup flag *before* invoking the helper so a crash still results in cleanup on the
    // next engine init; if staging fails the flag stays set and the next stage call wipes the dir.
    QSettings().setValue("engine/pendingInstallerCleanup", true);
    const QString stagedPath = helper_->installerStageAndVerify(installerPath_);
    QFile::remove(installerPath_);
    if (stagedPath.isEmpty())
    {
        qCInfo(LOG_AUTO_UPDATER) << "Failed to stage/verify installer";
        emit updateVersionChanged(0, UPDATE_VERSION_STATE_DONE, UPDATE_VERSION_ERROR_SIGN_FAIL);
        return;
    }
    installerPath_ = stagedPath;
#elif defined Q_OS_LINUX

    // Stage the downloaded package (and its sibling .pub / .asc / .sig) into a root-owned
    // location under /var/lib/windscribe/update/ and verify the signature there. The helper
    // validates the downloaded public key's master fingerprint against the compile-time
    // anchor (LINUX_SIGNING_MASTER_FINGERPRINTS), then verifies the package signature using
    // that key (gpgv against the detached .asc/.sig). The GPG signature rooted in the
    // compile-time fingerprint is the trust anchor.
    // Persist the cleanup flag *before* invoking the helper so a crash inside the helper
    // (or between IPC return and any subsequent work) still results in cleanup on the next
    // engine init. If staging fails, the flag stays set — the next stage call wipes the
    // entire update dir anyway, so a leftover flag is self-healing rather than a leak.
    QSettings().setValue("engine/pendingInstallerCleanup", true);
    const QString stagedPath = helper_->installerStageAndVerify(installerPath_);
    QFile::remove(installerPath_);
    QFile::remove(installerPath_ + ".pub");
    QFile::remove(installerPath_ + ".asc");
    QFile::remove(installerPath_ + ".sig");
    if (stagedPath.isEmpty()) {
        qCInfo(LOG_AUTO_UPDATER) << "Failed to stage/verify installer";
        emit updateVersionChanged(0, UPDATE_VERSION_STATE_DONE, UPDATE_VERSION_ERROR_SIGN_FAIL);
        return;
    }
    installerPath_ = stagedPath;
    qCInfo(LOG_AUTO_UPDATER) << "Installer signature valid";
#endif

    emit updateDownloaded(installerPath_);
    emit updateVersionChanged(0, UPDATE_VERSION_STATE_RUNNING, UPDATE_VERSION_ERROR_NO_ERROR);
}

void Engine::updateRunInstaller(qint32 windowCenterX, qint32 windowCenterY)
{
#ifdef Q_OS_MACOS
    QString additionalArgs;
    if (windowCenterX != INT_MAX && windowCenterY != INT_MAX) {
        additionalArgs.append(QString("-center %1 %2").arg(windowCenterX).arg(windowCenterY));
    }

    bool verifiedAndRan = autoUpdaterHelper_->verifyAndRun(installerPath_, additionalArgs);
    if (!verifiedAndRan) {
        emit updateVersionChanged(0, UPDATE_VERSION_STATE_DONE, autoUpdaterHelper_->error());
        return;
    }
#else // Linux
    Q_UNUSED(windowCenterX);
    Q_UNUSED(windowCenterY);

    if (installUpdateProcess_) {
        qCWarning(LOG_AUTO_UPDATER) << "Install already in progress, ignoring";
        return;
    }
    installUpdateProcess_ = new QProcess(this);
    connect(installUpdateProcess_, &QProcess::finished, this, &Engine::onInstallUpdateFinished);
    installUpdateProcess_->setProgram(WS_LINUX_INSTALL_DIR "/scripts/install-update");
    installUpdateProcess_->setArguments(QStringList() << installerPath_);
    installUpdateProcess_->start();
    if (!installUpdateProcess_->waitForStarted()) {
        qCCritical(LOG_AUTO_UPDATER) << "Install failed to start";
        installUpdateProcess_->deleteLater();
        installUpdateProcess_ = nullptr;
        emit updateVersionChanged(0, UPDATE_VERSION_STATE_DONE, UPDATE_VERSION_ERROR_START_INSTALLER_FAIL);
        return;
    }
#endif

    installerPath_.clear();

#ifndef Q_OS_LINUX
    qCInfo(LOG_AUTO_UPDATER) << "Installer valid and executed";
    emit updateVersionChanged(0, UPDATE_VERSION_STATE_DONE, UPDATE_VERSION_ERROR_NO_ERROR);
#endif
}

#ifdef Q_OS_LINUX
void Engine::onInstallUpdateFinished(int exitCode, QProcess::ExitStatus exitStatus)
{
    qCInfo(LOG_AUTO_UPDATER) << "Installer exited with code" << exitCode
                             << "status" << exitStatus;
    if (installUpdateProcess_) {
        const QByteArray outBytes = installUpdateProcess_->readAllStandardOutput();
        const QByteArray errBytes = installUpdateProcess_->readAllStandardError();
        if (!outBytes.isEmpty()) {
            qCInfo(LOG_AUTO_UPDATER) << "install-update stdout:" << QString::fromUtf8(outBytes).trimmed();
        }
        if (!errBytes.isEmpty()) {
            qCInfo(LOG_AUTO_UPDATER) << "install-update stderr:" << QString::fromUtf8(errBytes).trimmed();
        }
        installUpdateProcess_->deleteLater();
        installUpdateProcess_ = nullptr;
    }
    if (exitStatus == QProcess::CrashExit) {
        qCWarning(LOG_AUTO_UPDATER) << "Installer crashed";
        emit updateVersionChanged(0, UPDATE_VERSION_STATE_DONE, UPDATE_VERSION_ERROR_OTHER_FAIL);
        return;
    }
    UPDATE_VERSION_ERROR err;
    switch (exitCode) {
        case 0: err = UPDATE_VERSION_ERROR_NO_ERROR; break;
        case 3: err = UPDATE_VERSION_ERROR_ELEVATION_DECLINED; break;
        case 4: err = UPDATE_VERSION_ERROR_START_INSTALLER_FAIL; break;
        default: err = UPDATE_VERSION_ERROR_OTHER_FAIL; break;
    }
    emit updateVersionChanged(0, UPDATE_VERSION_STATE_DONE, err);
}
#endif

#endif // !Q_OS_WIN

void Engine::onEmergencyConnectionConnected()
{
    qCDebug(LOG_BASIC) << "Engine::onEmergencyConnectionConnected()";

#ifdef Q_OS_WIN
    AdapterMetricsController_win::updateMetrics(emergencyConnectionManager_->getVpnAdapterInfo().adapterName(), helper_);
#endif

    session_traffic::onTunnelUp(*WSNet::instance()->httpNetworkManager(), *WSNet::instance()->dnsResolver(), DnsServersConfiguration::instance(),
                                requestProxySettings(), emergencyConnectionManager_->getVpnAdapterInfo());
#ifdef Q_OS_LINUX
    // Record the emergency tunnel's interface and DNS so the OS default DNS read scopes them out, matching
    // the normal connect path.
    DnsUtils::setVpnContext(emergencyConnectionManager_->getVpnAdapterInfo().adapterName(),
                            emergencyConnectionManager_->getVpnAdapterInfo().dnsServersAsStringList());
#endif

    emergencyConnectStateController_->setConnectedState(LocationID());
    emit emergencyConnected();
}

void Engine::onEmergencyConnectionDisconnected(DISCONNECT_REASON reason)
{
    qCDebug(LOG_BASIC) << "Engine::onEmergencyConnectionDisconnected(), reason =" << reason;
    useCustomRemoteForEmergencyConnect(false);

    // enable proxy
    onTunnelDownForOwnTraffic();
    endEmergencyRequest();
#ifdef Q_OS_LINUX
    // Tunnel is down; stop scoping it out of the OS default DNS read.
    DnsUtils::setVpnContext("", QStringList());
#endif

    // A non-user disconnect while still connecting means the endpoint list was exhausted (or the
    // attempt cap expired). Like the main connect path's exhaustion, this carries no specific error
    // code -- the DISCONNECTED_WITH_ERROR reason is the failure signal. A drop from the connected
    // state stays a plain disconnect (the pre-refactor controller's behavior) — it reaches here
    // directly when the network is already down and the reconnect fails fast.
    if (reason != DISCONNECTED_BY_USER && emergencyConnectStateController_->currentState() != CONNECT_STATE_CONNECTED) {
        emergencyConnectStateController_->setDisconnectedState(DISCONNECTED_WITH_ERROR, ConnectError::kNoError);
        emit emergencyConnectError(ConnectError::kNoError);
        return;
    }

    emergencyConnectStateController_->setDisconnectedState(reason, ConnectError::kNoError);
    emit emergencyDisconnected();
}

void Engine::onEmergencyConnectionReconnecting()
{
    // A drop from the connected state reports a disconnect to the UI instead of silently
    // reconnecting in the background; failures while still connecting keep walking the endpoint
    // list and must not be interrupted.
    if (emergencyConnectStateController_->currentState() == CONNECT_STATE_CONNECTED) {
        emergencyConnectionManager_->clickDisconnect();
    }
}

void Engine::onEmergencyConnectionError(ConnectError err, const CurrentConnectionDescr & /*descr*/, const QString & /*errorDetail*/)
{
    qCDebug(LOG_BASIC) << "Engine::onEmergencyConnectionError(), err =" << static_cast<int>(err);
    useCustomRemoteForEmergencyConnect(false);
    endEmergencyRequest();
    // The frontend keys off the dedicated emergency channel, not the error code, so the real
    // underlying error is forwarded as-is.
    emergencyConnectStateController_->setDisconnectedState(DISCONNECTED_WITH_ERROR, err);
    emit emergencyConnectError(err);
}

void Engine::getRobertFiltersImpl()
{
    auto callback = [this](ServerApiRetCode serverApiRetCode, const std::string &jsonData)
    {
        if (serverApiRetCode == ServerApiRetCode::kSuccess) {
            api_responses::RobertFilters filters(jsonData);
            emit robertFiltersUpdated(true, filters.filters());
        } else {
            emit robertFiltersUpdated(false, QVector<api_responses::RobertFilter>());
        }
    };
    WSNet::instance()->serverAPI()->getRobertFilters(WSNet::instance()->apiResourcersManager()->authHash(), callback);
}

void Engine::setRobertFilterImpl(const api_responses::RobertFilter &filter)
{
    auto callback = [this](ServerApiRetCode serverApiRetCode, const std::string &jsonData)
    {
        emit setRobertFilterFinished(serverApiRetCode == ServerApiRetCode::kSuccess);
    };

    WSNet::instance()->serverAPI()->setRobertFilter(WSNet::instance()->apiResourcersManager()->authHash(), filter.id.toStdString(), filter.status,  callback);
}

void Engine::syncRobertImpl()
{
    auto callback = [this](ServerApiRetCode serverApiRetCode, const std::string &jsonData)
    {
        emit syncRobertFinished(serverApiRetCode == ServerApiRetCode::kSuccess);
    };
    WSNet::instance()->serverAPI()->syncRobert(WSNet::instance()->apiResourcersManager()->authHash(), callback);
}

void Engine::getRobertFilters()
{
    QMetaObject::invokeMethod(this, "getRobertFiltersImpl");
}

void Engine::setRobertFilter(const api_responses::RobertFilter &filter)
{
    QMetaObject::invokeMethod(this, "setRobertFilterImpl", Q_ARG(api_responses::RobertFilter, filter));
}

void Engine::syncRobert()
{
    QMetaObject::invokeMethod(this, "syncRobertImpl");
}

void Engine::onCustomConfigsChanged()
{
    qCDebug(LOG_BASIC) << "Custom configs changed";
    api_responses::ServerList serverLocations(WSNet::instance()->apiResourcersManager()->serverLocations());
    api_responses::StaticIps staticIps(WSNet::instance()->apiResourcersManager()->staticIps());
    updateServerLocations(serverLocations, staticIps);
    endProxyRetryIfNeeded(false);
}

void Engine::onLocationsModelWhitelistIpsChanged(const QStringList &ips)
{
    firewallExceptions_.setLocationsPingIps(ips);
    updateFirewallSettings();
}

void Engine::onLocationsModelWhitelistCustomConfigIpsChanged(const QStringList &ips)
{
    firewallExceptions_.setCustomConfigPingIps(ips);
    updateFirewallSettings();
}

void Engine::onNetworkOnlineStateChange(bool isOnline)
{
    if (!isOnline && runningPacketDetection_)
    {
        qCInfo(LOG_BASIC) << "Internet lost during packet size detection -- stopping";
        stopPacketDetection();
    }
    updateWsnetConnectivityState();
    if (isOnline && tryLoginNextConnectOrDisconnect_) {
        tryLoginNextConnectOrDisconnect_ = false;
        loginImpl(true, QString(), QString(), QString());
    }
}

void Engine::onNetworkChange(const types::NetworkInterface &networkInterface)
{
#ifdef Q_OS_WIN
    // A different network can bring a different resolver; rebuild the proxied DNS leak filter for it
    // (also while reconnecting, when the connect state stays CONNECTING, and while it is kept after an
    // error). Local-network resolvers are blocked by range anyway while not connected.
    if (proxiedDnsLeakFilter_) {
        proxiedDnsLeakFilter_->onNetworkChange();
    }
#endif
    if (!networkInterface.networkOrSsid.isEmpty()) {
        api_responses::PortMap portMap(WSNet::instance()->apiResourcersManager()->portMap());
        if (!portMap.isValid()) {
            qCWarning(LOG_BASIC) << "Engine::onNetworkChange: Port map is invalid:" << WSNet::instance()->apiResourcersManager()->portMap();
        }

        connectionManager_->updateConnectionSettings(
            engineSettings_.connectionSettingsForNetworkInterface(networkInterface.networkOrSsid),
            portMap,
            requestProxySettings());

        if (helper_ && connectStateController_->currentState() == CONNECT_STATE_DISCONNECTED) {
            helper_->sendConnectStatus(false,
                                       engineSettings_.isTerminateSockets(),
                                       engineSettings_.isAllowLanTraffic(),
                                       AdapterGatewayInfo::detectAndCreateDefaultAdapterInfo(),
                                       AdapterGatewayInfo(),
                                       QString(),
                                       types::Protocol());
        }
    }

    if (vpnShareController_) {
        vpnShareController_->onNetworkChange(networkInterface);
    }

    emit networkChanged(networkInterface);
}

void Engine::stopPacketDetection()
{
    QMetaObject::invokeMethod(this, "stopPacketDetectionImpl");
}

void Engine::rotateIp()
{
    QMetaObject::invokeMethod(this, "rotateIpImpl");
}

void Engine::onMacAddressSpoofingChanged(const types::MacAddrSpoofing &macAddrSpoofing)
{
    qCDebug(LOG_BASIC) << "Engine::onMacAddressSpoofingChanged";
    setSettingsMacAddressSpoofing(macAddrSpoofing);
}

void Engine::onPacketSizeControllerPacketSizeChanged(bool isAuto, int mtu)
{
    types::PacketSize packetSize;
    packetSize.isAutomatic = isAuto;
    packetSize.mtu = mtu;

    packetSize_ = packetSize;
    connectionManager_->setPacketSize(packetSize);
    emergencyConnectionManager_->setPacketSize(packetSize);

    // update gui
    if (mtu    != engineSettings_.packetSize().mtu ||
        isAuto != engineSettings_.packetSize().isAutomatic)
    {

        // qDebug() << "Updating gui with mtu: " << mtu;
        engineSettings_.setPacketSize(packetSize);

        // Connection to EngineServer is chewing the parameters to garbage when passed as ProtoTypes::PacketSize
        // Probably has something to do with EngineThread
        emit packetSizeChanged(engineSettings_);
    }
}

void Engine::onPacketSizeControllerFinishedSizeDetection(bool isError)
{
    runningPacketDetection_ = false;
    emit packetSizeDetectionStateChanged(false, isError);
}

void Engine::onMacAddressControllerSendUserWarning(USER_WARNING_TYPE userWarningType)
{
    emit sendUserWarning(userWarningType);
}



void Engine::startProxySharingImpl(const types::ShareProxyGateway &settings)
{
    vpnShareController_->startProxySharing(settings);
    emit proxySharingStateChanged(true, settings.proxySharingMode, getProxySharingAddress(), 0);
}

void Engine::stopProxySharingImpl()
{
    vpnShareController_->userStopProxySharing();
    emit proxySharingStateChanged(false, PROXY_SHARING_HTTP, "", 0);
}

void Engine::startWifiSharingImpl(const QString &ssid, const QString &password)
{
    vpnShareController_->stopWifiSharing(); //  need to stop it first
    vpnShareController_->startWifiSharing(ssid, password);
    emit wifiSharingStateChanged(true, ssid, 0);
}

void Engine::stopWifiSharingImpl()
{
    bool bInitialState = vpnShareController_->isWifiSharingEnabled();
    vpnShareController_->stopWifiSharing();
    if (bInitialState == true)  // emit signal if state changed
    {
        emit wifiSharingStateChanged(false, "", 0);
    }
}

void Engine::setSettingsMacAddressSpoofingImpl(const types::MacAddrSpoofing &macAddrSpoofing)
{
    engineSettings_.setMacAddrSpoofing(macAddrSpoofing);
    engineSettings_.saveToSettings();
    emit macAddrSpoofingChanged(engineSettings_);
}

void Engine::setSplitTunnelingSettingsImpl(bool isActive, bool isExclude, const QStringList &files, const QStringList &ips, const QStringList &hosts)
{
    WS_ASSERT(helper_ != NULL);
    isSplitTunnelActive_ = isActive;
    isSplitTunnelExclude_ = isExclude;
    splitTunnelFiles_ = files;
    splitTunnelIps_ = ips;
    splitTunnelHosts_ = hosts;
    helper_->setSplitTunnelingSettings(isActive, isExclude, engineSettings_.isAllowLanTraffic(), files, ips, hosts);

#ifdef Q_OS_WIN
    if (udpExemption_) {
        udpExemption_->onSplitTunnelChanged();
    }
#endif
#ifdef Q_OS_MACOS
    // Identical resends are deduped by the manager; a real change restarts the session so the new
    // start options deliver it.
    SplitTunnelExtensionManager::instance().setSplitTunnelSettings(isActive, isExclude, files, ips, hosts);

    if (isActive) {
        // Query the real extension state (installing/prompting if missing); the async result drives the
        // UI warning and starts the extension via onSystemExtensionStateChanged.  After an app update
        // the query also stages the bundled extension as a replacement of the stale installed copy.
        SystemExtensions_mac::instance()->checkSystemExtensionState(true);
    } else {
        SplitTunnelExtensionManager::instance().stopExtension();
    }
#endif
}

void Engine::setIgnoreSslErrors(bool bIgnore)
{
    QMetaObject::invokeMethod(this, [this, bIgnore]() {
        ignoreSslErrors_ = bIgnore;
        WSNet::instance()->serverAPI()->setIgnoreSslErrors(bIgnore);
        WSNet::instance()->bridgeAPI()->setIgnoreSslErrors(bIgnore);
        WSNet::instance()->serverAPI()->resetFailover();
    });
}

void Engine::onApiResourceManagerCallback(ApiResourcesManagerNotification notification, LoginResult loginResult, const std::string &errorMessage)
{
    // To keep the data in persistent settings when the OS reboots or kills the process
    saveWsnetSettings();

    if (notification == ApiResourcesManagerNotification::kAuthTokenFinished) {
        onApiResourcesManagerAuthTokenFinished(loginResult);
    } else if (notification == ApiResourcesManagerNotification::kLoginOk) {
        login_proxy::LoginAttempt attempt;
        bool isUnambiguous = false;
        takeLoginResult(attempt, isUnambiguous);
        sessionConfirmation_.onServerConfirmed();  // Phase 2.1 F3: the server answered for this session
        onApiResourcesManagerReadyForLogin(false);
    } else if (notification == ApiResourcesManagerNotification::kLoginFailed) {
        onApiResourcesManagerLoginFailed(loginResult, QString::fromStdString(errorMessage));
    } else if (notification == ApiResourcesManagerNotification::kSessionUpdated) {
        updateSessionStatus(WSNet::instance()->apiResourcersManager()->sessionStatus());
    } else if (notification == ApiResourcesManagerNotification::kLocationsUpdated) {
        onApiResourcesManagerLocationsUpdated();
    } else if (notification == ApiResourcesManagerNotification::kStaticIpsUpdated) {
        onApiResourcesManagerLocationsUpdated();
    } else if (notification == ApiResourcesManagerNotification::kNotificationsUpdated) {
        api_responses::Notifications notifications(WSNet::instance()->apiResourcersManager()->notifications());
        emit notificationsUpdated(notifications.notifications());
    } else if (notification == ApiResourcesManagerNotification::kCheckUpdate) {
        api_responses::CheckUpdate checkUpdate(WSNet::instance()->apiResourcersManager()->checkUpdate());
        onCheckUpdateUpdated(checkUpdate);
    } else if (notification == ApiResourcesManagerNotification::kLogoutFinished) {
        // nothing todo
    } else if (notification == ApiResourcesManagerNotification::kSessionDeleted) {
        emit sessionDeleted();
    } else if (notification == ApiResourcesManagerNotification::kServerCredentialsUpdated) {
        onApiResourcesManagerServerCredentialsFetched();
    } else if (notification == ApiResourcesManagerNotification::kAmneziawgUnblockParamsFinished) {
        onApiResourcesManagerAmneziawgUnblockParamsFetched();
    } else if (notification == ApiResourcesManagerNotification::kAmneziawgConfigIdUpdated) {
        onApiResourcesManagerAmneziawgConfigIdUpdated();
    } else {
        WS_ASSERT(false);
    }
}

void Engine::onApiResourcesManagerReadyForLogin(bool isLoginFromSavedSettings)
{
    isLoggedIn_ = true;
    tryLoginNextConnectOrDisconnect_ = false;

    if (!isLoginFromSavedSettings)
        qCDebug(LOG_BASIC) << "All API resources have been updated";
    else
        qCDebug(LOG_BASIC) << "Use all API resources from the previous run";

    updateSessionStatus(WSNet::instance()->apiResourcersManager()->sessionStatus());
    onApiResourcesManagerLocationsUpdated();
    onApiResourcesManagerAmneziawgUnblockParamsFetched();

    api_responses::Notifications notifications(WSNet::instance()->apiResourcersManager()->notifications());
    emit notificationsUpdated(notifications.notifications());

    if (!emergencyConnectionManager_->isDisconnected()) {
        emergencyConnectionManager_->blockingDisconnect(false);
        emergencyConnectStateController_->setDisconnectedState(DISCONNECTED_ITSELF, ConnectError::kNoError);
        emit emergencyDisconnected();
    }

    myIpManager_->getIP(1);
    doCheckUpdate();
    updateCurrentNetworkInterfaceImpl();

    api_responses::PortMap portMap(WSNet::instance()->apiResourcersManager()->portMap());
    if (!portMap.isValid()) {
        qCWarning(LOG_BASIC) << "Engine::onApiResourcesManagerReadyForLogin: Port map is invalid:" << WSNet::instance()->apiResourcersManager()->portMap();
    }

    emit loginFinished(portMap);
}

void Engine::onApiResourcesManagerLoginFailed(LoginResult loginResult, const QString &errorMessage)
{
    qCInfo(LOG_BASIC) << "onApiResourcesManagerLoginFailed, retCode =" << (int)loginResult << ";errorMessage =" << errorMessage;
    login_proxy::LoginAttempt attempt;
    bool isUnambiguous = false;
    const bool isResultTaken = takeLoginResult(attempt, isUnambiguous);

    if (loginResult == LoginResult::kNoConnectivity) {
        emit loginError(LoginResult::kNoConnectivity, QString());
        tryLoginNextConnectOrDisconnect_ = true;
    } else if (loginResult == LoginResult::kNoApiConnectivity) {
        if (handleLoginBlockedByProxy(isResultTaken, attempt, isUnambiguous)) {
            return;
        }
        reportNoApiConnectivity(isResultTaken, attempt, isUnambiguous, true);
    } else if (loginResult == LoginResult::kSslError) {
        reportCertificateError();
    } else if (loginResult == LoginResult::kIncorrectJson) {
        emit loginError(LoginResult::kIncorrectJson, QString());
        tryLoginNextConnectOrDisconnect_ = true;
    } else if (loginResult == LoginResult::kBadUsername || loginResult == LoginResult::kBadCode2fa ||
             loginResult == LoginResult::kMissingCode2fa || loginResult == LoginResult::kAccountDisabled ||
               loginResult == LoginResult::kSessionInvalid || loginResult == LoginResult::kRateLimited ||
               loginResult == LoginResult::kInvalidSecurityToken || loginResult == LoginResult::kSomeError) {
        emit loginError(loginResult, errorMessage);
    } else {
        WS_ASSERT(false);
    }
}

login_proxy::LoginAttempt Engine::onLoginRequestSent(login_proxy::LoginKind kind)
{
    // The retry granted earlier (also one that waited for the network) is the next session login sent
    // (SessionLoginRecovery::onLoginStarted); any other login started first replaces it.
    const types::ProxySettings proxy = requestProxySettings();
    const login_proxy::LoginAttempt attempt = sessionLoginRecovery_.onLoginStarted(kind, proxy.isProxyEnabled() && !proxy.isValid());
    // Run #32, N1: every caller sends the login right after this; the reset is posted to wsnet first.
    // Covers the retry sent at once, the one sent through loginImpl (no cached account) and the one
    // that waited for the network.
    if (!isCleanup_ && login_proxy::shouldResetFailoverBeforeSend(attempt)) {
        qCInfo(LOG_BASIC) << "The session login retry resets the API failover state first (attempt" << attempt.id << ")";
        WSNet::instance()->serverAPI()->resetFailover();
    }
    if (!isCleanup_ && login_proxy::shouldRetryFailedDiscoveryBeforeSend(attempt)) {
        WSNet::instance()->serverAPI()->retryFailedDiscovery();
    }
    return attempt;
}

void Engine::retireLoginCredentials()
{
    loginCredentials_.reset();
    signupCredentials_.reset();
    loginWork_.onFailed();
}

bool Engine::takeLoginResult(login_proxy::LoginAttempt &attempt, bool &isUnambiguous)
{
    isUnambiguous = false;
    return sessionLoginRecovery_.onResult(attempt, isUnambiguous);
}

bool Engine::handleLoginBlockedByProxy(bool isResultTaken, const login_proxy::LoginAttempt &attempt, bool isUnambiguous)
{
    if (!isResultTaken) {
        // No login in flight: one from before a logout (wsnet normally drops those).
        const types::ProxySettings proxy = requestProxySettings();
        if (login_proxy::mapNoApiConnectivity(proxy.isProxyEnabled(), proxy.isValid(), false, ignoreSslErrors_) ==
            login_proxy::NoApiConnectivityError::kBlockedByProxy) {
            qCInfo(LOG_BASIC) << "A login started before the logout was blocked by the proxy settings; ignored";
            return true;
        }
        return false;
    }
    // Judged by the proxy the attempt started with, not the one set now.
    if (login_proxy::mapNoApiConnectivity(attempt.isProxyBlocked, !attempt.isProxyBlocked, false, ignoreSslErrors_) !=
        login_proxy::NoApiConnectivityError::kBlockedByProxy) {
        return false;
    }
    // Not an SSL problem: ignoring SSL errors would not help, and no request goes out with this
    // proxy (none is retried until it is fixed).
    qCWarning(LOG_BASIC) << "Login blocked: the proxy settings are invalid (attempt" << attempt.id << ", kind"
                         << static_cast<int>(attempt.kind) << ", unambiguous" << isUnambiguous << ")";
    sessionLoginRecovery_.onBlocked(attempt, isUnambiguous);
    if (login_proxy::shouldDropCredentialsOnBlocked(attempt, isUnambiguous)) {
        // This attempt's own credentials: not kept for a retry (the user sends them again once the
        // proxy is fixed). An ambiguous result leaves them: they may be a newer attempt's, still
        // waiting for its token (dropped with it, they would be missing when it arrives).
        loginCredentials_.reset();
        signupCredentials_.reset();
        loginWork_.onCredentialsUsed();
    }
    emit loginError(LoginResult::kSomeError,
                    login_proxy::kProxyInvalidMessage);
    // Fixed already (before this result arrived): the one retry goes now, from the event loop (dropped
    // once cleanup has started).
    scheduleSessionRetry();
    return true;
}

void Engine::onApiResourcesManagerLocationsUpdated()
{
    api_responses::ServerList serverLocations(WSNet::instance()->apiResourcersManager()->serverLocations());
    api_responses::StaticIps staticIps(WSNet::instance()->apiResourcersManager()->staticIps());
    updateServerLocations(serverLocations, staticIps);
}

void Engine::onApiResourcesManagerServerCredentialsFetched()
{
    if (isFetchingServerCredentials_) {
        stopFetchingServerCredentials();
        qCInfo(LOG_BASIC) << "Engine::onApiResourcesManagerServerCredentialsFetched successfully";
        doConnect(false);
        isFetchingServerCredentials_ = false;
    }
}

void Engine::onApiResourcesManagerAuthTokenFinished(LoginResult loginResult)
{
    // The result of the one token request in flight (they go one at a time, review round 4, D): an
    // earlier attempt's (logged out, cancelled or replaced) continues nothing and sends nothing; the
    // current attempt's request, if it waited for it, goes now.
    // Review round 5, 3: it continues the current attempt's own credentials only (a login's, or a
    // signup's), never another kind left from an earlier attempt.
    const login_proxy::TokenKind continuation =
        loginWork_.onTokenResult()
            ? login_proxy::tokenContinuation(loginWork_, loginCredentials_ != nullptr, signupCredentials_ != nullptr)
            : login_proxy::TokenKind::kNone;
    if (continuation == login_proxy::TokenKind::kNone) {
        qCWarning(LOG_BASIC) << "An auth token result of an attempt that was cancelled or replaced; ignored";
        // Its attempt leaves the queue: a discarded result is not taken for a later login's.
        sessionLoginRecovery_.retire(loginWork_.finishedTokenAttempt());
        sendDeferredTokenRequest();
        return;
    }
    const bool isLogin = continuation == login_proxy::TokenKind::kLogin;

    // The attempt stays in flight while its login or signup follows (with the token, or after a
    // captcha); every other outcome here is its final result.
    const bool isFinal = loginResult == LoginResult::kNoConnectivity || loginResult == LoginResult::kNoApiConnectivity ||
                         loginResult == LoginResult::kSslError || loginResult == LoginResult::kIncorrectJson;
    login_proxy::LoginAttempt attempt;
    bool isUnambiguous = false;
    const bool isResultTaken = isFinal && takeLoginResult(attempt, isUnambiguous);
    if (isFinal) {
        retireLoginCredentials();  // the attempt is over: a later attempt never uses its credentials
    }

    if (loginResult == LoginResult::kNoConnectivity) {
        emit loginError(LoginResult::kNoConnectivity, QString());
    } else if (loginResult == LoginResult::kNoApiConnectivity) {
        if (handleLoginBlockedByProxy(isResultTaken, attempt, isUnambiguous)) {
            return;
        }
        reportNoApiConnectivity(isResultTaken, attempt, isUnambiguous, false);
    } else if (loginResult == LoginResult::kSslError) {
        reportCertificateError();
    } else if (loginResult == LoginResult::kIncorrectJson) {
        emit loginError(LoginResult::kIncorrectJson, QString());
    } else {
        api_responses::AuthToken authToken(WSNet::instance()->apiResourcersManager()->authTokenResult());
        if (!authToken.isValid() || authToken.isRateLimitError()) {
            takeLoginResult(attempt, isUnambiguous);  // final: no login follows
            retireLoginCredentials();
        }
        if (!authToken.isValid()) {
            qCInfo(LOG_BASIC) << "onApiResourcesManagerAuthTokenLoginFinished failed: invalid auth token response";
            emit loginError(LoginResult::kIncorrectJson, QString());
        } else {
            if (authToken.isRateLimitError()) {
                emit loginError(LoginResult::kRateLimited, QString());
            } else {
                if (authToken.isCaptchaRequired()) {
                    if (isLogin) {
                        loginCredentials_->authToken = authToken.token();
                    } else {
                        signupCredentials_->authToken = authToken.token();
                    }
                    // Its answer is taken for this challenge only.
                    const quint64 challengeId = loginWork_.onChallengeShown();
                    emit captchaRequired(authToken.captchaData().isAsciiCaptcha, authToken.captchaData().asciiArt,
                                         authToken.captchaData().background, authToken.captchaData().slider, authToken.captchaData().top,
                                         challengeId);
                } else {
                    // continue login/signup with a secure token: the one just received
                    if (isLogin) {
                        WSNet::instance()->apiResourcersManager()->login(loginCredentials_->username.toStdString(), loginCredentials_->password.toStdString(), loginCredentials_->code2fa.toStdString(),
                                                                     authToken.token().toStdString());
                        loginCredentials_.reset();
                        loginWork_.onCredentialsUsed();
                    } else {
                        WSNet::instance()->apiResourcersManager()->signup(signupCredentials_->username.toStdString(), signupCredentials_->password.toStdString(),
                                                                          signupCredentials_->referringUsername.toStdString(), signupCredentials_->email.toStdString(),
                                                                          signupCredentials_->voucherCode.toStdString(), authToken.token().toStdString());
                        signupCredentials_.reset();
                        loginWork_.onCredentialsUsed();
                    }
                }
            }
        }
    }
}

void Engine::updateServerLocations(const api_responses::ServerList &serverLocations, const api_responses::StaticIps &staticIps)
{
    qCDebug(LOG_BASIC) << "Servers locations changed";
    auto locations = serverLocations.locations();
    ApiUtils::mergeWindflixLocations(locations);
    locationsModel_->setApiLocations(locations, staticIps);
    locationsModel_->setCustomConfigLocations(customConfigs_->getConfigs());
    // After the models, so the reconnect this may start builds its location info from the list that
    // just went in rather than from the one it is replacing.
    evacuateForceDisconnectedNode(serverLocations.forceDisconnectNodeIds());
}

void Engine::evacuateForceDisconnectedNode(const QSet<int> &drainedNodeIds)
{
    // Kept for the attempts that name their node only after this update: a node is picked from a
    // location snapshot taken earlier, so the id checked below is still stale or unset for them.
    forceDisconnectNodeIds_ = drainedNodeIds;

    // A stop already in flight owns the disconnect that follows: connectClickImpl below would stamp
    // senderSource "reconnect" over a logout, or turn a disconnect the user asked for into a
    // reconnect. Logout is included: logoutImpl sets its marker and calls clickDisconnect before it
    // returns, so isDisconnectInFlight() is already true. Nothing is lost by standing down -- that
    // stop is not staying on this node either. Checked ahead of the state cleared below, so the
    // evacuation is never applied by halves.
    if (drainedNodeIds.isEmpty() || !connectionManager_ || connectionManager_->isDisconnected() ||
        connectionManager_->isDisconnectInFlight()) {
        return;
    }

    // Only API nodes carry the flag, and a static IP's ids come from another endpoint, free to
    // collide with these. A custom config names no node, so the zero check below covers it.
    if (connectionManager_->isStaticIpsLocation()) {
        return;
    }

    // The node of the attempt in flight, which once connected is the node we are connected to. A
    // connect attempt counts as well as an established tunnel: it is heading for the same node.
    // Zero is an attempt that never named one, so there is nothing here to match.
    if (lastConnectingNodeId_ == 0 || !drainedNodeIds.contains(lastConnectingNodeId_)) {
        return;
    }

    qCInfo(LOG_CONNECTION) << "Node" << lastConnectingNodeId_ << lastConnectingHostname_
                           << "is marked force-disconnect, reconnecting to another node";

    // A pin naming the drained node cannot be honoured -- the node is gone from the list, so the
    // reconnect lands elsewhere. Left in place, its address would be reported as the new node's
    // pinned IP and would skip the tunnel test on a node nothing verified. The pin is a hostname
    // and IP, so the hostname is what matches the drained node.
    if (!pinnedNode_.first.isEmpty() &&
        Utils::isSubdomainsEqual(pinnedNode_.first, lastConnectingHostname_)) {
        pinnedNode_ = {};
    }

    // Nothing live to match until the redial names its own node, and the connection is not disconnected
    // meanwhile: left set, an update landing in that window would evacuate again and kill the redial.
    lastConnectingNodeId_ = 0;

    connectImpl(locationId_, connectionSettingsOverride_, pinnedNode_);
}

bool Engine::isApiAccessBlockedByAlwaysOnPlusFirewall() const
{
    // In Always On+ mode, while not connected to the VPN the firewall whitelists only the IP we are
    // connecting to (see updateFirewallSettings/getIPAddressesForFirewallForConnectedState), so all API
    // and DNS traffic is blocked. Treat the resulting failover failure as a connectivity issue, not SSL.
    // The firewall controller is created later during init, so it may not exist yet on early calls
    // (e.g. an onlineStateChanged signal arriving before initPart2 creates it).
    if (!firewallController_) {
        return false;
    }
    return firewallController_->firewallActualState() &&
           engineSettings_.firewallSettings().mode == FIREWALL_MODE_ALWAYS_ON_PLUS &&
           connectStateController_->currentState() != CONNECT_STATE_CONNECTED;
}

void Engine::updateWsnetConnectivityState()
{
    // Feed wsnet the *effective* connectivity state. When the Always On+ firewall blocks all API/DNS
    // traffic (while not connected to the VPN), report "offline" so wsnet short-circuits every serverAPI/
    // bridgeAPI request to kNoNetworkConnection instead of probing the failover endlessly (which would
    // also produce a misleading SSL error prompt). Must be re-evaluated whenever the real connectivity,
    // the connect state, or the firewall settings change.
    const bool effectiveOnline = networkDetectionManager_->isOnline() && !isApiAccessBlockedByAlwaysOnPlusFirewall();
    WSNet::instance()->setConnectivityState(effectiveOnline);
}

void Engine::onTunnelDownForOwnTraffic()
{
    // The request's proxy while one is in progress (reconnects, the credential fetch before a redial).
    session_traffic::onTunnelDown(*WSNet::instance()->httpNetworkManager(), *WSNet::instance()->dnsResolver(), DnsServersConfiguration::instance(),
                                  requestProxySettings());
}

bool Engine::isProxiedSession() const
{
    return requestProxySettings().isProxyEnabled();
}

namespace {
#ifdef Q_OS_WIN
// The Windows helper can limit a permit to programs. While not connected the DNS servers and, without a proxy,
// the API hosts and ping targets are for Windscribe's own; the advanced-parameters remote is for OpenVPN,
// connected or not (see FirewallExceptions).
constexpr bool kScopeDnsToWindscribe = true;
#else
constexpr bool kScopeDnsToWindscribe = false;
#endif
}

QSet<QString> Engine::firewallIpsWhileNotConnected() const
{
    return firewallExceptions_.getIPAddressesForNotConnectedState(engineSettings_.firewallSettings().mode == FIREWALL_MODE_ALWAYS_ON_PLUS,
                                                                  kScopeDnsToWindscribe);
}

QSet<QString> Engine::firewallWindscribeOnlyIpsWhileNotConnected() const
{
    return firewallExceptions_.getWindscribeOnlyIPAddressesForNotConnectedState(
        engineSettings_.firewallSettings().mode == FIREWALL_MODE_ALWAYS_ON_PLUS, kScopeDnsToWindscribe);
}

void Engine::updateFirewallSettings(bool forceTurnOn)
{
    // A refresh resends firewallOn only to a firewall that is on and not waiting for an off (review round
    // 4, A2): an off refused before the restore, or one the helper retries, stays this client's request.
    if (firewall_policy::shouldSendFirewallOn(*firewallController_, forceTurnOn)) {
        updateScopedEndpoints();
        if (connectStateController_->currentState() != CONNECT_STATE_CONNECTED) {
            firewallController_->firewallOn(
                firewallExceptions_.connectingIp(),
                // For Firewall Always On+ mode, only the IP-address we connect to is whitelisted in the firewall
                firewallIpsWhileNotConnected(),
                engineSettings_.isAllowLanTraffic(),
                locationId_.isCustomConfigsLocation(),
                false,
                firewallWindscribeOnlyIpsWhileNotConnected());
        } else {
            firewallController_->firewallOn(
                serverExceptionIp(connectionManager_->getLastConnectedIp()),
                firewallExceptions_.getIPAddressesForFirewallForConnectedState(kScopeDnsToWindscribe),
                engineSettings_.isAllowLanTraffic(),
                locationId_.isCustomConfigsLocation(),
                true);
        }
    }
#ifdef Q_OS_WIN
    confirmFirewallOnIfApplied();  // an on waiting for confirmation, applied completely now (review round 5, 1)
#endif
}

void Engine::addCustomRemoteIpToFirewallIfNeed()
{
    reconcileCustomRemoteException(true);
}

QString Engine::customRemoteExceptionIp(bool isLookupAllowed)
{
    const QString host = ExtraConfig::instance().getRemoteIpFromExtraConfig();
    const bool isIp = !host.isEmpty() && NetworkingValidation::isIp(host);
    const bool isDomain = !host.isEmpty() && !isIp && NetworkingValidation::isDomain(host);
    const bool isProxySelected = isAnyProxySelected();
    if (isDomain && isProxySelected && isLookupAllowed) {
        // Phase 2.1 F6 audit: no direct lookup by the engine while a proxy is selected. The connection
        // reaches this remote through the proxy, whose address has the firewall exception, so the
        // remote needs none of its own. The attempt is refused (OpenVPNConnection::refuseNamesInConfig).
        qCInfo(LOG_BASIC) << "A proxy is selected: the extra-config remote hostname is not resolved directly";
    }
    const std::function<QString()> resolve = [this, &host]() {
        // make DNS-resolution for add IP to firewall exceptions
        qCDebug(LOG_BASIC) << "Make DNS-resolution for" << host;
        onHostnameLookupChanged(true);
        auto res = WSNet::instance()->dnsResolver()->lookupBlocked(host.toStdString(), IpFamily::kIpv4);
        onHostnameLookupChanged(false);
        if (res->error()->isSuccess() && res->ips().size() > 0) {
            qCDebug(LOG_BASIC) << "Resolved IP address for" << host << ":" << res->ips()[0];
            return QString::fromStdString(res->ips()[0]);
        }
        qCWarning(LOG_BASIC) << "Failed to resolve IP for" << host;
        return QString();
    };
    const firewall_policy::CustomRemoteException wanted = firewall_policy::customRemoteException(
        host, isIp, isDomain, isProxySelected, customRemoteException_, isLookupAllowed ? &resolve : nullptr);
    const bool isChanged = wanted.ip != customRemoteException_.ip;
    customRemoteException_ = wanted;
    if (!host.isEmpty() && !isIp) {
        ExtraConfig::instance().setDetectedIp(wanted.ip);
    }
    if (isChanged) {
        qCInfo(LOG_BASIC) << "The advanced-parameters remote's firewall exception is"
                          << (wanted.ip.isEmpty() ? "removed" : "updated");
    }
    return wanted.ip;
}

void Engine::reconcileCustomRemoteException(bool isLookupAllowed)
{
    // Review of a6ffaec0, F6 finding 2: an exception that is no longer needed (proxy selected, remote
    // removed or changed, failed lookup) is removed, not left in the lists.
    firewall_policy::applyExceptionChanges(firewallExceptions_, nullptr, customRemoteExceptionIp(isLookupAllowed),
                                           [this]() { updateFirewallSettings(); });
}

void Engine::doConnect(bool bEmitAuthError)
{
    QSharedPointer<locationsmodel::BaseLocationInfo> bli = locationsModel_->getMutableLocationInfoById(locationId_);
    if (bli.isNull() || !bli->isExistSelectedNode())
    {
        connectStateController_->setDisconnectedState(DISCONNECTED_WITH_ERROR, ConnectError::kLocationUnavailable);
        myIpManager_->getIP(1);
        qCWarning(LOG_BASIC) << "Engine::connectError(ConnectError::kLocationUnavailable)";
        return;
    }

    locationName_ = bli->getName();

    auto customConfigLocationInfo = qSharedPointerDynamicCast<locationsmodel::CustomConfigLocationInfo>(bli);
    if (customConfigLocationInfo) {
        customConfigFilename_ = customConfigLocationInfo->getFilename();
        customConfigAllowFirewall_ = customConfigLocationInfo->isAllowFirewallAfterConnection();
    } else {
        customConfigFilename_.clear();
        customConfigAllowFirewall_ = true;
    }

    types::NetworkInterface networkInterface;
    networkDetectionManager_->getCurrentNetworkInterface(networkInterface);

    log_utils::Logger::instance().startConnectionMode(createConnectionId().toStdString());

    ConnectRequest req;
    req.openVpn.customSni = effectiveCustomSni();
    req.openVpn.amneziawgPreset = effectiveAmneziawgPreset();
    req.wireGuard.amneziawgParams = amneziawgParams_;
    req.wireGuard.amneziawgPreset = req.openVpn.amneziawgPreset;
    req.ipStackEgress = engineSettings_.ipStackEgress();
    req.bli = bli;
    // The settings the request was made with (also for a redial after fetching server credentials).
    req.proxySettings = requestProxySettings();
    req.openVpn.proxySettings = req.proxySettings;
    // One decision per request: the attempt walk, ConnectionManager's gate and the connector all use it.
    req.openVpn.isSocksUdpEnabled = ExtraConfig::instance().isOpenVpnUdpOverSocksEnabled();
    if (req.proxySettings.option() == PROXY_OPTION_SOCKS) {
        qCInfo(LOG_BASIC) << "OpenVPN UDP through the SOCKS5 proxy is"
                          << (req.openVpn.isSocksUdpEnabled ? "enabled" : "disabled (ws-no-openvpn-udp-over-socks)");
    }
    req.bEmitAuthError = bEmitAuthError;
    req.preferredNodeHostname = pinnedNode_.first;
    req.isAppStart = isAppStartRequest_ && isFirewallAlwaysOnMode();
    requestProfileText_ = customConfigLocationInfo ? importedProfileText(customConfigFilename_) : QString();

    if (isLoggedIn_)
    {
        api_responses::ServerCredentials ovpnCredentials(WSNet::instance()->apiResourcersManager()->serverCredentialsOvpn());
        api_responses::ServerCredentials ikev2Credentials(WSNet::instance()->apiResourcersManager()->serverCredentialsIkev2());
        api_responses::PortMap portMap(WSNet::instance()->apiResourcersManager()->portMap());
        if (!portMap.isValid()) {
            qCWarning(LOG_BASIC) << "Engine::doConnect(): Port map is invalid:" << WSNet::instance()->apiResourcersManager()->portMap();
        }

        QByteArray ovpnConfig = QByteArray::fromBase64(QByteArray(WSNet::instance()->apiResourcersManager()->serverConfigs().c_str()));

        if (!bli->locationId().isCustomConfigsLocation() && !bli->locationId().isStaticIpsLocation())
        {
            qCDebug(LOG_BASIC) << "radiusUsername openvpn: " << Utils::redactCredential(ovpnCredentials.username());
            qCDebug(LOG_BASIC) << "radiusUsername ikev2: " << Utils::redactCredential(ikev2Credentials.username());
        }
        qCInfo(LOG_CONNECTION) << "Connecting to" << locationName_;

        types::ConnectionSettings connectionSettings;
        // User requested one time override
        if (!connectionSettingsOverride_.isAutomatic()) {
            qCInfo(LOG_BASIC) << "One-time override (" << connectionSettingsOverride_.protocol().toLongString() << ")";
            connectionSettings = connectionSettingsOverride_;
        } else {
            connectionSettings = engineSettings_.connectionSettingsForNetworkInterface(networkInterface.networkOrSsid);
        }

        req.openVpn.ovpnConfig = ovpnConfig;
        req.openVpn.serverCredentials = ovpnCredentials;
        req.ikev2.serverCredentials = ikev2Credentials;
        req.connectionSettings = connectionSettings;
        req.portMap = portMap;
    }
    // for custom configs without login
    else
    {
        qCInfo(LOG_CONNECTION) << "Connecting to" << locationName_;
        req.connectionSettings = engineSettings_.connectionSettingsForNetworkInterface(networkInterface.networkOrSsid);
    }
    connectionManager_->clickConnect(req);
}

void Engine::doDisconnectRestoreStuff()
{
    vpnShareController_->onDisconnectedFromVPNEvent();

    // enable proxy settings
    onTunnelDownForOwnTraffic();

#if defined (Q_OS_MACOS) || defined(Q_OS_LINUX)
    firewallController_->setVpnInterface_posix("");
#endif
#ifdef Q_OS_LINUX
    // Tunnel is down; stop scoping it out of the OS default DNS read.
    DnsUtils::setVpnContext("", QStringList());
#endif

    firewall_policy::leaveConnection(*firewallController_, firewallExceptions_,
                                     [this]() { return firewallIpsWhileNotConnected(); },
                                     [this]() { return firewallWindscribeOnlyIpsWhileNotConnected(); },
                                     engineSettings_.isAllowLanTraffic(), locationId_.isCustomConfigsLocation());

#ifdef Q_OS_WIN
    helper_->setIPv6EnabledInFirewall(true);
#endif

    // If we have disconnected and are still not logged then try again.
    if (tryLoginNextConnectOrDisconnect_) {
        tryLoginNextConnectOrDisconnect_ = false;
        loginImpl(true, QString(), QString(), QString());
    }
}

void Engine::stopFetchingServerCredentials()
{
    isFetchingServerCredentials_ = false;
}

void Engine::updateSessionStatus(const std::string &json)
{
    api_responses::SessionStatus ss(WSNet::instance()->apiResourcersManager()->sessionStatus());

    // When premium expires mid-session the server silently invalidates our WireGuard key, so force
    // the next getWireGuardConfig() call to re-register the existing keypair. The app-restart-after-
    // downgrade case is already handled by GetWireGuardConfig::isInitConfigWasCallAtleastOnce_, which
    // resets on every launch and forces a re-registration on the first WG connection attempt.
    if (wasPremium_.has_value() && *wasPremium_ && !ss.isPremium()) {
        qCInfo(LOG_BASIC) << "Premium status lost, forcing WireGuard key re-registration on next config request";
        GetWireGuardConfig::forceReinitOnNextCall();
    }
    wasPremium_ = ss.isPremium();

    // Unchanged on almost every session update, and each write rewrites the whole settings file.
    if (savedUserId_ != ss.getUserId()) {
        QSettings settings;
        settings.setValue("userId", ss.getUserId());    // need for uninstaller program for open post uninstall webpage
        savedUserId_ = ss.getUserId();
    }
    emit sessionStatusUpdated(ss);
}

void Engine::saveWsnetSettings()
{
    // Every write rewrites the whole settings file, and wsnet reports a session poll every minute while
    // connected even when nothing changed. The auth hash below is part of these settings.
    const std::string current = WSNet::instance()->currentPersistentSettings();
    if (savedWsnetSettings_ == current) {
        return;
    }
    savedWsnetSettings_ = current;
    QString wsnetSettings = QString::fromStdString(current);
    QSettings settings;
    settings.setValue("wsnetSettings", wsnetSettings);

    // To correctly downgrade keep authHash in QSettings
    QString authHash = QString::fromStdString(WSNet::instance()->apiResourcersManager()->authHash());
    if (!authHash.isEmpty())
        settings.setValue("authHash", authHash);
    else
        settings.remove("authHash");
}

void Engine::stopPacketDetectionImpl()
{
    packetSizeController_->earlyStop();
}

void Engine::onConnectStateChanged(CONNECT_STATE state, DISCONNECT_REASON reason, ConnectError /*err*/, const QString & /*errorDetail*/, const LocationID &lid)
{
    // The rotated address is only worth waiting for while the connection that produced it lasts. This
    // also covers the tunnel test failing into a reconnect, which reports no result at all.
    if (state != CONNECT_STATE_CONNECTED) {
        rotateResampling_ = false;
    }

    if (helper_) {
#ifdef Q_OS_WIN
        if (state == CONNECT_STATE_CONNECTING || state == CONNECT_STATE_DISCONNECTING) {
            // Once the connection manager has left disconnected, a tunnel may still be up (reconnect,
            // disconnect in progress) and GetBestInterface would report the VPN adapter. Use the
            // physical adapter captured before the tunnel came up instead; the helper keeps its last
            // good adapter when this one is empty or turns out to be the tunnel.
            sendVpnSessionStatusToHelper(connectionManager_->isDisconnected()
                                             ? AdapterGatewayInfo::detectAndCreateDefaultAdapterInfo()
                                             : connectionManager_->getDefaultAdapterInfo());
        } else
#endif
        if (state != CONNECT_STATE_CONNECTED) {
            helper_->sendConnectStatus(false, engineSettings_.isTerminateSockets(), engineSettings_.isAllowLanTraffic(), AdapterGatewayInfo::detectAndCreateDefaultAdapterInfo(), AdapterGatewayInfo(), QString(), types::Protocol());
        }
    }

#ifdef Q_OS_WIN
    if (udpExemption_) {
        if (state == CONNECT_STATE_CONNECTING) {
            udpExemption_->onTunnelLost();
        } else if (state != CONNECT_STATE_CONNECTED) {
            udpExemption_->onSessionEnded();
        }
    }
    updateProxiedDnsLeakProtection(state, reason);
#endif
    // A reconnect or location switch never passes through here; the request's settings last until then.
    if (state == CONNECT_STATE_DISCONNECTED) {
        requestProxySettings_.onSessionEnded();
        // A preference changed during the session now applies to the engine's own traffic.
        applyEngineTrafficProxy();
    }

#ifdef Q_OS_MACOS
    // Tear the proxy down whenever the connection settles into disconnected; no-op when not running.
    // A reconnect never enters DISCONNECTED (the disconnect handler re-enters connectClickImpl before
    // setting the state), so the reconnect/reconnecting handlers stop the proxy directly to keep it from
    // hijacking the new connection's setup traffic.
    if (state == CONNECT_STATE_DISCONNECTED) {
        SplitTunnelExtensionManager::instance().stopExtension();
    }
#endif
    int nodeId = (state == CONNECT_STATE_CONNECTED) ? connectionManager_->currentNodeId() : 0;
    QString pinnedIp = (state == CONNECT_STATE_CONNECTED) ? pinnedNode_.second : QString();
    types::Protocol protocol = (state == CONNECT_STATE_CONNECTED) ? connectionManager_->currentProtocol() : types::Protocol();
    bridgeApiManager_->setConnectedState(state == CONNECT_STATE_CONNECTED, nodeId, protocol, pinnedIp);

    // The Always On+ firewall blocks API access only while disconnected, so the effective connectivity
    // for wsnet changes together with the connect state.
    updateWsnetConnectivityState();

    WSNet::instance()->setIsConnectedToVpnState(state == CONNECT_STATE_CONNECTED);
}

QString Engine::serverExceptionIp(const QString &serverIp) const
{
    return firewall_policy::serverExceptionIp(requestProxySettings().isProxyEnabled(), serverIp);
}

void Engine::applyConnectedFirewall()
{
    firewall_policy::applyConnectedState(*firewallController_, firewallExceptions_,
                                         serverExceptionIp(connectionManager_->getLastConnectedIp()),
                                         engineSettings_.isAllowLanTraffic(), locationId_.isCustomConfigsLocation(), kScopeDnsToWindscribe);
#ifdef Q_OS_WIN
    confirmFirewallOnIfApplied();
#endif
}

void Engine::updateProxySettings()
{
    ProxyServerController::instance().updateProxySettings(engineSettings_.proxySettings());
    // Review of cfbcb240 (F3): a saved-session retry follows the proxy the requests use. While a
    // connection request keeps its proxy, the change waits for the session to end (no retry through the
    // old proxy); otherwise it takes effect now, and applyEngineTrafficProxy schedules the retry.
    applyEngineTrafficProxy();
}

void Engine::scheduleSessionRetry()
{
    // From the event loop: applyEngineTrafficProxy runs inside connection-state changes and connect
    // requests, where a login must not start re-entrantly. takeRetry is decided when it runs (a logout,
    // a newer login or a further change meanwhile is taken into account); several changes, one call.
    // Dropped once cleanup has started (review of d12099f7, finding 1).
    sessionRetryScheduler_.schedule(this, [this]() { retryBlockedSessionLogin(); });
}

bool Engine::retryBlockedSessionLogin(bool isProxyReachable, bool isDelayOver)
{
    // Review of d12099f7, finding 1: first, before any dependency is read. From cleanup on, WSNet may
    // be destroyed while events are still pumped (the blocking disconnect); the argument evaluation
    // below would reach it even with no retry pending.
    if (isCleanup_) {
        return false;
    }
    // A session login blocked by an invalid proxy, or failed because the proxy did not answer: made
    // again once, as soon as the proxy is usable (and, for the latter, answers or was changed). Checked
    // when the proxy changes, when the proxy check finds it answering, and when the blocked result
    // arrives (the user may have fixed the proxy before it did); takeRetry consumes the one retry.
    // Phase 2.1 F3: refused only once the server confirmed the session, not when it is merely shown
    // from the saved session (which sets the logged-in state before the server answers).
    const types::ProxySettings proxy = requestProxySettings();
    if (!sessionLoginRecovery_.takeRetry(!proxy.isProxyEnabled() || proxy.isValid(),
                                         !WSNet::instance()->apiResourcersManager()->authHash().empty(),
                                         sessionConfirmation_.isConfirmed(), isProxyReachable, isDelayOver)) {
        return false;
    }
    qCInfo(LOG_BASIC) << (isDelayOver ? "Logging in with the saved session again" : "The proxy is usable again; logging in with the saved session (once)");
    // Once: if this one fails as well, it is not made again. It stays the retry until it is sent, also
    // when it waits for the network (review of a6ffaec0, F3 finding 4).
    if (isLoggedIn_) {
        // The saved session is shown already: only the session request is made again (the cached
        // account is not applied a second time).
        if (networkDetectionManager_->isOnline()) {
            onLoginRequestSent(login_proxy::LoginKind::kSession);
            WSNet::instance()->apiResourcersManager()->loginWithAuthHash();
        } else {
            tryLoginNextConnectOrDisconnect_ = true;
        }
    } else {
        loginImpl(true, QString(), QString(), QString());
    }
    return true;
}

login_proxy::InitialCheckTicket Engine::initialCheckTicket() const
{
    login_proxy::InitialCheckTicket ticket;
    ticket.generation = loginWork_.generation();
    ticket.lastAttempt = sessionLoginRecovery_.lastAttemptId();
    ticket.proxyRevision = proxyRevision_;
    return ticket;
}

login_proxy::ProxyCheckTicket Engine::proxyCheckTicket() const
{
    const types::ProxySettings proxy = requestProxySettings();
    login_proxy::ProxyCheckTicket ticket;
    ticket.generation = loginWork_.generation();
    ticket.epoch = sessionLoginRecovery_.epoch();
    ticket.proxy = QStringLiteral("%1|%2|%3").arg(static_cast<int>(proxy.option())).arg(proxy.address()).arg(proxy.getPort()).toStdString();
    ticket.proxyRevision = proxyRevision_;
    return ticket;
}

QString Engine::proxyCheckAddress() const
{
    const types::ProxySettings proxy = requestProxySettings();
    const QHostAddress address(proxy.address());
    return QString::fromStdString(login_proxy::proxyCheckAddress(proxy.isProxyEnabled(), proxy.isValid(),
                                                                 proxy.address().toStdString(), !address.isNull()));
}

void Engine::reportCertificateError()
{
    updateDiagnosticProxyState();
    if (connectivityDiagnostic_)
        connectivityDiagnostic_->run();
    // A server's certificate was refused (through a proxy or directly): the one case in which ignoring
    // certificate errors is offered. Nothing is sent again without the user's yes. Already ignored (the
    // choice was made while the request was under way): no question.
    const bool isOffered = login_proxy::mapNoApiConnectivity(false, true, true, ignoreSslErrors_) ==
                           login_proxy::NoApiConnectivityError::kCertificateError;
    qCWarning(LOG_BASIC) << "Login failed: a server's certificate was refused";
    emit loginError(isOffered ? LoginResult::kSslError : LoginResult::kNoApiConnectivity, QString());
}

void Engine::reportNoApiConnectivity(bool isResultTaken, const login_proxy::LoginAttempt &attempt, bool isUnambiguous,
                                     bool isLoginFailedPath)
{
    // The connectivity diagnostic fires only on this kNoApiConnectivity result (of a login or of an
    // auth token request); there is no successful-login trigger. run() is self-rate-limited, so the
    // repeated failover attempts that produce this result collapse to one run per window.
    updateDiagnosticProxyState();  // Phase 2.1 F6: no network probe while a proxy is selected
    if (connectivityDiagnostic_)
        connectivityDiagnostic_->run();

    // What is made again on the next connection or disconnection is the saved session's login, so not after
    // the user's own credentials.
    const bool isTriedNextTime =
        isLoginFailedPath && !(isResultTaken && attempt.kind == login_proxy::LoginKind::kCredentials);
    const auto report = [this, isTriedNextTime]() {
        emit loginError(LoginResult::kNoApiConnectivity, noApiConnectivityReason());
        if (isTriedNextTime) {
            tryLoginNextConnectOrDisconnect_ = true;
        }
    };
    const QString address = proxyCheckAddress();
    if (address.isEmpty()) {
        report();
        return;
    }
    // Checked first: the result is reported when the check ends (within its time limit). A logout or a
    // newer login meanwhile makes it stale: it is then dropped (the newer one reports its own result).
    // Review of 65da80a1, F3 finding 3: bound to this login and to the effective proxy settings
    // revision, and checked before either result is reported.
    const login_proxy::InitialCheckTicket started = initialCheckTicket();
    checkProxyReachability(address, requestProxySettings().getPort(),
                           [this, report, started, isResultTaken, attempt,
                            isUnambiguous](login_proxy::ProxyReachability reachability) {
        switch (login_proxy::initialCheckOutcome(started, initialCheckTicket(), reachability)) {
        case login_proxy::InitialCheckOutcome::kIgnore:
            qCInfo(LOG_BASIC) << "A proxy check for a login that was cancelled or replaced; ignored";
            return;
        case login_proxy::InitialCheckOutcome::kSettingsChanged:
            // Its result is about the old settings only: neither it nor the old proxy's error is
            // reported, the old proxy is not polled, and the session login is tried once with the new
            // settings (when usable; otherwise once they are).
            qCInfo(LOG_BASIC) << "The proxy settings changed during the proxy check; the new settings are tried";
            if (isResultTaken) {
                sessionLoginRecovery_.onProxyChangedDuringCheck(attempt, isUnambiguous);
            }
            if (!retryBlockedSessionLogin()) {
                emit loginError(LoginResult::kSomeError,
                                login_proxy::kProxyChangedMessage);
            }
            return;
        case login_proxy::InitialCheckOutcome::kProxyAnswers: {
            // T0 R3: the proxy program has just started, or its own connection is not up yet.
            const login_proxy::AnswerDecision decision =
                sessionLoginRecovery_.onProxyAnswers(attempt, isResultTaken && isUnambiguous);
            if (decision.action == login_proxy::AnswerDecision::Action::kRetryLater) {
                qCInfo(LOG_BASIC) << "The proxy answers, the servers were not reached; the saved session's login is tried again in"
                                  << decision.waitMs / 1000 << "s";
                const uint64_t epoch = sessionLoginRecovery_.epoch();
                QTimer::singleShot(decision.waitMs, this, [this, epoch]() {
                    // Not after a logout, another login or a change of the proxy meanwhile.
                    if (!isCleanup_ && epoch == sessionLoginRecovery_.epoch()) {
                        retryBlockedSessionLogin(true, true);
                    }
                });
                return;
            }
            qCWarning(LOG_BASIC) << "The servers could not be reached through the proxy";
            if (isResultTaken && attempt.kind == login_proxy::LoginKind::kCredentials) {
                emit loginError(LoginResult::kSomeError, login_proxy::kProxyNoApiMessage);
            } else {
                report();  // a saved account stays usable after this result
            }
            return;
        }
        case login_proxy::InitialCheckOutcome::kReportNoApiConnectivity:
            report();
            return;
        case login_proxy::InitialCheckOutcome::kReportUnreachable:
            break;
        }
        qCWarning(LOG_BASIC) << "Login failed: the proxy does not answer (attempt" << attempt.id << ", kind"
                             << static_cast<int>(attempt.kind) << ", unambiguous" << isUnambiguous << ")";
        if (isResultTaken) {
            sessionLoginRecovery_.onProxyUnreachable(attempt, isUnambiguous);
        }
        emit loginError(LoginResult::kSomeError,
                        login_proxy::kProxyUnreachableMessage);
        if (sessionLoginRecovery_.isWaitingForReachable()) {
            if (!proxyReachabilityTimer_) {
                proxyReachabilityTimer_ = new QTimer(this);
                proxyReachabilityTimer_->setInterval(5000);
                connect(proxyReachabilityTimer_, &QTimer::timeout, this, &Engine::onProxyReachabilityPoll);
            }
            proxyReachabilityTimer_->start();
        }
    });
}

void Engine::checkProxyReachability(const QString &address, uint port,
                                    std::function<void(login_proxy::ProxyReachability)> done)
{
    // A plain TCP connection to the proxy's own address (no DNS lookup, no data sent), closed at once.
    auto *socket = new QTcpSocket(this);
    socket->setProxy(QNetworkProxy::NoProxy);
    auto *timer = new QTimer(socket);
    timer->setSingleShot(true);
    auto isDone = std::make_shared<bool>(false);
    const auto complete = [this, socket, isDone, done](login_proxy::ProxyReachability reachability) {
        if (*isDone) {
            return;
        }
        *isDone = true;
        socket->abort();
        socket->deleteLater();
        // During cleanup a result is not reported or acted on (no login error, retry or poll).
        if (isCleanup_) {
            return;
        }
        done(reachability);
    };
    connect(socket, &QTcpSocket::connected, this, [complete]() { complete(login_proxy::ProxyReachability::kReachable); });
    connect(socket, &QAbstractSocket::errorOccurred, this,
            [complete]() { complete(login_proxy::ProxyReachability::kUnreachable); });
    connect(timer, &QTimer::timeout, this, [complete]() { complete(login_proxy::ProxyReachability::kUnreachable); });
    timer->start(3000);
    socket->connectToHost(QHostAddress(address), static_cast<quint16>(port));
}

void Engine::onProxyReachabilityPoll()
{
    if (isCleanup_) {
        proxyReachabilityTimer_->stop();
        return;
    }
    if (!sessionLoginRecovery_.isWaitingForReachable()) {
        proxyReachabilityTimer_->stop();  // retried, replaced, logged out, or the settings changed
        return;
    }
    if (isProxyCheckInFlight_) {
        return;
    }
    const QString address = proxyCheckAddress();
    if (address.isEmpty()) {
        // The proxy is no longer one that is checked (changed meanwhile): it is tried once instead,
        // without a claim that it answers.
        proxyReachabilityTimer_->stop();
        retryBlockedSessionLogin();
        return;
    }
    isProxyCheckInFlight_ = true;
    // Review of a6ffaec0, F3 finding 5: the result is bound to this wait, login generation and proxy.
    const login_proxy::ProxyCheckTicket ticket = proxyCheckTicket();
    checkProxyReachability(address, requestProxySettings().getPort(), [this, ticket](login_proxy::ProxyReachability reachability) {
        isProxyCheckInFlight_ = false;
        if (!login_proxy::isPollResultCurrent(ticket, proxyCheckTicket(), sessionLoginRecovery_.isWaitingForReachable())) {
            qCInfo(LOG_BASIC) << "A proxy check of an earlier wait, login or proxy setting; ignored";
        } else if (reachability == login_proxy::ProxyReachability::kReachable) {
            qCInfo(LOG_BASIC) << "The proxy answers again";
            retryBlockedSessionLogin(true);
        }
        if (!sessionLoginRecovery_.isWaitingForReachable() && proxyReachabilityTimer_) {
            proxyReachabilityTimer_->stop();
        }
    });
}

void Engine::applyEngineTrafficProxy()
{
    // While a request is in progress the engine's own traffic keeps that request's proxy (see
    // RequestProxySettings); a preference change reaches it when the session ends.
    const auto update = login_proxy::applyEffectiveProxy(requestProxySettings_, sessionLoginRecovery_,
                                                         ProxyServerController::instance().getCurrentProxySettings());
    updateDirectProbes();
    if (update) {
        // First: nothing of a login started under the old settings goes out under the new ones.
        const bool isLoginEnded = endLoginBeforeProxyChange();
        session_traffic::applyProxy(*WSNet::instance()->httpNetworkManager(), *update);
        ++proxyRevision_;  // any change of the requests' proxy, credentials included (proxy checks are bound to it)
        if (isLoginEnded) {
            emit loginError(LoginResult::kSomeError, login_proxy::kProxyChangedMessage);
        }
    }
    // The new proxy and the advanced-parameters remote's exception that follows it (none for a hostname
    // while a proxy is selected; no lookup here) go into the exceptions together, then the firewall is
    // refreshed once (review of 65da80a1, F6 finding 2: no refresh with the proxy and the old remote).
    firewall_policy::applyExceptionChanges(firewallExceptions_, update ? &*update : nullptr, customRemoteExceptionIp(false),
                                           [this]() {
        updateFirewallSettings();
    });
    // With a proxy set, imported VPN endpoints are reached only through it: no direct DNS lookups,
    // pings or firewall exceptions for them before connecting.
    if (locationsModel_) {
        locationsModel_->setCustomConfigDirectProbesAllowed(!requestProxySettings().isProxyEnabled());
    }
    updateDiagnosticProxyState();
    if (update) {
        // The requests' proxy changed (preference with no request in progress, session end, new
        // request): a saved-session retry kept for the proxy is made once, with this proxy.
        scheduleSessionRetry();
    }
}

bool Engine::isAnyProxySelected() const
{
    return connectivity_diagnostic::isAnyProxySelected(engineSettings_.proxySettings().option(), requestProxySettings().option(),
                                                       ProxyServerController::instance().getCurrentProxySettings().option());
}

void Engine::updateDirectProbes()
{
    session_traffic::applyDirectProbes(*WSNet::instance()->pingManager(), packetSizeController_, keepAliveManager_, locationsModel_,
                                       isAnyProxySelected(), requestProxySettings().isProxyEnabled());
}

void Engine::updateDiagnosticProxyState()
{
    updateDirectProbes();
    if (connectivityDiagnostic_) {
        // Its comparison lookups use the system's DNS: with encrypted App Internal DNS they would show the
        // names that the setting hides.
        connectivityDiagnostic_->setProxySelected(isAnyProxySelected() || encrypted_dns::isEncrypted(engineSettings_.dnsPolicy()));
    }
}

void Engine::applyDnsServers()
{
    DnsServersConfiguration::instance().applyTo(*WSNet::instance()->dnsResolver());
}

QString Engine::noApiConnectivityReason() const
{
    // Only what is known: without a proxy the servers' names are looked up with the encrypted DNS server,
    // and it did not answer.
    const bool isEncryptedDnsFailing = !isAnyProxySelected() && encrypted_dns::isEncrypted(engineSettings_.dnsPolicy()) &&
                                       WSNet::instance()->dnsResolver()->isEncryptedServerFailing();
    if (!isEncryptedDnsFailing) {
        return QString();
    }
    return encrypted_dns::isCustomIncomplete(engineSettings_.dnsPolicy(), engineSettings_.customEncryptedDnsUrl(), engineSettings_.customEncryptedDnsIp())
               ? login_proxy::kCustomDnsIncompleteMessage : login_proxy::kEncryptedDnsFailedMessage;
}

#ifdef Q_OS_WIN
void Engine::enableDohSettings()
{
    if (WinUtils::isDohSupported()) {
        helper_->enableDohSettings();
    }
}

void Engine::updateProxiedDnsLeakProtection(CONNECT_STATE state, DISCONNECT_REASON reason)
{
    if (!helper_ || !proxiedDnsLeakFilter_) {
        return;
    }
    // Ended by an error (e.g. Throne stopped, so the proxy is unreachable) or sleep with the firewall
    // still on: keep the router's DNS closed to other programs, as the firewall keeps the rest closed.
    const bool keepAfterSession = state == CONNECT_STATE_DISCONNECTED && reason != DISCONNECTED_BY_USER &&
                                  firewallController_ && firewallController_->firewallActualState();
    // While not connected, Windscribe's own programs keep DNS (wsnet resolves the API and imported
    // hostnames itself, then goes through the proxy) and so do Exclusive-mode excluded apps such as
    // Throne; every other program is blocked from the adapters' resolvers and all local-network ones.
    proxiedDnsLeakFilter_->onConnectState(state, requestProxySettings().isProxyEnabled(), keepAfterSession);
}

bool Engine::isFirewallDnsProtected(const std::function<void()> &resend)
{
    if (!firewallController_) {
        return true;
    }
    const bool isReady = firewall_policy::ensureFirewallReady(
        *firewallController_, resend ? resend : std::function<void()>([this]() { updateFirewallSettings(true); }));
    if (!isReady) {
        qCCritical(LOG_BASIC) << "The firewall should be on but is not completely applied (DNS baseline); holding the connection";
    }
    return isReady;
}

firewall_policy::DnsLeakFilterSendResult Engine::sendProxiedDnsLeakFilter(firewall_policy::DnsLeakFilter filter)
{
    using firewall_policy::DnsLeakFilter;
    using firewall_policy::DnsLeakFilterSendResult;
    if (!helper_ || isCleanupFinished_) {
        return DnsLeakFilterSendResult::kFailed;
    }
    // As the proxied session's owner: the helper then ignores a connector's requests (e.g. the previous
    // session's OpenVPN ending after a location switch) until the engine releases the filter.
    // kHandedOver releases the filter but leaves its rules for the next connector to replace.
    const DnsLeakFilterResult result =
        !firewall_policy::isEnginesDnsLeakFilter(filter)
            ? helper_->disableDnsLeaksProtection(DnsLeakFilterOwner::kProxiedSession,
                                                 filter == DnsLeakFilter::kHandedOver)
            : helper_->enableDnsLeaksProtection(filter == DnsLeakFilter::kPermitWindscribeApps,
                                                DnsLeakFilterOwner::kProxiedSession);
    switch (result) {
    case DnsLeakFilterResult::kApplied:
        return DnsLeakFilterSendResult::kApplied;
    case DnsLeakFilterResult::kIncomplete:
        qCWarning(LOG_BASIC) << "DNS leak filter: blocks in place but incomplete; retrying";
        return DnsLeakFilterSendResult::kIncomplete;
    case DnsLeakFilterResult::kFailed:
    case DnsLeakFilterResult::kIgnored:  // not expected: the engine may always claim the filter
        break;
    }
    qCCritical(LOG_BASIC) << "DNS leak filter: the helper could not apply" << static_cast<int>(filter)
                          << "(the previous rules stay); retrying";
    return DnsLeakFilterSendResult::kFailed;
}

void Engine::sendVpnSessionStatusToHelper(const AdapterGatewayInfo &defaultAdapter)
{
    helper_->sendConnectStatus(false, engineSettings_.isTerminateSockets(), engineSettings_.isAllowLanTraffic(),
                               defaultAdapter, AdapterGatewayInfo(), QString(), types::Protocol(), QStringList(), true);
}

void Engine::onConnectionManagerDefaultAdapterDetected(const AdapterGatewayInfo &defaultAdapter)
{
    // Before the attempt brings up tunnel routes: lets exclusive split tunneling redirect excluded
    // apps to the physical adapter for the whole window until onConnectionManagerConnected (#2048).
    if (helper_) {
        sendVpnSessionStatusToHelper(defaultAdapter);
    }
}
#endif

void Engine::doCheckUpdate()
{
    UPDATE_CHANNEL channel = engineSettings_.updateChannel();
    if (overrideUpdateChannelWithInternal_) {
        qCInfo(LOG_BASIC) << "Overriding update channel: internal";
        channel = UPDATE_CHANNEL_INTERNAL;
    }

    QString osVersion, osBuild;
    Utils::getOSVersionAndBuild(osVersion, osBuild);

    WSNet::instance()->apiResourcersManager()->checkUpdate((UpdateChannel)channel, AppVersion::instance().version().toStdString(), AppVersion::instance().build().toStdString(),
                                                           osVersion.toStdString(), osBuild.toStdString());
}

void Engine::loginImpl(bool isUseAuthHash, const QString &username, const QString &password, const QString &code2fa)
{
    bool isOnline = networkDetectionManager_->isOnline();
    if (isUseAuthHash) {
        if (WSNet::instance()->apiResourcersManager()->isExist()) {
            // Check that portmap is valid. There was a case when invalid data was saved there.
            api_responses::PortMap portMap(WSNet::instance()->apiResourcersManager()->portMap());
            if (portMap.isValid()) {
                onApiResourcesManagerReadyForLogin(true);
            } else {
                qCWarning(LOG_BASIC) << "Engine::loginImpl, Port map is invalid:" << WSNet::instance()->apiResourcersManager()->portMap();
            }
        }

        if (isOnline) {
            onLoginRequestSent(login_proxy::LoginKind::kSession);
            WSNet::instance()->apiResourcersManager()->loginWithAuthHash();
        } else {
            tryLoginNextConnectOrDisconnect_ = true;
        }
    }
    else {
        // Let's save this data as we will need it later when calling the login API. One kind of
        // credentials per attempt (review round 5, 3): a signup's left from before are dropped.
        signupCredentials_.reset();
        loginCredentials_ = std::make_unique<LoginCredentials>();
        loginCredentials_->username = username;
        loginCredentials_->password = password;
        loginCredentials_->code2fa = code2fa;
        const uint64_t generation = loginWork_.begin(login_proxy::TokenKind::kLogin);

        if (isOnline) {
            callAuthTokenLogin(loginCredentials_->username);
        } else {
            // wait for network connectivity maximum 10 sec; a wait of an earlier attempt is retired
            if (loginWaitForNetworkConnectivity_) {
                loginWaitForNetworkConnectivity_->disconnect(this);
                SAFE_DELETE_LATER(loginWaitForNetworkConnectivity_);
            }
            loginWaitForNetworkConnectivity_ = new WaitForNetworkConnectivity(this, networkDetectionManager_);
            // Each callback retires only its own wait (a newer attempt may have one by then).
            WaitForNetworkConnectivity *wait = loginWaitForNetworkConnectivity_;
            const auto retire = [this, wait]() {
                if (loginWaitForNetworkConnectivity_ == wait) {
                    SAFE_DELETE_LATER(loginWaitForNetworkConnectivity_);
                }
            };

            connect(wait, &WaitForNetworkConnectivity::timeoutExpired, this, [this, generation, retire]() {
                retire();
                if (!loginWork_.isCurrent(generation)) {
                    return;  // cancelled or replaced since
                }
                emit loginError(LoginResult::kNoConnectivity, QString());
            });

            connect(wait, &WaitForNetworkConnectivity::connectivityOnline, this, [this, generation, retire]() {
                retire();
                if (!loginWork_.isCurrent(generation) || !loginCredentials_) {
                    qCInfo(LOG_BASIC) << "Connectivity is back for a login that was cancelled or replaced; ignored";
                    return;
                }
                callAuthTokenLogin(loginCredentials_->username);
            });

            loginWaitForNetworkConnectivity_->wait(kLoginWaitTimeForNoNetwork);
        }
    }
}

void Engine::signupImpl(const QString &username, const QString &password, const QString &referringUsername, const QString &email, const QString &voucherCode)
{
    // Let's save this data as we will need it later when calling the signup API. One kind of
    // credentials per attempt (review round 5, 3): a login's left from before (one that failed, then
    // the user went back to sign up) are dropped, so the signup's token and captcha are the signup's.
    loginCredentials_.reset();
    signupCredentials_ = std::make_unique<SignupCredentials>();
    signupCredentials_->username = username;
    signupCredentials_->password = password;
    signupCredentials_->referringUsername = referringUsername;
    signupCredentials_->email = email;
    signupCredentials_->voucherCode = voucherCode;
    loginWork_.begin(login_proxy::TokenKind::kSignup);

    callAuthTokenSignup(signupCredentials_->username);
}

void Engine::onWireGuardKeyLimitUserResponse(bool deleteOldestKey)
{
    connectionManager_->onWireGuardKeyLimitUserResponse(deleteOldestKey);
}

QString Engine::createConnectionId()
{
    const qint64 currentTimeMillis = QDateTime::currentMSecsSinceEpoch();
    const QByteArray timeBytes(reinterpret_cast<const char*>(&currentTimeMillis), sizeof(currentTimeMillis));
    const QByteArray hashBytes = QCryptographicHash::hash(timeBytes, QCryptographicHash::Md5);

    connId_ = hashBytes.toHex().mid(8, 4);
    emit connectionIdChanged(connId_);

    return connId_;
}

void Engine::onConnectionManagerConnectionEnded()
{
    connId_.clear();
    emit connectionIdChanged(connId_);

    // Every session end funnels through here -- the disconnect handler, an error stop and sleep alike.
    // Left set, an update naming this node would evacuate the next attempt, which has not named its
    // own node yet, and on sleep would redial from a session the sleep path already tore down.
    lastConnectingNodeId_ = 0;
}

#ifdef Q_OS_MACOS
void Engine::onSystemExtensionStateChanged(SystemExtensions_mac::SystemExtensionState newState)
{
    const bool isConnected = connectStateController_->currentState() == CONNECT_STATE_CONNECTED;

    if (newState == SystemExtensions_mac::Active && helper_ && isConnected) {
        if (SystemExtensions_mac::instance()->isEnabledVersionMismatch()) {
            // Usable but stale: the update replacement kills the running provider's flows when it
            // lands.  Fail rather than run on the old binary (the alert disables the feature).
            // No retry once the replacement lands: the swap staged at settings-apply finishes well
            // before login + connect does, so reaching here connected means it is genuinely stuck.
            if (SplitTunnelExtensionManager::instance().isActive()) {
                emit splitTunnelingStartFailed(SPLIT_TUNNEL_START_FAIL_REASON_DEFAULT);
            }
        } else {
            types::NetworkInterface interface;
            networkDetectionManager_->getCurrentNetworkInterface(interface, false);
            // This may do nothing if split tunneling is not enabled
            SplitTunnelExtensionManager::instance().startExtension(interface.interfaceName, connectionManager_->getVpnAdapterInfo().adapterName(),
                                                                   connectionManager_->getLastConnectedIp());
        }
    } else if (newState == SystemExtensions_mac::Inactive || newState == SystemExtensions_mac::Unknown) {
        // Inactive is always a confirmed result: the OS reported the extension disabled or not installed
        // (an unconfirmed query re-reports the last confirmed Active/PendingUserApproval, or Unknown --
        // never Inactive), so tear down.  Unknown means twice-unconfirmed with no confirmed
        // Active/Pending to fall back on, so nothing is running either way: when connected with the
        // feature enabled, surface the failure rather than letting the user believe it works.
        if (newState == SystemExtensions_mac::Inactive) {
            // The extension was disabled/removed in System Settings; its cached manager is now stale, so
            // stop the session and drop it so a later re-enable rebuilds from preferences.
            SplitTunnelExtensionManager::instance().resetManager();
        }
        if (isConnected && SplitTunnelExtensionManager::instance().isActive()) {
            emit splitTunnelingStartFailed(newState == SystemExtensions_mac::Inactive
                ? SPLIT_TUNNEL_START_FAIL_REASON_MAC_EXTENSION_NOT_ENABLED : SPLIT_TUNNEL_START_FAIL_REASON_DEFAULT);
        }
    }
    // PendingUserApproval is not a failure: the user is mid-approval, so neither start nor turn off.
    // Once approved, Active arrives from the activation's own callback or the next recheck.

    // No need to update the UI if we do not know the state.  Without this check, the UI will briefly display the
    // "system extension not enabled" error in the UI then clear it once we know the extension is active, or has
    // been activated successfully.  Re-emitting an unchanged availability is also skipped: rechecks now run
    // on every app activation, and each emit triggers a preferences relayout.
    if (newState != SystemExtensions_mac::Unknown) {
        const bool available = (newState == SystemExtensions_mac::Active);
        if (lastSystemExtensionAvailability_ != available) {
            lastSystemExtensionAvailability_ = available;
            emit systemExtensionAvailabilityChanged(available);
        }
    }
}
#endif

void Engine::updateFirewallOnBoot()
{
    if (engineSettings_.firewallSettings().isAlwaysOnMode()) {
        qCInfo(LOG_BASIC) << "Turning boot firewall on for always-on mode";
        // The boot rules cannot scope by program, so they get both lists.
        firewallController_->setFirewallOnBoot(true, firewallIpsWhileNotConnected() + firewallWindscribeOnlyIpsWhileNotConnected(),
                                               engineSettings_.isAllowLanTraffic());
    } else {
        qCInfo(LOG_BASIC) << "Turning boot firewall off for non-always-on mode";
        firewallController_->setFirewallOnBoot(false);
    }
}

void Engine::callAuthTokenLogin(const QString &username)
{
    if (!loginWork_.requestToken(login_proxy::TokenKind::kLogin)) {
        qCInfo(LOG_BASIC) << "An earlier attempt's auth token request is in flight; this login's follows its result";
        return;
    }
    loginWork_.onTokenSent(onLoginRequestSent(login_proxy::LoginKind::kCredentials).id);
#ifdef CLI_ONLY
    WSNet::instance()->apiResourcersManager()->authTokenLogin(username.toStdString(), true);
#else
    WSNet::instance()->apiResourcersManager()->authTokenLogin(username.toStdString(), false);
#endif
}

void Engine::callAuthTokenSignup(const QString &username)
{
    if (!loginWork_.requestToken(login_proxy::TokenKind::kSignup)) {
        qCInfo(LOG_BASIC) << "An earlier attempt's auth token request is in flight; this signup's follows its result";
        return;
    }
    loginWork_.onTokenSent(onLoginRequestSent(login_proxy::LoginKind::kCredentials).id);
#ifdef CLI_ONLY
    WSNet::instance()->apiResourcersManager()->authTokenSignup(username.toStdString(), true);
#else
    WSNet::instance()->apiResourcersManager()->authTokenSignup(username.toStdString(), false);
#endif
}

void Engine::sendDeferredTokenRequest()
{
    switch (loginWork_.takeDeferredToken()) {
    case login_proxy::TokenKind::kLogin:
        if (loginCredentials_) {
            callAuthTokenLogin(loginCredentials_->username);
        }
        break;
    case login_proxy::TokenKind::kSignup:
        if (signupCredentials_) {
            callAuthTokenSignup(signupCredentials_->username);
        }
        break;
    case login_proxy::TokenKind::kNone:
        break;
    }
}

void Engine::applyServerRoutingMethod()
{
    int backup = -1;
    if (engineSettings_.serverRoutingMethod() == SERVER_ROUTING_METHOD_REGULAR)
        backup = 0;
    else if (engineSettings_.serverRoutingMethod() == SERVER_ROUTING_METHOD_ALTERNATIVE)
        backup = 1;
    WSNet::instance()->apiResourcersManager()->setBackup(backup);
    WSNet::instance()->apiResourcersManager()->fetchSession();
}

QString Engine::effectiveAmneziawgPreset() const
{
    if (engineSettings_.protocolTweaksMethod() == PROTOCOL_TWEAKS_METHOD_TYPE::PROTOCOL_TWEAKS_METHOD_AUTO && !apiSuggestedAmneziawgPreset_.isEmpty()) {
        return apiSuggestedAmneziawgPreset_;
    } else if (engineSettings_.protocolTweaksMethod() == PROTOCOL_TWEAKS_METHOD_TYPE::PROTOCOL_TWEAKS_METHOD_ENABLED) {
        // Enabled with no preset chosen (possible from the CLI config file) must still obfuscate: use the first
        // preset, or the built-in one if the list has never been fetched.
        const QString preset = engineSettings_.amneziawgPreset();
        if (preset.isEmpty()) {
            const QStringList available = amneziawgParams_.presets();
            return available.isEmpty() ? api_responses::AmneziawgUnblockParam::kDefaultTitle : available.first();
        }
        return preset;
    } else {
        return QString();
    }
}

QString Engine::effectiveCustomSni() const
{
    // User-configured custom SNI takes precedence over API suggestion
    QString userConfigured = engineSettings_.customSniDomain();
    if (!userConfigured.isEmpty()) {
        return userConfigured;
    }

    // Fall back to API suggestion if available
    if (!apiSuggestedCustomSni_.isEmpty()) {
        return apiSuggestedCustomSni_;
    }

    return QString();
}

void Engine::updateApiResolutionSettingsInWsnet()
{
    auto apiRootOverride = ExtraConfig::instance().apiRootOverride();
    auto assetsRootOverride = ExtraConfig::instance().assetsRootOverride();
    if (!apiRootOverride.isEmpty() || !assetsRootOverride.isEmpty()) {
        WSNet::instance()->serverAPI()->setApiResolutionsSettings(apiRootOverride.toStdString(), assetsRootOverride.toStdString());
    } else {
        // Default behavior, no overrides
        WSNet::instance()->serverAPI()->setApiResolutionsSettings(std::string(), std::string());
    }
}

void Engine::terminateSockets()
{
#ifdef Q_OS_WIN
    if (!engineSettings_.isTerminateSockets()) {
        return;
    }
    // The helper leaves the VPN's own way through a proxy on this computer alone. When it cannot tell which connections
    // those are it ends none: the VPN would be interrupted right after every connection (finding F4 of build #43).
    const bool isDone = helper_->closeAllTcpConnections(engineSettings_.isAllowLanTraffic());
    if (!isDone && !isSocketsNotTerminatedReported_) {
        qCWarning(LOG_CONNECTION) << "Terminate Sockets: the connections opened before the VPN were not ended";
        emit socketsNotTerminated();
    }
    isSocketsNotTerminatedReported_ = !isDone;
#endif
}

void Engine::rotateIpImpl()
{
    bridgeApiManager_->rotateIp();
}

void Engine::onIpRotateFinished(bool success)
{
    emit ipRotateResult(success);

    if (success) {
        terminateSockets();
        rotateResampling_ = true;
        rotateResampleAttempts_ = 0;
        rotateResampleTimer_.start();
        testVPNTunnel_->startTests(!locationId_.isCustomConfigsLocation());
    }
}

void Engine::onIpPinFinished(const QString &ip)
{
    if (!ip.isEmpty()) {
        terminateSockets();
        emit testTunnelResult(true, false);
        acceptMyIp(ip, false);

        if (engineSettings_.decoyTrafficSettings().isEnabled()) {
            WSNet::instance()->decoyTraffic()->setFakeTrafficVolume((int)engineSettings_.decoyTrafficSettings().volume());
            WSNet::instance()->decoyTraffic()->start();
        }
    } else {
        // If IP pinning failed, we should start tunnel tests now to determine our actual IP.
        // GUI side will show a message accordingly if the actual IP does not match the pinned IP.
        testVPNTunnel_->startTests(!locationId_.isCustomConfigsLocation());
    }
}

void Engine::fetchControldDevices(const QString &apiKey)
{
    QMetaObject::invokeMethod(this, [this, apiKey] { // NOLINT: false positive for memory leak
        fetchControldDevicesImpl(apiKey);
    });
}

void Engine::clearWifiHistory()
{
    QMetaObject::invokeMethod(this, [this] { // NOLINT: false positive for memory leak
        bool result = helper_->clearWifiHistoryData();
        emit clearWifiHistoryFinished(result);
    });
}

void Engine::fetchControldDevicesImpl(const QString &apiKey)
{
    auto httpRequest = WSNet::instance()->httpNetworkManager()->createGetRequest("https://api.controld.com/devices", 10000);
    httpRequest->addHttpHeader("accept: application/json");
    httpRequest->addHttpHeader(("authorization: Bearer " + apiKey).toStdString());

    auto callback = [this](std::uint64_t /*requestId*/, std::uint32_t /*elapsedMs*/,
                          std::shared_ptr<wsnet::WSNetRequestError> error, const std::string &data) {
        // Check for network errors first
        if (!error->isSuccess() || error->isNoNetworkError()) {
            emit controldDevicesFetched(CONTROLD_FETCH_NETWORK_ERROR, QList<QPair<QString, QString>>());
            return;
        }

        // Parse response using API response class
        api_responses::ControldDevices response(data, error->httpResponseCode());
        emit controldDevicesFetched(response.result(), response.devices());
    };

    WSNet::instance()->httpNetworkManager()->executeRequest(httpRequest, 0, callback);
}

void Engine::onApiResourcesManagerAmneziawgUnblockParamsFetched()
{
    // If we have unblock params, either stored from a previous fetch, or from a new fetch, send the updated list to the UI.
    amneziawgParams_ = api_responses::AmneziawgUnblockParams(WSNet::instance()->apiResourcersManager()->amneziawgUnblockParams());
    if (amneziawgParams_.isValid()) {
        emit amneziawgPresetsUpdated(amneziawgParams_.presets());
        // Re-resolve: config ID may have arrived before params were available
        onApiResourcesManagerAmneziawgConfigIdUpdated();
    }
}

void Engine::onApiResourcesManagerAmneziawgConfigIdUpdated()
{
    if (amneziawgParams_.isValid()) {
        const QString newPreset = amneziawgParams_.getTitleById(QString::fromStdString(WSNet::instance()->apiResourcersManager()->amneziawgConfigId()));
        if (newPreset != apiSuggestedAmneziawgPreset_) {
            apiSuggestedAmneziawgPreset_ = newPreset;
            emit apiSuggestedAmneziawgPresetChanged(apiSuggestedAmneziawgPreset_);
        }
    }
}
