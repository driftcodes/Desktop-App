#include "customconfigconnectionattemptstrategy.h"
#include "utils/ws_assert.h"
#include "utils/log/logger.h"

CustomConfigConnectionAttemptStrategy::CustomConfigConnectionAttemptStrategy(
    QSharedPointer<locationsmodel::BaseLocationInfo> bli, bool isProxied, bool proxyCarriesUdp) :
        locationInfo_(qSharedPointerDynamicCast<locationsmodel::CustomConfigLocationInfo>(bli)),
        isProxied_(isProxied), proxyCarriesUdp_(proxyCarriesUdp)
{
    WS_ASSERT(!locationInfo_.isNull());
    WS_ASSERT(locationInfo_->locationId().isCustomConfigsLocation());
    connect(locationInfo_.data(), &locationsmodel::CustomConfigLocationInfo::hostnamesResolved, this, &CustomConfigConnectionAttemptStrategy::onLocationHostnamesResolved);
}

void CustomConfigConnectionAttemptStrategy::onLocationHostnamesResolved()
{
    skipToTcpNodeIfRequired();
    emit hostnamesResolved();
}

void CustomConfigConnectionAttemptStrategy::skipToTcpNodeIfRequired()
{
    if (!isTcpOnly() || locationInfo_->configType() != CUSTOM_CONFIG_OPENVPN) {
        return;
    }
    // When no remote is TCP the selection stays on a UDP node, and ConnectionManager refuses the
    // attempt with kProxyRequiresTcp instead of dialing it directly.
    if (!locationInfo_->selectNodeWithProtocol("tcp")) {
        qCWarning(LOG_CONNECTION) << "A proxy is configured but this custom config has no TCP remote";
    }
}

void CustomConfigConnectionAttemptStrategy::reset()
{
    // nothing todo
}

void CustomConfigConnectionAttemptStrategy::debugLocationInfoToLog() const
{
    qCInfo(LOG_CONNECTION) << locationInfo_->getLogString();
}

void CustomConfigConnectionAttemptStrategy::putFailedConnection()
{
    // No endpoint was selected (nor resolved) for a config the proxy cannot use.
    if (hasNoProxyUsableRemote()) {
        return;
    }
    locationInfo_->selectNextNode();
    skipToTcpNodeIfRequired();
}

bool CustomConfigConnectionAttemptStrategy::isFailed() const
{
    return false;
}

bool CustomConfigConnectionAttemptStrategy::hasNoProxyUsableRemote() const
{
    if (!isProxied_) {
        return false;
    }
    if (locationInfo_->configType() != CUSTOM_CONFIG_OPENVPN) {
        return true;    // WireGuard cannot go through a proxy
    }
    if (locationInfo_->hasRemoteWithProtocol("tcp")) {
        return false;
    }
    return isTcpOnly() || !locationInfo_->hasRemoteWithProtocol("udp");
}

bool CustomConfigConnectionAttemptStrategy::hasTcpAttemptAfterUdp() const
{
    // An imported profile with UDP and TCP remotes: its TCP remotes, through the same proxy.
    return isProxied_ && proxyCarriesUdp_ && !isUdpDropped_ && locationInfo_->configType() == CUSTOM_CONFIG_OPENVPN &&
           locationInfo_->hasRemoteWithProtocol("tcp");
}

void CustomConfigConnectionAttemptStrategy::dropRemainingUdpAttempts()
{
    if (!hasTcpAttemptAfterUdp()) {
        return;
    }
    qCInfo(LOG_CONNECTION) << "The SOCKS5 proxy cannot carry OpenVPN UDP; only this profile's TCP remotes are dialed now";
    isUdpDropped_ = true;
}

CurrentConnectionDescr CustomConfigConnectionAttemptStrategy::getCurrentConnectionSettings() const
{
    CurrentConnectionDescr ccd;

    // A proxy is set and nothing in this config can use it (UDP-only OpenVPN, or WireGuard): report
    // the config's protocol without any endpoint, so ConnectionManager refuses with kProxyRequiresTcp
    // before anything is resolved or dialed.
    if (hasNoProxyUsableRemote()) {
        ccd.connectionNodeType = CONNECTION_NODE_CUSTOM_CONFIG;
        ccd.protocol = locationInfo_->configType() == CUSTOM_CONFIG_WIREGUARD ? types::Protocol::WIREGUARD
                                                                               : types::Protocol::OPENVPN_UDP;
        return ccd;
    }

    const ConnectError namesError = locationInfo_->routingNamesError();
    if (namesError != ConnectError::kNoError) {
        ccd.connectionNodeType = CONNECTION_NODE_ERROR;
        ccd.nodeError = namesError;
    } else if (locationInfo_->isExistSelectedNode()) {
        ccd.connectionNodeType = CONNECTION_NODE_CUSTOM_CONFIG;
        ccd.ip = locationInfo_->getSelectedIp();
        ccd.port = locationInfo_->getSelectedPort();
        ccd.protocol = types::Protocol::fromString(locationInfo_->getSelectedProtocol());
        if (ccd.protocol.isWireGuardProtocol()) {
            ccd.wireGuard.customConfig = locationInfo_->getWireguardCustomConfig(ccd.ip);
        } else {
            ccd.openVpn.customConfig = locationInfo_->getOvpnConfigForSelectedEndpoint();
        }
    } else {
        ccd.connectionNodeType = CONNECTION_NODE_ERROR;
        if (isProxied_) {
            ccd.nodeError = ConnectError::kProxiedLookupFailed;  // the hostname of every remote left
        } else if (locationInfo_->isEncryptedDnsFailing()) {
            ccd.nodeError = ConnectError::kEncryptedDnsFailed;
        }
    }

    return ccd;
}

bool CustomConfigConnectionAttemptStrategy::isAutomaticMode()
{
    return false;
}

void CustomConfigConnectionAttemptStrategy::resolveHostnames()
{
    if (hasNoProxyUsableRemote()) {
        // Nothing to dial through the proxy: do not look any hostname up directly.
        emit hostnamesResolved();
        return;
    }
    if (isProxied_) {
        // Only the remotes the proxy carries are kept (TCP; all OpenVPN remotes when it carries UDP too).
        locationInfo_->resolveHostnamesThroughProxy(isTcpOnly() ? QString("tcp") : QString());
        return;
    }
    locationInfo_->resolveHostnames();
}

void CustomConfigConnectionAttemptStrategy::cancelHostnameLookups()
{
    locationInfo_->cancelLookups();
}

bool CustomConfigConnectionAttemptStrategy::needsHostnameLookup() const
{
    return !isProxied_ && locationInfo_->needsHostnameLookup();
}

types::Protocol CustomConfigConnectionAttemptStrategy::preResolveProtocol() const
{
    if (locationInfo_->configType() == CUSTOM_CONFIG_WIREGUARD) {
        return types::Protocol::WIREGUARD;
    }
    return types::Protocol::OPENVPN_UDP;
}
