#pragma once

#include "iconnectionattemptstrategy.h"
#include "engine/locationsmodel/customconfiglocationinfo.h"

// // manage manual connection mode (only for API and static ips locations)
class CustomConfigConnectionAttemptStrategy : public IConnectionAttemptStrategy
{
    Q_OBJECT
public:
    // isProxied: a proxy is configured, so only the profile's remotes the proxy carries may be dialed:
    // TCP, and UDP too when proxyCarriesUdp (SOCKS5 with OpenVPN UDP through it enabled). Other remotes
    // are skipped; a profile with none is refused later. After the SOCKS5 proxy turned out unable to
    // carry UDP (dropRemainingUdpAttempts), only TCP remotes are dialed, in file order.
    explicit CustomConfigConnectionAttemptStrategy(QSharedPointer<locationsmodel::BaseLocationInfo> bli, bool isProxied = false,
                                                   bool proxyCarriesUdp = false);


    void reset() override;
    void debugLocationInfoToLog() const override;
    void putFailedConnection() override;
    bool isFailed() const override;
    CurrentConnectionDescr getCurrentConnectionSettings() const override;
    bool isAutomaticMode() override;
    void resolveHostnames() override;
    bool needsHostnameLookup() const override;
    void cancelHostnameLookups() override;
    types::Protocol preResolveProtocol() const override;
    bool usesConnectTimeout() const override { return false; }
    bool surfacesTunnelTestFailure() const override { return true; }
    bool hasTcpAttemptAfterUdp() const override;
    void dropRemainingUdpAttempts() override;

private slots:
    void onLocationHostnamesResolved();

private:
    QSharedPointer<locationsmodel::CustomConfigLocationInfo> locationInfo_;
    const bool isProxied_;
    const bool proxyCarriesUdp_;
    bool isUdpDropped_ = false;

    // Only TCP remotes may be dialed: proxied without UDP carriage, or UDP dropped.
    bool isTcpOnly() const { return isProxied_ && (!proxyCarriesUdp_ || isUdpDropped_); }
    void skipToTcpNodeIfRequired();
    bool hasNoProxyUsableRemote() const;
};
