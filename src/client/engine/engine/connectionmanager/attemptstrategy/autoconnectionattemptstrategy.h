#pragma once

#include "iconnectionattemptstrategy.h"
#include "engine/locationsmodel/mutablelocationinfo.h"
#include "api_responses/portmap.h"

// // manage automatic connection mode (only for API and static ips locations)
class AutoConnectionAttemptStrategy : public IConnectionAttemptStrategy
{
    Q_OBJECT
public:
    // isProxyEnabled: only what the proxy carries enters the walk: OpenVPN TCP, and OpenVPN UDP when
    // proxyCarriesUdp (SOCKS5 with OpenVPN UDP through it enabled; see engine/proxy/proxycarriage.h).
    AutoConnectionAttemptStrategy(QSharedPointer<locationsmodel::BaseLocationInfo> bli, const api_responses::PortMap &portMap,
                           bool isProxyEnabled, bool isLockdownMode, bool skipWireguardProtocol, const QString &preferredNodeHostname,
                           bool proxyCarriesUdp = false);

    void reset() override;
    void debugLocationInfoToLog() const override;
    void putFailedConnection() override;
    bool isFailed() const override;
    CurrentConnectionDescr getCurrentConnectionSettings() const override;
    bool isAutomaticMode() override;
    bool hasProtocolChanged() override;
    types::Protocol preResolveProtocol() const override { return attempts_.value(curAttempt_).protocol; }
    bool hasTcpAttemptAfterUdp() const override;
    void dropRemainingUdpAttempts() override;

private:
    struct AttemptInfo
    {
        types::Protocol protocol;
        int portMapInd;
        bool changeNode;
    };

    QVector<AttemptInfo> attempts_;
    int curAttempt_ = 0;

    QSharedPointer<locationsmodel::MutableLocationInfo> locationInfo_;
    api_responses::PortMap portMap_;
    bool bIsAllFailed_ = false;
    QString preferredNodeHostname_;

    QVector<types::ProtocolStatus> protocolStatus();
    std::vector<types::Protocol> walk() const;
};
