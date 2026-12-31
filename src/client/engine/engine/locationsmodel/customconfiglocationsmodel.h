#pragma once

#include <QHostInfo>
#include <QObject>
#include <wsnet/WSNet.h>
#include "baselocationinfo.h"
#include "engine/customconfigs/icustomconfig.h"
#include "engine/ping/pingmanager.h"
#include "types/location.h"
#include "types/locationid.h"
#include "wsnet/WSNetDnsRequestResult.h"

class INetworkDetectionManager;

namespace locationsmodel {

// Managing locations (generic API-locations and static IPs locations). Converts the apiinfo::Location vector to LocationItem vector.
// Detecting and adding best location. Makes and updates the ping for each location.
class CustomConfigLocationsModel : public QObject
{
    Q_OBJECT
public:
    explicit CustomConfigLocationsModel(QObject *parent, IConnectStateController *stateController, INetworkDetectionManager *networkDetectionManager);

    void setCustomConfigs(const QVector<QSharedPointer<const customconfigs::ICustomConfig>> &customConfigs);
    void clear();
    // False while a proxy is set. Imported endpoints are then reached only through the proxy, so the
    // model does not resolve their hostnames, ping them or add them to the firewall exceptions: each
    // of those would contact the endpoint (or a resolver) directly over the physical connection.
    void setDirectProbesAllowed(bool allowed);
    // App Internal DNS was changed: the addresses found with the previous setting are looked up again.
    void onDnsSettingChanged();
    void setIcmpAllowed(std::function<bool()> isIcmpAllowed) { pingManager_.setIcmpAllowed(std::move(isIcmpAllowed)); }
    void cancelIcmpPings() { pingManager_.cancelIcmpPings(); }
    // Stops the lookups under way: no question of theirs is sent any more, nor an answer used. Followed by
    // setDirectProbesAllowed(false).
    void cancelLookups();

    QSharedPointer<BaseLocationInfo> getMutableLocationInfoById(const LocationID &locationId);

signals:
    void locationsUpdated( QSharedPointer<types::Location> location);
    void locationPingTimeChanged(const LocationID &id, PingTime timeMs);
    void whitelistIpsChanged(const QStringList &ips);

private slots:
    void onPingInfoChanged(const QString &ip, int timems);

private:
    PingManager pingManager_;

    struct IpItem
    {
        QString ip;
        PingTime pingTime;
    };

    struct RemoteItem
    {
        IpItem ipOrHostname;       // hostname or ip depending isHostname value
        bool isHostname;

        // make sense only for hostname
        bool isResolved;
        QVector<IpItem> ips;

        RemoteItem() : isHostname(false), isResolved(false) {}
    };

    struct CustomConfigWithPingInfo
    {
        QSharedPointer<const customconfigs::ICustomConfig> customConfig;

        QVector<RemoteItem> remotes;

        PingTime getPing() const;
        bool setPingTime(const QString &ip, PingTime pingTime);
    };

    QVector<CustomConfigWithPingInfo> pingInfos_;
    QVector<QSharedPointer<const customconfigs::ICustomConfig>> customConfigs_;
    bool directProbesAllowed_ = true;
    int lookupGeneration_ = 0;  // the answers to an earlier one are not used
    std::vector<std::shared_ptr<wsnet::WSNetCancelableCallback>> lookups_;  // of this generation

    bool isAllResolved() const;
    void startPingAndWhitelistIps();
    void generateLocationsUpdated();
    void lookUp(const QString &hostname);
    void onDnsRequestFinished(const QString &hostname, std::shared_ptr<wsnet::WSNetDnsRequestResult> result);
};

} //namespace locationsmodel
