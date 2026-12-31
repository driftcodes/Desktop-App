#pragma once

#include <QObject>
#include <QTimer>
#include <wsnet/WSNet.h>
#include "engine/connectstatecontroller/iconnectstatecontroller.h"
#include "types/locationid.h"

// If enabled, when user is connected to the tunnel send an ICMP request to windscribe.com every 10s.
// In a session through a proxy the tunnel may not carry the ping, which would then leave directly: a name lookup, which
// uses the tunnel's adapter only, is repeated every 10s instead.
class KeepAliveManager : public QObject
{
    Q_OBJECT
public:
    explicit KeepAliveManager(QObject *parent, IConnectStateController *stateController);

    void setEnabled(bool isEnabled);
    // For the connection that comes up next (or is up).
    void setTunnelLookupsOnly(bool isTunnelLookupsOnly);

protected:
    // tests replace these
    virtual void sendLookup();
    virtual void sendPing(const QString &ip);
    void onLookupFinished(bool isSuccess, const QStringList &ips);
    int intervalMs_ = 10000;

private slots:
    void onConnectStateChanged(CONNECT_STATE state, DISCONNECT_REASON reason, ConnectError err, const QString &errorDetail, const LocationID &location);
    void onTimer();

private:
    bool isEnabled_;
    bool isTunnelLookupsOnly_ = false;
    CONNECT_STATE curConnectState_;
    QTimer timer_;

    struct IP_DESCR
    {
        QString ip_;
        bool bFailed_;

        IP_DESCR() : bFailed_(false) {}
        explicit IP_DESCR(QString ip): ip_(ip), bFailed_(false) {}
    };

    QVector<IP_DESCR> ips_;

    void onPingFinished(const std::string &ip, bool isSuccess, std::int32_t timeMs, bool isFromDisconnectedVpnState);
};
