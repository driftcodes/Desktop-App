#include "keepalivemanager.h"

#include "engine/connectstatecontroller/iconnectstatecontroller.h"
#include "utils/hardcodedsettings.h"
#include "utils/utils.h"

using namespace wsnet;

KeepAliveManager::KeepAliveManager(QObject *parent, IConnectStateController *stateController) : QObject(parent),
    isEnabled_(false), curConnectState_(CONNECT_STATE_DISCONNECTED)
{
    connect(stateController, &IConnectStateController::stateChanged, this, &KeepAliveManager::onConnectStateChanged);
    connect(&timer_, &QTimer::timeout, this, &KeepAliveManager::onTimer);
}

void KeepAliveManager::setEnabled(bool isEnabled)
{
    isEnabled_ = isEnabled;
    if (curConnectState_ == CONNECT_STATE_CONNECTED && isEnabled_)
        sendLookup();
    else
        timer_.stop();
}

void KeepAliveManager::setTunnelLookupsOnly(bool isTunnelLookupsOnly)
{
    isTunnelLookupsOnly_ = isTunnelLookupsOnly;
}

void KeepAliveManager::onConnectStateChanged(CONNECT_STATE state, DISCONNECT_REASON reason, ConnectError err, const QString &errorDetail, const LocationID &location)
{
    Q_UNUSED(reason);
    Q_UNUSED(err);
    Q_UNUSED(errorDetail);
    Q_UNUSED(location);

    curConnectState_ = state;
    if (state == CONNECT_STATE_CONNECTED && isEnabled_)
        sendLookup();
    else
        timer_.stop();
}

void KeepAliveManager::onTimer()
{
    if (isTunnelLookupsOnly_) {
        timer_.stop();  // one at a time: its answer starts the timer again
        sendLookup();
        return;
    }

    for (int i = 0; i < ips_.count(); ++i) {
        if (!ips_[i].bFailed_) {
            sendPing(ips_[i].ip_);
            return;
        }
    }
    // if all failed then select random
    if (ips_.count() > 0) {
        int ind = Utils::generateIntegerRandom(0, ips_.count() - 1);
        sendPing(ips_[ind].ip_);
    }
}

void KeepAliveManager::sendPing(const QString &ip)
{
    using namespace std::placeholders;
    WSNet::instance()->pingManager()->ping(ip.toStdString(), std::string(), wsnet::PingType::kIcmp,
                                           std::bind(&KeepAliveManager::onPingFinished, this, _1, _2, _3, _4));
}

void KeepAliveManager::onLookupFinished(bool isSuccess, const QStringList &ips)
{
    if (isTunnelLookupsOnly_) {
        // Not at once after a failure either: with a profile that does not carry it every lookup fails immediately.
        if (curConnectState_ == CONNECT_STATE_CONNECTED && isEnabled_) {
            timer_.start(intervalMs_);
        }
        return;
    }
    if (isSuccess) {
        ips_.clear();
        for (const QString &ip : ips) {
            ips_ << IP_DESCR(ip);
        }
        if (curConnectState_ == CONNECT_STATE_CONNECTED && isEnabled_) {
            timer_.start(intervalMs_);
        }
    } else {
        if (curConnectState_ == CONNECT_STATE_CONNECTED && isEnabled_) {
            sendLookup();
        }
    }
}

void KeepAliveManager::onPingFinished(const std::string &ip, bool isSuccess, int32_t timeMs, bool isFromDisconnectedVpnState)
{
    Q_UNUSED(isSuccess);
    Q_UNUSED(isFromDisconnectedVpnState);

    QString ipStr = QString::fromStdString(ip);
    for (int i = 0; i < ips_.count(); ++i) {
        if (ips_[i].ip_ == ipStr) {
            ips_[i].bFailed_ = !isSuccess;
            break;
        }
    }
}

void KeepAliveManager::sendLookup()
{
    auto callback = [this] (std::uint64_t requestId, const std::string &hostname, std::shared_ptr<WSNetDnsRequestResult> result)
    {
        QStringList ips;
        const bool isSuccess = result->error()->isSuccess();
        if (isSuccess) {
            for (const auto &ip : result->ips()) {
                ips << QString::fromStdString(ip);
            }
        }
        QMetaObject::invokeMethod(this, [this, isSuccess, ips] { // NOLINT: false positive for memory leak
            onLookupFinished(isSuccess, ips);
        });
    };
    WSNet::instance()->dnsResolver()->lookup(HardcodedSettings::instance().windscribeServerUrl().toStdString(), 0, IpFamily::kIpv4, callback);
}
