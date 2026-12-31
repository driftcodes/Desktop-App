#include "packetsizecontroller.h"

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <optional>

#include <wsnet/WSNet.h>

#include "utils/log/categories.h"
#include "utils/network_utils/network_utils.h"
#include "utils/networkingvalidation.h"

#ifdef Q_OS_WIN
    #include "utils/network_utils/network_utils_win.h"
#endif

// Its lock is held where something is sent (the lookup, each ping) and where it is stopped: what is stopped does not
// start anything afterwards.
struct PacketSizeController::Detection
{
    std::mutex mutex;
    std::condition_variable changed;
    bool isStopped = false;
    std::optional<QStringList> ips;
    std::function<void()> stopLookup;
    std::unique_ptr<PacketSizePing> ping;
};

namespace {

constexpr auto kLookupTimeout = std::chrono::seconds(10);

#ifdef Q_OS_WIN
class PingProcess : public PacketSizePing
{
public:
    PingProcess(const QString &ip, int mtu) : process_(ip, mtu) {}
    bool waitForAnswer() override { return process_.waitForAnswer(); }
    void stop() override { process_.stop(); }

private:
    NetworkUtils_win::MtuPing process_;
};
#else
// The ping command, one packet: it has ended when this is constructed. (Whoever stops the detection waits for that.)
class FinishedPing : public PacketSizePing
{
public:
    explicit FinishedPing(bool isAnswered) : isAnswered_(isAnswered) {}
    bool waitForAnswer() override { return isAnswered_; }
    void stop() override {}

private:
    const bool isAnswered_;
};
#endif

} // namespace

PacketSizeController::PacketSizeController(QObject *parent)
    : QObject(parent)
{
}

PacketSizeController::~PacketSizeController() = default;

void PacketSizeController::init()
{
#ifdef Q_OS_WIN
    crashHandler_.reset(new Debug::CrashHandlerForThread());
#endif
}

void PacketSizeController::finish()
{
#ifdef Q_OS_WIN
    crashHandler_.reset();
#endif
}

void PacketSizeController::setPacketSize(const types::PacketSize &packetSize)
{
    QMutexLocker locker(&mutex_);
    setPacketSizeImpl(packetSize);
}

void PacketSizeController::detectAppropriatePacketSize(const QString &hostname)
{
    auto detection = std::make_shared<Detection>();
    std::shared_ptr<Detection> previous;
    bool isRefused = false;
    {
        QMutexLocker locker(&mutex_);
        isRefused = !isAllowed_;
        if (!isRefused) {
            previous = std::exchange(current_, detection);
        }
    }
    if (isRefused) {
        qCWarning(LOG_PACKET_SIZE) << "The packet size is not detected now: it needs direct pings";
        emit finishedPacketSizeDetection(true);
        return;
    }
    if (previous) {
        stop(*previous);
    }
    QMetaObject::invokeMethod(this, [this, detection, hostname]() { detect(detection, hostname); }, Qt::QueuedConnection);
}

void PacketSizeController::earlyStop()
{
    std::shared_ptr<Detection> detection;
    {
        QMutexLocker locker(&mutex_);
        detection = std::exchange(current_, nullptr);
    }
    if (detection) {
        qCInfo(LOG_PACKET_SIZE) << "Packet size detection stopped";
        stop(*detection);
        emit finishedPacketSizeDetection(true);
    }
}

void PacketSizeController::setDetectionAllowed(bool isAllowed)
{
    {
        QMutexLocker locker(&mutex_);
        isAllowed_ = isAllowed;
    }
    if (!isAllowed) {
        earlyStop();
    }
}

void PacketSizeController::stop(Detection &detection)
{
    std::function<void()> stopLookup;
    {
        std::lock_guard<std::mutex> lock(detection.mutex);
        detection.isStopped = true;
        stopLookup = std::exchange(detection.stopLookup, nullptr);
        if (detection.ping) {
            detection.ping->stop();
        }
        detection.changed.notify_all();
    }
    if (stopLookup) {
        stopLookup();  // not under the lock: it waits for a callback that is being made, which takes it
    }
}

void PacketSizeController::setPacketSizeImpl(const types::PacketSize &packetSize)
{
    if (packetSize != packetSize_)
    {
        packetSize_ = packetSize;
        emit packetSizeChanged(packetSize.isAutomatic, packetSize.mtu);
    }
}

void PacketSizeController::detect(const std::shared_ptr<Detection> &detection, const QString &hostname)
{
    const int mtu = getIdealPacketSize(*detection, hostname);
    const bool is_error = mtu < 0;

    QMutexLocker locker(&mutex_);
    if (current_ != detection) {
        return;  // stopped, which was reported, or replaced
    }
    current_.reset();
    if (mtu > 0)
    {
        qCInfo(LOG_PACKET_SIZE) << "Found mtu: " << mtu;
        types::PacketSize packetSize;
        packetSize.isAutomatic = packetSize_.isAutomatic;
        packetSize.mtu = mtu;
        setPacketSizeImpl(packetSize);
    }

    emit finishedPacketSizeDetection(is_error);
}

QString PacketSizeController::address(Detection &detection, const QString &hostname)
{
    // if this is IP, use without change
    if (NetworkingValidation::isIp(hostname))
    {
        return hostname;
    }
    std::function<void()> stopLookup;
    QString ip;
    {
        std::unique_lock<std::mutex> lock(detection.mutex);
        if (detection.isStopped) {
            return QString();
        }
        detection.stopLookup = lookUp(hostname, [&detection](const QStringList &ips) {
            std::lock_guard<std::mutex> lock(detection.mutex);
            detection.ips = ips;
            detection.changed.notify_all();
        });
        detection.changed.wait_for(lock, kLookupTimeout, [&detection]() { return detection.isStopped || detection.ips.has_value(); });
        if (!detection.isStopped && detection.ips.has_value() && !detection.ips->isEmpty()) {
            ip = detection.ips->first();
        }
        stopLookup = std::exchange(detection.stopLookup, nullptr);
    }
    if (stopLookup) {
        stopLookup();
    }
    return ip;
}

int PacketSizeController::getIdealPacketSize(Detection &detection, const QString &hostname)
{
    // append "checkip." in the front of a name
    const QString target = NetworkingValidation::isIp(hostname) ? hostname : "checkip." + hostname;
    qCDebug(LOG_PACKET_SIZE) << "Detecting packet size via:" << target;

    // Looked up here, once, and not by each ping: a lookup of the system's cannot be stopped.
    const QString ip = address(detection, target);

    for (int mtu = 1470; !ip.isEmpty() && mtu >= 1300; mtu -= 10)
    {
        PacketSizePing *ping = nullptr;
        {
            std::lock_guard<std::mutex> lock(detection.mutex);
            if (detection.isStopped)
            {
                qCInfo(LOG_PACKET_SIZE) << "Exiting packet size detection loop early";
                return -1;
            }
            detection.ping = startPing(ip, mtu);
            ping = detection.ping.get();
        }
        const bool isAnswered = ping && ping->waitForAnswer();

        std::lock_guard<std::mutex> lock(detection.mutex);
        detection.ping.reset();
        if (isAnswered && !detection.isStopped)
        {
            return mtu;
        }
    }

    qCWarning(LOG_PACKET_SIZE) << "Couldn't find appropriate MTU -- check internet connection";
    return -1;
}

std::function<void()> PacketSizeController::lookUp(const QString &hostname, std::function<void(const QStringList &)> callback)
{
    const auto handle = wsnet::WSNet::instance()->dnsResolver()->lookup(
        hostname.toStdString(), 0, wsnet::IpFamily::kIpv4,
        [callback](std::uint64_t, const std::string &, std::shared_ptr<wsnet::WSNetDnsRequestResult> result) {
            QStringList ips;
            if (result->error()->isSuccess()) {
                for (const auto &ip : result->ips()) {
                    ips << QString::fromStdString(ip);
                }
            }
            callback(ips);
        });
    return [handle]() {
        if (handle) {
            handle->cancel();
        }
    };
}

std::unique_ptr<PacketSizePing> PacketSizeController::startPing(const QString &ip, int mtu)
{
#ifdef Q_OS_WIN
    return std::make_unique<PingProcess>(ip, mtu);
#else
    return std::make_unique<FinishedPing>(NetworkUtils::pingWithMtu(ip, mtu));
#endif
}
