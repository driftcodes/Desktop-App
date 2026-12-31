#pragma once

#include <functional>
#include <memory>

#include <QObject>
#include <QMutex>
#include <QStringList>
#include "types/packetsize.h"

#ifdef Q_OS_WIN
    #include "utils/crashhandler.h"
#endif

// One ping with a packet of a given size, already started.
class PacketSizePing
{
public:
    virtual ~PacketSizePing() = default;
    // Whether it was answered. Returns early if stopped.
    virtual bool waitForAnswer() = 0;
    // From another thread: when it returns the ping does not send any more.
    virtual void stop() = 0;
};

// Finds the largest packet that gets through, on a thread of its own: looks a name up and pings its address, both
// directly. So not while a proxy is selected (setDetectionAllowed()).
class PacketSizeController : public QObject
{
    Q_OBJECT
public:
    explicit PacketSizeController(QObject *parent = nullptr);
    ~PacketSizeController() override;

    void setPacketSize(const types::PacketSize &packetSize);
    // Ends one that is under way without a report of its own. Not allowed: reported as failed.
    void detectAppropriatePacketSize(const QString &hostname);
    // When it returns the detection under way, or waiting for its turn, sends nothing any more, and finds no size any
    // more. It is reported as failed.
    void earlyStop();
    // false: earlyStop(), and none starts until allowed again.
    void setDetectionAllowed(bool isAllowed);

signals:
    void packetSizeChanged(bool isAuto, int mtu);
    void finishedPacketSizeDetection(bool isError);  // once for each that was asked for

public slots:
    void init();
    void finish();

protected:
    // tests replace these
    // Looks up IPv4 addresses (callback: on any thread, once at most). Returns what stops it: no question is sent, and no
    // callback made, after that has returned.
    virtual std::function<void()> lookUp(const QString &hostname, std::function<void(const QStringList &)> callback);
    virtual std::unique_ptr<PacketSizePing> startPing(const QString &ip, int mtu);

private:
    struct Detection;

    QMutex mutex_;
    std::shared_ptr<Detection> current_;  // none: stopped, or finished
    bool isAllowed_ = true;
    types::PacketSize packetSize_;

#ifdef Q_OS_WIN
    QScopedPointer<Debug::CrashHandlerForThread> crashHandler_;
#endif

    void setPacketSizeImpl(const types::PacketSize &packetSize);
    void detect(const std::shared_ptr<Detection> &detection, const QString &hostname);
    int getIdealPacketSize(Detection &detection, const QString &hostname);
    QString address(Detection &detection, const QString &hostname);
    static void stop(Detection &detection);
};
