#pragma once

#include <functional>

#include <QObject>
#include <QTimer>

// Review of d12099f7, finding 1: the saved-session retry the engine schedules runs from the event loop
// (it must not start a login inside a connection-state change). Engine::cleanupImpl destroys WSNet and
// then pumps events while it disconnects, so a retry still queued then would reach a destroyed WSNet.
// After shutdown() a queued retry is dropped and none is scheduled. Several requests before the event
// loop runs make one call. Nothing blocks or waits.
class SessionRetryScheduler
{
public:
    // context: the object the call is bound to (the engine); the scheduler must live as long as it.
    void schedule(QObject *context, std::function<void()> retry)
    {
        if (isShutDown_ || isScheduled_) {
            return;
        }
        isScheduled_ = true;
        QTimer::singleShot(0, context, [this, retry]() {
            isScheduled_ = false;
            if (!isShutDown_) {
                retry();
            }
        });
    }
    void shutdown() { isShutDown_ = true; }
    bool isShutDown() const { return isShutDown_; }

private:
    bool isScheduled_ = false;
    bool isShutDown_ = false;
};
