#pragma once

// A foreign thread hands work to its owner's thread and waits until that work is done, unless the
// owner has begun shutting down. Engine uses it for wsnet's whitelist-IPs callback: wsnet's event-loop
// thread waits there while the engine thread updates the firewall, and the engine's cleanup joins that
// same event-loop thread (WSNet::cleanup). Without shutdown(), a callback waiting for work queued
// behind the cleanup would never return and the join would never end.
//
// Standard library only; unit-tested in tests/shutdownawarewait.test.cpp.

#include <condition_variable>
#include <memory>
#include <mutex>

class ShutdownAwareWait
{
public:
    class Ticket
    {
        friend class ShutdownAwareWait;
        bool isDone_ = false;
    };

    // Foreign thread: a ticket for one hand-off, or nullptr once shutdown has begun (then hand nothing
    // over and do not wait).
    std::shared_ptr<Ticket> begin()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (isShutdown_) {
            return nullptr;
        }
        return std::make_shared<Ticket>();
    }

    // Owner thread: the work handed over with this ticket is finished (or was skipped).
    void finish(const std::shared_ptr<Ticket> &ticket)
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            ticket->isDone_ = true;
        }
        cv_.notify_all();
    }

    // Foreign thread: waits until finish() for this ticket, or shutdown(). True if the work finished.
    // Spurious wake-ups do not end the wait.
    bool wait(const std::shared_ptr<Ticket> &ticket)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        cv_.wait(lock, [&] { return ticket->isDone_ || isShutdown_; });
        return ticket->isDone_;
    }

    // Owner thread, before it joins the foreign thread: releases every waiter now; begin() returns
    // nullptr from then on.
    void shutdown()
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            isShutdown_ = true;
        }
        cv_.notify_all();
    }

    bool isShutdown() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return isShutdown_;
    }

private:
    mutable std::mutex mutex_;
    std::condition_variable cv_;
    bool isShutdown_ = false;
};
