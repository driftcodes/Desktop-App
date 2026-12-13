// Tests for shutdownawarewait.h (standard library only). Every wait in these tests is bounded, so a
// regression shows up as a failure, not as a hung test run.
//
// The deadlock it prevents (Engine, before the fix): wsnet's event-loop thread, inside the whitelist
// callback, queued work to the engine thread and waited for it with no timeout; the engine thread was
// in cleanupImpl(), joining that event-loop thread (WSNet::cleanup -> ~WSNet_impl -> thread_.join), so
// the queued work never ran. modelOwnerThread() below reproduces that order: the owner starts its
// shutdown before it would run the queued work, and then joins the foreign thread.

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <functional>
#include <future>
#include <thread>

#include "engine/shutdownawarewait.h"

namespace {

int g_failures = 0;

void check(bool ok, const char *expr, int line)
{
    if (!ok) {
        std::printf("FAILED line %d: %s\n", line, expr);
        ++g_failures;
    }
}

#define VERIFY(expr) check(!!(expr), #expr, __LINE__)

using namespace std::chrono_literals;

// Runs fn on a thread and reports whether it returned within the timeout. A thread that did not
// return is detached (the test has already failed; the process exits at the end).
bool returnsWithin(std::chrono::milliseconds timeout, std::function<void()> fn)
{
    auto done = std::make_shared<std::promise<void>>();
    std::future<void> f = done->get_future();
    std::thread t([fn, done] {
        fn();
        done->set_value();
    });
    const bool ok = f.wait_for(timeout) == std::future_status::ready;
    if (ok) {
        t.join();
    } else {
        t.detach();
    }
    return ok;
}

void testFinishReleasesTheWaiter()
{
    ShutdownAwareWait gate;
    auto ticket = gate.begin();
    VERIFY(ticket != nullptr);
    std::atomic<bool> result{false};
    std::thread waiter([&] { result = gate.wait(ticket); });
    std::this_thread::sleep_for(50ms);
    gate.finish(ticket);
    waiter.join();
    VERIFY(result);   // the work finished
}

void testFinishBeforeWaitDoesNotBlock()
{
    ShutdownAwareWait gate;
    auto ticket = gate.begin();
    gate.finish(ticket);   // the owner was quicker than the foreign thread
    VERIFY(returnsWithin(1000ms, [&] { VERIFY(gate.wait(ticket)); }));
}

void testShutdownReleasesAWaiter()
{
    ShutdownAwareWait gate;
    auto ticket = gate.begin();
    std::atomic<bool> result{true};
    std::thread waiter([&] { result = gate.wait(ticket); });
    std::this_thread::sleep_for(50ms);
    gate.shutdown();
    VERIFY(returnsWithin(1000ms, [&] { waiter.join(); }));
    VERIFY(!result);   // released, not finished
}

void testNoHandOffAfterShutdown()
{
    ShutdownAwareWait gate;
    gate.shutdown();
    VERIFY(gate.isShutdown());
    VERIFY(gate.begin() == nullptr);
}

void testTicketTakenThenShutdownBeforeWait()
{
    // The callback took its ticket, then the cleanup began before it started waiting.
    ShutdownAwareWait gate;
    auto ticket = gate.begin();
    gate.shutdown();
    VERIFY(returnsWithin(1000ms, [&] { VERIFY(!gate.wait(ticket)); }));
}

void testTicketsAreIndependent()
{
    // A finish for an earlier hand-off does not release a later one.
    ShutdownAwareWait gate;
    auto first = gate.begin();
    auto second = gate.begin();
    gate.finish(first);
    std::atomic<bool> released{false};
    std::thread waiter([&] {
        gate.wait(second);
        released = true;
    });
    std::this_thread::sleep_for(100ms);
    VERIFY(!released);
    gate.finish(second);
    waiter.join();
    VERIFY(released);
}

// The engine's order, modelled: an owner thread with a work queue. The foreign thread (wsnet's event
// loop) queues work and waits; the owner begins its cleanup before it reaches that work and joins the
// foreign thread. With shutdown() first, the join returns.
void testCleanupJoinWhileCallbackWaits()
{
    ShutdownAwareWait gate;
    std::mutex queueMutex;
    std::deque<std::function<void()>> ownerQueue;
    std::atomic<bool> callbackWaiting{false};

    std::thread eventLoop([&] {   // wsnet's thread, inside the whitelist callback
        auto ticket = gate.begin();
        if (!ticket) {
            return;
        }
        {
            std::lock_guard<std::mutex> lock(queueMutex);
            ownerQueue.push_back([&gate, ticket] { gate.finish(ticket); });
        }
        callbackWaiting = true;
        gate.wait(ticket);
    });
    while (!callbackWaiting) {
        std::this_thread::sleep_for(1ms);
    }

    // Owner thread: cleanupImpl() runs before the queued work is reached.
    const bool joined = returnsWithin(2000ms, [&] {
        gate.shutdown();   // Engine::cleanupImpl(), before WSNet::cleanup()
        eventLoop.join();  // ~WSNet_impl: thread_.join()
    });
    VERIFY(joined);
    // The queued work runs later (or never); it must be harmless after shutdown.
    std::function<void()> work;
    {
        std::lock_guard<std::mutex> lock(queueMutex);
        VERIFY(ownerQueue.size() == 1);
        work = ownerQueue.front();
    }
    work();
}

void testCleanupJoinBeforeAnyCallback()
{
    // The callback arrives after the cleanup began: it hands nothing over and returns at once.
    ShutdownAwareWait gate;
    gate.shutdown();
    std::atomic<bool> handedOver{false};
    std::thread eventLoop([&] {
        if (gate.begin()) {
            handedOver = true;
        }
    });
    VERIFY(returnsWithin(1000ms, [&] { eventLoop.join(); }));
    VERIFY(!handedOver);
}

} // namespace

int main()
{
    testFinishReleasesTheWaiter();
    testFinishBeforeWaitDoesNotBlock();
    testShutdownReleasesAWaiter();
    testNoHandOffAfterShutdown();
    testTicketTakenThenShutdownBeforeWait();
    testTicketsAreIndependent();
    testCleanupJoinWhileCallbackWaits();
    testCleanupJoinBeforeAnyCallback();
    if (g_failures == 0) {
        std::printf("All shutdown-aware wait tests passed.\n");
        return EXIT_SUCCESS;
    }
    std::printf("%d shutdown-aware wait test(s) failed.\n", g_failures);
    std::fflush(stdout);
    std::_Exit(EXIT_FAILURE);   // a detached, still-blocked thread must not keep the process alive
}
