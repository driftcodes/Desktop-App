// Tests for shutdownawarewait.h (standard library only). Every wait is bounded: a step that does not
// finish in time is reported and the process exits at once (std::_Exit), so a regression shows up as a
// failure, never as a hung run, and no thread is left running against objects that have gone away.
// A watchdog bounds the whole run as well, and CTest has a timeout as the last backstop.
//
// The deadlock it prevents (Engine, before the fix): wsnet's event-loop thread, inside the whitelist
// callback, queued work to the engine thread and waited for it with no timeout; the engine thread was
// in cleanupImpl(), joining that event-loop thread (WSNet::cleanup -> ~WSNet_impl -> thread_.join), so
// the queued work never ran. testCleanupJoinWhileCallbackWaits() reproduces that order.

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>

#include "engine/shutdownawarewait.h"

namespace {

using namespace std::chrono_literals;

constexpr auto kStepTimeout = 2000ms;
constexpr auto kWholeRunTimeout = std::chrono::seconds(30);

int g_failures = 0;

void check(bool ok, const char *expr, int line)
{
    if (!ok) {
        std::printf("FAILED line %d: %s\n", line, expr);
        ++g_failures;
    }
}

#define VERIFY(expr) check(!!(expr), #expr, __LINE__)

[[noreturn]] void abortRun(const char *what, int line)
{
    std::printf("FAILED line %d: %s did not finish within its time limit\n", line, what);
    std::fflush(stdout);
    std::_Exit(EXIT_FAILURE);   // ends every thread with the process: none outlives the objects it uses
}

// A one-shot flag another thread sets; waiting on it is bounded.
class Signal
{
public:
    void set()
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            isSet_ = true;
        }
        cv_.notify_all();
    }
    bool waitFor(std::chrono::milliseconds timeout)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        return cv_.wait_for(lock, timeout, [this] { return isSet_; });
    }
    bool isSet()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return isSet_;
    }

private:
    std::mutex mutex_;
    std::condition_variable cv_;
    bool isSet_ = false;
};

// A thread whose join is bounded: the body signals when it returns; if it has not within the timeout,
// the run is aborted (abortRun) instead of joining forever or detaching.
class BoundedThread
{
public:
    explicit BoundedThread(std::function<void()> body)
        : thread_([this, body] {
              body();
              finished_.set();
          })
    {
    }
    ~BoundedThread()
    {
        if (thread_.joinable()) {
            joinWithin(kStepTimeout, __LINE__);
        }
    }
    void joinWithin(std::chrono::milliseconds timeout, int line)
    {
        if (!finished_.waitFor(timeout)) {
            abortRun("a thread", line);
        }
        thread_.join();
    }
    bool hasFinished() { return finished_.isSet(); }

private:
    Signal finished_;
    std::thread thread_;
};

void testFinishReleasesTheWaiter()
{
    ShutdownAwareWait gate;
    auto ticket = gate.begin();
    VERIFY(ticket != nullptr);
    std::atomic<bool> result{false};
    BoundedThread waiter([&] { result = gate.wait(ticket); });
    std::this_thread::sleep_for(50ms);
    gate.finish(ticket);
    waiter.joinWithin(kStepTimeout, __LINE__);
    VERIFY(result);   // the work finished
}

void testFinishBeforeWaitDoesNotBlock()
{
    ShutdownAwareWait gate;
    auto ticket = gate.begin();
    gate.finish(ticket);   // the owner was quicker than the foreign thread
    std::atomic<bool> result{false};
    BoundedThread waiter([&] { result = gate.wait(ticket); });
    waiter.joinWithin(kStepTimeout, __LINE__);
    VERIFY(result);
}

void testShutdownReleasesAWaiter()
{
    ShutdownAwareWait gate;
    auto ticket = gate.begin();
    std::atomic<bool> result{true};
    BoundedThread waiter([&] { result = gate.wait(ticket); });
    std::this_thread::sleep_for(50ms);
    gate.shutdown();
    waiter.joinWithin(kStepTimeout, __LINE__);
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
    std::atomic<bool> result{true};
    BoundedThread waiter([&] { result = gate.wait(ticket); });
    waiter.joinWithin(kStepTimeout, __LINE__);
    VERIFY(!result);
}

void testTicketsAreIndependent()
{
    // A finish for an earlier hand-off does not release a later one.
    ShutdownAwareWait gate;
    auto first = gate.begin();
    auto second = gate.begin();
    gate.finish(first);
    BoundedThread waiter([&] { gate.wait(second); });
    std::this_thread::sleep_for(100ms);
    VERIFY(!waiter.hasFinished());
    gate.finish(second);
    waiter.joinWithin(kStepTimeout, __LINE__);
}

// The engine's order, modelled: the foreign thread (wsnet's event loop) queues work for the owner and
// waits; the owner begins its cleanup before it reaches that work and joins the foreign thread. With
// shutdown() first, the join returns.
void testCleanupJoinWhileCallbackWaits()
{
    ShutdownAwareWait gate;
    std::mutex queueMutex;
    std::deque<std::function<void()>> ownerQueue;
    Signal callbackWaiting;

    BoundedThread eventLoop([&] {   // wsnet's thread, inside the whitelist callback
        auto ticket = gate.begin();
        if (!ticket) {
            return;
        }
        {
            std::lock_guard<std::mutex> lock(queueMutex);
            ownerQueue.push_back([&gate, ticket] { gate.finish(ticket); });
        }
        callbackWaiting.set();
        gate.wait(ticket);
    });
    if (!callbackWaiting.waitFor(kStepTimeout)) {
        abortRun("the callback's hand-off", __LINE__);
    }

    // Owner thread: cleanupImpl() runs before the queued work is reached.
    gate.shutdown();                                // Engine::cleanupImpl(), before WSNet::cleanup()
    eventLoop.joinWithin(kStepTimeout, __LINE__);   // ~WSNet_impl: thread_.join()

    // The queued work runs later (or never); it must be harmless after shutdown.
    std::function<void()> work;
    {
        std::lock_guard<std::mutex> lock(queueMutex);
        VERIFY(ownerQueue.size() == 1);
        if (!ownerQueue.empty()) {
            work = ownerQueue.front();
        }
    }
    if (work) {
        work();
    }
}

void testCleanupJoinBeforeAnyCallback()
{
    // The callback arrives after the cleanup began: it hands nothing over and returns at once.
    ShutdownAwareWait gate;
    gate.shutdown();
    std::atomic<bool> handedOver{false};
    BoundedThread eventLoop([&] {
        if (gate.begin()) {
            handedOver = true;
        }
    });
    eventLoop.joinWithin(kStepTimeout, __LINE__);
    VERIFY(!handedOver);
}

} // namespace

int main()
{
    // Bounds the whole run, whatever a step does. Detached on purpose: it only reads its own copy of
    // the shared flag and ends the process.
    auto runDone = std::make_shared<Signal>();
    std::thread([runDone] {
        if (!runDone->waitFor(std::chrono::duration_cast<std::chrono::milliseconds>(kWholeRunTimeout))) {
            abortRun("the whole test run", __LINE__);
        }
    }).detach();

    testFinishReleasesTheWaiter();
    testFinishBeforeWaitDoesNotBlock();
    testShutdownReleasesAWaiter();
    testNoHandOffAfterShutdown();
    testTicketTakenThenShutdownBeforeWait();
    testTicketsAreIndependent();
    testCleanupJoinWhileCallbackWaits();
    testCleanupJoinBeforeAnyCallback();
    runDone->set();

    if (g_failures == 0) {
        std::printf("All shutdown-aware wait tests passed.\n");
        return EXIT_SUCCESS;
    }
    std::printf("%d shutdown-aware wait test(s) failed.\n", g_failures);
    return EXIT_FAILURE;
}
