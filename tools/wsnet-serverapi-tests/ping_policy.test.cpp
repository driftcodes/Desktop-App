// Review of build #43's corrections, 2 (cmake/wsnet-patches/0010): once ICMP pings are not allowed (a proxy came into use)
// none is sent any more, the ones that were waiting for their turn included.
//
// wsnet's PingManager with an ICMP method of the test in place of the Windows one: it records what would be sent, and holds
// the answers. Nothing is sent.

#include <atomic>
#include <chrono>
#include <cstdio>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <spdlog/sinks/null_sink.h>
#include <spdlog/spdlog.h>

#include "pingmanager/pingmanager.h"
#include "pingmanager/pingmethod_icmp_win.h"
#include "utils/wsnet_logger.h"

using namespace wsnet;
using namespace std::chrono_literals;

namespace {

int g_failures = 0;
#define VERIFY(cond)                                                                       \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                    \
            ++g_failures;                                                                  \
        }                                                                                  \
    } while (0)

std::mutex g_mutex;
std::vector<std::string> g_sent;                     // addresses, in order
std::vector<std::function<void()>> g_held;           // ends the ping of the same index

size_t sent()
{
    std::lock_guard<std::mutex> l(g_mutex);
    return g_sent.size();
}

void release(size_t i)
{
    std::function<void()> f;
    {
        std::lock_guard<std::mutex> l(g_mutex);
        f = std::exchange(g_held[i], nullptr);
    }
    if (f) f();
}

} // namespace

namespace wsnet {

PingMethodIcmp_win::PingMethodIcmp_win(EventCallbackManager_win &eventCallbackManager, std::uint64_t id, const std::string &ip,
                                       const std::string &hostname, bool isParallelPing, PingFinishedCallback callback,
                                       PingMethodFinishedCallback pingMethodFinishedCallback) :
    IPingMethod(id, ip, hostname, isParallelPing, callback, pingMethodFinishedCallback), eventCallbackManager_(eventCallbackManager)
{
}

PingMethodIcmp_win::~PingMethodIcmp_win() {}

void PingMethodIcmp_win::ping(bool isFromDisconnectedVpnState)
{
    isFromDisconnectedVpnState_ = isFromDisconnectedVpnState;
    std::lock_guard<std::mutex> l(g_mutex);
    g_sent.push_back(ip_);
    g_held.push_back([this]() { onCallback(); });
}

void PingMethodIcmp_win::onCallback()
{
    isSuccess_ = true;
    timeMs_ = 7;
    callFinished();
}

} // namespace wsnet

namespace {

struct Rig
{
    boost::asio::io_context io;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> work{io.get_executor()};
    std::shared_ptr<ConnectState> state = std::make_shared<ConnectState>();
    std::unique_ptr<PingManager> pings = std::make_unique<PingManager>(io, nullptr, nullptr, state);
    std::thread thread{[this]() { io.run(); }};
    std::atomic<int> succeeded{0}, failed{0};

    Rig()
    {
        std::lock_guard<std::mutex> l(g_mutex);
        g_sent.clear();
        g_held.clear();
    }
    ~Rig()
    {
        work.reset();
        io.stop();
        thread.join();
        pings.reset();
    }
    std::shared_ptr<WSNetCancelableCallback> ping(const std::string &ip)
    {
        return pings->ping(ip, std::string(), PingType::kIcmp, [this](const std::string &, bool isSuccess, std::int32_t, bool) {
            ++(isSuccess ? succeeded : failed);
        });
    }
    // Everything posted so far has run, and what that posted.
    void settle()
    {
        for (int i = 0; i < 3; ++i) {
            std::atomic<bool> isDone{false};
            boost::asio::post(io, [&]() { isDone = true; });
            while (!isDone) std::this_thread::sleep_for(1ms);
        }
    }
};

std::string address(int i) { return "192.0.2." + std::to_string(i); }

void testAsBeforeWithoutAProxy()
{
    Rig r;
    for (int i = 1; i <= 25; ++i) r.ping(address(i));
    VERIFY(sent() == 10);  // the rest waits
    for (size_t i = 0; i < 25; ++i) {
        release(i);
        r.settle();
    }
    VERIFY(sent() == 25 && r.succeeded == 25 && r.failed == 0);
}

void testQueueIsDropped()
{
    // Ten are sent and held, fifteen wait. A proxy comes into use, then the ten are answered: each answer took the next one
    // out of the queue, and sent it.
    Rig r;
    for (int i = 1; i <= 25; ++i) r.ping(address(i));
    VERIFY(sent() == 10);
    r.pings->setIcmpAllowed(false);
    r.settle();
    VERIFY(r.failed == 15 && r.succeeded == 0);  // each is told
    for (size_t i = 0; i < 10; ++i) release(i);
    r.settle();
    VERIFY(sent() == 10 && r.succeeded == 10 && r.failed == 15);

    // New ones, a retry included, are not sent either.
    for (int i = 1; i <= 12; ++i) r.ping(address(i));
    r.settle();
    VERIFY(sent() == 10 && r.failed == 27);

    // Without a proxy again: new ones only, and as many at once as ever.
    r.pings->setIcmpAllowed(true);
    r.settle();
    VERIFY(sent() == 10);
    for (int i = 101; i <= 125; ++i) r.ping(address(i));
    VERIFY(sent() == 20);
    for (size_t i = 10; i < 35; ++i) {
        release(i);
        r.settle();
    }
    VERIFY(sent() == 35 && r.succeeded == 35 && r.failed == 27);
    std::lock_guard<std::mutex> l(g_mutex);
    for (size_t i = 10; i < g_sent.size(); ++i) VERIFY(g_sent[i] == address(91 + static_cast<int>(i)));
}

void testAnswersAreAlreadyPosted()
{
    // The answers' work is waiting for wsnet's thread when the proxy comes into use, and runs afterwards.
    Rig r;
    for (int i = 1; i <= 25; ++i) r.ping(address(i));
    std::atomic<bool> isBusy{false}, mayGoOn{false};
    boost::asio::post(r.io, [&]() {
        isBusy = true;
        while (!mayGoOn) std::this_thread::sleep_for(1ms);
    });
    while (!isBusy) std::this_thread::sleep_for(1ms);
    for (size_t i = 0; i < 10; ++i) release(i);
    r.pings->setIcmpAllowed(false);
    r.pings->setIcmpAllowed(true);  // the ones dropped do not come back
    mayGoOn = true;
    r.settle();
    VERIFY(sent() == 10 && r.succeeded == 10 && r.failed == 15);
}

void testCancelledCallbackIsNotEnough()
{
    // Cancelling keeps a ping's answer from its caller, but does not take the ping out of the queue: that is what this is for.
    Rig r;
    std::vector<std::shared_ptr<WSNetCancelableCallback>> handles;
    for (int i = 1; i <= 12; ++i) handles.push_back(r.ping(address(i)));
    for (const auto &h : handles) h->cancel();
    r.pings->setIcmpAllowed(false);
    for (size_t i = 0; i < 10; ++i) release(i);
    r.settle();
    VERIFY(sent() == 10 && r.succeeded == 0 && r.failed == 0);
}

void testManyThreads()
{
    // Pings from one thread, answers on another, the setting from a third: after "not allowed" has returned, none.
    Rig r;
    std::atomic<bool> isOver{false};
    std::thread asker([&]() {
        for (int i = 0; !isOver; ++i) {
            r.ping(address(i % 200));
            std::this_thread::yield();
        }
    });
    std::thread answerer([&]() {
        for (size_t i = 0; !isOver;) {
            if (i < sent()) release(i++);
            else std::this_thread::yield();
        }
    });
    for (int i = 0; i < 200; ++i) {
        r.pings->setIcmpAllowed(false);
        const size_t before = sent();
        std::this_thread::sleep_for(200us);
        VERIFY(sent() == before);
        r.pings->setIcmpAllowed(true);
        std::this_thread::sleep_for(200us);
    }
    isOver = true;
    asker.join();
    answerer.join();
    r.settle();
    VERIFY(r.succeeded > 0 && r.failed > 0);
}

} // namespace

int main()
{
    spdlog::logger logger("test", std::make_shared<spdlog::sinks::null_sink_mt>());
    g_logger = &logger;
    int count = 0;
    for (void (*test)() : {testAsBeforeWithoutAProxy, testQueueIsDropped, testAnswersAreAlreadyPosted, testCancelledCallbackIsNotEnough, testManyThreads}) {
        test();
        ++count;
    }
    std::printf("%d tests, %d failed checks\n", count, g_failures);
    return g_failures == 0 ? 0 : 1;
}
