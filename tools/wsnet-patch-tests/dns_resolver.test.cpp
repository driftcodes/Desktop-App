// Tests for the fork's change to wsnet's DNS resolver (cmake/wsnet-patches): a cancelled lookup must
// stop producing DNS traffic. These run wsnet's real DnsResolver_cares on a real c-ares (>= 1.34)
// against a fake DNS server on 127.0.0.1 that counts every query it receives, so they check what is
// actually sent, not only which callbacks arrive.

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include <spdlog/sinks/null_sink.h>
#include <spdlog/spdlog.h>

#include "dnsresolver/dnsresolver_cares.h"
#include "httpnetworkmanager/dnscache.h"
#include "utils/cancelablecallback.h"
#include "utils/requesterror.h"
#include "utils/wsnet_logger.h"

using namespace std::chrono_literals;

namespace {

// UDP DNS server on 127.0.0.77:53 (wsnet always uses port 53, so the tests need root or
// CAP_NET_BIND_SERVICE; they skip otherwise): answers the names in `answered` with 192.0.2.1 (from the
// `answerFromQuery`-th query of that name on), stays silent for every other name.
class FakeDnsServer
{
public:
    // lastOctet: listens on 127.0.0.<lastOctet>:53
    explicit FakeDnsServer(std::set<std::string> answered, int answerFromQuery = 1, int lastOctet = 77)
        : answered_(std::move(answered)), answerFromQuery_(answerFromQuery), lastOctet_(lastOctet)
    {
        fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(0x7F000000u | static_cast<unsigned>(lastOctet));
        addr.sin_port = htons(53);
        isBound_ = ::bind(fd_, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) == 0;
        thread_ = std::thread([this] { run(); });
    }
    ~FakeDnsServer()
    {
        stop_ = true;
        thread_.join();
        ::close(fd_);
    }
    bool isBound() const { return isBound_; }
    std::string address() const { return "127.0.0." + std::to_string(lastOctet_); }

    // when the first query for name arrived (zero if none yet)
    std::chrono::steady_clock::time_point firstQueryAt(const std::string &name)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return firstAt_[name];
    }

    int queriesFor(const std::string &name)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return counts_[name];
    }

    bool waitForQueries(const std::string &name, int count, std::chrono::milliseconds timeout)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        return cv_.wait_for(lock, timeout, [&] { return counts_[name] >= count; });
    }

private:
    void run()
    {
        unsigned char buf[512];
        while (!stop_) {
            pollfd p{fd_, POLLIN, 0};
            if (::poll(&p, 1, 20) <= 0)
                continue;
            sockaddr_in from{};
            socklen_t fromLen = sizeof(from);
            const ssize_t n = ::recvfrom(fd_, buf, sizeof(buf), 0, reinterpret_cast<sockaddr *>(&from), &fromLen);
            if (n < 17)
                continue;
            // QNAME starts after the 12-byte header
            std::string name;
            size_t pos = 12;
            while (pos < static_cast<size_t>(n) && buf[pos] != 0) {
                const size_t len = buf[pos];
                if (!name.empty())
                    name += '.';
                name.append(reinterpret_cast<char *>(buf + pos + 1), len);
                pos += len + 1;
            }
            const size_t questionEnd = pos + 1 + 4;   // terminating zero, QTYPE, QCLASS
            if (questionEnd > static_cast<size_t>(n))
                continue;
            const std::uint16_t qtype = static_cast<std::uint16_t>((buf[pos + 1] << 8) | buf[pos + 2]);
            int count;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                count = ++counts_[name];
                if (count == 1)
                    firstAt_[name] = std::chrono::steady_clock::now();
            }
            cv_.notify_all();
            if (!answered_.count(name) || count < answerFromQuery_)
                continue;
            // response: same id and question, one A record (or no answer for other types)
            std::vector<unsigned char> out(buf, buf + questionEnd);
            out[2] = 0x81;
            out[3] = 0x80;
            out[6] = 0;
            out[7] = qtype == 1 ? 1 : 0;   // ANCOUNT
            out[8] = out[9] = out[10] = out[11] = 0;
            if (qtype == 1) {
                const unsigned char answer[] = {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1};
                out.insert(out.end(), answer, answer + sizeof(answer));
            }
            ::sendto(fd_, out.data(), out.size(), 0, reinterpret_cast<sockaddr *>(&from), fromLen);
        }
    }

    std::set<std::string> answered_;
    int answerFromQuery_;
    int lastOctet_;
    std::map<std::string, std::chrono::steady_clock::time_point> firstAt_;
    int fd_ = -1;
    bool isBound_ = false;
    std::atomic<bool> stop_{false};
    std::thread thread_;
    std::mutex mutex_;
    std::condition_variable cv_;
    std::map<std::string, int> counts_;
};

struct Delivered {
    std::mutex mutex;
    std::condition_variable cv;
    int count = 0;
    std::vector<std::string> ips;
    bool success = false;

    wsnet::WSNetDnsResolverCallback callback()
    {
        return [this](std::uint64_t, const std::string &, std::shared_ptr<wsnet::WSNetDnsRequestResult> result) {
            std::lock_guard<std::mutex> lock(mutex);
            ++count;
            ips = result->ips();
            success = result->error()->isSuccess();
            cv.notify_all();
        };
    }
    bool wait(std::chrono::milliseconds timeout)
    {
        std::unique_lock<std::mutex> lock(mutex);
        return cv.wait_for(lock, timeout, [&] { return count > 0; });
    }
    int delivered()
    {
        std::lock_guard<std::mutex> lock(mutex);
        return count;
    }
};

class DnsResolverCancel : public ::testing::Test
{
protected:
    static void SetUpTestSuite()
    {
        static auto logger = std::make_shared<spdlog::logger>("dns-test", std::make_shared<spdlog::sinks::null_sink_mt>());
        g_logger = logger.get();
    }
    void start(FakeDnsServer &server)
    {
        if (!server.isBound())
            GTEST_SKIP() << "cannot bind 127.0.0.77:53 (needs root or CAP_NET_BIND_SERVICE)";
        ASSERT_TRUE(resolver_.init());
        resolver_.setDnsServers({server.address()});
    }
    wsnet::DnsResolver_cares resolver_;
};

const std::string kSilent = "drop.example.test";
const std::string kSilent2 = "queued.example.test";
const std::string kAnswered = "keep.example.test";

} // namespace

TEST_F(DnsResolverCancel, UncancelledSilentLookupIsRetried)
{
    // the baseline the other tests rely on: two tries (kTries) 2 s apart, then an error
    FakeDnsServer server({});
    start(server);
    if (IsSkipped() || HasFatalFailure())
        return;
    Delivered d;
    resolver_.lookup(kSilent, 1, wsnet::IpFamily::kIpv4, d.callback());
    ASSERT_TRUE(d.wait(8000ms));
    EXPECT_FALSE(d.success);
    EXPECT_EQ(server.queriesFor(kSilent), 2);
}

TEST_F(DnsResolverCancel, CancelledSubmittedLookupIsNotRetried)
{
    FakeDnsServer server({});
    start(server);
    if (IsSkipped() || HasFatalFailure())
        return;
    Delivered d;
    auto handle = resolver_.lookup(kSilent, 1, wsnet::IpFamily::kIpv4, d.callback());
    ASSERT_TRUE(server.waitForQueries(kSilent, 1, 3000ms));
    handle->cancel();
    std::this_thread::sleep_for(4000ms);   // past the retry at 2 s
    EXPECT_EQ(server.queriesFor(kSilent), 1) << "no retry after the cancel";
    EXPECT_EQ(d.delivered(), 0);
}

TEST_F(DnsResolverCancel, CancelledQueuedLookupIsNeverSubmitted)
{
    // While a lookup is outstanding the resolver keeps new ones queued; one cancelled there must
    // never reach the network, also once the outstanding one has finished.
    FakeDnsServer server({});
    start(server);
    if (IsSkipped() || HasFatalFailure())
        return;
    Delivered first, queued;
    resolver_.lookup(kSilent, 1, wsnet::IpFamily::kIpv4, first.callback());
    ASSERT_TRUE(server.waitForQueries(kSilent, 1, 3000ms));
    auto handle = resolver_.lookup(kSilent2, 2, wsnet::IpFamily::kIpv4, queued.callback());
    handle->cancel();
    ASSERT_TRUE(first.wait(8000ms));
    std::this_thread::sleep_for(1500ms);
    EXPECT_EQ(server.queriesFor(kSilent2), 0);
    EXPECT_EQ(queued.delivered(), 0);
}

TEST_F(DnsResolverCancel, OtherLookupsSurviveACancel)
{
    // an unrelated lookup outstanding at the same time still gets its answer, exactly once
    FakeDnsServer server({kAnswered}, 2);   // its first query is "lost"
    start(server);
    if (IsSkipped() || HasFatalFailure())
        return;
    Delivered dropped, kept;
    auto handle = resolver_.lookup(kSilent, 1, wsnet::IpFamily::kIpv4, dropped.callback());
    resolver_.lookup(kAnswered, 2, wsnet::IpFamily::kIpv4, kept.callback());
    ASSERT_TRUE(server.waitForQueries(kSilent, 1, 3000ms));
    ASSERT_TRUE(server.waitForQueries(kAnswered, 1, 3000ms));
    handle->cancel();
    ASSERT_TRUE(kept.wait(6000ms));
    std::this_thread::sleep_for(500ms);
    EXPECT_EQ(kept.delivered(), 1);
    EXPECT_TRUE(kept.success);
    EXPECT_EQ(kept.ips, std::vector<std::string>{"192.0.2.1"});
    EXPECT_EQ(dropped.delivered(), 0);
    EXPECT_EQ(server.queriesFor(kSilent), 1);
}

TEST_F(DnsResolverCancel, ResolverKeepsWorkingAfterCancels)
{
    FakeDnsServer server({kAnswered});
    start(server);
    if (IsSkipped() || HasFatalFailure())
        return;
    Delivered a, b;
    auto h1 = resolver_.lookup(kSilent, 1, wsnet::IpFamily::kIpv4, a.callback());
    h1->cancel();
    auto h2 = resolver_.lookup(kSilent2, 2, wsnet::IpFamily::kIpv4, b.callback());
    h2->cancel();
    std::this_thread::sleep_for(300ms);
    Delivered c;
    resolver_.lookup(kAnswered, 3, wsnet::IpFamily::kIpv4, c.callback());
    ASSERT_TRUE(c.wait(3000ms));
    EXPECT_TRUE(c.success);
    EXPECT_EQ(a.delivered() + b.delivered(), 0);
}

TEST_F(DnsResolverCancel, LateCancelJustBeforeTheRetryIsNotRetried)
{
    // Cancelled shortly before c-ares's retry (2 s after the first query), possibly while the worker
    // waits in poll(): the retry must not go out once cancel() has returned. Three rounds.
    FakeDnsServer server({});
    start(server);
    if (IsSkipped() || HasFatalFailure())
        return;
    for (int round = 0; round < 3; ++round) {
        const std::string name = "late" + std::to_string(round) + ".example.test";
        Delivered d;
        auto handle = resolver_.lookup(name, round, wsnet::IpFamily::kIpv4, d.callback());
        ASSERT_TRUE(server.waitForQueries(name, 1, 3000ms));
        std::this_thread::sleep_until(server.firstQueryAt(name) + 1950ms);
        handle->cancel();
        const int sentWhenCancelled = server.queriesFor(name);
        std::this_thread::sleep_for(2500ms);
        EXPECT_EQ(server.queriesFor(name), sentWhenCancelled) << "a query went out after cancel() returned (round " << round << ")";
        EXPECT_EQ(sentWhenCancelled, 1) << "round " << round;
        EXPECT_EQ(d.delivered(), 0);
    }
}

namespace {
// Pauses the resolver worker once, right after a poll() that ends at or after `from`.
struct WorkerPause {
    std::mutex mutex;
    std::condition_variable cv;
    std::chrono::steady_clock::time_point from = std::chrono::steady_clock::time_point::max();
    bool paused = false;
    bool released = false;
    void hook()
    {
        std::unique_lock<std::mutex> lock(mutex);
        if (paused || std::chrono::steady_clock::now() < from)
            return;
        paused = true;
        cv.notify_all();
        cv.wait_for(lock, std::chrono::seconds(5), [this] { return released; });
    }
    bool waitPaused(std::chrono::milliseconds timeout)
    {
        std::unique_lock<std::mutex> lock(mutex);
        return cv.wait_for(lock, timeout, [this] { return paused; });
    }
    void release()
    {
        std::lock_guard<std::mutex> lock(mutex);
        released = true;
        cv.notify_all();
    }
};
} // namespace

TEST_F(DnsResolverCancel, CancelBetweenPollAndProcessingStopsTheRetry)
{
    // Deterministic version: the worker is held between poll() and processing; the lookup is cancelled
    // there and the worker is let go only after the retry deadline has passed.
    FakeDnsServer server({});
    // shared: the fixture's resolver (and so the hook) outlives this test body
    auto pausePtr = std::make_shared<WorkerPause>();
    WorkerPause &pause = *pausePtr;
    resolver_.testHookAfterPoll_ = [pausePtr] { pausePtr->hook(); };
    start(server);
    if (IsSkipped() || HasFatalFailure())
        return;
    Delivered d;
    auto handle = resolver_.lookup(kSilent, 1, wsnet::IpFamily::kIpv4, d.callback());
    ASSERT_TRUE(server.waitForQueries(kSilent, 1, 3000ms));
    {
        std::lock_guard<std::mutex> lock(pause.mutex);
        pause.from = server.firstQueryAt(kSilent) + 1900ms;
    }
    ASSERT_TRUE(pause.waitPaused(3000ms));
    handle->cancel();                                          // the worker is not in a c-ares step
    std::this_thread::sleep_until(server.firstQueryAt(kSilent) + 2600ms);   // retry overdue
    pause.release();
    std::this_thread::sleep_for(1000ms);
    EXPECT_EQ(server.queriesFor(kSilent), 1);
    EXPECT_EQ(d.delivered(), 0);
}

TEST_F(DnsResolverCancel, CancelWaitsForTheStepInProgress)
{
    // cancel() is acknowledged by the worker: while the worker is inside a c-ares step (here held just
    // before it processes the overdue retry) cancel() does not return; once it has returned nothing more
    // is sent for the lookup.
    FakeDnsServer server({});
    auto pausePtr = std::make_shared<WorkerPause>();   // the fixture's resolver outlives this test body
    WorkerPause &pause = *pausePtr;
    resolver_.testHookBeforeProcess_ = [pausePtr] { pausePtr->hook(); };
    start(server);
    if (IsSkipped() || HasFatalFailure())
        return;
    Delivered d;
    auto handle = resolver_.lookup(kSilent, 1, wsnet::IpFamily::kIpv4, d.callback());
    ASSERT_TRUE(server.waitForQueries(kSilent, 1, 3000ms));
    {
        std::lock_guard<std::mutex> lock(pause.mutex);
        pause.from = server.firstQueryAt(kSilent) + 2100ms;   // the retry is due: this step sends it
    }
    ASSERT_TRUE(pause.waitPaused(4000ms));
    std::atomic<bool> cancelReturned{false};
    std::thread canceller([&] {
        handle->cancel();
        cancelReturned = true;
    });
    std::this_thread::sleep_for(300ms);
    EXPECT_FALSE(cancelReturned) << "cancel() returned while the worker was inside a c-ares step";
    pause.release();
    canceller.join();
    EXPECT_TRUE(cancelReturned);
    std::this_thread::sleep_for(200ms);                    // what that step sent has arrived
    const int atReturn = server.queriesFor(kSilent);
    std::this_thread::sleep_for(3000ms);                   // well past any further retry
    EXPECT_EQ(server.queriesFor(kSilent), atReturn);
    EXPECT_LE(atReturn, 2);
    EXPECT_EQ(d.delivered(), 0);
}

TEST_F(DnsResolverCancel, RepeatedCancellationsKeepOthersAndNewLookupsWorking)
{
    // several cancellations one after another: an unrelated lookup still completes once, a lookup queued
    // afterwards is answered, and no cancelled one is sent again after its cancellation. Each restart re-sends
    // the lookups still outstanding once, so drop<i> is sent once at first plus once per earlier restart.
    FakeDnsServer server({kAnswered, "late.example.test"}, 2);   // first query of an answered name is "lost"
    start(server);
    if (IsSkipped() || HasFatalFailure())
        return;
    Delivered kept;
    resolver_.lookup(kAnswered, 100, wsnet::IpFamily::kIpv4, kept.callback());
    std::vector<std::shared_ptr<wsnet::WSNetCancelableCallback>> handles;
    std::vector<std::unique_ptr<Delivered>> dropped;
    for (int i = 0; i < 5; ++i) {
        dropped.push_back(std::make_unique<Delivered>());
        handles.push_back(resolver_.lookup("drop" + std::to_string(i) + ".example.test", i, wsnet::IpFamily::kIpv4,
                                           dropped.back()->callback()));
    }
    ASSERT_TRUE(server.waitForQueries("drop4.example.test", 1, 3000ms));
    for (int i = 0; i < 5; ++i) {
        // the previous restart's re-send has arrived before this lookup is cancelled
        ASSERT_TRUE(server.waitForQueries("drop" + std::to_string(i) + ".example.test", i + 1, 1000ms)) << i;
        handles[i]->cancel();
        std::this_thread::sleep_for(150ms);   // one restart per cancellation
    }
    ASSERT_TRUE(kept.wait(5000ms));
    Delivered late;
    resolver_.lookup("late.example.test", 200, wsnet::IpFamily::kIpv4, late.callback());
    ASSERT_TRUE(late.wait(5000ms));
    std::this_thread::sleep_for(500ms);
    EXPECT_EQ(kept.delivered(), 1);
    EXPECT_TRUE(kept.success);
    EXPECT_TRUE(late.success);
    for (int i = 0; i < 5; ++i) {
        EXPECT_EQ(server.queriesFor("drop" + std::to_string(i) + ".example.test"), i + 1) << i;
        EXPECT_EQ(dropped[i]->delivered(), 0) << i;
    }
}

TEST_F(DnsResolverCancel, RestartedLookupsGoToTheCurrentServers)
{
    // The tunnel goes down: the DNS servers change while an unrelated lookup is outstanding at the old
    // (tunnel) server, and an API lookup is cancelled. The unrelated one is sent again to the new
    // server, not retried at the old one.
    FakeDnsServer oldServer({});                // silent, like a tunnel DNS server that is gone
    FakeDnsServer newServer({kAnswered}, 1, 78);
    start(oldServer);
    if (IsSkipped() || HasFatalFailure())
        return;
    if (!newServer.isBound())
        GTEST_SKIP() << "cannot bind 127.0.0.78:53";
    Delivered api, other;
    auto apiHandle = resolver_.lookup(kSilent, 1, wsnet::IpFamily::kIpv4, api.callback());
    resolver_.lookup(kAnswered, 2, wsnet::IpFamily::kIpv4, other.callback());
    ASSERT_TRUE(oldServer.waitForQueries(kAnswered, 1, 3000ms));
    resolver_.setDnsServers({newServer.address()});
    apiHandle->cancel();
    ASSERT_TRUE(other.wait(3000ms));
    EXPECT_TRUE(other.success);
    std::this_thread::sleep_for(2500ms);
    EXPECT_EQ(oldServer.queriesFor(kAnswered), 1) << "retried at the old server";
    EXPECT_EQ(oldServer.queriesFor(kSilent), 1);
    EXPECT_EQ(newServer.queriesFor(kSilent), 0);
    EXPECT_EQ(api.delivered(), 0);
}

TEST_F(DnsResolverCancel, ServerChangeLeavesUncancelledLookupsBoundedAtTheOldServer)
{
    // Pins a documented limit (upstream behaviour): with no cancellation, a DNS server change waits until
    // the outstanding queries are finished, so an uncancelled lookup may still be retried at the old
    // server: at most once (tries = 2, one server), and it completes once. Lookups started afterwards
    // use the new server only.
    FakeDnsServer oldServer({});
    FakeDnsServer newServer({kAnswered}, 1, 78);
    start(oldServer);
    if (IsSkipped() || HasFatalFailure())
        return;
    if (!newServer.isBound())
        GTEST_SKIP() << "cannot bind 127.0.0.78:53";
    Delivered outstanding;
    resolver_.lookup(kSilent, 1, wsnet::IpFamily::kIpv4, outstanding.callback());
    ASSERT_TRUE(oldServer.waitForQueries(kSilent, 1, 3000ms));
    resolver_.setDnsServers({newServer.address()});
    ASSERT_TRUE(outstanding.wait(8000ms));
    EXPECT_FALSE(outstanding.success);
    Delivered later;
    resolver_.lookup(kAnswered, 2, wsnet::IpFamily::kIpv4, later.callback());
    ASSERT_TRUE(later.wait(3000ms));
    EXPECT_TRUE(later.success);
    std::this_thread::sleep_for(500ms);
    EXPECT_LE(oldServer.queriesFor(kSilent), 2);
    EXPECT_EQ(outstanding.delivered(), 1);
    EXPECT_EQ(oldServer.queriesFor(kAnswered), 0);
    EXPECT_EQ(newServer.queriesFor(kSilent), 0);
}

namespace {
// Runs body in a thread; if it has not finished within the timeout (a hang), the process ends with
// an error, since the stuck thread cannot be joined.
void withWatchdog(const std::function<void()> &body, std::chrono::seconds timeout, const char *what)
{
    std::mutex mutex;
    std::condition_variable cv;
    bool done = false;
    std::thread worker([&] {
        body();
        std::lock_guard<std::mutex> lock(mutex);
        done = true;
        cv.notify_all();
    });
    std::unique_lock<std::mutex> lock(mutex);
    if (!cv.wait_for(lock, timeout, [&] { return done; })) {
        fprintf(stderr, "HANG: %s did not finish within %d s\n", what, static_cast<int>(timeout.count()));
        std::_Exit(1);
    }
    lock.unlock();
    worker.join();
}
} // namespace

TEST(Shutdown, DnsResolverStartAndStopNeverHangs)
{
    static auto logger = std::make_shared<spdlog::logger>("shutdown-test", std::make_shared<spdlog::sinks::null_sink_mt>());
    g_logger = logger.get();
    withWatchdog([] {
        for (int i = 0; i < 20000; ++i) {
            wsnet::DnsResolver_cares resolver;
            ASSERT_TRUE(resolver.init());
        }
    }, std::chrono::seconds(60), "20000 resolver start/stop cycles");
}

namespace {
// Hands out a real CancelableCallback and delivers its answer from a thread of its own; the delivery
// pauses inside the callback (holding the callback's mutex, as DnsResolver_cares does) before it
// calls into the cache.
class PausingDeliveryResolver : public wsnet::WSNetDnsResolver
{
public:
    void setDnsServers(const std::vector<std::string> &) override {}
    std::shared_ptr<wsnet::WSNetCancelableCallback> lookup(const std::string &, std::uint64_t, wsnet::IpFamily,
                                                           wsnet::WSNetDnsResolverCallback callback) override
    {
        auto wrapped = [this, callback](std::uint64_t id, const std::string &host, std::shared_ptr<wsnet::WSNetDnsRequestResult> r) {
            {
                std::lock_guard<std::mutex> lock(mutex);
                inCall = true;
                cv.notify_all();
            }
            std::this_thread::sleep_for(300ms);   // the cache's destructor starts meanwhile
            callback(id, host, r);
        };
        pending = std::make_shared<wsnet::CancelableCallback<wsnet::WSNetDnsResolverCallback>>(wrapped);
        return pending;
    }
    std::shared_ptr<wsnet::WSNetDnsRequestResult> lookupBlocked(const std::string &, wsnet::IpFamily) override { return nullptr; }

    std::shared_ptr<wsnet::CancelableCallback<wsnet::WSNetDnsResolverCallback>> pending;
    std::mutex mutex;
    std::condition_variable cv;
    bool inCall = false;
};

class OkResult : public wsnet::WSNetDnsRequestResult
{
public:
    std::vector<std::string> ips() const override { return {"192.0.2.1"}; }
    std::uint32_t elapsedMs() const override { return 1; }
    std::shared_ptr<wsnet::WSNetRequestError> error() const override { return wsnet::RequestError::createCaresSuccess(); }
};
} // namespace

TEST(Shutdown, DnsCacheDestroyedWhileAnAnswerIsBeingDeliveredDoesNotDeadlock)
{
    static auto logger = std::make_shared<spdlog::logger>("cache-test", std::make_shared<spdlog::sinks::null_sink_mt>());
    g_logger = logger.get();
    PausingDeliveryResolver resolver;
    std::atomic<int> cacheCallbacks{0};
    auto cache = std::make_unique<wsnet::DnsCache>(&resolver, [&](const wsnet::DnsCacheResult &) { ++cacheCallbacks; });
    cache->resolve(1, "a.example.test", wsnet::IpFamily::kIpv4, true);
    ASSERT_TRUE(resolver.pending);

    std::thread delivery([&] { resolver.pending->call(1, std::string("a.example.test"), std::make_shared<OkResult>()); });
    {
        std::unique_lock<std::mutex> lock(resolver.mutex);
        ASSERT_TRUE(resolver.cv.wait_for(lock, 3s, [&] { return resolver.inCall; }));
    }
    withWatchdog([&] { cache.reset(); }, std::chrono::seconds(10), "destroying the DNS cache during a delivery");
    delivery.join();
    EXPECT_EQ(cacheCallbacks.load(), 0) << "the destroyed cache's pending request must not complete";
    EXPECT_TRUE(resolver.pending->isCanceled());
}
