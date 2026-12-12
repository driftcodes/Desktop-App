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
    explicit FakeDnsServer(std::set<std::string> answered, int answerFromQuery = 1)
        : answered_(std::move(answered)), answerFromQuery_(answerFromQuery)
    {
        fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(0x7F00004D);   // 127.0.0.77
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
    std::string address() const { return "127.0.0.77"; }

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
