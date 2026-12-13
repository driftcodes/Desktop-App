// Tests for the fork's wsnet patch cmake/wsnet-patches/0001-proxied-requests-no-local-dns.patch.
//
// wsnet's own test suite is not in its public repository, so these tests build the patched HTTP
// stack (HttpNetworkManager_impl, CurlNetworkManager, DnsCache) on their own, against a real libcurl,
// a fake DNS resolver that records every lookup, and fake proxies/servers on 127.0.0.1. Nothing leaves
// the machine. Linux/macOS only (POSIX sockets). Run with tools/wsnet-patch-tests/run_tests.sh.

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <set>
#include <cstdlib>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <spdlog/sinks/ringbuffer_sink.h>
#include <spdlog/spdlog.h>

#include "fake_dns_server.h"
#include "dnsresolver/dnsresolver_cares.h"
#include "httpnetworkmanager/httpnetworkmanager_impl.h"
#include "httpnetworkmanager/proxypolicy.h"
#include "utils/cancelablecallback.h"
#include "utils/requesterror.h"

spdlog::logger *g_logger = nullptr;

namespace {

using namespace wsnet;
using namespace std::chrono_literals;

std::shared_ptr<spdlog::sinks::ringbuffer_sink_mt> g_logSink;

// ---------------------------------------------------------------------------------------------
// Fakes
// ---------------------------------------------------------------------------------------------

class FakeDnsResult : public WSNetDnsRequestResult
{
public:
    explicit FakeDnsResult(std::vector<std::string> ips) : ips_(std::move(ips)) {}
    std::vector<std::string> ips() const override { return ips_; }
    std::uint32_t elapsedMs() const override { return 0; }
    std::shared_ptr<WSNetRequestError> error() const override { return RequestError::createCaresSuccess(); }

private:
    std::vector<std::string> ips_;
};

// Records every lookup. Answers are held until completePending(), as a real resolver answers later
// from its own thread (DnsCache must not be called back while it is inside lookup()).
class FakeResolver : public WSNetDnsResolver
{
public:
    void setDnsServers(const std::vector<std::string> &) override {}

    std::shared_ptr<WSNetCancelableCallback> lookup(const std::string &hostname, std::uint64_t requestId, IpFamily,
                                                    WSNetDnsResolverCallback callback) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        lookups_.push_back(hostname);
        pending_.push_back({requestId, hostname, callback});
        return std::make_shared<CancelableCallback<WSNetDnsResolverCallback>>(callback);
    }

    std::shared_ptr<WSNetDnsRequestResult> lookupBlocked(const std::string &hostname, IpFamily) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        lookups_.push_back(hostname);
        return std::make_shared<FakeDnsResult>(std::vector<std::string>{"127.0.0.1"});
    }

    void completePending()
    {
        std::vector<Pending> pending;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            pending.swap(pending_);
        }
        std::vector<std::string> answer;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            answer = answer_;
        }
        for (auto &p : pending)
            p.callback(p.id, p.hostname, std::make_shared<FakeDnsResult>(answer));
    }

    void setAnswer(std::vector<std::string> ips)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        answer_ = std::move(ips);
    }

    std::vector<std::string> lookups()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lookups_;
    }

private:
    struct Pending {
        std::uint64_t id;
        std::string hostname;
        WSNetDnsResolverCallback callback;
    };
    std::mutex mutex_;
    std::vector<std::string> lookups_;
    std::vector<Pending> pending_;
    std::vector<std::string> answer_{"127.0.0.1"};
};

class FakeRequest : public WSNetHttpRequest
{
public:
    // url: "<scheme>://<hostname>:<port>/check". Plain http keeps a direct request open against a
    // server that never answers (with https, the harness's stock curl/OpenSSL fails the TLS setup at once).
    FakeRequest(std::string hostname, std::uint16_t port, std::string scheme = "https")
        : hostname_(std::move(hostname)), port_(port), scheme_(std::move(scheme)) {}

    std::string url() const override { return makeUrl(hostname_); }
    std::uint32_t timeoutMs() const override { return 5000; }
    std::string postData() const override { return {}; }
    HttpMethod method() const override { return HttpMethod::kGet; }
    std::string hostname() const override { return hostname_; }
    std::uint16_t port() const override { return port_; }
    void setUseDnsCache(bool use) override { useDnsCache_ = use; }
    bool isUseDnsCache() const override { return useDnsCache_; }
    void addHttpHeader(const std::string &) override {}
    std::vector<std::string> httpHeaders() const override { return {}; }
    void setIgnoreSslErrors(bool) override {}
    bool isIgnoreSslErrors() const override { return true; }
    void setRemoveFromWhitelistIpsAfterFinish(bool remove) override { removeFromWhitelist_ = remove; }
    bool isRemoveFromWhitelistIpsAfterFinish() const override { return removeFromWhitelist_; }
    void setEchConfig(const std::string &) override {}
    std::string echConfig() const override { return {}; }
    void setSniDomain(const std::string &sniDomain) override { sniDomain_ = sniDomain; }
    std::string sniDomain() const override { return sniDomain_; }
    std::string sniUrl() const override { return makeUrl(sniDomain_.empty() ? hostname_ : sniDomain_); }
    void setExtraTLSPadding(bool) override {}
    bool isExtraTLSPadding() const override { return false; }
    void setOverrideIp(const std::string &ip) override { overrideIp_ = ip; }
    std::string overrideIp() const override { return overrideIp_; }
    // off by default here (the production HttpRequest defaults to on); tests of the whitelist path turn it on
    void setIsWhiteListIps(bool whitelist) override { whiteListIps_ = whitelist; }
    bool isWhiteListIps() const override { return whiteListIps_; }
    void setIsDebugLogCurlError(bool) override {}
    bool isDebugLogCurlError() const override { return true; }   // curl's trace goes to the log
    void setIsEnableFreshConnect(bool) override {}
    bool isEnableFreshConnect() const override { return true; }
    void setSessionToken(const std::string &) override {}
    std::string sessionToken() const override { return {}; }
    void setIpFamily(IpFamily) override {}
    IpFamily ipFamily() const override { return IpFamily::kIpv4; }

private:
    std::string makeUrl(const std::string &host) const { return scheme_ + "://" + host + ":" + std::to_string(port_) + "/check"; }
    std::string hostname_;
    std::uint16_t port_;
    std::string scheme_;
    std::string sniDomain_;
    std::string overrideIp_;
    bool useDnsCache_ = false;
    bool removeFromWhitelist_ = false;
    bool whiteListIps_ = false;
};

// A TCP listener on 127.0.0.1 that records what each client asks for, then closes.
class FakeServer
{
public:
    // kHold: a direct server that accepts and then keeps the connection open without answering.
    enum class Kind { kHttpProxy, kSocks5Proxy, kDirect, kHold };

    explicit FakeServer(Kind kind, bool ipv6 = false) : kind_(kind), ipv6_(ipv6)
    {
        fd_ = ::socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
        int one = 1;
        ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (ipv6) {
            sockaddr_in6 addr{};
            addr.sin6_family = AF_INET6;
            addr.sin6_addr = in6addr_loopback;
            ::bind(fd_, reinterpret_cast<sockaddr *>(&addr), sizeof(addr));
            ::listen(fd_, 16);
            socklen_t len = sizeof(addr);
            ::getsockname(fd_, reinterpret_cast<sockaddr *>(&addr), &len);
            port_ = ntohs(addr.sin6_port);
        } else {
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            ::bind(fd_, reinterpret_cast<sockaddr *>(&addr), sizeof(addr));
            ::listen(fd_, 16);
            socklen_t len = sizeof(addr);
            ::getsockname(fd_, reinterpret_cast<sockaddr *>(&addr), &len);
            port_ = ntohs(addr.sin_port);
        }
        thread_ = std::thread([this] { run(); });
    }

    ~FakeServer()
    {
        stop_ = true;
        thread_.join();
        for (int held : held_)
            ::close(held);
        ::close(fd_);
    }

    bool isListening() const { return port_ != 0; }
    std::uint16_t port() const { return port_; }
    std::string url(const std::string &scheme) const
    {
        return scheme + (ipv6_ ? "://[::1]:" : "://127.0.0.1:") + std::to_string(port_);
    }

    std::vector<std::string> records()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return records_;
    }

private:
    void run()
    {
        while (!stop_) {
            pollfd p{fd_, POLLIN, 0};
            if (::poll(&p, 1, 20) <= 0)
                continue;
            int client = ::accept(fd_, nullptr, nullptr);
            if (client < 0)
                continue;
            std::string record = handle(client);
            {
                // recorded before the close the client reacts to
                std::lock_guard<std::mutex> lock(mutex_);
                records_.push_back(record);
            }
            if (kind_ == Kind::kHold)
                held_.push_back(client);
            else
                ::close(client);
        }
    }

    static bool readExact(int fd, unsigned char *buf, size_t n)
    {
        size_t got = 0;
        while (got < n) {
            pollfd p{fd, POLLIN, 0};
            if (::poll(&p, 1, 2000) <= 0)
                return false;
            ssize_t r = ::recv(fd, buf + got, n - got, 0);
            if (r <= 0)
                return false;
            got += static_cast<size_t>(r);
        }
        return true;
    }

    std::string handle(int fd)
    {
        if (kind_ == Kind::kDirect || kind_ == Kind::kHold)
            return "connected";

        if (kind_ == Kind::kHttpProxy) {
            std::string head;
            unsigned char c;
            while (head.find("\r\n") == std::string::npos && head.size() < 4096 && readExact(fd, &c, 1))
                head.push_back(static_cast<char>(c));
            const std::string reply = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            ::send(fd, reply.data(), reply.size(), MSG_NOSIGNAL);
            return head.substr(0, head.find("\r\n"));
        }

        // SOCKS5: greeting, no-auth, then the CONNECT request; record how the target was given
        unsigned char hdr[2];
        if (!readExact(fd, hdr, 2) || hdr[0] != 5)
            return "bad-greeting";
        std::vector<unsigned char> methods(hdr[1]);
        if (!readExact(fd, methods.data(), methods.size()))
            return "bad-greeting";
        const unsigned char choose[2] = {5, 0};
        ::send(fd, choose, 2, MSG_NOSIGNAL);
        unsigned char req[4];
        if (!readExact(fd, req, 4) || req[0] != 5 || req[1] != 1)
            return "bad-request";
        std::string record;
        if (req[3] == 3) {
            unsigned char n;
            if (!readExact(fd, &n, 1))
                return "bad-request";
            std::string name(n, '\0');
            if (!readExact(fd, reinterpret_cast<unsigned char *>(&name[0]), n))
                return "bad-request";
            record = "domain " + name;
        } else if (req[3] == 1) {
            unsigned char ip[4];
            if (!readExact(fd, ip, 4))
                return "bad-request";
            record = "ipv4 " + std::to_string(ip[0]) + "." + std::to_string(ip[1]) + "." + std::to_string(ip[2]) + "." +
                     std::to_string(ip[3]);
        } else {
            record = "atyp " + std::to_string(req[3]);
        }
        unsigned char port[2];
        readExact(fd, port, 2);
        const unsigned char refuse[10] = {5, 2, 0, 1, 0, 0, 0, 0, 0, 0};   // "not allowed by ruleset"
        ::send(fd, refuse, sizeof(refuse), MSG_NOSIGNAL);
        return record;
    }

    Kind kind_;
    bool ipv6_;
    std::vector<int> held_;
    int fd_ = -1;
    std::uint16_t port_ = 0;
    std::atomic<bool> stop_{false};
    std::thread thread_;
    std::mutex mutex_;
    std::vector<std::string> records_;
};

// ---------------------------------------------------------------------------------------------
// Harness around the real HttpNetworkManager_impl
// ---------------------------------------------------------------------------------------------

struct Result {
    bool finished = false;
    std::shared_ptr<WSNetRequestError> error;
};

class Harness
{
public:
    // Never destroyed, so a test's late curl callbacks cannot reach a dead harness. (The hang in
    // upstream ~CurlNetworkManager that first required this is fixed by the patch; see
    // HttpManagerStartAndStopNeverHangs.)
    //
    // Test hooks are plain std::function members read by curl's worker, which init() starts and which
    // then iterates even when idle. Install them in beforeInit (before that thread exists), never later,
    // and let them act only once armed through synchronized state (Rendezvous). Since the harness
    // outlives the test body, a hook must not capture the test's locals by reference.
    static Harness &create(const std::function<void(HttpNetworkManager_impl &)> &beforeInit = nullptr)
    {
        return *new Harness(beforeInit);
    }

private:
    explicit Harness(const std::function<void(HttpNetworkManager_impl &)> &beforeInit) : impl_(io_, &resolver_)
    {
        if (beforeInit)
            beforeInit(impl_);
        EXPECT_TRUE(impl_.init());
    }

public:
    std::shared_ptr<Result> start(const std::shared_ptr<WSNetHttpRequest> &request)
    {
        auto result = std::make_shared<Result>();
        auto callbacks = std::make_shared<HttpNetworkManagerCallbacks>(
            [result](std::uint64_t, std::uint32_t, std::shared_ptr<WSNetRequestError> error, const std::string &) {
                result->finished = true;
                result->error = error;
            },
            nullptr, nullptr);
        impl_.executeRequest(request, nextId_++, callbacks);
        return result;
    }

    bool waitFinished(const std::shared_ptr<Result> &result, std::chrono::milliseconds timeout = 8000ms)
    {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (std::chrono::steady_clock::now() < deadline) {
            resolver_.completePending();
            io_.restart();
            io_.run_for(20ms);
            if (result->finished)
                return true;
        }
        return false;
    }

    // wait, without running the event loop, until curl holds no request (finished ones are then queued)
    bool waitForCurlIdle(std::chrono::milliseconds timeout)
    {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (std::chrono::steady_clock::now() < deadline) {
            if (impl_.curlNetworkManagerForTests().activeRequestCountForTests() == 0)
                return true;
            std::this_thread::sleep_for(10ms);
        }
        return false;
    }

    // run the event loop without answering DNS lookups until done() (or the timeout)
    bool pumpWithoutDnsUntil(const std::function<bool()> &done, std::chrono::milliseconds timeout = 5000ms)
    {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (std::chrono::steady_clock::now() < deadline) {
            io_.restart();
            io_.run_for(20ms);
            if (done())
                return true;
            std::this_thread::sleep_for(2ms);
        }
        return false;
    }

    // run the event loop without answering DNS lookups, for the whole duration (run_for() alone
    // returns at once when nothing is queued, which would make "wait, then check" check too early)
    void pumpWithoutDns(std::chrono::milliseconds duration)
    {
        const auto deadline = std::chrono::steady_clock::now() + duration;
        while (std::chrono::steady_clock::now() < deadline) {
            io_.restart();
            io_.run_for(10ms);
            std::this_thread::sleep_for(5ms);
        }
    }

    // everything logged in this test (curl's trace of a failed request included)
    std::string log() const
    {
        std::string all;
        const auto lines = g_logSink->last_formatted();
        for (size_t i = 0; i < lines.size(); ++i)
            all += lines[i];
        return all;
    }

    HttpNetworkManager_impl &impl() { return impl_; }
    FakeResolver &resolver() { return resolver_; }
    boost::asio::io_context &io() { return io_; }

private:
    boost::asio::io_context io_;
    FakeResolver resolver_;
    HttpNetworkManager_impl impl_;
    std::uint64_t nextId_ = 1;
};

const std::string kApiHost = "api.example.test";
const std::string kSniHost = "front.example.test";

void clearProxyEnvironment()
{
    for (const char *name : {"http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY",
                             "no_proxy", "NO_PROXY"})
        ::unsetenv(name);
}

class ProxiedRequests : public ::testing::Test
{
protected:
    void SetUp() override
    {
        // tests set the proxy environment they need; nothing is inherited from the shell
        clearProxyEnvironment();
        // a fresh log per test (the ring buffer cannot be cleared, so replace the logger)
        g_logSink = std::make_shared<spdlog::sinks::ringbuffer_sink_mt>(4096);
        logger_ = std::make_shared<spdlog::logger>("wsnet-test", g_logSink);
        logger_->set_level(spdlog::level::trace);
        logger_->set_pattern("%v");
        g_logger = logger_.get();
    }
    void TearDown() override { clearProxyEnvironment(); }
    std::shared_ptr<spdlog::logger> logger_;
};

bool contains(const std::vector<std::string> &v, const std::string &s)
{
    for (const auto &x : v)
        if (x == s)
            return true;
    return false;
}

} // namespace

// ---------------------------------------------------------------------------------------------
// The pure policy (proxypolicy.h)
// ---------------------------------------------------------------------------------------------

TEST(ProxyPolicy, ClassifiesAddresses)
{
    using proxy_policy::ProxyState;
    using proxy_policy::classifyProxyAddress;
    EXPECT_EQ(classifyProxyAddress(""), ProxyState::kNone);
    EXPECT_EQ(classifyProxyAddress("http://127.0.0.1:2080"), ProxyState::kUsable);
    EXPECT_EQ(classifyProxyAddress("socks5://127.0.0.1:2080"), ProxyState::kUsable);
    EXPECT_EQ(classifyProxyAddress("socks5h://127.0.0.1:1"), ProxyState::kUsable);
    EXPECT_EQ(classifyProxyAddress("HTTPS://proxy.example:65535"), ProxyState::kUsable);
    EXPECT_EQ(classifyProxyAddress("socks5://[::1]:1080"), ProxyState::kUsable);

    EXPECT_EQ(classifyProxyAddress("blocked:invalid-proxy-settings"), ProxyState::kUnusable);
    EXPECT_EQ(classifyProxyAddress("127.0.0.1:2080"), ProxyState::kUnusable);          // no scheme
    EXPECT_EQ(classifyProxyAddress("ftp://127.0.0.1:2080"), ProxyState::kUnusable);    // unknown scheme
    EXPECT_EQ(classifyProxyAddress("http://127.0.0.1"), ProxyState::kUnusable);        // no port
    EXPECT_EQ(classifyProxyAddress("http://127.0.0.1:0"), ProxyState::kUnusable);
    EXPECT_EQ(classifyProxyAddress("http://127.0.0.1:65536"), ProxyState::kUnusable);
    EXPECT_EQ(classifyProxyAddress("http://127.0.0.1:20a0"), ProxyState::kUnusable);
    EXPECT_EQ(classifyProxyAddress("http://:2080"), ProxyState::kUnusable);            // no host
    EXPECT_EQ(classifyProxyAddress("http://user:pw@127.0.0.1:2080"), ProxyState::kUnusable);
    EXPECT_EQ(classifyProxyAddress("http://user@127.0.0.1:2080"), ProxyState::kUnusable);
    EXPECT_EQ(classifyProxyAddress("http://127.0.0.1:2080/path"), ProxyState::kUnusable);
    EXPECT_EQ(classifyProxyAddress("http://::1:2080"), ProxyState::kUnusable);         // ambiguous IPv6
    EXPECT_EQ(classifyProxyAddress("http://[::1:2080"), ProxyState::kUnusable);
    EXPECT_EQ(classifyProxyAddress("http://[]:2080"), ProxyState::kUnusable);
}

TEST(ProxyPolicy, SocksResolvesRemotely)
{
    using proxy_policy::remoteResolvingAddress;
    EXPECT_EQ(remoteResolvingAddress("socks5://127.0.0.1:2080"), "socks5h://127.0.0.1:2080");
    EXPECT_EQ(remoteResolvingAddress("SOCKS5://127.0.0.1:2080"), "socks5h://127.0.0.1:2080");
    EXPECT_EQ(remoteResolvingAddress("socks4://127.0.0.1:2080"), "socks4a://127.0.0.1:2080");
    EXPECT_EQ(remoteResolvingAddress("socks5h://127.0.0.1:2080"), "socks5h://127.0.0.1:2080");
    EXPECT_EQ(remoteResolvingAddress("http://127.0.0.1:2080"), "http://127.0.0.1:2080");
}

TEST(ProxyPolicy, TransitionNumbers)
{
    using namespace wsnet::proxy_policy;
    const ProxySnapshot none = makeSnapshot("", "", "");
    const ProxySnapshot http = makeSnapshot("http://127.0.0.1:2080", "", "");
    // a direct decision taken before a later proxy/refusal is obsolete, whatever the current setting
    EXPECT_FALSE(isDirectDecisionObsolete(none, 3, 3));
    EXPECT_TRUE(isDirectDecisionObsolete(none, 3, 4));
    EXPECT_FALSE(isDirectDecisionObsolete(http, 3, 4));   // proxied decisions never change
    // a transition handles the direct requests decided before it, not those of a newer "no proxy"
    EXPECT_TRUE(isHandledByTransition(none, 3, 4));
    EXPECT_FALSE(isHandledByTransition(none, 4, 4));
    EXPECT_FALSE(isHandledByTransition(http, 3, 4));
}

TEST(ProxyPolicy, SnapshotAndDecisions)
{
    using namespace proxy_policy;
    const auto none = makeSnapshot("", "u", "p");
    EXPECT_FALSE(none.isProxied());
    EXPECT_FALSE(none.isRefused());
    EXPECT_TRUE(shouldResolveLocally(none, false));
    EXPECT_FALSE(shouldResolveLocally(none, true));

    const auto socks = makeSnapshot("socks5://127.0.0.1:2080", "user", "pass");
    EXPECT_TRUE(socks.isProxied());
    EXPECT_EQ(socks.address, "socks5h://127.0.0.1:2080");
    EXPECT_EQ(socks.username, "user");
    EXPECT_EQ(socks.password, "pass");
    EXPECT_FALSE(shouldResolveLocally(socks, false));
    EXPECT_FALSE(shouldResolveLocally(socks, true));

    const auto bad = makeSnapshot("blocked:invalid-proxy-settings", "user", "pass");
    EXPECT_TRUE(bad.isRefused());
    EXPECT_FALSE(bad.isProxied());
    EXPECT_TRUE(bad.address.empty());
    EXPECT_TRUE(bad.username.empty());
    EXPECT_FALSE(shouldResolveLocally(bad, false));

    EXPECT_TRUE(mustLeaveDirectPath(none, socks));
    EXPECT_TRUE(mustLeaveDirectPath(none, bad));
    EXPECT_FALSE(mustLeaveDirectPath(none, none));
    EXPECT_FALSE(mustLeaveDirectPath(socks, none));   // a proxied request never goes direct
    EXPECT_FALSE(mustLeaveDirectPath(socks, bad));

    EXPECT_FALSE(shouldPinResolve(0));
    EXPECT_TRUE(shouldPinResolve(1));

    EXPECT_EQ(connectTimeoutMs(0, true, 10000), kProxiedConnectTimeoutMs);
    EXPECT_EQ(connectTimeoutMs(0, true, 3000), 3000u);   // capped by the request's timeout
    EXPECT_EQ(connectTimeoutMs(1, true, 10000), 5000u);  // pinned IP: upstream rule
    EXPECT_EQ(connectTimeoutMs(3, false, 10000), 15000u);
}

// ---------------------------------------------------------------------------------------------
// The patched request path, end to end through libcurl
// ---------------------------------------------------------------------------------------------

TEST_F(ProxiedRequests, UnproxiedRequestStillResolvesLocallyAndConnectsDirect)
{
    FakeServer direct(FakeServer::Kind::kDirect);
    Harness &h = Harness::create();
    auto r = h.start(std::make_shared<FakeRequest>(kApiHost, direct.port()));
    ASSERT_TRUE(h.waitFinished(r));
    EXPECT_EQ(h.resolver().lookups(), std::vector<std::string>{kApiHost});
    EXPECT_EQ(direct.records().size(), 1u);
    EXPECT_NE(h.log().find("to DNS cache"), std::string::npos) << "an unproxied request pins the resolved IP";
}

TEST_F(ProxiedRequests, HttpProxiedRequestPerformsNoLookup)
{
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    Harness &h = Harness::create();
    h.impl().setProxySettings(proxy.url("http"), "", "");
    auto r = h.start(std::make_shared<FakeRequest>(kApiHost, 443));
    ASSERT_TRUE(h.waitFinished(r));
    EXPECT_TRUE(h.resolver().lookups().empty());
    EXPECT_EQ(proxy.records(), std::vector<std::string>{"CONNECT " + kApiHost + ":443 HTTP/1.1"});
    EXPECT_FALSE(r->error->isSuccess());
}

TEST_F(ProxiedRequests, SniDomainUsesSniUrlAndNoResolveEntry)
{
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    Harness &h = Harness::create();
    h.impl().setProxySettings(proxy.url("http"), "", "");
    auto request = std::make_shared<FakeRequest>(kApiHost, 443);
    request->setSniDomain(kSniHost);
    auto r = h.start(request);
    ASSERT_TRUE(h.waitFinished(r));
    EXPECT_TRUE(h.resolver().lookups().empty());
    EXPECT_EQ(proxy.records(), std::vector<std::string>{"CONNECT " + kSniHost + ":443 HTTP/1.1"});
    EXPECT_EQ(h.log().find("to DNS cache"), std::string::npos) << "no CURLOPT_RESOLVE entry for a proxied request";
}

TEST_F(ProxiedRequests, SocksAddressIsResolvedByTheProxy)
{
    FakeServer proxy(FakeServer::Kind::kSocks5Proxy);
    Harness &h = Harness::create();
    h.impl().setProxySettings(proxy.url("socks5"), "", "");   // the engine's old form: socks5://
    auto r = h.start(std::make_shared<FakeRequest>(kApiHost, 443));
    ASSERT_TRUE(h.waitFinished(r));
    EXPECT_TRUE(h.resolver().lookups().empty());
    EXPECT_EQ(proxy.records(), std::vector<std::string>{"domain " + kApiHost});
}

TEST_F(ProxiedRequests, NoProxyEnvironmentDoesNotBypassTheProxy)
{
    ::setenv("NO_PROXY", "*", 1);
    ::setenv("no_proxy", "*", 1);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    Harness &h = Harness::create();
    h.impl().setProxySettings(proxy.url("http"), "", "");
    auto r = h.start(std::make_shared<FakeRequest>(kApiHost, 443));
    ASSERT_TRUE(h.waitFinished(r));
    EXPECT_TRUE(h.resolver().lookups().empty());
    EXPECT_EQ(proxy.records(), std::vector<std::string>{"CONNECT " + kApiHost + ":443 HTTP/1.1"});
}

TEST_F(ProxiedRequests, PinnedIpWithProxyGoesThroughTheProxy)
{
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    Harness &h = Harness::create();
    h.impl().setProxySettings(proxy.url("http"), "", "");
    auto request = std::make_shared<FakeRequest>(kApiHost, 443);
    request->setOverrideIp("192.0.2.1");
    auto r = h.start(request);
    ASSERT_TRUE(h.waitFinished(r));
    EXPECT_TRUE(h.resolver().lookups().empty());
    EXPECT_EQ(proxy.records(), std::vector<std::string>{"CONNECT " + kApiHost + ":443 HTTP/1.1"});
}

TEST_F(ProxiedRequests, UnusableProxyRefusesTheRequest)
{
    FakeServer direct(FakeServer::Kind::kDirect);
    Harness &h = Harness::create();
    h.impl().setProxySettings("blocked:invalid-proxy-settings", "", "");
    auto r = h.start(std::make_shared<FakeRequest>(kApiHost, direct.port()));
    ASSERT_TRUE(r->finished) << "refused at once";
    EXPECT_FALSE(r->error->isSuccess());
    h.pumpWithoutDns(200ms);
    EXPECT_TRUE(h.resolver().lookups().empty());
    EXPECT_TRUE(direct.records().empty());
}

TEST_F(ProxiedRequests, PendingDirectRequestGoesThroughAProxySetLater)
{
    // Started while no proxy was set (e.g. while the VPN tunnel carried direct requests); its DNS answer
    // is still pending when the tunnel goes down and the proxy is set again. It must not connect
    // directly afterwards: it goes through the proxy at once, and the late DNS answer is ignored.
    FakeServer direct(FakeServer::Kind::kDirect);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    Harness &h = Harness::create();
    auto r = h.start(std::make_shared<FakeRequest>(kApiHost, direct.port()));
    h.pumpWithoutDns(50ms);
    EXPECT_FALSE(r->finished);
    EXPECT_EQ(h.resolver().lookups(), std::vector<std::string>{kApiHost});

    h.impl().setProxySettings(proxy.url("http"), "", "");
    ASSERT_TRUE(h.pumpWithoutDnsUntil([&] { return r->finished; }));   // no DNS answer needed
    EXPECT_EQ(proxy.records(), std::vector<std::string>{"CONNECT " + kApiHost + ":" + std::to_string(direct.port()) + " HTTP/1.1"});

    h.resolver().completePending();   // the late answer
    h.pumpWithoutDns(200ms);
    EXPECT_TRUE(direct.records().empty());
    EXPECT_EQ(h.log().find("to DNS cache"), std::string::npos);
}

TEST_F(ProxiedRequests, DnsAnswerAlreadyQueuedWhenAProxyIsSetIsIgnored)
{
    // The resolver answered, but the answer is still queued on the event loop when the proxy comes into
    // force: the request goes through the proxy, and the queued answer must not start a direct one.
    FakeServer direct(FakeServer::Kind::kDirect);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    Harness &h = Harness::create();
    auto r = h.start(std::make_shared<FakeRequest>(kApiHost, direct.port()));
    h.resolver().completePending();   // queues the answer without running the loop
    h.impl().setProxySettings(proxy.url("http"), "", "");
    ASSERT_TRUE(h.pumpWithoutDnsUntil([&] { return r->finished; }));
    h.pumpWithoutDns(200ms);
    EXPECT_EQ(proxy.records().size(), 1u);
    EXPECT_TRUE(direct.records().empty());
}

TEST_F(ProxiedRequests, DnsAnswerQueuedWhenTheEngineSetsAProxyStartsNoDirectConnection)
{
    // The engine sets the proxy from its own thread (the public setProxySettings()); a DNS answer was
    // already queued on the event loop, which is busy before the posted transition runs. The queued
    // answer must not start a direct connection meanwhile: the request goes through the proxy.
    FakeServer direct(FakeServer::Kind::kDirect);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    Harness &h = Harness::create();
    auto r = h.start(std::make_shared<FakeRequest>(kApiHost, direct.port(), "http"));
    h.resolver().completePending();                       // the answer is queued
    boost::asio::post(h.io(), [] { std::this_thread::sleep_for(300ms); });   // the loop is busy
#ifdef WSNET_TEST_OLD_WRAPPER
    boost::asio::post(h.io(), [&] { h.impl().setProxySettings(proxy.url("http"), "", ""); });   // before the fix
#else
    h.impl().setProxySettingsFromCaller(proxy.url("http"), "", "");
#endif
    ASSERT_TRUE(h.pumpWithoutDnsUntil([&] { return r->finished; }));
    h.pumpWithoutDns(300ms);
    EXPECT_TRUE(direct.records().empty());
    EXPECT_EQ(proxy.records().size(), 1u);
}

TEST_F(ProxiedRequests, DirectConnectionUnderWayIsStoppedWhenAProxyIsSet)
{
    FakeServer direct(FakeServer::Kind::kHold);   // accepts, never answers
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    Harness &h = Harness::create();
    auto r = h.start(std::make_shared<FakeRequest>(kApiHost, direct.port(), "http"));
    h.resolver().completePending();
    ASSERT_TRUE(h.pumpWithoutDnsUntil([&] { return direct.records().size() == 1; }));
    EXPECT_FALSE(r->finished);

    h.impl().setProxySettings(proxy.url("http"), "", "");
    ASSERT_TRUE(r->finished) << "stopped at once, with an error";
    EXPECT_FALSE(r->error->isSuccess());
    h.pumpWithoutDns(300ms);
    EXPECT_EQ(direct.records().size(), 1u);   // no new direct connection
    EXPECT_TRUE(proxy.records().empty());     // not resent automatically: the caller retries
}

namespace {
// Records when curl creates each socket. wsnet's socket-whitelist callback gets the set of open
// sockets right after a socket is created (before connect()) and again after one is closed; a new
// member of the set is a creation.
//
// curl's worker calls the callback on its own thread, and the harness (so the worker, and the callback
// installed on it) outlives the test: sockets still close after the test body has returned (a held
// connection closed by a FakeServer going out of scope, an early ASSERT exit, a cancellation's late
// close notification). The state is therefore shared with the callback, never owned by the stack.
class SocketLog {
public:
    std::shared_ptr<CancelableCallback<WSNetHttpNetworkManagerWhitelistSocketsCallback>> callback() const
    {
        auto state = state_;
        return std::make_shared<CancelableCallback<WSNetHttpNetworkManagerWhitelistSocketsCallback>>(
            [state](const std::set<int> &sockets) {
                std::lock_guard<std::mutex> lock(state->mutex);
                for (int s : sockets) {
                    if (!state->open.count(s))
                        state->created.push_back(std::chrono::steady_clock::now());
                }
                state->open = sockets;
            });
    }
    size_t count() const
    {
        std::lock_guard<std::mutex> lock(state_->mutex);
        return state_->created.size();
    }
    size_t createdAfter(std::chrono::steady_clock::time_point t) const
    {
        std::lock_guard<std::mutex> lock(state_->mutex);
        size_t n = 0;
        for (auto c : state_->created)
            n += c > t ? 1 : 0;
        return n;
    }

private:
    struct State {
        std::mutex mutex;
        std::set<int> open;
        std::vector<std::chrono::steady_clock::time_point> created;
    };
    std::shared_ptr<State> state_ = std::make_shared<State>();
};

// One-shot rendezvous between the curl worker (in a test hook) and the test thread.
struct Rendezvous {
    std::mutex mutex;
    std::condition_variable cv;
    bool armed = false;
    bool reached = false;
    bool released = false;

    // worker side: signal, then wait (at most `timeout`) for release
    void arrive(std::chrono::milliseconds timeout)
    {
        std::unique_lock<std::mutex> lock(mutex);
        if (!armed || reached)
            return;
        reached = true;
        cv.notify_all();
        cv.wait_for(lock, timeout, [this] { return released; });
    }
    bool isReached()
    {
        std::lock_guard<std::mutex> lock(mutex);
        return reached;
    }
    void release()
    {
        std::lock_guard<std::mutex> lock(mutex);
        released = true;
        cv.notify_all();
    }
};
} // namespace

TEST_F(ProxiedRequests, SocketLogSeesDirectSockets)
{
    // sanity for the tests below: a direct request's socket is recorded when it is created
    FakeServer direct(FakeServer::Kind::kHold);
    Harness &h = Harness::create();
    SocketLog sockets;
    h.impl().setWhitelistSocketsCallback(sockets.callback());
    auto r = h.start(std::make_shared<FakeRequest>(kApiHost, direct.port(), "http"));
    h.resolver().completePending();
    ASSERT_TRUE(h.pumpWithoutDnsUntil([&] { return direct.records().size() == 1; }));
    EXPECT_EQ(sockets.count(), 1u);
    h.impl().setProxySettings("blocked:invalid-proxy-settings", "", "");   // stop it
}

TEST_F(ProxiedRequests, NoDirectConnectionStepAfterTheCancelIsAcknowledged)
{
    // The proxy comes into force while the curl worker is between its removal check and the transfer
    // step that would open the direct connection. Once setProxySettings() has returned (the cancel is
    // acknowledged), curl must not create a socket for the direct request.
    FakeServer direct(FakeServer::Kind::kHold);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    auto windowPtr = std::make_shared<Rendezvous>();   // shared: the hook outlives this test body
    Rendezvous &window = *windowPtr;
    Harness &h = Harness::create([windowPtr](HttpNetworkManager_impl &impl) {
        impl.curlNetworkManagerForTests().testHookBeforePerform_ = [windowPtr] { windowPtr->arrive(500ms); };
    });
    SocketLog sockets;
    h.impl().setWhitelistSocketsCallback(sockets.callback());
    {
        std::lock_guard<std::mutex> lock(window.mutex);
        window.armed = true;
    }

    auto r = h.start(std::make_shared<FakeRequest>(kApiHost, direct.port(), "http"));
    h.resolver().completePending();
    ASSERT_TRUE(h.pumpWithoutDnsUntil([&] { return window.isReached(); }));   // dispatched; worker in the window

    h.impl().setProxySettings(proxy.url("http"), "", "");
    const auto acknowledged = std::chrono::steady_clock::now();
    window.release();

    ASSERT_TRUE(r->finished);
    EXPECT_FALSE(r->error->isSuccess());
    h.pumpWithoutDns(400ms);
    EXPECT_EQ(sockets.createdAfter(acknowledged), 0u) << "a direct socket was opened after the cancel was acknowledged";
    EXPECT_TRUE(proxy.records().empty());
}

TEST_F(ProxiedRequests, DirectRequestCancelledBeforeItsFirstStepNeverConnects)
{
    // Dispatched to curl but not yet started (the worker has not reached it): cancelled there, it never
    // opens a socket.
    FakeServer direct(FakeServer::Kind::kHold);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    auto startPtr = std::make_shared<Rendezvous>();   // shared: the hook outlives this test body
    Rendezvous &start = *startPtr;
    Harness &h = Harness::create([startPtr](HttpNetworkManager_impl &impl) {
        impl.curlNetworkManagerForTests().testHookIterationStart_ = [startPtr] { startPtr->arrive(3000ms); };
    });
    SocketLog sockets;
    h.impl().setWhitelistSocketsCallback(sockets.callback());
    {
        std::lock_guard<std::mutex> lock(start.mutex);
        start.armed = true;
    }

    auto r = h.start(std::make_shared<FakeRequest>(kApiHost, direct.port(), "http"));
    h.resolver().completePending();
    ASSERT_TRUE(h.pumpWithoutDnsUntil([&] { return start.isReached(); }));

    h.impl().setProxySettings(proxy.url("http"), "", "");
    start.release();

    ASSERT_TRUE(r->finished);
    EXPECT_FALSE(r->error->isSuccess());
    h.pumpWithoutDns(400ms);
    EXPECT_EQ(sockets.count(), 0u);
    EXPECT_TRUE(direct.records().empty());
}

TEST_F(ProxiedRequests, DirectRequestFinishedJustBeforeTheProxyKeepsItsResult)
{
    // curl finished the direct request; its result is still queued on the event loop when the proxy
    // comes into force. The real result is delivered, once; it is not replaced by a cancellation.
    FakeServer direct(FakeServer::Kind::kDirect);   // accepts and closes: curl fails at once
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    Harness &h = Harness::create();
    // Shared with the callback, not on the stack: the harness and its event loop outlive the test body.
    struct Completions {
        int count = 0;
        std::shared_ptr<WSNetRequestError> error;
    };
    auto done = std::make_shared<Completions>();
    auto callbacks = std::make_shared<HttpNetworkManagerCallbacks>(
        [done](std::uint64_t, std::uint32_t, std::shared_ptr<WSNetRequestError> e, const std::string &) {
            ++done->count;
            done->error = e;
        },
        nullptr, nullptr);
    // a pinned IP is handed to curl inside executeRequest(), so the event loop never has to run before
    // the proxy change: curl's result stays queued on it
    auto request = std::make_shared<FakeRequest>(kApiHost, direct.port());
    request->setOverrideIp("127.0.0.1");
    h.impl().executeRequest(request, 7, callbacks);
    ASSERT_TRUE(h.waitForCurlIdle(3000ms));                 // curl done, result queued, loop not run
    ASSERT_EQ(direct.records().size(), 1u);

    h.impl().setProxySettings(proxy.url("http"), "", "");
    EXPECT_EQ(done->count, 0);
    h.pumpWithoutDns(300ms);
    EXPECT_EQ(done->count, 1);
    ASSERT_TRUE(done->error);
    EXPECT_NE(done->error->toString(), RequestError::createProxyChanged()->toString());
    EXPECT_TRUE(proxy.records().empty());
}

TEST_F(ProxiedRequests, PendingDirectRequestIsRefusedByAnUnusableProxy)
{
    FakeServer direct(FakeServer::Kind::kDirect);
    Harness &h = Harness::create();
    auto r = h.start(std::make_shared<FakeRequest>(kApiHost, direct.port()));
    h.pumpWithoutDns(50ms);
    h.impl().setProxySettings("blocked:invalid-proxy-settings", "", "");
    ASSERT_TRUE(r->finished);
    EXPECT_FALSE(r->error->isSuccess());
    h.resolver().completePending();
    h.pumpWithoutDns(200ms);
    EXPECT_TRUE(direct.records().empty());
}

TEST_F(ProxiedRequests, ProxiedRequestKeepsItsProxy)
{
    // started with a proxy: a later change (another proxy, or none while the tunnel is up) does not move it
    FakeServer proxyA(FakeServer::Kind::kHttpProxy);
    FakeServer proxyB(FakeServer::Kind::kHttpProxy);
    Harness &h = Harness::create();
    h.impl().setProxySettings(proxyA.url("http"), "", "");
    auto r2 = h.start(std::make_shared<FakeRequest>(kApiHost, 443));
    h.impl().setProxySettings(proxyB.url("http"), "", "");
    auto r3 = h.start(std::make_shared<FakeRequest>(kApiHost, 443));
    h.impl().setProxySettings("", "", "");
    ASSERT_TRUE(h.waitFinished(r2));
    ASSERT_TRUE(h.waitFinished(r3));
    EXPECT_EQ(proxyA.records().size(), 1u);
    EXPECT_EQ(proxyB.records().size(), 1u);
    EXPECT_TRUE(h.resolver().lookups().empty());
}

TEST_F(ProxiedRequests, DirectRequestsWithoutAProxyAreUntouched)
{
    // no proxy before or after (the tunnel goes down without a proxy configured): upstream behaviour
    FakeServer direct(FakeServer::Kind::kDirect);
    Harness &h = Harness::create();
    auto r = h.start(std::make_shared<FakeRequest>(kApiHost, direct.port()));
    h.pumpWithoutDns(50ms);
    h.impl().setProxySettings("", "", "");
    ASSERT_TRUE(h.waitFinished(r));
    EXPECT_EQ(direct.records().size(), 1u);
}

TEST_F(ProxiedRequests, Ipv6ProxyLiterals)
{
    FakeServer httpProxy(FakeServer::Kind::kHttpProxy, true);
    FakeServer socksProxy(FakeServer::Kind::kSocks5Proxy, true);
    if (!httpProxy.isListening() || !socksProxy.isListening())
        GTEST_SKIP() << "no IPv6 loopback here";
    Harness &h = Harness::create();
    h.impl().setProxySettings(httpProxy.url("http"), "", "");   // http://[::1]:port
    auto r = h.start(std::make_shared<FakeRequest>(kApiHost, 443));
    ASSERT_TRUE(h.waitFinished(r));
    EXPECT_EQ(httpProxy.records(), std::vector<std::string>{"CONNECT " + kApiHost + ":443 HTTP/1.1"});

    h.impl().setProxySettings(socksProxy.url("socks5h"), "", "");
    auto r2 = h.start(std::make_shared<FakeRequest>(kApiHost, 443));
    ASSERT_TRUE(h.waitFinished(r2));
    EXPECT_EQ(socksProxy.records(), std::vector<std::string>{"domain " + kApiHost});
    EXPECT_TRUE(h.resolver().lookups().empty());
}

TEST_F(ProxiedRequests, InheritedProxyEnvironmentIsNotUsedForTheProxiedPath)
{
    // the configured proxy wins over an inherited HTTPS_PROXY
    FakeServer configured(FakeServer::Kind::kHttpProxy);
    FakeServer inherited(FakeServer::Kind::kHttpProxy);
    ::setenv("HTTPS_PROXY", inherited.url("http").c_str(), 1);
    ::setenv("https_proxy", inherited.url("http").c_str(), 1);
    Harness &h = Harness::create();
    h.impl().setProxySettings(configured.url("http"), "", "");
    auto r = h.start(std::make_shared<FakeRequest>(kApiHost, 443));
    ASSERT_TRUE(h.waitFinished(r));
    EXPECT_EQ(configured.records().size(), 1u);
    EXPECT_TRUE(inherited.records().empty());
}

TEST_F(ProxiedRequests, HttpManagerStartAndStopNeverHangs)
{
    // ~CurlNetworkManager could miss its own wake-up and hang in join(); now it cannot.
    std::mutex mutex;
    std::condition_variable cv;
    bool done = false;
    std::thread worker([&] {
        for (int i = 0; i < 20000; ++i) {
            boost::asio::io_context io;
            FakeResolver resolver;
            HttpNetworkManager_impl impl(io, &resolver);
            EXPECT_TRUE(impl.init());
        }
        std::lock_guard<std::mutex> lock(mutex);
        done = true;
        cv.notify_all();
    });
    std::unique_lock<std::mutex> lock(mutex);
    if (!cv.wait_for(lock, std::chrono::seconds(90), [&] { return done; })) {
        fprintf(stderr, "HANG: 20000 HTTP manager start/stop cycles did not finish within 90 s\n");
        std::_Exit(1);
    }
    lock.unlock();
    worker.join();
}

namespace {
// A loopback port nothing listens on (bound, then released).
std::uint16_t closedPort()
{
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ::bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr));
    socklen_t len = sizeof(addr);
    ::getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len);
    ::close(fd);
    return ntohs(addr.sin_port);
}
} // namespace

TEST_F(ProxiedRequests, CompletionReportsCurlsOwnResult)
{
    // The result is copied from curl's message before the handle is removed (the message does not
    // survive the removal). Several requests failing in the same transfer step each report it.
    const std::uint16_t port = closedPort();
    Harness &h = Harness::create();
    std::vector<std::shared_ptr<Result>> results;
    for (int i = 0; i < 5; ++i) {
        auto request = std::make_shared<FakeRequest>(kApiHost, port, "http");
        request->setOverrideIp("127.0.0.1");   // straight to curl, all in one go
        results.push_back(h.start(request));
    }
    const std::string refused = curl_easy_strerror(CURLE_COULDNT_CONNECT);
    for (auto &r : results) {
        ASSERT_TRUE(h.waitFinished(r));
        ASSERT_TRUE(r->error);
        EXPECT_FALSE(r->error->isSuccess());
        EXPECT_TRUE(r->error->isCurlError());
        EXPECT_NE(r->error->toString().find(refused), std::string::npos) << r->error->toString();
    }
}

// ---------------------------------------------------------------------------------------------
// Proxy transitions with the real resolver: two fake DNS servers count the queries they receive
// (127.0.0.77 = the tunnel's DNS, 127.0.0.78 = the disconnected state's). Need root for port 53.
// ---------------------------------------------------------------------------------------------

namespace {

using wsnet_test::FakeDnsServer;

const std::string kApiA = "a.api.example.test";
const std::string kApiB = "b.api.example.test";
const std::string kUnrelated = "unrelated.example.test";

// The real HTTP stack on the real resolver; the test runs the event loop.
struct RealDnsRig {
    boost::asio::io_context io;
    wsnet::DnsResolver_cares resolver;
    std::unique_ptr<HttpNetworkManager_impl> impl;
    std::uint64_t nextId = 1;
    // Installs curl test hooks before curl's worker starts (see Harness::create). Resolver hooks are set
    // on `resolver` before init(), which starts the resolver's worker.
    std::function<void(HttpNetworkManager_impl &)> beforeCurlInit;

    bool init(const std::string &dnsServer)
    {
        if (!resolver.init())
            return false;
        resolver.setDnsServers({dnsServer});
        impl = std::make_unique<HttpNetworkManager_impl>(io, &resolver);
        if (beforeCurlInit)
            beforeCurlInit(*impl);
        return impl->init();
    }

    // onFinished runs inside the completion callback (e.g. a slow caller)
    std::shared_ptr<Result> start(const std::shared_ptr<WSNetHttpRequest> &request, std::function<void()> onFinished = nullptr)
    {
        auto result = std::make_shared<Result>();
        auto callbacks = std::make_shared<HttpNetworkManagerCallbacks>(
            [result, onFinished](std::uint64_t, std::uint32_t, std::shared_ptr<WSNetRequestError> error, const std::string &) {
                result->finished = true;
                result->error = error;
                if (onFinished)
                    onFinished();
            },
            nullptr, nullptr);
        impl->executeRequest(request, nextId++, callbacks);
        return result;
    }

    // What the public HttpNetworkManager::setProxySettings() does, called from the engine's thread.
    void setProxyFromEngine(const std::string &address)
    {
#ifdef WSNET_TEST_OLD_WRAPPER
        // Only for building these tests against the patch before the fix (to show them failing there):
        // the whole transition was posted to the event loop.
        boost::asio::post(io, [this, address] { impl->setProxySettings(address, "", ""); });
#else
        impl->setProxySettingsFromCaller(address, "", "");
#endif
    }

    bool pumpUntil(const std::function<bool()> &done, std::chrono::milliseconds timeout = 8000ms)
    {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (std::chrono::steady_clock::now() < deadline) {
            io.restart();
            io.run_for(20ms);
            if (done())
                return true;
            std::this_thread::sleep_for(2ms);
        }
        return false;
    }
    void pump(std::chrono::milliseconds duration)
    {
        pumpUntil([] { return false; }, duration);
    }
};

// Owned by its callback too, so a late callback (e.g. while a resolver is destroyed) never outlives it.
struct Lookup : std::enable_shared_from_this<Lookup> {
    std::mutex mutex;
    int delivered = 0;
    bool success = false;
    WSNetDnsResolverCallback callback()
    {
        auto self = shared_from_this();
        return [self](std::uint64_t, const std::string &, std::shared_ptr<WSNetDnsRequestResult> result) {
            std::lock_guard<std::mutex> lock(self->mutex);
            ++self->delivered;
            self->success = result->error()->isSuccess();
        };
    }
    int count()
    {
        std::lock_guard<std::mutex> lock(mutex);
        return delivered;
    }
    bool ok()
    {
        std::lock_guard<std::mutex> lock(mutex);
        return success;
    }
};

int countOf(const std::vector<std::string> &v, const std::string &needle)
{
    int n = 0;
    for (const auto &x : v)
        n += x.find(needle) != std::string::npos ? 1 : 0;
    return n;
}

std::shared_ptr<FakeRequest> apiRequest(const std::string &host, std::uint16_t port)
{
    return std::make_shared<FakeRequest>(host, port, "http");
}

// A rig with two API requests whose lookups are both out at `dns`. The resolver takes new lookups only
// while none is outstanding (upstream), so the second can end up queued behind the first; then the
// setup starts over. Returns null if that keeps happening.
std::unique_ptr<RealDnsRig> rigWithTwoApiLookups(FakeDnsServer &dns, std::uint16_t port, std::shared_ptr<Result> &ra,
                                                 std::shared_ptr<Result> &rb, std::function<void()> onAFinished = nullptr,
                                                 std::function<void(HttpNetworkManager_impl &)> beforeCurlInit = nullptr)
{
    for (int attempt = 0; attempt < 10; ++attempt) {
        const int a0 = dns.queriesFor(kApiA);
        const int b0 = dns.queriesFor(kApiB);
        auto rig = std::make_unique<RealDnsRig>();
        rig->beforeCurlInit = beforeCurlInit;
        if (!rig->init(dns.address()))
            return nullptr;
        ra = rig->start(apiRequest(kApiA, port), onAFinished);
        rb = rig->start(apiRequest(kApiB, port));
        if (dns.waitForQueries(kApiA, a0 + 1, 1000ms) && dns.waitForQueries(kApiB, b0 + 1, 300ms))
            return rig;
    }
    return nullptr;
}

class ProxyTransitionDns : public ProxiedRequests
{
protected:
    bool dnsServersBound()
    {
        return oldDns_.isBound() && newDns_.isBound();
    }
    FakeDnsServer oldDns_{{}, 1, 77};                      // the tunnel's DNS, gone: silent
    FakeDnsServer newDns_{{kUnrelated}, 1, 78};             // the disconnected state's DNS
};

#define REQUIRE_FAKE_DNS() \
    if (!dnsServersBound()) \
        GTEST_SKIP() << "cannot bind 127.0.0.77/78:53 (needs root or CAP_NET_BIND_SERVICE)"

} // namespace

TEST_F(ProxyTransitionDns, ResolverRestartBetweenRequestsDoesNotResendTheOtherApiLookup)
{
    // Two API requests wait for DNS answers from the tunnel's DNS; the tunnel goes down: the engine sets
    // the disconnected state's DNS servers and the proxy. The event loop's transition is held while it
    // hands the first request to curl (curl's worker is held inside a transfer step), long enough for
    // the resolver's worker to restart. The second API name must not go to the new DNS server.
    REQUIRE_FAKE_DNS();
    FakeServer direct(FakeServer::Kind::kDirect);
    FakeServer hold(FakeServer::Kind::kHold);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    std::shared_ptr<Result> ra, rb;
    auto pause = std::make_shared<Rendezvous>();   // installed before curl's worker starts, armed below
    auto rigPtr = rigWithTwoApiLookups(oldDns_, direct.port(), ra, rb, nullptr, [pause](HttpNetworkManager_impl &impl) {
        impl.curlNetworkManagerForTests().testHookBeforePerform_ = [pause] { pause->arrive(3000ms); };
    });
    ASSERT_TRUE(rigPtr);
    RealDnsRig &rig = *rigPtr;
    const int oldB = oldDns_.queriesFor(kApiB);

    auto done = std::make_shared<FakeRequest>("done.example.test", direct.port(), "http");
    done->setOverrideIp("127.0.0.1");
    auto rDone = rig.start(done);                         // completes before the transition
    ASSERT_TRUE(rig.pumpUntil([&] { return rDone->finished; }));

    auto unrelated = std::make_shared<Lookup>();
    rig.resolver.lookup(kUnrelated, 9, IpFamily::kIpv4, unrelated->callback());   // queued behind them

    // a direct request held open keeps curl's worker stepping, so it can be held inside a step
    auto held = std::make_shared<FakeRequest>("held.example.test", hold.port(), "http");
    held->setOverrideIp("127.0.0.1");
    rig.start(held);
    {
        std::lock_guard<std::mutex> lock(pause->mutex);
        pause->armed = true;
    }
    for (int i = 0; i < 300 && !pause->isReached(); ++i)
        std::this_thread::sleep_for(10ms);
    ASSERT_TRUE(pause->isReached());

    rig.resolver.setDnsServers({newDns_.address()});
    std::thread transition([&] { rig.impl->setProxySettings(proxy.url("http"), "", ""); });
    std::this_thread::sleep_for(400ms);                   // the resolver's worker wakes every 100 ms
    pause->release();
    transition.join();

    ASSERT_TRUE(rig.pumpUntil([&] { return ra->finished && rb->finished; }));
    rig.pump(500ms);
    EXPECT_EQ(newDns_.queriesFor(kApiA), 0);
    EXPECT_EQ(newDns_.queriesFor(kApiB), 0);
    EXPECT_EQ(oldDns_.queriesFor(kApiB), oldB);           // not retried there either
    const auto records = proxy.records();
    EXPECT_EQ(countOf(records, kApiA + ":"), 1);
    EXPECT_EQ(countOf(records, kApiB + ":"), 1);
    EXPECT_EQ(countOf(records, "done.example.test"), 0);   // a finished request is not replayed
    EXPECT_EQ(direct.records().size(), 1u);
    ASSERT_TRUE(rig.pumpUntil([&] { return unrelated->count() > 0; }, 3000ms));
    EXPECT_TRUE(unrelated->ok());                          // an unrelated lookup still completes
    EXPECT_EQ(unrelated->count(), 1);
}

TEST_F(ProxyTransitionDns, RefusalWithASlowCallerDoesNotResendTheOtherApiLookup)
{
    // The same with a refusal (invalid proxy settings): the first refused request's caller is slow, so
    // the resolver's worker restarts before the second request is handled.
    REQUIRE_FAKE_DNS();
    FakeServer direct(FakeServer::Kind::kDirect);
    std::shared_ptr<Result> ra, rb;
    auto rigPtr = rigWithTwoApiLookups(oldDns_, direct.port(), ra, rb, [] { std::this_thread::sleep_for(400ms); });
    ASSERT_TRUE(rigPtr);
    RealDnsRig &rig = *rigPtr;
    auto unrelated = std::make_shared<Lookup>();
    rig.resolver.lookup(kUnrelated, 9, IpFamily::kIpv4, unrelated->callback());   // queued behind them

    rig.resolver.setDnsServers({newDns_.address()});
    rig.impl->setProxySettings("blocked:invalid-proxy-settings", "", "");
    EXPECT_TRUE(ra->finished);
    EXPECT_TRUE(rb->finished);
    ASSERT_TRUE(ra->error && rb->error);
    EXPECT_FALSE(ra->error->isSuccess());
    EXPECT_FALSE(rb->error->isSuccess());
    rig.pump(500ms);
    EXPECT_EQ(newDns_.queriesFor(kApiA), 0);
    EXPECT_EQ(newDns_.queriesFor(kApiB), 0);
    EXPECT_TRUE(direct.records().empty());
    ASSERT_TRUE(rig.pumpUntil([&] { return unrelated->count() > 0; }, 3000ms));
    EXPECT_TRUE(unrelated->ok());
}

TEST_F(ProxyTransitionDns, QueuedApiLookupsAreNotSubmittedToTheNewServer)
{
    // The API lookups are still queued in the resolver (behind an outstanding lookup, which keeps the
    // queue waiting) when the transition starts. The outstanding lookup completes while the transition
    // is held between the first and the second request: the queue is then taken, with the new servers.
    REQUIRE_FAKE_DNS();
    FakeDnsServer oldAnswering({kUnrelated}, 1, 79);       // this time the old server answers the other name
    if (!oldAnswering.isBound())
        GTEST_SKIP() << "cannot bind 127.0.0.79:53";
    FakeServer direct(FakeServer::Kind::kDirect);
    FakeServer hold(FakeServer::Kind::kHold);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    RealDnsRig rig;
    // hooks installed before the workers start (rig.init), armed below
    auto dnsPause = std::make_shared<Rendezvous>();
    rig.resolver.testHookAfterPoll_ = [dnsPause] { dnsPause->arrive(5000ms); };
    auto curlPause = std::make_shared<Rendezvous>();
    rig.beforeCurlInit = [curlPause](HttpNetworkManager_impl &impl) {
        impl.curlNetworkManagerForTests().testHookBeforePerform_ = [curlPause] { curlPause->arrive(5000ms); };
    };
    ASSERT_TRUE(rig.init(oldAnswering.address()));

    // hold the resolver's worker after its first poll for the other lookup, before it processes the answer
    {
        std::lock_guard<std::mutex> lock(dnsPause->mutex);
        dnsPause->armed = true;
    }
    auto unrelated = std::make_shared<Lookup>();
    rig.resolver.lookup(kUnrelated, 9, IpFamily::kIpv4, unrelated->callback());
    for (int i = 0; i < 300 && !dnsPause->isReached(); ++i)
        std::this_thread::sleep_for(10ms);
    ASSERT_TRUE(dnsPause->isReached());

    auto ra = rig.start(apiRequest(kApiA, direct.port()));   // queued: the worker is held
    auto rb = rig.start(apiRequest(kApiB, direct.port()));

    auto held = std::make_shared<FakeRequest>("held.example.test", hold.port(), "http");
    held->setOverrideIp("127.0.0.1");
    rig.start(held);
    {
        std::lock_guard<std::mutex> lock(curlPause->mutex);
        curlPause->armed = true;
    }
    for (int i = 0; i < 300 && !curlPause->isReached(); ++i)
        std::this_thread::sleep_for(10ms);
    ASSERT_TRUE(curlPause->isReached());

    rig.resolver.setDnsServers({newDns_.address()});
    std::thread transition([&] { rig.impl->setProxySettings(proxy.url("http"), "", ""); });
    std::this_thread::sleep_for(100ms);
    dnsPause->release();                                   // the other lookup completes, the queue is taken
    std::this_thread::sleep_for(400ms);
    curlPause->release();
    transition.join();

    ASSERT_TRUE(rig.pumpUntil([&] { return ra->finished && rb->finished; }));
    rig.pump(500ms);
    EXPECT_EQ(newDns_.queriesFor(kApiA) + oldAnswering.queriesFor(kApiA), 0);
    EXPECT_EQ(newDns_.queriesFor(kApiB) + oldAnswering.queriesFor(kApiB), 0);
    EXPECT_EQ(countOf(proxy.records(), kApiA + ":"), 1);
    EXPECT_EQ(countOf(proxy.records(), kApiB + ":"), 1);
    EXPECT_EQ(unrelated->count(), 1);
    EXPECT_TRUE(unrelated->ok());
}

TEST_F(ProxyTransitionDns, RequestQueuedBeforeTheProxyChangeUsesNoDnsAtTheNewServer)
{
    // Engine order: the engine posts a request, then sets the proxy and the disconnected state's DNS
    // servers; the event loop is busy (a slow task) and runs the request only afterwards. The request
    // must not be resolved at the new DNS server: it goes through the proxy.
    REQUIRE_FAKE_DNS();
    FakeServer direct(FakeServer::Kind::kDirect);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    RealDnsRig rig;
    ASSERT_TRUE(rig.init(oldDns_.address()));
    std::shared_ptr<Result> ra, rb;
    boost::asio::post(rig.io, [&] { ra = rig.start(apiRequest(kApiA, direct.port())); });
    boost::asio::post(rig.io, [&] { rb = rig.start(apiRequest(kApiB, direct.port())); });
    boost::asio::post(rig.io, [] { std::this_thread::sleep_for(400ms); });   // the loop is busy
    rig.setProxyFromEngine(proxy.url("http"));
    rig.resolver.setDnsServers({newDns_.address()});
    ASSERT_TRUE(rig.pumpUntil([&] { return ra && rb && ra->finished && rb->finished; }));
    rig.pump(500ms);
    EXPECT_EQ(newDns_.queriesFor(kApiA) + oldDns_.queriesFor(kApiA), 0);
    EXPECT_EQ(newDns_.queriesFor(kApiB) + oldDns_.queriesFor(kApiB), 0);
    EXPECT_EQ(countOf(proxy.records(), kApiA + ":"), 1);
    EXPECT_EQ(countOf(proxy.records(), kApiB + ":"), 1);
    EXPECT_TRUE(direct.records().empty());
}

TEST_F(ProxyTransitionDns, EngineTransitionStopsPendingLookupsBeforeTheNewServersApply)
{
    // Engine order with pending lookups: the engine sets the proxy, then the new DNS servers, while the
    // event loop has not run the transition yet; meanwhile an unrelated lookup is cancelled (a resolver
    // restart). The pending API lookups must not be resent to the new server.
    REQUIRE_FAKE_DNS();
    FakeServer direct(FakeServer::Kind::kDirect);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    // the API lookups and two others go out together (see rigWithTwoApiLookups)
    std::unique_ptr<RealDnsRig> rigPtr;
    std::shared_ptr<Result> ra, rb;
    std::shared_ptr<Lookup> other, unrelated;
    std::shared_ptr<WSNetCancelableCallback> otherHandle;
    for (int attempt = 0; attempt < 10 && !rigPtr; ++attempt) {
        const int a0 = oldDns_.queriesFor(kApiA), b0 = oldDns_.queriesFor(kApiB);
        const int o0 = oldDns_.queriesFor("other.example.test"), u0 = oldDns_.queriesFor(kUnrelated);
        other = std::make_shared<Lookup>();
        unrelated = std::make_shared<Lookup>();
        auto candidate = std::make_unique<RealDnsRig>();
        ASSERT_TRUE(candidate->init(oldDns_.address()));
        ra = candidate->start(apiRequest(kApiA, direct.port()));
        rb = candidate->start(apiRequest(kApiB, direct.port()));
        otherHandle = candidate->resolver.lookup("other.example.test", 8, IpFamily::kIpv4, other->callback());
        candidate->resolver.lookup(kUnrelated, 9, IpFamily::kIpv4, unrelated->callback());
        if (oldDns_.waitForQueries(kApiA, a0 + 1, 1000ms) && oldDns_.waitForQueries(kApiB, b0 + 1, 300ms) &&
            oldDns_.waitForQueries("other.example.test", o0 + 1, 300ms) && oldDns_.waitForQueries(kUnrelated, u0 + 1, 300ms))
            rigPtr = std::move(candidate);
    }
    ASSERT_TRUE(rigPtr);
    RealDnsRig &rig = *rigPtr;

    rig.setProxyFromEngine(proxy.url("http"));
    rig.resolver.setDnsServers({newDns_.address()});
    otherHandle->cancel();                                  // a restart, before the event loop runs
    std::this_thread::sleep_for(500ms);
    EXPECT_EQ(newDns_.queriesFor(kApiA), 0);
    EXPECT_EQ(newDns_.queriesFor(kApiB), 0);
    EXPECT_EQ(newDns_.queriesFor("other.example.test"), 0);

    ASSERT_TRUE(rig.pumpUntil([&] { return ra->finished && rb->finished; }));
    rig.pump(300ms);
    EXPECT_EQ(newDns_.queriesFor(kApiA), 0);
    EXPECT_EQ(newDns_.queriesFor(kApiB), 0);
    EXPECT_EQ(countOf(proxy.records(), kApiA + ":"), 1);
    EXPECT_EQ(countOf(proxy.records(), kApiB + ":"), 1);
    EXPECT_TRUE(direct.records().empty());
    ASSERT_TRUE(rig.pumpUntil([&] { return unrelated->count() > 0; }, 3000ms));
    EXPECT_TRUE(unrelated->ok());                            // restarted to the new server and answered
    EXPECT_EQ(other->count(), 0);
}

#ifndef WSNET_TEST_OLD_WRAPPER   // uses a hook added with the fix
TEST_F(ProxyTransitionDns, ProxyFromTheEngineWhileARequestTakesItsDecision)
{
    // The event loop is inside executeRequest(), between taking the "no proxy" decision and starting the
    // lookup, when the engine sets the proxy and then the new DNS servers. The lookup must not reach the
    // new server: setting the proxy waits for executeRequest() to hand its lookup over, then cancels it.
    REQUIRE_FAKE_DNS();
    FakeServer direct(FakeServer::Kind::kDirect);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    RealDnsRig rig;
    ASSERT_TRUE(rig.init(oldDns_.address()));
    auto pause = std::make_shared<Rendezvous>();
    rig.impl->testHookBeforeLocalLookup_ = [pause] { pause->arrive(5000ms); };
    {
        std::lock_guard<std::mutex> lock(pause->mutex);
        pause->armed = true;
    }
    std::shared_ptr<Result> ra;
    std::thread loop([&] { ra = rig.start(apiRequest(kApiA, direct.port())); });
    for (int i = 0; i < 300 && !pause->isReached(); ++i)
        std::this_thread::sleep_for(10ms);
    ASSERT_TRUE(pause->isReached());
    std::atomic<bool> engineDone{false};
    std::thread engine([&] {
        rig.setProxyFromEngine(proxy.url("http"));
        rig.resolver.setDnsServers({newDns_.address()});
        engineDone = true;
    });
    std::this_thread::sleep_for(300ms);
    EXPECT_FALSE(engineDone) << "the proxy was set while a request was taking its decision";
    pause->release();
    loop.join();
    engine.join();
    ASSERT_TRUE(rig.pumpUntil([&] { return ra && ra->finished; }));
    rig.pump(500ms);
    EXPECT_EQ(newDns_.queriesFor(kApiA), 0);
    EXPECT_EQ(countOf(proxy.records(), kApiA + ":"), 1);
    EXPECT_TRUE(direct.records().empty());
}
#endif

TEST_F(ProxyTransitionDns, ProxyThenNoProxyCloseTogetherLeavesNoRequestStuck)
{
    // setProxySettings() twice in a row (proxy, then none) before the event loop runs: the requests
    // that were waiting for DNS are sent once through the proxy of the first call; none is left waiting.
    REQUIRE_FAKE_DNS();
    FakeServer direct(FakeServer::Kind::kDirect);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    std::shared_ptr<Result> ra, rb;
    auto rigPtr = rigWithTwoApiLookups(oldDns_, direct.port(), ra, rb);
    ASSERT_TRUE(rigPtr);
    RealDnsRig &rig = *rigPtr;
    rig.setProxyFromEngine(proxy.url("http"));
    rig.setProxyFromEngine("");
    ASSERT_TRUE(rig.pumpUntil([&] { return ra->finished && rb->finished; }, 3000ms));   // before any DNS timeout
    rig.pump(300ms);
    EXPECT_EQ(countOf(proxy.records(), kApiA + ":"), 1);
    EXPECT_EQ(countOf(proxy.records(), kApiB + ":"), 1);
    EXPECT_TRUE(direct.records().empty());
}

TEST_F(ProxyTransitionDns, DestroyedDuringATransitionDoesNotHang)
{
    // The proxy is set from the engine's thread while lookups are pending and an answer is arriving;
    // the HTTP manager and the resolver are destroyed before the event loop runs the transition.
    REQUIRE_FAKE_DNS();
    FakeServer direct(FakeServer::Kind::kDirect);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    for (int round = 0; round < 20; ++round) {
        auto rig = std::make_unique<RealDnsRig>();
        ASSERT_TRUE(rig->init(newDns_.address()));
        rig->start(apiRequest(kApiA, direct.port()));
        rig->start(apiRequest(kApiB, direct.port()));
        auto unrelated = std::make_shared<Lookup>();
        rig->resolver.lookup(kUnrelated, 9, IpFamily::kIpv4, unrelated->callback());   // answered at once
        rig->setProxyFromEngine(proxy.url("http"));
        std::atomic<bool> finished{false};
        std::thread destroyer([&] {
            rig.reset();
            finished = true;
        });
        for (int i = 0; i < 1000 && !finished; ++i)
            std::this_thread::sleep_for(10ms);
        if (!finished) {
            std::fprintf(stderr, "HANG: destroying during a proxy transition\n");
            std::_Exit(3);
        }
        destroyer.join();
    }
}

// ---------------------------------------------------------------------------------------------
// The final hand-off to curl, with the whitelist-IPs callback blocking the event loop as the engine's
// does (engine.cpp: it waits until the engine thread has updated the firewall). The engine sets the
// proxy meanwhile; afterwards no direct connection may start.
// ---------------------------------------------------------------------------------------------

namespace {

enum class ProxyChange { kProxy, kRefusal, kProxyThenNone };

struct WhitelistLog {
    std::mutex mutex;
    std::vector<std::set<std::string>> calls;
    std::set<std::string> last()
    {
        std::lock_guard<std::mutex> lock(mutex);
        return calls.empty() ? std::set<std::string>() : calls.back();
    }
    size_t count()
    {
        std::lock_guard<std::mutex> lock(mutex);
        return calls.size();
    }
};

struct HandoffOutcome {
    bool engineCallReturnedWhileBlocked = false;
    bool finished = false;
    std::shared_ptr<WSNetRequestError> error;
    size_t directConnections = 0;
    std::vector<std::string> proxyRecords;
};

// Installs a whitelist callback that records each call and blocks (once armed) like the engine's.
std::shared_ptr<Rendezvous> installBlockingWhitelist(Harness &h, std::shared_ptr<WhitelistLog> log)
{
    auto pause = std::make_shared<Rendezvous>();
    h.impl().setWhitelistIpsCallback(std::make_shared<CancelableCallback<WSNetHttpNetworkManagerWhitelistIpsCallback>>(
        [pause, log](const std::set<std::string> &ips) {
            {
                std::lock_guard<std::mutex> lock(log->mutex);
                log->calls.push_back(ips);
            }
            pause->arrive(5000ms);
        }));
    return pause;
}

// The event loop (its own thread) starts `request`; the whitelist callback blocks it once the DNS answer
// is in; the engine (this thread) applies `change` and must return while the loop is still blocked; the
// event loop is then busy for a moment before the posted transition runs (as with other queued work).
HandoffOutcome runHandoffRace(Harness &h, std::shared_ptr<Rendezvous> pause, FakeServer &direct, FakeServer &proxy,
                              const std::shared_ptr<FakeRequest> &request, ProxyChange change)
{
    HandoffOutcome out;
    {
        std::lock_guard<std::mutex> lock(pause->mutex);
        pause->armed = true;
    }
    std::shared_ptr<Result> r;
    std::atomic<bool> started{false};
    std::thread loop([&] {
        r = h.start(request);
        started = true;
        h.waitFinished(r, 8000ms);
    });
    for (int i = 0; i < 300 && !pause->isReached(); ++i)
        std::this_thread::sleep_for(10ms);
    if (!pause->isReached()) {
        ADD_FAILURE() << "the whitelist callback was not reached";
        pause->release();
        loop.join();
        return out;
    }
    boost::asio::post(h.io(), [] { std::this_thread::sleep_for(300ms); });   // the loop is busy afterwards
    std::atomic<bool> engineDone{false};
    std::thread engine([&] {
        switch (change) {
        case ProxyChange::kProxy:
            h.impl().setProxySettingsFromCaller(proxy.url("http"), "", "");
            break;
        case ProxyChange::kRefusal:
            h.impl().setProxySettingsFromCaller("blocked:invalid-proxy-settings", "", "");
            break;
        case ProxyChange::kProxyThenNone:
            h.impl().setProxySettingsFromCaller(proxy.url("http"), "", "");
            h.impl().setProxySettingsFromCaller("", "", "");
            break;
        }
        engineDone = true;
    });
    for (int i = 0; i < 300 && !engineDone; ++i)
        std::this_thread::sleep_for(10ms);
    out.engineCallReturnedWhileBlocked = engineDone;
    pause->release();
    engine.join();
    loop.join();
    h.pumpWithoutDns(500ms);
    out.finished = r && r->finished;
    out.error = r ? r->error : nullptr;
    out.directConnections = direct.records().size();
    out.proxyRecords = proxy.records();
    return out;
}

std::shared_ptr<FakeRequest> whitelistedRequest(std::uint16_t port)
{
    auto request = std::make_shared<FakeRequest>(kApiHost, port, "http");
    request->setIsWhiteListIps(true);
    return request;
}

void expectThroughProxyOnly(const HandoffOutcome &out)
{
    EXPECT_TRUE(out.engineCallReturnedWhileBlocked) << "setProxySettings() waited for the event loop";
    EXPECT_TRUE(out.finished);
    EXPECT_EQ(out.directConnections, 0u) << "a direct connection started after setProxySettings() returned";
    ASSERT_EQ(out.proxyRecords.size(), 1u);
    EXPECT_NE(out.proxyRecords[0].find(kApiHost), std::string::npos);
}

} // namespace

TEST_F(ProxiedRequests, HandoffAfterTheWhitelistCallbackFollowsAProxySetMeanwhile)
{
    FakeServer direct(FakeServer::Kind::kDirect);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    Harness &h = Harness::create();
    auto log = std::make_shared<WhitelistLog>();
    auto pause = installBlockingWhitelist(h, log);
    expectThroughProxyOnly(runHandoffRace(h, pause, direct, proxy, whitelistedRequest(direct.port()), ProxyChange::kProxy));
}

TEST_F(ProxiedRequests, HandoffAfterTheWhitelistCallbackIsRefusedByInvalidSettingsSetMeanwhile)
{
    FakeServer direct(FakeServer::Kind::kDirect);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    Harness &h = Harness::create();
    auto log = std::make_shared<WhitelistLog>();
    auto pause = installBlockingWhitelist(h, log);
    const HandoffOutcome out = runHandoffRace(h, pause, direct, proxy, whitelistedRequest(direct.port()), ProxyChange::kRefusal);
    EXPECT_TRUE(out.engineCallReturnedWhileBlocked);
    EXPECT_TRUE(out.finished);
    ASSERT_TRUE(out.error);
    EXPECT_FALSE(out.error->isSuccess());
    EXPECT_EQ(out.directConnections, 0u);
    EXPECT_TRUE(out.proxyRecords.empty());
}

TEST_F(ProxiedRequests, HandoffAfterTheWhitelistCallbackWithProxyThenNoneGoesThroughTheProxy)
{
    // The second call restores "no proxy" before the event loop runs either transition: reading the
    // current proxy again would see "none"; the request decided before the proxy still must not go direct.
    FakeServer direct(FakeServer::Kind::kDirect);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    Harness &h = Harness::create();
    auto log = std::make_shared<WhitelistLog>();
    auto pause = installBlockingWhitelist(h, log);
    expectThroughProxyOnly(runHandoffRace(h, pause, direct, proxy, whitelistedRequest(direct.port()), ProxyChange::kProxyThenNone));
}

TEST_F(ProxiedRequests, HandoffWithACachedDnsAnswerFollowsAProxySetMeanwhile)
{
    FakeServer direct(FakeServer::Kind::kDirect);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    Harness &h = Harness::create();
    auto log = std::make_shared<WhitelistLog>();
    auto pause = installBlockingWhitelist(h, log);
    // fill the DNS cache (not whitelisted, so the cached request's IP is new to the whitelist)
    auto warm = std::make_shared<FakeRequest>(kApiHost, direct.port(), "http");
    warm->setUseDnsCache(true);
    auto rWarm = h.start(warm);
    ASSERT_TRUE(h.waitFinished(rWarm));
    const size_t directBefore = direct.records().size();
    auto request = whitelistedRequest(direct.port());
    request->setUseDnsCache(true);
    HandoffOutcome out = runHandoffRace(h, pause, direct, proxy, request, ProxyChange::kProxy);
    EXPECT_EQ(h.resolver().lookups().size(), 1u);           // the second request was answered from the cache
    out.directConnections -= directBefore;
    expectThroughProxyOnly(out);
}

TEST_F(ProxiedRequests, HandoffWithAnOverrideIpFollowsAProxySetMeanwhile)
{
    FakeServer direct(FakeServer::Kind::kDirect);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    Harness &h = Harness::create();
    auto log = std::make_shared<WhitelistLog>();
    auto pause = installBlockingWhitelist(h, log);
    auto request = whitelistedRequest(direct.port());
    request->setOverrideIp("127.0.0.1");
    expectThroughProxyOnly(runHandoffRace(h, pause, direct, proxy, request, ProxyChange::kProxy));
    EXPECT_TRUE(h.resolver().lookups().empty());
}

TEST_F(ProxiedRequests, ObsoleteDirectHandoffRemovesOnlyTheWhitelistEntriesItAdded)
{
    // An earlier request whitelisted 127.0.0.1 (shared, kept); this one's answer adds 127.0.0.2, which is
    // only there for its direct connection: once it goes through the proxy instead, that entry goes.
    FakeServer direct(FakeServer::Kind::kDirect);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    Harness &h = Harness::create();
    auto log = std::make_shared<WhitelistLog>();
    auto pause = installBlockingWhitelist(h, log);
    auto first = whitelistedRequest(direct.port());
    auto rFirst = h.start(first);
    ASSERT_TRUE(h.waitFinished(rFirst));                  // not armed yet: the callback does not block
    ASSERT_EQ(log->last(), (std::set<std::string>{"127.0.0.1"}));
    const size_t directBefore = direct.records().size();
    h.resolver().setAnswer({"127.0.0.1", "127.0.0.2"});
    HandoffOutcome out = runHandoffRace(h, pause, direct, proxy, whitelistedRequest(direct.port()), ProxyChange::kProxy);
    out.directConnections -= directBefore;
    expectThroughProxyOnly(out);
    EXPECT_EQ(log->last(), (std::set<std::string>{"127.0.0.1"}));
}

TEST_F(ProxiedRequests, OlderPostedTransitionLeavesRequestsOfANewerDecisionAlone)
{
    // proxy, then none, from the engine; a request then starts under "none" before the event loop runs
    // the first (proxy) transition: that transition must not move it to the proxy.
    FakeServer direct(FakeServer::Kind::kDirect);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    Harness &h = Harness::create();
    h.impl().setProxySettingsFromCaller(proxy.url("http"), "", "");
    h.impl().setProxySettingsFromCaller("", "", "");
    auto r = h.start(std::make_shared<FakeRequest>(kApiHost, direct.port(), "http"));
    EXPECT_EQ(h.resolver().lookups().size(), 1u);        // "none": resolved locally
    ASSERT_TRUE(h.waitFinished(r));
    EXPECT_EQ(direct.records().size(), 1u);
    EXPECT_TRUE(proxy.records().empty());
}

TEST_F(ProxiedRequests, EngineProxyKeepsFinishedResultsAndStopsDispatchedDirectRequestsWithoutReplay)
{
    // A finished request is not replayed; a direct request already in curl is stopped (its caller
    // retries) and not resent through the proxy.
    FakeServer direct(FakeServer::Kind::kDirect);
    FakeServer hold(FakeServer::Kind::kHold);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    Harness &h = Harness::create();
    auto done = std::make_shared<FakeRequest>("done.example.test", direct.port(), "http");
    done->setOverrideIp("127.0.0.1");
    auto rDone = h.start(done);
    ASSERT_TRUE(h.waitFinished(rDone));
    auto held = std::make_shared<FakeRequest>("held.example.test", hold.port(), "http");
    held->setOverrideIp("127.0.0.1");
    auto rHeld = h.start(held);
    ASSERT_TRUE(h.pumpWithoutDnsUntil([&] { return hold.records().size() == 1; }));
    h.impl().setProxySettingsFromCaller(proxy.url("http"), "", "");
    ASSERT_TRUE(h.pumpWithoutDnsUntil([&] { return rHeld->finished; }));
    h.pumpWithoutDns(300ms);
    ASSERT_TRUE(rHeld->error);
    EXPECT_FALSE(rHeld->error->isSuccess());
    EXPECT_EQ(hold.records().size(), 1u);
    EXPECT_EQ(direct.records().size(), 1u);
    EXPECT_TRUE(proxy.records().empty());
}

TEST_F(ProxiedRequests, EngineProxyWaitsForAHandoffToCurlUnderWay)
{
    // The event loop is in the final hand-off of a direct request (decision checked, curl busy: its
    // worker is held inside a transfer step) when the engine sets the proxy. The engine's call waits for
    // that hand-off, so the request is registered with curl before the proxy is in force, and its
    // transition then stops it. (Were the check and the hand-off not under one lock, the call could
    // return in between and the request would go to curl afterwards.)
    FakeServer direct(FakeServer::Kind::kDirect);
    FakeServer hold(FakeServer::Kind::kHold);
    FakeServer proxy(FakeServer::Kind::kHttpProxy);
    auto pause = std::make_shared<Rendezvous>();
    Harness &h = Harness::create([pause](HttpNetworkManager_impl &impl) {
        impl.curlNetworkManagerForTests().testHookBeforePerform_ = [pause] { pause->arrive(5000ms); };
    });
    auto held = std::make_shared<FakeRequest>("held.example.test", hold.port(), "http");
    held->setOverrideIp("127.0.0.1");
    h.start(held);                                         // keeps curl's worker stepping
    {
        std::lock_guard<std::mutex> lock(pause->mutex);
        pause->armed = true;
    }
    for (int i = 0; i < 300 && !pause->isReached(); ++i)
        std::this_thread::sleep_for(10ms);
    ASSERT_TRUE(pause->isReached());

    auto request = std::make_shared<FakeRequest>(kApiHost, direct.port(), "http");
    request->setOverrideIp("127.0.0.1");
    std::shared_ptr<Result> r;
    std::thread loop([&] { r = h.start(request); });       // waits in the hand-off for curl's mutex
    std::this_thread::sleep_for(200ms);
    std::atomic<bool> engineDone{false};
    std::thread engine([&] {
        h.impl().setProxySettingsFromCaller(proxy.url("http"), "", "");
        engineDone = true;
    });
    std::this_thread::sleep_for(300ms);
    EXPECT_FALSE(engineDone) << "the proxy came into force between the check and the hand-off";
    pause->release();
    loop.join();
    engine.join();
    ASSERT_TRUE(h.pumpWithoutDnsUntil([&] { return r && r->finished; }));
    h.pumpWithoutDns(200ms);
    EXPECT_TRUE(proxy.records().empty() || countOf(proxy.records(), kApiHost) == 0);   // not resent by wsnet
}
