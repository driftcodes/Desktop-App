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
        for (auto &p : pending)
            p.callback(p.id, p.hostname, std::make_shared<FakeDnsResult>(std::vector<std::string>{"127.0.0.1"}));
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
    void setUseDnsCache(bool) override {}
    bool isUseDnsCache() const override { return false; }
    void addHttpHeader(const std::string &) override {}
    std::vector<std::string> httpHeaders() const override { return {}; }
    void setIgnoreSslErrors(bool) override {}
    bool isIgnoreSslErrors() const override { return true; }
    void setRemoveFromWhitelistIpsAfterFinish(bool) override {}
    bool isRemoveFromWhitelistIpsAfterFinish() const override { return false; }
    void setEchConfig(const std::string &) override {}
    std::string echConfig() const override { return {}; }
    void setSniDomain(const std::string &sniDomain) override { sniDomain_ = sniDomain; }
    std::string sniDomain() const override { return sniDomain_; }
    std::string sniUrl() const override { return makeUrl(sniDomain_.empty() ? hostname_ : sniDomain_); }
    void setExtraTLSPadding(bool) override {}
    bool isExtraTLSPadding() const override { return false; }
    void setOverrideIp(const std::string &ip) override { overrideIp_ = ip; }
    std::string overrideIp() const override { return overrideIp_; }
    void setIsWhiteListIps(bool) override {}
    bool isWhiteListIps() const override { return false; }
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
    static Harness &create() { return *new Harness(); }

private:
    Harness() : impl_(io_, &resolver_)
    {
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
struct SocketLog {
    std::mutex mutex;
    std::set<int> open;
    std::vector<std::chrono::steady_clock::time_point> created;
    std::shared_ptr<CancelableCallback<WSNetHttpNetworkManagerWhitelistSocketsCallback>> callback()
    {
        return std::make_shared<CancelableCallback<WSNetHttpNetworkManagerWhitelistSocketsCallback>>(
            [this](const std::set<int> &sockets) {
                std::lock_guard<std::mutex> lock(mutex);
                for (int s : sockets) {
                    if (!open.count(s))
                        created.push_back(std::chrono::steady_clock::now());
                }
                open = sockets;
            });
    }
    size_t count()
    {
        std::lock_guard<std::mutex> lock(mutex);
        return created.size();
    }
    size_t createdAfter(std::chrono::steady_clock::time_point t)
    {
        std::lock_guard<std::mutex> lock(mutex);
        size_t n = 0;
        for (auto c : created)
            n += c > t ? 1 : 0;
        return n;
    }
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
    Harness &h = Harness::create();
    SocketLog sockets;
    h.impl().setWhitelistSocketsCallback(sockets.callback());
    Rendezvous window;
    h.impl().curlNetworkManagerForTests().testHookBeforePerform_ = [&] { window.arrive(500ms); };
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
    Harness &h = Harness::create();
    SocketLog sockets;
    h.impl().setWhitelistSocketsCallback(sockets.callback());
    Rendezvous start;
    h.impl().curlNetworkManagerForTests().testHookIterationStart_ = [&] { start.arrive(3000ms); };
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
    int completions = 0;
    std::shared_ptr<WSNetRequestError> error;
    auto callbacks = std::make_shared<HttpNetworkManagerCallbacks>(
        [&](std::uint64_t, std::uint32_t, std::shared_ptr<WSNetRequestError> e, const std::string &) {
            ++completions;
            error = e;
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
    EXPECT_EQ(completions, 0);
    h.pumpWithoutDns(300ms);
    EXPECT_EQ(completions, 1);
    ASSERT_TRUE(error);
    EXPECT_NE(error->toString(), RequestError::createProxyChanged()->toString());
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
