// Build #43: the first login or signup on a new installation, through a proxy.
//
// The real wsnet from the login down to the socket: ApiResourcesManager, ServerAPI, FailoverProbeExecutor,
// HttpNetworkManager and libcurl (cmake/wsnet-patches applied), with the engine's decisions about them
// (login_proxy). Its proxy is a TCP-only one of its own on 127.0.0.1, HTTP CONNECT or SOCKS5 by host name,
// which answers as the API behind it and forwards nothing. Every local DNS lookup is counted (and answered
// with an error): a request that left the proxy would need one.
//
// Nothing is saved before a test: no session, no known server.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <openssl/ssl.h>
#include <spdlog/sinks/null_sink.h>
#include <spdlog/spdlog.h>

#include <cmrc/cmrc.hpp>

#include "WSNetAdvancedParameters.h"
#include "api/serverapi/serverapi.h"
#include "apiresourcesmanager/apiresourcesmanager.h"
#include "failover/ifailovercontainer.h"
#include "httpnetworkmanager/httpnetworkmanager.h"
#include "utils/persistentsettings.h"
#include "utils/requesterror.h"
#include "utils/wsnet_logger.h"

#include "engine/loginproxypolicy.h"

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

} // namespace

#include "test_certificate.h"

namespace {

using tcp = boost::asio::ip::tcp;

// The proxy and, inside its tunnels, the API.
class ProxyWithApi
{
public:
    // port 0: any free one
    explicit ProxyWithApi(const Certificate &c, unsigned short port = 0) : acceptor_(io_)
    {
        ctx_ = SSL_CTX_new(TLS_server_method());
        SSL_CTX_use_certificate(ctx_, c.cert);
        SSL_CTX_use_PrivateKey(ctx_, c.key);
        acceptor_.open(tcp::v4());
        acceptor_.bind({boost::asio::ip::address_v4::loopback(), port});
        acceptor_.listen();
        acceptor_.non_blocking(true);
        port_ = acceptor_.local_endpoint().port();
        thread_ = std::thread([this] { run(); });
    }
    ~ProxyWithApi()
    {
        stop_ = true;
        thread_.join();
        for (auto &t : clients_) t.join();
        SSL_CTX_free(ctx_);
    }
    unsigned short port() const { return port_; }
    // The next requests whose path contains part are read, then the connection is closed without an answer.
    void dropRequests(const std::string &part) { set(dropped_, part); }
    // ... or are left without an answer until the server is destroyed (or allowed again with "").
    void holdRequests(const std::string &part) { set(held_, part); }
    int count(const std::string &part)
    {
        std::lock_guard<std::mutex> l(m_);
        int n = 0;
        for (const auto &r : requests_) n += r.find(part) != std::string::npos;
        return n;
    }
    int requests() { return count(""); }
    int tunnels() const { return tunnels_; }
    int badTargets() const { return badTargets_; }  // anything but the API's name on port 443
    void setTokenAnswer(const std::string &json) { set(tokenAnswer_, json); }
    bool waitFor(const std::string &part, int n, std::chrono::milliseconds limit = 10s)
    {
        const auto end = std::chrono::steady_clock::now() + limit;
        while (count(part) < n) {
            if (std::chrono::steady_clock::now() > end) return false;
            std::this_thread::sleep_for(5ms);
        }
        return true;
    }

private:
    void set(std::string &member, const std::string &value)
    {
        std::lock_guard<std::mutex> l(m_);
        member = value;
    }
    std::string tokenAnswer()
    {
        std::lock_guard<std::mutex> l(m_);
        return tokenAnswer_;
    }
    bool matches(const std::string &member, const std::string &request)
    {
        std::lock_guard<std::mutex> l(m_);
        return !member.empty() && request.find(member) != std::string::npos;
    }
    void run()
    {
        while (!stop_) {
            auto socket = std::make_shared<tcp::socket>(io_);
            boost::system::error_code ec;
            acceptor_.accept(*socket, ec);
            if (ec) {
                std::this_thread::sleep_for(2ms);
                continue;
            }
            socket->native_non_blocking(false, ec);
            socket->non_blocking(false, ec);
            clients_.emplace_back([this, socket] {
                boost::system::error_code e;
                try {
                    serve(*socket);
                } catch (const std::exception &) {
                }
                socket->close(e);
            });
        }
    }
    bool openTunnel(tcp::socket &s)
    {
        const auto read = [&s](size_t n) {
            std::string d(n, 0);
            boost::asio::read(s, boost::asio::buffer(d));
            return d;
        };
        std::string target;
        const std::string first = read(1);
        if (first[0] == 5) {
            read(static_cast<unsigned char>(read(1)[0]));
            boost::asio::write(s, boost::asio::buffer(std::string("\x05\x00", 2)));
            const std::string command = read(4);
            if (command[3] != 3) {  // an address: it was resolved here
                ++badTargets_;
                return false;
            }
            target = read(static_cast<unsigned char>(read(1)[0]));
            const std::string port = read(2);
            target += ":" + std::to_string(static_cast<unsigned char>(port[0]) * 256 + static_cast<unsigned char>(port[1]));
            boost::asio::write(s, boost::asio::buffer(std::string("\x05\x00\x00\x01\x7f\x00\x00\x01\x01\xbb", 10)));
        } else {
            std::string h = first;
            while (h.size() < 8192 && h.find("\r\n\r\n") == std::string::npos) h += read(1);
            if (h.find("CONNECT ") != 0) {
                ++badTargets_;
                return false;
            }
            target = h.substr(8, h.find(' ', 8) - 8);
            boost::asio::write(s, boost::asio::buffer(std::string("HTTP/1.1 200 Connection Established\r\n\r\n")));
        }
        if (target != "api.fake.test:443" && target != "api.fake2.test:443") {
            ++badTargets_;
            return false;
        }
        ++tunnels_;
        return true;
    }
    void serve(tcp::socket &socket)
    {
        if (!openTunnel(socket)) return;
        SSL *ssl = SSL_new(ctx_);
        SSL_set_fd(ssl, static_cast<int>(socket.native_handle()));
        if (SSL_accept(ssl) == 1) {
            std::string request;
            char buf[4096];
            size_t needed = std::string::npos;
            while (request.size() < needed) {
                const int n = SSL_read(ssl, buf, sizeof(buf));
                if (n <= 0) break;
                request.append(buf, static_cast<size_t>(n));
                const size_t end = request.find("\r\n\r\n");
                if (needed == std::string::npos && end != std::string::npos) {
                    const size_t at = request.find("Content-Length: ");
                    needed = end + 4 + (at < end ? std::stoul(request.substr(at + 16)) : 0);
                }
            }
            if (!request.empty()) {
                {
                    std::lock_guard<std::mutex> l(m_);
                    requests_.push_back(request);
                }
                while (!stop_ && matches(held_, request)) std::this_thread::sleep_for(2ms);
                if (!matches(dropped_, request) && !stop_) {
                    const std::string body = request.find("MyIp") != std::string::npos ? R"({"data":{"user_ip":"192.0.2.1"}})"
                                             : request.find("/AuthToken") != std::string::npos
                                                 ? tokenAnswer()
                                                 : R"({"errorCode":702,"errorMessage":"test"})";
                    const std::string answer = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " + std::to_string(body.size()) +
                                               "\r\n\r\n" + body;
                    SSL_write(ssl, answer.data(), static_cast<int>(answer.size()));
                    SSL_shutdown(ssl);
                }
            }
        }
        SSL_free(ssl);
    }

    boost::asio::io_context io_;
    tcp::acceptor acceptor_;
    SSL_CTX *ctx_ = nullptr;
    unsigned short port_ = 0;
    std::atomic<bool> stop_{false};
    std::atomic<int> tunnels_{0};
    std::atomic<int> badTargets_{0};
    std::mutex m_;
    std::string dropped_;
    std::string held_;
    std::string tokenAnswer_ = R"({"data":{"token":"test-token"}})";
    std::vector<std::string> requests_;
    std::vector<std::thread> clients_;
    std::thread thread_;
};

// A port of 127.0.0.1 nothing listens on, kept so while the object lives.
struct ClosedPort
{
    boost::asio::io_context io;
    tcp::socket socket{io};
    ClosedPort()
    {
        socket.open(tcp::v4());
        socket.bind({boost::asio::ip::address_v4::loopback(), 0});
    }
    unsigned short port() const { return socket.local_endpoint().port(); }
};

class NoAnswer : public WSNetDnsRequestResult
{
public:
    std::vector<std::string> ips() const override { return {}; }
    std::uint32_t elapsedMs() const override { return 0; }
    std::shared_ptr<WSNetRequestError> error() const override { return RequestError::createCaresTimeout(); }
};

// Counts the lookups; answers each with an error at once.
class CountingResolver : public WSNetDnsResolver
{
public:
    void setDnsServers(const std::vector<std::string> &) override {}
    std::shared_ptr<WSNetCancelableCallback> lookup(const std::string &hostname, std::uint64_t requestId, IpFamily,
                                                    WSNetDnsResolverCallback callback) override
    {
        ++lookups;
        auto c = std::make_shared<CancelableCallback<WSNetDnsResolverCallback>>(callback);
        std::lock_guard<std::mutex> l(m_);
        threads_.emplace_back([c, requestId, hostname] { c->call(requestId, hostname, std::make_shared<NoAnswer>()); });
        return c;
    }
    std::shared_ptr<WSNetDnsRequestResult> lookupBlocked(const std::string &, IpFamily) override
    {
        ++lookups;
        return std::make_shared<NoAnswer>();
    }
    ~CountingResolver()
    {
        for (auto &t : threads_) t.join();
    }
    std::atomic<int> lookups{0};

private:
    std::mutex m_;
    std::vector<std::thread> threads_;
};

// The real HTTP layer; onSent runs on wsnet's thread right after a request was handed to it (posted).
class ObservedHttp : public WSNetHttpNetworkManager
{
public:
    ObservedHttp(boost::asio::io_context &io, WSNetDnsResolver *resolver) : real_(io, resolver) { VERIFY(real_.init()); }
    std::shared_ptr<WSNetHttpRequest> createGetRequest(const std::string &u, std::uint32_t t, bool i) override { return real_.createGetRequest(u, t, i); }
    std::shared_ptr<WSNetHttpRequest> createPostRequest(const std::string &u, std::uint32_t t, const std::string &d, bool i) override { return real_.createPostRequest(u, t, d, i); }
    std::shared_ptr<WSNetHttpRequest> createPutRequest(const std::string &u, std::uint32_t t, const std::string &d, bool i) override { return real_.createPutRequest(u, t, d, i); }
    std::shared_ptr<WSNetHttpRequest> createDeleteRequest(const std::string &u, std::uint32_t t, bool i) override { return real_.createDeleteRequest(u, t, i); }
    std::shared_ptr<WSNetCancelableCallback> executeRequestEx(const std::shared_ptr<WSNetHttpRequest> &request, std::uint64_t id,
                                                              WSNetHttpNetworkManagerFinishedCallback f, WSNetHttpNetworkManagerProgressCallback p,
                                                              WSNetHttpNetworkManagerReadyDataCallback r) override
    {
        auto c = real_.executeRequestEx(request, id, f, p, r);
        if (onSent) onSent(request->url());
        return c;
    }
    void setProxySettings(const std::string &a, const std::string &u, const std::string &p) override { real_.setProxySettings(a, u, p); }
    std::shared_ptr<WSNetCancelableCallback> setWhitelistIpsCallback(WSNetHttpNetworkManagerWhitelistIpsCallback c) override { return real_.setWhitelistIpsCallback(c); }
    std::shared_ptr<WSNetCancelableCallback> setWhitelistSocketsCallback(WSNetHttpNetworkManagerWhitelistSocketsCallback c) override { return real_.setWhitelistSocketsCallback(c); }

    std::function<void(const std::string &url)> onSent;

private:
    HttpNetworkManager real_;
};

// The public build knows one server; with a second one a failed request starts a search among them.
class TestFailover : public BaseFailover
{
public:
    explicit TestFailover(int i) : BaseFailover(std::to_string(i)) {}
    bool getData(bool, std::vector<FailoverData> &data, FailoverCallback) override
    {
        data.push_back(FailoverData(uniqueId() == "0" ? "fake.test" : "fake2.test"));
        return true;
    }
    std::string name() const override { return "test"; }
};
class TestContainer : public IFailoverContainer
{
public:
    explicit TestContainer(int count) : count_(count) {}
    int count() const override { return count_; }
    std::unique_ptr<BaseFailover> first() override { return std::make_unique<TestFailover>(0); }
    std::unique_ptr<BaseFailover> next(const std::string &uid) override
    {
        const int i = std::stoi(uid) + 1;
        return i < count_ ? std::make_unique<TestFailover>(i) : nullptr;
    }
    std::unique_ptr<BaseFailover> failoverById(const std::string &uid, int *outInd) override
    {
        const int i = uid == "0" ? 0 : uid == "1" && count_ == 2 ? 1 : -1;
        if (outInd) *outInd = i;
        return i < 0 ? nullptr : std::make_unique<TestFailover>(i);
    }
    std::vector<std::string> allUids() const override { return count_ == 2 ? std::vector<std::string>{"0", "1"} : std::vector<std::string>{"0"}; }

private:
    int count_;
};

class NoAdvanced : public WSNetAdvancedParameters
{
public:
    void setAPIExtraTLSPadding(bool) override {}
    bool isAPIExtraTLSPadding() const override { return false; }
    void setIgnoreCountryOverride(bool) override {}
    bool isIgnoreCountryOverride() const override { return false; }
    void setCountryOverrideValue(const std::string &) override {}
    std::string countryOverrideValue() const override { return std::string(); }
    void setLogApiResponce(bool) override {}
    bool isLogApiResponce() const override { return false; }
    void setSuppressBridgeApiTokenRequest(bool) override {}
    bool isSuppressBridgeApiTokenRequest() const override { return false; }
};

struct Event
{
    ApiResourcesManagerNotification what;
    LoginResult result;
};

struct Rig
{
    boost::asio::io_context io;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> work{boost::asio::make_work_guard(io)};
    CountingResolver resolver;
    std::thread thread;
    std::unique_ptr<ObservedHttp> http = std::make_unique<ObservedHttp>(io, &resolver);
    TestContainer failovers;
    NoAdvanced advanced;
    PersistentSettings settings{std::string()};
    std::shared_ptr<ConnectState> connectState = std::make_shared<ConnectState>();
    std::unique_ptr<ServerAPI> api;
    std::unique_ptr<ApiResourcesManager> manager;
    login_proxy::SessionLoginRecovery recovery;
    std::mutex m;
    std::condition_variable cv;
    std::vector<Event> events;
    std::shared_ptr<WSNetCancelableCallback> callback;

    explicit Rig(int servers = 1) : failovers(servers)
    {
        api = std::make_unique<ServerAPI>(io, http.get(), &failovers, settings, &advanced, connectState);
        manager = std::make_unique<ApiResourcesManager>(io, api.get(), settings, connectState);
        callback = manager->setCallback([this](ApiResourcesManagerNotification what, LoginResult result, const std::string &) {
            std::lock_guard<std::mutex> l(m);
            events.push_back({what, result});
            cv.notify_all();
        });
        thread = std::thread([this] { io.run(); });
    }
    ~Rig()
    {
        onThread([this] { manager.reset(); api.reset(); });
        http.reset();
        work.reset();
        io.stop();
        thread.join();
    }
    void onThread(const std::function<void()> &f)
    {
        std::promise<void> done;
        boost::asio::post(io, [&] { f(); done.set_value(); });
        done.get_future().wait();
    }
    void proxy(const std::string &scheme, unsigned short port) { http->setProxySettings(scheme + "://127.0.0.1:" + std::to_string(port), "", ""); }
    void noProxy() { http->setProxySettings("", "", ""); }
    // Engine::onLoginRequestSent for a login or signup of the user's own, then the request itself.
    void token(bool isSignup = false)
    {
        const auto attempt = recovery.onLoginStarted(login_proxy::LoginKind::kCredentials, false);
        if (login_proxy::shouldRetryFailedDiscoveryBeforeSend(attempt)) api->retryFailedDiscovery();
        isSignup ? manager->authTokenSignup("user", false) : manager->authTokenLogin("user", false);
    }
    void password(bool isSignup = false)
    {
        isSignup ? manager->signup("user", "secret-password", "", "", "", "test-token", "captcha")
                 : manager->login("user", "secret-password", "123456", "test-token", "captcha");
    }
    size_t eventCount()
    {
        std::lock_guard<std::mutex> l(m);
        return events.size();
    }
    // The result of what is run by start.
    LoginResult result(const std::function<void()> &start, std::chrono::seconds limit = 25s)
    {
        const size_t before = eventCount();
        start();
        std::unique_lock<std::mutex> l(m);
        const bool isDone = cv.wait_for(l, limit, [&] { return events.size() > before; });
        VERIFY(isDone);
        return isDone ? events[before].result : LoginResult::kIncorrectJson;
    }
    // Both steps with the account the test server refuses: that answer comes from the API itself.
    void verifyReachesTheApi(ProxyWithApi &server, bool isSignup)
    {
        const int tokens = server.count("/AuthToken"), passwords = server.count("secret-password");
        VERIFY(result([&] { token(isSignup); }) == LoginResult::kSuccess);
        VERIFY(result([&] { password(isSignup); }) == LoginResult::kBadUsername);
        VERIFY(server.count("/AuthToken") == tokens + 1);
        VERIFY(server.count("secret-password") == passwords + 1);
        VERIFY(server.badTargets() == 0);
        VERIFY(resolver.lookups == 0);
    }
};

const char *const kSchemes[] = {"http", "socks5h"};

// Which tests this process runs: every g_parts-th, from g_part (all by default).
int g_part = 0, g_parts = 1, g_testIndex = 0;

template <typename F>
void test(const char *name, F f)
{
    if (g_testIndex++ % g_parts != g_part) return;
    const int start = g_failures;
    f();
    std::printf("%s %s\n", g_failures == start ? "ok  " : "FAIL", name);
    std::fflush(stdout);
}

} // namespace

int main(int argc, char **argv)
{
    if (argc == 3) {
        g_part = std::atoi(argv[1]);
        g_parts = std::max(1, std::atoi(argv[2]));
    }
    static spdlog::logger logger("wsnet", std::make_shared<spdlog::sinks::null_sink_mt>());
    g_logger = &logger;
    const Certificate good("DNS:api.fake.test,DNS:api.fake2.test");
    g_testTrustedCertificate = good.pem();

    test("a fresh login and signup through the proxy (host name, port 443, no local DNS)", [&] {
        for (const char *scheme : kSchemes) {
            for (bool isSignup : {false, true}) {
                ProxyWithApi server(good);
                Rig rig;
                rig.proxy(scheme, server.port());
                rig.verifyReachesTheApi(server, isSignup);
            }
        }
    });
    test("the proxy was not running: the next attempt works without a change of the settings", [&] {
        for (const char *scheme : kSchemes) {
            for (bool isSignup : {false, true}) {
                auto closed = std::make_unique<ClosedPort>();
                const unsigned short port = closed->port();
                Rig rig;
                rig.proxy(scheme, port);
                for (int i = 0; i < 2; ++i) {
                    VERIFY(rig.result([&] { rig.token(isSignup); }) == LoginResult::kNoApiConnectivity);
                }
                closed.reset();
                ProxyWithApi server(good, port);
                rig.verifyReachesTheApi(server, isSignup);
            }
        }
    });
    test("the proxy settings were wrong: the next attempt works with the corrected ones", [&] {
        for (const char *scheme : kSchemes) {
            for (bool isSignup : {false, true}) {
                ClosedPort closed;
                ProxyWithApi server(good);
                Rig rig;
                rig.proxy(scheme, closed.port());
                VERIFY(rig.result([&] { rig.token(isSignup); }) == LoginResult::kNoApiConnectivity);
                rig.manager->cancelLogin();
                rig.proxy(scheme, server.port());
                std::this_thread::sleep_for(100ms);
                VERIFY(server.requests() == 0);  // the change alone sends nothing
                rig.verifyReachesTheApi(server, isSignup);
            }
        }
    });
    test("an invalid proxy setting: nothing is sent, nothing is looked up", [&] {
        Rig rig;
        rig.http->setProxySettings("blocked:invalid-proxy-settings", "", "");
        VERIFY(rig.result([&] { rig.token(); }) == LoginResult::kNoApiConnectivity);
        VERIFY(rig.resolver.lookups == 0);
    });
    test("a refused certificate is reported through the proxy too, and not for a later attempt that fails otherwise", [&] {
        for (const char *scheme : kSchemes) {
            const Certificate other("DNS:other.test");
            auto server = std::make_unique<ProxyWithApi>(other);
            const unsigned short port = server->port();
            Rig rig;
            rig.proxy(scheme, port);
            VERIFY(rig.result([&] { rig.token(); }) == LoginResult::kSslError);
            VERIFY(server->requests() == 0 && server->tunnels() > 0);
            server.reset();
            ClosedPort closed;
            rig.proxy(scheme, closed.port());
            VERIFY(rig.result([&] { rig.token(); }) == LoginResult::kNoApiConnectivity);
            VERIFY(rig.resolver.lookups == 0);
        }
    });
    test("the proxy is turned off while the token request is under way: nothing goes out directly, no result", [&] {
        ProxyWithApi server(good);
        server.holdRequests("/AuthToken");
        Rig rig;
        rig.proxy("http", server.port());
        rig.token();
        VERIFY(server.waitFor("/AuthToken", 1));
        VERIFY(rig.manager->cancelLogin());
        rig.noProxy();
        server.holdRequests("");
        std::this_thread::sleep_for(2500ms);
        VERIFY(rig.eventCount() == 0);
        VERIFY(rig.resolver.lookups == 0);
        VERIFY(!rig.manager->cancelLogin());  // only once
    });
    // The login itself fails in the connection, which wsnet answers by sending it again after a while.
    const auto failedPassword = [&](Rig &rig, ProxyWithApi &server, bool isSignup) {
        rig.proxy("socks5h", server.port());
        VERIFY(rig.result([&] { rig.token(isSignup); }) == LoginResult::kSuccess);
        server.dropRequests("secret-password");
        rig.password(isSignup);
        VERIFY(server.waitFor("secret-password", 2));  // the second time by wsnet itself
    };
    test("the proxy is turned off while wsnet repeats a password: it is not sent again, directly or otherwise", [&] {
        for (bool isSignup : {false, true}) {
            ProxyWithApi server(good);
            Rig rig;
            failedPassword(rig, server, isSignup);
            const size_t events = rig.eventCount();
            VERIFY(rig.manager->cancelLogin());
            rig.noProxy();
            std::this_thread::sleep_for(100ms);
            const int sent = server.requests();
            std::this_thread::sleep_for(5s);
            VERIFY(server.requests() == sent);
            VERIFY(rig.resolver.lookups == 0);
            VERIFY(rig.eventCount() == events);
        }
    });
    test("(control) without the stop that password would have gone out directly", [&] {
        ProxyWithApi server(good);
        Rig rig;
        failedPassword(rig, server, false);
        rig.noProxy();
        std::this_thread::sleep_for(5s);
        VERIFY(rig.resolver.lookups > 0);
    });
    test("the proxy changes while a captcha is shown: the token is not used under the new settings", [&] {
        ProxyWithApi first(good), second(good);
        Rig rig;
        rig.proxy("http", first.port());
        VERIFY(rig.result([&] { rig.token(); }) == LoginResult::kSuccess);
        VERIFY(rig.manager->cancelLogin());
        rig.proxy("http", second.port());
        std::this_thread::sleep_for(500ms);
        VERIFY(second.requests() == 0);
        rig.verifyReachesTheApi(second, false);  // the user's own next attempt
    });
    test("the proxy is turned off while the login waits for the server search", [&] {
        ProxyWithApi server(good);
        server.dropRequests("/AuthToken");  // tried first without a search; then the search starts
        server.holdRequests("MyIp");
        Rig rig(2);
        rig.proxy("http", server.port());
        rig.token();
        VERIFY(server.waitFor("MyIp", 1));
        const int tokens = server.count("/AuthToken");
        VERIFY(rig.manager->cancelLogin());
        rig.noProxy();
        server.holdRequests("");
        server.dropRequests("");
        std::this_thread::sleep_for(2s);
        VERIFY(server.count("/AuthToken") == tokens);
        VERIFY(rig.resolver.lookups == 0);
        VERIFY(rig.eventCount() == 0);
    });
    test("the proxy is turned off between the login's last check and the decision how to send it", [&] {
        ProxyWithApi server(good);
        Rig rig;
        rig.proxy("http", server.port());
        VERIFY(rig.result([&] { rig.token(); }) == LoginResult::kSuccess);
        const int before = server.requests();
        std::promise<void> handed, release;
        auto released = release.get_future().share();
        std::atomic<bool> isFirst{true};
        rig.http->onSent = [&](const std::string &) {
            if (isFirst.exchange(false)) {
                handed.set_value();
                released.wait();
            }
        };
        rig.password();
        handed.get_future().wait();  // wsnet's thread stands between the two
        VERIFY(rig.manager->cancelLogin());
        rig.noProxy();
        release.set_value();
        std::this_thread::sleep_for(1500ms);
        rig.onThread([&] { rig.http->onSent = nullptr; });
        VERIFY(server.requests() == before);
        VERIFY(rig.resolver.lookups == 0);
    });
    test("a login stopped just as its answer arrives: no result after the stop", [&] {
        ProxyWithApi server(good);
        Rig rig;
        rig.proxy("http", server.port());
        int stopped = 0, late = 0;
        for (int i = 0; i < 300; ++i) {
            const size_t before = rig.eventCount();
            const int requests = server.count("/AuthToken");
            rig.token();
            while (server.count("/AuthToken") == requests) std::this_thread::yield();
            const auto end = std::chrono::steady_clock::now() + std::chrono::microseconds(i % 100 * 15);
            while (std::chrono::steady_clock::now() < end) {
            }
            if (rig.manager->cancelLogin()) {
                const size_t atReturn = rig.eventCount();
                rig.onThread([] {});
                std::this_thread::sleep_for(1ms);
                ++stopped;
                late += rig.eventCount() != atReturn;
                VERIFY(atReturn - before <= 1);  // a token that had arrived is one
            }
        }
        VERIFY(stopped > 0);
        VERIFY(late == 0);
    });
    test("servers reached before, then the proxy stops: the login ends after a few tries, and works again later", [&] {
        auto server = std::make_unique<ProxyWithApi>(good);
        const unsigned short port = server->port();
        Rig rig;
        rig.proxy("http", port);
        rig.verifyReachesTheApi(*server, false);
        server.reset();
        const auto start = std::chrono::steady_clock::now();
        VERIFY(rig.result([&] { rig.token(); }, 60s) == LoginResult::kNoApiConnectivity);
        VERIFY(std::chrono::steady_clock::now() - start < 40s);
        server = std::make_unique<ProxyWithApi>(good, port);
        rig.verifyReachesTheApi(*server, false);
    });
    test("the API answers the token request with an error: the login is over, and a later one works", [&] {
        // Live finding F1: "rate limited" came with a successful request, and wsnet kept the login as under way: the
        // next change of the proxy settings then reported a login that it had stopped.
        const std::string kAnswers[] = {R"({"errorCode":707,"errorMessage":"rate limited"})",
                                        R"({"errorCode":707,"data":{"token":"test-token"}})",
                                        R"({"errorCode":503,"errorMessage":"test"})",
                                        R"({"data":{}})", R"({"data":{"token":""}})", R"({"data":{"token":5}})", R"({"data":"x"})"};
        for (const char *scheme : kSchemes) {
            for (bool isSignup : {false, true}) {
                ProxyWithApi server(good);
                Rig rig;
                rig.proxy(scheme, server.port());
                for (const std::string &answer : kAnswers) {
                    server.setTokenAnswer(answer);
                    // delivered as an answer: its content is the caller's to read
                    VERIFY(rig.result([&] { rig.token(isSignup); }) == LoginResult::kSuccess);
                    VERIFY(rig.manager->authTokenResult() == answer);
                    VERIFY(!rig.manager->cancelLogin());    // what the engine asks before it changes the proxy
                }
                VERIFY(server.count("secret-password") == 0);
                server.setTokenAnswer(R"({"data":{"token":"test-token"}})");
                rig.verifyReachesTheApi(server, isSignup);
                VERIFY(!rig.manager->cancelLogin());
            }
        }
    });
    test("a token or a captcha: the login goes on, and a proxy change still ends it", [&] {
        for (const std::string &answer : {std::string(R"({"data":{"token":"test-token"}})"),
                                          std::string(R"({"data":{"token":"test-token","captcha":{"background":"","slider":"","top":1}}})"),
                                          std::string(R"({"data":{"token":"test-token","captcha":{"ascii_art":"x"}}})")}) {
            for (bool isSignup : {false, true}) {
                ProxyWithApi server(good);
                server.setTokenAnswer(answer);
                Rig rig;
                rig.proxy("http", server.port());
                VERIFY(rig.result([&] { rig.token(isSignup); }) == LoginResult::kSuccess);
                VERIFY(rig.manager->cancelLogin() && !rig.manager->cancelLogin());
                rig.verifyReachesTheApi(server, isSignup);
            }
        }
    });
    test("an earlier attempt's error answer does not end the attempt that replaced it", [&] {
        ProxyWithApi server(good);
        Rig rig;
        rig.proxy("http", server.port());
        server.setTokenAnswer(R"({"errorCode":707})");
        server.holdRequests("/AuthToken");
        rig.token();
        VERIFY(server.waitFor("/AuthToken", 1));
        VERIFY(rig.manager->cancelLogin());
        const size_t before = rig.eventCount();
        rig.token();
        VERIFY(server.waitFor("/AuthToken", 2));
        VERIFY(rig.eventCount() == before);
        VERIFY(rig.manager->cancelLogin());     // the second is still under way
        server.holdRequests("");
    });
    test("the installation record goes through the proxy, or nowhere", [&] {
        for (const char *scheme : kSchemes) {
            ProxyWithApi server(good);
            Rig rig;
            rig.proxy(scheme, server.port());
            std::promise<ServerApiRetCode> done;
            const auto keep = rig.api->recordInstall(true, [&](ServerApiRetCode code, const std::string &) { done.set_value(code); });
            VERIFY(done.get_future().wait_for(20s) == std::future_status::ready);
            VERIFY(server.count("RecordInstall") == 1);
            VERIFY(server.badTargets() == 0 && rig.resolver.lookups == 0);
        }
        ClosedPort closed;
        Rig rig;
        rig.proxy("http", closed.port());
        std::promise<ServerApiRetCode> done;
        const auto keep = rig.api->recordInstall(true, [&](ServerApiRetCode code, const std::string &) { done.set_value(code); });
        auto f = done.get_future();
        VERIFY(f.wait_for(20s) == std::future_status::ready && f.get() != ServerApiRetCode::kSuccess);
        VERIFY(rig.resolver.lookups == 0);
    });

    if (g_failures) {
        std::printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("All proxied login tests passed.\n");
    return 0;
}
