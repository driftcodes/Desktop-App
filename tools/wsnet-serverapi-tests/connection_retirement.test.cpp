// Build #43 live finding F3 (cmake/wsnet-patches/0008): when a proxy comes into use, the direct connections made before
// it are ended at once, also the ones kept open for a next request that never comes, and nothing more is sent on them.
//
// The real HTTP layer and libcurl against a TLS server of the test on 127.0.0.1 that keeps its connections open and
// counts the bytes of each: the end of a TLS session (31 bytes) would show as well as a request.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <functional>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <openssl/ssl.h>
#include <spdlog/sinks/base_sink.h>
#include <spdlog/spdlog.h>

#include <cmrc/cmrc.hpp>

#include "dnsresolver/dnsresolver.h"
#include "httpnetworkmanager/curlnetworkmanager.h"
#include "httpnetworkmanager/httpnetworkmanager.h"
#include "httpnetworkmanager/httprequest.h"
#include "utils/requesterror.h"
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

} // namespace

#include "test_certificate.h"

namespace {

using tcp = boost::asio::ip::tcp;

template <typename F>
bool eventually(F f, std::chrono::milliseconds limit = 4s)
{
    for (const auto end = std::chrono::steady_clock::now() + limit; !f();) {
        if (std::chrono::steady_clock::now() > end) return false;
        std::this_thread::sleep_for(1ms);
    }
    return true;
}

class LogText : public spdlog::sinks::base_sink<std::mutex>
{
public:
    std::string text()
    {
        std::lock_guard<std::mutex> l(mutex_);
        return text_;
    }
    void clear()
    {
        std::lock_guard<std::mutex> l(mutex_);
        text_.clear();
    }

private:
    void sink_it_(const spdlog::details::log_msg &m) override { text_.append(m.payload.data(), m.payload.size()).append("\n"); }
    void flush_() override {}
    std::string text_;
};

struct Connection
{
    std::atomic<int> requests{0};
    std::atomic<std::uint64_t> bytes{0};    // received, as they are on the wire
    std::atomic<bool> isEnded{false};       // by the client
    unsigned short clientPort = 0;
};

class TlsServer
{
public:
    explicit TlsServer(const Certificate &c) : acceptor_(io_)
    {
        ctx_ = SSL_CTX_new(TLS_server_method());
        SSL_CTX_use_certificate(ctx_, c.cert);
        SSL_CTX_use_PrivateKey(ctx_, c.key);
        acceptor_.open(tcp::v4());
        acceptor_.bind({boost::asio::ip::make_address("127.0.0.1"), 0});
        acceptor_.listen();
        acceptor_.non_blocking(true);
        thread_ = std::thread([this] { run(); });
    }
    ~TlsServer()
    {
        stop_ = true;
        thread_.join();
        for (auto &t : clients_) t.join();
        SSL_CTX_free(ctx_);
    }
    std::string port() const { return std::to_string(acceptor_.local_endpoint().port()); }
    std::string url() const { return "https://api.fake.test:" + port() + "/"; }
    size_t count() const
    {
        std::lock_guard<std::mutex> l(m_);
        return all_.size();
    }
    Connection &at(size_t i) const
    {
        std::lock_guard<std::mutex> l(m_);
        return *all_.at(i);
    }

    std::atomic<bool> isAnswering{true};
    std::atomic<bool> isHandshaking{true};

private:
    void run()
    {
        while (!stop_) {
            auto s = std::make_shared<tcp::socket>(io_);
            boost::system::error_code ec;
            acceptor_.accept(*s, ec);
            if (ec) {
                std::this_thread::sleep_for(1ms);
                continue;
            }
            const auto c = std::make_shared<Connection>();
            c->clientPort = s->remote_endpoint(ec).port();
            {
                std::lock_guard<std::mutex> l(m_);
                all_.push_back(c);
            }
            s->non_blocking(true);
            clients_.emplace_back([this, s, c] { serve(*s, *c); });
        }
    }
    // Reads the socket itself and gives the bytes to OpenSSL, to count them.
    void serve(tcp::socket &s, Connection &c)
    {
        SSL *ssl = SSL_new(ctx_);
        BIO *in = BIO_new(BIO_s_mem()), *out = BIO_new(BIO_s_mem());
        SSL_set_bio(ssl, in, out);
        SSL_set_accept_state(ssl);
        std::string request;
        bool isAnswered = false, wasProxied = false;
        while (!stop_) {
            char buf[8192];
            boost::system::error_code ec;
            const size_t n = s.read_some(boost::asio::buffer(buf), ec);
            if (ec && ec != boost::asio::error::would_block) {
                c.isEnded = true;
                break;
            }
            if (!ec) {
                const bool isFirst = c.bytes == 0;
                c.bytes += n;
                if (isFirst && buf[0] == 'C') {     // an HTTP proxy's CONNECT: go on as the server
                    wasProxied = true;
                    boost::asio::write(s, boost::asio::buffer(std::string("HTTP/1.1 200 Connection Established\r\n\r\n")), ec);
                } else {
                    BIO_write(in, buf, static_cast<int>(n));
                }
            }
            if (isHandshaking) {
                int r;
                while ((r = SSL_read(ssl, buf, sizeof(buf))) > 0) request.append(buf, static_cast<size_t>(r));
            }
            if (request.find("\r\n\r\n") != std::string::npos) {
                if (!isAnswered) ++c.requests;
                isAnswered = true;
                if (isAnswering) {
                    const std::string body = wasProxied ? "proxied" : "direct";
                    const std::string text = "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
                    SSL_write(ssl, text.data(), static_cast<int>(text.size()));
                    request.clear();
                    isAnswered = false;
                }
            }
            while (const int pending = static_cast<int>(BIO_ctrl_pending(out))) {
                const int r = BIO_read(out, buf, std::min<int>(pending, sizeof(buf)));
                boost::asio::write(s, boost::asio::buffer(buf, static_cast<size_t>(r)), ec);
                if (ec) break;
            }
            std::this_thread::sleep_for(1ms);
        }
        SSL_free(ssl);
    }

    boost::asio::io_context io_;
    tcp::acceptor acceptor_;
    SSL_CTX *ctx_ = nullptr;
    std::atomic<bool> stop_{false};
    mutable std::mutex m_;
    std::vector<std::shared_ptr<Connection>> all_;
    std::vector<std::thread> clients_;
    std::thread thread_;
};

struct Answer
{
    std::atomic<int> completions{0};
    std::string text;   // the body, or the error
    std::shared_ptr<WSNetCancelableCallback> handle;
    bool wait(std::chrono::milliseconds limit = 6s) const
    {
        return eventually([this] { return completions > 0; }, limit);
    }
};

struct Rig
{
    boost::asio::io_context io;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> work{boost::asio::make_work_guard(io)};
    DnsResolver resolver{io};
    std::unique_ptr<HttpNetworkManager> http;
    std::thread thread;

    Rig()
    {
        VERIFY(resolver.init());
        http = std::make_unique<HttpNetworkManager>(io, &resolver);
        VERIFY(http->init());
        thread = std::thread([this] { io.run(); });
    }
    ~Rig()
    {
        work.reset();
        io.stop();
        thread.join();
        http.reset();
    }
    // isKept: as the app's API requests, whose connection stays open for the next one
    std::shared_ptr<Answer> start(const std::string &url, bool isKept = true, const std::function<void(WSNetHttpRequest &)> &change = {})
    {
        const auto r = std::make_shared<Answer>();
        const auto request = http->createGetRequest(url, 8000);
        request->setIsEnableFreshConnect(!isKept);
        request->setOverrideIp("127.0.0.1");
        if (change) change(*request);
        r->handle = http->executeRequest(request, 0, [r](std::uint64_t, std::uint32_t, std::shared_ptr<WSNetRequestError> e, const std::string &data) {
            r->text = e->isSuccess() ? data : e->toString();
            ++r->completions;
        });
        return r;
    }
    std::string get(const std::string &url, bool isKept = true)
    {
        const auto r = start(url, isKept);
        return r->wait() ? r->text : "no answer";
    }
    void setProxy(const TlsServer &proxy) { http->setProxySettings("http://127.0.0.1:" + proxy.port()); }
};

const std::string kProxyChanged = RequestError::createProxyChanged()->toString();

} // namespace

int main()
{
    const auto sink = std::make_shared<LogText>();
    g_logger = new spdlog::logger("test", sink);
    const Certificate certificate("DNS:api.fake.test");
    g_testTrustedCertificate = certificate.pem();
    TlsServer proxy(certificate);       // carries out CONNECT itself, and answers "proxied"

    const auto test = [](const char *name, const std::function<void()> &body) {
        const int before = g_failures;
        const auto start = std::chrono::steady_clock::now();
        body();
        std::printf("%s: %s (%lld ms)\n", g_failures == before ? "ok" : "FAILED", name,
                    static_cast<long long>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count()));
        std::fflush(stdout);
    };

    test("(control) without a proxy the connection is kept open and used again", [&] {
        TlsServer server(certificate);
        Rig rig;
        VERIFY(rig.get(server.url()) == "direct" && rig.get(server.url()) == "direct");
        rig.http->setProxySettings();   // none again: nothing to end
        std::this_thread::sleep_for(300ms);
        VERIFY(server.count() == 1 && server.at(0).requests == 2 && !server.at(0).isEnded);
    });
    test("a kept direct connection ends when the proxy is set, with no request after it and no byte more", [&] {
        TlsServer server(certificate);
        Rig rig;
        sink->clear();
        VERIFY(rig.get(server.url()) == "direct");
        std::this_thread::sleep_for(50ms);
        const std::uint64_t bytes = server.at(0).bytes;
        rig.setProxy(proxy);
        VERIFY(eventually([&] { return server.at(0).isEnded.load(); }, 200ms));
        std::this_thread::sleep_for(100ms);
        VERIFY(server.at(0).bytes == bytes && server.count() == 1);
        // when it began and when it was complete
        VERIFY(eventually([&] { return sink->text().find("the connections not used any more are closed, after") != std::string::npos; }, 2s));
        const std::string text = sink->text();
        const size_t begins = text.find("change to a proxy begins"), stopped = text.find("direct connections are not used any more: 1 shut down, 0 requests stopped");
        VERIFY(begins != std::string::npos && stopped != std::string::npos && begins < stopped);
        VERIFY(text.find("no request is direct") != std::string::npos);
        // the next request: through the proxy; without the proxy: a new connection
        VERIFY(rig.get(server.url()) == "proxied" && server.count() == 1);
        rig.http->setProxySettings();
        VERIFY(rig.get(server.url()) == "direct" && server.count() == 2 && server.at(0).bytes == bytes);
    });
    test("a refusal ends them as well", [&] {
        TlsServer server(certificate);
        Rig rig;
        VERIFY(rig.get(server.url()) == "direct");
        rig.http->setProxySettings("blocked:invalid-proxy-settings");
        VERIFY(eventually([&] { return server.at(0).isEnded.load(); }, 200ms));
    });
    test("a direct request under way ends at once, once, and is not repeated on a new connection", [&] {
        for (const bool isOnKeptConnection : {false, true}) {
            TlsServer server(certificate);
            Rig rig;
            if (isOnKeptConnection) VERIFY(rig.get(server.url()) == "direct");
            server.isAnswering = false;
            const int before = isOnKeptConnection ? 1 : 0;
            const auto r = rig.start(server.url());
            VERIFY(eventually([&] { return server.count() == 1 && server.at(0).requests == before + 1; }));
            const std::uint64_t bytes = server.at(0).bytes;
            rig.setProxy(proxy);
            VERIFY(r->wait(300ms) && r->text == kProxyChanged);
            VERIFY(eventually([&] { return server.at(0).isEnded.load(); }, 200ms));
            server.isAnswering = true;
            std::this_thread::sleep_for(200ms);
            VERIFY(r->completions == 1 && server.count() == 1 && server.at(0).bytes == bytes);
        }
    });
    test("a direct request still in its TLS handshake sends nothing more", [&] {
        TlsServer server(certificate);
        server.isHandshaking = false;
        Rig rig;
        const auto r = rig.start(server.url());
        VERIFY(eventually([&] { return server.count() == 1 && server.at(0).bytes > 0; }));
        std::this_thread::sleep_for(20ms);
        const std::uint64_t bytes = server.at(0).bytes;
        rig.setProxy(proxy);
        server.isHandshaking = true;    // its part of the handshake arrives now
        VERIFY(r->wait(300ms) && r->text == kProxyChanged);
        std::this_thread::sleep_for(100ms);
        VERIFY(server.at(0).isEnded && server.at(0).bytes == bytes && server.count() == 1);
    });
    test("requests through a proxy, and their kept connections, go on when another proxy is set", [&] {
        TlsServer server(certificate), nextProxy(certificate);
        Rig rig;
        rig.setProxy(proxy);
        proxy.isAnswering = false;
        const size_t before = proxy.count();
        const auto r = rig.start(server.url());
        VERIFY(eventually([&] { return proxy.count() == before + 1 && proxy.at(before).requests == 1; }));
        rig.setProxy(nextProxy);
        std::this_thread::sleep_for(100ms);
        VERIFY(r->completions == 0 && !proxy.at(before).isEnded);
        proxy.isAnswering = true;
        VERIFY(r->wait() && r->text == "proxied");
        VERIFY(rig.get(server.url()) == "proxied" && nextProxy.count() == 1 && server.count() == 0);
    });
    test("many direct requests, the proxy set at any moment: each ends once, and no connection is opened after it", [&] {
        for (int i = 0; i < 40; ++i) {
            TlsServer server(certificate);
            Rig rig;
            std::vector<std::shared_ptr<Answer>> all;
            for (int j = 0; j < 6; ++j) all.push_back(rig.start(server.url(), j % 2 == 0));
            std::this_thread::sleep_for(std::chrono::microseconds(i * 500));
            rig.setProxy(proxy);
            // Connections are accepted in the order in which they were made: what comes after this one was opened after
            // the change. (When the server gets to accept one says nothing: that can be much later.)
            boost::asio::io_context io;
            tcp::socket mark(io);
            mark.connect({boost::asio::ip::make_address("127.0.0.1"), static_cast<unsigned short>(std::stoi(server.port()))});
            const unsigned short markPort = mark.local_endpoint().port();
            for (const auto &r : all) VERIFY(r->wait(3s));
            std::this_thread::sleep_for(50ms);
            VERIFY(eventually([&] { return server.count() > 0 && server.at(server.count() - 1).clientPort == markPort; }, 300ms));
            mark.close();
            VERIFY(eventually([&] {
                for (size_t k = 0; k < server.count(); ++k)
                    if (!server.at(k).isEnded) return false;
                return true;
            }, 300ms));
            VERIFY(server.at(server.count() - 1).clientPort == markPort);
            for (const auto &r : all) VERIFY(r->completions == 1 && (r->text == "direct" || r->text == "proxied" || r->text == kProxyChanged));
        }
    });
    test("libcurl closes the sockets, also those of requests that keep none, and only of the path that ended", [&] {
        TlsServer server(certificate);
        std::atomic<int> finished{0};
        CurlNetworkManager curl([&](std::uint64_t, std::shared_ptr<WSNetRequestError>) { ++finished; }, [](std::uint64_t, std::uint64_t, std::uint64_t) {},
                                [](std::uint64_t, const std::string &) {});
        VERIFY(curl.init());
        using Path = CurlNetworkManager::Path;
        const auto open = [&](Path p) { return curl.openSocketCountForTests(p); };
        std::uint64_t id = 0;
        const auto start = [&](const proxy_policy::ProxySnapshot &p, bool isKept, std::shared_ptr<const TunnelBinding> tunnel = nullptr) {
            const auto r = std::make_shared<HttpRequest>(server.url(), 8000, HttpMethod::kGet, false);
            r->setIsEnableFreshConnect(!isKept);
            curl.executeRequest(id++, r, p.isProxied() ? std::vector<std::string>{} : std::vector<std::string>{"127.0.0.1"}, 8000, p, tunnel);
        };
        const auto viaProxy = proxy_policy::makeSnapshot("http://127.0.0.1:" + proxy.port(), "", "");
        start({}, true);
        VERIFY(eventually([&] { return finished == 1; }) && open(Path::kDirect) == 1);
        start({}, false);       // its connection may wait for the end of the TLS session
        VERIFY(eventually([&] { return finished == 2; }));
        proxy.isAnswering = server.isAnswering = false;
        start(viaProxy, false);
        start({}, true);
#ifdef _WIN32
        start({}, true, std::make_shared<TunnelBinding>(TunnelBinding { "127.0.0.5", "", 1, "" }));
        VERIFY(eventually([&] { return open(Path::kTunnel) == 1; }));
#endif
        VERIFY(eventually([&] { return open(Path::kProxy) == 1 && open(Path::kDirect) >= 1; }));
        std::this_thread::sleep_for(50ms);
        curl.retire(Path::kDirect, std::make_shared<RequestError>(CURLE_ABORTED_BY_CALLBACK, RequestErrorType::kCurl));
        VERIFY(eventually([&] { return open(Path::kDirect) == 0 && finished == 3; }, 200ms));
        std::this_thread::sleep_for(50ms);
        VERIFY(open(Path::kProxy) == 1 && finished == 3);
#ifdef _WIN32
        VERIFY(open(Path::kTunnel) == 1);
        curl.retire(Path::kTunnel, std::make_shared<RequestError>(CURLE_INTERFACE_FAILED, RequestErrorType::kCurl));
        VERIFY(eventually([&] { return open(Path::kTunnel) == 0 && finished == 4; }, 200ms) && open(Path::kProxy) == 1);
#endif
        proxy.isAnswering = true;
        VERIFY(eventually([&] { return curl.activeRequestCountForTests() == 0; }));
    });

    if (g_failures) {
        std::printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("All connection retirement tests passed.\n");
    return 0;
}
