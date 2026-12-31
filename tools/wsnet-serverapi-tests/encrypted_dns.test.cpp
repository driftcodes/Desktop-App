// Build #43: DNS over HTTPS in wsnet (cmake/wsnet-patches/0004 to 0006), for the app's own lookups and for the
// lookups of VPN servers that are reached through a proxy.
//
// The real resolver (DnsResolver, with c-ares behind it), HTTP layer and libcurl against servers of the test
// on 127.0.0.1: one TLS server that is the DNS service, reached directly, through HTTP CONNECT or through
// SOCKS5, and one plain DNS server that counts every query it gets. The plain one is what a leak would reach.
//
// The plain one listens at 127.0.0.77:53; where port 53 is not available, WSNET_TEST_DNS_PORT names another.
//
// encrypted_dns.test --live asks the four services offered in the app, over the internet, with the certificate
// bundle of the app.

#include <algorithm>
#include <atomic>
#include <chrono>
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

#include "dnsresolver/dnsresolver.h"
#include "dnsresolver/dohmessage.h"
#include "httpnetworkmanager/dnscache.h"
#include "httpnetworkmanager/httpnetworkmanager.h"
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
using udp = boost::asio::ip::udp;

std::string u16(int v) { return std::string{static_cast<char>(v >> 8), static_cast<char>(v & 0xff)}; }
std::string wire(const std::string &name)
{
    const std::string q = doh::makeQuery(name, doh::RecordType::kA);
    return q.substr(12, q.size() - 16);
}
std::string record(const std::string &owner, int type, const std::string &data)
{
    return owner + u16(type) + u16(1) + std::string("\0\0\0\x3c", 4) + u16(static_cast<int>(data.size())) + data;
}
// An answer to the question of query.
std::string answerTo(const std::string &query, const std::vector<std::string> &records, int code = 0)
{
    return query.substr(0, 2) + std::string{'\x81', static_cast<char>(0x80 | code)} + u16(1) + u16(static_cast<int>(records.size())) +
           std::string(4, '\0') + query.substr(12) + [&] { std::string s; for (const auto &r : records) s += r; return s; }();
}

enum class Behaviour { kAnswer, kNoSuchName, kServfail, kHttpError, kGarbage, kOtherName, kHold, kDrop };

// The DNS service: TLS at once, or behind HTTP CONNECT or SOCKS5 as a proxy would carry it.
class DohServer
{
public:
    explicit DohServer(const Certificate &c, const char *address = "127.0.0.1", unsigned short port = 0) : acceptor_(io_)
    {
        ctx_ = SSL_CTX_new(TLS_server_method());
        SSL_CTX_use_certificate(ctx_, c.cert);
        SSL_CTX_use_PrivateKey(ctx_, c.key);
        acceptor_.open(tcp::v4());
        acceptor_.bind({boost::asio::ip::make_address(address), port});
        acceptor_.listen();
        acceptor_.non_blocking(true);
        port_ = acceptor_.local_endpoint().port();
        thread_ = std::thread([this] { run(); });
    }
    ~DohServer()
    {
        stop_ = true;
        thread_.join();
        for (auto &t : clients_) t.join();
        SSL_CTX_free(ctx_);
    }
    unsigned short port() const { return port_; }
    std::string url() const { return "https://dns.fake.test:" + std::to_string(port_) + "/dns-query"; }

    std::atomic<Behaviour> behaviour{Behaviour::kAnswer};  // kHold: until it is set to another
    std::atomic<std::uint32_t> address{0xc0000207};        // the A record: 192.0.2.7
    std::atomic<int> connections{0};
    std::atomic<int> tunnels{0};        // through HTTP CONNECT or SOCKS5
    std::atomic<int> queries{0};
    std::atomic<int> badRequests{0};    // not a DNS message over POST, or one that tells who asks
    std::string target()
    {
        std::lock_guard<std::mutex> l(m_);
        return target_;
    }

private:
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
            ++connections;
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
    void openTunnel(tcp::socket &s)
    {
        char first = 0;
        s.receive(boost::asio::buffer(&first, 1), tcp::socket::message_peek);
        if (first == 0x16) return;  // a TLS handshake: reached directly
        const auto read = [&s](size_t n) {
            std::string d(n, 0);
            boost::asio::read(s, boost::asio::buffer(d));
            return d;
        };
        std::string target;
        if (first == 5) {
            read(1);
            read(static_cast<unsigned char>(read(1)[0]));
            boost::asio::write(s, boost::asio::buffer(std::string("\x05\x00", 2)));
            const std::string command = read(4);
            if (command[3] != 3) throw std::runtime_error("an address");
            target = read(static_cast<unsigned char>(read(1)[0]));
            read(2);
            boost::asio::write(s, boost::asio::buffer(std::string("\x05\x00\x00\x01\x7f\x00\x00\x01\x01\xbb", 10)));
        } else {
            std::string h;
            while (h.size() < 8192 && h.find("\r\n\r\n") == std::string::npos) h += read(1);
            target = h.substr(8, h.find(':') - 8);
            boost::asio::write(s, boost::asio::buffer(std::string("HTTP/1.1 200 Connection Established\r\n\r\n")));
        }
        ++tunnels;
        std::lock_guard<std::mutex> l(m_);
        target_ = target;
    }
    void serve(tcp::socket &socket)
    {
        openTunnel(socket);
        SSL *ssl = SSL_new(ctx_);
        SSL_set_fd(ssl, static_cast<int>(socket.native_handle()));
        if (SSL_accept(ssl) == 1) {
            std::string request;
            char buf[4096];
            size_t needed = std::string::npos, body = 0;
            while (request.size() < needed) {
                const int n = SSL_read(ssl, buf, sizeof(buf));
                if (n <= 0) break;
                request.append(buf, static_cast<size_t>(n));
                const size_t end = request.find("\r\n\r\n");
                if (needed == std::string::npos && end != std::string::npos) {
                    body = end + 4;
                    const size_t at = request.find("Content-Length: ");
                    needed = body + (at < end ? std::stoul(request.substr(at + 16)) : 0);
                }
            }
            if (body != 0 && request.size() >= body) answer(ssl, request.substr(0, body), request.substr(body));
        }
        SSL_free(ssl);
    }
    void answer(SSL *ssl, const std::string &head, const std::string &query)
    {
        ++queries;
        if ((head.rfind("POST /dns-query ", 0) != 0 && head.rfind("POST /dns-query?b ", 0) != 0) || head.find("application/dns-message") == std::string::npos ||
            head.find("Windscribe") != std::string::npos || query.size() < 17) {
            ++badRequests;
            return;
        }
        Behaviour b = behaviour;
        while (b == Behaviour::kHold && !stop_) {
            std::this_thread::sleep_for(2ms);
            b = behaviour;
        }
        const std::uint32_t ip = address;
        if (b == Behaviour::kHold || b == Behaviour::kDrop) return;
        const bool isA = query[query.size() - 3] == 1;
        const std::string data = isA ? record("\xc0\x0c", 1, u16(static_cast<int>(ip >> 16)) + u16(static_cast<int>(ip & 0xffff)))
                                     : record("\xc0\x0c", 28, std::string("\x20\x01\x0d\xb8", 4) + std::string(11, '\0') + '\x07');
        std::string body = b == Behaviour::kNoSuchName ? answerTo(query, {}, 3)
                         : b == Behaviour::kServfail   ? answerTo(query, {}, 2)
                         : b == Behaviour::kGarbage    ? std::string("<html>Access denied</html>")
                         : b == Behaviour::kOtherName  ? answerTo(doh::makeQuery("other.example", doh::RecordType::kA), {data})
                                                       : answerTo(query, {data});
        const std::string status = b == Behaviour::kHttpError ? "403 Forbidden" : "200 OK";
        const std::string text = "HTTP/1.1 " + status + "\r\nConnection: close\r\nContent-Type: application/dns-message\r\nContent-Length: " +
                                 std::to_string(body.size()) + "\r\n\r\n" + body;
        SSL_write(ssl, text.data(), static_cast<int>(text.size()));
        SSL_shutdown(ssl);
    }

    boost::asio::io_context io_;
    tcp::acceptor acceptor_;
    SSL_CTX *ctx_ = nullptr;
    unsigned short port_ = 0;
    std::atomic<bool> stop_{false};
    std::mutex m_;
    std::string target_;
    std::vector<std::thread> clients_;
    std::thread thread_;
};

unsigned short plainPort()
{
    const char *port = std::getenv("WSNET_TEST_DNS_PORT");
    return port ? static_cast<unsigned short>(std::atoi(port)) : 53;
}
std::string plainServer() { return plainPort() == 53 ? "127.0.0.77" : "127.0.0.77:" + std::to_string(plainPort()); }

// The DNS server that must not be asked: 127.0.0.77, port 53 (see above). Answers 192.0.2.99.
class PlainDnsServer
{
public:
    PlainDnsServer() : socket_(io_, udp::endpoint(boost::asio::ip::make_address("127.0.0.77"), plainPort()))
    {
        socket_.non_blocking(true);
        thread_ = std::thread([this] {
            while (!stop_) {
                std::string d(1500, 0);
                udp::endpoint from;
                boost::system::error_code ec;
                const size_t n = socket_.receive_from(boost::asio::buffer(d), from, 0, ec);
                if (ec) {
                    std::this_thread::sleep_for(2ms);
                    continue;
                }
                ++queries;
                if (isSilent) continue;
                d.resize(n);
                const size_t end = d.find('\0', 12) + 5;
                const bool isA = d[end - 3] == 1;
                std::string q = d.substr(0, end);
                socket_.send_to(boost::asio::buffer(answerTo(q, isA ? std::vector<std::string>{record("\xc0\x0c", 1, std::string("\xc0\x00\x02\x63", 4))}
                                                                     : std::vector<std::string>{})), from, 0, ec);
            }
        });
    }
    ~PlainDnsServer()
    {
        stop_ = true;
        thread_.join();
    }
    std::atomic<int> queries{0};
    std::atomic<bool> isSilent{false};

private:
    boost::asio::io_context io_;
    udp::socket socket_;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};

struct Result
{
    bool isAnswered = false;
    std::vector<std::string> ips;
    std::shared_ptr<WSNetRequestError> error;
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
        resolver.setHttpNetworkManager(http.get());
        resolver.setDnsServers({plainServer()});
        thread = std::thread([this] { io.run(); });
    }
    ~Rig()
    {
        work.reset();
        io.stop();
        thread.join();
        http.reset();
    }
    void onThread()
    {
        std::promise<void> done;
        boost::asio::post(io, [&] { done.set_value(); });
        done.get_future().wait();
    }
    using Lookup = std::function<std::shared_ptr<WSNetCancelableCallback>(WSNetDnsResolverCallback)>;
    static Result wait(const Lookup &start, std::chrono::milliseconds limit = 15s)
    {
        auto done = std::make_shared<std::promise<Result>>();
        auto future = done->get_future();
        const auto handle = start([done](std::uint64_t id, const std::string &, std::shared_ptr<WSNetDnsRequestResult> r) {
            VERIFY(id == 5);
            done->set_value({true, r->ips(), r->error()});
        });
        if (future.wait_for(limit) != std::future_status::ready) {
            handle->cancel();
            return {};
        }
        return future.get();
    }
    Result direct(const std::string &name = "vpn.example.com", IpFamily family = IpFamily::kIpv4)
    {
        return wait([&](WSNetDnsResolverCallback c) { return resolver.lookup(name, 5, family, c); });
    }
    Result proxied(const std::string &url, const std::string &name = "vpn.example.com", IpFamily family = IpFamily::kIpv4)
    {
        return wait([&](WSNetDnsResolverCallback c) { return resolver.lookupThroughProxy(name, 5, family, url, c); });
    }
    // A request of the app: how often it completed, and whether with a DNS error.
    struct Request
    {
        std::atomic<int> completions{0};
        std::atomic<bool> isDnsError{false};
        std::shared_ptr<WSNetCancelableCallback> handle;
        bool wait(std::chrono::milliseconds limit = 6s) const
        {
            for (const auto end = std::chrono::steady_clock::now() + limit; completions == 0;) {
                if (std::chrono::steady_clock::now() > end) return false;
                std::this_thread::sleep_for(1ms);
            }
            return true;
        }
    };
    std::shared_ptr<Request> request(const std::string &url = "https://api.example.com/", std::uint32_t timeoutMs = 3000)
    {
        const auto r = std::make_shared<Request>();
        r->handle = http->executeRequest(http->createGetRequest(url, timeoutMs), 0,
                                         [r](std::uint64_t, std::uint32_t, std::shared_ptr<WSNetRequestError> e, const std::string &) {
                                             r->isDnsError = e->isDnsError();
                                             ++r->completions;
                                         });
        return r;
    }
    void proxy(const std::string &scheme, unsigned short port) { http->setProxySettings(scheme + "://127.0.0.1:" + std::to_string(port), "", ""); }
};

const std::vector<std::string> kIp{"192.0.2.7"};
const std::vector<std::string> kPlainIp{"192.0.2.99"};

// A server of the app at several addresses of this computer and one port: which of them is connected to.
class Targets
{
public:
    explicit Targets(const std::vector<std::string> &addresses) : counts_(addresses.size())
    {
        for (const std::string &address : addresses) {
            tcp::acceptor a(io_);
            a.open(tcp::v4());
            a.bind({boost::asio::ip::make_address(address), port_});
            a.listen();
            a.non_blocking(true);
            port_ = a.local_endpoint().port();
            acceptors_.push_back(std::move(a));
        }
        thread_ = std::thread([this] {
            while (!stop_) {
                for (size_t i = 0; i < acceptors_.size(); ++i) {
                    tcp::socket s(io_);
                    boost::system::error_code ec;
                    acceptors_[i].accept(s, ec);
                    if (!ec) ++counts_[i];
                }
                std::this_thread::sleep_for(1ms);
            }
        });
    }
    ~Targets()
    {
        stop_ = true;
        thread_.join();
    }
    std::string url() const { return "https://api.example.com:" + std::to_string(port_) + "/"; }
    int connections(size_t i) const { return counts_[i]; }

private:
    boost::asio::io_context io_;
    unsigned short port_ = 0;
    std::vector<tcp::acceptor> acceptors_;
    std::vector<std::atomic<int>> counts_;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};
constexpr std::uint32_t loopback(int last) { return 0x7f000000u + static_cast<std::uint32_t>(last); }
// Asks nobody; other DNS servers are set in the middle of lookup() if asked for.
class SettableResolver : public WSNetDnsResolver
{
public:
    void setDnsServers(const std::vector<std::string> &) override {}
    std::uint64_t configurationNumber() const override { return number; }
    std::shared_ptr<WSNetCancelableCallback> lookup(const std::string &, std::uint64_t userDataId, IpFamily, WSNetDnsResolverCallback callback) override
    {
        id = userDataId;
        answer = callback;
        if (isChangedMeanwhile) ++number;
        return std::make_shared<CancelableCallback<WSNetDnsResolverCallback>>(callback);
    }
    std::shared_ptr<WSNetDnsRequestResult> lookupBlocked(const std::string &, IpFamily) override { return nullptr; }
    std::uint64_t number = 0, id = 0;
    bool isChangedMeanwhile = false;
    WSNetDnsResolverCallback answer;
};
class Answer : public WSNetDnsRequestResult
{
public:
    std::vector<std::string> ips() const override { return kIp; }
    std::uint32_t elapsedMs() const override { return 1; }
    std::shared_ptr<WSNetRequestError> error() const override { return RequestError::createCaresSuccess(); }
};
template <typename F>
bool eventually(F f, std::chrono::milliseconds limit = 5s)
{
    for (const auto end = std::chrono::steady_clock::now() + limit; !f();) {
        if (std::chrono::steady_clock::now() > end) return false;
        std::this_thread::sleep_for(1ms);
    }
    return true;
}

template <typename F>
void test(const char *name, F f)
{
    const int start = g_failures;
    f();
    std::printf("%s %s\n", g_failures == start ? "ok  " : "FAIL", name);
    std::fflush(stdout);
}

void messageTests()
{
    using doh::RecordType;
    using doh::Status;
    test("messages: the question", [] {
        VERIFY(doh::makeQuery("a.Example", RecordType::kA) == std::string("\0\0\1\0\0\1\0\0\0\0\0\0\1a\7example\0\0\1\0\1", 27));
        VERIFY(doh::makeQuery("a.example.", RecordType::kA) == doh::makeQuery("a.example", RecordType::kA));
        for (const std::string &bad : {std::string(), std::string("."), std::string("a..b"), std::string(".a"), std::string("a b"), std::string("a\r\nb"),
                                       std::string(64, 'x') + ".com", std::string("b\xc3\xbc") + "cher.example"})
            VERIFY(doh::makeQuery(bad, RecordType::kA).empty());
        std::string longName;
        for (int i = 0; i < 127; ++i) longName += "a.";
        VERIFY(!doh::makeQuery(longName.substr(0, 253), RecordType::kA).empty());
        VERIFY(doh::makeQuery(longName + "b", RecordType::kA).empty());
    });
    const std::string q = doh::makeQuery("vpn.example.com", RecordType::kA);
    const std::string a1("\xc0\x00\x02\x01", 4), a2("\xc0\x00\x02\x02", 4);
    const auto parse = [](const std::string &d) { return doh::parseAnswer(d, "VPN.example.com", RecordType::kA); };
    test("messages: answers", [&] {
        VERIFY((parse(answerTo(q, {record("\xc0\x0c", 1, a1), record(wire("vpn.example.com"), 1, a2), record("\xc0\x0c", 1, a1)})).ips ==
                std::vector<std::string>{"192.0.2.1", "192.0.2.2"}));
        // through aliases, in any order; records of names that were not asked for do not count
        VERIFY((parse(answerTo(q, {record(wire("b.example.net"), 1, a1), record(wire("a.example.net"), 5, wire("b.example.net")),
                                   record("\xc0\x0c", 5, wire("a.example.net")), record(wire("evil.example.net"), 1, a2)})).ips ==
                std::vector<std::string>{"192.0.2.1"}));
        VERIFY(parse(answerTo(q, {record(wire("evil.example.net"), 1, a2)})).status == Status::kNoAddresses);
        VERIFY(parse(answerTo(q, {record("\xc0\x0c", 5, wire("vpn.example.com"))})).status == Status::kNoAddresses);  // an alias of itself
        VERIFY(parse(answerTo(q, {})).status == Status::kNoAddresses);
        VERIFY(parse(answerTo(q, {}, 3)).status == Status::kNoSuchName);
        VERIFY(parse(answerTo(q, {}, 5)).status == Status::kServerError);
        const std::string q6 = doh::makeQuery("vpn.example.com", RecordType::kAaaa);
        VERIFY((doh::parseAnswer(answerTo(q6, {record("\xc0\x0c", 28, std::string("\x20\x01\x0d\xb8", 4) + std::string(11, '\0') + '\x01')}),
                                 "vpn.example.com", RecordType::kAaaa).ips == std::vector<std::string>{"2001:db8:0:0:0:0:0:1"}));
    });
    test("messages: anything else is refused, and nothing outside it is read", [&] {
        const std::string good = answerTo(q, {record("\xc0\x0c", 5, wire("a.example.net")), record(wire("a.example.net"), 1, a1)});
        VERIFY(parse(good).status == Status::kSuccess);
        for (size_t n = 0; n < good.size(); ++n) VERIFY(parse(good.substr(0, n)).ips.empty());
        VERIFY(parse(q).status == Status::kBadAnswer);  // a question
        std::string truncated = good;
        truncated[2] = static_cast<char>(truncated[2] | 2);
        VERIFY(parse(truncated).status == Status::kBadAnswer);
        VERIFY(doh::parseAnswer(good, "other.example.com", RecordType::kA).status == Status::kBadAnswer);
        VERIFY(doh::parseAnswer(good, "vpn.example.com", RecordType::kAaaa).status == Status::kBadAnswer);
        VERIFY(parse(answerTo(q, {record("\xc0\x0c", 1, "\x01\x02\x03")})).status == Status::kBadAnswer);
        VERIFY(parse(answerTo(q, {record("\xc0\xff", 1, a1)})).status == Status::kBadAnswer);  // a pointer forwards
        VERIFY(parse(answerTo(q, {record("\xc0\x21", 1, a1)})).status == Status::kBadAnswer);  // ... to itself
        std::srand(1);
        for (int i = 0; i < 200000; ++i) {
            std::string d = good;
            for (int k = std::rand() % 4; k >= 0; --k) d[std::rand() % d.size()] = static_cast<char>(std::rand());
            const auto r = parse(d);
            VERIFY(r.ips.empty() == (r.status != Status::kSuccess));
        }
    });
}

void live()
{
    struct Service { const char *name, *url; std::vector<std::string> ips; };
    for (const Service &s : {Service{"Cloudflare", "https://cloudflare-dns.com/dns-query", {"1.1.1.1", "1.0.0.1"}},
                             Service{"Google", "https://dns.google/dns-query", {"8.8.8.8", "8.8.4.4"}},
                             Service{"OpenDNS", "https://doh.opendns.com/dns-query", {"208.67.222.222", "208.67.220.220"}},
                             Service{"Control D", "https://freedns.controld.com/p0", {"76.76.2.11", "76.76.10.11"}}}) {
        for (const std::string &ip : s.ips) {
            Rig rig;
            rig.resolver.setEncryptedServer(s.url, {ip});
            const Result r = rig.direct("example.com", IpFamily::kBoth);
            std::printf("%s %s: %s, %zu addresses\n", s.name, ip.c_str(), r.error ? r.error->toString().c_str() : "no answer", r.ips.size());
        }
    }
}

} // namespace

int main(int argc, char **argv)
{
    g_logger = spdlog::null_logger_mt("test").get();
    const Certificate good("DNS:dns.fake.test"), wrongName("DNS:other.test"), untrusted("DNS:dns.fake.test");
    g_testTrustedCertificate = good.pem() + wrongName.pem();
    if (argc > 1 && std::string(argv[1]) == "--live") {
        live();
        return 0;
    }
    messageTests();

    PlainDnsServer plain;
    test("(control) without an encrypted server the plain one is asked", [&] {
        Rig rig;
        VERIFY(rig.direct().ips == std::vector<std::string>{"192.0.2.99"});
        VERIFY(plain.queries > 0);
        VERIFY(rig.resolver.lookupBlocked("vpn.example.com", IpFamily::kIpv4)->ips() == std::vector<std::string>{"192.0.2.99"});
    });
    plain.queries = 0;

    test("the app's own lookups over HTTPS", [&] {
        DohServer server(good);
        Rig rig;
        rig.resolver.setEncryptedServer(server.url(), {"127.0.0.1"});
        const Result r = rig.direct();
        VERIFY(r.isAnswered && r.error->isSuccess() && r.ips == kIp);
        VERIFY((rig.direct("vpn.example.com", IpFamily::kBoth).ips == std::vector<std::string>{"192.0.2.7", "2001:db8:0:0:0:0:0:7"}));
        VERIFY(rig.resolver.lookupBlocked("vpn.example.com", IpFamily::kIpv4)->ips() == kIp);
        VERIFY(server.tunnels == 0 && server.badRequests == 0 && server.queries == 4);
        VERIFY(!rig.resolver.isEncryptedServerFailing());
        // off again: plain DNS, as chosen
        rig.resolver.setEncryptedServer("", {});
        VERIFY(rig.direct().ips == std::vector<std::string>{"192.0.2.99"});
        VERIFY(server.queries == 4);
        plain.queries = 0;
    });
    test("a request of the app whose server's name is looked up over HTTPS", [&] {
        DohServer server(good);
        Rig rig;
        rig.resolver.setEncryptedServer(server.url(), {"127.0.0.1"});
        // its answer is 192.0.2.7 (a documentation address): what counts is where the question went
        const auto request = rig.http->createGetRequest("https://api.example.com/", 3000);
        std::promise<bool> done;
        const auto handle = rig.http->executeRequest(request, 0, [&](std::uint64_t, std::uint32_t, std::shared_ptr<WSNetRequestError> e, const std::string &) { done.set_value(e->isDnsError()); });
        auto f = done.get_future();
        VERIFY(f.wait_for(15s) == std::future_status::ready && !f.get());
        VERIFY(server.queries == 1 && plain.queries == 0);
    });
    test("names that do not exist, servers that fail: an error, and no question in plain text", [&] {
        DohServer server(good);
        Rig rig;
        rig.resolver.setEncryptedServer(server.url(), {"127.0.0.1"});
        for (const Behaviour b : {Behaviour::kNoSuchName, Behaviour::kServfail, Behaviour::kHttpError, Behaviour::kGarbage, Behaviour::kOtherName, Behaviour::kDrop}) {
            server.behaviour = b;
            const Result r = rig.direct();
            VERIFY(r.isAnswered && !r.error->isSuccess() && r.error->isDnsError() && r.ips.empty());
            VERIFY(rig.resolver.isEncryptedServerFailing() == (b != Behaviour::kNoSuchName && b != Behaviour::kServfail));
        }
        VERIFY(!rig.direct("not a name").error->isSuccess());
        server.behaviour = Behaviour::kAnswer;
        VERIFY(rig.direct().ips == kIp);
        VERIFY(!rig.resolver.isEncryptedServerFailing());
        VERIFY(plain.queries == 0);
    });
    test("certificates: untrusted or for another name, refused; never reported as the certificate of the app's server", [&] {
        for (const Certificate *c : {&untrusted, &wrongName}) {
            DohServer server(*c);
            Rig rig;
            rig.resolver.setEncryptedServer(server.url(), {"127.0.0.1"});
            const Result r = rig.direct();
            VERIFY(r.isAnswered && !r.error->isSuccess() && !r.error->isCertificateError());
            VERIFY(rig.resolver.isEncryptedServerFailing());
            rig.proxy("http", server.port());
            VERIFY(!rig.proxied(server.url()).error->isSuccess());
            VERIFY(server.queries == 0 && server.connections >= 2 && plain.queries == 0);
        }
    });
    test("blocked: bounded, the second address is tried, no plain text", [&] {
        DohServer server(good, "127.0.0.2");
        Rig rig;
        rig.resolver.setEncryptedServer(server.url(), {"127.0.0.3", "127.0.0.2"});  // nothing listens at the first
        VERIFY(rig.direct().ips == kIp);
        server.behaviour = Behaviour::kHold;
        const auto start = std::chrono::steady_clock::now();
        const Result r = rig.direct();
        VERIFY(r.isAnswered && !r.error->isSuccess());
        VERIFY(std::chrono::steady_clock::now() - start < 10s);
        VERIFY(plain.queries == 0);
    });
    test("the service's own name is never looked up", [&] {
        DohServer server(good);
        Rig rig;
        rig.resolver.setEncryptedServer(server.url(), {});  // no address for it
        VERIFY(!rig.direct().error->isSuccess());
        VERIFY(server.connections == 0 && plain.queries == 0);
    });
    test("through the proxy: by the service's name, in both kinds of proxy, whatever the app's own setting is", [&] {
        for (const char *scheme : {"http", "socks5h"}) {
            for (const bool isPlainSelected : {true, false}) {
                DohServer server(good);
                Rig rig;
                if (!isPlainSelected) rig.resolver.setEncryptedServer("https://127.0.0.9:1/dns-query", {"127.0.0.9"});
                rig.proxy(scheme, server.port());
                const Result r = rig.proxied(server.url());
                VERIFY(r.isAnswered && r.ips == kIp);
                VERIFY(server.tunnels == 1 && server.connections == 1 && server.target() == "dns.fake.test" && server.badRequests == 0);
                VERIFY(plain.queries == 0);
            }
        }
    });
    test("through the proxy only: without one, or with unusable settings, nothing is sent", [&] {
        DohServer server(good);
        Rig rig;
        VERIFY(!rig.proxied(server.url()).error->isSuccess());
        rig.http->setProxySettings("blocked:invalid-proxy-settings", "", "");
        VERIFY(!rig.proxied(server.url()).error->isSuccess());
        rig.proxy("http", server.port());
        rig.http->setProxySettings("", "", "");  // turned off
        VERIFY(!rig.proxied(server.url()).error->isSuccess());
        VERIFY(server.connections == 0 && plain.queries == 0);
    });
    test("the proxy fails: an error, no direct attempt", [&] {
        DohServer server(good);
        for (const Behaviour b : {Behaviour::kDrop, Behaviour::kHttpError, Behaviour::kNoSuchName}) {
            Rig rig;
            rig.proxy("socks5h", server.port());
            server.behaviour = b;
            const int before = server.connections, tunnels = server.tunnels;
            VERIFY(!rig.proxied(server.url()).error->isSuccess());
            VERIFY(server.connections - before == 1 && server.tunnels - tunnels == 1);
        }
        Rig rig;
        rig.proxy("http", 9);  // nothing listens
        const int before = server.connections;
        VERIFY(!rig.proxied(server.url()).error->isSuccess());
        VERIFY(server.connections == before && plain.queries == 0);
    });
    test("a proxy set while a direct lookup is under way stops it; it is not repeated", [&] {
        DohServer server(good);
        server.behaviour = Behaviour::kHold;
        Rig rig;
        rig.resolver.setEncryptedServer(server.url(), {"127.0.0.1", "127.0.0.1"});
        std::promise<bool> done;
        const auto handle = rig.resolver.lookup("vpn.example.com", 5, IpFamily::kIpv4,
                                                [&](std::uint64_t, const std::string &, std::shared_ptr<WSNetDnsRequestResult> r) { done.set_value(r->error()->isSuccess()); });
        while (server.queries == 0) std::this_thread::sleep_for(2ms);
        rig.proxy("http", 9);
        auto f = done.get_future();
        VERIFY(f.wait_for(3s) == std::future_status::ready && !f.get());
        std::this_thread::sleep_for(300ms);
        VERIFY(server.connections == 1 && plain.queries == 0);
    });
    test("cancelled: no result afterwards, and nothing more is sent", [&] {
        DohServer server(good);
        Rig rig;
        rig.resolver.setEncryptedServer(server.url(), {"127.0.0.1", "127.0.0.1"});
        for (int i = 0; i < 200; ++i) {
            std::atomic<bool> isReturned{false};
            std::atomic<int> late{0};
            {
                const auto handle = rig.resolver.lookup("vpn.example.com", 5, IpFamily::kBoth,
                                                        [&](std::uint64_t, const std::string &, std::shared_ptr<WSNetDnsRequestResult>) { late += isReturned; });
                std::this_thread::sleep_for(std::chrono::microseconds(i * 40));
                handle->cancel();
                isReturned = true;
            }
            rig.onThread();
            VERIFY(late == 0);
        }
        // given up before it reached the network thread: not even a connection
        std::promise<void> release;
        boost::asio::post(rig.io, [&] { release.get_future().wait(); });
        std::this_thread::sleep_for(200ms);
        const int before = server.connections;
        rig.resolver.lookup("vpn.example.com", 5, IpFamily::kIpv4, [](std::uint64_t, const std::string &, std::shared_ptr<WSNetDnsRequestResult>) { VERIFY(false); })->cancel();
        release.set_value();
        std::this_thread::sleep_for(300ms);
        VERIFY(server.connections == before && plain.queries == 0);
    });
    test("a blocked wait ends although the network thread is busy", [&] {
        DohServer server(good);
        std::promise<void> release;
        Rig rig;
        rig.resolver.setEncryptedServer(server.url(), {"127.0.0.1"});
        boost::asio::post(rig.io, [&] { release.get_future().wait(); });
        const auto start = std::chrono::steady_clock::now();
        VERIFY(!rig.resolver.lookupBlocked("vpn.example.com", IpFamily::kIpv4)->error()->isSuccess());
        VERIFY(std::chrono::steady_clock::now() - start < 12s);
        release.set_value();
    });

    // Patch 0005. The failure of a server without an address came back inside lookup(), into DnsCache, whose lock
    // was held by that same thread: the app ended (exit code 0xC0000409).
    test("a Custom server that is not complete: an error at once, once, and the event loop goes on", [&] {
        DohServer server(good);
        struct Case { std::string url; std::vector<std::string> ips; };
        for (const Case &c : {Case{"https://unset.invalid/", {}}, Case{server.url(), {}}}) {
            Rig rig;
            rig.resolver.setEncryptedServer(c.url, c.ips);
            const auto start = std::chrono::steady_clock::now();
            std::vector<std::shared_ptr<Rig::Request>> requests;
            for (int i = 0; i < 20; ++i) requests.push_back(rig.request());
            for (const auto &r : requests) VERIFY(r->wait() && r->isDnsError);
            VERIFY(std::chrono::steady_clock::now() - start < 2s);
            rig.onThread();
            const Result direct = rig.direct("vpn.example.com", IpFamily::kBoth);
            VERIFY(direct.isAnswered && direct.error->isDnsError() && direct.ips.empty());
            VERIFY(!rig.resolver.lookupBlocked("vpn.example.com", IpFamily::kIpv4)->error()->isSuccess());
            VERIFY(rig.resolver.isEncryptedServerFailing());  // the app then says so
            // the setting is completed in the same session
            rig.resolver.setEncryptedServer(server.url(), {"127.0.0.1"});
            VERIFY(!rig.resolver.isEncryptedServerFailing());
            VERIFY(rig.direct().ips == kIp);
            const auto fixed = rig.request();
            VERIFY(fixed->wait() && !fixed->isDnsError);
            // and a field is deleted again
            rig.resolver.setEncryptedServer(c.url, c.ips);
            const auto again = rig.request("https://other.example.com/");
            VERIFY(again->wait() && again->isDnsError);
            rig.onThread();
            for (const auto &r : requests) VERIFY(r->completions == 1);
            VERIFY(again->completions == 1);
        }
        VERIFY(plain.queries == 0);
    });
    test("a name that is none: the same", [&] {
        DohServer server(good);
        Rig rig;
        rig.resolver.setEncryptedServer(server.url(), {"127.0.0.1"});
        const auto r = rig.request("https://" + std::string(64, 'x') + ".example.com/");
        VERIFY(r->wait() && r->isDnsError);
        rig.onThread();
        VERIFY(r->completions == 1 && server.queries == 0 && plain.queries == 0);
        VERIFY(!rig.resolver.lookupBlocked("not a name", IpFamily::kIpv4)->error()->isSuccess());
        VERIFY(!rig.resolver.isEncryptedServerFailing());  // the server is not to blame
        rig.proxy("http", server.port());
        VERIFY(!rig.proxied(server.url(), "not a name").error->isSuccess());
        VERIFY(!rig.proxied("").error->isSuccess());
        VERIFY(server.connections == 0);
    });
    test("the answer never comes before lookup() has returned, and not at all after cancel() or the end", [&] {
        for (int i = 0; i < 300; ++i) {
            std::atomic<bool> isReturned{false}, isCanceled{false};
            std::atomic<int> inside{0}, late{0}, calls{0};
            Rig rig;
            rig.resolver.setEncryptedServer("https://unset.invalid/", {});
            const auto lookup = [&] {
                return rig.resolver.lookup("vpn.example.com", 5, IpFamily::kBoth, [&](std::uint64_t, const std::string &, std::shared_ptr<WSNetDnsRequestResult>) {
                    inside += !isReturned;
                    late += isCanceled;
                    ++calls;
                });
            };
            // on the event loop's own thread, as an HTTP request does it: nothing can overtake
            std::promise<std::shared_ptr<WSNetCancelableCallback>> handle;
            boost::asio::post(rig.io, [&] {
                auto h = lookup();
                isReturned = true;
                handle.set_value(h);
            });
            const auto h = handle.get_future().get();
            if (i % 3 == 0) {
                rig.onThread();
                VERIFY(calls == 1);
            } else if (i % 3 == 1) {
                h->cancel();
                isCanceled = true;
                rig.onThread();
            }  // else: the event loop ends with the answer still queued, or not
            VERIFY(inside == 0 && late == 0 && calls <= 1);
        }
    });
    test("an answer known at once does not wait for a busy network thread", [&] {
        std::promise<void> release;
        Rig rig;
        rig.resolver.setEncryptedServer("https://unset.invalid/", {});
        boost::asio::post(rig.io, [&] { release.get_future().wait(); });
        const auto start = std::chrono::steady_clock::now();
        VERIFY(!rig.resolver.lookupBlocked("vpn.example.com", IpFamily::kIpv4)->error()->isSuccess());
        VERIFY(std::chrono::steady_clock::now() - start < 1s);
        release.set_value();
    });

    // Patch 0006. Answers were kept by the name alone, whoever had given them.
    test("another DNS setting: nothing kept from the previous one is used, and its own is kept", [&] {
        DohServer first(good), second(good);
        second.address = 0xc0000208;  // 192.0.2.8
        const std::string other = first.url() + "/other";
        struct Setting { const char *name; std::string url; std::vector<std::string> ips; };
        const std::vector<Setting> settings{{"plain", "", {}}, {"first", first.url(), {"127.0.0.1"}}, {"second", second.url(), {"127.0.0.1"}},
                                            {"only the address differs", second.url(), {"127.0.0.1", "127.0.0.2"}},
                                            {"only the URL differs", "https://dns.fake.test:" + std::to_string(first.port()) + "/dns-query?b", {"127.0.0.1"}}};
        for (const Setting &before : settings) {
            for (const Setting &after : settings) {
                Rig rig;
                std::mutex m;
                std::map<std::uint64_t, DnsCacheResult> results;
                DnsCache cache(&rig.resolver, [&](const DnsCacheResult &r) {
                    std::lock_guard<std::mutex> l(m);
                    results[r.id] = r;
                });
                std::uint64_t id = 0;
                const auto resolve = [&](bool &isFromCache) {
                    const DnsCacheResult r = cache.resolve(++id, "api.example.com", IpFamily::kIpv4);
                    isFromCache = r.bFromCache;
                    if (r.bFromCache) return r.ips;
                    VERIFY(eventually([&] { std::lock_guard<std::mutex> l(m); return results.count(id) == 1; }));
                    std::lock_guard<std::mutex> l(m);
                    return results[id].ips;
                };
                const auto expected = [&](const Setting &s) {
                    return s.url.empty() ? kPlainIp : s.url.find(std::to_string(second.port())) != std::string::npos ? std::vector<std::string>{"192.0.2.8"} : kIp;
                };
                bool isFromCache = false;
                rig.resolver.setEncryptedServer(before.url, before.ips);
                VERIFY(resolve(isFromCache) == expected(before) && !isFromCache);
                VERIFY(resolve(isFromCache) == expected(before) && isFromCache);
                rig.resolver.setEncryptedServer(after.url, after.ips);
                const bool isSame = &before == &after;
                VERIFY(resolve(isFromCache) == expected(after));
                if (isFromCache != isSame) std::printf("  %s -> %s\n", before.name, after.name);
                VERIFY(isFromCache == isSame);
                VERIFY(resolve(isFromCache) == expected(after) && isFromCache);
            }
        }
        // other plain servers
        Rig rig;
        const std::uint64_t number = rig.resolver.configurationNumber();
        rig.resolver.setDnsServers({plainServer()});
        VERIFY(rig.resolver.configurationNumber() == number);
        rig.resolver.setDnsServers({plainServer(), "127.0.0.78"});
        VERIFY(rig.resolver.configurationNumber() != number);
        plain.queries = 0;
    });
    test("an answer that comes after the change: no connection to its address, not kept, the request goes on", [&] {
        for (const bool isFailure : {false, true}) {
            DohServer first(good), second(good);
            Targets targets({"127.0.0.21", "127.0.0.22"});
            first.address = loopback(21);
            second.address = loopback(22);
            first.behaviour = Behaviour::kHold;
            Rig rig;
            rig.resolver.setEncryptedServer(first.url(), {"127.0.0.1"});
            const auto r = rig.request(targets.url(), 8000);
            VERIFY(eventually([&] { return first.queries == 1; }));
            rig.resolver.setEncryptedServer(second.url(), {"127.0.0.1"});
            // one with the new setting meanwhile: its answer is there before the late one
            const auto meanwhile = rig.request(targets.url(), 8000);
            VERIFY(meanwhile->wait() && !meanwhile->isDnsError);
            VERIFY(targets.connections(1) == 1 && r->completions == 0);
            first.behaviour = isFailure ? Behaviour::kDrop : Behaviour::kAnswer;
            VERIFY(r->wait() && !r->isDnsError);
            VERIFY(!rig.resolver.isEncryptedServerFailing());  // the previous one's failure is not the new one's
            VERIFY(second.queries == 1);                       // kept, and the late answer has not removed it
            const auto next = rig.request(targets.url(), 8000);
            VERIFY(next->wait());
            rig.onThread();
            VERIFY(second.queries == 1 && first.queries == 1);
            VERIFY(targets.connections(0) == 0 && targets.connections(1) == 3);
            VERIFY(r->completions == 1 && meanwhile->completions == 1 && next->completions == 1);
        }
        VERIFY(plain.queries == 0);
    });
    test("changed while the firewall is being opened for the old address: that address is given up", [&] {
        DohServer first(good), second(good);
        Targets targets({"127.0.0.21", "127.0.0.22"});
        first.address = loopback(21);
        second.address = loopback(22);
        Rig rig;
        rig.resolver.setEncryptedServer(first.url(), {"127.0.0.1"});
        std::mutex m;
        std::vector<std::set<std::string>> permitted;
        std::atomic<bool> isAsked{false}, mayGoOn{false};
        rig.http->setWhitelistIpsCallback([&](const std::set<std::string> &ips) {
            {
                std::lock_guard<std::mutex> l(m);
                permitted.push_back(ips);
            }
            isAsked = true;
            while (!mayGoOn) std::this_thread::sleep_for(1ms);
        });
        const auto r = rig.request(targets.url(), 8000);
        VERIFY(eventually([&] { return isAsked.load(); }));
        rig.resolver.setEncryptedServer(second.url(), {"127.0.0.1"});
        mayGoOn = true;
        VERIFY(r->wait() && !r->isDnsError);
        VERIFY(targets.connections(0) == 0 && targets.connections(1) == 1 && r->completions == 1);
        std::lock_guard<std::mutex> l(m);
        VERIFY(permitted.size() == 3 && permitted[0] == std::set<std::string>{"127.0.0.21"} && permitted[1].empty() && permitted[2] == std::set<std::string>{"127.0.0.22"});
    });
    test("changed in the moment the lookup starts: its answer is not kept either", [&] {
        for (const bool isChanged : {true, false}) {
            SettableResolver resolver;
            DnsCacheResult delivered{};
            DnsCache cache(&resolver, [&delivered](const DnsCacheResult &r) { delivered = r; });
            resolver.isChangedMeanwhile = isChanged;
            VERIFY(!cache.resolve(1, "api.example.com", IpFamily::kIpv4).bFromCache);
            resolver.answer(resolver.id, "api.example.com", std::make_shared<Answer>());
            VERIFY(delivered.id == 1 && delivered.ips == kIp && cache.isOutdated(delivered) == isChanged);
            resolver.isChangedMeanwhile = false;
            VERIFY(cache.resolve(2, "api.example.com", IpFamily::kIpv4).bFromCache == !isChanged);
        }
    });
    test("both changed while the firewall is being opened: no new direct lookup, the request goes through the proxy", [&] {
        DohServer first(good), second(good), proxy(good);
        Targets targets({"127.0.0.21", "127.0.0.22"});
        first.address = loopback(21);
        second.address = loopback(22);
        Rig rig;
        rig.resolver.setEncryptedServer(first.url(), {"127.0.0.1"});
        std::atomic<bool> isAsked{false}, mayGoOn{false};
        rig.http->setWhitelistIpsCallback([&](const std::set<std::string> &) {
            isAsked = true;
            while (!mayGoOn) std::this_thread::sleep_for(1ms);
        });
        const auto r = rig.request(targets.url(), 8000);
        VERIFY(eventually([&] { return isAsked.load(); }));
        rig.resolver.setEncryptedServer(second.url(), {"127.0.0.1"});
        std::thread other([&] { rig.proxy("http", proxy.port()); });
        std::this_thread::sleep_for(100ms);
        mayGoOn = true;
        other.join();
        VERIFY(r->wait());
        VERIFY(proxy.tunnels == 1 && proxy.target() == "api.example.com" && r->completions == 1);
        VERIFY(second.connections == 0 && targets.connections(0) == 0 && targets.connections(1) == 0);
    });
    test("changes again and again: one completion, within the request's own time limit", [&] {
        DohServer first(good), second(good);
        first.behaviour = second.behaviour = Behaviour::kHold;
        Rig rig;
        const auto start = std::chrono::steady_clock::now();
        rig.resolver.setEncryptedServer(first.url(), {"127.0.0.1"});
        const auto r = rig.request("https://api.example.com/", 1500);
        for (int i = 0; r->completions == 0 && std::chrono::steady_clock::now() - start < 10s; ++i) {
            rig.resolver.setEncryptedServer(i % 2 ? first.url() : second.url(), {"127.0.0.1"});
            // each lookup ends soon after its server was replaced
            (i % 2 ? second : first).behaviour = Behaviour::kDrop;
            std::this_thread::sleep_for(60ms);
            (i % 2 ? second : first).behaviour = Behaviour::kHold;
        }
        VERIFY(r->completions == 1);
        VERIFY(std::chrono::steady_clock::now() - start < 6s);
        rig.onThread();
        VERIFY(r->completions == 1 && plain.queries == 0);
    });
    test("a proxy set together with another DNS server: the waiting request goes through the proxy, not directly", [&] {
        DohServer first(good), second(good), proxy(good);
        Targets targets({"127.0.0.21", "127.0.0.22"});
        first.address = loopback(21);
        second.address = loopback(22);
        first.behaviour = Behaviour::kHold;
        Rig rig;
        rig.resolver.setEncryptedServer(first.url(), {"127.0.0.1"});
        const auto r = rig.request(targets.url(), 8000);
        VERIFY(eventually([&] { return first.queries == 1; }));
        rig.resolver.setEncryptedServer(second.url(), {"127.0.0.1"});
        rig.proxy("http", proxy.port());
        first.behaviour = Behaviour::kAnswer;
        VERIFY(r->wait());
        VERIFY(proxy.tunnels == 1 && proxy.target() == "api.example.com");
        VERIFY(second.queries == 0 && targets.connections(0) == 0 && targets.connections(1) == 0 && r->completions == 1);
        plain.queries = 0;
    });
    test("the previous server's second address is not tried after the change", [&] {
        DohServer first(good), second(good);
        first.behaviour = Behaviour::kHold;
        Rig rig;
        rig.resolver.setEncryptedServer(first.url(), {"127.0.0.1", "127.0.0.1"});
        const auto r = rig.request("https://api.example.com/", 8000);
        VERIFY(eventually([&] { return first.queries == 1; }));
        rig.resolver.setEncryptedServer(second.url(), {"127.0.0.1"});
        first.behaviour = Behaviour::kDrop;
        VERIFY(eventually([&] { return second.queries == 1; }));
        std::this_thread::sleep_for(100ms);
        VERIFY(first.connections == 1 && first.queries == 1);
        r->handle->cancel();
    });
    test("encryption turned on: the plain lookups under way and waiting end, none is sent or repeated in plain text", [&] {
        for (const bool isRequest : {false, true}) {
            DohServer server(good);
            Targets targets({"127.0.0.21"});
            server.address = loopback(21);
            Rig rig;
            plain.isSilent = true;
            plain.queries = 0;
            struct Pending { std::atomic<int> calls{0}, failures{0}; } pending;
            std::vector<std::shared_ptr<WSNetCancelableCallback>> handles;
            std::vector<std::shared_ptr<Rig::Request>> requests;
            const int count = 6;
            for (int i = 0; i < count; ++i) {
                // the first one is sent, the others wait behind it
                if (isRequest)
                    requests.push_back(rig.request(targets.url() + std::to_string(i), 8000));
                else
                    handles.push_back(rig.resolver.lookup("n" + std::to_string(i) + ".example.com", 5, IpFamily::kIpv4,
                                                          [&pending](std::uint64_t, const std::string &, std::shared_ptr<WSNetDnsRequestResult> r) {
                                                              pending.failures += !r->error()->isSuccess();
                                                              ++pending.calls;
                                                          }));
                if (i == 0) VERIFY(eventually([&] { return plain.queries > 0; }));
            }
            // in the order of DnsServersConfiguration::applyTo(): then the system's servers, which must not get them
            rig.resolver.setEncryptedServer(server.url(), {"127.0.0.1"});
            std::this_thread::sleep_for(20ms);  // what was sent just before arrives
            const int before = plain.queries;
            VERIFY(before == 1);
            rig.resolver.setDnsServers({plainServer(), "127.0.0.78"});
            plain.isSilent = false;
            if (isRequest) {
                for (const auto &r : requests) VERIFY(r->wait(3s) && !r->isDnsError && r->completions == 1);
                VERIFY(targets.connections(0) == count);
            } else {
                VERIFY(eventually([&] { return pending.calls == count; }, 2s));
            }
            std::this_thread::sleep_for(2500ms);  // c-ares repeats after 2 s
            VERIFY(plain.queries == before);
            if (!isRequest) VERIFY(pending.calls == count && pending.failures == count);
            VERIFY(rig.direct().isAnswered && plain.queries == before);
            // and off again: plain works
            rig.resolver.setEncryptedServer("", {});
            VERIFY(rig.direct("again.example.com").ips == kPlainIp);
        }
        plain.queries = 0;
    });

    if (g_failures) {
        std::printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("All encrypted DNS tests passed.\n");
    return 0;
}
