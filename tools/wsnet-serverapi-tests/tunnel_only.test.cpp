// Build #43 live finding F5 (cmake/wsnet-patches/0007): while a session goes through a proxy, a request about the VPN
// tunnel uses the tunnel's adapter or fails, every other request keeps the proxy, and no lookup leaves the tunnel.
//
// The real resolver, HTTP layer and libcurl against servers of the test on 127.0.0.0/8 that note where each connection
// and query comes from. The "tunnel" is this computer's loopback adapter with the address 127.0.0.5: a socket tied to
// it is seen to come from there, any other from 127.0.0.1. Port 53: see WSNET_TEST_DNS_PORT in encrypted_dns.test.cpp.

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
#include <ares.h>
#include <spdlog/sinks/null_sink.h>
#include <spdlog/spdlog.h>

#ifndef _WIN32
    #include <net/if.h>
#endif

#include "advancedparameters.h"
#include "api/bridgeapi/bridgeapi_impl.h"
#include "decoytraffic/decoytraffic_impl.h"
#include "dnsresolver/dnsresolver.h"
#include "httpnetworkmanager/httpnetworkmanager.h"
#include "tunneltest/exitipprobe.h"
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

using boost::asio::ip::make_address;
using tcp = boost::asio::ip::tcp;
using udp = boost::asio::ip::udp;

template <typename F>
bool eventually(F f, std::chrono::milliseconds limit = 4s)
{
    for (const auto end = std::chrono::steady_clock::now() + limit; !f();) {
        if (std::chrono::steady_clock::now() > end) return false;
        std::this_thread::sleep_for(1ms);
    }
    return true;
}

class Sources
{
public:
    void add(const std::string &s)
    {
        std::lock_guard<std::mutex> l(m_);
        all_.push_back(s);
    }
    std::vector<std::string> all() const
    {
        std::lock_guard<std::mutex> l(m_);
        return all_;
    }
    size_t count() const { return all().size(); }
    // at least one, and each of them from there
    bool areAll(const std::string &address) const
    {
        const auto v = all();
        return !v.empty() && std::all_of(v.begin(), v.end(), [&](const std::string &s) { return s == address; });
    }

private:
    mutable std::mutex m_;
    std::vector<std::string> all_;
};

// A web server, or an HTTP proxy that answers instead of the server: "the exit is <name>".
class WebServer
{
public:
    explicit WebServer(const std::string &address, std::string name, unsigned short port = 0) : name_(std::move(name)), acceptor_(io_)
    {
        const tcp::endpoint at(make_address(address), port);
        acceptor_.open(at.protocol());
        acceptor_.bind(at);
        acceptor_.listen();
        acceptor_.non_blocking(true);
        thread_ = std::thread([this] { run(); });
    }
    ~WebServer()
    {
        stop_ = true;
        thread_.join();
        for (auto &t : clients_) t.join();
    }
    unsigned short port() const { return acceptor_.local_endpoint().port(); }

    Sources connections;
    Sources targets;                    // the request lines' second word
    std::atomic<bool> isSilent{false};  // accepts, and does not answer
    std::atomic<int> closedByClient{0};

private:
    void run()
    {
        while (!stop_) {
            auto s = std::make_shared<tcp::socket>(io_);
            boost::system::error_code ec;
            tcp::endpoint from;
            acceptor_.accept(*s, from, ec);
            if (ec) {
                std::this_thread::sleep_for(1ms);
                continue;
            }
            connections.add(from.address().to_string());
            s->non_blocking(true);
            clients_.emplace_back([this, s] { serve(*s); });
        }
    }
    void serve(tcp::socket &s)
    {
        std::string request;
        while (!stop_) {
            char buf[4096];
            boost::system::error_code ec;
            const size_t n = s.read_some(boost::asio::buffer(buf), ec);
            if (ec == boost::asio::error::would_block) {
                std::this_thread::sleep_for(1ms);
                continue;
            }
            if (ec) {
                ++closedByClient;
                return;
            }
            const bool isNew = request.find("\r\n\r\n") == std::string::npos;
            request.append(buf, n);
            if (!isNew || request.find("\r\n\r\n") == std::string::npos) continue;
            const size_t at = request.find(' ') + 1;
            targets.add(request.substr(at, request.find(' ', at) - at));
            if (isSilent) continue;
            const std::string text = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " + std::to_string(name_.size()) + "\r\n\r\n" + name_;
            boost::asio::write(s, boost::asio::buffer(text), ec);
            s.shutdown(tcp::socket::shutdown_send, ec);
        }
    }

    std::string name_;
    boost::asio::io_context io_;
    tcp::acceptor acceptor_;
    std::atomic<bool> stop_{false};
    std::vector<std::thread> clients_;
    std::thread thread_;
};

unsigned short dnsPort()
{
    const char *port = std::getenv("WSNET_TEST_DNS_PORT");
    return port ? static_cast<unsigned short>(std::atoi(port)) : 53;
}

class DnsServer
{
public:
    // answer: the last number of the address 127.0.0.x that every name has
    DnsServer(const std::string &address, int answer) : address_(address), answer_(answer), socket_(io_, udp::endpoint(make_address(address), dnsPort()))
    {
        socket_.non_blocking(true);
        thread_ = std::thread([this] {
            while (!stop_) {
                std::string d(1500, 0);
                udp::endpoint from;
                boost::system::error_code ec;
                const size_t n = socket_.receive_from(boost::asio::buffer(d), from, 0, ec);
                if (ec || n < 17) {
                    std::this_thread::sleep_for(1ms);
                    continue;
                }
                queries.add(from.address().to_string());
                if (isSilent) continue;
                const size_t end = d.find('\0', 12) + 5;
                const bool isA = d[end - 3] == 1;
                std::string r = d.substr(0, 2) + std::string("\x81\x80\0\1", 4) + std::string{'\0', isA ? '\1' : '\0'} + std::string(4, '\0') + d.substr(12, end - 12);
                if (isA) r += std::string("\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4\x7f\0\0", 15) + static_cast<char>(answer_);
                socket_.send_to(boost::asio::buffer(r), from, 0, ec);
            }
        });
    }
    ~DnsServer()
    {
        stop_ = true;
        thread_.join();
    }
    std::string server() const { return dnsPort() == 53 ? address_ : address_ + ":" + std::to_string(dnsPort()); }
    Sources queries;
    std::atomic<bool> isSilent{false};

private:
    std::string address_;
    int answer_;
    boost::asio::io_context io_;
    udp::socket socket_;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};

#ifdef _WIN32
const std::uint32_t kLoopback = 1;
#else
const std::uint32_t kLoopback = if_nametoindex("lo") ? if_nametoindex("lo") : if_nametoindex("lo0");
#endif
const char *const kTunnel = "127.0.0.5";

struct Rig
{
    boost::asio::io_context io;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> work{boost::asio::make_work_guard(io)};
    DnsResolver resolver{io};
    std::unique_ptr<HttpNetworkManager> http;
    std::thread thread;

    explicit Rig(const std::vector<std::string> &dns)
    {
        VERIFY(resolver.init());
        http = std::make_unique<HttpNetworkManager>(io, &resolver);
        VERIFY(http->init());
        resolver.setHttpNetworkManager(http.get());
        resolver.setDnsServers(dns);
        thread = std::thread([this] { io.run(); });
    }
    ~Rig()
    {
        work.reset();
        io.stop();
        thread.join();
        http.reset();
    }
    void setProxy(const WebServer &proxy) { http->setProxySettings("http://127.0.0.1:" + std::to_string(proxy.port())); }
    // in the engine's order
    void enterTunnel(const std::vector<std::string> &dns, const std::string &ipv4 = kTunnel, const std::string &ipv6 = "")
    {
        resolver.setDnsServersInTunnel(dns, ipv4, ipv6, kLoopback, "lo");
        http->setTunnel(ipv4, ipv6, kLoopback, "lo");
    }
    void leaveTunnel(const std::vector<std::string> &dns)
    {
        http->clearTunnel();
        resolver.setDnsServers(dns);
    }

    struct Request
    {
        std::atomic<int> completions{0};
        bool isSuccess = false;
        bool isNoTunnel = false;
        std::string error;
        std::string data;
        std::shared_ptr<WSNetCancelableCallback> handle;
        bool wait(std::chrono::milliseconds limit = 6s) const
        {
            return eventually([this] { return completions > 0; }, limit);
        }
    };
    std::shared_ptr<Request> start(const std::string &url, bool isTunnelRequired, const std::function<void(WSNetHttpRequest &)> &change = {})
    {
        const auto r = std::make_shared<Request>();
        const auto request = http->createGetRequest(url, 5000);
        request->setTunnelRequired(isTunnelRequired);
        if (change) change(*request);
        r->handle = http->executeRequest(request, 0, [r](std::uint64_t, std::uint32_t, std::shared_ptr<WSNetRequestError> e, const std::string &data) {
            r->isSuccess = e->isSuccess();
            r->error = e->toString();
            r->isNoTunnel = r->error == RequestError::createNoTunnel()->toString();
            r->data = data;
            ++r->completions;
        });
        return r;
    }
    std::string get(const std::string &url, bool isTunnelRequired, const std::function<void(WSNetHttpRequest &)> &change = {})
    {
        const auto r = start(url, isTunnelRequired, change);
        if (!r->wait()) return "no answer";
        return r->isSuccess ? r->data : r->isNoTunnel ? "no tunnel" : r->error;
    }
    struct Lookup
    {
        std::atomic<int> completions{0};
        std::vector<std::string> ips;
        std::string error;
        std::shared_ptr<WSNetCancelableCallback> handle;
    };
    std::shared_ptr<Lookup> startLookup(const std::string &name)
    {
        const auto r = std::make_shared<Lookup>();
        r->handle = resolver.lookup(name, 0, IpFamily::kIpv4, [r](std::uint64_t, const std::string &, std::shared_ptr<WSNetDnsRequestResult> d) {
            r->ips = d->ips();
            r->error = d->error()->toString();
            ++r->completions;
        });
        return r;
    }
    std::vector<std::string> lookup(const std::string &name)
    {
        const auto r = startLookup(name);
        VERIFY(eventually([&] { return r->completions == 1; }, 12s));
        return r->ips;
    }
};

void setProxyEnvironment(const std::string &value)
{
    for (const char *name : {"http_proxy", "ALL_PROXY"}) {
#ifdef _WIN32
        SetEnvironmentVariableA(name, value.empty() ? nullptr : value.c_str());
#else
        value.empty() ? unsetenv(name) : setenv(name, value.c_str(), 1);
#endif
    }
}

} // namespace

int main()
{
    g_logger = new spdlog::logger("test", std::make_shared<spdlog::sinks::null_sink_mt>());
    DnsResolver_cares::testIsLoopbackTied_ = true;

    // The site under its two addresses: 127.0.0.21 is what the tunnel's DNS says, 127.0.0.22 the other one.
    WebServer site("127.0.0.21", "tunnel exit");
    WebServer otherSite("127.0.0.22", "direct exit", site.port());
    const std::string port = ":" + std::to_string(site.port());
    const std::string url = "http://site.example" + port + "/";
    const std::vector<std::string> kTunnelIp{"127.0.0.21"}, kOtherIp{"127.0.0.22"};

    const auto test = [](const char *name, const std::function<void()> &body) {
        const int before = g_failures;
        const auto start = std::chrono::steady_clock::now();
        body();
        std::printf("%s: %s (%lld ms)\n", g_failures == before ? "ok" : "FAILED", name,
                    static_cast<long long>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count()));
        std::fflush(stdout);
    };

    test("proxied, no tunnel: a request for the tunnel is not sent, not looked up, and never given to the proxy", [&] {
        DnsServer dns("127.0.0.77", 22);
        WebServer proxy("127.0.0.1", "proxy exit");
        Rig rig({dns.server()});
        const size_t before = site.connections.count() + otherSite.connections.count();
        rig.setProxy(proxy);
        VERIFY(rig.get(url, true) == "no tunnel");
        VERIFY(rig.get("http://127.0.0.21" + port + "/", true) == "no tunnel");
        VERIFY(rig.get(url, true, [](WSNetHttpRequest &r) { r.setOverrideIp("127.0.0.21"); }) == "no tunnel");
        rig.http->setProxySettings("nonsense://127.0.0.1:1");     // refused
        VERIFY(rig.get(url, true) == "no tunnel");
        VERIFY(proxy.connections.count() == 0 && dns.queries.count() == 0);
        VERIFY(site.connections.count() + otherSite.connections.count() == before);
    });
    test("no proxy and no tunnel: as any other request", [&] {
        DnsServer dns("127.0.0.77", 22);
        Rig rig({dns.server()});
        VERIFY(rig.get(url, true) == "direct exit");
        VERIFY(dns.queries.areAll("127.0.0.1") && otherSite.connections.all().back() == "127.0.0.1");
    });
    test("proxied with a tunnel: its requests and lookups come from its address, the others keep the proxy", [&] {
        DnsServer dns("127.0.0.77", 22), tunnelDns("127.0.0.78", 21);
        WebServer proxy("127.0.0.1", "proxy exit");
        Rig rig({dns.server()});
        rig.setProxy(proxy);
        VERIFY(rig.get(url, false) == "proxy exit");
        rig.enterTunnel({tunnelDns.server()});
        const size_t before = site.connections.count();
        const size_t proxied = proxy.connections.count();
        VERIFY(rig.get(url, true) == "tunnel exit");
        VERIFY(site.connections.count() == before + 1 && site.connections.all().back() == kTunnel);
        VERIFY(tunnelDns.queries.areAll(kTunnel));
        VERIFY(proxy.connections.count() == proxied);
        const size_t queries = tunnelDns.queries.count();
        VERIFY(rig.get(url, false) == "proxy exit" && rig.get("http://127.0.0.21" + port + "/", false) == "proxy exit");
        VERIFY(site.connections.count() == before + 1 && tunnelDns.queries.count() == queries);
        // by address, as the VPN server's own services
        VERIFY(rig.get("http://127.0.0.21" + port + "/", true) == "tunnel exit" && site.connections.all().back() == kTunnel);
        VERIFY(rig.get(url, true, [](WSNetHttpRequest &r) { r.setIsEnableFreshConnect(false); }) == "tunnel exit" && site.connections.all().back() == kTunnel);
        VERIFY(dns.queries.count() == 0);
        // the tunnel ends: the proxy is still in force
        rig.leaveTunnel({dns.server()});
        VERIFY(rig.get(url, true) == "no tunnel" && rig.get(url, false) == "proxy exit");
        VERIFY(dns.queries.count() == 0);
    });
    test("a proxy named by the environment is not used for the tunnel", [&] {
        DnsServer tunnelDns("127.0.0.78", 21);
        WebServer proxy("127.0.0.1", "proxy exit"), other("127.0.0.1", "environment");
        setProxyEnvironment("http://127.0.0.1:" + std::to_string(other.port()));
        {
            Rig rig({tunnelDns.server()});
            rig.setProxy(proxy);
            rig.enterTunnel({tunnelDns.server()});
            VERIFY(rig.get(url, true) == "tunnel exit" && other.connections.count() == 0);
        }
        setProxyEnvironment("");
    });
    test("a destination that the tunnel does not carry fails: no other route, no proxy", [&] {
        DnsServer tunnelDns("127.0.0.78", 21);
        WebServer proxy("127.0.0.1", "proxy exit");
        Rig rig({tunnelDns.server()});
        rig.setProxy(proxy);
        rig.enterTunnel({tunnelDns.server()});
        const auto started = std::chrono::steady_clock::now();
        const auto r = rig.start(url, true, [](WSNetHttpRequest &q) { q.setOverrideIp("192.0.2.1"); });
        VERIFY(r->wait() && !r->isSuccess && r->completions == 1);
#ifdef _WIN32
        VERIFY(std::chrono::steady_clock::now() - started < 2s);  // refused by the system, not a timeout
#endif
        VERIFY(proxy.connections.count() == 0);
        // the same for its DNS: outside the tunnel's reach means no answer
        rig.enterTunnel({"192.0.2.1"});
        VERIFY(rig.lookup("site.example").empty() && rig.get(url, true) != "tunnel exit");
        VERIFY(proxy.connections.count() == 0 && tunnelDns.queries.count() == 0);
    });
    test("an address family that the tunnel does not have is not used, for connections and for DNS", [&] {
        WebServer v6("::1", "ipv6 exit");
        DnsServer tunnelDns("127.0.0.78", 21);
        WebServer proxy("127.0.0.1", "proxy exit");
        Rig rig({tunnelDns.server()});
        rig.setProxy(proxy);
        const std::string v6Url = "http://site.example:" + std::to_string(v6.port()) + "/";
        const auto overV6 = [](WSNetHttpRequest &r) {
            r.setIpFamily(IpFamily::kIpv6);
            r.setOverrideIp("::1");
        };
        rig.enterTunnel({tunnelDns.server()});
        VERIFY(rig.get(v6Url, true, overV6) != "ipv6 exit" && v6.connections.count() == 0);
        rig.enterTunnel({tunnelDns.server()}, kTunnel, "::1");
        VERIFY(rig.get(v6Url, true, overV6) == "ipv6 exit" && v6.connections.areAll("::1"));
        rig.enterTunnel({tunnelDns.server()}, "", "::1");
        const size_t queries = tunnelDns.queries.count(), before = site.connections.count();
        VERIFY(rig.lookup("site.example").empty() && tunnelDns.queries.count() == queries);
        VERIFY(rig.get("http://127.0.0.21" + port + "/", true) != "tunnel exit" && site.connections.count() == before);
        VERIFY(proxy.connections.count() == 0);
    });
    test("an adapter that is not known: no requests for the tunnel, no lookups", [&] {
        DnsServer tunnelDns("127.0.0.78", 21);
        WebServer proxy("127.0.0.1", "proxy exit");
        Rig rig({tunnelDns.server()});
        rig.setProxy(proxy);
        rig.resolver.setDnsServersInTunnel({tunnelDns.server()}, kTunnel, "", 0, "");
        rig.http->setTunnel(kTunnel, "", 0, "");
        VERIFY(rig.get(url, true) == "no tunnel" && rig.lookup("site.example").empty());
        VERIFY(tunnelDns.queries.count() == 0 && proxy.connections.count() == 0);
    });
    test("the tunnel ends during a lookup or a request: ended at once, once, and not continued elsewhere", [&] {
        for (const int how : {0, 1, 2}) {       // cleared, another tunnel, another proxy
            for (const bool isLookup : {true, false}) {
                DnsServer dns("127.0.0.77", 22), tunnelDns("127.0.0.78", 21);
                WebServer proxy("127.0.0.1", "proxy exit"), nextProxy("127.0.0.1", "next proxy");
                Rig rig({dns.server()});
                rig.setProxy(proxy);
                rig.enterTunnel({tunnelDns.server()});
                tunnelDns.isSilent = isLookup;
                site.isSilent = !isLookup;
                const size_t before = site.connections.count();
                const int closed = site.closedByClient;
                const auto r = rig.start(url, true);
                VERIFY(eventually([&] { return isLookup ? tunnelDns.queries.count() > 0 : site.connections.count() > before; }));
                std::this_thread::sleep_for(20ms);
                const size_t queries = tunnelDns.queries.count();
                if (how == 0) rig.leaveTunnel({dns.server()});
                if (how == 1) rig.enterTunnel({tunnelDns.server()}, "127.0.0.6");
                if (how == 2) rig.setProxy(nextProxy);
                VERIFY(r->wait(500ms) && r->isNoTunnel);
                if (!isLookup) VERIFY(eventually([&] { return site.closedByClient > closed; }, 1s));
                std::this_thread::sleep_for(isLookup ? 2300ms : 100ms);  // c-ares repeats after 2 s
                VERIFY(r->completions == 1);
                VERIFY(tunnelDns.queries.count() == queries && dns.queries.count() == 0);
                VERIFY(proxy.connections.count() == 0 && nextProxy.connections.count() == 0);
                VERIFY(otherSite.connections.all().back() == "127.0.0.1" && site.connections.count() == before + !isLookup);
                tunnelDns.isSilent = site.isSilent = false;
                if (how == 1) VERIFY(rig.get(url, true) == "tunnel exit" && site.connections.all().back() == "127.0.0.6");
                if (how != 1) VERIFY(rig.get(url, true) == "no tunnel");
            }
        }
    });
    test("the resolver in the tunnel: only its servers, nothing remembered from before or after, the system's never", [&] {
        DnsServer dns("127.0.0.77", 22), tunnelDns("127.0.0.78", 21);
        Rig rig({dns.server()});
        VERIFY(!rig.resolver.isInTunnel() && rig.lookup("a.example") == kOtherIp && dns.queries.areAll("127.0.0.1"));
        const size_t before = dns.queries.count();
        rig.resolver.setDnsServersInTunnel({tunnelDns.server()}, kTunnel, "", kLoopback, "lo");
        VERIFY(rig.resolver.isInTunnel() && rig.lookup("a.example") == kTunnelIp && rig.lookup("a.example") == kTunnelIp);
        VERIFY(tunnelDns.queries.areAll(kTunnel) && tunnelDns.queries.count() == 2 && dns.queries.count() == before);
        // the same again changes nothing
        tunnelDns.isSilent = true;
        const auto pending = rig.startLookup("b.example");
        VERIFY(eventually([&] { return tunnelDns.queries.count() == 3; }));
        rig.resolver.setDnsServersInTunnel({tunnelDns.server()}, kTunnel, "", kLoopback, "lo");
        std::this_thread::sleep_for(100ms);
        VERIFY(pending->completions == 0);
        // no server: fails at once
        rig.resolver.setDnsServersInTunnel({}, kTunnel, "", kLoopback, "lo");
        VERIFY(eventually([&] { return pending->completions == 1; }, 500ms));
        const auto started = std::chrono::steady_clock::now();
        const auto none = rig.startLookup("a.example");
        VERIFY(eventually([&] { return none->completions == 1; }, 500ms) && none->ips.empty());
        VERIFY(std::chrono::steady_clock::now() - started < 500ms);
        // refused for want of a server, not asked of the system's over an adapter that happens not to reach them
        VERIFY(none->error.find(ares_strerror(ARES_ENOSERVER)) != std::string::npos);
        VERIFY(rig.lookup("127.0.0.21") == kTunnelIp);     // an address needs no server
        VERIFY(!rig.resolver.lookupBlocked("a.example", IpFamily::kIpv4)->error()->isSuccess());
        // and out of it again
        tunnelDns.isSilent = false;
        const size_t queries = tunnelDns.queries.count();
        rig.resolver.setDnsServers({dns.server()});
        VERIFY(!rig.resolver.isInTunnel() && rig.lookup("a.example") == kOtherIp && dns.queries.areAll("127.0.0.1"));
        VERIFY(tunnelDns.queries.count() == queries && dns.queries.count() == before + 1);
    });
    test("into and out of the tunnel with many lookups under way: none is repeated on the other side", [&] {
        for (const bool isInto : {true, false}) {
            DnsServer dns("127.0.0.77", 22), tunnelDns("127.0.0.78", 21);
            Rig rig({dns.server()});
            if (!isInto) rig.resolver.setDnsServersInTunnel({tunnelDns.server()}, kTunnel, "", kLoopback, "lo");
            DnsServer &from = isInto ? dns : tunnelDns, &to = isInto ? tunnelDns : dns;
            from.isSilent = true;
            std::vector<std::shared_ptr<Rig::Lookup>> all;
            for (int i = 0; i < 20; ++i) all.push_back(rig.startLookup("n" + std::to_string(i) + ".example"));
            VERIFY(eventually([&] { return from.queries.count() > 0; }));
            if (isInto)
                rig.resolver.setDnsServersInTunnel({tunnelDns.server()}, kTunnel, "", kLoopback, "lo");
            else
                rig.resolver.setDnsServers({dns.server()});
            VERIFY(eventually([&] { return std::all_of(all.begin(), all.end(), [](const auto &l) { return l->completions == 1; }); }, 1s));
            const size_t sent = from.queries.count();
            std::this_thread::sleep_for(2300ms);
            VERIFY(from.queries.count() == sent && to.queries.count() == 0);
            VERIFY(std::all_of(all.begin(), all.end(), [](const auto &l) { return l->completions == 1 && l->ips.empty(); }));
            VERIFY(rig.lookup("n1.example") == (isInto ? kTunnelIp : kOtherIp));
        }
    });
    test("a lookup that still waits when the tunnel comes or goes is stopped too", [&] {
        for (const bool isInto : {true, false}) {
            DnsServer dns("127.0.0.77", 22), tunnelDns("127.0.0.78", 21);
            Rig rig({dns.server()});
            if (!isInto) rig.resolver.setDnsServersInTunnel({tunnelDns.server()}, kTunnel, "", kLoopback, "lo");
            // Both in a callback of the resolver's thread: it cannot take the lookup before the change.
            std::shared_ptr<Rig::Lookup> waiting;
            std::atomic_bool isChanged{false};
            const auto first = rig.resolver.lookup("first.example", 0, IpFamily::kIpv4, [&](std::uint64_t, const std::string &, std::shared_ptr<WSNetDnsRequestResult>) {
                waiting = rig.startLookup("waiting.example");
                if (isInto)
                    rig.resolver.setDnsServersInTunnel({tunnelDns.server()}, kTunnel, "", kLoopback, "lo");
                else
                    rig.resolver.setDnsServers({dns.server()});
                isChanged = true;
            });
            VERIFY(eventually([&] { return isChanged.load(); }) && eventually([&] { return waiting->completions == 1; }, 1s));
            VERIFY(waiting->ips.empty() && (isInto ? tunnelDns : dns).queries.count() == 0);
            VERIFY(rig.lookup("waiting.example") == (isInto ? kTunnelIp : kOtherIp));
        }
    });
    test("encrypted DNS is not used in the tunnel, and is again after it", [&] {
        DnsServer dns("127.0.0.77", 22), tunnelDns("127.0.0.78", 21);
        WebServer service("127.0.0.1", "not a DNS message");
        Rig rig({dns.server()});
        rig.resolver.setEncryptedServer("https://dns.example:" + std::to_string(service.port()) + "/dns-query", {"127.0.0.1"});
        rig.resolver.setDnsServersInTunnel({tunnelDns.server()}, kTunnel, "", kLoopback, "lo");
        VERIFY(rig.lookup("a.example") == kTunnelIp && !rig.resolver.lookupBlocked("a.example", IpFamily::kIpv4)->ips().empty());
        VERIFY(service.connections.count() == 0);
        const size_t queries = tunnelDns.queries.count();
        rig.resolver.setDnsServers({dns.server()});
        VERIFY(rig.lookup("a.example").empty() && service.connections.count() > 0);
        VERIFY(dns.queries.count() == 0 && tunnelDns.queries.count() == queries);
    });
    test("a DNS server on this computer needs no tunnel address", [&] {
        DnsResolver_cares::testIsLoopbackTied_ = false;
        DnsServer local("127.0.0.78", 21);
        Rig rig({local.server()});
        rig.resolver.setDnsServersInTunnel({local.server()}, "10.8.0.2", "", kLoopback, "lo");
        VERIFY(rig.lookup("a.example") == kTunnelIp && local.queries.areAll("127.0.0.1"));
        DnsResolver_cares::testIsLoopbackTied_ = true;
    });
    test("the exit IP probes, the VPN server's API and decoy traffic: only over the tunnel", [&] {
        WebServer proxy("127.0.0.1", "192.0.2.50");
        DnsServer dns("127.0.0.77", 22);
        // In the tunnel they would go to real addresses: only without one here. Each of them must have been refused by
        // the tunnel rule; through the proxy they would have been seen there.
        struct Recorder : HttpNetworkManager
        {
            using HttpNetworkManager::HttpNetworkManager;
            std::mutex m;
            std::vector<std::pair<std::string, bool>> requests;
            std::shared_ptr<WSNetCancelableCallback> executeRequestEx(const std::shared_ptr<WSNetHttpRequest> &r, std::uint64_t id, WSNetHttpNetworkManagerFinishedCallback f,
                                                                      WSNetHttpNetworkManagerProgressCallback p, WSNetHttpNetworkManagerReadyDataCallback d) override
            {
                {
                    std::lock_guard<std::mutex> l(m);
                    requests.emplace_back(r->url(), r->isTunnelRequired());
                }
                return HttpNetworkManager::executeRequestEx(r, id, f, p, d);
            }
            size_t count()
            {
                std::lock_guard<std::mutex> l(m);
                return requests.size();
            }
        };
        boost::asio::io_context io;
        auto work = boost::asio::make_work_guard(io);
        DnsResolver resolver(io);
        VERIFY(resolver.init());
        resolver.setDnsServers({dns.server()});
        Recorder http(io, &resolver);
        VERIFY(http.init());
        http.setProxySettings("http://127.0.0.1:" + std::to_string(proxy.port()));
        std::thread thread([&] { io.run(); });

        ExitIpProbe probe(&http);
        std::atomic<int> failed{0}, succeeded{0};
        const auto onProbe = [&](ApiRetCode code, const std::string &) { ++(code == ApiRetCode::kSuccess ? succeeded : failed); };
        boost::asio::post(io, [&] {
            probe.probe(IpFamily::kIpv4, 3000, std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(onProbe));
            probe.probe(IpFamily::kIpv6, 3000, std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(onProbe));
        });
        VERIFY(eventually([&] { return failed == 2; }) && succeeded == 0);  // the proxy's exit is not reported as the VPN's

        PersistentSettings settings("");
        AdvancedParameters parameters;
        BridgeAPI_impl bridge(&http, settings, &parameters, std::make_shared<ConnectState>());
        const size_t before = http.count();
        boost::asio::post(io, [&] { bridge.setConnectedState(true); });     // asks for its token
        VERIFY(eventually([&] { return http.count() > before; }));

        DecoyTraffic_impl decoy(io, &http, true, 1000);
        const size_t beforeDecoy = http.count();
        decoy.start(0);
        VERIFY(eventually([&] { return http.count() > beforeDecoy; }));
        std::this_thread::sleep_for(100ms);
        decoy.stop();

        for (const auto &[address, isTunnelRequired] : http.requests) {
            if (!isTunnelRequired) std::printf("  not limited to the tunnel: %s\n", address.c_str());
            VERIFY(isTunnelRequired);
        }
        VERIFY(proxy.connections.count() == 0 && dns.queries.count() == 0);
        work.reset();
        io.stop();
        thread.join();
    });

    if (g_failures) {
        std::printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("All tunnel-only request tests passed.\n");
    return 0;
}
