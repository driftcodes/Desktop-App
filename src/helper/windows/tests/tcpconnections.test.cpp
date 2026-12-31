// Tests for the choice of connections that "Terminate Sockets" ends (tcp_connections_plan.h), finding F4 of build #43's live
// test: a proxy on this computer carries the VPN, and ending its connections made OpenVPN reconnect without end.
// Tables only, no socket is touched. No external test framework; returns the number of failed checks.

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "tcp_connections_plan.h"

namespace
{

int g_failures = 0;

bool check(bool ok, const char *expr, int line)
{
    if (!ok) {
        ++g_failures;
        printf("FAIL (line %d): %s\n", line, expr);
    }
    return ok;
}

#define VERIFY(expr) check(!!(expr), #expr, __LINE__)

using namespace tcp_connections;
using Status = Transport::Status;

enum Pid : uint32_t { kSystem = 4, kOpenVpn = 100, kCtrld = 101, kApp = 102, kCore = 200, kCoreUi = 201, kSecondProxy = 210, kBrowser = 300, kMail = 301, kSsh = 302 };

Endpoint at(const std::string &ip, uint16_t port)
{
    return {types::IpAddress(ip), port};
}

// What runs on the computer, by name, so that a failure can be read.
struct Computer
{
    std::vector<Connection> table;
    std::vector<std::string> names;
    std::optional<SessionProxy> session = SessionProxy{at("127.0.0.1", 2090), kOpenVpn};
    std::set<uint32_t> listed;  // split tunneling's
    bool isExclude = true;
    bool keepLocal = false;

    void add(const std::string &name, uint32_t pid, Endpoint local, Endpoint remote, State state = State::kEstablished)
    {
        table.push_back({state, local, remote, pid});
        names.push_back(name);
    }
    void listen(uint32_t pid, Endpoint local)
    {
        add("listener", pid, local, at(local.ip.isV4() ? "0.0.0.0" : "::", 0), State::kListen);
    }
    // Both ends of one on this computer: "name" and "name'".
    void pair(const std::string &name, uint32_t client, Endpoint clientEnd, uint32_t server, Endpoint serverEnd)
    {
        add(name, client, clientEnd, serverEnd);
        add(name + "'", server, serverEnd, clientEnd);
    }
    Transport transport() const { return findTransport(table, session); }
    std::set<std::string> ended() const
    {
        std::set<std::string> result;
        const auto isLocal = [](const types::IpAddress &ip) { return ip.isLoopbackOrUnspecified() || (ip.isV4() && (ip.bytes()[0] == 192 || ip.bytes()[0] == 10)); };
        for (const size_t i : connectionsToEnd(table, transport(), keepLocal, isExclude, isLocal, [](uint32_t p) { return p == kCtrld; },
                                               [](uint32_t p) { return p == kOpenVpn || p == kApp; }, [this](uint32_t p) { return listed.count(p) > 0; })) {
            result.insert(names[i]);
        }
        return result;
    }
};

using Names = std::set<std::string>;

// The live test's computer: Throne's core serves the proxy, other programs run.
Computer usual(const std::string &proxyIp = "127.0.0.1", const std::string &listenIp = "127.0.0.1")
{
    Computer c;
    c.session = SessionProxy{at(proxyIp, 2090), kOpenVpn};
    c.listen(kCore, at(listenIp, 2090));
    c.pair("vpn", kOpenVpn, at(proxyIp, 50001), kCore, at(proxyIp, 2090));
    c.add("proxy to server", kCore, at("192.168.1.5", 50002), at("203.0.113.9", 443));
    c.add("browser", kBrowser, at("192.168.1.5", 50003), at("198.51.100.1", 443));
    c.add("mail", kMail, at("192.168.1.5", 50004), at("198.51.100.2", 993));
    c.add("ssh", kSsh, at("192.168.1.5", 22), at("198.51.100.3", 60000));
    return c;
}

void testLocalProxyCarriesTheVpn()
{
    // Before: "vpn'" and "proxy to server" were ended as well, on every connection.
    VERIFY(usual().ended() == (Names{"browser", "mail", "ssh"}));
    VERIFY(usual().transport().status == Status::kVerified && usual().transport().owners == std::set<uint32_t>{kCore});
    // Every address of a proxy here; a listener on all addresses, IPv6's too.
    for (const char *ip : {"127.0.0.1", "127.0.0.9", "192.168.1.5", "::1", "fd00::5"}) {
        for (const char *listenIp : {"0.0.0.0", "::", ip}) {
            VERIFY(usual(ip, listenIp).ended() == (Names{"browser", "mail", "ssh"}));
        }
    }
    // Again and again, as after each connection, rotation and pin: it stays connected.
    Computer c = usual();
    for (int i = 0; i < 5; ++i) {
        const Names ended = c.ended();
        Computer next = c;
        next.table.clear();
        next.names.clear();
        for (size_t j = 0; j < c.table.size(); ++j) {
            if (ended.count(c.names[j]) == 0) {
                next.table.push_back(c.table[j]);
                next.names.push_back(c.names[j]);
            }
        }
        c = next;
        VERIFY(std::count(c.names.begin(), c.names.end(), "vpn") == 1 && std::count(c.names.begin(), c.names.end(), "vpn'") == 1);
        VERIFY(std::count(c.names.begin(), c.names.end(), "proxy to server") == 1);
    }
}

void testOnlyTheTransportIsLeft()
{
    Computer c = usual();
    // Other users of the proxy, of this computer and of the network: their ends, and the proxy's to them.
    c.pair("browser to proxy", kBrowser, at("127.0.0.1", 50010), kCore, at("127.0.0.1", 2090));
    c.add("lan to proxy", kCore, at("192.168.1.5", 2090), at("192.168.1.77", 40000));
    c.add("internet to proxy", kCore, at("192.168.1.5", 2090), at("198.51.100.77", 40000));
    // The proxy's own window, and a program that serves something else.
    c.listen(kCore, at("127.0.0.1", 9000));
    c.pair("window", kCoreUi, at("127.0.0.1", 50011), kCore, at("127.0.0.1", 9000));
    c.add("window to elsewhere", kCoreUi, at("192.168.1.5", 50012), at("198.51.100.9", 443));
    c.listen(kMail, at("127.0.0.1", 2091));
    c.pair("other proxy", kBrowser, at("127.0.0.1", 50013), kMail, at("127.0.0.1", 2091));
    VERIFY(c.ended() == (Names{"browser", "mail", "ssh", "browser to proxy", "browser to proxy'", "lan to proxy", "internet to proxy", "window",
                               "window'", "window to elsewhere", "other proxy", "other proxy'"}));
    // The rest of the rules as before: Windscribe's own stay, ctrld's go, local ones stay if asked.
    c.pair("app to proxy", kApp, at("127.0.0.1", 50014), kCore, at("127.0.0.1", 2090));
    c.add("ctrld", kCtrld, at("192.168.1.5", 50015), at("198.51.100.8", 443));
    VERIFY(c.ended().count("app to proxy") == 0 && c.ended().count("ctrld") == 1);
    c.keepLocal = true;
    VERIFY(c.ended() == (Names{"browser", "mail", "ssh", "internet to proxy", "window to elsewhere", "ctrld"}));
}

void testSplitTunneling()
{
    // Exclusive with the proxy excluded or not, inclusive with it included or not: the VPN stays, the list still counts.
    for (const bool isCoreListed : {false, true}) {
        Computer c = usual();
        c.listed = {kMail};
        if (isCoreListed) {
            c.listed.insert(kCore);
        }
        VERIFY(c.ended() == (Names{"browser", "ssh"}));
        c.isExclude = false;
        VERIFY(c.ended() == Names{"mail"});
    }
}

void testNothingToProtect()
{
    const Names all = {"vpn'", "proxy to server", "browser", "mail", "ssh"};
    // No proxy: as before, also for a program that listens at the port a proxy had once.
    Computer c = usual();
    c.session.reset();
    VERIFY(c.ended() == all && c.transport().status == Status::kNone);
    // Started with another proxy than the one that is connected to; another program's connection to this proxy.
    c = usual();
    c.session->proxy.port = 2091;
    VERIFY(c.ended() == all);
    c = usual();
    c.session->proxy.ip = types::IpAddress(std::string("127.0.0.2"));
    VERIFY(c.ended() == all);
    c = usual();
    c.session->openVpnPid = kApp;
    VERIFY(c.ended() == all && c.transport().status == Status::kNone);
    // A listener alone verifies nothing: OpenVPN is not connected to it.
    c = usual();
    c.table.erase(c.table.begin() + 1, c.table.begin() + 3);
    c.names.erase(c.names.begin() + 1, c.names.begin() + 3);
    VERIFY(c.ended() == (Names{"proxy to server", "browser", "mail", "ssh"}));
}

void testRemoteProxy()
{
    // On another computer: OpenVPN's connection is Windscribe's own, everything else goes. A program here that listens at the
    // same port is not the proxy.
    for (const char *proxyIp : {"203.0.113.50", "192.168.1.50"}) {
        Computer c;
        c.session = SessionProxy{at(proxyIp, 2090), kOpenVpn};
        c.add("vpn", kOpenVpn, at("192.168.1.5", 50001), at(proxyIp, 2090));
        c.listen(kCore, at("0.0.0.0", 2090));
        c.add("core", kCore, at("192.168.1.5", 50002), at("203.0.113.9", 443));
        c.add("browser", kBrowser, at("192.168.1.5", 50003), at("198.51.100.1", 443));
        VERIFY(c.transport().status == Status::kNone);
        VERIFY(c.ended() == (Names{"core", "browser"}));
    }
}

void testOwnerChanges()
{
    // The proxy was restarted and has another process id; the old one belongs to another program now.
    Computer c = usual();
    VERIFY(c.ended().count("browser") == 1);
    for (Connection &row : c.table) {
        row.pid = row.pid == kCore ? uint32_t(kSecondProxy) : row.pid == kBrowser ? uint32_t(kCore) : row.pid;
    }
    VERIFY(c.ended() == (Names{"browser", "mail", "ssh"}));
    // Two programs listen, on the address and on all of them: the one that is connected is the proxy.
    c = usual();
    c.listen(kMail, at("0.0.0.0", 2090));
    VERIFY(c.ended() == (Names{"browser", "mail", "ssh"}));
    // Two processes serve OpenVPN's connections (UDP through SOCKS has a second one while it changes).
    c = usual();
    c.pair("vpn2", kOpenVpn, at("127.0.0.1", 50020), kSecondProxy, at("127.0.0.1", 2090));
    c.add("second to server", kSecondProxy, at("192.168.1.5", 50021), at("203.0.113.9", 443));
    VERIFY(c.ended() == (Names{"browser", "mail", "ssh"}));
}

void testChainOnThisComputer()
{
    // The proxy hands over to another one here, which has the connection to the server.
    Computer c = usual();
    const auto server = std::find(c.names.begin(), c.names.end(), "proxy to server") - c.names.begin();
    c.table[server].pid = kSecondProxy;
    c.listen(kSecondProxy, at("127.0.0.1", 1080));
    c.pair("chain", kCore, at("127.0.0.1", 50030), kSecondProxy, at("127.0.0.1", 1080));
    c.pair("browser to second", kBrowser, at("127.0.0.1", 50031), kSecondProxy, at("127.0.0.1", 1080));
    VERIFY(c.ended() == (Names{"browser", "mail", "ssh", "browser to second", "browser to second'"}));
    // The second one has no TCP connection of its own (its way out is UDP): the hop stays, the rest is ended.
    c.table.erase(c.table.begin() + server);
    c.names.erase(c.names.begin() + server);
    VERIFY(c.ended() == (Names{"browser", "mail", "ssh", "browser to second", "browser to second'"}));
}

void testMixedChain()
{
    // Review of the corrections, 3: the first proxy has a connection to elsewhere besides, for another program or its own
    // rules. Before, that one alone made the VPN's hop and the second proxy's connection to the server be ended.
    Computer c = usual();
    c.add("ctrld", kCtrld, at("192.168.1.5", 50015), at("198.51.100.8", 443));
    const auto server = std::find(c.names.begin(), c.names.end(), "proxy to server") - c.names.begin();
    c.table[server].pid = kSecondProxy;
    c.listen(kSecondProxy, at("127.0.0.1", 1080));
    c.pair("chain", kCore, at("127.0.0.1", 50030), kSecondProxy, at("127.0.0.1", 1080));
    VERIFY(c.transport().status == Status::kVerified);
    VERIFY(c.ended() == (Names{"browser", "mail", "ssh", "ctrld"}));
    Computer mixed = c;
    mixed.add("other", kCore, at("192.168.1.5", 50029), at("198.51.100.17", 443));
    VERIFY(mixed.transport().status == Status::kAmbiguous && isCleanupSkipped(mixed.transport().status));
    VERIFY(mixed.ended() == Names{"ctrld"});
    mixed.isExclude = false;
    mixed.listed = {kMail, kCore, kSecondProxy};
    VERIFY(mixed.ended() == Names{"ctrld"});
    // Over IPv6 likewise.
    mixed = c;
    mixed.add("other", kCore, at("fd00::5", 50029), at("2001:db8::17", 443));
    VERIFY(mixed.transport().status == Status::kAmbiguous);
    // Three in a row, the extra connection at the one in the middle.
    mixed = c;
    mixed.table[server].pid = 220;
    mixed.listen(220, at("127.0.0.1", 1090));
    mixed.pair("chain 2", kSecondProxy, at("127.0.0.1", 50040), 220, at("127.0.0.1", 1090));
    VERIFY(mixed.ended() == (Names{"browser", "mail", "ssh", "ctrld"}));
    mixed.add("other", kSecondProxy, at("192.168.1.5", 50029), at("198.51.100.17", 443));
    VERIFY(mixed.transport().status == Status::kAmbiguous && mixed.ended() == Names{"ctrld"});
    // The second one's way out is UDP, which the table does not show: the hop to it stays, nothing is ambiguous.
    mixed = c;
    mixed.table[server].pid = kCore;
    VERIFY(mixed.transport().status == Status::kVerified);
    VERIFY(mixed.ended() == (Names{"browser", "mail", "ssh", "ctrld"}));
    // The next one's process is not to be seen.
    for (const int how : {0, 1, 2}) {
        mixed = c;
        const auto end = std::find(mixed.names.begin(), mixed.names.end(), "chain'") - mixed.names.begin();
        if (how == 0) {
            mixed.table.erase(mixed.table.begin() + end);
            mixed.names.erase(mixed.names.begin() + end);
        } else {
            mixed.table[end].pid = how == 1 ? 0u : uint32_t(kSystem);
        }
        VERIFY(mixed.transport().status == Status::kAmbiguous && mixed.ended() == Names{"ctrld"});
    }
    // What others opened to the proxy, and a server of its own, make no chain: the ordinary cleanup goes on.
    mixed = usual();
    mixed.pair("browser to proxy", kBrowser, at("127.0.0.1", 50010), kCore, at("127.0.0.1", 2090));
    mixed.listen(kCore, at("127.0.0.1", 9000));
    mixed.pair("itself", kCore, at("127.0.0.1", 50011), kCore, at("127.0.0.1", 9000));
    VERIFY(mixed.transport().status == Status::kVerified);
    VERIFY(mixed.ended() == (Names{"browser", "mail", "ssh", "browser to proxy", "browser to proxy'"}));
}

void testProxyClientsWithAllowLan()
{
    // "Allow LAN" keeps every connection to this computer and the network, as before, a program's to the proxy included; its
    // connections to elsewhere end either way.
    Computer c = usual();
    c.pair("browser to proxy", kBrowser, at("127.0.0.1", 50010), kCore, at("127.0.0.1", 2090));
    VERIFY(c.ended() == (Names{"browser", "mail", "ssh", "browser to proxy", "browser to proxy'"}));
    c.keepLocal = true;
    VERIFY(c.ended() == (Names{"browser", "mail", "ssh"}));
}

void testRestartedHelper()
{
    // The helper was restarted, OpenVPN and its connection to the proxy go on: this instance has no session.
    const auto isForgotten = [](const Computer &c) {
        return isSessionForgotten(c.table, [](uint32_t p) { return p == kOpenVpn; }, [](uint32_t p) { return p == kOpenVpn || p == kApp; });
    };
    Computer c = usual();
    c.session.reset();
    VERIFY(isForgotten(c));
    // Its management connection, which the app opened; and stunnel's or wstunnel's, Windscribe's own. No proxy: as before.
    c = Computer();
    c.session.reset();
    c.listen(kOpenVpn, at("127.0.0.1", 7000));
    c.pair("management", kApp, at("127.0.0.1", 50050), kOpenVpn, at("127.0.0.1", 7000));
    VERIFY(!isForgotten(c));
    c.listen(kApp, at("127.0.0.1", 1194));
    c.pair("stealth", kOpenVpn, at("127.0.0.1", 50051), kApp, at("127.0.0.1", 1194));
    c.add("vpn", kOpenVpn, at("192.168.1.5", 50052), at("203.0.113.9", 443));
    VERIFY(!isForgotten(c));
}

void testUnidentifiedOwner()
{
    // No end is found, or Windows itself holds it: nothing but ctrld's is ended, and the caller learns it.
    for (const int how : {0, 1, 2}) {
        Computer c = usual();
        c.add("ctrld", kCtrld, at("192.168.1.5", 50015), at("198.51.100.8", 443));
        if (how == 0) {
            c.table.erase(c.table.begin() + 2);
            c.names.erase(c.names.begin() + 2);
        } else {
            c.table[2].pid = how == 1 ? 0u : uint32_t(kSystem);
        }
        VERIFY(c.transport().status == Status::kUnidentified && c.transport().owners.empty());
        VERIFY(c.ended() == Names{"ctrld"});
        c.isExclude = false;
        c.listed = {kMail, kCore};
        VERIFY(c.ended() == Names{"ctrld"});
    }
}

void testOneWayToEndConnections()
{
    // Both of the helper's ways here, the command and a split tunneling change, use the function that asks for the session's
    // proxy itself; nothing else ends connections.
    const std::string path = __FILE__;
    const std::string dir = path.substr(0, path.find_last_of("/\\") + 1) + "../";
    const auto read = [&](const char *name) {
        std::ifstream file(dir + name, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    };
    const std::string close = read("close_tcp_connections.cpp");
    if (close.empty()) {
        printf("sources not found, one check left out\n");
        return;
    }
    VERIFY(close.find("findTransport(connections, session)") != std::string::npos);
    VERIFY(close.find("OpenVPNController::instance().sessionProxy()") != std::string::npos);
    VERIFY(close.find("!session && tcp_connections::isSessionForgotten(") != std::string::npos);
    VERIFY(close.find("return !tcp_connections::isCleanupSkipped(transport.status);") != std::string::npos);
    for (const char *name : {"process_command.cpp", "split_tunneling/split_tunneling.cpp"}) {
        const std::string source = read(name);
        VERIFY(source.find("CloseTcpConnections::closeAllTcpConnections(") != std::string::npos);
        VERIFY(source.find("SetTcpEntry") == std::string::npos);
    }
}

}  // namespace

int main()
{
    testLocalProxyCarriesTheVpn();
    testOnlyTheTransportIsLeft();
    testSplitTunneling();
    testNothingToProtect();
    testRemoteProxy();
    testOwnerChanges();
    testChainOnThisComputer();
    testMixedChain();
    testProxyClientsWithAllowLan();
    testRestartedHelper();
    testUnidentifiedOwner();
    testOneWayToEndConnections();
    if (g_failures == 0) {
        printf("All TCP connection tests passed.\n");
    }
    return g_failures;
}
