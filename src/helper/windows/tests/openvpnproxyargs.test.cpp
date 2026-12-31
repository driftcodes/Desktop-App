// Tests for the OpenVPN proxy arguments and refusals shared by the helpers
// (src/helper/common/openvpn_proxy_args.h). No external test framework; returns the number of failed
// checks. Portable: runs on Linux too (see docs/fork-handoff.md, section 7).

#include <cstdio>
#include <string>
#include <vector>

#include "../../common/openvpn_proxy_args.h"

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

using openvpn_proxy_args::Refusal;

// A stand-in for the platform validators: dotted IPv4 or "::1".
bool isIp(const std::string &s)
{
    if (s == "::1")
        return true;
    int dots = 0;
    for (char c : s) {
        if (c == '.')
            ++dots;
        else if (c < '0' || c > '9')
            return false;
    }
    return dots == 3;
}

bool isIpW(const std::wstring &s)
{
    return isIp(std::string(s.begin(), s.end()));
}

Refusal checkS(const std::string &http, unsigned httpPort, const std::string &socks, unsigned socksPort, bool dco)
{
    return openvpn_proxy_args::check(http, httpPort, socks, socksPort, dco, isIp);
}

void testNoProxyIsAccepted()
{
    VERIFY(checkS("", 0, "", 0, false) == Refusal::kNone);
    VERIFY(checkS("", 0, "", 0, true) == Refusal::kNone);    // DCO without a proxy is fine
    VERIFY(openvpn_proxy_args::args<std::string>("", 0, "", 0, true, false).empty());
}

void testValidProxiesAreAccepted()
{
    VERIFY(checkS("127.0.0.1", 2080, "", 0, false) == Refusal::kNone);
    VERIFY(checkS("", 0, "127.0.0.1", 2080, false) == Refusal::kNone);
    VERIFY(checkS("", 0, "192.168.1.5", 65535, false) == Refusal::kNone);
    VERIFY(checkS("", 0, "10.0.0.1", 1, false) == Refusal::kNone);
}

void testInvalidProxyIsRefusedNotDropped()
{
    VERIFY(checkS("proxy.example", 2080, "", 0, false) == Refusal::kInvalidAddress);
    VERIFY(checkS("", 0, "127.0.0.1 --up evil", 2080, false) == Refusal::kInvalidAddress);
    VERIFY(checkS("127.0.0.1", 0, "", 0, false) == Refusal::kInvalidPort);
    VERIFY(checkS("", 0, "127.0.0.1", 0, false) == Refusal::kInvalidPort);
    VERIFY(checkS("", 0, "127.0.0.1", 65536, false) == Refusal::kInvalidPort);
    // the port of the proxy in use is checked, not the other one
    VERIFY(checkS("", 7, "127.0.0.1", 2080, false) == Refusal::kNone);
    VERIFY(checkS("127.0.0.1", 2080, "", 0, false) == Refusal::kNone);
    VERIFY(checkS("127.0.0.1", 2080, "127.0.0.1", 1080, false) == Refusal::kBothProxies);
}

void testDcoWithProxyIsRefused()
{
    VERIFY(checkS("127.0.0.1", 2080, "", 0, true) == Refusal::kDcoWithProxy);
    VERIFY(checkS("", 0, "127.0.0.1", 2080, true) == Refusal::kDcoWithProxy);
    // an invalid proxy is reported as such first
    VERIFY(checkS("", 0, "bad", 2080, true) == Refusal::kInvalidAddress);
}

void testHttpArgs()
{
    const auto a = openvpn_proxy_args::args<std::string>("127.0.0.1", 2080, "", 0, true, false);
    VERIFY((a == std::vector<std::string>{"--http-proxy", "127.0.0.1", "2080", "auto"}));
}

void testSocksArgsPassStdinOnlyWithUsername()
{
    const auto noAuth = openvpn_proxy_args::args<std::string>("", 0, "127.0.0.1", 2080, false, false);
    VERIFY((noAuth == std::vector<std::string>{"--socks-proxy", "127.0.0.1", "2080"}));
    const auto auth = openvpn_proxy_args::args<std::string>("", 0, "127.0.0.1", 2080, true, false);
    VERIFY((auth == std::vector<std::string>{"--socks-proxy", "127.0.0.1", "2080", "stdin"}));
}

void testRestartGuardArgs()
{
    // OpenVPN UDP over SOCKS only: a soft restart becomes a SIGHUP (it starts at the proxy again).
    const auto guarded = openvpn_proxy_args::args<std::string>("", 0, "127.0.0.1", 2080, false, true);
    VERIFY((guarded == std::vector<std::string>{"--socks-proxy", "127.0.0.1", "2080", "--remap-usr1", "SIGHUP"}));
    // "stdin" stays --socks-proxy's third value
    const auto auth = openvpn_proxy_args::args<std::string>("", 0, "127.0.0.1", 2080, true, true);
    VERIFY((auth == std::vector<std::string>{"--socks-proxy", "127.0.0.1", "2080", "stdin", "--remap-usr1", "SIGHUP"}));
    const auto wide = openvpn_proxy_args::args<std::wstring>(L"", 0, L"127.0.0.1", 2080, false, true);
    VERIFY((wide == std::vector<std::wstring>{L"--socks-proxy", L"127.0.0.1", L"2080", L"--remap-usr1", L"SIGHUP"}));

    // TCP over SOCKS, HTTP and no proxy: not there.
    for (const auto &a : {openvpn_proxy_args::args<std::string>("", 0, "127.0.0.1", 2080, true, false),
                          openvpn_proxy_args::args<std::string>("127.0.0.1", 2080, "", 0, true, false),
                          openvpn_proxy_args::args<std::string>("", 0, "", 0, true, false)}) {
        for (const auto &arg : a)
            VERIFY(arg != "--remap-usr1" && arg != "SIGHUP");
    }
}

void testRestartGuardRefusals()
{
    using openvpn_proxy_args::checkRestartGuard;
    const std::string none;
    const std::string socks = "127.0.0.1";
    // the UDP-over-SOCKS command needs a SOCKS proxy
    VERIFY(checkRestartGuard(none, true, true, false) == Refusal::kRestartGuardWithoutSocks);
    VERIFY(checkRestartGuard(none, true, false, false) == Refusal::kRestartGuardWithoutSocks);
    VERIFY(checkRestartGuard(socks, true, true, false) == Refusal::kNone);
    // an older client: UDP over SOCKS through the ordinary command, without the protection
    VERIFY(checkRestartGuard(socks, false, true, false) == Refusal::kSocksUdpWithoutRestartGuard);
    // everything else through the ordinary command is unchanged
    VERIFY(checkRestartGuard(socks, false, false, false) == Refusal::kNone);
    VERIFY(checkRestartGuard(none, false, true, false) == Refusal::kNone);
    VERIFY(checkRestartGuard(none, false, false, false) == Refusal::kNone);
    // a server named by hostname: only UDP makes OpenVPN look it up itself
    VERIFY(checkRestartGuard(socks, true, true, true) == Refusal::kSocksUdpHostname);
    VERIFY(checkRestartGuard(socks, false, true, true) == Refusal::kSocksUdpWithoutRestartGuard);
    VERIFY(checkRestartGuard(socks, false, false, true) == Refusal::kNone);
    VERIFY(checkRestartGuard(none, false, true, true) == Refusal::kNone);
    VERIFY(std::string(openvpn_proxy_args::toString(Refusal::kSocksUdpHostname)) != "unknown");
    VERIFY(std::string(openvpn_proxy_args::toString(Refusal::kRestartGuardWithoutSocks)) != "unknown");
    VERIFY(std::string(openvpn_proxy_args::toString(Refusal::kSocksUdpWithoutRestartGuard)) != "unknown");
}

void testWideStrings()
{
    VERIFY(openvpn_proxy_args::check(std::wstring(), 0, std::wstring(L"127.0.0.1"), 2080, false, isIpW) == Refusal::kNone);
    VERIFY(openvpn_proxy_args::check(std::wstring(), 0, std::wstring(L"127.0.0.1"), 2080, true, isIpW) == Refusal::kDcoWithProxy);
    const auto a = openvpn_proxy_args::args<std::wstring>(L"", 0, L"127.0.0.1", 2080, true, false);
    VERIFY((a == std::vector<std::wstring>{L"--socks-proxy", L"127.0.0.1", L"2080", L"stdin"}));
    VERIFY(openvpn_proxy_args::isLoopbackProxy(std::wstring(L"127.0.0.1")));
    VERIFY(!openvpn_proxy_args::isLoopbackProxy(std::wstring(L"192.168.1.1")));
}

void testLoopbackProxy()
{
    VERIFY(openvpn_proxy_args::isLoopbackProxy(std::string("127.0.0.1")));
    VERIFY(openvpn_proxy_args::isLoopbackProxy(std::string("127.1.2.3")));
    VERIFY(openvpn_proxy_args::isLoopbackProxy(std::string("::1")));
    VERIFY(!openvpn_proxy_args::isLoopbackProxy(std::string("10.127.0.1")));
    VERIFY(!openvpn_proxy_args::isLoopbackProxy(std::string("")));
}

} // namespace

int main()
{
    testNoProxyIsAccepted();
    testValidProxiesAreAccepted();
    testInvalidProxyIsRefusedNotDropped();
    testDcoWithProxyIsRefused();
    testHttpArgs();
    testSocksArgsPassStdinOnlyWithUsername();
    testRestartGuardArgs();
    testRestartGuardRefusals();
    testWideStrings();
    testLoopbackProxy();

    if (g_failures == 0) {
        printf("All OpenVPN proxy argument tests passed.\n");
    } else {
        printf("%d check(s) failed.\n", g_failures);
    }
    return g_failures;
}
