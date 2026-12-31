// Tests for the program-scoped firewall rule plans and the DNS leak filter's rule replacement
// (scoped_permit_plan.h). No external test framework; returns the number of failed checks.

#include <cstdio>
#include <map>
#include <set>
#include <algorithm>
#include <fstream>
#include <functional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "boot_setting_store.h"
#include "lan_rules.h"
#include "scoped_permit_plan.h"
#include "start_rules.h"
#include "start_rules_update.h"
#include "../common/protection_report.h"
#include "../common/protection_report_io.h"
#include "split_tunneling/filter_transaction.h"
#include "split_tunneling/hostnames_manager/route_set.h"
// The engine's side of the exemption, for the tests of both together.
#include "../../../client/engine/engine/proxy/proxyudpexemption.h"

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

using scoped_permits::DnsRule;
using types::IpAddress;
using types::IpAddressRange;

IpAddress ip(const char *s)
{
    return IpAddress(std::string(s));
}

// Does some block (or permit) rule cover addr?
bool covers(const std::vector<DnsRule> &rules, const IpAddress &addr, bool permit)
{
    for (const auto &rule : rules) {
        if (rule.isPermitForApps == permit && scoped_permits::rangeContains(rule.target, addr)) {
            return true;
        }
    }
    return false;
}

size_t countPermits(const std::vector<DnsRule> &rules)
{
    size_t n = 0;
    for (const auto &rule : rules) {
        n += rule.isPermitForApps ? 1 : 0;
    }
    return n;
}

void testWindscribeOnlyPermitsNeedKnownPrograms()
{
    const std::vector<std::wstring> resolvers = {L"1.1.1.1", L"1.0.0.1", L"76.76.2.0"};
    // Unknown programs: zero permits, never an every-program permit.
    VERIFY(scoped_permits::windscribeOnlyPermits(resolvers, 0).empty());
    // Known programs: every resolver gets its scoped permit.
    VERIFY(scoped_permits::windscribeOnlyPermits(resolvers, 3) == resolvers);
    VERIFY(scoped_permits::windscribeOnlyPermits({}, 3).empty());
}

// The rules an earlier version left behind lose what every program could reach for good, and only that.
void testObsoletePermits()
{
    using scoped_permits::InstalledPermit;
    using scoped_permits::isObsoletePermit;
    InstalledPermit address;
    address.isPersistent = true;
    address.weight = 2;
    VERIFY(isObsoletePermit(address));
    const auto with = [&address](const std::function<void(InstalledPermit &)> &change) {
        InstalledPermit permit = address;
        change(permit);
        return permit;
    };
    VERIFY(isObsoletePermit(with([](InstalledPermit &p) { p.weight = 3; })));
    VERIFY(!isObsoletePermit(with([](InstalledPermit &p) { p.isPersistent = false; })));  // an excluded address
    VERIFY(!isObsoletePermit(with([](InstalledPermit &p) { p.isForPrograms = true; })));
    VERIFY(!isObsoletePermit(with([](InstalledPermit &p) { p.isForInterface = true; })));
    VERIFY(!isObsoletePermit(with([](InstalledPermit &p) { p.isLoopbackOnly = true; })));
    // The local network, DHCP, loopback and neighbor discovery.
    for (const uint8_t weight : {4, 5, 6, 8}) {
        VERIFY(!isObsoletePermit(with([weight](InstalledPermit &p) { p.weight = weight; })));
    }
    // The local-network rule is not below the limit.
    for (const auto &rule : lan_rules::mainFirewallRules({true, false, false})) {
        VERIFY(rule.weight >= scoped_permits::kLowestEssentialWeight);
    }
}

// The advanced parameters' remote: one public address, TCP or UDP, never any protocol (a ping would pass).
void testCustomRemotePermits()
{
    lan_rules::Endpoints endpoints;
    const lan_rules::Request request;
    VERIFY(lan_rules::customRemotePermits(request, endpoints).empty());
    endpoints.customRemote = ip("203.0.113.7");
    endpoints.customRemotePort = 1194;
    endpoints.customRemoteProtocol = lan_rules::kUdp;
    auto permits = lan_rules::customRemotePermits(request, endpoints);
    VERIFY(permits.size() == 1);
    VERIFY(permits[0].protocol == lan_rules::kUdp && permits[0].remotePort == 1194);
    VERIFY(permits[0].range.isValid() && permits[0].range.isV4() && permits[0].range.prefixLength() == 32);
    VERIFY(scoped_permits::rangeContains(permits[0].range, ip("203.0.113.7")));
    endpoints.customRemoteProtocol = lan_rules::kTcp;
    permits = lan_rules::customRemotePermits(request, endpoints);
    VERIFY(permits.size() == 1 && permits[0].protocol == lan_rules::kTcp && permits[0].remotePort == 1194);
    // Not known: both, still not every protocol.
    endpoints.customRemoteProtocol = 0;
    endpoints.customRemotePort = 0;
    permits = lan_rules::customRemotePermits(request, endpoints);
    VERIFY(permits.size() == 2);
    for (const auto &permit : permits) {
        VERIFY((permit.protocol == lan_rules::kTcp || permit.protocol == lan_rules::kUdp) && permit.remotePort == 0);
    }
    // In the local network the LAN setting decides; the reserved range and IPv6 have none.
    for (const char *address : {"192.168.1.30", "10.255.255.2", "2606:4700:4700::1111"}) {
        endpoints.customRemote = ip(address);
        VERIFY(lan_rules::customRemotePermits(request, endpoints).empty());
    }
    // It opens nothing in the local network by itself either.
    endpoints.customRemote = ip("192.168.1.30");
    VERIFY(lan_rules::localPermits(request, endpoints).empty());
}

// ctrld's look-up of its upstream's name: one public server, UDP port 53, nothing else.
void testCtrldBootstrapPermits()
{
    lan_rules::Endpoints endpoints;
    const lan_rules::Request request;
    VERIFY(lan_rules::ctrldBootstrapPermits(request, endpoints).empty());
    endpoints.ctrldBootstrapDns = ip("203.0.113.53");
    const auto permits = lan_rules::ctrldBootstrapPermits(request, endpoints);
    VERIFY(permits.size() == 1);
    VERIFY(permits[0].protocol == lan_rules::kUdp && permits[0].remotePort == 53);
    VERIFY(permits[0].range.isV4() && permits[0].range.prefixLength() == 32 && scoped_permits::rangeContains(permits[0].range, ip("203.0.113.53")));
    VERIFY(lan_rules::localPermits(request, endpoints).empty() && lan_rules::customRemotePermits(request, endpoints).empty());
    for (const char *address : {"192.168.1.30", "10.255.255.2", "2606:4700:4700::1111"}) {
        endpoints.ctrldBootstrapDns = ip(address);
        VERIFY(lan_rules::ctrldBootstrapPermits(request, endpoints).empty());
    }
}

void testRangeContains()
{
    VERIFY(scoped_permits::rangeContains(IpAddressRange(std::string("172.16.0.0/12")), ip("172.31.255.1")));
    VERIFY(!scoped_permits::rangeContains(IpAddressRange(std::string("172.16.0.0/12")), ip("172.32.0.1")));
    VERIFY(scoped_permits::rangeContains(IpAddressRange(std::string("fe80::/10")), ip("fe80::1")));
    VERIFY(!scoped_permits::rangeContains(IpAddressRange(std::string("192.168.0.0/16")), ip("fe80::1")));
}

void testNotConnectedRulesCoverWifiRouterAndCloudflare()
{
    // Wi-Fi with router A as its resolver, plus Cloudflare on the adapter.
    const std::set<IpAddress> servers = {ip("192.168.1.1"), ip("1.1.1.1")};
    const auto rules = scoped_permits::dnsFilterRules(servers, {}, true, 2);
    VERIFY(covers(rules, ip("192.168.1.1"), false));
    VERIFY(covers(rules, ip("1.1.1.1"), false));
    // Router B on the network joined next is blocked before its address was ever read.
    VERIFY(covers(rules, ip("192.168.50.1"), false));
    VERIFY(covers(rules, ip("10.0.0.1"), false));
    VERIFY(covers(rules, ip("fe80::1"), false));
    // Every block has its permit for Windscribe's programs and excluded apps.
    VERIFY(covers(rules, ip("192.168.50.1"), true));
    VERIFY(covers(rules, ip("1.1.1.1"), true));
    VERIFY(countPermits(rules) * 2 == rules.size());
    // A public address that is not a resolver here is left to the main firewall.
    VERIFY(!covers(rules, ip("8.8.8.8"), false));

    // No programs known: the same blocks and no permit at all.
    const auto noApps = scoped_permits::dnsFilterRules(servers, {}, true, 0);
    VERIFY(countPermits(noApps) == 0);
    VERIFY(covers(noApps, ip("192.168.50.1"), false));
    VERIFY(covers(noApps, ip("1.1.1.1"), false));
}

void testCustomDnsExclusionOnlyWhileConnected()
{
    const std::set<IpAddress> servers = {ip("192.168.1.1"), ip("1.1.1.1")};
    const std::set<IpAddress> customDns = {ip("192.168.1.1")};
    // Connected, as upstream: the user's custom connected DNS is not blocked; nothing is permitted.
    const auto connected = scoped_permits::dnsFilterRules(servers, customDns, false, 2);
    VERIFY(!covers(connected, ip("192.168.1.1"), false));
    VERIFY(covers(connected, ip("1.1.1.1"), false));
    VERIFY(countPermits(connected) == 0);
    // Not connected under a proxy: the same router is blocked for every other program.
    const auto notConnected = scoped_permits::dnsFilterRules(servers, customDns, true, 2);
    VERIFY(covers(notConnected, ip("192.168.1.1"), false));

    // Same with a public custom DNS that is also on the adapter (outside the local ranges).
    const std::set<IpAddress> publicCustomDns = {ip("1.1.1.1")};
    VERIFY(!covers(scoped_permits::dnsFilterRules(servers, publicCustomDns, false, 2), ip("1.1.1.1"), false));
    VERIFY(covers(scoped_permits::dnsFilterRules(servers, publicCustomDns, true, 2), ip("1.1.1.1"), false));
}

// What the DNS filter's sublayer decides: the highest matching rule, as Windows takes it. Its two kinds of rules together.
bool isBlockedByDnsFilter(const std::vector<DnsRule> &rules, bool isCtrld, const IpAddress &to, int port, uint64_t interfaceLuid)
{
    int weight = -1;
    bool isBlocked = false;
    for (const auto &rule : rules) {
        const bool isMatch = scoped_permits::rangeContains(rule.target, to) &&
                             (rule.isForDnsProxy ? isCtrld && (rule.interfaceLuid == 0 || rule.interfaceLuid == interfaceLuid) : port == 53);
        if (isMatch && scoped_permits::dnsRuleWeight(rule) > weight) {
            weight = scoped_permits::dnsRuleWeight(rule);
            isBlocked = !rule.isPermitForApps;
        }
    }
    return isBlocked;
}

void testCtrldKeepsToTheTunnelInProxiedSession()
{
    // Finding F5: a session through a proxy, an imported profile that routes a few addresses only, the firewall off, and a
    // custom connected DNS over HTTPS. ctrld asked its server over the physical adapter.
    constexpr uint64_t kTunnel = 77, kOtherTunnel = 78, kPhysical = 5, kLoopback = 1;
    const std::set<IpAddress> servers = {ip("192.168.1.1")};
    // As DnsFirewall builds them. sessionTunnel: from the connect status; adapters: with Windscribe's name.
    const auto filter = [&](bool isConnected, uint64_t sessionTunnel, const std::set<uint64_t> &adapters, size_t ctrldApps = 1) {
        auto rules = scoped_permits::dnsFilterRules(servers, {ip("127.0.0.2"), ip("192.168.7.7"), ip("9.9.9.9")}, !isConnected, 3);
        const auto more = scoped_permits::dnsProxyRules(true, scoped_permits::dnsProxyTunnel(sessionTunnel, adapters), ctrldApps);
        rules.insert(rules.end(), more.begin(), more.end());
        return rules;
    };
    // Plain DNS, over HTTPS, TLS and QUIC; public servers and ones with an address of a local network, which the VPN's own
    // DNS server can have too (review of the corrections, 1: these were asked over the physical adapter).
    const char *const kServers[] = {"1.1.1.1", "9.9.9.9", "2606:4700:4700::1111", "192.168.7.7", "192.168.1.1", "10.8.0.53", "172.16.0.53",
                                    "100.64.0.53", "169.254.1.1", "fd00::53", "fe80::53"};
    const auto isOnly = [&](const std::vector<DnsRule> &rules, uint64_t allowed) {
        bool isOk = !isBlockedByDnsFilter(rules, true, ip("127.0.0.1"), 50000, kLoopback) &&  // the system's questions to it
                    !isBlockedByDnsFilter(rules, true, ip("::1"), 50000, kLoopback);
        for (const char *server : kServers) {
            for (const int port : {53, 443, 853}) {
                for (const uint64_t luid : {kTunnel, kOtherTunnel, kPhysical}) {
                    isOk = isOk && isBlockedByDnsFilter(rules, true, ip(server), port, luid) == (luid != allowed);
                }
            }
            isOk = isOk && !isBlockedByDnsFilter(rules, false, ip(server), 443, kPhysical);  // no other program's business
        }
        return isOk;
    };
    VERIFY(isOnly(filter(true, kTunnel, {kTunnel}), kTunnel));
    // A second adapter with Windscribe's name is not the session's; the tunnel is replaced by another one.
    VERIFY(isOnly(filter(true, kTunnel, {kTunnel, kOtherTunnel}), kTunnel));
    VERIFY(isOnly(filter(true, kOtherTunnel, {kTunnel, kOtherTunnel}), kOtherTunnel));
    // Not known, gone, or not one of Windscribe's (an adapter's number that is another one's now): none.
    VERIFY(isOnly(filter(true, 0, {kTunnel}), 0));
    VERIFY(isOnly(filter(true, kTunnel, {}), 0));
    VERIFY(isOnly(filter(true, kTunnel, {kOtherTunnel}), 0));
    VERIFY(isOnly(filter(true, kPhysical, {kTunnel}), 0));
    // Before the tunnel is up and while it is down, although ctrld is among the programs that may use port 53 then.
    VERIFY(isOnly(filter(false, 0, {}), 0));
    VERIFY(isOnly(filter(false, 0, {kTunnel}), 0));

    // Without a proxy as before.
    VERIFY(scoped_permits::dnsProxyRules(false, kTunnel, 1).empty());
    // Not known which program: no rule at all, a permit would be everyone's. ctrld does not get to run then (below).
    VERIFY(scoped_permits::dnsProxyRules(true, kTunnel, 0).empty());
    VERIFY(filter(true, kTunnel, {kTunnel}, 0).size() == scoped_permits::dnsFilterRules(servers, {ip("192.168.7.7")}, false, 3).size());
    // Its blocks count as blocks: without them the change is not applied.
    size_t blocks = 0;
    for (const auto &rule : scoped_permits::dnsProxyRules(true, kTunnel, 1)) {
        blocks += scoped_permits::isBlockRule(rule) ? 1 : 0;
    }
    VERIFY(blocks == scoped_permits::kDnsProxyBlockRules);
}

void testCtrldNeedsConfirmedBlocks()
{
    // What ctrld may be started on: both blocks, in both directions, found in Windows, for a program that is known.
    using scoped_permits::isDnsProxyRestricted;
    const std::vector<size_t> whole = {2, 2};
    VERIFY(isDnsProxyRestricted(true, 1, true, true, whole, 0, 0));
    VERIFY(!isDnsProxyRestricted(false, 1, true, true, whole, 0, 0));  // not a proxied session's filter
    VERIFY(!isDnsProxyRestricted(true, 0, true, true, whole, 0, 0));   // the program is not known
    VERIFY(!isDnsProxyRestricted(true, 1, false, true, whole, 0, 0));  // the filter is not in
    VERIFY(!isDnsProxyRestricted(true, 1, true, false, whole, 0, 0));  // a previous helper's, not recorded
    VERIFY(!isDnsProxyRestricted(true, 1, true, true, {}, 0, 0));      // built without them
    VERIFY(!isDnsProxyRestricted(true, 1, true, true, {2}, 0, 0));     // IPv4 only
    VERIFY(!isDnsProxyRestricted(true, 1, true, true, {2, 1}, 0, 0));  // one direction
    VERIFY(!isDnsProxyRestricted(true, 1, true, true, whole, 1, 0));   // removed by somebody
    VERIFY(!isDnsProxyRestricted(true, 1, true, true, whole, 0, 1));   // not to be read
}

void testCtrldRulesFollowTheSession()
{
    // The parts that need Windows, by their sources: the connect status names the tunnel, and withdraws it; the monitor
    // compares with it; the command looks for a program that was not found, and asks Windows.
    const std::string path = __FILE__;
    const std::string dir = path.substr(0, path.find_last_of("/\\") + 1) + "../";
    const auto read = [&](const char *name) {
        std::ifstream file(dir + name, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    };
    const std::string split = read("split_tunneling/split_tunneling.cpp");
    if (split.empty()) {
        printf("sources not found, one check left out\n");
        return;
    }
    const auto has = [](const std::string &source, const char *text) { return source.find(text) != std::string::npos; };
    const size_t status = split.find("bool SplitTunneling::setConnectStatus(");
    const size_t none = split.find("UINT64 sessionTunnel = 0;", status);
    const size_t known = split.find("sessionTunnel = vpnLuid;", status);
    const size_t published = split.find("DnsFirewall::instance().setSessionTunnel(sessionTunnel);", status);
    VERIFY(status < none && none < known && known < published && published != std::string::npos);
    const std::string dns = read("dns_firewall.cpp");
    VERIFY(has(dns, "scoped_permits::dnsProxyTunnel(sessionTunnel_, tunnels) != appliedDnsProxyTunnel_"));
    VERIFY(has(dns, "Utils::lookupFilterIds(hEngine, all, missing, unreadable);"));
    const std::string commands = read("process_command.cpp");
    const size_t looksAgain = commands.find("redetectDnsProxyIfMissing();");
    VERIFY(looksAgain != std::string::npos && commands.find("DnsFirewall::instance().confirmDnsProxyRestricted()", looksAgain) != std::string::npos);
}

// A WFP stand-in: committed rules, and a transaction that holds a working copy.
class FakeStore : public scoped_permits::DnsRuleStore
{
public:
    std::vector<DnsRule> committed;
    std::vector<DnsRule> working;
    bool inTransaction = false;
    bool failBegin = false;
    bool failCommit = false;
    int failAddAt = -1;  // index of the add() call that fails
    int addCalls = 0;

    bool begin() override
    {
        if (failBegin) {
            return false;
        }
        working = committed;
        inTransaction = true;
        return true;
    }
    bool removeAll() override
    {
        working.clear();
        return true;
    }
    bool ensureSublayer() override { return true; }
    bool add(const DnsRule &rule) override
    {
        if (addCalls++ == failAddAt) {
            return false;
        }
        working.push_back(rule);
        return true;
    }
    bool commit() override
    {
        if (failCommit) {
            return false;
        }
        committed = working;
        inTransaction = false;
        return true;
    }
    void abort() override
    {
        working.clear();
        inTransaction = false;
    }
};

void testFailedReplacementKeepsWorkingRouterBlock()
{
    using scoped_permits::ReplaceResult;
    FakeStore store;
    // A working block for router A.
    const auto routerA = scoped_permits::dnsFilterRules({ip("192.168.1.1")}, {}, false, 0);
    VERIFY(scoped_permits::replaceDnsRules(store, true, routerA) == ReplaceResult::kApplied);
    VERIFY(covers(store.committed, ip("192.168.1.1"), false));

    const auto replacement = scoped_permits::dnsFilterRules({ip("192.168.1.1"), ip("1.1.1.1")}, {}, true, 2);

    // Nothing reliable to apply (adapters unreadable while connected): nothing is touched.
    VERIFY(scoped_permits::replaceDnsRules(store, false, replacement) == ReplaceResult::kKeptPrevious);
    VERIFY(store.committed.size() == routerA.size());
    VERIFY(covers(store.committed, ip("192.168.1.1"), false));

    // A block cannot be added: aborted, router A's block stays.
    store.addCalls = 0;
    store.failAddAt = 2;
    VERIFY(!replacement[2].isPermitForApps);
    VERIFY(scoped_permits::replaceDnsRules(store, true, replacement) == ReplaceResult::kKeptPrevious);
    VERIFY(!store.inTransaction);
    VERIFY(store.committed.size() == routerA.size());
    VERIFY(covers(store.committed, ip("192.168.1.1"), false));

    // The commit fails: the same.
    store.addCalls = 0;
    store.failAddAt = -1;
    store.failCommit = true;
    VERIFY(scoped_permits::replaceDnsRules(store, true, replacement) == ReplaceResult::kKeptPrevious);
    VERIFY(store.committed.size() == routerA.size());
    store.failCommit = false;

    // The transaction cannot start: the same.
    store.failBegin = true;
    VERIFY(scoped_permits::replaceDnsRules(store, true, replacement) == ReplaceResult::kKeptPrevious);
    VERIFY(store.committed.size() == routerA.size());
    store.failBegin = false;

    // Only a permit fails: the blocks go in (fail closed) and the caller is told to retry.
    store.addCalls = 0;
    store.failAddAt = 1;
    VERIFY(replacement[1].isPermitForApps);
    VERIFY(scoped_permits::replaceDnsRules(store, true, replacement) == ReplaceResult::kAppliedWithoutSomePermits);
    VERIFY(covers(store.committed, ip("192.168.50.1"), false));
    VERIFY(store.committed.size() == replacement.size() - 1);

    // A network with no DNS servers is a valid result, not an error.
    store.failAddAt = -1;
    VERIFY(scoped_permits::replaceDnsRules(store, true, {}) == ReplaceResult::kApplied);
    VERIFY(store.committed.empty());
}

void testFirstEnableWithUnreadableAdaptersStillBlocks()
{
    using scoped_permits::ReplaceResult;
    // Empty rule store (first connection) and the adapters cannot be read.
    FakeStore store;
    const auto plan = scoped_permits::planDnsRules(false, {}, {}, {}, true, 2);
    VERIFY(plan.canApply);
    VERIFY(plan.isFallback);
    VERIFY(scoped_permits::replaceDnsRules(store, plan.canApply, plan.rules) == ReplaceResult::kApplied);
    // The Wi-Fi router is blocked for other programs all the same.
    VERIFY(covers(store.committed, ip("192.168.1.1"), false));
    VERIFY(covers(store.committed, ip("10.0.0.138"), false));
    VERIFY(covers(store.committed, ip("192.168.1.1"), true));

    // With resolvers known from before, those stay blocked too (Cloudflare on the adapter).
    const auto withLastKnown = scoped_permits::planDnsRules(false, {}, {ip("1.1.1.1")}, {}, true, 2);
    VERIFY(covers(withLastKnown.rules, ip("1.1.1.1"), false));

    // While connected, unreadable adapters keep the rules in place instead.
    VERIFY(!scoped_permits::planDnsRules(false, {}, {ip("192.168.1.1")}, {}, false, 0).canApply);

    // Empty rule store and a block that cannot be added: still nothing, and the caller is told.
    FakeStore failing;
    failing.failAddAt = 0;
    VERIFY(scoped_permits::replaceDnsRules(failing, plan.canApply, plan.rules) == ReplaceResult::kKeptPrevious);
    VERIFY(failing.committed.empty());
}

void testResolverChangeOnSameWifiWhileConnected()
{
    using scoped_permits::ReplaceResult;
    // Connected; the rules block router A (the connected rules list resolvers one by one).
    FakeStore store;
    const std::set<IpAddress> before = {ip("192.168.1.1")};
    VERIFY(scoped_permits::replaceDnsRules(store, true, scoped_permits::dnsFilterRules(before, {}, false, 0)) ==
           ReplaceResult::kApplied);
    VERIFY(!covers(store.committed, ip("192.168.1.53"), false));

    // DHCP renewal on the same Wi-Fi hands out 192.168.1.53 instead: same adapter, same network.
    const std::set<IpAddress> after = {ip("192.168.1.53")};
    VERIFY(scoped_permits::dnsServersChanged(true, after, before));
    VERIFY(scoped_permits::replaceDnsRules(store, true, scoped_permits::dnsFilterRules(after, {}, false, 0)) ==
           ReplaceResult::kApplied);
    VERIFY(covers(store.committed, ip("192.168.1.53"), false));

    // Nothing to do when nothing changed, or when the adapters cannot be read.
    VERIFY(!scoped_permits::dnsServersChanged(true, after, after));
    VERIFY(!scoped_permits::dnsServersChanged(false, {}, after));
}

void testRemovedExclusionRetriedAfterFailedRebuild()
{
    using Apps = std::vector<std::wstring>;
    scoped_permits::PermittedAppsTracker<Apps> tracker;
    const Apps withEdge = {L"windscribe.exe", L"throne.exe", L"msedge.exe"};
    const Apps withoutEdge = {L"windscribe.exe", L"throne.exe"};

    VERIFY(tracker.request(withEdge));  // nothing applied yet
    tracker.onApplied();
    VERIFY(!tracker.request(withEdge));  // same list, rules match

    // Edge removed from the exclusions; the rebuild fails, so the old permit (with Edge) stays.
    VERIFY(tracker.request(withoutEdge));
    // The identical list sent again must still rebuild.
    VERIFY(tracker.request(withoutEdge));
    VERIFY(tracker.needsRebuild());
    tracker.onApplied();
    VERIFY(!tracker.request(withoutEdge));

    // Rules without permits in place (connected): any list differs from them.
    tracker.onNoPermitsInPlace();
    VERIFY(tracker.needsRebuild());
}

void testRejectedRequestKeepsOwnersExceptions()
{
    scoped_permits::DnsFilterRequests requests;
    // The engine holds the filter for a proxied session, with no custom DNS exception.
    VERIFY(requests.acceptEnable(DnsLeakFilterOwner::kProxiedSession, true, {}));
    // The previous session's connector asks to enable with its own exception list: rejected, and
    // nothing it carried is taken.
    VERIFY(!requests.acceptEnable(DnsLeakFilterOwner::kConnection, false, {ip("192.168.1.1")}));
    VERIFY(requests.excluded().empty());
    VERIFY(requests.permitApps());
    VERIFY(requests.isWanted());
    // Its disable is rejected too.
    VERIFY(!requests.acceptDisable(DnsLeakFilterOwner::kConnection));
    VERIFY(requests.isWanted());
    // So a later rebuild (e.g. after a resolver change) still blocks that router.
    const auto rules = scoped_permits::dnsFilterRules({ip("192.168.1.1")}, requests.excluded(), false, 0);
    VERIFY(covers(rules, ip("192.168.1.1"), false));

    // The owner's own request does change them.
    VERIFY(requests.acceptEnable(DnsLeakFilterOwner::kProxiedSession, false, {ip("1.1.1.1")}));
    VERIFY(requests.excluded().count(ip("1.1.1.1")) == 1);
    VERIFY(!requests.permitApps());
}

const uint64_t kWifi = 0x47000000000001ULL;
const uint64_t kUsbEthernet = 0x06000000000002ULL;   // plugged in while Windows was off
const uint64_t kTunnel = 0x35000000000003ULL;        // Windscribe's VPN adapter
const uint64_t kLoopback = 0x18000000000001ULL;

void testBaselineBlocksDnsOnEveryAdapter()
{
    using scoped_permits::baselineAllows;
    const auto rules = scoped_permits::dnsBaselineRules({kTunnel}, {}, 3);

    // nslookup to the router over Wi-Fi, whether or not the Wi-Fi lists it as its DNS server (it
    // does not after switching the Wi-Fi to Google's), and to public resolvers.
    VERIFY(!baselineAllows(rules, kWifi, ip("192.168.31.1"), false));
    VERIFY(!baselineAllows(rules, kWifi, ip("8.8.8.8"), false));
    VERIFY(!baselineAllows(rules, kWifi, ip("1.1.1.1"), false));
    VERIFY(!baselineAllows(rules, kWifi, ip("fe80::1"), false));
    // An adapter nobody told it about is covered too.
    VERIFY(!baselineAllows(rules, kUsbEthernet, ip("192.168.42.129"), false));
    // DNS through the VPN adapter, and to loopback (ctrld), works for every program.
    VERIFY(baselineAllows(rules, kTunnel, ip("10.255.255.1"), false));
    VERIFY(baselineAllows(rules, kTunnel, ip("10.8.0.1"), false));
    VERIFY(baselineAllows(rules, kLoopback, ip("127.0.0.1"), false));
    VERIFY(baselineAllows(rules, kLoopback, ip("::1"), false));
    // Windscribe's programs and excluded apps (Throne) keep DNS on every adapter.
    VERIFY(baselineAllows(rules, kWifi, ip("192.168.31.1"), true));
    VERIFY(baselineAllows(rules, kUsbEthernet, ip("8.8.8.8"), true));

    // No programs known: no permit for them.
    const auto noApps = scoped_permits::dnsBaselineRules({}, {}, 0);
    VERIFY(!baselineAllows(noApps, kWifi, ip("192.168.31.1"), true));

    // Connected with a custom Connected DNS on the LAN: that address is reachable, others are not.
    const auto custom = scoped_permits::dnsBaselineRules({kTunnel}, {ip("192.168.31.1")}, 3);
    VERIFY(baselineAllows(custom, kWifi, ip("192.168.31.1"), false));
    VERIFY(!baselineAllows(custom, kWifi, ip("192.168.31.2"), false));
    VERIFY(!baselineAllows(custom, kWifi, ip("8.8.8.8"), false));
}

void testBaselineAfterReboot()
{
    using scoped_permits::baselineAllows;
    // What was in place while connected: tunnel permit and a custom DNS on the LAN.
    const auto running = scoped_permits::dnsBaselineRules({kTunnel}, {ip("192.168.31.1")}, 3);
    // Only the persistent part survives a reboot.
    const auto atBoot = scoped_permits::persistentBaselineRules(running);
    // Saved while only Wi-Fi existed; at boot Wi-Fi and a USB adapter are present and the GUI has not
    // started: both are blocked for ordinary programs.
    VERIFY(!baselineAllows(atBoot, kWifi, ip("192.168.31.1"), false));
    VERIFY(!baselineAllows(atBoot, kUsbEthernet, ip("192.168.42.129"), false));
    // No stale exception: neither the old custom DNS nor the old tunnel adapter's.
    VERIFY(!baselineAllows(atBoot, kWifi, ip("192.168.31.1"), false));
    VERIFY(!baselineAllows(atBoot, kTunnel, ip("10.255.255.1"), false));
    // Throne (an excluded app saved in the rules) and loopback still work before the GUI starts.
    VERIFY(baselineAllows(atBoot, kWifi, ip("192.168.31.1"), true));
    VERIFY(baselineAllows(atBoot, kLoopback, ip("127.0.0.1"), false));
}

class FakeBaselineStore : public scoped_permits::RuleStore<scoped_permits::BaselineRule>
{
public:
    std::vector<scoped_permits::BaselineRule> committed;
    std::vector<scoped_permits::BaselineRule> working;
    int failAddAt = -1;
    int addCalls = 0;
    bool begin() override { working = committed; return true; }
    bool removeAll() override { working.clear(); return true; }
    bool ensureSublayer() override { return true; }
    bool add(const scoped_permits::BaselineRule &rule) override
    {
        if (addCalls++ == failAddAt) {
            return false;
        }
        working.push_back(rule);
        return true;
    }
    bool commit() override { committed = working; return true; }
    void abort() override { working.clear(); }
};

void testFirstBaselineInstallFails()
{
    using scoped_permits::ReplaceResult;
    // No baseline from before; the first install cannot add its block.
    FakeBaselineStore store;
    store.failAddAt = 0;
    const auto result = scoped_permits::replaceDnsRules(store, true, scoped_permits::dnsBaselineRules({}, {}, 3));
    VERIFY(result == ReplaceResult::kKeptPrevious);
    VERIFY(store.committed.empty());
    const bool isBaselineInPlace = false;
    // firewallOn then holds the LAN permit back and reports the request as incomplete.
    const auto plan = scoped_permits::planFirewallOn(isBaselineInPlace, true);
    VERIFY(plan.holdLanPermit);
    VERIFY(!plan.isComplete);
    // Once it is in: LAN permit back, complete.
    store.failAddAt = -1;
    store.addCalls = 0;
    VERIFY(scoped_permits::replaceDnsRules(store, true, scoped_permits::dnsBaselineRules({}, {}, 3)) ==
           ReplaceResult::kApplied);
    const auto ready = scoped_permits::planFirewallOn(true, true);
    VERIFY(!ready.holdLanPermit);
    VERIFY(ready.isComplete);
    // A main firewall that is incomplete for its own reasons stays reported as such.
    VERIFY(!scoped_permits::planFirewallOn(true, false).isComplete);

    // A later failed rebuild keeps the rules in place.
    store.addCalls = 0;
    store.failAddAt = 0;
    VERIFY(scoped_permits::replaceDnsRules(store, true, scoped_permits::dnsBaselineRules({kTunnel}, {}, 3)) ==
           ReplaceResult::kKeptPrevious);
    VERIFY(!scoped_permits::baselineAllows(store.committed, kWifi, ip("192.168.31.1"), false));
}

void testStartupVerifiesSavedBaseline()
{
    using scoped_permits::BaselineAtStart;
    using scoped_permits::InstalledFilter;
    // The first version's per-adapter block (an interface condition) is not the global block.
    InstalledFilter perAdapter = {true, true, true, true, false, false};
    VERIFY(!scoped_permits::isGlobalBaselineBlock(perAdapter));
    // Nor is a permit, an address-scoped or program-scoped rule, or a non-persistent one.
    VERIFY(!scoped_permits::isGlobalBaselineBlock({false, true, true, false, false, false}));
    VERIFY(!scoped_permits::isGlobalBaselineBlock({true, true, true, false, true, false}));
    VERIFY(!scoped_permits::isGlobalBaselineBlock({true, true, true, false, false, true}));
    VERIFY(!scoped_permits::isGlobalBaselineBlock({true, false, true, false, false, false}));
    VERIFY(scoped_permits::isGlobalBaselineBlock({true, true, true, false, false, false}));

    // Saved rules for adapter A only (or the first version's), adapters A and B present, no GUI:
    // not both global blocks found, so a baseline is built instead of trusting them.
    VERIFY(scoped_permits::planBaselineAtStart(false, false) == BaselineAtStart::kBuild);
    VERIFY(scoped_permits::planBaselineAtStart(true, false) == BaselineAtStart::kBuild);
    VERIFY(scoped_permits::planBaselineAtStart(true, true) == BaselineAtStart::kKeepSaved);

    // The firewall survived (Always On) but no baseline, and building one fails, before the GUI:
    // the LAN permit is held (FirewallFilter::holdLanPermit), as for a failed firewallOn.
    FakeBaselineStore store;
    store.failAddAt = 0;
    VERIFY(scoped_permits::replaceDnsRules(store, true, scoped_permits::dnsBaselineRules({}, {}, 3)) ==
           scoped_permits::ReplaceResult::kKeptPrevious);
    VERIFY(scoped_permits::planFirewallOn(false, true).holdLanPermit);
}

void testStaleReadyCallbackDoesNotRestoreLan()
{
    // Activation 1's baseline gets in; before its callback runs, the firewall is turned off and on
    // (activation 2) and activation 2's baseline fails, so its LAN permit is held. The late callback
    // must not restore it.
    const bool isRequestHeld = true;      // activation 2's request
    const bool isFirewallOn = true;
    const bool isBaselineInPlaceNow = false;
    VERIFY(!scoped_permits::shouldRestoreLanPermit(isRequestHeld, isFirewallOn, isBaselineInPlaceNow));
    // Once activation 2's baseline does get in, it is restored.
    VERIFY(scoped_permits::shouldRestoreLanPermit(true, true, true));
    // Nothing held, or the firewall off: nothing to restore.
    VERIFY(!scoped_permits::shouldRestoreLanPermit(false, true, true));
    VERIFY(!scoped_permits::shouldRestoreLanPermit(true, false, true));
}

void testMigrationKeepsOldBlockUntilNewCommitted()
{
    using scoped_permits::BaselineAction;
    using scoped_permits::BaselineRule;
    using scoped_permits::ReplaceResult;
    // The first version's rules: per-adapter blocks on Wi-Fi only. The real store removes them in the
    // same transaction as the new rules go in (its removeAll covers the old sublayer too).
    const std::vector<BaselineRule> legacy = {
        BaselineRule{BaselineAction::kBlock, false, kWifi, types::IpAddressRange(), true},
        BaselineRule{BaselineAction::kBlock, true, kWifi, types::IpAddressRange(), true}};
    const auto newRules = scoped_permits::dnsBaselineRules({}, {}, 3);

    // The new blocks cannot be added: aborted, the old ones are still there, router DNS blocked.
    FakeBaselineStore store;
    store.committed = legacy;
    store.failAddAt = 0;
    VERIFY(scoped_permits::replaceDnsRules(store, true, newRules) == ReplaceResult::kKeptPrevious);
    VERIFY(!scoped_permits::baselineAllows(store.committed, kWifi, ip("192.168.31.1"), false));
    // Fails at the last block (v6) too.
    store.addCalls = 0;
    store.failAddAt = 3;  // v4 block, v4 programs, v4 loopback, v6 block
    VERIFY(!scoped_permits::isBlockRule(newRules[2]));
    VERIFY(scoped_permits::isBlockRule(newRules[3]));
    VERIFY(scoped_permits::replaceDnsRules(store, true, newRules) == ReplaceResult::kKeptPrevious);
    VERIFY(store.committed.size() == legacy.size());
    VERIFY(!scoped_permits::baselineAllows(store.committed, kWifi, ip("192.168.31.1"), false));

    // They go in: one commit swaps old for new, so there is no state without a block in between,
    // and now the second adapter is covered too.
    store.addCalls = 0;
    store.failAddAt = -1;
    VERIFY(scoped_permits::replaceDnsRules(store, true, newRules) == ReplaceResult::kApplied);
    VERIFY(!scoped_permits::baselineAllows(store.committed, kWifi, ip("192.168.31.1"), false));
    VERIFY(!scoped_permits::baselineAllows(store.committed, kUsbEthernet, ip("192.168.31.1"), false));
}

void testMainFirewallCommitNeedsBothDefaultBlocks()
{
    using scoped_permits::planFirewallApply;
    // The IPv4 block-all cannot be added: aborted, the previous rules stay, reported incomplete.
    auto plan = planFirewallApply(true, false, true, true);
    VERIFY(!plan.commit);
    VERIFY(!plan.isComplete);
    // The IPv6 one.
    plan = planFirewallApply(true, true, false, true);
    VERIFY(!plan.commit);
    VERIFY(!plan.isComplete);
    // The transaction could not begin.
    plan = planFirewallApply(false, true, true, true);
    VERIFY(!plan.commit);
    // Both in: committed; complete unless a permit was missing (fails closed). A failed commit makes
    // it incomplete whatever this says (FirewallFilter::on: isCommitted && plan.isComplete).
    plan = planFirewallApply(true, true, true, true);
    VERIFY(plan.commit && plan.isComplete);
    plan = planFirewallApply(true, true, true, false);
    VERIFY(plan.commit && !plan.isComplete);
    const bool isCommitted = false;
    VERIFY(!(isCommitted && planFirewallApply(true, true, true, true).isComplete));
}

// Windows' filters by id, with a transaction, as the helper's FirewallFilter uses them.
struct FakeWfp
{
    std::set<uint64_t> installed;
    std::set<uint64_t> working;
    uint64_t nextId = 100;
    void begin() { working = installed; }
    uint64_t add()
    {
        working.insert(nextId);
        return nextId++;
    }
    bool remove(uint64_t id) { return working.erase(id) == 1; }
    void commit() { installed = working; }
    void abort() { working = installed; }
};

void testFailedRebuildKeepsSplitTunnelIds()
{
    // Installed: the split-tunnel permits for Throne (app) and its VLESS server (IP).
    FakeWfp wfp;
    std::vector<uint64_t> appIds;
    std::vector<uint64_t> ipIds;
    wfp.begin();
    appIds.push_back(wfp.add());
    ipIds.push_back(wfp.add());
    wfp.commit();

    // A firewall rebuild: the old filters out, the new in (ids recorded), then it does not commit.
    {
        scoped_permits::FilterIdsSnapshot<std::vector<uint64_t>> snapshot({&appIds, &ipIds});
        wfp.begin();
        for (const uint64_t id : appIds) wfp.remove(id);
        for (const uint64_t id : ipIds) wfp.remove(id);
        appIds = {wfp.add()};
        ipIds = {wfp.add()};
        wfp.abort();
        snapshot.rollback();
    }
    VERIFY(wfp.installed.size() == 2);

    // Later the user removes Throne and the VLESS IP from the exclusions: both permits must go.
    wfp.begin();
    bool isRemoved = true;
    for (const uint64_t id : appIds) isRemoved = wfp.remove(id) && isRemoved;
    for (const uint64_t id : ipIds) isRemoved = wfp.remove(id) && isRemoved;
    wfp.commit();
    VERIFY(isRemoved);
    VERIFY(wfp.installed.empty());
}

void testOneFailedDeletionAbortsAndRetries()
{
    // Installed: Throne's app permit and its VLESS IP permit.
    FakeWfp wfp;
    std::vector<uint64_t> appIds;
    std::vector<uint64_t> ipIds;
    wfp.begin();
    appIds.push_back(wfp.add());
    ipIds.push_back(wfp.add());
    wfp.commit();
    const uint64_t throneApp = appIds[0];

    // Both are being removed from the exclusions; Windows refuses to delete the app permit only. As
    // FirewallFilter::runTransaction does: a failed step aborts, the recorded ids are kept.
    uint64_t failingId = throneApp;
    const auto deleteById = [&](uint64_t id) {
        if (id == failingId) {
            return scoped_permits::DeleteResult::kFailed;
        }
        return wfp.remove(id) ? scoped_permits::DeleteResult::kDeleted : scoped_permits::DeleteResult::kNotFound;
    };
    const auto removeBoth = [&]() {
        scoped_permits::FilterIdsSnapshot<std::vector<uint64_t>> snapshot({&appIds, &ipIds});
        wfp.begin();
        const bool isAppGone = scoped_permits::deleteRecordedFilters(appIds, deleteById);
        appIds.clear();
        const bool isIpGone = scoped_permits::deleteRecordedFilters(ipIds, deleteById);
        ipIds.clear();
        if (isAppGone && isIpGone) {
            wfp.commit();
            return true;
        }
        wfp.abort();
        snapshot.rollback();
        return false;
    };
    VERIFY(!removeBoth());
    // Nothing committed (the IP permit's deletion was in the same transaction), ids still known.
    VERIFY(wfp.installed.size() == 2);
    VERIFY(appIds.size() == 1 && ipIds.size() == 1);

    // The retry: now both deletions go through.
    failingId = 0;
    VERIFY(removeBoth());
    VERIFY(wfp.installed.empty());

    // A filter that is already gone counts as deleted.
    VERIFY(scoped_permits::deleteRecordedFilters(std::vector<uint64_t>{12345}, deleteById));
}

// FirewallFilter's split-tunnel setters and periodic retry, with Windows reduced to the filters it
// holds: each setter changes its part of the request and syncs, as FirewallFilter does.
using SplitState = scoped_permits::SplitTunnelState<std::vector<std::string>, std::vector<std::string>>;
struct FakeSplitTunnelFirewall {
    scoped_permits::SplitTunnelFilterSync<SplitState> sync;
    SplitState installed;  // the filters Windows holds, in effective() form
    scoped_permits::FirewallStatus status = scoped_permits::FirewallStatus::kOn;
    int failNextApplies = 0;
    int attempts = 0;

    void syncNow()
    {
        switch (sync.step(status)) {
        case scoped_permits::SplitTunnelStep::kApply:
            ++attempts;
            if (failNextApplies > 0) {
                --failNextApplies;  // aborted: Windows keeps what it had
                sync.onFailed();
            } else {
                installed = sync.requested().effective();
                sync.onApplied();
            }
            break;
        case scoped_permits::SplitTunnelStep::kFirewallOff:
            installed = SplitState{};
            break;
        default:
            break;
        }
    }
    void setEnabled(bool isExclusive)
    {
        sync.request().isEnabled = true;
        sync.request().isExclusive = isExclusive;
        syncNow();
    }
    void setDisabled() { sync.request().isEnabled = false; syncNow(); }
    void setApps(const std::vector<std::string> &apps) { sync.request().apps = apps; syncNow(); }
    void setIps(const std::vector<std::string> &ips) { sync.request().ips = ips; syncNow(); }
    void retry()
    {
        if (sync.isPending()) {
            syncNow();
        }
    }
    void firewallOn(bool isSplitTunnelComplete = true)
    {
        installed = isSplitTunnelComplete ? sync.requested().effective() : SplitState{};
        sync.onFirewallRebuilt(isSplitTunnelComplete);
    }
    void firewallOff()
    {
        installed = SplitState{};
        status = scoped_permits::FirewallStatus::kOff;
        sync.onFirewallOff();
    }
};

void testSplitTunnelNormalCallOrder()
{
    // SplitTunneling::updateState: the app list first (split tunneling still off), then the mode.
    FakeSplitTunnelFirewall fw;
    fw.setApps({"throne.exe"});
    VERIFY(fw.attempts == 0);  // nothing to change while disabled
    VERIFY(!fw.sync.isPending());
    fw.setIps({"203.0.113.7/32"});
    fw.setEnabled(true);
    VERIFY(fw.attempts == 1);
    VERIFY(fw.installed.isEnabled && fw.installed.isExclusive);
    VERIFY((fw.installed.apps == std::vector<std::string>{"throne.exe"}));
    VERIFY((fw.installed.ips == std::vector<std::string>{"203.0.113.7/32"}));
    VERIFY(!fw.sync.isPending());

    // The same mode again (a refresh): nothing to rebuild.
    fw.setEnabled(true);
    VERIFY(fw.attempts == 1);

    // Inclusive mode permits every program: the lists do not change the filters.
    fw.setEnabled(false);
    VERIFY(fw.attempts == 2 && fw.installed.isEnabled && !fw.installed.isExclusive && fw.installed.apps.empty());
    fw.setApps({"throne.exe", "chrome.exe"});
    VERIFY(fw.attempts == 2);
    fw.setDisabled();
    VERIFY(fw.attempts == 3 && fw.installed == SplitState{});
}

void testModeRefreshKeepsPendingAppRemoval()
{
    // Sequence 1: Throne removed from the exclusions, the deletion fails, then the usual mode refresh.
    FakeSplitTunnelFirewall fw;
    fw.setApps({"throne.exe", "chrome.exe"});
    fw.setEnabled(true);
    VERIFY((fw.installed.apps == std::vector<std::string>{"throne.exe", "chrome.exe"}));

    fw.failNextApplies = 1;
    fw.setApps({"chrome.exe"});
    VERIFY((fw.installed.apps == std::vector<std::string>{"throne.exe", "chrome.exe"}));  // old permits stay
    VERIFY(fw.sync.isPending());

    // The mode refresh builds from the latest request: Throne's permit goes, it does not come back.
    fw.setEnabled(true);
    VERIFY((fw.installed.apps == std::vector<std::string>{"chrome.exe"}));
    VERIFY(!fw.sync.isPending());

    // The same with the refresh failing too: the periodic retry applies the latest list.
    fw.failNextApplies = 2;
    fw.setApps({});
    fw.setEnabled(true);
    VERIFY((fw.installed.apps == std::vector<std::string>{"chrome.exe"}));
    VERIFY(fw.sync.isPending());
    fw.retry();
    VERIFY(fw.installed.apps.empty() && fw.installed.isEnabled);
    VERIFY(!fw.sync.isPending());
}

void testWithdrawnFailedAdditionIsNotRetried()
{
    // Sequence 2: a VLESS server IP added to the exclusions, the update fails, then withdrawn.
    FakeSplitTunnelFirewall fw;
    fw.setEnabled(true);
    const int attempts = fw.attempts;

    fw.failNextApplies = 1;
    fw.setIps({"198.51.100.20/32"});
    VERIFY(fw.installed.ips.empty());
    VERIFY(fw.sync.isPending());

    fw.setIps({});
    VERIFY(!fw.sync.isPending());  // back to what Windows has: nothing to do
    VERIFY(fw.attempts == attempts + 1);
    for (int i = 0; i < 3; ++i) {
        fw.retry();
    }
    VERIFY(fw.installed.ips.empty());
    VERIFY(fw.attempts == attempts + 1);
}

void testFailedStatusQueryKeepsChangePending()
{
    // Sequence 3: an IP removed while the firewall's state cannot be read.
    FakeSplitTunnelFirewall fw;
    fw.setIps({"198.51.100.20/32"});
    fw.setEnabled(true);
    VERIFY((fw.installed.ips == std::vector<std::string>{"198.51.100.20/32"}));

    fw.status = scoped_permits::FirewallStatus::kUnknown;
    fw.setIps({});
    VERIFY((fw.installed.ips == std::vector<std::string>{"198.51.100.20/32"}));  // not read as "off"
    VERIFY(fw.sync.isPending());
    fw.retry();
    VERIFY(fw.sync.isPending());

    // Sending the same list again once the state can be read removes the permit.
    fw.status = scoped_permits::FirewallStatus::kOn;
    fw.setIps({});
    VERIFY(fw.installed.ips.empty());
    VERIFY(!fw.sync.isPending());

    // And so does the periodic retry on its own.
    fw.setIps({"198.51.100.20/32"});
    fw.status = scoped_permits::FirewallStatus::kUnknown;
    fw.setIps({});
    fw.status = scoped_permits::FirewallStatus::kOn;
    fw.retry();
    VERIFY(fw.installed.ips.empty());
    VERIFY(!fw.sync.isPending());
}

void testSplitTunnelFollowsFirewallRebuilds()
{
    FakeSplitTunnelFirewall fw;
    fw.setApps({"throne.exe"});
    fw.setEnabled(true);

    // Firewall off: no filters, nothing to retry; changes meanwhile wait for the next build.
    fw.firewallOff();
    fw.setApps({"chrome.exe"});
    VERIFY(!fw.sync.isPending());
    const int attempts = fw.attempts;
    fw.retry();
    VERIFY(fw.attempts == attempts);

    // The firewall's build uses the latest request.
    fw.status = scoped_permits::FirewallStatus::kOn;
    fw.firewallOn();
    VERIFY((fw.installed.apps == std::vector<std::string>{"chrome.exe"}));
    VERIFY(!fw.sync.isPending());

    // A build that committed without a split-tunnel permit is rebuilt by the retry.
    fw.firewallOn(false);
    VERIFY(fw.sync.isPending());
    fw.retry();
    VERIFY((fw.installed.apps == std::vector<std::string>{"chrome.exe"}));
    VERIFY(!fw.sync.isPending());

    // The firewall removed behind FirewallFilter's back (removal tool): found off at the next sync.
    fw.installed = SplitState{};
    fw.status = scoped_permits::FirewallStatus::kOff;
    fw.setApps({"throne.exe"});
    VERIFY(!fw.sync.isPending() && fw.sync.applied() == SplitState{});
}

void testPartialSublayerRemovalIsAborted()
{
    // The main firewall's sublayer with two filters (its LAN permit and its default block, say).
    FakeWfp wfp;
    wfp.begin();
    const uint64_t lanPermit = wfp.add();
    const uint64_t block = wfp.add();
    wfp.commit();
    bool isSublayerIn = true;

    uint64_t failingId = block;
    bool isListed = true;
    const auto deleteById = [&](uint64_t id) {
        if (id == failingId) {
            return scoped_permits::DeleteResult::kFailed;
        }
        return wfp.remove(id) ? scoped_permits::DeleteResult::kDeleted : scoped_permits::DeleteResult::kNotFound;
    };
    bool isSublayerStaged = true;
    const auto deleteSublayer = [&]() {
        isSublayerStaged = false;
        return scoped_permits::DeleteResult::kDeleted;
    };
    // As FirewallFilter::off() does: one transaction, committed only on a complete removal.
    const auto off = [&]() {
        wfp.begin();
        isSublayerStaged = isSublayerIn;
        const std::vector<uint64_t> listed(wfp.working.begin(), wfp.working.end());
        if (scoped_permits::removeSublayerAndFilters(isListed, listed, deleteById, deleteSublayer)) {
            wfp.commit();
            isSublayerIn = isSublayerStaged;
            return true;
        }
        wfp.abort();
        return false;
    };

    // The LAN permit's deletion succeeds, the block's fails: nothing of it may be committed.
    VERIFY(!off());
    VERIFY(wfp.installed.count(lanPermit) == 1 && wfp.installed.count(block) == 1);
    VERIFY(isSublayerIn);

    // Filters that could not all be listed: not removed either.
    failingId = 0;
    isListed = false;
    VERIFY(!off());
    VERIFY(wfp.installed.size() == 2 && isSublayerIn);

    // The retry goes through.
    isListed = true;
    VERIFY(off());
    VERIFY(wfp.installed.empty() && !isSublayerIn);

    // A sublayer that cannot be deleted is a failure; one already gone is not.
    VERIFY(!scoped_permits::removeSublayerAndFilters(true, std::vector<uint64_t>{}, deleteById,
                                                     []() { return scoped_permits::DeleteResult::kFailed; }));
    VERIFY(scoped_permits::removeSublayerAndFilters(true, std::vector<uint64_t>{}, deleteById,
                                                    []() { return scoped_permits::DeleteResult::kNotFound; }));
}

// process_command's startup decision and firewallOff, with the main firewall (Always On with Allow
// LAN: its LAN permit in) and the DNS baseline's block reduced to flags.
struct FakeHelperFirewallState {
    scoped_permits::PendingFirewallWork work;
    bool isFirewallOn = true;
    bool isBaselineIn = true;
    bool isAdopted = false;
    // Always On's default blocks (within a firewall that is on), and restores of them that fail first.
    bool areBlocksIn = true;
    int failNextRestores = 0;
    int restores = 0;
    scoped_permits::ClientPresence presence = scoped_permits::ClientPresence::kAbsent;
    uint64_t nowMs = 1000;
    std::vector<scoped_permits::RuleSetCheck> blockReads;     // queued results; then the real state
    std::vector<scoped_permits::FirewallStatus> statusReads;  // queued results; then the real state
    int failNextOffs = 0;
    int offAttempts = 0;
    bool hasLeaked = false;  // the LAN permit was ever in force without the DNS block
    // The session's DNS filter and IPv6 block (no client owns them after a start without one).
    bool isSessionRulesIn = true;
    int failNextSessionCleanups = 0;
    // Review round 5, 2: the baseline's two sublayers, each of whose removal may fail.
    bool isLegacyBaselineIn = false;
    int failNextLegacyRemovals = 0;
    int failNextCurrentRemovals = 0;
    int baselineRemovals = 0;

    scoped_permits::FirewallStatus readStatus()
    {
        if (!statusReads.empty()) {
            const auto status = statusReads.front();
            statusReads.erase(statusReads.begin());
            return status;
        }
        return isFirewallOn ? scoped_permits::FirewallStatus::kOn : scoped_permits::FirewallStatus::kOff;
    }
    scoped_permits::PendingFirewallWork::Enforcement enforcement()  // enforcementNow
    {
        auto blocks = areBlocksIn ? scoped_permits::RuleSetCheck::kVerified : scoped_permits::RuleSetCheck::kMissing;
        if (!blockReads.empty()) {
            blocks = blockReads.front();
            blockReads.erase(blockReads.begin());
        }
        return {blocks, nowMs};
    }
    bool isProtected() const { return isFirewallOn && areBlocksIn && isBaselineIn; }
    void run(scoped_permits::PendingFirewallWork::Action action)
    {
        using Action = scoped_permits::PendingFirewallWork::Action;
        if (action == Action::kTurnOff) {
            ++offAttempts;
            bool isOff = true;
            if (failNextOffs > 0) {
                --failNextOffs;
                isOff = false;  // aborted: the firewall stays whole
            }
            if (isOff) {
                isFirewallOn = false;
            }
            action = work.onTurnedOff(isOff);
        }
        if (action == Action::kRemoveBaseline || action == Action::kRetryBaselineRemoval) {
            // As runFirewallAction: both baseline sublayers (the current and the first version's) must go.
            ++baselineRemovals;
            const bool isLegacyRemoved = failNextLegacyRemovals == 0;
            const bool isCurrentRemoved = failNextCurrentRemovals == 0;
            failNextLegacyRemovals = std::max(0, failNextLegacyRemovals - 1);
            failNextCurrentRemovals = std::max(0, failNextCurrentRemovals - 1);
            isLegacyBaselineIn = isLegacyBaselineIn && !isLegacyRemoved;
            isBaselineIn = isBaselineIn && !isCurrentRemoved;
            work.onBaselineRemoved(scoped_permits::isBaselineRemovalComplete(isLegacyRemoved, isCurrentRemoved));
        }
        if (action == Action::kRemoveBaseline) {
            // As runFirewallAction: the session clean-up after the firewall and the baseline.
            if (work.isSessionCleanupDue()) {
                const bool isDone = failNextSessionCleanups == 0;
                if (!isDone) {
                    --failNextSessionCleanups;
                } else {
                    isSessionRulesIn = false;
                }
                work.onSessionCleanedUp(isDone);
            }
        } else if (action == Action::kAdoptBaseline) {
            isAdopted = true;
        } else if (action == Action::kRestoreProtection) {
            // As runFirewallAction: the DNS baseline first, then the blocks, read back.
            ++restores;
            isBaselineIn = true;
            if (failNextRestores > 0) {
                --failNextRestores;
            } else {
                isFirewallOn = true;
                areBlocksIn = true;
            }
            work.onProtectionRestored(isFirewallOn && areBlocksIn);
        }
        hasLeaked = hasLeaked || (isFirewallOn && !isBaselineIn);
    }
    // The Always On setting in the registry, and reads of it that fail first.
    bool isOnBootSaved = true;
    int failNextSettingReads = 0;
    scoped_permits::BootSetting readSetting()
    {
        if (failNextSettingReads > 0) {
            --failNextSettingReads;
            return scoped_permits::BootSetting::kUnreadable;
        }
        return isOnBootSaved ? scoped_permits::BootSetting::kEnabled : scoped_permits::BootSetting::kDisabled;
    }
    void start(bool isOnBootEnabled)
    {
        isOnBootSaved = isOnBootEnabled;
        start();
    }
    void start()
    {
        const auto setting = readSetting();
        run(work.atStart(setting, readStatus(), presence, enforcement()));
    }
    void retry()
    {
        if (work.isPending()) {
            const auto setting = readSetting();
            run(work.retry(setting, readStatus(), presence, enforcement()));
        }
    }
    void clientOff() { run(work.requestTurnOff()); }
    // The client's firewallOn (firewallOnImpl): the real order (runFirewallOn) over a transaction that can
    // fail at each of its points. Aborted, it leaves everything as it was.
    enum class Fault { kNone, kBegin, kV4Block, kV6Block, kPermit, kCommit, kException };
    Fault fault = Fault::kNone;
    bool isBaselineFailing = false;
    bool areClientRulesIn = false;     // its permits: what its session and remote access need
    bool isStartupLanHoldPending = false;
    bool isLanPermitHeld = false;
    bool enableBaseline()
    {
        isBaselineIn = isBaselineIn || !isBaselineFailing;
        return !isBaselineFailing;
    }
    scoped_permits::FirewallOnApplied apply(bool holdLanPermit, bool requireComplete)
    {
        isLanPermitHeld = holdLanPermit;
        if (fault == Fault::kException) {
            throw std::runtime_error("no memory");
        }
        const auto plan = scoped_permits::planFirewallApply(fault != Fault::kBegin, fault != Fault::kV4Block, fault != Fault::kV6Block,
                                                            fault != Fault::kPermit, requireComplete);
        if (!plan.commit || fault == Fault::kCommit) {
            return {false, false};
        }
        isFirewallOn = true;
        areBlocksIn = true;
        areClientRulesIn = true;
        return {true, plan.isComplete};
    }
    void endStartupLanHold() { isStartupLanHoldPending = false; }
    scoped_permits::FirewallOnObserved observe()
    {
        const auto setting = readSetting();
        const auto status = readStatus();
        return {setting, status, enforcement()};
    }
    bool clientOn(Fault f = Fault::kNone, bool requireComplete = false)
    {
        fault = f;
        return scoped_permits::runFirewallOn(work, *this, requireComplete).applied.isComplete;
    }
    // restoreClientState with a firewallOn as its firewall step.
    bool clientRestore(Fault f = Fault::kNone, bool isStepBeforeDone = true)
    {
        using scoped_permits::RestoreStep;
        const bool wasKeeping = work.isKeepingForClient();
        scoped_permits::RestoreProgress progress(true);
        progress.onStep(RestoreStep::kSplitTunnel, isStepBeforeDone);
        bool isDone = false;
        if (progress.shouldRunFirewall(false)) {
            try {
                isDone = clientOn(f, true);
            } catch (const std::exception &) {
            }
        }
        progress.onStep(RestoreStep::kFirewall, isDone);
        if (progress.outcome().endsKeep) {
            work.onRestored();
        } else if (wasKeeping) {
            work.keepForClient();
        }
        return progress.outcome().isComplete;
    }
};

void testAlwaysOnStartWithUnreadableStatusKeepsDnsBlock()
{
    // Saved Always On firewall with its LAN permit and a working DNS block; the first read fails.
    FakeHelperFirewallState helper;
    helper.statusReads = {scoped_permits::FirewallStatus::kUnknown, scoped_permits::FirewallStatus::kUnknown};
    helper.start(true);
    VERIFY(helper.isBaselineIn && helper.isFirewallOn && !helper.isAdopted);
    VERIFY(helper.work.isPending());
    helper.retry();  // still unreadable
    VERIFY(helper.isBaselineIn && helper.work.isPending());
    helper.retry();  // read: on, so the baseline is kept (adopted)
    VERIFY(helper.isAdopted && helper.isBaselineIn);
    VERIFY(!helper.work.isPending());
    VERIFY(helper.offAttempts == 0);
    VERIFY(!helper.hasLeaked);

    // Unreadable, then read as really off: Always On is enabled, so its blocks are put back, and the DNS
    // baseline is never removed.
    FakeHelperFirewallState off;
    off.isFirewallOn = false;
    off.statusReads = {scoped_permits::FirewallStatus::kUnknown};
    off.start(true);
    VERIFY(off.isBaselineIn && off.work.isPending() && off.restores == 0);
    off.retry();
    VERIFY(off.isProtected() && !off.work.isPending() && off.restores == 1 && off.baselineRemovals == 0);

    // The client's firewallOn meanwhile decides instead.
    FakeHelperFirewallState client;
    client.statusReads = {scoped_permits::FirewallStatus::kUnknown};
    client.start(true);
    client.clientOn();
    VERIFY(!client.work.isPending());
    client.retry();
    VERIFY(!client.isAdopted && client.isBaselineIn && client.isFirewallOn);
}

// Review of c1c32a43, 1: Always On is saved, but its blocks are not in force. The service puts them back
// without the app, keeps what is there, and does not stop before they are read back.
void testAlwaysOnBlocksAreRestoredWithoutTheApp()
{
    using scoped_permits::BootSetting;
    using scoped_permits::ClientPresence;
    using scoped_permits::FirewallStatus;
    using scoped_permits::PendingFirewallWork;
    using scoped_permits::RuleSetCheck;
    using Action = PendingFirewallWork::Action;
    {
        // The reviewer's example: enabled, no firewall. Not "remove the baseline and be done".
        PendingFirewallWork work;
        VERIFY(work.atStart(BootSetting::kEnabled, FirewallStatus::kOff) == Action::kRestoreProtection);
        VERIFY(work.isPending());
    }
    {
        // Absent, with a DNS baseline left or not: put back at the start.
        for (const bool hasBaseline : {false, true}) {
            FakeHelperFirewallState helper;
            helper.isFirewallOn = false;
            helper.isBaselineIn = hasBaseline;
            helper.start(true);
            VERIFY(helper.isProtected() && helper.restores == 1 && helper.baselineRemovals == 0 && !helper.work.isPending());
        }
    }
    {
        // The firewall is there without its blocks: added to it, nothing removed, no client asked for.
        for (const ClientPresence presence : {ClientPresence::kAbsent, ClientPresence::kPresent, ClientPresence::kUnknown}) {
            FakeHelperFirewallState helper;
            helper.areBlocksIn = false;
            helper.presence = presence;
            helper.start(true);
            VERIFY(helper.isProtected() && helper.restores == 1 && helper.offAttempts == 0 && helper.baselineRemovals == 0);
            VERIFY(!helper.work.isPending() && !helper.hasLeaked);
        }
    }
    {
        // The restore fails, then works: retried, and pending (so reported) until it is verified.
        FakeHelperFirewallState helper;
        helper.isFirewallOn = false;
        helper.failNextRestores = 3;
        helper.start(true);
        for (int i = 0; i < 2; ++i) {
            VERIFY(!helper.isProtected() && helper.work.isPending() && helper.work.isRestorePending());
            helper.retry();
        }
        VERIFY(!helper.isProtected() && helper.work.isPending());
        helper.retry();
        VERIFY(helper.isProtected() && !helper.work.isPending() && helper.restores == 4);
    }
    {
        // Whether the blocks are there cannot be read: the rules stay, and it is checked until known.
        FakeHelperFirewallState helper;
        helper.areBlocksIn = false;
        helper.blockReads = {RuleSetCheck::kUnreadable, RuleSetCheck::kUnreadable};
        helper.start(true);
        VERIFY(helper.work.isPending() && helper.isAdopted && helper.isFirewallOn && helper.restores == 0);
        helper.isAdopted = false;
        helper.retry();
        VERIFY(helper.work.isPending() && !helper.isAdopted);  // the baseline is not taken over again and again
        helper.retry();  // read: missing
        VERIFY(helper.isProtected() && !helper.work.isPending() && helper.restores == 1);

        FakeHelperFirewallState fine;
        fine.blockReads = {RuleSetCheck::kUnreadable};
        fine.start(true);
        VERIFY(fine.work.isPending());
        fine.retry();
        VERIFY(!fine.work.isPending() && fine.restores == 0 && fine.isProtected());
    }
    {
        // Blocks in place: nothing to restore.
        FakeHelperFirewallState helper;
        helper.start(true);
        VERIFY(helper.isAdopted && helper.restores == 0 && !helper.work.isPending());
    }
}

// No firewall at all while a client runs (or may): its own rules, with the permits its session and the
// user's remote access need, come first; but it is not waited for without end.
void testRunningClientRestoresItsRulesFirst()
{
    using scoped_permits::BootSetting;
    using scoped_permits::ClientPresence;
    using scoped_permits::PendingFirewallWork;
    for (const ClientPresence presence : {ClientPresence::kPresent, ClientPresence::kUnknown}) {
        FakeHelperFirewallState helper;
        helper.isFirewallOn = false;
        helper.presence = presence;
        helper.start(true);
        VERIFY(helper.restores == 0 && helper.work.isPending() && helper.isBaselineIn && helper.baselineRemovals == 0);
        helper.nowMs += PendingFirewallWork::kClientTurnMs - 1;
        helper.retry();
        VERIFY(helper.restores == 0 && helper.work.isPending());
        FakeHelperFirewallState hung = helper;
        // It comes back in time: its firewallOn (or firewallOff) is what counts.
        helper.clientOn();
        VERIFY(!helper.work.isPending() && !helper.work.isRestorePending());
        helper.nowMs += 60000;
        helper.retry();
        VERIFY(helper.restores == 0 && !helper.work.isPending() && helper.isProtected());
        // It does not: the service puts the blocks back.
        hung.nowMs += 1;
        hung.retry();
        VERIFY(hung.restores == 1 && hung.isProtected() && !hung.work.isPending());
        // It ends meanwhile: at once.
        FakeHelperFirewallState ended;
        ended.isFirewallOn = false;
        ended.presence = presence;
        ended.start(true);
        ended.presence = ClientPresence::kAbsent;
        ended.retry();
        VERIFY(ended.restores == 1 && ended.isProtected());
    }
}

// Review of 8643cf94, P1: the client's firewallOn (alone, or in restoreClientState) fails and changes nothing,
// and its client never asks again. The service's own restore must go on, at the time it would have.
void testFailedClientRequestKeepsTheRestore()
{
    using scoped_permits::ClientPresence;
    using scoped_permits::PendingFirewallWork;
    using Helper = FakeHelperFirewallState;
    using Fault = Helper::Fault;
    constexpr uint64_t kTurn = PendingFirewallWork::kClientTurnMs;

    const auto started = [](bool isPartial) {
        Helper helper;
        helper.presence = ClientPresence::kPresent;
        helper.isFirewallOn = isPartial;
        helper.areBlocksIn = false;
        helper.failNextRestores = isPartial ? 1 : 0;  // the first repair fails; without a firewall the client has its turn
        helper.start(true);
        VERIFY(helper.work.isPending() && !helper.isProtected() && helper.restores == (isPartial ? 1 : 0));
        helper.restores = 0;
        return helper;
    };
    for (const bool isPartial : {false, true}) {
        for (const bool isRestoreCommand : {false, true}) {
            for (const Fault fault : {Fault::kBegin, Fault::kV4Block, Fault::kV6Block, Fault::kPermit, Fault::kCommit, Fault::kException}) {
                if (fault == Fault::kPermit && !isRestoreCommand) {
                    continue;  // an ordinary request is committed without a permit (below)
                }
                const auto request = [&](Helper &helper) {
                    try {
                        VERIFY(!(isRestoreCommand ? helper.clientRestore(fault) : helper.clientOn(fault)));
                    } catch (const std::exception &) {
                        VERIFY(fault == Fault::kException);
                    }
                    VERIFY(helper.work.isPending() && helper.work.isRestorePending());
                    VERIFY(helper.isFirewallOn == isPartial && !helper.areBlocksIn && !helper.areClientRulesIn);
                };
                // The client crashes: put back at the next check, not after its turn.
                Helper gone = started(isPartial);
                gone.nowMs += 1000;
                request(gone);
                gone.presence = ClientPresence::kAbsent;
                gone.retry();
                VERIFY(gone.isProtected() && gone.restores == 1 && !gone.work.isPending() && gone.offAttempts == 0);

                // It hangs (runs, and sends nothing more), or whether it runs cannot be read.
                for (const ClientPresence presence : {ClientPresence::kPresent, ClientPresence::kUnknown}) {
                    Helper hung = started(isPartial);
                    const uint64_t start = hung.nowMs;
                    hung.nowMs = start + 1000;
                    request(hung);
                    hung.presence = presence;
                    if (!isPartial) {
                        hung.nowMs = start + kTurn - 1;
                        hung.retry();
                        VERIFY(hung.restores == 0 && hung.work.isPending());
                        hung.nowMs = start + kTurn;  // counted from the start, not from its request
                    }
                    hung.retry();
                    VERIFY(hung.isProtected() && hung.restores == 1 && !hung.work.isPending());
                }

                // It asks again and again: no longer than its turn.
                Helper insisting = started(isPartial);
                const uint64_t start = insisting.nowMs;
                while (insisting.nowMs < start + kTurn - 1000) {
                    insisting.nowMs += 1000;
                    request(insisting);
                }
                insisting.nowMs = start + kTurn;
                insisting.retry();
                VERIFY(insisting.isProtected() && insisting.restores == 1 && !insisting.work.isPending());

                // The service's own restore fails too: again until it is verified.
                Helper unlucky = started(isPartial);
                request(unlucky);
                unlucky.presence = ClientPresence::kAbsent;
                unlucky.failNextRestores = 2;
                for (int i = 0; i < 2; ++i) {
                    unlucky.retry();
                    VERIFY(!unlucky.isProtected() && unlucky.work.isPending());
                }
                unlucky.retry();
                VERIFY(unlucky.isProtected() && !unlucky.work.isPending());

                // The client succeeds after all: its rules stay, and the service adds nothing to them.
                Helper late = started(isPartial);
                request(late);
                VERIFY(isRestoreCommand ? late.clientRestore() : late.clientOn());
                VERIFY(late.isProtected() && late.areClientRulesIn && !late.work.isPending());
                late.nowMs += 2 * kTurn;
                late.retry();
                VERIFY(late.restores == 0 && late.areClientRulesIn && !late.isAdopted);

                // Turned off on purpose: nothing is put back.
                Helper off = started(isPartial);
                request(off);
                off.isOnBootSaved = false;
                off.clientOff();
                off.nowMs += 2 * kTurn;
                off.presence = ClientPresence::kAbsent;
                off.retry();
                VERIFY(!off.isFirewallOn && !off.isBaselineIn && !off.work.isPending() && off.restores == 0);
            }
        }
        // A step before the firewall fails: the firewall step does not run, and nothing of the restore ends.
        Helper skipped = started(isPartial);
        VERIFY(!skipped.clientRestore(Fault::kNone, false) && !skipped.areClientRulesIn);
        skipped.presence = ClientPresence::kAbsent;
        skipped.retry();
        VERIFY(skipped.isProtected() && skipped.restores == 1);
        // An ordinary request committed without one permit: incomplete, but protected.
        Helper incomplete = started(isPartial);
        VERIFY(!incomplete.clientOn(Fault::kPermit));
        VERIFY(incomplete.isProtected() && incomplete.areClientRulesIn && !incomplete.work.isPending());
    }
}

// What was read back decides, not the answer of the request; and only where Always On asks for it.
void testClientRequestIsCheckedByWhatIsInForce()
{
    using scoped_permits::ClientPresence;
    using scoped_permits::FirewallStatus;
    using scoped_permits::PendingFirewallWork;
    using scoped_permits::RuleSetCheck;
    using Helper = FakeHelperFirewallState;
    using Fault = Helper::Fault;
    const auto running = [](bool isFirewallOn) {
        // Always On in place and nothing pending; then (isFirewallOn false) something removed the firewall.
        Helper helper;
        helper.presence = ClientPresence::kPresent;
        helper.start(true);
        VERIFY(!helper.work.isPending());
        helper.isAdopted = false;
        helper.isFirewallOn = isFirewallOn;
        helper.areBlocksIn = isFirewallOn;
        return helper;
    };
    {
        // Committed, but the blocks cannot be read back: checked until they are; the client's rules stay.
        Helper helper = running(true);
        helper.blockReads = {RuleSetCheck::kUnreadable, RuleSetCheck::kUnreadable};
        VERIFY(helper.clientOn() && helper.work.isRestorePending());
        helper.retry();
        VERIFY(helper.work.isPending() && helper.restores == 0);
        helper.retry();
        VERIFY(!helper.work.isPending() && helper.restores == 0 && helper.areClientRulesIn);
        VERIFY(!helper.isAdopted);  // the running session's DNS baseline is not taken over
    }
    {
        // Neither can the firewall's state.
        Helper helper = running(true);
        helper.statusReads = {FirewallStatus::kUnknown, FirewallStatus::kUnknown};
        VERIFY(helper.clientOn() && helper.work.isRestorePending());
        helper.retry();
        VERIFY(helper.work.isPending() && helper.restores == 0);
        helper.retry();
        VERIFY(!helper.work.isPending() && helper.restores == 0 && !helper.isAdopted);
    }
    {
        // Committed, and one block is gone when read: added beside the client's rules.
        Helper helper = running(true);
        helper.blockReads = {RuleSetCheck::kMissing, RuleSetCheck::kMissing};
        helper.clientOn();
        helper.retry();
        VERIFY(helper.restores == 1 && helper.areClientRulesIn && helper.isProtected() && !helper.work.isPending());
    }
    {
        // No restore was pending: a failed request with Always On on starts one, with a turn of its own.
        Helper helper = running(false);
        helper.nowMs = 500000;
        VERIFY(!helper.clientOn(Fault::kCommit) && helper.work.isRestorePending());
        helper.nowMs += PendingFirewallWork::kClientTurnMs - 1;
        helper.retry();
        VERIFY(helper.restores == 0);
        helper.nowMs += 1;
        helper.retry();
        VERIFY(helper.isProtected() && helper.restores == 1);
    }
    {
        // The next outage has a turn of its own, not what was left of the last one.
        Helper helper = running(false);
        helper.clientOn(Fault::kCommit);
        VERIFY(helper.clientOn() && !helper.work.isPending());
        helper.isFirewallOn = helper.areBlocksIn = false;
        helper.nowMs += 10 * PendingFirewallWork::kClientTurnMs;
        helper.clientOn(Fault::kCommit);
        helper.retry();
        VERIFY(helper.restores == 0 && helper.work.isPending());
    }
    {
        // Always On is off: the app alone decides about its firewall, and nothing is put up without it.
        Helper helper;
        helper.isFirewallOn = helper.areBlocksIn = false;
        helper.isOnBootSaved = false;
        helper.presence = ClientPresence::kPresent;
        VERIFY(!helper.clientOn(Fault::kCommit) && !helper.work.isPending());
        helper.presence = ClientPresence::kAbsent;
        helper.nowMs += 60000;
        helper.retry();
        VERIFY(helper.restores == 0 && !helper.isFirewallOn);
    }
    {
        // An old turn-off is obsolete with the request, also with one that fails; the restore is not.
        Helper helper = running(true);
        helper.failNextOffs = 1;
        helper.clientOff();
        VERIFY(helper.work.isPending() && helper.isFirewallOn);
        helper.areBlocksIn = false;
        VERIFY(!helper.clientOn(Fault::kBegin));
        helper.retry();
        VERIFY(helper.offAttempts == 1 && helper.restores == 1 && helper.isProtected());
    }
    for (const bool isEnabled : {true, false}) {
        // The start could not read the setting; the request fails meanwhile. Its answer still counts later.
        Helper helper;
        helper.isFirewallOn = helper.areBlocksIn = false;
        helper.isOnBootSaved = isEnabled;
        helper.presence = ClientPresence::kPresent;
        helper.failNextSettingReads = 2;
        helper.start();
        VERIFY(!helper.clientOn(Fault::kBegin) && helper.work.isPending());
        helper.presence = isEnabled ? ClientPresence::kAbsent : ClientPresence::kPresent;
        helper.retry();
        VERIFY(helper.isProtected() == isEnabled && helper.restores == (isEnabled ? 1 : 0) && !helper.work.isPending());
        VERIFY(!helper.work.isKeepingForClient());  // that client's commands are taken
    }
    {
        // Turned off while the firewall cannot be read: that client is not made to restore anything first.
        Helper helper = running(false);
        helper.clientOn(Fault::kCommit);
        helper.isOnBootSaved = false;
        helper.statusReads = {FirewallStatus::kUnknown, FirewallStatus::kUnknown};
        helper.retry();
        VERIFY(helper.work.isPending() && helper.isBaselineIn);
        helper.retry();
        helper.retry();
        VERIFY(!helper.work.isPending() && !helper.work.isKeepingForClient() && !helper.isFirewallOn && !helper.isBaselineIn);
        // The same with Always On still on in between.
        Helper later = running(false);
        later.clientOn(Fault::kCommit);
        later.statusReads = {FirewallStatus::kUnknown};
        later.retry();
        later.isOnBootSaved = false;
        later.retry();
        VERIFY(!later.work.isPending() && !later.work.isKeepingForClient());
    }
    {
        // The request ends in an exception. A start decision that is pending stays so; an old turn-off is
        // obsolete all the same.
        Helper helper;
        helper.isFirewallOn = helper.areBlocksIn = false;
        helper.failNextSettingReads = 1;
        helper.start();
        const auto request = [](Helper &h) {
            try {
                h.clientOn(Fault::kException);
                VERIFY(false);
            } catch (const std::exception &) {
            }
        };
        request(helper);
        VERIFY(helper.work.isPending());
        helper.retry();
        VERIFY(helper.isProtected() && helper.restores == 1);

        Helper off = running(true);
        off.failNextOffs = 1;
        off.clientOff();
        request(off);
        off.retry();
        VERIFY(off.offAttempts == 1 && off.isProtected());
    }
    {
        // The client's own firewallOn ends a keep for it, whether or not its restore gets to its end.
        Helper helper;
        helper.isOnBootSaved = false;
        helper.presence = ClientPresence::kPresent;
        helper.start();
        VERIFY(helper.work.isKeepingForClient() && helper.clientOn() && !helper.work.isKeepingForClient());
    }
    {
        // A restore under way is no start decision, also while the firewall cannot be read: the client that
        // saves "off" then does not have its firewall removed by that (it decides itself).
        Helper helper = running(false);
        helper.clientOn(Fault::kCommit);
        helper.statusReads = {FirewallStatus::kUnknown};
        helper.retry();
        VERIFY(helper.work.isPending());
        VERIFY(helper.work.onClientSetting(false, FirewallStatus::kOn) == PendingFirewallWork::Action::kNone);
    }
    // The LAN permit that a start without the DNS baseline still has to remove: only the baseline or new
    // rules end that.
    for (const bool isBaselineFailing : {true, false}) {
        for (const bool isCommitted : {true, false}) {
            Helper helper = running(true);
            helper.isBaselineIn = false;
            helper.isBaselineFailing = isBaselineFailing;
            helper.isStartupLanHoldPending = true;
            helper.clientOn(isCommitted ? Fault::kNone : Fault::kCommit);
            VERIFY(helper.isStartupLanHoldPending == (isBaselineFailing && !isCommitted));
            VERIFY(helper.isLanPermitHeld == isBaselineFailing);
        }
    }
}

void testRestoreFollowsTheSetting()
{
    using scoped_permits::BootSetting;
    using scoped_permits::ClientPresence;
    using scoped_permits::FirewallStatus;
    using scoped_permits::PendingFirewallWork;
    using Action = PendingFirewallWork::Action;
    // Turned off by the client: superseded, never put back afterwards.
    FakeHelperFirewallState off;
    off.isFirewallOn = false;
    off.failNextRestores = 1;
    off.start(true);
    off.clientOff();
    off.retry();
    VERIFY(!off.isFirewallOn && !off.isBaselineIn && !off.work.isPending() && off.restores == 1);

    // The setting is off by the time of the retry: nothing is put back, the orphaned baseline goes.
    FakeHelperFirewallState disabled;
    disabled.isFirewallOn = false;
    disabled.presence = ClientPresence::kPresent;
    disabled.start(true);
    disabled.isOnBootSaved = false;
    disabled.retry();
    VERIFY(disabled.restores == 0 && !disabled.isFirewallOn && !disabled.isBaselineIn && !disabled.work.isPending());
    VERIFY(!disabled.work.isKeepingForClient());  // that client's commands are taken

    // Not readable meanwhile (or a write pending): nothing is decided, and it goes on when it can be read.
    FakeHelperFirewallState unreadable;
    unreadable.isFirewallOn = false;
    unreadable.failNextRestores = 1;
    unreadable.start(true);
    unreadable.failNextSettingReads = 1;
    unreadable.retry();
    VERIFY(unreadable.restores == 1 && unreadable.work.isPending() && unreadable.isBaselineIn);
    unreadable.retry();
    VERIFY(unreadable.restores == 2 && unreadable.isProtected());

    // Never configured, or "off": no firewall is put up without evidence that it is wanted.
    for (const BootSetting setting : {BootSetting::kNotRecorded, BootSetting::kDisabled, BootSetting::kUnreadable}) {
        PendingFirewallWork work;
        VERIFY(work.atStart(setting, FirewallStatus::kOff, ClientPresence::kAbsent) != Action::kRestoreProtection);
        VERIFY(work.retry(setting, FirewallStatus::kOff, ClientPresence::kAbsent) != Action::kRestoreProtection);
        VERIFY(!work.isRestorePending());
    }

    // The app says "on" after a start that could not read the setting, and there is no firewall: its own
    // firewallOn is given its turn, then the service acts.
    PendingFirewallWork late;
    VERIFY(late.atStart(BootSetting::kUnreadable, FirewallStatus::kOff, ClientPresence::kAbsent) == Action::kNone);
    VERIFY(late.onClientSetting(true, FirewallStatus::kOff, {scoped_permits::RuleSetCheck::kVerified, 5000}) == Action::kNone);
    VERIFY(late.isPending());
    VERIFY(late.retry(BootSetting::kEnabled, FirewallStatus::kOff, ClientPresence::kPresent,
                      {scoped_permits::RuleSetCheck::kVerified, 5000 + PendingFirewallWork::kClientTurnMs}) == Action::kRestoreProtection);
}

void testBootBlocksAreCheckedPerLayer()
{
    using scoped_permits::BootBlockLayer;
    using scoped_permits::classifyBootBlocks;
    using scoped_permits::isBootBlockMissing;
    using scoped_permits::RuleSetCheck;
    const auto layers = [](int missing, int unread) {
        std::vector<BootBlockLayer> all;
        for (int i = 0; i < 4; ++i) {
            all.push_back({i >= 2, i != missing && i != unread, i != unread});
        }
        return all;
    };
    VERIFY(classifyBootBlocks(layers(-1, -1)) == RuleSetCheck::kVerified);
    VERIFY(classifyBootBlocks({}) == RuleSetCheck::kUnreadable);
    for (int i = 0; i < 4; ++i) {
        const auto missing = layers(i, -1);
        VERIFY(classifyBootBlocks(missing) == RuleSetCheck::kMissing);
        VERIFY(isBootBlockMissing(missing, i >= 2) && !isBootBlockMissing(missing, i < 2));
        const auto unread = layers(-1, i);
        VERIFY(classifyBootBlocks(unread) == RuleSetCheck::kUnreadable);
        VERIFY(!isBootBlockMissing(unread, false) && !isBootBlockMissing(unread, true));
        VERIFY(classifyBootBlocks(layers(i, (i + 1) % 4)) == RuleSetCheck::kMissing);
    }
}

// The rules for the first seconds of Windows count like the default blocks: one missing (after an update
// from a version without them) is put back, but says nothing about a default block.
void testStartRulesAreCheckedLikeDefaultBlocks()
{
    using scoped_permits::BootBlockLayer;
    using scoped_permits::RuleSetCheck;
    const auto layers = [](int missing, int unread) {  // 0 to 3: the default blocks, 4 to 9: the start rules
        std::vector<BootBlockLayer> all;
        for (int i = 0; i < 10; ++i) {
            const bool isV6 = i == 2 || i == 3 || i == 6 || i == 7 || i == 9;
            all.push_back({isV6, i != missing && i != unread, i != unread, i >= 4});
        }
        return all;
    };
    VERIFY(scoped_permits::classifyBootBlocks(layers(-1, -1)) == RuleSetCheck::kVerified);
    VERIFY(!scoped_permits::isStartRuleMissing(layers(-1, -1)) && !scoped_permits::isStartRuleMissing({}));
    for (int i = 0; i < 10; ++i) {
        const auto missing = layers(i, -1);
        VERIFY(scoped_permits::classifyBootBlocks(missing) == RuleSetCheck::kMissing);
        VERIFY(scoped_permits::isStartRuleMissing(missing) == (i >= 4));
        const bool isDefaultMissing = scoped_permits::isBootBlockMissing(missing, false) || scoped_permits::isBootBlockMissing(missing, true);
        VERIFY(isDefaultMissing == (i < 4));
        VERIFY(scoped_permits::classifyBootBlocks(layers(-1, i)) == RuleSetCheck::kUnreadable);
        VERIFY(!scoped_permits::isStartRuleMissing(layers(-1, i)));  // not known to be missing
    }
}

// The start rules are replaced inside the firewall's transaction, which commits whatever their replacement
// did: never with less than what was there.
void testFiltersAreReplacedAllOrNone()
{
    using scoped_permits::DeleteResult;
    constexpr int kNew = 5;
    for (const int oldCount : {0, 1, 4}) {
        for (int failAdd = -1; failAdd < kNew; ++failAdd) {
            for (int failDelete = -1; failDelete < oldCount + kNew; ++failDelete) {
                std::vector<int> installed;
                for (int i = 0; i < oldCount; ++i) {
                    installed.push_back(i);
                }
                const std::vector<int> old = installed;
                bool isEverLess = false;
                const auto holds = [&](const std::vector<int> &ids) {
                    return std::all_of(ids.begin(), ids.end(), [&](int id) {
                        return std::find(installed.begin(), installed.end(), id) != installed.end();
                    });
                };
                std::vector<int> whole;
                for (int i = 0; i < kNew; ++i) {
                    whole.push_back(100 + i);
                }
                const auto addNew = [&](std::vector<int> &ids) {
                    for (int i = 0; i < kNew; ++i) {
                        if (i == failAdd) {
                            return false;
                        }
                        installed.push_back(100 + i);
                        ids.push_back(100 + i);
                    }
                    return true;
                };
                int deletes = 0;
                const auto deleteById = [&](int id) {
                    if (deletes++ == failDelete) {
                        return DeleteResult::kFailed;
                    }
                    installed.erase(std::remove(installed.begin(), installed.end(), id), installed.end());
                    isEverLess = isEverLess || (!holds(old) && !holds(whole));
                    return DeleteResult::kDeleted;
                };
                const bool isDone = scoped_permits::replaceFilters(old, addNew, deleteById);
                VERIFY(!isEverLess && (holds(old) || holds(whole)));
                VERIFY(isDone == (installed == whole));
                if (failAdd >= 0) {
                    VERIFY(!isDone && holds(old));
                    VERIFY(failDelete >= 0 || installed == old);
                } else {
                    VERIFY(holds(whole));
                }
            }
        }
    }

    using scoped_permits::isSameFilterSet;
    VERIFY(isSameFilterSet({}, {}) && isSameFilterSet({"a", "b"}, {"b", "a"}));
    VERIFY(!isSameFilterSet({"a", "b"}, {"a"}) && !isSameFilterSet({"a"}, {"a", "b"}) && !isSameFilterSet({"a"}, {"a", "a"}));
    VERIFY(!isSameFilterSet({"a", "b"}, {"a", "c"}) && !isSameFilterSet({"a"}, {}));
}

struct StartPacket
{
    const char *remote;
    uint8_t protocol;
    uint16_t localPort = 0;  // for ICMPv6: the message type
    uint16_t remotePort = 0;
    bool isServiceHost = false;
};

// Whether a packet passes the rules of the first seconds, as Windows arbitrates within one sublayer: the
// matching rule with the highest weight decides.
bool passesStartRules(const StartPacket &p)
{
    const IpAddress remote{std::string(p.remote)};
    int weight = -1;
    bool isPermit = true;  // no rule: open
    for (const auto &rule : start_rules::rules()) {
        const bool isIcmpRule = rule.icmpTypeHigh != 0;
        if (rule.layer != start_rules::Layer::kPrograms || rule.isV6 != remote.isV6() ||
            (rule.protocol != 0 && rule.protocol != p.protocol) || (rule.localPort != 0 && rule.localPort != p.localPort) ||
            (rule.remotePort != 0 && rule.remotePort != p.remotePort) || (rule.isServiceHostOnly && !p.isServiceHost) ||
            (isIcmpRule && (p.localPort < rule.icmpTypeLow || p.localPort > rule.icmpTypeHigh)) ||
            (!rule.remotes.empty() && std::none_of(rule.remotes.begin(), rule.remotes.end(), [&](const IpAddressRange &range) {
                return scoped_permits::rangeContains(range, remote);
            }))) {
            continue;
        }
        VERIFY(rule.weight != weight || rule.isPermit == isPermit);  // never decided by chance
        if (rule.weight > weight) {
            weight = rule.weight;
            isPermit = rule.isPermit;
        }
    }
    return isPermit;
}

// Whether Windows may send this ICMP error to another computer.
bool sendsErrorReply(bool isV6, uint16_t type, uint16_t code)
{
    int weight = -1;
    bool isPermit = true;  // no rule: open
    for (const auto &rule : start_rules::rules()) {
        if (rule.layer != start_rules::Layer::kErrorReplies || rule.isV6 != isV6 ||
            (rule.icmpTypeHigh != 0 && (type < rule.icmpTypeLow || type > rule.icmpTypeHigh)) ||
            (rule.hasIcmpCode && code != rule.icmpCode)) {
            continue;
        }
        VERIFY(rule.weight != weight || rule.isPermit == isPermit);
        if (rule.weight > weight) {
            weight = rule.weight;
            isPermit = rule.isPermit;
        }
    }
    return isPermit;
}

void testNoErrorRepliesToStrangers()
{
    // Seen in the recording of build #39: port unreachable, for UDP to closed ports.
    VERIFY(!sendsErrorReply(false, 3, 3) && !sendsErrorReply(true, 1, 4));
    // Every other error, but for the two of a router: what it passes on is too big, or has come too far.
    int permitted = 0;
    for (const bool isV6 : {false, true}) {
        for (uint16_t type = 0; type < 256; ++type) {
            for (uint16_t code = 0; code < 256; ++code) {
                const bool isRouters = isV6 ? (type == 2 || type == 3) && code == 0 : (type == 3 && code == 4) || (type == 11 && code == 0);
                if (sendsErrorReply(isV6, type, code) != isRouters) {
                    VERIFY(!"an ICMP error that is wrongly sent or wrongly stopped");
                }
                permitted += isRouters;
            }
        }
    }
    VERIFY(permitted == 4);
}

void testInstallerMustKnowAllStartRules()
{
    using start_rules_update::doesInstallerKnowThem;
    VERIFY(doesInstallerKnowThem(start_rules_update::kRulesVersion));  // this version's own installer
    VERIFY(doesInstallerKnowThem(L"3") && doesInstallerKnowThem(L"10"));
    // The first versions with such rules do not know the ICMP errors; earlier ones say nothing at all.
    VERIFY(!doesInstallerKnowThem(L"1") && !doesInstallerKnowThem(L""));
    for (const wchar_t *text : {L"0", L"-2", L"2x", L" 2", L"yes", L"99999999999999999999"}) {
        VERIFY(!doesInstallerKnowThem(text));
    }
}

void testFirstSecondsOfWindowsAreClosed()
{
    constexpr uint8_t kTcp = 6, kUdp = 17, kIcmp = 1, kIcmpV6 = 58;
    // Seen in the recordings of build #37 before its firewall was in force.
    VERIFY(!passesStartRules({"192.168.1.1", kUdp, 52587, 53, true}));       // DNS to the local resolver
    VERIFY(!passesStartRules({"192.168.1.255", kUdp, 137, 137}));            // NetBIOS names
    VERIFY(!passesStartRules({"169.254.169.254", kTcp, 49669, 80}));      // a service on the local network
    // Everything else, to the internet and the local network, both families.
    for (const char *address : {"8.8.8.8", "192.168.1.1", "224.0.0.252", "2001:4860:4860::8888", "fd00::1", "ff02::fb", "ff02::1:3"}) {
        for (const uint16_t port : {uint16_t(53), uint16_t(80), uint16_t(123), uint16_t(443), uint16_t(5355)}) {
            VERIFY(!passesStartRules({address, kUdp, 50000, port, true}));
            VERIFY(!passesStartRules({address, kTcp, 50000, port, true}));
        }
        // Remote access from outside.
        VERIFY(!passesStartRules({address, kTcp, 22, 50000}));
        VERIFY(!passesStartRules({address, kTcp, 3389, 50000}));
    }
    VERIFY(!passesStartRules({"8.8.8.8", kIcmp, 8, 0}));
    VERIFY(!passesStartRules({"2001:4860:4860::8888", kIcmpV6, 128, 0}));  // ping
    // IPv6 link-local is closed too, for Windows's own programs as for any other: DNS to a router, a web
    // page, SMB, and what comes in.
    for (const uint16_t port : {uint16_t(53), uint16_t(80), uint16_t(443), uint16_t(445), uint16_t(5355)}) {
        VERIFY(!passesStartRules({"fe80::1", kUdp, 50000, port, true}) && !passesStartRules({"fe80::1", kTcp, 50000, port, true}));
        VERIFY(!passesStartRules({"fe80::1", kUdp, port, 50000, true}) && !passesStartRules({"fe80::1", kTcp, port, 50000, true}));
    }
    VERIFY(!passesStartRules({"fe80::1", kIcmpV6, 128}));  // ping

    // What Windows needs to get its network up.
    VERIFY(passesStartRules({"255.255.255.255", kUdp, 68, 67, true}) && passesStartRules({"192.168.1.1", kUdp, 68, 67, true}));
    VERIFY(passesStartRules({"ff02::1:2", kUdp, 546, 547, true}) && passesStartRules({"fe80::1", kUdp, 546, 547, true}));
    for (const uint16_t type : {uint16_t(130), uint16_t(133), uint16_t(134), uint16_t(135), uint16_t(136), uint16_t(143)}) {
        VERIFY(passesStartRules({"ff02::1", kIcmpV6, type}) && passesStartRules({"ff02::16", kIcmpV6, type}));
        VERIFY(passesStartRules({"fe80::1", kIcmpV6, type}));
    }
    VERIFY(passesStartRules({"127.0.0.1", kTcp, 50000, 80}) && passesStartRules({"::1", kTcp, 50000, 80}));
    // And no more than that.
    VERIFY(!passesStartRules({"8.8.8.8", kTcp, 68, 443, true}));                   // the DHCP port, but TCP
    for (const char *address : {"255.255.255.255", "192.168.1.1", "8.8.8.8"}) {
        VERIFY(!passesStartRules({address, kUdp, 68, 53, true}));                  // the DHCP port, but DNS
        VERIFY(!passesStartRules({address, kUdp, 68, 67, false}));                 // another program
        VERIFY(!passesStartRules({address, kUdp, 67, 68, true}));                  // a DHCP server is not needed yet
        VERIFY(!passesStartRules({address, kUdp, 50000, 67, true}));
    }
    VERIFY(!passesStartRules({"2001:db8::1", kUdp, 546, 547, true}));              // a DHCPv6 server elsewhere
    VERIFY(!passesStartRules({"ff02::1:2", kUdp, 546, 547, false}));               // another program

    // Each family: a block without a condition, and no refusal for closed ports, those also later.
    for (const bool isV6 : {false, true}) {
        int blocks = 0;
        int quiet = 0;
        int silent = 0;
        for (const auto &rule : start_rules::rules()) {
            if (rule.isV6 != isV6) {
                continue;
            }
            if (rule.layer == start_rules::Layer::kUnanswered) {
                quiet += rule.isDefaultBlock() && rule.isPersistentToo ? 1 : 100;
            } else if (rule.layer == start_rules::Layer::kErrorReplies) {
                silent += rule.isDefaultBlock() ? 1 : 0;
                VERIFY(rule.isPersistentToo && (rule.isDefaultBlock() || rule.isPermit));
            } else {
                blocks += rule.isDefaultBlock() ? 1 : 0;
                VERIFY(!rule.isPersistentToo);  // the main firewall has them; twice would outlive its changes
            }
            for (const auto &range : rule.remotes) {
                VERIFY(range.isValid() && range.isV6() == isV6);
            }
        }
        VERIFY(blocks == 1 && quiet == 1 && silent == 1);
    }
}

void testFailedFirewallOffKeepsDnsBaseline()
{
    // The user turns the firewall off; one of its deletions fails, so off() aborts.
    FakeHelperFirewallState helper;
    helper.failNextOffs = 2;
    helper.clientOff();
    VERIFY(helper.isFirewallOn && helper.isBaselineIn);  // both stay, the firewall whole
    VERIFY(helper.work.isPending());
    helper.retry();
    VERIFY(helper.isFirewallOn && helper.isBaselineIn && helper.work.isPending());
    helper.retry();
    VERIFY(!helper.isFirewallOn && !helper.isBaselineIn);
    VERIFY(!helper.work.isPending() && helper.offAttempts == 3);
    VERIFY(!helper.hasLeaked);

    // A firewallOn while the removal is pending cancels it.
    FakeHelperFirewallState again;
    again.failNextOffs = 1;
    again.clientOff();
    again.clientOn();
    again.retry();
    VERIFY(again.isFirewallOn && again.isBaselineIn && again.offAttempts == 1);

    // Service start with Always On disabled and a removal that fails: the same.
    FakeHelperFirewallState boot;
    boot.failNextOffs = 1;
    boot.start(false);
    VERIFY(boot.isFirewallOn && boot.isBaselineIn && boot.work.isPending());
    boot.retry();
    VERIFY(!boot.isFirewallOn && !boot.isBaselineIn && !boot.work.isPending());
    VERIFY(!boot.hasLeaked);
}

// The main firewall around the local-network rules, as firewallfilter.cpp builds it: whether an ordinary
// program's packet leaves on the tunnel or on another adapter. The highest weight decides.
bool isThroughMainFirewall(const lan_rules::Request &r, bool isTunnel, const char *address)
{
    const IpAddress a{std::string(address)};
    int weight = 0;  // every address blocked
    bool isPermit = false;
    const auto apply = [&](int w, bool p) {
        VERIFY(w != weight || p == isPermit);  // no two rules of one weight that contradict each other
        if (w > weight) {
            weight = w;
            isPermit = p;
        }
    };
    if (isTunnel) {
        apply(1, true);
        if (scoped_permits::rangeContains(lan_rules::reservedRange(), a)) {
            apply(8, true);
        }
    }
    if (scoped_permits::rangeContains(IpAddressRange(std::string("fe80::/10")), a)) {
        apply(8, true);
    }
    for (const auto &rule : lan_rules::mainFirewallRules(r)) {
        if (rule.scope == lan_rules::Scope::kTunnelAdapter && !isTunnel) {
            continue;
        }
        for (const auto &range : rule.ranges) {
            VERIFY(range.isValid());
            if (scoped_permits::rangeContains(range, a)) {
                apply(rule.weight, rule.isPermit);
            }
        }
    }
    return isPermit;
}

void testLocalNetworkOfImportedProfiles()
{
    using lan_rules::Request;
    const char *local[] = {"10.1.2.3", "172.16.0.9", "172.31.255.1", "192.168.1.1", "169.254.7.7", "fd00::1", "fc12::9"};
    // Names of the local network (mDNS, LLMNR), IPv4 and IPv6.
    const char *names[] = {"224.0.0.251", "224.0.0.252", "239.255.255.250", "ff02::fb", "ff02::1:3"};
    for (const bool isLanAllowed : {false, true}) {
        for (const bool isCustom : {false, true}) {
            const Request r{isLanAllowed, isCustom, false};
            for (const char *address : local) {
                // Outside the tunnel only the setting counts, not the kind of location (it did before: an
                // imported profile opened it, also after Disconnect with Always On).
                VERIFY(isThroughMainFirewall(r, false, address) == isLanAllowed);
                // Inside it: an imported profile's private addresses, never those of Windscribe's servers.
                VERIFY(isThroughMainFirewall(r, true, address) == isCustom);
            }
            for (const char *address : names) {
                VERIFY(isThroughMainFirewall(r, false, address) == isLanAllowed);
                VERIFY(isThroughMainFirewall(r, true, address) == isCustom);
            }
            VERIFY(!isThroughMainFirewall(r, false, "10.255.255.3"));
            VERIFY(isThroughMainFirewall(r, true, "10.255.255.3"));
            VERIFY(!isThroughMainFirewall(r, false, "8.8.8.8") && isThroughMainFirewall(r, true, "8.8.8.8"));
            VERIFY(isThroughMainFirewall(r, false, "fe80::1"));  // neighbor discovery
            VERIFY(lan_rules::isOpenOutsideTunnel(r) == isLanAllowed);  // what the IPv6 block uses
            // While the DNS baseline is missing nothing local is open, in the tunnel or out of it.
            const Request held{isLanAllowed, isCustom, true};
            for (const char *address : local) {
                VERIFY(!isThroughMainFirewall(held, false, address) && !isThroughMainFirewall(held, true, address));
            }
        }
    }
    for (const bool isCustom : {false, true}) {
        for (const auto &rule : lan_rules::mainFirewallRules(Request{true, isCustom, false})) {
            // The rules of a tunnel adapter do not outlive a restart (the adapter does not either), and
            // holdLanPermit() closes the network by removing the permits of weight 4: every permit for
            // the network outside the tunnel must have it.
            VERIFY(rule.isPersistent == (rule.scope == lan_rules::Scope::kEveryAdapter));
            VERIFY(!rule.isPermit || rule.scope == lan_rules::Scope::kTunnelAdapter || rule.weight == 4);
        }
    }
}

void testEndpointInTheLocalNetwork()
{
    using lan_rules::EndpointPermit;
    using lan_rules::endpointPermit;
    const auto permit = [](const char *address, bool isHeld = false) {
        return endpointPermit(lan_rules::Request{false, true, isHeld}, IpAddress(std::string(address)));
    };
    VERIFY(permit("203.0.113.5") == EndpointPermit::kOrdinary);
    VERIFY(permit("172.32.0.1") == EndpointPermit::kOrdinary);
    VERIFY(permit("127.0.0.1") == EndpointPermit::kOrdinary);
    VERIFY(permit("192.168.1.20") == EndpointPermit::kLocal);
    VERIFY(permit("10.255.254.1") == EndpointPermit::kLocal);
    VERIFY(permit("fd00::20") == EndpointPermit::kLocal);
    VERIFY(permit("192.168.1.20", true) == EndpointPermit::kNone);
    VERIFY(permit("203.0.113.5", true) == EndpointPermit::kOrdinary);
    // Its permit would win over the block of the reserved range: never one there.
    VERIFY(permit("10.255.255.1") == EndpointPermit::kNone && permit("10.255.255.254") == EndpointPermit::kNone);
    VERIFY(permit("") == EndpointPermit::kNone && permit("proxy.example") == EndpointPermit::kNone);
    for (const auto &rule : lan_rules::mainFirewallRules(lan_rules::Request{false, false, false})) {
        VERIFY(rule.isPermit || rule.weight < lan_rules::kLocalEndpointWeight);
    }
    // An imported profile's hostname is looked up at the router; only local servers named for that count.
    const std::vector<IpAddress> dnsServers = {IpAddress(std::string("127.0.0.1")), IpAddress(std::string("8.8.8.8")),
                                               IpAddress(std::string("192.168.1.1")), IpAddress(std::string("10.255.255.2")),
                                               IpAddress(std::string("bad"))};
    const auto dns = [&](bool isLanAllowed, bool isCustom, bool isHeld) {
        return lan_rules::localDnsServers(lan_rules::Request{isLanAllowed, isCustom, isHeld}, dnsServers);
    };
    VERIFY(dns(false, true, false) == std::vector<IpAddressRange>{IpAddressRange(std::string("192.168.1.1/32"))});
    VERIFY(dns(true, true, false).empty() && dns(false, false, false).empty() && dns(false, true, true).empty());
    const auto peers = lan_rules::dhcpV6Peers();
    const auto isPeer = [&](const char *address) {
        return std::any_of(peers.begin(), peers.end(), [&](const IpAddressRange &range) {
            return scoped_permits::rangeContains(range, IpAddress(std::string(address)));
        });
    };
    VERIFY(isPeer("ff02::1:2") && isPeer("fe80::1"));
    VERIFY(!isPeer("ff02::fb") && !isPeer("ff02::1:3") && !isPeer("fd00::1") && !isPeer("2001:db8::1"));
}

// Review of c1c32a43, finding 4: each of the connection's own addresses in the local network is opened for
// its own purpose only.
void testLocalPermitsAreScoped()
{
    using namespace lan_rules;
    const auto address = [](const char *a) { return IpAddress(std::string(a)); };
    const auto isOpen = [](const std::vector<LocalPermit> &permits, Programs programs, const char *a, uint8_t protocol, uint16_t port) {
        return std::any_of(permits.begin(), permits.end(), [&](const LocalPermit &p) {
            return p.programs == programs && scoped_permits::rangeContains(p.range, IpAddress(std::string(a))) &&
                   (p.protocol == 0 || p.protocol == protocol) && (p.remotePort == 0 || p.remotePort == port);
        });
    };
    constexpr auto kOwn = Programs::kWindscribe;
    constexpr auto kVpn = Programs::kVpn;
    const Request closed{false, true, false};

    // A private proxy alone: its port over TCP, for Windscribe's programs. No DNS, no UDP, nothing beside it.
    Endpoints proxy;
    proxy.proxy = address("192.168.1.20");
    proxy.proxyPort = 1080;
    auto permits = localPermits(closed, proxy);
    VERIFY(permits.size() == 1);
    VERIFY(isOpen(permits, kOwn, "192.168.1.20", kTcp, 1080));
    VERIFY(!isOpen(permits, kOwn, "192.168.1.20", kUdp, 53) && !isOpen(permits, kOwn, "192.168.1.20", kTcp, 53));
    VERIFY(!isOpen(permits, kOwn, "192.168.1.20", kUdp, 1080) && !isOpen(permits, kOwn, "192.168.1.20", kTcp, 1081));
    VERIFY(!isOpen(permits, kVpn, "192.168.1.20", kTcp, 1080) && !isOpen(permits, kOwn, "192.168.1.21", kTcp, 1080));

    // The relay it opened, on a port of its own: that port over UDP, not another one.
    proxy.proxyRelayPort = 50123;
    permits = localPermits(closed, proxy);
    VERIFY(permits.size() == 2);
    VERIFY(isOpen(permits, kOwn, "192.168.1.20", kUdp, 50123));
    VERIFY(!isOpen(permits, kOwn, "192.168.1.20", kUdp, 50124) && !isOpen(permits, kOwn, "192.168.1.20", kTcp, 50123));
    VERIFY(!isOpen(permits, kOwn, "192.168.1.20", kUdp, 53));
    // A proxy whose port is not known: nothing, never every port.
    proxy.proxyPort = 0;
    proxy.proxyRelayPort = 0;
    VERIFY(localPermits(closed, proxy).empty());

    // The VPN server without a proxy: its port and protocol, for the VPN programs.
    Endpoints server;
    server.server = address("10.1.2.3");
    server.serverPort = 1194;
    server.serverProtocol = kUdp;
    permits = localPermits(closed, server);
    VERIFY(permits.size() == 1);
    VERIFY(isOpen(permits, kVpn, "10.1.2.3", kUdp, 1194));
    VERIFY(!isOpen(permits, kVpn, "10.1.2.3", kTcp, 1194) && !isOpen(permits, kVpn, "10.1.2.3", kUdp, 53));
    VERIFY(!isOpen(permits, kOwn, "10.1.2.3", kUdp, 1194));
    server.serverPort = 0;  // the port not known: any of that protocol
    VERIFY(isOpen(localPermits(closed, server), kVpn, "10.1.2.3", kUdp, 4500) && !isOpen(localPermits(closed, server), kVpn, "10.1.2.3", kTcp, 4500));
    server.serverPort = 1194;
    server.serverProtocol = 0;  // the protocol not known: then neither is the port
    VERIFY(isOpen(localPermits(closed, server), kVpn, "10.1.2.3", kTcp, 443));

    // DNS servers named for the lookup: port 53, for Windscribe's programs, and no other address or port.
    Endpoints dns = proxy;
    dns.proxyPort = 1080;
    dns.dnsServers = {address("192.168.1.1"), address("fd00::53"), address("8.8.8.8")};
    permits = localPermits(closed, dns);
    for (const uint8_t protocol : {kUdp, kTcp}) {
        VERIFY(isOpen(permits, kOwn, "192.168.1.1", protocol, 53) && isOpen(permits, kOwn, "fd00::53", protocol, 53));
        VERIFY(!isOpen(permits, kOwn, "192.168.1.1", protocol, 80) && !isOpen(permits, kVpn, "192.168.1.1", protocol, 53));
        VERIFY(!isOpen(permits, kOwn, "192.168.1.20", protocol, 53) && !isOpen(permits, kOwn, "8.8.8.8", protocol, 53));
    }
    // Not for Windscribe's own locations, nor (the network is open anyway) with "Allow LAN traffic".
    VERIFY(localPermits(Request{false, false, false}, dns).size() == 1 && localPermits(Request{true, true, false}, dns).size() == 1);

    // Held (no DNS baseline yet): nothing local at all. Public and reserved addresses, and none: nothing here.
    Endpoints all = dns;
    all.server = address("10.1.2.3");
    all.proxyRelayPort = 50123;
    VERIFY(localPermits(Request{false, true, true}, all).empty());
    Endpoints elsewhere;
    elsewhere.server = address("203.0.113.5");
    elsewhere.proxy = address("10.255.255.7");
    elsewhere.proxyPort = 1080;
    VERIFY(localPermits(closed, elsewhere).empty() && localPermits(closed, Endpoints()).empty());
}

using scoped_permits::StoredBootValue;

void testStoredBootValue()
{
    using scoped_permits::RegistryRead;
    using scoped_permits::storedBootValue;
    VERIFY(storedBootValue(RegistryRead::kOk, RegistryRead::kOk, true, 1) == StoredBootValue::kEnabled);
    VERIFY(storedBootValue(RegistryRead::kOk, RegistryRead::kOk, true, 0) == StoredBootValue::kDisabled);
    VERIFY(storedBootValue(RegistryRead::kNotFound, RegistryRead::kNotFound, false, 0) == StoredBootValue::kMissing);
    VERIFY(storedBootValue(RegistryRead::kOk, RegistryRead::kNotFound, false, 0) == StoredBootValue::kMissing);
    // Present but unreadable, of another type, or with another content: never "off".
    VERIFY(storedBootValue(RegistryRead::kFailed, RegistryRead::kNotFound, false, 0) == StoredBootValue::kUnreadable);
    VERIFY(storedBootValue(RegistryRead::kOk, RegistryRead::kFailed, true, 0) == StoredBootValue::kUnreadable);
    VERIFY(storedBootValue(RegistryRead::kOk, RegistryRead::kOk, false, 0) == StoredBootValue::kDamaged);
    VERIFY(storedBootValue(RegistryRead::kOk, RegistryRead::kOk, true, 2) == StoredBootValue::kDamaged);
}

// The two places in memory; every step can be made to fail, or to be the last before a power cut.
struct FakeBootBackend
{
    StoredBootValue own = StoredBootValue::kMissing;
    StoredBootValue legacy = StoredBootValue::kMissing;
    bool canWrite = true;
    bool canClear = true;
    int stepsBeforeCut = 1000;
    std::vector<std::string> steps;

    StoredBootValue readOwn() { return own; }
    StoredBootValue readLegacy() { return legacy; }
    bool step(bool isPossible, const char *name)
    {
        if (!isPossible || stepsBeforeCut <= 0) {
            return false;
        }
        --stepsBeforeCut;
        steps.push_back(name);
        return true;
    }
    bool writeOwn(bool isEnabled)
    {
        if (!step(canWrite, isEnabled ? "write on" : "write off")) {
            return false;
        }
        own = isEnabled ? StoredBootValue::kEnabled : StoredBootValue::kDisabled;
        return true;
    }
    bool clearLegacy()
    {
        if (legacy == StoredBootValue::kMissing) {
            return true;
        }
        if (!step(canClear, "clear old")) {
            return false;
        }
        legacy = StoredBootValue::kMissing;
        return true;
    }
};

void testBootSettingOfBothPlaces()
{
    using B = scoped_permits::BootSetting;
    using V = StoredBootValue;
    const auto read = [](V own, V legacy) {
        FakeBootBackend f;
        f.own = own;
        f.legacy = legacy;
        return scoped_permits::BootSettingStore<FakeBootBackend>(f).read();
    };
    const V all[] = {V::kMissing, V::kEnabled, V::kDisabled, V::kDamaged, V::kUnreadable};
    // An own "on" counts, whatever the old one is. So does an old "on" (an earlier version ran since, or
    // the other copy cannot be read): protection wins. "Off" needs the old place to be known: one that
    // cannot be read or trusted there may be an "on".
    for (const V legacy : all) {
        VERIFY(read(V::kEnabled, legacy) == B::kEnabled);
        VERIFY(read(V::kDisabled, legacy) == (legacy == V::kEnabled ? B::kEnabled
                                              : legacy == V::kMissing || legacy == V::kDisabled ? B::kDisabled : B::kUnreadable));
        VERIFY(read(V::kUnreadable, legacy) == (legacy == V::kEnabled ? B::kEnabled : B::kUnreadable));
        VERIFY(read(V::kDamaged, legacy) == (legacy == V::kEnabled ? B::kEnabled : B::kUnreadable));
    }
    // No own value: an old one is taken; one that cannot be trusted is not "off"; none is "not recorded".
    VERIFY(read(V::kMissing, V::kEnabled) == B::kEnabled);
    VERIFY(read(V::kMissing, V::kDisabled) == B::kDisabled);
    VERIFY(read(V::kMissing, V::kDamaged) == B::kUnreadable);
    VERIFY(read(V::kMissing, V::kUnreadable) == B::kUnreadable);
    VERIFY(read(V::kMissing, V::kMissing) == B::kNotRecorded);
}

void testOldBootSettingIsMoved()
{
    using V = StoredBootValue;
    using Steps = std::vector<std::string>;
    {
        // Written and verified first, only then removed; the next read has nothing to do.
        FakeBootBackend f;
        f.legacy = V::kEnabled;
        scoped_permits::BootSettingStore<FakeBootBackend> store(f);
        VERIFY(store.read() == scoped_permits::BootSetting::kEnabled);
        VERIFY((f.steps == Steps{"write on", "clear old"}));
        VERIFY(f.own == V::kEnabled && f.legacy == V::kMissing && !store.isMigrationPending());
        VERIFY(store.read() == scoped_permits::BootSetting::kEnabled && f.steps.size() == 2);
    }
    {
        // Not writable: the old value stays (nothing else has it) and the move is retried.
        FakeBootBackend f;
        f.legacy = V::kEnabled;
        f.canWrite = false;
        scoped_permits::BootSettingStore<FakeBootBackend> store(f);
        VERIFY(store.read() == scoped_permits::BootSetting::kEnabled);
        VERIFY(f.legacy == V::kEnabled && f.steps.empty() && store.isMigrationPending());
        f.canWrite = true;
        VERIFY(store.read() == scoped_permits::BootSetting::kEnabled && !store.isMigrationPending());
        VERIFY(f.own == V::kEnabled && f.legacy == V::kMissing);
    }
    {
        FakeBootBackend f;
        f.legacy = V::kEnabled;
        f.canClear = false;
        scoped_permits::BootSettingStore<FakeBootBackend> store(f);
        VERIFY(store.read() == scoped_permits::BootSetting::kEnabled && store.isMigrationPending());
    }
    {
        // The installer copies only: the version in place still reads the old value if the update fails.
        FakeBootBackend f;
        f.legacy = V::kEnabled;
        scoped_permits::BootSettingStore<FakeBootBackend> store(f);
        VERIFY(store.capture() == scoped_permits::BootCapture::kOnSaved && f.own == V::kEnabled && f.legacy == V::kEnabled);
        FakeBootBackend none;
        VERIFY(scoped_permits::BootSettingStore<FakeBootBackend>(none).capture() == scoped_permits::BootCapture::kNoneOn);
        VERIFY(none.steps.empty());
    }
}

// Review of c1c32a43, 2: the version in place is only replaced when a known "on" has a copy that survives a
// restart, and never while its own value has not been read.
void testInstallerNeverLosesAKnownOn()
{
    using scoped_permits::BootCapture;
    using V = StoredBootValue;
    const V all[] = {V::kMissing, V::kEnabled, V::kDisabled, V::kDamaged, V::kUnreadable};
    for (const V own : all) {
        for (const V legacy : all) {
            for (const bool canWrite : {true, false}) {
                FakeBootBackend f;
                f.own = own;
                f.legacy = legacy;
                f.canWrite = canWrite;
                const BootCapture result = scoped_permits::BootSettingStore<FakeBootBackend>(f).capture();
                VERIFY(f.legacy == legacy);  // the version in place keeps its own, whatever comes of the update
                if (own == V::kEnabled || legacy == V::kEnabled) {
                    // An own "on" as well: that it can be read does not say its key survives a restart.
                    VERIFY(result == (canWrite ? BootCapture::kOnSaved : BootCapture::kOnNotSaved));
                    VERIFY(scoped_permits::mayReplaceAfter(result) == canWrite);
                    VERIFY(!canWrite || f.own == V::kEnabled);
                } else if (legacy == V::kUnreadable) {
                    VERIFY(result == BootCapture::kOldUnreadable && !scoped_permits::mayReplaceAfter(result));
                    VERIFY(f.own == own);
                } else {
                    // "Off", nothing saved, or a value that stays where it is: an update goes on, also if
                    // the copy of an "off" fails.
                    VERIFY(scoped_permits::mayReplaceAfter(result));
                    VERIFY((result == BootCapture::kOwnUntrusted) ==
                           (own == V::kUnreadable || own == V::kDamaged || legacy == V::kDamaged));
                }
            }
        }
    }
    // Not written at first, then it is: the installer's retry.
    FakeBootBackend f;
    f.legacy = V::kEnabled;
    f.canWrite = false;
    scoped_permits::BootSettingStore<FakeBootBackend> store(f);
    VERIFY(store.capture() == BootCapture::kOnNotSaved);
    f.canWrite = true;
    VERIFY(store.capture() == BootCapture::kOnSaved && f.own == V::kEnabled);
    // Cut short before or after the write, then the restart takes the old key with it if it did not
    // survive one: the update had not gone on without the copy, so the "on" is still there.
    for (int cut = 0; cut <= 1; ++cut) {
        FakeBootBackend g;
        g.legacy = V::kEnabled;
        g.stepsBeforeCut = cut;
        const bool mayReplace = scoped_permits::mayReplaceAfter(scoped_permits::BootSettingStore<FakeBootBackend>(g).capture());
        VERIFY(mayReplace == (cut == 1));
        g.stepsBeforeCut = 1000;
        if (mayReplace) {
            g.legacy = V::kMissing;  // the replaced version and its volatile key are gone
        }
        VERIFY(scoped_permits::BootSettingStore<FakeBootBackend>(g).read() == scoped_permits::BootSetting::kEnabled);
    }
}

// "Off" beside an old value that cannot be read: the rules in place stay, it is read again, and either the
// old value or the client's choice settles it.
void testUnresolvedMigrationKeepsTheRules()
{
    using scoped_permits::BootSetting;
    using scoped_permits::ClientPresence;
    using scoped_permits::FirewallStatus;
    using Action = scoped_permits::PendingFirewallWork::Action;
    using V = StoredBootValue;
    for (const V unknown : {V::kUnreadable, V::kDamaged}) {
        for (const V becomes : {V::kEnabled, V::kDisabled, V::kMissing}) {
            FakeBootBackend f;
            f.own = V::kDisabled;
            f.legacy = unknown;
            scoped_permits::BootSettingStore<FakeBootBackend> store(f);
            scoped_permits::PendingFirewallWork work;
            VERIFY(work.atStart(store.read(), FirewallStatus::kOn, ClientPresence::kAbsent) == Action::kNone);
            VERIFY(work.isPending() && f.steps.empty());
            VERIFY(work.retry(store.read(), FirewallStatus::kOn, ClientPresence::kAbsent) == Action::kNone && work.isPending());
            f.legacy = becomes;
            VERIFY(work.retry(store.read(), FirewallStatus::kOn, ClientPresence::kAbsent) ==
                   (becomes == V::kEnabled ? Action::kAdoptBaseline : Action::kTurnOff));
        }
        // The client's "off" settles it: the old value goes first, then "off" is an answer.
        FakeBootBackend f;
        f.own = V::kDisabled;
        f.legacy = unknown;
        scoped_permits::BootSettingStore<FakeBootBackend> store(f);
        VERIFY(store.write(false) && store.read() == BootSetting::kDisabled);
    }
    // The own copy cannot be read, the old one says "on": known, and saved again once it can be.
    FakeBootBackend f;
    f.own = V::kUnreadable;
    f.legacy = V::kEnabled;
    f.canWrite = false;
    scoped_permits::BootSettingStore<FakeBootBackend> store(f);
    VERIFY(store.read() == BootSetting::kEnabled && store.isMigrationPending() && f.legacy == V::kEnabled);
    f.canWrite = true;
    VERIFY(store.read() == BootSetting::kEnabled && !store.isMigrationPending());
    VERIFY(f.own == V::kEnabled && f.legacy == V::kMissing);
}

// A power cut after every step of every operation, from every state an "on" can be in: the next start
// never finds "off" or nothing, unless "off" is what was being saved.
void testInterruptedBootSettingWrites()
{
    using B = scoped_permits::BootSetting;
    using V = StoredBootValue;
    enum class Op { kMigrate, kEnable, kDisable };
    for (const V own : {V::kMissing, V::kEnabled, V::kDisabled, V::kDamaged}) {
        for (const V legacy : {V::kMissing, V::kEnabled}) {
            for (const Op op : {Op::kMigrate, Op::kEnable, Op::kDisable}) {
                for (int cut = 0; cut <= 3; ++cut) {
                    FakeBootBackend f;
                    f.own = own;
                    f.legacy = legacy;
                    FakeBootBackend untouched = f;
                    const B before = scoped_permits::BootSettingStore<FakeBootBackend>(untouched).read();
                    f.stepsBeforeCut = cut;
                    scoped_permits::BootSettingStore<FakeBootBackend> store(f);
                    bool isSaved = true;
                    if (op == Op::kMigrate) {
                        VERIFY(store.read() == before);
                    } else {
                        isSaved = store.write(op == Op::kEnable);
                    }
                    // The restart.
                    f.stepsBeforeCut = 1000;
                    const B after = scoped_permits::BootSettingStore<FakeBootBackend>(f).read();
                    if (op == Op::kMigrate) {
                        VERIFY(after == before);
                    } else if (isSaved) {
                        VERIFY(after == (op == Op::kEnable ? B::kEnabled : B::kDisabled));
                    } else if (op == Op::kEnable) {
                        VERIFY(after == before);
                    } else if (before == B::kEnabled) {
                        // An "off" cut short: not saved, and at worst nothing is recorded, which keeps
                        // the rules in place (resolveNotRecorded).
                        VERIFY(after != B::kDisabled || own == V::kDisabled);
                    }
                }
            }
        }
    }
}

void testMissingBootSettingIsResolvedByTheRulesInPlace()
{
    using scoped_permits::BootSetting;
    using scoped_permits::ClientPresence;
    using scoped_permits::FirewallStatus;
    using Action = scoped_permits::PendingFirewallWork::Action;
    // A fresh install: nothing saved, no rules. As with "off"; nobody is locked out.
    scoped_permits::PendingFirewallWork fresh;
    VERIFY(fresh.atStart(BootSetting::kNotRecorded, FirewallStatus::kOff, ClientPresence::kAbsent) == Action::kTurnOff);
    VERIFY(fresh.onTurnedOff(true) == Action::kRemoveBaseline);
    // Rules in place (or not known) and no setting: they stay, retried and reported as pending.
    for (const FirewallStatus status : {FirewallStatus::kOn, FirewallStatus::kUnknown}) {
        scoped_permits::PendingFirewallWork lost;
        VERIFY(lost.atStart(BootSetting::kNotRecorded, status, ClientPresence::kAbsent) == Action::kNone);
        VERIFY(lost.isPending() && !lost.isKeepingForClient());
        VERIFY(lost.retry(BootSetting::kNotRecorded, status, ClientPresence::kAbsent) == Action::kNone && lost.isPending());
    }
    VERIFY(scoped_permits::resolveNotRecorded(BootSetting::kEnabled, FirewallStatus::kOff) == BootSetting::kEnabled);
    VERIFY(scoped_permits::resolveNotRecorded(BootSetting::kDisabled, FirewallStatus::kOn) == BootSetting::kDisabled);
}

void testClientSettingSettlesThePendingStart()
{
    using scoped_permits::BootSetting;
    using scoped_permits::ClientPresence;
    using scoped_permits::FirewallStatus;
    using Action = scoped_permits::PendingFirewallWork::Action;
    using Work = scoped_permits::PendingFirewallWork;
    const auto started = [](ClientPresence presence) {
        Work work;
        VERIFY(work.atStart(BootSetting::kUnreadable, FirewallStatus::kOn, presence) == Action::kNone);
        // The periodic retries meanwhile, with the presence not read (as retryPendingFirewallWork does).
        VERIFY(work.retry(BootSetting::kUnreadable, FirewallStatus::kOn, ClientPresence::kUnknown) == Action::kNone);
        return work;
    };
    // Enabled: the rules stay for good.
    Work on = started(ClientPresence::kAbsent);
    VERIFY(on.onClientSetting(true, FirewallStatus::kOn) == Action::kAdoptBaseline);
    VERIFY(!on.isPending() && !on.isKeepingForClient());
    // Disabled, at a boot: removed, as the start would have; the client's commands are taken.
    Work off = started(ClientPresence::kAbsent);
    VERIFY(off.onClientSetting(false, FirewallStatus::kOn) == Action::kTurnOff);
    VERIFY(!off.isKeepingForClient());
    VERIFY(off.onTurnedOff(true) == Action::kRemoveBaseline);
    off.onBaselineRemoved(true);
    VERIFY(!off.isPending());
    // Disabled, by a client that ran (or may have) before this start: its session can depend on them.
    for (const ClientPresence presence : {ClientPresence::kPresent, ClientPresence::kUnknown}) {
        Work session = started(presence);
        VERIFY(session.onClientSetting(false, FirewallStatus::kOn) == Action::kAdoptBaseline);
        VERIFY(!session.isPending() && !session.isKeepingForClient());
    }
    // The firewall's state not readable: still pending.
    Work unknown = started(ClientPresence::kAbsent);
    VERIFY(unknown.onClientSetting(false, FirewallStatus::kUnknown) == Action::kNone && unknown.isPending());
    // Nothing pending: a change of the setting does nothing to the rules in place.
    Work idle;
    VERIFY(idle.onClientSetting(false, FirewallStatus::kOn) == Action::kNone);
    VERIFY(idle.onClientSetting(true, FirewallStatus::kOn) == Action::kNone && !idle.isPending());
    // Kept for a client: its restore decides.
    Work kept;
    kept.atStart(BootSetting::kDisabled, FirewallStatus::kUnknown, ClientPresence::kPresent);
    VERIFY(kept.onClientSetting(false, FirewallStatus::kOn) == Action::kNone && kept.isKeepingForClient());
}

void testUnreadableAlwaysOnSettingKeepsSavedRules()
{
    // Always On saved (enabled), the firewall with its LAN permit and the DNS block in place; the
    // registry cannot be read at first.
    FakeHelperFirewallState helper;
    helper.failNextSettingReads = 2;
    helper.start();
    VERIFY(helper.isFirewallOn && helper.isBaselineIn && helper.offAttempts == 0);
    VERIFY(helper.work.isPending());
    helper.retry();
    VERIFY(helper.isFirewallOn && helper.isBaselineIn && helper.offAttempts == 0);
    helper.retry();  // read: enabled, so the saved firewall and its baseline are kept
    VERIFY(helper.isAdopted && helper.isFirewallOn && helper.isBaselineIn);
    VERIFY(!helper.work.isPending() && helper.offAttempts == 0 && !helper.hasLeaked);

    // A fresh install (no setting at all): the firewall from before, if any, goes, then its DNS block.
    FakeHelperFirewallState fresh;
    fresh.isOnBootSaved = false;
    fresh.start();
    VERIFY(!fresh.isFirewallOn && !fresh.isBaselineIn && !fresh.work.isPending());
    VERIFY(fresh.offAttempts == 1 && !fresh.hasLeaked);

    // Unreadable, then read as disabled: only then is the firewall turned off.
    FakeHelperFirewallState late;
    late.isOnBootSaved = false;
    late.failNextSettingReads = 1;
    late.start();
    VERIFY(late.isFirewallOn && late.isBaselineIn && late.offAttempts == 0);
    late.retry();
    VERIFY(!late.isFirewallOn && !late.isBaselineIn && !late.hasLeaked);
}

void testFailedBootSettingWriteIsRetried()
{
    // The user turns Always On on; the registry write fails.
    scoped_permits::BootSettingWrites writes;
    bool saved = false;  // the registry
    int failNextWrites = 1;
    const auto writeNow = [&]() {
        const std::optional<bool> next = writes.next();
        if (!next) {
            return true;
        }
        bool isWritten = true;
        if (failNextWrites > 0) {
            --failNextWrites;
            isWritten = false;
        } else {
            saved = *next;
        }
        writes.onWritten(*next, isWritten);
        return !writes.isPending();
    };

    writes.request(true);
    VERIFY(!writeNow());  // reported to the client: not saved
    VERIFY(!saved && writes.isPending());
    VERIFY(writeNow());  // the periodic retry
    VERIFY(saved && !writes.isPending());
    VERIFY(writeNow());  // nothing more to write

    // A newer value replaces a pending one; only that one counts as written.
    failNextWrites = 1;
    writes.request(false);
    VERIFY(!writeNow());
    writes.request(true);
    writes.onWritten(false, true);  // a late result for the older value
    VERIFY(writes.isPending());
    VERIFY(writeNow());
    VERIFY(saved && !writes.isPending());
}

// Ipv6Firewall's block and lift, with Windows reduced to what it holds (driven as Ipv6Firewall does:
// a request, then the step its sync asks for; retryPendingRemoval() repeats the step).
struct FakeIpv6Firewall {
    scoped_permits::Ipv6BlockSync sync;
    bool isBlockInWindows = false;    // the persistent sublayer and its blocks
    bool isExcludedPermitIn = false;  // e.g. Throne's IPv6 permit (exclusive mode)
    int failNextCommits = 0;
    int failNextPermits = 0;
    int unblockAttempts = 0;

    bool commit()
    {
        if (failNextCommits > 0) {
            --failNextCommits;
            return false;  // aborted: Windows keeps what it had
        }
        return true;
    }
    bool block()
    {
        if (!commit()) {
            sync.onFailed();
            return false;
        }
        isBlockInWindows = true;
        isExcludedPermitIn = true;
        if (failNextPermits > 0) {
            --failNextPermits;
            isExcludedPermitIn = false;
        }
        sync.onBlockCommitted(isExcludedPermitIn);
        return true;
    }
    bool unblock()
    {
        ++unblockAttempts;
        if (!commit()) {
            sync.onFailed();
            return false;
        }
        isBlockInWindows = false;
        isExcludedPermitIn = false;
        sync.onUnblockCommitted();
        return true;
    }
    bool requestBlock() { sync.requestBlock(); return block(); }
    bool requestUnblock()
    {
        sync.requestUnblock();
        return sync.step() == scoped_permits::Ipv6BlockSync::Step::kNothing || unblock();
    }
    void settingsChanged()
    {
        sync.onSettingsChanged();
        if (sync.step() == scoped_permits::Ipv6BlockSync::Step::kBlock) {
            block();
        }
    }
    void retry()
    {
        switch (sync.step()) {
        case scoped_permits::Ipv6BlockSync::Step::kBlock: block(); break;
        case scoped_permits::Ipv6BlockSync::Step::kUnblock: unblock(); break;
        default: break;
        }
    }
};

void testIpv6UnblockChecksWindowsNotMemory()
{
    // The removal tool (a fresh process) with an IPv6 block left in Windows by an earlier one.
    FakeIpv6Firewall tool;
    tool.isBlockInWindows = true;
    VERIFY(tool.requestUnblock());
    VERIFY(tool.unblockAttempts == 1);  // it does go to Windows
    VERIFY(!tool.isBlockInWindows);

    // And reports a failure instead of success.
    FakeIpv6Firewall failing;
    failing.isBlockInWindows = true;
    failing.failNextCommits = 1;
    VERIFY(!failing.requestUnblock());
    VERIFY(failing.isBlockInWindows && failing.sync.isPending());
    failing.retry();
    VERIFY(!failing.isBlockInWindows && !failing.sync.isPending());

    // Once confirmed lifted, another lift has nothing to do.
    VERIFY(failing.requestUnblock() && failing.unblockAttempts == 2);
}

void testIpv6PendingUnblockSurvivesSettingsRefresh()
{
    // Connected: IPv6 blocked. Disconnect: the lift fails; then split tunneling refreshes its state.
    FakeIpv6Firewall fw;
    VERIFY(fw.requestBlock());
    fw.failNextCommits = 1;
    VERIFY(!fw.requestUnblock());
    VERIFY(fw.isBlockInWindows);
    fw.settingsChanged();  // must not turn the pending lift into a block
    VERIFY(fw.sync.step() == scoped_permits::Ipv6BlockSync::Step::kUnblock);
    fw.retry();
    VERIFY(!fw.isBlockInWindows && !fw.sync.isPending());

    // While blocked, a settings change does rebuild.
    VERIFY(fw.requestBlock());
    fw.failNextPermits = 1;
    fw.settingsChanged();
    VERIFY(fw.isBlockInWindows && !fw.isExcludedPermitIn && fw.sync.isPending());
}

void testIpv6FinalCheckConfirmsRebuiltBlock()
{
    // Engine::onConnectionManagerConnected: the early block succeeds; the connect status then makes
    // split tunneling rebuild it for the per-app rules, and that rebuild fails (the general block
    // stays, the new per-app block is missing). The final check requests the block again and goes
    // by that result, not by the early one.
    FakeIpv6Firewall fw;
    const bool isEarlyBlockIn = fw.requestBlock();
    VERIFY(isEarlyBlockIn);
    fw.failNextCommits = 1;
    fw.settingsChanged();
    VERIFY(fw.isBlockInWindows);  // the earlier rules stay
    VERIFY(fw.sync.isPending());

    // The final check: its request fails too, and so does its retry: not connected.
    fw.failNextCommits = 2;
    bool isFinalBlockIn = fw.requestBlock() || fw.requestBlock();
    VERIFY(!isFinalBlockIn);

    // Once a rebuild for the final settings commits, connected may be shown.
    fw.failNextCommits = 1;
    isFinalBlockIn = fw.requestBlock() || fw.requestBlock();
    VERIFY(isFinalBlockIn && !fw.sync.isPending());
}

void testIpv6MissingPermitRetriedWithBlockKept()
{
    // The block commits but Throne's IPv6 permit could not be added: reported as blocked (connected
    // may be shown: nothing leaks), and the permit is retried while the block stays.
    FakeIpv6Firewall fw;
    fw.failNextPermits = 1;
    VERIFY(fw.requestBlock());
    VERIFY(fw.isBlockInWindows && !fw.isExcludedPermitIn);
    VERIFY(fw.sync.step() == scoped_permits::Ipv6BlockSync::Step::kBlock);
    fw.retry();
    VERIFY(fw.isBlockInWindows && fw.isExcludedPermitIn && !fw.sync.isPending());

    // A block that does not commit is not reported as in place.
    FakeIpv6Firewall aborted;
    aborted.failNextCommits = 1;
    VERIFY(!aborted.requestBlock());
    VERIFY(!aborted.isBlockInWindows && aborted.sync.isPending());
    VERIFY(!aborted.sync.isBlockInstalled());

    // An in-place address update that fails leads to a rebuild.
    FakeIpv6Firewall update;
    VERIFY(update.requestBlock());
    VERIFY(update.sync.canUpdateInPlace());
    update.sync.onUpdateFailed();
    VERIFY(!update.sync.canUpdateInPlace() && update.sync.step() == scoped_permits::Ipv6BlockSync::Step::kBlock);
    update.retry();
    VERIFY(!update.sync.isPending());
}

// IpRoutes with Windows' routing table reduced to its routes keyed as Windows keys duplicates: by
// destination prefix (one interface here), each with its next hop.
struct FakeRoutingTable {
    std::map<std::string, std::string> routes;  // prefix -> next hop
    // On-link routes as classified at the adapter lookup, and whether the table reads.
    std::vector<route_set::OnLinkRoute<std::string>> onLink = {{"127.0.0.0/8", route_set::OnLinkUse::kUsable},
                                                              {"192.168.31.0/24", route_set::OnLinkUse::kUsable}};
    bool isTableRead = true;
    int createAttempts = 0;
    std::set<std::string> failCreate;
    std::set<std::string> failDelete;
    std::string gateway = "192.168.31.1";
    bool hasGatewayV4 = true;
    bool hasGatewayV6 = false;
    using Row = std::pair<std::string, std::string>;
    route_set::RouteSet<std::string, Row> set;

    static bool isV6(const std::string &ip) { return ip.find(':') != std::string::npos; }
    static bool isLoopback(const std::string &ip) { return ip.rfind("127.", 0) == 0 || ip == "::1/128"; }
    route_set::DirectPath directPath(const std::string &ip) const
    {
        return route_set::directPath(ip, isLoopback(ip), isTableRead, onLink);
    }
    bool setIps(const std::set<std::string> &ips)
    {
        return set.apply(
            ips,
            [&](const std::string &ip) {
                return directPath(ip) == route_set::DirectPath::kDirect ||
                       route_set::needsNoRouteForFamily(isV6(ip), hasGatewayV4, hasGatewayV6);
            },
            [&](const std::string &ip, Row &row) {
                // As IpRoutes' create: an unreadable table, no gateway of its family, a refusal, or a
                // duplicate prefix read back to compare its next hop.
                ++createAttempts;
                if (directPath(ip) == route_set::DirectPath::kUnknown) {
                    return route_set::CreateResult::kFailed;
                }
                if ((isV6(ip) && !hasGatewayV6) || (!isV6(ip) && !hasGatewayV4) || failCreate.count(ip) != 0) {
                    return route_set::CreateResult::kFailed;
                }
                row = {ip, gateway};
                const auto it = routes.find(ip);
                if (it != routes.end()) {
                    return it->second == gateway ? route_set::CreateResult::kAlreadyThere : route_set::CreateResult::kFailed;
                }
                routes[ip] = gateway;
                return route_set::CreateResult::kCreated;
            },
            [&](const Row &row) { return remove(row); });
    }
    route_set::DeleteResult remove(const Row &row)
    {
        if (failDelete.count(row.first) != 0) {
            return route_set::DeleteResult::kFailed;
        }
        const auto it = routes.find(row.first);
        if (it == routes.end() || it->second != row.second) {
            return route_set::DeleteResult::kNotFound;
        }
        routes.erase(it);
        return route_set::DeleteResult::kDeleted;
    }
    bool clear()
    {
        return set.clear([&](const Row &row) { return remove(row); });
    }
    bool hasRoute(const std::string &ip) const
    {
        const auto it = routes.find(ip);
        return it != routes.end() && it->second == gateway;
    }
};

void testVlessRouteCreationFailureIsReported()
{
    // A valid new VLESS IP whose route Windows refuses: not applied (the engine resends, then ends
    // the attempt with the retryable error).
    FakeRoutingTable table;
    table.failCreate = {"203.0.113.40/32"};
    VERIFY(!table.setIps({"203.0.113.40/32"}));
    VERIFY(!table.hasRoute("203.0.113.40/32"));
    VERIFY(!table.set.isApplied({"203.0.113.40/32"}));

    // The resend, once Windows accepts it.
    table.failCreate.clear();
    VERIFY(table.setIps({"203.0.113.40/32"}));
    VERIFY(table.hasRoute("203.0.113.40/32"));

    // Directly attached destinations (loopback, the Wi-Fi subnet) need no route: in place.
    VERIFY(table.setIps({"203.0.113.40/32", "127.0.0.0/8", "192.168.31.0/24"}));
    VERIFY(table.routes.size() == 1);

    // An identical route that is already there (not ours) is the intended path, and is not removed
    // when the list changes.
    FakeRoutingTable existing;
    existing.routes["198.51.100.20/32"] = existing.gateway;
    VERIFY(existing.setIps({"198.51.100.20/32"}));
    VERIFY(existing.setIps({}));
    VERIFY(existing.hasRoute("198.51.100.20/32"));
}

void testOldVlessRouteDeletionIsRetried()
{
    // The VLESS server moves: the old IP's route cannot be deleted.
    FakeRoutingTable table;
    VERIFY(table.setIps({"198.51.100.20/32"}));
    table.failDelete = {"198.51.100.20/32"};
    VERIFY(!table.setIps({"203.0.113.40/32"}));  // the new one is in, the old one is left: not applied
    VERIFY(table.hasRoute("198.51.100.20/32") && table.hasRoute("203.0.113.40/32"));
    VERIFY(table.set.staleCount() == 1);

    // Still tracked: the next update deletes it.
    table.failDelete.clear();
    VERIFY(table.setIps({"203.0.113.40/32"}));
    VERIFY(!table.hasRoute("198.51.100.20/32") && table.set.staleCount() == 0);

    // The same for a clear (disconnect) that cannot delete a route.
    table.failDelete = {"203.0.113.40/32"};
    VERIFY(!table.clear());
    VERIFY(table.hasRoute("203.0.113.40/32"));
    table.failDelete.clear();
    VERIFY(table.clear());
    VERIFY(table.routes.empty());
}

void testMissingGatewayIsNotAnExclusion()
{
    // An off-LAN VLESS IPv4 address and no usable IPv4 gateway: not in place (no route, nothing
    // verified), so the engine retries and then ends a proxied attempt.
    FakeRoutingTable table;
    table.hasGatewayV4 = false;
    VERIFY(!table.setIps({"203.0.113.40/32"}));
    VERIFY(table.routes.empty());
    // Directly attached ones (loopback) still need no route.
    VERIFY(table.setIps({"127.0.0.0/8"}));

    // IPv6 on a network without IPv6 (an IPv4 gateway, none for IPv6): nothing to route.
    FakeRoutingTable v4only;
    VERIFY(v4only.setIps({"2001:db8::1/128"}));
    // But with no gateway at all, an IPv6 destination is not in place either.
    v4only.hasGatewayV4 = false;
    VERIFY(!v4only.setIps({"2001:db8::1/128"}));

    // The gateway is back: the route is created on the next update.
    table.hasGatewayV4 = true;
    VERIFY(table.setIps({"203.0.113.40/32"}));
    VERIFY(table.hasRoute("203.0.113.40/32"));
}

void testConflictingRouteIsNotConfirmed()
{
    // Another program's route for the VLESS IP's prefix on the same interface, through another
    // gateway: Windows reports "already exists", but it is not the intended path.
    FakeRoutingTable table;
    table.routes["203.0.113.40/32"] = "10.0.0.1";
    VERIFY(!table.setIps({"203.0.113.40/32"}));
    VERIFY(table.routes["203.0.113.40/32"] == "10.0.0.1");  // left alone
    VERIFY(table.setIps({}));                               // and not deleted as ours
    VERIFY(table.routes["203.0.113.40/32"] == "10.0.0.1");

    // Through the same gateway, it is.
    table.routes["203.0.113.40/32"] = table.gateway;
    VERIFY(table.setIps({"203.0.113.40/32"}));
}

void testFailedCleanupWhileDisabledIsRetried()
{
    // HostnamesManager::disable() twice, the first clear failing to delete the old VLESS route.
    FakeRoutingTable table;
    bool isEnabled = true;
    const auto disable = [&]() {
        if (!route_set::shouldClearOnDisable(isEnabled, table.set.hasLeftovers())) {
            return;
        }
        table.clear();
        isEnabled = false;
    };
    // As HostnamesManager::areManualRoutesApplied() while disabled.
    const auto isCleanedUp = [&]() { return !table.set.hasLeftovers(); };

    VERIFY(table.setIps({"198.51.100.20/32"}));
    table.failDelete = {"198.51.100.20/32"};
    disable();
    VERIFY(table.hasRoute("198.51.100.20/32"));
    VERIFY(!isCleanedUp());  // reported incomplete

    // The second disable (split tunneling still off) retries it.
    table.failDelete.clear();
    disable();
    VERIFY(!table.hasRoute("198.51.100.20/32"));
    VERIFY(isCleanedUp());

    // Disabled and clean: nothing to do.
    VERIFY(!route_set::shouldClearOnDisable(false, false));
}

void testOnLinkRouteOnTunnelDoesNotConfirmExclusion()
{
    // The VLESS server's exact /32 is on-link only on the Windscribe tunnel adapter: that is not the
    // exclusion's path; its Wi-Fi route is created.
    FakeRoutingTable table;
    table.onLink.push_back({"203.0.113.40/32", route_set::OnLinkUse::kTunnel});
    VERIFY(table.directPath("203.0.113.40/32") == route_set::DirectPath::kNotDirect);
    VERIFY(table.setIps({"203.0.113.40/32"}));
    VERIFY(table.createAttempts == 1 && table.hasRoute("203.0.113.40/32"));

    // On-link on the Wi-Fi adapter (or another non-tunnel one): directly attached, no route.
    FakeRoutingTable lan;
    lan.onLink.push_back({"203.0.113.40/32", route_set::OnLinkUse::kUsable});
    VERIFY(lan.setIps({"203.0.113.40/32"}));
    VERIFY(lan.createAttempts == 0 && lan.routes.empty());
}

void testUnreadableRoutingTableKeepsLoopbackLocal()
{
    // The IPv4 routing table cannot be read, with 127.0.0.1 and the VLESS IP excluded.
    FakeRoutingTable table;
    table.isTableRead = false;
    table.onLink.clear();
    // Loopback stays local: no route through the Wi-Fi gateway is even attempted.
    VERIFY(table.setIps({"127.0.0.1/32"}));
    VERIFY(table.createAttempts == 0 && table.routes.empty());
    // The VLESS IP: no answer on whether it is directly attached, so no route over it and not in
    // place (the engine resends, then ends a proxied attempt).
    VERIFY(!table.setIps({"127.0.0.1/32", "203.0.113.40/32"}));
    VERIFY(table.routes.empty());
    VERIFY(table.directPath("203.0.113.40/32") == route_set::DirectPath::kUnknown);

    // Once the table reads again, it is routed.
    table.isTableRead = true;
    VERIFY(table.setIps({"127.0.0.1/32", "203.0.113.40/32"}));
    VERIFY(table.hasRoute("203.0.113.40/32") && !table.hasRoute("127.0.0.1/32"));
}

// collectOnLinkRoutes' per-route lookup: interface state, intended adapter, adapter snapshot.
struct FakeAdapterSnapshot {
    bool isListed = true;
    std::map<unsigned long, bool> adapters;           // ifIndex -> is the Windscribe tunnel
    std::map<unsigned long, route_set::InterfaceState> states;
    unsigned long intended = 7;                       // the Wi-Fi adapter

    route_set::OnLinkUse classify(unsigned long ifIndex) const
    {
        const auto state = states.count(ifIndex) ? states.at(ifIndex) : route_set::InterfaceState::kConnected;
        const bool isIn = adapters.count(ifIndex) != 0;
        return route_set::classifyOnLinkRoute(state, ifIndex == intended, isListed, isIn, isIn && adapters.at(ifIndex));
    }
};

void testUnclassifiedAdapterLeavesExclusionUnconfirmed()
{
    FakeAdapterSnapshot snapshot;
    snapshot.adapters = {{7, false}, {12, true}};

    // The VLESS /32 on an adapter (14) that appeared after the snapshot: not known not to be the
    // tunnel, so no answer; the exclusion is left unconfirmed, no route made over it.
    FakeRoutingTable table;
    table.onLink.push_back({"203.0.113.40/32", snapshot.classify(14)});
    VERIFY(table.onLink.back().use == route_set::OnLinkUse::kUnknown);
    VERIFY(!table.setIps({"203.0.113.40/32"}));
    VERIFY(table.routes.empty());

    // ... unless another route establishes the path (on the Wi-Fi adapter itself).
    table.onLink.push_back({"203.0.113.40/32", snapshot.classify(7)});
    VERIFY(table.setIps({"203.0.113.40/32"}));

    // On the known tunnel adapter: not the path; the Wi-Fi route is made.
    FakeRoutingTable tunnel;
    tunnel.onLink.push_back({"203.0.113.40/32", snapshot.classify(12)});
    VERIFY(tunnel.onLink.back().use == route_set::OnLinkUse::kTunnel);
    VERIFY(tunnel.setIps({"203.0.113.40/32"}) && tunnel.hasRoute("203.0.113.40/32"));

    // The adapters could not be listed: only the intended adapter is classified.
    snapshot.isListed = false;
    VERIFY(snapshot.classify(12) == route_set::OnLinkUse::kUnknown);
    VERIFY(snapshot.classify(7) == route_set::OnLinkUse::kUsable);
}

void testUnreadableInterfaceStateLeavesSubnetUnrouted()
{
    // A directly attached LAN subnet whose interface state cannot be read: not dropped as though
    // absent (which led to routing the subnet through the gateway), but no answer.
    FakeAdapterSnapshot snapshot;
    snapshot.adapters = {{7, false}, {9, false}};
    snapshot.states[9] = route_set::InterfaceState::kUnknown;
    FakeRoutingTable table;
    table.onLink = {{"10.10.0.0/16", snapshot.classify(9)}};
    VERIFY(!table.setIps({"10.10.0.0/16"}));
    VERIFY(table.routes.empty() && table.createAttempts == 1);

    // Once its state reads (connected): directly attached, no route.
    snapshot.states[9] = route_set::InterfaceState::kConnected;
    table.onLink = {{"10.10.0.0/16", snapshot.classify(9)}};
    VERIFY(table.setIps({"10.10.0.0/16"}) && table.routes.empty());

    // A disconnected (or vanished) adapter's routes do not apply.
    snapshot.states[9] = route_set::InterfaceState::kDisconnected;
    VERIFY(snapshot.classify(9) == route_set::OnLinkUse::kSkip);
}

void testLoopbackRangeNeedsLoopbackPrefix()
{
    const unsigned char v4[4] = {127, 0, 0, 1};
    VERIFY(route_set::isLoopbackRange(true, v4, 32));
    VERIFY(route_set::isLoopbackRange(true, v4, 8));
    VERIFY(!route_set::isLoopbackRange(true, v4, 7));  // also 126.0.0.0/8
    const unsigned char other[4] = {128, 0, 0, 1};
    VERIFY(!route_set::isLoopbackRange(true, other, 32));
    unsigned char v6[16] = {};
    v6[15] = 1;
    VERIFY(route_set::isLoopbackRange(false, v6, 128));
    VERIFY(!route_set::isLoopbackRange(false, v6, 64));  // ::/64 covers more than ::1
    v6[0] = 0x20;
    VERIFY(!route_set::isLoopbackRange(false, v6, 128));
}

} // namespace








// --- Phase 2.1: a helper restart inside a client's session ---

void testClientPresenceClassification()
{
    using scoped_permits::ClientPresence;
    using scoped_permits::ImagePathCheck;
    using scoped_permits::classifyClientPresence;
    // The process list could not be read: never "no client".
    VERIFY(classifyClientPresence(false, {}) == ClientPresence::kUnknown);
    VERIFY(classifyClientPresence(true, {}) == ClientPresence::kAbsent);
    // Only the client in the helper's install directory counts; one of that name elsewhere does not.
    VERIFY(classifyClientPresence(true, {{true, ImagePathCheck::kOther}}) == ClientPresence::kAbsent);
    VERIFY(classifyClientPresence(true, {{false, ImagePathCheck::kMatches}}) == ClientPresence::kAbsent);
    VERIFY(classifyClientPresence(true, {{true, ImagePathCheck::kMatches}}) == ClientPresence::kPresent);
    // A process of that name whose path cannot be read may be the client.
    VERIFY(classifyClientPresence(true, {{true, ImagePathCheck::kUnreadable}}) == ClientPresence::kUnknown);
    VERIFY(classifyClientPresence(true, {{true, ImagePathCheck::kOther}, {true, ImagePathCheck::kUnreadable}}) ==
           ClientPresence::kUnknown);
    VERIFY(classifyClientPresence(true, {{true, ImagePathCheck::kUnreadable}, {true, ImagePathCheck::kMatches}}) ==
           ClientPresence::kPresent);
}

void testStopKeepsProtectionWhileClientMayRun()
{
    using scoped_permits::ClientPresence;
    VERIFY(scoped_permits::keepProtectionAtStop(false, ClientPresence::kPresent));
    VERIFY(scoped_permits::keepProtectionAtStop(false, ClientPresence::kUnknown));
    VERIFY(!scoped_permits::keepProtectionAtStop(false, ClientPresence::kAbsent));
    // Windows shutting down: released as before.
    VERIFY(!scoped_permits::keepProtectionAtStop(true, ClientPresence::kPresent));
    VERIFY(!scoped_permits::keepProtectionAtStop(true, ClientPresence::kUnknown));
}

// Run #29's 7.1: Always On off, a connected session with split tunneling (the RDP address excluded);
// the helper restarts. The rules kept from the stop must stay until the client restores them.
void testRestartWithClientKeepsFirewallAndSession()
{
    using scoped_permits::ClientPresence;
    using scoped_permits::FirewallStatus;
    using scoped_permits::BootSetting;
    using Action = scoped_permits::PendingFirewallWork::Action;
    // Before the change the start turned the firewall off whatever ran (the two-argument atStart).
    {
        scoped_permits::PendingFirewallWork legacy;
        VERIFY(legacy.atStart(BootSetting::kDisabled, FirewallStatus::kOn) == Action::kTurnOff);
    }
    for (ClientPresence presence : {ClientPresence::kPresent, ClientPresence::kUnknown}) {
        FakeHelperFirewallState helper;
        helper.isOnBootSaved = false;
        helper.run(helper.work.atStart(BootSetting::kDisabled, FirewallStatus::kOn, presence));
        VERIFY(helper.isFirewallOn && helper.isBaselineIn && helper.isAdopted);
        VERIFY(helper.offAttempts == 0);
        VERIFY(helper.work.isKeepingForClient());
        VERIFY(!helper.work.isSessionCleanupDue());
        // Periodic retries do not turn it off either.
        for (int i = 0; i < 5; ++i) {
            helper.retry();
        }
        VERIFY(helper.isFirewallOn && helper.offAttempts == 0 && helper.work.isKeepingForClient());
        // The restore ends the keep.
        helper.work.onRestored();
        VERIFY(!helper.work.isKeepingForClient() && helper.isFirewallOn && helper.isSessionRulesIn);
        VERIFY(!helper.hasLeaked);
    }
}

void testUnknownPresenceNeverEndsTheKeep()
{
    using scoped_permits::ClientPresence;
    using Action = scoped_permits::PendingFirewallWork::Action;
    FakeHelperFirewallState helper;
    helper.isOnBootSaved = false;
    helper.run(helper.work.atStart(scoped_permits::BootSetting::kDisabled, scoped_permits::FirewallStatus::kOn,
                                   ClientPresence::kUnknown));
    // Hours of 5 s checks that cannot read the process list, or find the client.
    for (int i = 0; i < 5000; ++i) {
        const auto action = helper.work.onPresenceChecked(i % 2 ? ClientPresence::kUnknown : ClientPresence::kPresent,
                                                          scoped_permits::BootSetting::kDisabled);
        VERIFY(action == Action::kNone);
        helper.run(action);
    }
    VERIFY(helper.isFirewallOn && helper.isBaselineIn && helper.work.isKeepingForClient() && helper.offAttempts == 0);
    VERIFY(!helper.work.isSessionCleanupDue());
}

// The client is gone (closed, or crashed with the helper): the firewall goes, then the session's DNS
// filter and IPv6 block, which no one owns any more; never the baseline before the firewall.
void testAbsentClientEndsKeepWithSessionCleanup()
{
    using scoped_permits::ClientPresence;
    FakeHelperFirewallState helper;
    helper.isOnBootSaved = false;
    helper.run(helper.work.atStart(scoped_permits::BootSetting::kDisabled, scoped_permits::FirewallStatus::kOn,
                                   ClientPresence::kPresent));
    helper.failNextOffs = 1;
    helper.failNextSessionCleanups = 1;
    helper.run(helper.work.onPresenceChecked(ClientPresence::kAbsent, scoped_permits::BootSetting::kDisabled));
    // The removal failed: everything stays, the clean-up waits for the firewall.
    VERIFY(helper.isFirewallOn && helper.isBaselineIn && helper.isSessionRulesIn);
    VERIFY(!helper.work.isKeepingForClient());
    VERIFY(!helper.work.isSessionCleanupDue());
    VERIFY(helper.work.isPending());
    helper.retry();
    // Firewall and baseline gone; the DNS filter's removal failed: still due, retried.
    VERIFY(!helper.isFirewallOn && !helper.isBaselineIn && helper.isSessionRulesIn);
    VERIFY(helper.work.isSessionCleanupDue() && helper.work.isPending());
    helper.retry();
    VERIFY(!helper.isSessionRulesIn);
    VERIFY(!helper.work.isSessionCleanupDue() && !helper.work.isPending());
    VERIFY(!helper.hasLeaked);
}

void testStartWithoutClientCleansUpSession()
{
    FakeHelperFirewallState helper;
    helper.isOnBootSaved = false;
    helper.run(helper.work.atStart(scoped_permits::BootSetting::kDisabled, scoped_permits::FirewallStatus::kOn,
                                   scoped_permits::ClientPresence::kAbsent));
    VERIFY(!helper.isFirewallOn && !helper.isBaselineIn && !helper.isSessionRulesIn);
    VERIFY(!helper.work.isKeepingForClient());
    VERIFY(!helper.work.isSessionCleanupDue() && !helper.work.isPending());
    // Always On enabled: no session clean-up, the firewall stays.
    FakeHelperFirewallState alwaysOn;
    alwaysOn.run(alwaysOn.work.atStart(scoped_permits::BootSetting::kEnabled, scoped_permits::FirewallStatus::kOn,
                                       scoped_permits::ClientPresence::kAbsent));
    VERIFY(alwaysOn.isFirewallOn && alwaysOn.isSessionRulesIn && !alwaysOn.work.isKeepingForClient());
}

// The Always On setting could not be read at start, then reads "disabled" while the client runs: the
// retry must not take the client for gone.
void testUnreadableSettingRetryChecksClient()
{
    using scoped_permits::BootSetting;
    using scoped_permits::ClientPresence;
    using scoped_permits::FirewallStatus;
    FakeHelperFirewallState helper;
    helper.run(helper.work.atStart(BootSetting::kUnreadable, FirewallStatus::kOn, ClientPresence::kAbsent));
    VERIFY(helper.work.isPending() && helper.isFirewallOn);
    helper.run(helper.work.retry(BootSetting::kDisabled, FirewallStatus::kOn, ClientPresence::kPresent));
    VERIFY(helper.isFirewallOn && helper.isBaselineIn && helper.work.isKeepingForClient() && helper.offAttempts == 0);
    // And with the client gone by then: turned off.
    FakeHelperFirewallState gone;
    gone.run(gone.work.atStart(BootSetting::kUnreadable, FirewallStatus::kOn, ClientPresence::kAbsent));
    gone.run(gone.work.retry(BootSetting::kDisabled, FirewallStatus::kOn, ClientPresence::kAbsent));
    VERIFY(!gone.isFirewallOn && !gone.isSessionRulesIn);
}

// A restore whose firewall step did not commit leaves the keep on; the client's firewallOff ends it.
void testFailedRestoreKeepsWaitingAndFirewallOffEndsKeep()
{
    FakeHelperFirewallState helper;
    helper.isOnBootSaved = false;
    helper.run(helper.work.atStart(scoped_permits::BootSetting::kDisabled, scoped_permits::FirewallStatus::kOn,
                                   scoped_permits::ClientPresence::kPresent));
    helper.work.keepForClient();
    VERIFY(helper.work.isKeepingForClient() && helper.isFirewallOn);
    helper.clientOff();
    VERIFY(!helper.work.isKeepingForClient() && !helper.isFirewallOn && !helper.isBaselineIn);
    // A client's own firewallOff does not remove the session DNS filter or IPv6 block: their own
    // commands do (they have lifecycles of their own).
    VERIFY(helper.isSessionRulesIn && !helper.work.isSessionCleanupDue());
}

void testCommandsRefusedWhileKeeping()
{
    using scoped_permits::CommandKind;
    VERIFY(scoped_permits::isAllowedWhileKeeping(CommandKind::kReadOnly));
    VERIFY(scoped_permits::isAllowedWhileKeeping(CommandKind::kRestore));
    VERIFY(scoped_permits::isAllowedWhileKeeping(CommandKind::kFirewallOff));
    // e.g. a stale firewallOn (without the split-tunnel permits) or a disable of the DNS filter.
    VERIFY(!scoped_permits::isAllowedWhileKeeping(CommandKind::kMutating));
}

void testRestoreSequenceValidation()
{
    using S = scoped_permits::RestoreStep;
    VERIFY(scoped_permits::isValidRestoreSequence({S::kFirewall}));
    VERIFY(scoped_permits::isValidRestoreSequence({S::kAlwaysOn, S::kConnectStatus, S::kSplitTunnel, S::kFirewall,
                                                   S::kSessionDns, S::kIpv6}));
    VERIFY(scoped_permits::isValidRestoreSequence({S::kConnectStatus, S::kSplitTunnel, S::kFirewall, S::kIpv6}));
    // Nothing sent yet: valid, and it changes nothing (testRestoreWithoutFirewallStepKeepsFirewall).
    VERIFY(scoped_permits::isValidRestoreSequence({}));
    // No firewall step (the client sent none this session): valid; the firewall in place stays as it
    // is (RestoreProgress, testRestoreWithoutFirewallStepKeepsFirewall).
    VERIFY(scoped_permits::isValidRestoreSequence({S::kSplitTunnel, S::kSessionDns}));
    // The firewall before the split tunneling it builds its permits from: refused.
    VERIFY(!scoped_permits::isValidRestoreSequence({S::kFirewall, S::kSplitTunnel}));
    // The session DNS before the firewall (DNS-before-LAN order) or twice: refused.
    VERIFY(!scoped_permits::isValidRestoreSequence({S::kSessionDns, S::kFirewall}));
    VERIFY(!scoped_permits::isValidRestoreSequence({S::kFirewall, S::kFirewall}));
    VERIFY(!scoped_permits::isValidRestoreSequence({S::kFirewall, S::kInvalid}));
}

void testRestoreFirewallMustBeComplete()
{
    // Ordinary firewallOn: committed with a permit missing (fail closed), reported incomplete.
    auto plan = scoped_permits::planFirewallApply(true, true, true, false);
    VERIFY(plan.commit && !plan.isComplete);
    // Restore: aborted instead, so the kept rules with their permits stay in force.
    plan = scoped_permits::planFirewallApply(true, true, true, false, true);
    VERIFY(!plan.commit);
    plan = scoped_permits::planFirewallApply(true, true, true, true, true);
    VERIFY(plan.commit && plan.isComplete);
    plan = scoped_permits::planFirewallApply(true, false, true, true, true);
    VERIFY(!plan.commit);
}

// IpRoutes after a helper restart: the routes the previous instance created are recorded and owned
// again; a route that was there before Windscribe (kAlreadyThere) is never recorded nor deleted.
struct FakeRestartableRoutes {
    std::map<std::string, std::string> *table;   // Windows' routing table: survives the restart
    std::set<std::string> *ledger;               // the volatile registry records: survive it too
    std::string gateway;
    using Row = std::pair<std::string, std::string>;
    route_set::RouteSet<std::string, Row> set;

    FakeRestartableRoutes(std::map<std::string, std::string> *t, std::set<std::string> *l, const std::string &gw)
        : table(t), ledger(l), gateway(gw)
    {
        // adoptRecordedRoutes(): a record whose route is still exactly in place is owned again.
        for (auto it = ledger->begin(); it != ledger->end();) {
            const auto route = table->find(*it);
            if (route != table->end() && route->second == gateway) {
                set.adopt(*it, {*it, gateway});
                ++it;
            } else {
                it = ledger->erase(it);
            }
        }
    }
    route_set::DeleteResult remove(const Row &row)
    {
        const auto it = table->find(row.first);
        if (it == table->end() || it->second != row.second) {
            ledger->erase(row.first);
            return route_set::DeleteResult::kNotFound;
        }
        table->erase(it);
        ledger->erase(row.first);
        return route_set::DeleteResult::kDeleted;
    }
    bool setIps(const std::set<std::string> &ips)
    {
        return set.apply(
            ips, [](const std::string &) { return false; },
            [&](const std::string &ip, Row &row) {
                row = {ip, gateway};
                const auto it = table->find(ip);
                if (it != table->end()) {
                    return it->second == gateway ? route_set::CreateResult::kAlreadyThere : route_set::CreateResult::kFailed;
                }
                (*table)[ip] = gateway;
                ledger->insert(ip);
                return route_set::CreateResult::kCreated;
            },
            [&](const Row &row) { return remove(row); });
    }
    bool clear()
    {
        return set.clear([&](const Row &row) { return remove(row); });
    }
};

void testRestartedHelperDeletesItsOwnRoutes()
{
    const std::string gw = "192.168.31.1";
    std::map<std::string, std::string> table = {{"198.51.100.7/32", gw}};  // there before Windscribe
    std::set<std::string> ledger;
    {
        FakeRestartableRoutes before(&table, &ledger, gw);
        VERIFY(before.setIps({"203.0.113.5/32", "203.0.113.6/32", "198.51.100.7/32"}));
    }
    VERIFY(table.size() == 3 && ledger.size() == 2 && ledger.count("198.51.100.7/32") == 0);

    // Restart. Removing an exclusion deletes its route; the one there before stays whatever happens.
    FakeRestartableRoutes after(&table, &ledger, gw);
    VERIFY(after.setIps({"203.0.113.6/32", "198.51.100.7/32"}));
    VERIFY(table.count("203.0.113.5/32") == 0 && table.count("203.0.113.6/32") == 1);
    // The endpoint changes (the VLESS server's address): the old route goes.
    VERIFY(after.setIps({"203.0.113.9/32", "198.51.100.7/32"}));
    VERIFY(table.count("203.0.113.6/32") == 0 && table.count("203.0.113.9/32") == 1);
    // Split tunneling disabled (empty list), then the session ends (clear).
    VERIFY(after.setIps({}));
    VERIFY(table.count("203.0.113.9/32") == 0);
    VERIFY(table.count("198.51.100.7/32") == 1);
    VERIFY(after.setIps({"203.0.113.10/32"}));
    VERIFY(after.clear());
    VERIFY(table.size() == 1 && table.count("198.51.100.7/32") == 1 && ledger.empty());
}

void testRestartedHelperClearsAdoptedRoutesAtSessionEnd()
{
    const std::string gw = "192.168.31.1";
    std::map<std::string, std::string> table;
    std::set<std::string> ledger;
    {
        FakeRestartableRoutes before(&table, &ledger, gw);
        VERIFY(before.setIps({"203.0.113.5/32"}));
    }
    // A record whose route is gone, or now goes through another gateway (not ours): not adopted.
    ledger.insert("203.0.113.77/32");
    table["203.0.113.88/32"] = "10.0.0.1";
    ledger.insert("203.0.113.88/32");
    FakeRestartableRoutes after(&table, &ledger, gw);
    VERIFY(ledger.count("203.0.113.77/32") == 0 && ledger.count("203.0.113.88/32") == 0);
    VERIFY(after.clear());
    VERIFY(table.count("203.0.113.5/32") == 0);
    VERIFY(table.count("203.0.113.88/32") == 1);  // never deleted
}

void testProtectionReportClassification()
{
    using protection_report::Verdict;
    ProtectionReport healthy;
    healthy.instanceId = "B";
    healthy.firewall = 0;
    healthy.areSplitTunnelPermitsInSync = true;
    healthy.isFirewallWorkPending = false;
    healthy.isDnsBaselineInPlace = true;
    healthy.isSessionDnsOn = true;
    healthy.isSessionDnsComplete = true;
    healthy.sessionDnsOwner = 1;
    healthy.isIpv6BlockInstalled = true;
    healthy.isIpv6Pending = false;
    healthy.isSplitTunnelEnabled = true;
    healthy.areSplitTunnelAppsResolved = true;
    healthy.areSplitTunnelRoutesApplied = true;
    healthy.firewallRules = healthy.dnsBaselineRules = healthy.sessionDnsRules = healthy.ipv6Rules = 0;
    protection_report::Wanted wanted{true, true, true, 1, true};
    VERIFY(protection_report::classify(true, healthy, wanted) == Verdict::kHealthy);
    VERIFY(protection_report::classify(false, healthy, wanted) == Verdict::kUnknown);
    // The default report (nothing read) is never healthy.
    VERIFY(protection_report::classify(true, ProtectionReport(), wanted) != Verdict::kHealthy);

    ProtectionReport r = healthy;
    r.isKeepingForClient = true;
    VERIFY(protection_report::classify(true, r, wanted) == Verdict::kRestoreNeeded);
    r = healthy;
    r.firewall = 2;
    VERIFY(protection_report::classify(true, r, wanted) == Verdict::kUnknown);
    // The same instance, after a BFE restart removed the non-persistent split-tunnel permits.
    r = healthy;
    r.areSplitTunnelPermitsInSync = false;
    VERIFY(protection_report::classify(true, r, wanted) == Verdict::kIncomplete);
    r = healthy;
    r.sessionDnsOwner = 2;
    VERIFY(protection_report::classify(true, r, wanted) == Verdict::kIncomplete);
    r = healthy;
    r.isIpv6Pending = true;
    VERIFY(protection_report::classify(true, r, wanted) == Verdict::kIncomplete);
    r = healthy;
    r.areSplitTunnelRoutesApplied = false;
    VERIFY(protection_report::classify(true, r, wanted) == Verdict::kIncomplete);
    // Not wanted: not required.
    protection_report::Wanted offWanted;
    ProtectionReport off;
    off.instanceId = "B";
    off.firewall = 1;
    // No instance id: no report.
    ProtectionReport anonymous = off;
    anonymous.instanceId.clear();
    VERIFY(protection_report::classify(true, anonymous, offWanted) == Verdict::kUnknown);
    VERIFY(protection_report::classify(true, off, offWanted) == Verdict::kHealthy);

    // Checked against Windows, not the helper's records: a filter gone, a set kept from a previous
    // instance, or one that cannot be read is never healthy.
    for (int notVerified : {1, 3, 4}) {
        r = healthy;
        r.firewallRules = notVerified;
        VERIFY(protection_report::classify(true, r, wanted) == Verdict::kIncomplete);
        r = healthy;
        r.sessionDnsRules = notVerified;
        VERIFY(protection_report::classify(true, r, wanted) == Verdict::kIncomplete);
    }
    r = healthy;
    r.dnsBaselineRules = 2;  // unreadable
    VERIFY(protection_report::classify(true, r, wanted) == Verdict::kUnknown);
    r = healthy;
    r.ipv6Rules = 2;
    VERIFY(protection_report::classify(true, r, wanted) == Verdict::kUnknown);
    // A report without the checks (an older helper's, or a default one) is not healthy either.
    r = healthy;
    r.firewallRules = 3;
    VERIFY(protection_report::classify(true, r, wanted) != Verdict::kHealthy);
}

void testRestoreRoundsAndLostConnectionGrace()
{
    protection_report::RestoreRounds rounds;
    VERIFY(rounds.nextDelayMs() == 0);
    rounds.onFailed();
    VERIFY(rounds.nextDelayMs() == 2000);
    rounds.onFailed();
    VERIFY(rounds.nextDelayMs() == 5000);
    rounds.onFailed();
    VERIFY(rounds.nextDelayMs() == 10000 && !rounds.isExhausted());
    rounds.onFailed();
    VERIFY(rounds.isExhausted() && rounds.nextDelayMs() == -1);
    rounds.reset();
    VERIFY(rounds.nextDelayMs() == 0);
    // A helper restart takes a few seconds: not a lost service.
    VERIFY(!protection_report::shouldGiveUpOnHelper(0));
    VERIFY(!protection_report::shouldGiveUpOnHelper(29999));
    VERIFY(protection_report::shouldGiveUpOnHelper(30000));
}

namespace {
ProtectionReport healthyReport(const std::string &instanceId)
{
    ProtectionReport r;
    r.instanceId = instanceId;
    r.firewall = 0;
    r.areSplitTunnelPermitsInSync = true;
    r.isFirewallWorkPending = false;
    r.isDnsBaselineInPlace = true;
    r.isIpv6Pending = false;
    r.firewallRules = r.dnsBaselineRules = 0;
    return r;
}
protection_report::Wanted firewallWanted()
{
    protection_report::Wanted w;
    w.isFirewallOn = true;
    return w;
}
// --- The split tunnel filters' transactions (filter_transaction.h), against a scripted Windows filter
// store: named objects that refuse to be added twice, filters by id, one transaction at a time.
class FakeFilterStore
{
public:
    struct Contents {
        std::set<std::string> objects;
        std::map<int, std::string> filters;
        bool operator==(const Contents &c) const { return objects == c.objects && filters == c.filters; }
    };
    struct Request {
        int address = 0;
        bool hasList = true;
        bool isExclusive = true;
        bool hasV6 = true;
        std::vector<std::string> excludedApps = {"throne", "other"};
        bool operator==(const Request &r) const
        {
            return address == r.address && hasList == r.hasList && isExclusive == r.isExclusive && hasV6 == r.hasV6 &&
                   excludedApps == r.excludedApps;
        }
    };
    using List = std::vector<std::string>;
    using Exemption = std::vector<std::string>;
    struct Installed {
        Request request;
        List list;
        bool isListActive = false;
        std::vector<int> filterIds;
        std::vector<int> listIds;
        Exemption exemption;
        std::vector<int> exemptionIds;
    };
    enum class CommitFailure { kDropped, kLanded };

    // The next `times` calls of this step fail.
    void fail(const std::string &step, int times = 1, int after = 0) { failures_[step] = {after, times}; }
    CommitFailure commitFailure = CommitFailure::kDropped;

    Contents now;
    int transactions = 0;       // begun
    int looseChanges = 0;       // made without a transaction: they take effect at once

    bool begin()
    {
        return filter_transaction::beginEndingLeftover(
            [this]() {
                if (isOpen_) {
                    return filter_transaction::BeginResult::kAlreadyOpen;
                }
                if (isFailing("begin")) {
                    return filter_transaction::BeginResult::kFailed;
                }
                saved_ = now;
                isOpen_ = true;
                ++transactions;
                return filter_transaction::BeginResult::kBegun;
            },
            [this]() { return abort(); });
    }
    bool commit()
    {
        if (isFailing("commit")) {
            if (commitFailure == CommitFailure::kDropped) {
                now = saved_;
            }
            isOpen_ = false;
            return false;
        }
        isOpen_ = false;
        return true;
    }
    bool abort()
    {
        if (!isOpen_ || isFailing("abort")) {
            return false;
        }
        now = saved_;
        isOpen_ = false;
        return true;
    }
    bool removeAll()
    {
        change();
        if (isFailing("remove")) {
            now.objects.erase("callout");  // half of it went
            return false;
        }
        now = Contents();
        return true;
    }
    bool build(Installed &next)
    {
        for (const char *name : {"context", "callout", "sublayer"}) {
            change();
            if (isFailing(std::string("add ") + name) || !now.objects.insert(name).second) {
                return false;  // Windows refuses a second one with the same key
            }
        }
        const std::string address = std::to_string(next.request.address);
        if (!addFilter("tcp " + address, next.filterIds) || !addFilter("bind " + address, next.filterIds)) {
            return false;
        }
        next.isListActive = next.request.hasList;
        return !next.isListActive || addList(next.list, next.listIds);
    }
    bool replaceList(Installed &next, const List &list)
    {
        for (int id : next.listIds) {
            change();
            if (isFailing("delete list")) {
                return false;
            }
            now.filters.erase(id);
        }
        next.listIds.clear();
        return addList(list, next.listIds);
    }
    bool isInstalled(const Installed &installed)
    {
        return !isFailing("read back") && areThere(installed.filterIds) && areThere(installed.listIds);
    }
    // The address stands for the redirect target.
    bool mayKeep(const Request &previous, const Request &next) const
    {
        return scoped_permits::mayKeepSplitTunnelFilters(previous.isExclusive, next.isExclusive, previous.address == next.address,
                                                         previous.excludedApps, next.excludedApps);
    }
    bool mayExempt(const Request &request, const Exemption &apps) const
    {
        return scoped_permits::mayExemptFromUdpRedirect(request.isExclusive, request.excludedApps, apps);
    }
    bool addExemption(const Installed &next, const Exemption &apps, std::vector<int> &ids)
    {
        return addFilter("exempt4 " + apps[0], ids) && (!next.request.hasV6 || addFilter("exempt6 " + apps[0], ids));
    }
    bool deleteFilters(const std::vector<int> &ids)
    {
        for (int id : ids) {
            change();
            if (isFailing("delete exemption")) {
                return false;
            }
            now.filters.erase(id);
        }
        return true;
    }
    bool areInstalled(const std::vector<int> &ids) { return ids.empty() || (!isFailing("read back exemption") && areThere(ids)); }
    bool areGone(const std::vector<int> &ids)
    {
        if (!ids.empty() && isFailing("read back exemption")) {
            return false;
        }
        for (int id : ids) {
            if (now.filters.count(id) != 0) {
                return false;
            }
        }
        return true;
    }
    bool isAllRemoved() { return !isFailing("read back") && now.objects.count("sublayer") == 0; }

    std::vector<std::string> filterNames() const
    {
        std::vector<std::string> names;
        for (const auto &f : now.filters) {
            names.push_back(f.second);
        }
        std::sort(names.begin(), names.end());
        return names;
    }

protected:
    void change() { looseChanges += isOpen_ ? 0 : 1; }
    bool isFailing(const std::string &step)
    {
        auto it = failures_.find(step);
        if (it == failures_.end()) {
            return false;
        }
        if (it->second.first > 0) {
            --it->second.first;
            return false;
        }
        if (it->second.second == 0) {
            return false;
        }
        --it->second.second;
        return true;
    }
    bool addFilter(const std::string &name, std::vector<int> &ids)
    {
        change();
        if (isFailing("add " + name.substr(0, name.find(' ')))) {
            return false;
        }
        now.filters[++lastId_] = name;
        ids.push_back(lastId_);
        return true;
    }
    bool addList(const List &list, std::vector<int> &ids)
    {
        for (const auto &destination : list) {
            if (!addFilter("list " + destination, ids)) {
                return false;
            }
        }
        return true;
    }
    bool areThere(const std::vector<int> &ids) const
    {
        for (int id : ids) {
            if (now.filters.count(id) == 0) {
                return false;
            }
        }
        return true;
    }

    Contents saved_;
    bool isOpen_ = false;
    int lastId_ = 0;
    std::map<std::string, std::pair<int, int>> failures_;  // calls still to succeed, then to fail
};

using FakeKeeper = filter_transaction::FilterKeeper<FakeFilterStore>;
using Names = std::vector<std::string>;

FakeFilterStore::Request fakeRequest(int address, bool hasList = true)
{
    FakeFilterStore::Request r;
    r.address = address;
    r.hasList = hasList;
    return r;
}

const Names kSplitOne = {"bind 1", "list a", "tcp 1"};
const Names kSplitTwo = {"bind 2", "list a", "tcp 2"};

void testTransactionOutcomes()
{
    using filter_transaction::Result;
    int changes = 0;
    int aborts = 0;
    int reads = 0;
    const auto outcome = [&](bool begin, bool change, bool commit, bool abort, bool verify) {
        changes = aborts = reads = 0;
        return filter_transaction::run([&]() { return begin; }, [&]() { ++changes; return change; },
                                       [&]() { return commit; }, [&]() { ++aborts; return abort; },
                                       [&]() { ++reads; return verify; });
    };
    VERIFY(outcome(true, true, true, true, true) == Result::kDone && aborts == 0 && reads == 1);
    // Nothing is changed without a transaction.
    VERIFY(outcome(false, true, true, true, true) == Result::kUnchanged && changes == 0 && aborts == 0);
    // A failed step: as before only if the rollback succeeded.
    VERIFY(outcome(true, false, true, true, true) == Result::kUnchanged && aborts == 1 && reads == 0);
    VERIFY(outcome(true, false, true, false, true) == Result::kUnknown);
    // A commit that failed is not known, whatever the rollback says; one not read back is not either.
    VERIFY(outcome(true, true, false, true, true) == Result::kUnknown && aborts == 1);
    VERIFY(outcome(true, true, false, false, true) == Result::kUnknown);
    VERIFY(outcome(true, true, true, true, false) == Result::kUnknown && aborts == 0);
}

void testLeftoverTransactionIsEndedFirst()
{
    using filter_transaction::BeginResult;
    bool isOpen = true;
    int begins = 0;
    const auto begin = [&]() {
        ++begins;
        return isOpen ? BeginResult::kAlreadyOpen : BeginResult::kBegun;
    };
    VERIFY(filter_transaction::beginEndingLeftover(begin, [&]() { isOpen = false; return true; }) && begins == 2);
    isOpen = true;
    begins = 0;
    VERIFY(!filter_transaction::beginEndingLeftover(begin, []() { return false; }) && begins == 1);
    int aborts = 0;
    VERIFY(!filter_transaction::beginEndingLeftover([]() { return BeginResult::kFailed; }, [&]() { ++aborts; return true; }));
    VERIFY(aborts == 0);
}

void testSplitFiltersAreReplacedInOneTransaction()
{
    FakeFilterStore store;
    FakeKeeper keeper(store);
    VERIFY(keeper.setList({"a"}));  // held until there is something to put it in
    VERIFY(store.transactions == 0);
    VERIFY(keeper.enable(fakeRequest(1)) && store.filterNames() == kSplitOne);
    VERIFY(store.transactions == 1);
    // The same again changes nothing.
    VERIFY(keeper.enable(fakeRequest(1)) && keeper.setList({"a"}) && store.transactions == 1);
    VERIFY(keeper.enable(fakeRequest(2)) && store.filterNames() == kSplitTwo && store.transactions == 2);
    VERIFY(keeper.setList({"b", "c"}) && store.filterNames() == Names({"bind 2", "list b", "list c", "tcp 2"}));
    VERIFY(store.transactions == 3);
    VERIFY(keeper.setList({"b", "c"}) && store.transactions == 3);
    VERIFY(keeper.setList({"e"}) && store.filterNames() == Names({"bind 2", "list e", "tcp 2"}));
    VERIFY(keeper.setList({"b", "c"}) && store.filterNames() == Names({"bind 2", "list b", "list c", "tcp 2"}));
    VERIFY(keeper.disable() && store.now == FakeFilterStore::Contents());
    // While off a list is only held, and survives for the next one.
    int before = store.transactions;
    VERIFY(keeper.setList({"x"}) && keeper.setList({"b", "c"}) && store.transactions == before);
    VERIFY(keeper.enable(fakeRequest(1, true)) && store.filterNames() == Names({"bind 1", "list b", "list c", "tcp 1"}));
    // Without per-destination filters the list is only held.
    VERIFY(keeper.enable(fakeRequest(1, false)) && keeper.setList({"d"}) && store.filterNames() == Names({"bind 1", "tcp 1"}));
    before = store.transactions;
    VERIFY(keeper.enable(fakeRequest(1, false)) && store.transactions == before);
    VERIFY(store.looseChanges == 0);
}

// The steps of a first or replacing enable() that can fail before the commit.
const Names kBuildSteps = {"begin", "remove", "add context", "add callout", "add sublayer", "add tcp", "add bind", "add list"};

// Never half in place, never reported in place, and the same request succeeds as soon as Windows lets it.
void testFailedEnableIsRetriedAndNeverHalfInstalled()
{
    for (const bool isReplacing : {false, true}) {
        for (const bool isRollbackFailing : {false, true}) {
            for (const auto &step : kBuildSteps) {
                for (const int failures : {1, 2}) {
                    FakeFilterStore store;
                    FakeKeeper keeper(store);
                    keeper.setList({"a"});
                    if (isReplacing) {
                        VERIFY(keeper.enable(fakeRequest(1)));
                    }
                    store.fail(step, failures);
                    store.fail("abort", isRollbackFailing ? 1 : 0);
                    // Once: made up for by a second build. Twice: not in place, and the previous filters
                    // (for another address: stale) are gone.
                    const bool isDone = keeper.enable(fakeRequest(2));
                    if (!check(isDone == (failures == 1), step.c_str(), __LINE__)) {
                        continue;
                    }
                    VERIFY(isDone ? store.filterNames() == kSplitTwo : store.now == FakeFilterStore::Contents());
                    VERIFY(keeper.enable(fakeRequest(2)) && store.filterNames() == kSplitTwo);
                    VERIFY(store.looseChanges == 0);
                }
            }
        }
    }
}

// The step keeps failing and the previous filters are stale (another redirect address): they go too.
void testStaleFiltersAreRemovedWhenNotReplaced()
{
    FakeFilterStore store;
    FakeKeeper keeper(store);
    keeper.setList({"a"});
    VERIFY(keeper.enable(fakeRequest(1)));
    store.fail("add bind", 5);
    VERIFY(!keeper.enable(fakeRequest(2)) && store.now == FakeFilterStore::Contents() && keeper.installed() == nullptr);
    VERIFY(!keeper.isUnknown());
    // Failed with nothing there before: a list that arrives later does not put it in place.
    VERIFY(!keeper.enable(fakeRequest(2)));
    store.fail("add bind", 0);
    const int before = store.transactions;
    VERIFY(keeper.setList({"b"}) && keeper.setList({"a"}) && store.transactions == before);
    VERIFY(keeper.enable(fakeRequest(1)));
    // No transaction can begin: nothing can be removed either. What is there is still known, and is
    // not mistaken for the request that failed.
    store.fail("begin", 3);
    VERIFY(!keeper.enable(fakeRequest(2)) && store.filterNames() == kSplitOne);
    VERIFY(keeper.installed() != nullptr && keeper.installed()->request.address == 1);
    VERIFY(keeper.enable(fakeRequest(2)) && store.filterNames() == kSplitTwo);
    // Nobody asks again: the periodic retry removes them.
    store.fail("begin", 3);
    VERIFY(!keeper.enable(fakeRequest(1)) && store.filterNames() == kSplitTwo);
    keeper.retryPendingRemoval();
    VERIFY(store.now == FakeFilterStore::Contents());
}

// Review of d6be7580, P2: a replacement that could not begin, or was rolled back, leaves the previous
// filters in place if they are still valid; the new request counts as failed until it is in place.
void testFailedReplacementKeepsValidPreviousFilters()
{
    for (const auto &step : kBuildSteps) {
        FakeFilterStore store;
        FakeKeeper keeper(store);
        keeper.setList({"a"});
        VERIFY(keeper.enable(fakeRequest(1)) && keeper.setExemption({"throne"}) == udp_redirect_exemption::State::kApplied);
        const auto before = store.now;
        FakeFilterStore::Request wider = fakeRequest(1);
        wider.excludedApps.push_back("added");
        store.fail(step, 4);
        for (int i = 0; i < 2; ++i) {
            if (!check(!keeper.enable(wider), step.c_str(), __LINE__)) {
                break;
            }
            VERIFY(store.now == before && !keeper.isUnknown());
            VERIFY(keeper.installed() != nullptr && !(keeper.installed()->request == wider));
            // What is reported is about the filters in place.
            VERIFY(keeper.exemptionState() == udp_redirect_exemption::State::kApplied);
            // They are wanted: the periodic retry leaves them alone.
            keeper.retryPendingRemoval();
            VERIFY(store.now == before);
        }
        // The same request is really tried again, and replaces them.
        VERIFY(keeper.enable(wider) && keeper.installed()->request == wider && !(store.now == before));
        VERIFY(keeper.exemptionState() == udp_redirect_exemption::State::kApplied && store.looseChanges == 0);
    }
    // Back to the previous request after such a failure: in place already.
    FakeFilterStore store;
    FakeKeeper keeper(store);
    VERIFY(keeper.enable(fakeRequest(1)));
    FakeFilterStore::Request wider = fakeRequest(1);
    wider.excludedApps.push_back("added");
    store.fail("begin", 2);
    VERIFY(!keeper.enable(wider));
    const int transactions = store.transactions;
    VERIFY(keeper.enable(fakeRequest(1)) && store.transactions == transactions);
    // Its list can still be changed.
    store.fail("begin", 2);
    VERIFY(!keeper.enable(wider));
    VERIFY(keeper.setList({"b"}) && store.filterNames() == Names({"bind 1", "list b", "tcp 1"}));
    VERIFY(keeper.disable() && store.now == FakeFilterStore::Contents());
}

void testWhichPreviousFiltersAreStale()
{
    using Apps = std::vector<std::string>;
    using scoped_permits::mayKeepSplitTunnelFilters;
    const Apps one = {"throne"};
    const Apps two = {"throne", "other"};
    // Exclusive: a program added, or the same ones in another order; never one withdrawn.
    VERIFY(mayKeepSplitTunnelFilters(true, true, true, one, one) && mayKeepSplitTunnelFilters(true, true, true, one, two));
    VERIFY(mayKeepSplitTunnelFilters(true, true, true, two, Apps({"other", "throne"})));
    VERIFY(!mayKeepSplitTunnelFilters(true, true, true, two, one) && !mayKeepSplitTunnelFilters(true, true, true, one, Apps()));
    // Inclusive: one withdrawn stays inside the tunnel until the next try, the others are not let out.
    VERIFY(mayKeepSplitTunnelFilters(false, false, true, two, one) && mayKeepSplitTunnelFilters(false, false, true, one, two));
    // Another adapter, another mode.
    VERIFY(!mayKeepSplitTunnelFilters(true, true, false, one, one) && !mayKeepSplitTunnelFilters(false, false, false, one, one));
    VERIFY(!mayKeepSplitTunnelFilters(true, false, true, one, one) && !mayKeepSplitTunnelFilters(false, true, true, one, one));

    // In the keeper: rolled back, but not kept.
    FakeFilterStore::Request withdrawn = fakeRequest(1);
    withdrawn.excludedApps = {"throne"};
    FakeFilterStore::Request inclusive = fakeRequest(1);
    inclusive.isExclusive = false;
    for (const auto &next : {fakeRequest(2), withdrawn, inclusive}) {
        for (const char *step : {"begin", "add bind"}) {
            FakeFilterStore store;
            FakeKeeper keeper(store);
            VERIFY(keeper.enable(fakeRequest(1)));
            store.fail(step, 2);
            VERIFY(!keeper.enable(next));
            check(store.now == FakeFilterStore::Contents(), step, __LINE__);
            VERIFY(keeper.enable(next) && keeper.installed()->request == next);
        }
    }
}

// Not known what is in place: never kept as the previous filters, and settled by a rebuild.
void testUnknownReplacementIsNotKept()
{
    FakeFilterStore::Request wider = fakeRequest(1);
    wider.excludedApps.push_back("added");
    for (const auto kind : {FakeFilterStore::CommitFailure::kDropped, FakeFilterStore::CommitFailure::kLanded}) {
        FakeFilterStore store;
        store.commitFailure = kind;
        FakeKeeper keeper(store);
        VERIFY(keeper.enable(fakeRequest(1)));
        // The commit is not confirmed, and the second build cannot begin: removed.
        store.fail("commit", 1);
        store.fail("begin", 1, 1);
        VERIFY(!keeper.enable(wider) && store.now == FakeFilterStore::Contents() && !keeper.isUnknown());
        VERIFY(keeper.enable(wider));
        // A change of the list that stays unknown is settled by the periodic retry, with what is wanted.
        store.fail("commit", 3);
        VERIFY(!keeper.setList({"b"}) && keeper.isUnknown());
        keeper.retryPendingRemoval();
        VERIFY(!keeper.isUnknown() && keeper.installed()->request == wider);
        VERIFY(store.filterNames() == Names({"bind 1", "list b", "tcp 1"}));
        const int transactions = store.transactions;
        keeper.retryPendingRemoval();
        VERIFY(store.transactions == transactions && store.looseChanges == 0);
        VERIFY(keeper.setList({}));
    }
}

void testUnconfirmedCommitIsReconciled()
{
    using CommitFailure = FakeFilterStore::CommitFailure;
    for (const auto kind : {CommitFailure::kDropped, CommitFailure::kLanded}) {
        for (const char *step : {"commit", "read back"}) {
            FakeFilterStore store;
            store.commitFailure = kind;
            FakeKeeper keeper(store);
            keeper.setList({"a"});
            VERIFY(keeper.enable(fakeRequest(1)));
            // Once: settled by a second build, which first removes whatever is there.
            store.fail(step, 1);
            VERIFY(keeper.enable(fakeRequest(2)) && store.filterNames() == kSplitTwo && !keeper.isUnknown());
            // Again and again: not known, not reported in place, and no request is taken for granted.
            store.fail(step, 100);
            VERIFY(!keeper.enable(fakeRequest(3)) && keeper.isUnknown() && keeper.installed() == nullptr);
            VERIFY(!keeper.enable(fakeRequest(2)));
            store.fail(step, 0);
            const int before = store.transactions;
            VERIFY(keeper.enable(fakeRequest(2)) && store.filterNames() == kSplitTwo && store.transactions > before);
            VERIFY(store.looseChanges == 0);

            // From nothing: what may have landed is removed before the second build.
            VERIFY(keeper.disable());
            store.fail(step, 1);
            VERIFY(keeper.enable(fakeRequest(1)) && store.filterNames() == kSplitOne);
            // Not known, and the removal cannot begin: the old request is not taken for what is there.
            store.fail(step, 2);
            store.fail("begin", 2, 2);
            VERIFY(!keeper.enable(fakeRequest(2)) && keeper.isUnknown());
            store.fail("begin", 0);
            VERIFY(keeper.enable(fakeRequest(1)) && store.filterNames() == kSplitOne);
        }
    }
}

void testFailedDisableIsRemovedFirstByTheNextEnable()
{
    for (const char *step : {"begin", "remove", "commit", "read back"}) {
        FakeFilterStore store;
        FakeKeeper keeper(store);
        keeper.setList({"a"});
        VERIFY(keeper.enable(fakeRequest(1)));
        store.fail(step, 2);
        check(!keeper.disable(), step, __LINE__);
        store.fail(step, 0);
        VERIFY(keeper.enable(fakeRequest(2)) && store.filterNames() == kSplitTwo);
        // The removal that failed is not tried again under the filters now in place.
        keeper.retryPendingRemoval();
        VERIFY(store.filterNames() == kSplitTwo);

        store.fail(step, 2);
        VERIFY(!keeper.disable());
        store.fail(step, 0);
        keeper.retryPendingRemoval();
        check(store.now == FakeFilterStore::Contents(), step, __LINE__);
        const int before = store.transactions;
        keeper.retryPendingRemoval();
        VERIFY(store.transactions == before);
    }
    // A removal that may have landed: tried again at once, and the filters are not taken for in place.
    for (const auto kind : {FakeFilterStore::CommitFailure::kDropped, FakeFilterStore::CommitFailure::kLanded}) {
        FakeFilterStore store;
        store.commitFailure = kind;
        FakeKeeper keeper(store);
        keeper.setList({"a"});
        VERIFY(keeper.enable(fakeRequest(1)));
        store.fail("commit", 1);
        VERIFY(keeper.disable() && store.now == FakeFilterStore::Contents());
        VERIFY(keeper.enable(fakeRequest(1)));
        store.fail("commit", 2);
        VERIFY(!keeper.disable() && keeper.isUnknown());
        VERIFY(keeper.enable(fakeRequest(1)) && store.filterNames() == kSplitOne);
    }
}

// Review of d6be7580, P1: a removal that failed is over once the filters are wanted again, also when the
// request is the identical one and nothing has to be changed for it.
void testFailedDisableDoesNotRemoveFiltersWantedAgain()
{
    for (const char *step : {"begin", "remove", "commit", "read back"}) {
        for (const auto kind : {FakeFilterStore::CommitFailure::kDropped, FakeFilterStore::CommitFailure::kLanded}) {
            FakeFilterStore store;
            store.commitFailure = kind;
            FakeKeeper keeper(store);
            keeper.setList({"a"});
            VERIFY(keeper.enable(fakeRequest(1)) && keeper.setExemption({"throne"}) == udp_redirect_exemption::State::kApplied);
            store.fail(step, 2);
            check(!keeper.disable(), step, __LINE__);
            store.fail(step, 0);
            VERIFY(keeper.enable(fakeRequest(1)));
            const auto wanted = store.now;
            VERIFY(wanted.filters.size() == 5);
            for (int i = 0; i < 3; ++i) {
                keeper.retryPendingRemoval();
            }
            check(store.now == wanted, step, __LINE__);
            VERIFY(keeper.enable(fakeRequest(1)) && store.now == wanted);
            // A later removal is not lost.
            store.fail(step, 2);
            VERIFY(!keeper.disable());
            store.fail(step, 0);
            keeper.retryPendingRemoval();
            VERIFY(store.now == FakeFilterStore::Contents());
        }
    }
    // Not wanted when the next request fails: the removal goes on, whatever could be kept otherwise.
    FakeFilterStore store;
    FakeKeeper keeper(store);
    VERIFY(keeper.enable(fakeRequest(1)));
    store.fail("begin", 1);
    VERIFY(!keeper.disable());
    FakeFilterStore::Request wider = fakeRequest(1);
    wider.excludedApps.push_back("added");
    store.fail("begin", 3);
    VERIFY(!keeper.enable(wider) && !store.filterNames().empty());
    keeper.retryPendingRemoval();
    VERIFY(store.now == FakeFilterStore::Contents());
}

// The per-destination IPv6 list: a change that failed leaves the old filters, and the same list is
// really tried again.
void testFailedListChangeIsRetried()
{
    for (const char *step : {"begin", "delete list", "add list"}) {
        FakeFilterStore store;
        FakeKeeper keeper(store);
        keeper.setList({"a"});
        VERIFY(keeper.enable(fakeRequest(1)));
        store.fail(step, 1);
        check(!keeper.setList({"b"}), step, __LINE__);
        VERIFY(store.filterNames() == kSplitOne && !keeper.isUnknown());
        VERIFY(keeper.setList({"b"}) && store.filterNames() == Names({"bind 1", "list b", "tcp 1"}));
        // Not retried by the list alone: the same enable() puts it in place too.
        store.fail(step, 1);
        VERIFY(!keeper.setList({"c"}));
        VERIFY(keeper.enable(fakeRequest(1)) && store.filterNames() == Names({"bind 1", "list c", "tcp 1"}));
        VERIFY(store.looseChanges == 0);
    }
    for (const auto kind : {FakeFilterStore::CommitFailure::kDropped, FakeFilterStore::CommitFailure::kLanded}) {
        for (const char *step : {"commit", "read back"}) {
            FakeFilterStore store;
            store.commitFailure = kind;
            FakeKeeper keeper(store);
            keeper.setList({"a"});
            VERIFY(keeper.enable(fakeRequest(1)));
            store.fail(step, 1);
            VERIFY(keeper.setList({"b"}) && store.filterNames() == Names({"bind 1", "list b", "tcp 1"}));
            store.fail(step, 100);
            VERIFY(!keeper.setList({"c"}) && keeper.isUnknown());
            store.fail(step, 0);
            VERIFY(keeper.setList({"c"}) && store.filterNames() == Names({"bind 1", "list c", "tcp 1"}));
        }
    }
}

void testObjectsOfAKilledHelperAreReplaced()
{
    FakeFilterStore store;
    {
        FakeKeeper killed(store);
        VERIFY(killed.enable(fakeRequest(1, false)));
    }
    FakeKeeper keeper(store);
    VERIFY(keeper.isUnknown());
    keeper.retryPendingRemoval();  // nothing was asked for yet: they stay until the client restores
    VERIFY(store.filterNames() == Names({"bind 1", "tcp 1"}));
    VERIFY(keeper.enable(fakeRequest(2, false)) && store.filterNames() == Names({"bind 2", "tcp 2"}));
}

// --- The local proxy's exemption from the UDP redirect (udp_redirect_exemption.h).
using ExemptionState = udp_redirect_exemption::State;

const std::vector<std::string> kThrone = {"throne"};
const Names kExempted = {"bind 1", "exempt4 throne", "exempt6 throne", "tcp 1"};
const Names kNotExempted = {"bind 1", "tcp 1"};

FakeFilterStore::Request exclusiveRequest(int address)
{
    return fakeRequest(address, false);
}

void testOnlyExcludedAppsInExclusiveModeAreExempted()
{
    using scoped_permits::mayExemptFromUdpRedirect;
    const std::vector<std::string> excluded = {"throne", "other"};
    VERIFY(mayExemptFromUdpRedirect(true, excluded, kThrone));
    VERIFY(mayExemptFromUdpRedirect(true, excluded, excluded));
    VERIFY(!mayExemptFromUdpRedirect(false, excluded, kThrone));
    VERIFY(!mayExemptFromUdpRedirect(true, excluded, std::vector<std::string>({"throne", "browser"})));
    VERIFY(!mayExemptFromUdpRedirect(true, excluded, std::vector<std::string>()));
    VERIFY(!mayExemptFromUdpRedirect(true, std::vector<std::string>(), kThrone));

    FakeFilterStore store;
    FakeKeeper keeper(store);
    VERIFY(keeper.enable(exclusiveRequest(1)));
    VERIFY(keeper.setExemption({"browser"}) == ExemptionState::kNotExcluded && store.filterNames() == kNotExempted);
    VERIFY(keeper.setExemption({"throne", "browser"}) == ExemptionState::kNotExcluded && store.filterNames() == kNotExempted);
    VERIFY(keeper.setExemption(kThrone) == ExemptionState::kApplied && store.filterNames() == kExempted);
    // One that is not allowed replaces it with none, not with a part of what was asked for.
    VERIFY(keeper.setExemption({"throne", "browser"}) == ExemptionState::kNotExcluded && store.filterNames() == kNotExempted);
    // Inclusive mode.
    auto inclusive = exclusiveRequest(1);
    inclusive.isExclusive = false;
    VERIFY(keeper.setExemption(kThrone) == ExemptionState::kApplied);
    VERIFY(keeper.enable(inclusive) && store.filterNames() == kNotExempted);
    VERIFY(keeper.exemptionState() == ExemptionState::kNotExcluded);
}

void testExemptionAnswerOnTheWire()
{
    using udp_redirect_exemption::fromWire;
    for (const auto state : {ExemptionState::kUnknown, ExemptionState::kApplied, ExemptionState::kCleared,
                             ExemptionState::kNotActive, ExemptionState::kNotExcluded, ExemptionState::kFailed}) {
        VERIFY(fromWire(static_cast<int>(state)) == state);
    }
    VERIFY(fromWire(-1) == ExemptionState::kUnknown && fromWire(6) == ExemptionState::kUnknown);
    VERIFY(fromWire(1000) == ExemptionState::kUnknown);
    using udp_redirect_exemption::isKnownAbsent;
    VERIFY(isKnownAbsent(ExemptionState::kCleared) && isKnownAbsent(ExemptionState::kNotActive) &&
           isKnownAbsent(ExemptionState::kNotExcluded));
    VERIFY(!isKnownAbsent(ExemptionState::kUnknown) && !isKnownAbsent(ExemptionState::kApplied) &&
           !isKnownAbsent(ExemptionState::kFailed));
}

void testExemptionChangesNothingElse()
{
    FakeFilterStore store;
    FakeKeeper keeper(store);
    keeper.setList({"a"});
    VERIFY(keeper.enable(fakeRequest(1)));
    const auto before = store.now;
    int transactions = store.transactions;
    VERIFY(keeper.setExemption(kThrone) == ExemptionState::kApplied && store.transactions == transactions + 1);
    // Every other filter is still the same one (its id), not one built again.
    for (const auto &f : before.filters) {
        VERIFY(store.now.filters.count(f.first) == 1);
    }
    VERIFY(store.now.filters.size() == before.filters.size() + 2);
    // The same again, or asking for its state, changes nothing.
    transactions = store.transactions;
    VERIFY(keeper.setExemption(kThrone) == ExemptionState::kApplied && keeper.exemptionState() == ExemptionState::kApplied);
    VERIFY(store.transactions == transactions);
    VERIFY(keeper.setExemption({}) == ExemptionState::kCleared && store.now == before);
    VERIFY(store.transactions == transactions + 1);
    VERIFY(keeper.setExemption({}) == ExemptionState::kCleared && store.transactions == transactions + 1);
    // Another program instead.
    VERIFY(keeper.setExemption(kThrone) == ExemptionState::kApplied && keeper.setExemption({"other"}) == ExemptionState::kApplied);
    VERIFY(store.filterNames() == Names({"bind 1", "exempt4 other", "exempt6 other", "list a", "tcp 1"}));
    // The destinations change under it.
    VERIFY(keeper.setList({"b"}) && keeper.exemptionState() == ExemptionState::kApplied);
    VERIFY(keeper.setExemption({}) == ExemptionState::kCleared && store.filterNames() == Names({"bind 1", "list b", "tcp 1"}));
    // Without the IPv6 redirect there is no IPv6 rule.
    auto v4Only = exclusiveRequest(1);
    v4Only.hasV6 = false;
    VERIFY(keeper.enable(v4Only) && keeper.setExemption(kThrone) == ExemptionState::kApplied);
    VERIFY(store.filterNames() == Names({"bind 1", "exempt4 throne", "tcp 1"}));
}

void testExemptionFollowsRebuildsInTheirTransaction()
{
    FakeFilterStore store;
    FakeKeeper keeper(store);
    VERIFY(keeper.enable(exclusiveRequest(1)) && keeper.setExemption(kThrone) == ExemptionState::kApplied);
    const int before = store.transactions;
    VERIFY(keeper.enable(exclusiveRequest(2)) && store.transactions == before + 1);
    VERIFY(store.filterNames() == Names({"bind 2", "exempt4 throne", "exempt6 throne", "tcp 2"}));
    VERIFY(keeper.exemptionState() == ExemptionState::kApplied);
    // The program is taken off the exclusions, and put back.
    auto without = exclusiveRequest(1);
    without.excludedApps = {"other"};
    VERIFY(keeper.enable(without) && store.filterNames() == kNotExempted);
    VERIFY(keeper.exemptionState() == ExemptionState::kNotExcluded);
    VERIFY(keeper.enable(exclusiveRequest(1)) && store.filterNames() == kExempted);
    // Off: nothing to exempt from. On again: with it, until it is forgotten.
    VERIFY(keeper.disable() && keeper.exemptionState() == ExemptionState::kNotActive);
    VERIFY(keeper.setExemption(kThrone) == ExemptionState::kNotActive && store.now == FakeFilterStore::Contents());
    VERIFY(keeper.enable(exclusiveRequest(1)) && store.filterNames() == kExempted);
    keeper.forgetExemption();
    VERIFY(store.filterNames() == kExempted);  // gone with the next build
    VERIFY(keeper.disable() && keeper.exemptionState() == ExemptionState::kCleared);
    VERIFY(keeper.enable(exclusiveRequest(1)) && store.filterNames() == kNotExempted);
    // Forgotten without a rebuild in between: the same request takes it out.
    VERIFY(keeper.setExemption(kThrone) == ExemptionState::kApplied);
    keeper.forgetExemption();
    VERIFY(keeper.enable(exclusiveRequest(1)) && store.filterNames() == kNotExempted);
}

// A build where only the exemption fails keeps the exclusions, never one address family of it.
void testFailedExemptionKeepsTheExclusions()
{
    for (const char *step : {"add exempt4", "add exempt6"}) {
        FakeFilterStore store;
        FakeKeeper keeper(store);
        VERIFY(keeper.enable(exclusiveRequest(2)) && keeper.setExemption(kThrone) == ExemptionState::kApplied);
        store.fail(step, 1);
        VERIFY(keeper.enable(exclusiveRequest(1)));
        check(store.filterNames() == kNotExempted, step, __LINE__);
        VERIFY(keeper.exemptionState() == ExemptionState::kFailed);
        // The same settings again put it in place: not suppressed because the rest is.
        const auto before = store.now.filters;
        VERIFY(keeper.enable(exclusiveRequest(1)) && store.filterNames() == kExempted);
        VERIFY(store.now.filters.count(before.begin()->first) == 1);
        VERIFY(keeper.exemptionState() == ExemptionState::kApplied);
    }
    // The half already added cannot be taken back: all of it is rolled back, and built without it.
    FakeFilterStore store;
    FakeKeeper keeper(store);
    VERIFY(keeper.enable(exclusiveRequest(2)) && keeper.setExemption(kThrone) == ExemptionState::kApplied);
    store.fail("add exempt6", 1);
    store.fail("delete exemption", 1);
    VERIFY(keeper.enable(exclusiveRequest(1)) && store.filterNames() == kNotExempted);
    VERIFY(keeper.exemptionState() == ExemptionState::kFailed && store.looseChanges == 0);
    VERIFY(keeper.setExemption(kThrone) == ExemptionState::kApplied && store.filterNames() == kExempted);
    // A failure of something else does not cost it: the second build has it too, also after the above.
    store.fail("add bind", 1);
    VERIFY(keeper.enable(exclusiveRequest(2)) && keeper.exemptionState() == ExemptionState::kApplied);
    VERIFY(keeper.enable(exclusiveRequest(1)) && keeper.exemptionState() == ExemptionState::kApplied);
    // Again and again: the exclusions do not depend on it.
    store.fail("add exempt6", 100);
    store.fail("delete exemption", 100);
    VERIFY(keeper.enable(exclusiveRequest(2)) && store.filterNames() == Names({"bind 2", "tcp 2"}));
}

void testExemptionNoLongerWantedDoesNotStayWithKeptFilters()
{
    FakeFilterStore store;
    FakeKeeper keeper(store);
    VERIFY(keeper.enable(exclusiveRequest(1)) && keeper.setExemption(kThrone) == ExemptionState::kApplied);
    keeper.forgetExemption();
    FakeFilterStore::Request wider = exclusiveRequest(1);
    wider.excludedApps.push_back("added");
    store.fail("add bind", 2);
    VERIFY(!keeper.enable(wider) && store.filterNames() == kNotExempted);
    VERIFY(keeper.exemptionState() == ExemptionState::kCleared);
}

// Review of d6be7580, P3: the engine's side (proxyudpexemption.h) and the helper's together. Every way out
// of OpenVPN UDP leaves no exemption, in place or asked for, whatever the helper answered before.
void testNoExemptionAfterLeavingUdp()
{
    using EngineRule = proxy_owner::UdpExemption;
    enum class Start { kNoRedirect, kNotExcluded, kInPlace, kFailed, kUnknown };
    enum class Leaving { kTcpAttempt, kSessionEnd, kNoLongerServing };
    for (const auto start : {Start::kNoRedirect, Start::kNotExcluded, Start::kInPlace, Start::kFailed, Start::kUnknown}) {
        for (const auto leaving : {Leaving::kTcpAttempt, Leaving::kSessionEnd, Leaving::kNoLongerServing}) {
            for (const int stage : {0, 1, 2}) {  // before connected, connected, reconnecting
                FakeFilterStore store;
                FakeKeeper keeper(store);
                FakeFilterStore::Request request = exclusiveRequest(1);
                EngineRule::Apps serving = {L"throne"};
                EngineRule engine(
                    [&](const EngineRule::Apps &apps) {
                        return keeper.setExemption(apps.empty() ? FakeFilterStore::Exemption() : kThrone);
                    },
                    [&]() { return serving; });
                VERIFY(keeper.disable());
                ExemptionState expected = ExemptionState::kApplied;
                switch (start) {
                case Start::kNoRedirect:
                    expected = ExemptionState::kNotActive;
                    break;
                case Start::kNotExcluded:
                    request.excludedApps = {"other"};
                    VERIFY(keeper.enable(request));
                    request.excludedApps = {"other", "throne"};
                    expected = ExemptionState::kNotExcluded;
                    break;
                case Start::kInPlace:
                    VERIFY(keeper.enable(request));
                    break;
                case Start::kFailed:
                    VERIFY(keeper.enable(request));
                    store.fail("add exempt4", 2);
                    expected = ExemptionState::kFailed;
                    break;
                case Start::kUnknown:
                    VERIFY(keeper.enable(request));
                    store.fail("commit", 3);
                    expected = ExemptionState::kUnknown;
                    break;
                }
                engine.onAttempt(true);
                VERIFY(engine.state() == expected);
                if (stage >= 1) {
                    VERIFY(keeper.enable(request));
                    engine.onConnected(keeper.exemptionState());
                    VERIFY(engine.state() == ExemptionState::kApplied);
                }
                if (stage == 2) {
                    engine.onTunnelLost();
                }
                switch (leaving) {
                case Leaving::kTcpAttempt:
                    engine.onAttempt(false);
                    break;
                case Leaving::kSessionEnd:
                    engine.onSessionEnded();
                    break;
                case Leaving::kNoLongerServing:
                    serving.clear();
                    engine.onSplitTunnelChanged();
                    break;
                }
                VERIFY(engine.state() == ExemptionState::kCleared);
                // The TCP session's own status and settings, and a rebuild for another adapter.
                for (const int address : {1, 2}) {
                    request.address = address;
                    VERIFY(keeper.enable(request));
                    engine.onConnected(keeper.exemptionState());
                    VERIFY(keeper.exemptionState() == ExemptionState::kCleared && store.filterNames().size() == 2);
                }
            }
        }
    }
    // The clear itself fails: tried again at the next event, here the TCP session's connected status.
    FakeFilterStore store;
    FakeKeeper keeper(store);
    EngineRule engine(
        [&](const EngineRule::Apps &apps) { return keeper.setExemption(apps.empty() ? FakeFilterStore::Exemption() : kThrone); },
        []() { return EngineRule::Apps{L"throne"}; });
    VERIFY(keeper.enable(exclusiveRequest(1)));
    engine.onAttempt(true);
    store.fail("begin", 2);
    engine.onAttempt(false);
    VERIFY(engine.state() == ExemptionState::kFailed && store.filterNames() == kExempted);
    engine.onConnected(keeper.exemptionState());
    VERIFY(engine.state() == ExemptionState::kCleared && store.filterNames() == kNotExempted);
}

void testFailedExemptionChangeIsRetried()
{
    for (const bool isClearing : {false, true}) {
        const FakeFilterStore::Exemption wanted = isClearing ? FakeFilterStore::Exemption() : kThrone;
        const Names before = isClearing ? kExempted : kNotExempted;
        const Names after = isClearing ? kNotExempted : kExempted;
        const ExemptionState done = isClearing ? ExemptionState::kCleared : ExemptionState::kApplied;
        const std::vector<std::string> steps = isClearing ? std::vector<std::string>({"begin", "delete exemption"})
                                                          : std::vector<std::string>({"begin", "add exempt4", "add exempt6"});
        const auto start = [&](FakeKeeper &keeper) {
            VERIFY(keeper.enable(exclusiveRequest(1)));
            if (isClearing) {
                VERIFY(keeper.setExemption(kThrone) == ExemptionState::kApplied);
            }
        };
        for (const auto &step : steps) {
            FakeFilterStore store;
            FakeKeeper keeper(store);
            start(keeper);
            store.fail(step, 1);
            check(keeper.setExemption(wanted) == ExemptionState::kFailed, step.c_str(), __LINE__);
            VERIFY(store.filterNames() == before && keeper.exemptionState() == ExemptionState::kFailed);
            VERIFY(keeper.setExemption(wanted) == done && store.filterNames() == after);
            VERIFY(store.looseChanges == 0);
        }
        // Not known: never answered as in place (or as gone), and the next one builds everything again.
        for (const auto kind : {FakeFilterStore::CommitFailure::kDropped, FakeFilterStore::CommitFailure::kLanded}) {
            for (const std::string step : {"commit", "read back exemption", "abort"}) {
                FakeFilterStore store;
                store.commitFailure = kind;
                FakeKeeper keeper(store);
                start(keeper);
                const int firstId = store.now.filters.begin()->first;
                if (step == "abort") {
                    store.fail(isClearing ? "delete exemption" : "add exempt6", 1);
                }
                store.fail(step, 1);
                check(keeper.setExemption(wanted) == ExemptionState::kUnknown, step.c_str(), __LINE__);
                VERIFY(keeper.exemptionState() == ExemptionState::kUnknown);
                VERIFY(keeper.installed() != nullptr);  // the exclusions are not in doubt
                VERIFY(keeper.setExemption(wanted) == done && store.filterNames() == after);
                VERIFY(store.now.filters.count(firstId) == 0);
                VERIFY(store.looseChanges == 0);

                // The same settings sent again settle it too, without losing the exclusions.
                start(keeper);
                VERIFY(keeper.setExemption(isClearing ? kThrone : FakeFilterStore::Exemption()) != ExemptionState::kUnknown);
                if (step == "abort") {
                    store.fail(isClearing ? "delete exemption" : "add exempt6", 1);
                }
                store.fail(step, 1);
                VERIFY(keeper.setExemption(wanted) == ExemptionState::kUnknown);
                VERIFY(keeper.enable(exclusiveRequest(1)) && store.filterNames() == after && keeper.exemptionState() == done);
            }
        }
    }
}

void testExemptionIsReadBack()
{
    FakeFilterStore store;
    FakeKeeper keeper(store);
    VERIFY(keeper.enable(exclusiveRequest(2)) && keeper.setExemption(kThrone) == ExemptionState::kApplied);
    // Missing after a build: the exclusions count as in place, the exemption does not.
    store.fail("read back exemption", 1);
    VERIFY(keeper.enable(exclusiveRequest(1)) && keeper.exemptionState() == ExemptionState::kUnknown);
    VERIFY(keeper.setExemption(kThrone) == ExemptionState::kApplied && store.filterNames() == kExempted);
    // Nobody asked in between: the same settings again do not take it for in place either.
    store.fail("read back exemption", 1);
    VERIFY(keeper.enable(exclusiveRequest(2)));
    int before = store.transactions;
    VERIFY(keeper.enable(exclusiveRequest(2)) && store.transactions == before + 1);
    VERIFY(keeper.enable(exclusiveRequest(2)) && store.transactions == before + 1);
    // The same after a change of the exemption alone, made by such a retry.
    store.fail("add exempt4", 1);
    VERIFY(keeper.enable(exclusiveRequest(1)));
    store.fail("read back exemption", 1);
    VERIFY(keeper.enable(exclusiveRequest(1)));
    before = store.transactions;
    VERIFY(keeper.enable(exclusiveRequest(1)) && store.transactions == before + 1 && store.filterNames() == kExempted);
    // Settling it ends in a commit that is not known: then the exclusions are not confirmed either.
    store.fail("read back exemption", 1);
    VERIFY(keeper.setExemption({}) == ExemptionState::kUnknown);
    store.fail("commit", 100);
    VERIFY(!keeper.enable(exclusiveRequest(1)) && keeper.isUnknown());
    store.fail("commit", 0);
    VERIFY(keeper.enable(exclusiveRequest(1)) && keeper.setExemption(kThrone) == ExemptionState::kApplied);
    // Settled in one call although the first build fails, and by the periodic retry if nobody asks.
    store.fail("read back exemption", 1);
    VERIFY(keeper.exemptionState() == ExemptionState::kUnknown);
    store.fail("add bind", 1);
    VERIFY(keeper.setExemption(kThrone) == ExemptionState::kApplied);
    store.fail("read back exemption", 1);
    VERIFY(keeper.exemptionState() == ExemptionState::kUnknown);
    keeper.retryPendingRemoval();
    VERIFY(keeper.exemptionState() == ExemptionState::kApplied && store.filterNames() == kExempted);
    // Taken out by someone else later on: noticed when asked, and built again.
    for (auto it = store.now.filters.begin(); it != store.now.filters.end(); ++it) {
        if (it->second == "exempt4 throne") {
            store.now.filters.erase(it);
            break;
        }
    }
    VERIFY(keeper.exemptionState() == ExemptionState::kUnknown);
    VERIFY(keeper.setExemption(kThrone) == ExemptionState::kApplied && store.filterNames() == kExempted);
}

void testExemptionAfterAFailedRemoval()
{
    FakeFilterStore store;
    FakeKeeper keeper(store);
    VERIFY(keeper.enable(exclusiveRequest(1)) && keeper.setExemption(kThrone) == ExemptionState::kApplied);
    store.fail("remove", 1);
    VERIFY(!keeper.disable() && store.filterNames() == kExempted);
    // The session is over; what is left is not reported as an exemption in place.
    VERIFY(keeper.exemptionState() == ExemptionState::kFailed);
    // Clearing removes it with the rest that should be gone.
    VERIFY(keeper.setExemption({}) == ExemptionState::kCleared && store.now == FakeFilterStore::Contents());
}

} // namespace

void testHealthCheckDecisions()
{
    using D = protection_report::HealthCheck::Decision;
    using protection_report::State;
    const ProtectionReport healthy = healthyReport("A");
    const protection_report::Wanted wanted = firewallWanted();

    protection_report::HealthCheck health;
    VERIFY(health.onReport("A", true, healthy, wanted, true) == D::kConfirmed);
    VERIFY(health.state() == State::kConfirmed);
    // No report: not confirmed (it never counts as confirmed), never restored over.
    VERIFY(health.onReport("A", false, healthy, wanted, true) == D::kNone);
    VERIFY(health.state() == State::kRestoring);

    // Same instance, permits gone (BFE restart): restored at the second check in a row.
    ProtectionReport lost = healthy;
    lost.areSplitTunnelPermitsInSync = false;
    protection_report::HealthCheck same;
    VERIFY(same.onReport("A", true, lost, wanted, true) == D::kNone);
    VERIFY(same.onReport("A", true, lost, wanted, true) == D::kRestore);
    // A transient one (a rebuild in progress) is not restored over.
    protection_report::HealthCheck transient;
    VERIFY(transient.onReport("A", true, lost, wanted, true) == D::kNone);
    VERIFY(transient.onReport("A", true, healthy, wanted, true) == D::kConfirmed);
    VERIFY(transient.onReport("A", true, lost, wanted, true) == D::kNone);

    // Another instance, or one keeping rules for the client: at once, even when its report looks healthy.
    protection_report::HealthCheck restarted;
    ProtectionReport b = healthyReport("B");
    VERIFY(restarted.onReport("A", true, b, wanted, true) == D::kRestore);
    ProtectionReport keeping = b;
    keeping.isKeepingForClient = true;
    VERIFY(restarted.onReport("", true, keeping, wanted, true) == D::kRestore);
    // The client is still starting: wait.
    VERIFY(restarted.onReport("A", true, b, wanted, false) == D::kNone);
    // Unknown firewall state: never restored over.
    ProtectionReport unknown = b;
    unknown.firewall = 2;
    VERIFY(restarted.onReport("A", true, unknown, wanted, true) == D::kNone);
}

// The reviewer's probe: 120 checks of a helper whose firewall step commits but whose report stays
// incomplete (a step after it failed). Before, every commit counted as success: 60 restores, never a
// warning. Now a committed restore confirms nothing by itself: the warning comes within the bound, and
// restores go on at a bounded rate.
void testCommittedRestoreWithIncompleteReportWarns()
{
    using D = protection_report::HealthCheck::Decision;
    using protection_report::State;
    const protection_report::Wanted wanted = firewallWanted();
    ProtectionReport incomplete = healthyReport("B");
    incomplete.areSplitTunnelPermitsInSync = false;

    protection_report::HealthCheck health;
    VERIFY(health.onReport("A", true, healthyReport("A"), wanted, true) == D::kConfirmed);
    int restores = 0;
    int checksToWarn = -1;
    for (int i = 0; i < 120; ++i) {
        if (health.onReport("A", true, incomplete, wanted, true) == D::kRestore) {
            ++restores;
            // Taken (committed) every time, report incomplete every time.
            int delay = health.onRestoreResult("B", true, true, incomplete, wanted);
            while (delay >= 0) {
                ++restores;
                delay = health.onRestoreResult("B", true, true, incomplete, wanted);
            }
        }
        VERIFY(health.state() != State::kConfirmed);
        if (checksToWarn < 0 && health.isNotConfirmed()) {
            checksToWarn = i + 1;
        }
    }
    VERIFY(checksToWarn > 0 && checksToWarn <= protection_report::kUnconfirmedChecksToWarn);
    VERIFY(health.isNotConfirmed() && health.state() == State::kNotConfirmed);
    // Four rounds at first, then one late restore every 12 checks: 4 + 4 * ~10.
    VERIFY(restores >= 4 && restores <= 4 + 4 * (120 / protection_report::kChecksBetweenLateRestores + 1));
    // Only a healthy report from that instance clears it.
    VERIFY(health.onReport("B", true, healthyReport("B"), wanted, true) == D::kConfirmed);
    VERIFY(!health.isNotConfirmed() && health.state() == State::kConfirmed);
}

// Unknown or missing reports: never confirmed, the warning after kUnconfirmedChecksToWarn checks (15 s).
void testUnknownReportsWarnWithinBound()
{
    using D = protection_report::HealthCheck::Decision;
    const protection_report::Wanted wanted = firewallWanted();
    protection_report::HealthCheck health;
    VERIFY(health.onReport("A", true, healthyReport("A"), wanted, true) == D::kConfirmed);
    ProtectionReport unreadable = healthyReport("A");
    unreadable.firewallRules = 2;
    for (int i = 0; i < protection_report::kUnconfirmedChecksToWarn - 1; ++i) {
        VERIFY(health.onReport("A", i % 2 == 0, unreadable, wanted, true) == D::kNone);
        VERIFY(!health.isNotConfirmed());
    }
    VERIFY(health.onReport("A", false, ProtectionReport(), wanted, true) == D::kNone);
    VERIFY(health.isNotConfirmed());
    // A restore that is not taken, or taken with a report of another instance, confirms nothing.
    protection_report::HealthCheck other;
    VERIFY(other.onRestoreResult("B", false, true, healthyReport("B"), wanted) >= 0);
    VERIFY(other.onRestoreResult("B", true, true, healthyReport("C"), wanted) >= 0);
    VERIFY(other.onRestoreResult("B", true, false, healthyReport("B"), wanted) >= 0);
    VERIFY(other.state() != protection_report::State::kConfirmed);
    VERIFY(other.onRestoreResult("B", true, true, healthyReport("B"), wanted) == -1);
    VERIFY(other.state() == protection_report::State::kConfirmed);
}

// What the client last sent, command by command: a report whose applied digest differs (the helper
// applied an older or another request, or the last one did not apply completely) is not healthy.
void testAppliedDigestsMustMatch()
{
    using protection_report::Verdict;
    protection_report::Wanted wanted = firewallWanted();
    wanted.digests.assign(protection_report::kStepCount, 0);
    wanted.digests[protection_report::kStepFirewall] = protection_report::stepDigest(10, "pars-new");
    ProtectionReport r = healthyReport("A");
    r.appliedDigests.assign(protection_report::kStepCount, 0);
    r.appliedDigests[protection_report::kStepFirewall] = protection_report::stepDigest(10, "pars-old");
    VERIFY(protection_report::classify(true, r, wanted) == Verdict::kIncomplete);
    r.appliedDigests[protection_report::kStepFirewall] = 0;  // the last one did not apply completely
    VERIFY(protection_report::classify(true, r, wanted) == Verdict::kIncomplete);
    r.appliedDigests.clear();  // an older helper: no digests
    VERIFY(protection_report::classify(true, r, wanted) == Verdict::kIncomplete);
    r.appliedDigests.assign(protection_report::kStepCount, 0);
    r.appliedDigests[protection_report::kStepFirewall] = protection_report::stepDigest(10, "pars-new");
    VERIFY(protection_report::classify(true, r, wanted) == Verdict::kHealthy);
    // The digest covers the command too, and is never 0.
    VERIFY(protection_report::stepDigest(10, "x") != protection_report::stepDigest(11, "x"));
    VERIFY(protection_report::stepDigest(0, "") != 0);
}

void testInstalledRuleChecks()
{
    using scoped_permits::RuleSetCheck;
    scoped_permits::InstalledRules rules;
    VERIFY(scoped_permits::classifyInstalledRules(rules) == RuleSetCheck::kUnknownSet);
    rules.isKnown = true;
    rules.defaultBlocks = 2;
    VERIFY(scoped_permits::classifyInstalledRules(rules) == RuleSetCheck::kVerified);
    rules.defaultBlocks = 1;  // only the sublayer and one block: not the firewall
    VERIFY(scoped_permits::classifyInstalledRules(rules) == RuleSetCheck::kMissing);
    rules.defaultBlocks = 2;
    rules.missing = 1;
    rules.unreadable = 1;
    VERIFY(scoped_permits::classifyInstalledRules(rules) == RuleSetCheck::kMissing);
    rules.missing = 0;
    VERIFY(scoped_permits::classifyInstalledRules(rules) == RuleSetCheck::kUnreadable);
    using protection_report::Check;
    VERIFY(protection_report::checkInstalledBlocks(false, false, 0) == Check::kAbsent);
    VERIFY(protection_report::checkInstalledBlocks(true, false, 5) == Check::kUnreadable);
    VERIFY(protection_report::checkInstalledBlocks(true, true, 0) == Check::kMissing);
    // A positive count never verifies a set (review round 2, R3): one surviving block says nothing about
    // the others. Only the recorded filter ids do (testRecordedFilterSetIsVerifiedExactly).
    VERIFY(protection_report::checkInstalledBlocks(true, true, 2) == Check::kUnknownSet);
}

// The reviewer's failed-restore scenario: a restart keeps the rules, the restore fails, the client is
// then found gone. Before, the watcher turned the firewall off whatever Always On said.
void testAlwaysOnGuardsAbsentClientAfterFailedRestore()
{
    using scoped_permits::BootSetting;
    using scoped_permits::ClientPresence;
    using scoped_permits::FirewallStatus;
    using Action = scoped_permits::PendingFirewallWork::Action;
    // Enabled (turned on by the client after the start decision): nothing is removed; the keep ends.
    {
        FakeHelperFirewallState helper;
        helper.isOnBootSaved = false;
        helper.run(helper.work.atStart(BootSetting::kDisabled, FirewallStatus::kOn, ClientPresence::kPresent));
        helper.work.keepForClient();  // the failed restore
        helper.isOnBootSaved = true;
        const auto action = helper.work.onPresenceChecked(ClientPresence::kAbsent, BootSetting::kEnabled);
        VERIFY(action == Action::kNone);
        helper.run(action);
        VERIFY(helper.isFirewallOn && helper.isBaselineIn && helper.isSessionRulesIn && helper.offAttempts == 0);
        VERIFY(!helper.work.isKeepingForClient() && !helper.work.isPending());
        for (int i = 0; i < 5; ++i) {
            helper.retry();
        }
        VERIFY(helper.isFirewallOn && helper.offAttempts == 0);
    }
    // Unreadable, or a write of it pending: nothing changes for as long as that lasts; the keep goes on.
    for (bool isWritePending : {false, true}) {
        FakeHelperFirewallState helper;
        helper.isOnBootSaved = false;
        helper.run(helper.work.atStart(BootSetting::kDisabled, FirewallStatus::kOn, ClientPresence::kPresent));
        const BootSetting setting = scoped_permits::effectiveBootSetting(
            isWritePending ? BootSetting::kDisabled : BootSetting::kUnreadable, isWritePending);
        VERIFY(setting == BootSetting::kUnreadable);
        for (int i = 0; i < 500; ++i) {
            const auto action = helper.work.onPresenceChecked(ClientPresence::kAbsent, setting);
            VERIFY(action == Action::kNone);
            helper.run(action);
        }
        VERIFY(helper.isFirewallOn && helper.isSessionRulesIn && helper.work.isKeepingForClient() && helper.offAttempts == 0);
        // Known disabled later: removed then.
        helper.run(helper.work.onPresenceChecked(ClientPresence::kAbsent, BootSetting::kDisabled));
        VERIFY(!helper.isFirewallOn && !helper.isSessionRulesIn);
    }
    // A removal decided without a client that failed, with Always On enabled before its retry: the
    // retry does not remove it.
    {
        FakeHelperFirewallState helper;
        helper.isOnBootSaved = false;
        helper.run(helper.work.atStart(BootSetting::kDisabled, FirewallStatus::kOn, ClientPresence::kPresent));
        helper.failNextOffs = 1;
        helper.run(helper.work.onPresenceChecked(ClientPresence::kAbsent, BootSetting::kDisabled));
        VERIFY(helper.isFirewallOn && helper.work.isPending());
        VERIFY(helper.work.retry(BootSetting::kUnreadable, FirewallStatus::kOn) == Action::kNone);
        helper.isOnBootSaved = true;
        helper.retry();
        VERIFY(helper.isFirewallOn && helper.isBaselineIn && helper.isSessionRulesIn && helper.offAttempts == 1);
        VERIFY(!helper.work.isPending());
    }
    // The client's own firewallOff is not an absence decision: Always On does not hold it back here
    // (the client's request, as before).
    {
        FakeHelperFirewallState helper;
        helper.isOnBootSaved = false;
        helper.run(helper.work.atStart(BootSetting::kDisabled, FirewallStatus::kOn, ClientPresence::kPresent));
        helper.failNextOffs = 1;
        helper.clientOff();
        VERIFY(helper.work.retry(BootSetting::kEnabled, FirewallStatus::kOn) == Action::kTurnOff);
    }
}

void testOwnerBoundPresence()
{
    using scoped_permits::ClientPresence;
    using scoped_permits::ImagePathCheck;
    using scoped_permits::OwnerCheck;
    using scoped_permits::OwnerProcess;
    using scoped_permits::classifyOwner;
    // A process walk that stopped on an error is not complete (unknown, never "no client").
    VERIFY(scoped_permits::isProcessWalkComplete(true));
    VERIFY(!scoped_permits::isProcessWalkComplete(false));
    VERIFY(scoped_permits::classifyClientPresence(scoped_permits::isProcessWalkComplete(false), {}) == ClientPresence::kUnknown);
    VERIFY(classifyOwner(false, {}) == OwnerCheck::kNoRecord);
    VERIFY(classifyOwner(true, {false, true, false, false, false, ImagePathCheck::kOther}) == OwnerCheck::kGone);
    VERIFY(classifyOwner(true, {false, false, false, false, false, ImagePathCheck::kOther}) == OwnerCheck::kUnreadable);
    VERIFY(classifyOwner(true, {true, false, false, false, false, ImagePathCheck::kMatches}) == OwnerCheck::kUnreadable);
    // The id reused by another process, or the owner exited: gone, even if a new client runs.
    VERIFY(classifyOwner(true, {true, false, true, false, true, ImagePathCheck::kMatches}) == OwnerCheck::kGone);
    VERIFY(classifyOwner(true, {true, false, true, true, false, ImagePathCheck::kMatches}) == OwnerCheck::kGone);
    VERIFY(classifyOwner(true, {true, false, true, true, true, ImagePathCheck::kUnreadable}) == OwnerCheck::kUnreadable);
    VERIFY(classifyOwner(true, {true, false, true, true, true, ImagePathCheck::kOther}) == OwnerCheck::kGone);
    VERIFY(classifyOwner(true, {true, false, true, true, true, ImagePathCheck::kMatches}) == OwnerCheck::kAlive);
    VERIFY(scoped_permits::ownerPresence(OwnerCheck::kGone, ClientPresence::kPresent) == ClientPresence::kAbsent);
    VERIFY(scoped_permits::ownerPresence(OwnerCheck::kUnreadable, ClientPresence::kAbsent) == ClientPresence::kUnknown);
    VERIFY(scoped_permits::ownerPresence(OwnerCheck::kAlive, ClientPresence::kAbsent) == ClientPresence::kPresent);
    VERIFY(scoped_permits::ownerPresence(OwnerCheck::kNoRecord, ClientPresence::kUnknown) == ClientPresence::kUnknown);
}

// -firewall_off exits right after: success only with every part removed now.
void testFirewallOffReportsEveryPart()
{
    VERIFY(scoped_permits::isFirewallOffComplete(true, true, true, true, true));
    VERIFY(!scoped_permits::isFirewallOffComplete(false, true, true, true, true));
    VERIFY(!scoped_permits::isFirewallOffComplete(true, false, true, true, true));
    VERIFY(!scoped_permits::isFirewallOffComplete(true, true, false, true, true));
    VERIFY(!scoped_permits::isFirewallOffComplete(true, true, true, false, true));  // the baseline stayed
    VERIFY(!scoped_permits::isFirewallOffComplete(true, true, true, true, false));  // a callout stayed
}

void testRecordedRouteLookupErrorsKeepTheRecord()
{
    using scoped_permits::RecordedRouteAction;
    using scoped_permits::RecordedRouteLookup;
    VERIFY(scoped_permits::planRecordedRoute(RecordedRouteLookup::kSameRoute) == RecordedRouteAction::kAdopt);
    VERIFY(scoped_permits::planRecordedRoute(RecordedRouteLookup::kOtherRoute) == RecordedRouteAction::kForget);
    VERIFY(scoped_permits::planRecordedRoute(RecordedRouteLookup::kGone) == RecordedRouteAction::kForget);
    // Before: forgotten on any error, leaving a route this helper created that it never removes.
    VERIFY(scoped_permits::planRecordedRoute(RecordedRouteLookup::kFailed) == RecordedRouteAction::kRetry);
    VERIFY(scoped_permits::kMaxConsecutiveLedgerErrors > 0 && scoped_permits::kMaxConsecutiveLedgerErrors < 100);
}

// A restore whose split tunneling (or connect status) step fails: the firewall is not rebuilt (its
// permits would be missing); the rules kept stay, so does the keep.
void testRestoreAbortsBeforeFirewallOnFailedPrerequisite()
{
    using S = scoped_permits::RestoreStep;
    for (S failing : {S::kConnectStatus, S::kSplitTunnel}) {
        scoped_permits::RestoreProgress progress(true);
        progress.onStep(S::kAlwaysOn, true);
        progress.onStep(S::kConnectStatus, failing != S::kConnectStatus);
        progress.onStep(S::kSplitTunnel, failing != S::kSplitTunnel);
        VERIFY(!progress.shouldRunFirewall());
        progress.onStep(S::kFirewall, false);  // not run
        const auto outcome = progress.outcome();
        VERIFY(!outcome.endsKeep && !outcome.isComplete);
    }
    // Always On's registry write failing does not change what the firewall is built from.
    scoped_permits::RestoreProgress alwaysOn(true);
    alwaysOn.onStep(S::kAlwaysOn, false);
    alwaysOn.onStep(S::kConnectStatus, true);
    alwaysOn.onStep(S::kSplitTunnel, true);
    VERIFY(alwaysOn.shouldRunFirewall());
    alwaysOn.onStep(S::kFirewall, true);
    VERIFY(alwaysOn.outcome().endsKeep && !alwaysOn.outcome().isComplete);
    // The firewall commits, a later step fails: the keep ends (the rules are this client's), the
    // restore is reported incomplete for the client to repair.
    scoped_permits::RestoreProgress later(true);
    later.onStep(S::kSplitTunnel, true);
    later.onStep(S::kFirewall, true);
    later.onStep(S::kSessionDns, false);
    VERIFY(later.outcome().endsKeep && !later.outcome().isComplete);
    // The firewall step itself fails (requireComplete aborted it): nothing replaced.
    scoped_permits::RestoreProgress aborted(true);
    aborted.onStep(S::kSplitTunnel, true);
    aborted.onStep(S::kFirewall, false);
    VERIFY(!aborted.outcome().endsKeep);
    scoped_permits::RestoreProgress all(true);
    for (S step : {S::kAlwaysOn, S::kConnectStatus, S::kSplitTunnel, S::kFirewall, S::kSessionDns, S::kIpv6}) {
        all.onStep(step, true);
    }
    VERIFY(all.outcome().endsKeep && all.outcome().isComplete);
}

void testRestoreWithoutFirewallStepKeepsFirewall()
{
    using S = scoped_permits::RestoreStep;
    // The client sent no firewall command: none is restored (an empty history is no request to turn
    // the kept firewall off); the other steps are.
    scoped_permits::RestoreProgress empty(false);
    VERIFY(empty.outcome().endsKeep && empty.outcome().isComplete);
    scoped_permits::RestoreProgress progress(false);
    progress.onStep(S::kConnectStatus, true);
    progress.onStep(S::kIpv6, true);
    VERIFY(progress.outcome().endsKeep && progress.outcome().isComplete);
}

// HelperBackend_win's gate on a reopened pipe.
void testInstanceGateRefusesStaleCommands()
{
    using protection_report::CommandClass;
    protection_report::InstanceGate gate;
    gate.onRestored("A");
    VERIFY(gate.allows(CommandClass::kMutating));
    gate.onReconnected();
    // Before the probe: only queries and the restore.
    VERIFY(gate.isProbeDue());
    VERIFY(!gate.allows(CommandClass::kMutating));
    VERIFY(!gate.allows(CommandClass::kFirewallOff));
    VERIFY(gate.allows(CommandClass::kQuery) && gate.allows(CommandClass::kRestore));
    // No answer: still due.
    gate.onProbed(false, "", false);
    VERIFY(gate.isProbeDue() && !gate.allows(CommandClass::kMutating));
    // The same instance (only the pipe broke): commands go again.
    gate.onProbed(true, "A", false);
    VERIFY(!gate.isProbeDue() && gate.allows(CommandClass::kMutating));
    // Another instance: refused until this client's state is restored into it.
    gate.onReconnected();
    gate.onProbed(true, "B", false);
    VERIFY(gate.isRestoreRequired());
    VERIFY(!gate.allows(CommandClass::kMutating) && !gate.allows(CommandClass::kFirewallOff));
    gate.onRestored("B");
    VERIFY(gate.allows(CommandClass::kMutating));
    // The same id, but keeping rules for a client: a restore first as well.
    gate.onReconnected();
    gate.onProbed(true, "B", true);
    VERIFY(!gate.allows(CommandClass::kMutating));
}

void testGoneTunnelIsReplayedDisconnected()
{
    VERIFY(protection_report::shouldReplayAsDisconnected(true, false, false));
    VERIFY(protection_report::shouldReplayAsDisconnected(true, true, false));
    VERIFY(!protection_report::shouldReplayAsDisconnected(true, true, true));
    VERIFY(!protection_report::shouldReplayAsDisconnected(false, false, false));
}


// Review round 2, R1: a session clean-up that failed belongs to the session that ended. A new client
// session (firewallOn), a restore, Always On or a client present cancels it; an unknown presence or an
// unreadable setting only defers it. Never a turn-off or a baseline removal under a new session.
void testOldCleanupNeverRemovesNewSessionsProtection()
{
    using B = scoped_permits::BootSetting;
    using C = scoped_permits::ClientPresence;
    // (a) The reviewer's case: the clean-up fails, a new session starts, the retry comes with Always
    // On and a client present.
    FakeHelperFirewallState a;
    a.failNextSessionCleanups = 1;
    a.start(false);
    VERIFY(a.isSessionRulesIn);  // failed: due again
    a.clientOn();
    VERIFY(!a.work.isSessionCleanupDue());
    a.run(a.work.retry(B::kEnabled, a.readStatus(), C::kPresent));
    VERIFY(a.isFirewallOn && a.isBaselineIn && !a.hasLeaked);
    // Without a new firewallOn: a present client (or Always On) cancels it as well.
    FakeHelperFirewallState a2;
    a2.failNextSessionCleanups = 1;
    a2.start(false);
    a2.isFirewallOn = true;
    a2.isBaselineIn = true;
    a2.run(a2.work.retry(B::kDisabled, a2.readStatus(), C::kPresent));
    VERIFY(a2.isBaselineIn && !a2.work.isSessionCleanupDue());
    FakeHelperFirewallState a3;
    a3.failNextSessionCleanups = 1;
    a3.start(false);
    a3.isBaselineIn = true;
    a3.run(a3.work.retry(B::kEnabled, a3.readStatus(), C::kAbsent));
    VERIFY(a3.isBaselineIn && !a3.work.isSessionCleanupDue());
    // Unknown presence or an unreadable setting: deferred, nothing removed, still due.
    FakeHelperFirewallState a4;
    a4.failNextSessionCleanups = 1;
    a4.start(false);
    a4.isBaselineIn = true;
    a4.run(a4.work.retry(B::kDisabled, a4.readStatus(), C::kUnknown));
    VERIFY(a4.isBaselineIn && a4.work.isSessionCleanupDue());
    a4.run(a4.work.retry(B::kUnreadable, a4.readStatus(), C::kAbsent));
    VERIFY(a4.isBaselineIn && a4.work.isSessionCleanupDue());
    // Disabled and absent (re-checked now): the clean-up of the ended session goes ahead.
    a4.run(a4.work.retry(B::kDisabled, a4.readStatus(), C::kAbsent));
    VERIFY(!a4.isSessionRulesIn && !a4.work.isSessionCleanupDue());
    // A restore taken for a new client supersedes it too.
    FakeHelperFirewallState a5;
    a5.failNextSessionCleanups = 1;
    a5.start(false);
    a5.work.onRestored();
    VERIFY(!a5.work.isSessionCleanupDue());

    // (b) A failed absence turn-off, retried with a client present: adopted, not turned off.
    FakeHelperFirewallState b;
    b.failNextOffs = 1;
    b.start(false);
    VERIFY(b.isFirewallOn && b.work.isPending());
    b.run(b.work.retry(B::kDisabled, b.readStatus(), C::kPresent));
    VERIFY(b.isFirewallOn && b.isBaselineIn && b.offAttempts == 1 && !b.work.isPending());
    // Unknown presence: deferred, no second turn-off.
    FakeHelperFirewallState b2;
    b2.failNextOffs = 1;
    b2.start(false);
    b2.run(b2.work.retry(B::kDisabled, b2.readStatus(), C::kUnknown));
    VERIFY(b2.isFirewallOn && b2.offAttempts == 1 && b2.work.isPending());
    // Always On now saved: adopted.
    b2.run(b2.work.retry(B::kEnabled, b2.readStatus(), C::kAbsent));
    VERIFY(b2.isFirewallOn && b2.offAttempts == 1 && !b2.work.isPending());
    // Still disabled and absent: the turn-off is retried.
    FakeHelperFirewallState b3;
    b3.failNextOffs = 1;
    b3.start(false);
    b3.run(b3.work.retry(B::kDisabled, b3.readStatus(), C::kAbsent));
    VERIFY(!b3.isFirewallOn && b3.offAttempts == 2);
    // A restore cancels a pending absence turn-off.
    FakeHelperFirewallState b4;
    b4.failNextOffs = 1;
    b4.start(false);
    b4.work.onRestored();
    b4.retry();
    VERIFY(b4.isFirewallOn && b4.offAttempts == 1);
    // The user's own firewallOff still turns it off (and clears an old clean-up first).
    FakeHelperFirewallState u;
    u.failNextSessionCleanups = 1;
    u.start(false);
    u.clientOn();
    u.clientOff();
    VERIFY(!u.isFirewallOn && !u.isBaselineIn);
}

// Review round 2, R2: what a restore replays for the session DNS filter. An ignored disable from a late
// connector, a disable or enable refused by the gate, and a deliberate handover.
void testIgnoredDnsDisableIsNeverReplayed()
{
    using O = DnsLeakFilterOwner;
    // The engine holds the filter (proxied session); a connector's late release is ignored.
    protection_report::SessionDnsIntent intent;
    VERIFY(intent.onEnable(O::kProxiedSession));
    VERIFY(!intent.onDisable(O::kConnection));  // not recorded: the replay keeps the engine's filter
    VERIFY(intent.ownership().hasOwner() && intent.ownership().owner() == O::kProxiedSession);
    // A fresh helper, then the replay: its own ownership accepts the replayed enable, and nothing
    // releases it (the late disable was never recorded).
    DnsLeakFilterOwnership freshHelper;
    VERIFY(freshHelper.acceptEnable(intent.ownership().owner()));
    VERIFY(freshHelper.owner() == O::kProxiedSession);
    VERIFY(!freshHelper.acceptDisable(O::kConnection));
    // A connector's enable while the engine holds it: refused, not recorded.
    VERIFY(!intent.onEnable(O::kConnection));
    VERIFY(intent.ownership().owner() == O::kProxiedSession);
    // Refused by the gate (no answer): recorded by the same rule, whatever the helper answered. The
    // engine's own release is recorded (it is the owner's).
    VERIFY(intent.onDisable(O::kProxiedSession));
    VERIFY(!intent.ownership().hasOwner());
    // A deliberate handover: the connector takes it, then the engine claims it back.
    VERIFY(intent.onEnable(O::kConnection));
    VERIFY(intent.ownership().owner() == O::kConnection);
    VERIFY(intent.onEnable(O::kProxiedSession));
    VERIFY(!intent.onDisable(O::kConnection));
    VERIFY(intent.ownership().owner() == O::kProxiedSession);
}

// Review round 2, R3: the session DNS filter and the IPv6 block are verified filter by filter, by the
// ids the last committed rebuild recorded.
void testRecordedFilterSetIsVerifiedExactly()
{
    using protection_report::Check;
    using protection_report::RecordedRuleSet;
    // A proxy-mode plan with several targets (each block rule: an outbound and an inbound filter).
    const auto rules = scoped_permits::dnsFilterRules({}, {}, true, 0);
    size_t blockRules = 0;
    for (const auto &rule : rules) {
        blockRules += scoped_permits::isBlockRule(rule) ? 1 : 0;
    }
    VERIFY(blockRules > 1);
    RecordedRuleSet whole;
    whole.isExpected = true;
    whole.isKnown = true;
    whole.requiredBlockRules = blockRules;
    whole.blockRuleIds.assign(blockRules, protection_report::kFiltersPerBlockRule);
    VERIFY(protection_report::checkRecordedRuleSet(whole) == Check::kVerified);
    // The outbound block of one target gone, its inbound one still there.
    RecordedRuleSet outboundGone = whole;
    outboundGone.missing = 1;
    VERIFY(protection_report::checkRecordedRuleSet(outboundGone) == Check::kMissing);
    // One target never recorded (or one direction of it).
    RecordedRuleSet targetMissing = whole;
    targetMissing.blockRuleIds.pop_back();
    VERIFY(protection_report::checkRecordedRuleSet(targetMissing) == Check::kMissing);
    RecordedRuleSet oneDirection = whole;
    oneDirection.blockRuleIds.back() = 1;
    VERIFY(protection_report::checkRecordedRuleSet(oneDirection) == Check::kMissing);
    // IPv6: the default block missing (both its filters), another block (split tunnel) surviving.
    RecordedRuleSet ipv6;
    ipv6.isExpected = true;
    ipv6.isKnown = true;
    ipv6.requiredBlockRules = 1;
    ipv6.blockRuleIds = {protection_report::kFiltersPerBlockRule};
    VERIFY(protection_report::checkRecordedRuleSet(ipv6) == Check::kVerified);
    ipv6.missing = 2;
    VERIFY(protection_report::checkRecordedRuleSet(ipv6) == Check::kMissing);
    // A lookup that failed (not "not found"): unreadable, not verified.
    RecordedRuleSet unreadable = whole;
    unreadable.unreadable = 1;
    VERIFY(protection_report::checkRecordedRuleSet(unreadable) == Check::kUnreadable);
    // A known empty plan (zero targets) is verified; a set this instance did not build is unknown.
    RecordedRuleSet empty;
    empty.isExpected = true;
    empty.isKnown = true;
    VERIFY(protection_report::checkRecordedRuleSet(empty) == Check::kVerified);
    RecordedRuleSet inherited;
    inherited.isExpected = true;
    VERIFY(protection_report::checkRecordedRuleSet(inherited) == Check::kUnknownSet);
    RecordedRuleSet notExpected;
    VERIFY(protection_report::checkRecordedRuleSet(notExpected) == Check::kAbsent);
}

// Review round 2, R4: an excluded program that exists but could not be identified fails the split
// tunnel step, so a restore does not rebuild the firewall from it (the kept rules stay).
void testUnresolvedExclusionFailsSplitStep()
{
    VERIFY(scoped_permits::isSplitStepApplied(true, true, true));
    VERIFY(!scoped_permits::isSplitStepApplied(true, true, false));
    VERIFY(!scoped_permits::isSplitStepApplied(false, true, true));
    VERIFY(scoped_permits::isSplitStepApplied(true, false, false));  // split tunneling off: no permits
    // With the split step failed, the restore's firewall step is not run: the retained rules stay.
    using S = scoped_permits::RestoreStep;
    scoped_permits::RestoreProgress progress(true);
    progress.onStep(S::kSplitTunnel, scoped_permits::isSplitStepApplied(true, true, false));
    VERIFY(!progress.shouldRunFirewall());
}

// Review round 2, R4: the tunnel lost with a restart is reconnected only once the restore is confirmed
// (a complete, current, same-instance report), once; a disconnect cancels it.
void testReconnectWaitsForConfirmedRestore()
{
    using protection_report::State;
    protection_report::ReconnectAfterRestore r;
    VERIFY(!r.onState(State::kConfirmed));  // nothing pending
    r.onTunnelGone();
    VERIFY(!r.onState(State::kRestoring));  // the restore was taken, not confirmed
    VERIFY(!r.onState(State::kNotConfirmed));
    VERIFY(r.onState(State::kConfirmed));
    VERIFY(!r.onState(State::kConfirmed));  // once
    r.onTunnelGone();
    r.cancel();
    VERIFY(!r.onState(State::kConfirmed));
    // HealthCheck confirms only from a current report of the same instance: a taken restore whose
    // report is incomplete, malformed or from another instance keeps the reconnect waiting.
    protection_report::Wanted w;
    ProtectionReport incomplete;
    incomplete.instanceId = "B";
    protection_report::HealthCheck h;
    h.onConnectionLost();
    VERIFY(h.state() == State::kRestoring);
    r.onTunnelGone();
    h.onRestoreResult("B", true, true, incomplete, w);
    VERIFY(!r.onState(h.state()));
    h.onRestoreResult("B", true, false, ProtectionReport(), w);  // malformed
    VERIFY(!r.onState(h.state()));
}

// Review round 2, R5: the first connection's handshake, and a reconnect before any instance was known.
void testFirstHandshakeEstablishesTheInstance()
{
    using protection_report::CommandClass;
    // The reviewer's case: a reconnect and a probe before any restore or first report.
    protection_report::InstanceGate never;
    never.onReconnected();
    never.onProbed(true, "B", false);
    VERIFY(!never.allows(CommandClass::kMutating));
    VERIFY(never.isRestoreRequired());
    // The first connection: nothing but the probe goes before its answer; the instance it finds is
    // this client's.
    protection_report::InstanceGate first;
    first.onFirstConnection();
    VERIFY(!first.allows(CommandClass::kMutating) && first.allows(CommandClass::kQuery));
    first.onProbed(false, "", false);  // no answer: still due
    VERIFY(!first.allows(CommandClass::kMutating));
    first.onProbed(true, "A", false);
    VERIFY(first.allows(CommandClass::kMutating) && first.restoredInstanceId() == "A");
    // A later reconnect to another instance needs a restore.
    first.onReconnected();
    first.onProbed(true, "B", false);
    VERIFY(!first.allows(CommandClass::kMutating));
    // The first connection's instance keeping rules for a client: restore first.
    protection_report::InstanceGate keeping;
    keeping.onFirstConnection();
    keeping.onProbed(true, "A", true);
    VERIFY(!keeping.allows(CommandClass::kMutating) && keeping.restoredInstanceId().empty());
    // The pipe broke before the first answer: the reconnect cannot tell, restore first.
    protection_report::InstanceGate broke;
    broke.onFirstConnection();
    broke.onReconnected();
    broke.onProbed(true, "A", false);
    VERIFY(!broke.allows(CommandClass::kMutating));
}

// Review round 2, R7: recovery reports exactly what was removed. A failure to remove only the first
// version's baseline, or a sublayer delete that fails, is a failure; emergency recovery
// (--firewall-off) needs every part removed and every sublayer confirmed gone.
void testRecoveryReportsEveryRemovalFailure()
{
    VERIFY(scoped_permits::isBaselineRemovalComplete(true, true));
    VERIFY(!scoped_permits::isBaselineRemovalComplete(false, true));  // legacy only
    VERIFY(!scoped_permits::isBaselineRemovalComplete(true, false));
    VERIFY(scoped_permits::isSublayerDeleteDone(true, false));
    VERIFY(scoped_permits::isSublayerDeleteDone(false, true));
    VERIFY(!scoped_permits::isSublayerDeleteDone(false, false));
    // The legacy failure reaches the firewall-off summary as a failed baseline removal.
    const bool isBaselineRemoved = scoped_permits::isBaselineRemovalComplete(false, true);
    VERIFY(!scoped_permits::isFirewallOffComplete(true, true, true, isBaselineRemoved, true));
    VERIFY(scoped_permits::isFirewallOffComplete(true, true, true, true, true));
}

// Review round 2, R5: the display escalates on a wall-clock deadline of its own, whether or not a
// check or a report arrives (the engine's thread may block on the pipe for 30 s); only a confirmation
// clears it. And the stale claims are replaced, not prefixed.
void testUnconfirmedDisplayHasItsOwnDeadline()
{
    using protection_report::State;
    protection_report::ProtectionDisplay d;
    VERIFY(d.shown() == State::kConfirmed && d.msToDeadline(0) == -1);
    d.onEngineState(static_cast<int>(State::kRestoring), 1000);  // the pipe was lost
    VERIFY(d.shown() == State::kRestoring);
    VERIFY(d.msToDeadline(1000) == protection_report::kNotConfirmedAfterMs);
    d.onTick(1000 + protection_report::kNotConfirmedAfterMs - 1);
    VERIFY(d.shown() == State::kRestoring);
    d.onTick(1000 + protection_report::kNotConfirmedAfterMs);  // no engine update meanwhile
    VERIFY(d.shown() == State::kNotConfirmed && d.msToDeadline(20000) == -1);
    d.onEngineState(static_cast<int>(State::kRestoring), 20000);  // stays not confirmed
    VERIFY(d.shown() == State::kNotConfirmed);
    d.onEngineState(static_cast<int>(State::kConfirmed), 21000);
    VERIFY(d.shown() == State::kConfirmed);
    // A second loss starts its own deadline.
    d.onEngineState(static_cast<int>(State::kRestoring), 30000);
    VERIFY(d.msToDeadline(30000) == protection_report::kNotConfirmedAfterMs);
    // The engine marks a lost pipe at once.
    protection_report::HealthCheck h;
    VERIFY(h.state() == State::kConfirmed);
    h.onConnectionLost();
    VERIFY(h.state() == State::kRestoring);
    VERIFY(protection_report::unconfirmedStatusText(0) == nullptr);
    VERIFY(protection_report::unconfirmedStatusText(1) != nullptr);
    VERIFY(protection_report::unconfirmedStatusText(2) != nullptr);
}


// Review round 3, A: a user's firewall off while the restore keeps failing on an excluded program that
// cannot be identified. Refused before the restore, recorded, carried by the restore to the current
// instance, where a removal runs whatever the split step returned and ends the keep. The client claims
// "off" only once removed, or once a confirmed report finds the firewall gone.
void testUserFirewallOffIsNotTrappedByUnresolvedExclusion()
{
    using protection_report::CommandClass;
    using protection_report::FirewallOffConfirmation;
    using protection_report::FirewallOffResult;
    using S = scoped_permits::RestoreStep;
    protection_report::InstanceGate gate;
    gate.onFirstConnection();
    gate.onProbed(true, "A", false);
    gate.onReconnected();
    gate.onProbed(true, "B", true);  // B keeps the rules for this client
    // The direct off is refused before the restore (a stale off or a reset cache must not remove what
    // B kept); its empty answer is "not sent", never "removed".
    VERIFY(!gate.allows(CommandClass::kFirewallOff));
    VERIFY(protection_report::firewallOffResult(false, false) == FirewallOffResult::kNotSent);
    FirewallOffConfirmation offClaim;
    VERIFY(!offClaim.onRequested(FirewallOffResult::kNotSent));  // reported on, not off
    // The restore carries it: the split step fails, the removal still runs and ends the keep.
    scoped_permits::RestoreProgress progress(true);
    progress.onStep(S::kSplitTunnel, scoped_permits::isSplitStepApplied(true, true, false));
    VERIFY(!progress.shouldRunFirewall(false));  // a firewallOn would not run: the kept rules stay
    VERIFY(progress.shouldRunFirewall(true));
    FakeHelperFirewallState helper;  // the firewall and its baseline in place, kept for the client
    helper.clientOff();              // the replayed firewallOff, through its handler
    progress.onStep(S::kFirewall, !helper.work.isPending());
    VERIFY(!helper.isFirewallOn && !helper.isBaselineIn);
    VERIFY(progress.outcome().endsKeep);
    VERIFY(gate.onRestored("B") && gate.allows(CommandClass::kMutating));
    // Claimed off only from a confirmed report that finds it absent, while off is still wanted.
    // (Review round 4: from the report's own firewall fields, testFreshOffReportConfirmsRemovalOnce.)
    VERIFY(!offClaim.onReport(false, true));  // not verified yet: next poll
    VERIFY(offClaim.onReport(true, true));
    VERIFY(!offClaim.onReport(true, true));  // once
    // A removal the helper could not complete (pending, it retries): not claimed either.
    VERIFY(protection_report::firewallOffResult(true, false) == FirewallOffResult::kPending);
    FirewallOffConfirmation pending;
    VERIFY(!pending.onRequested(FirewallOffResult::kPending));
    VERIFY(!pending.onReport(false, true));
    // Turned on again meanwhile: nothing is claimed later.
    VERIFY(!pending.onReport(true, false));
    VERIFY(!pending.isAwaiting() && !pending.onReport(true, true));
    // Removed: claimed at once.
    FirewallOffConfirmation removed;
    VERIFY(protection_report::firewallOffResult(true, true) == FirewallOffResult::kRemoved);
    VERIFY(removed.onRequested(FirewallOffResult::kRemoved));
}

// Review round 3, B: an attempt the connection manager starts on its own (the connector exited) waits
// while the recovery is outstanding, before and after a partial restore, and starts once on a confirmed
// report, even with no dialed connector left. A disconnect cancels it; a user's request is not held.
void testOrdinaryRedialWaitsForRecovery()
{
    using protection_report::State;
    protection_report::HealthCheck health;
    protection_report::DeferredAttempt held;
    protection_report::ReconnectAfterRestore explicitReconnect;
    // Before the restore: the pipe lost, the connector exits, its redial waits.
    health.onConnectionLost();
    VERIFY(!held.onAttempt(protection_report::shouldDeferAutomaticAttempt(true, true, true, health.state())));
    VERIFY(held.isDeferred());
    // After a partial restore (firewall committed, IPv6 still pending): still waiting.
    protection_report::Wanted w;
    w.isFirewallOn = w.isIpv6Blocked = true;
    ProtectionReport partial;
    partial.instanceId = "B";
    partial.firewall = 0;
    partial.isDnsBaselineInPlace = partial.areSplitTunnelPermitsInSync = true;
    health.onRestoreResult("B", true, true, partial, w);
    VERIFY(health.state() != State::kConfirmed);
    explicitReconnect.onTunnelGone();
    VERIFY(protection_report::shouldDeferAutomaticAttempt(true, false, false, health.state()));
    VERIFY(!held.takeResume(false));
    VERIFY(!explicitReconnect.onState(health.state()));
    // A redial attempted again meanwhile (a timer) still waits.
    VERIFY(!held.onAttempt(protection_report::shouldDeferAutomaticAttempt(true, false, false, health.state())));
    // A user's connect request is not held by this.
    VERIFY(!protection_report::shouldDeferAutomaticAttempt(false, true, true, State::kRestoring));
    // Confirmed: the held attempt starts once (the engine then drops the explicit reconnect).
    VERIFY(!protection_report::shouldDeferAutomaticAttempt(true, false, false, State::kConfirmed));
    VERIFY(held.takeResume(true));
    VERIFY(!held.takeResume(true));
    // A disconnect cancels a held attempt.
    protection_report::DeferredAttempt cancelled;
    cancelled.onAttempt(true);
    cancelled.cancel();
    VERIFY(!cancelled.takeResume(true));
    // Normal operation (confirmed, the helper reachable): never held.
    protection_report::DeferredAttempt normal;
    VERIFY(normal.onAttempt(protection_report::shouldDeferAutomaticAttempt(true, false, false, State::kConfirmed)));
}

// Phase 2.1 F1 (R1a, R6a, R6b): the helper's graceful stop closes the client pipe, then ends OpenVPN.
// Both orders, for a connected, connecting or reconnecting session: the session is held (not redialed
// into a missing helper, not ended), and resumed once after the confirmed restore.
void testHelperRestartHoldsTheSessionUntilRestored()
{
    using namespace protection_report;
    // The engine's probe at the tunnel loss: a helper that does not answer starts its recovery, once.
    VERIFY(shouldStartHelperRecoveryAfterTunnelLoss(false, false, false));
    VERIFY(!shouldStartHelperRecoveryAfterTunnelLoss(false, false, true));   // answers: an ordinary tunnel loss
    VERIFY(!shouldStartHelperRecoveryAfterTunnelLoss(false, true, false));   // already being recovered
    VERIFY(!shouldStartHelperRecoveryAfterTunnelLoss(true, false, false));   // shutting down
    // "Restarting": the pipe lost, or a new instance whose restore is still required; not merely an
    // unconfirmed protection state (that keeps its own handling).
    VERIFY(isHelperRestarting(true, false));
    VERIFY(isHelperRestarting(false, true));
    VERIFY(!isHelperRestarting(false, false));
    // Every active state is held; a stop that was requested is not this case.
    VERIFY(shouldHoldSessionAfterTunnelLoss(true, true));
    VERIFY(!shouldHoldSessionAfterTunnelLoss(true, false));
    VERIFY(!shouldHoldSessionAfterTunnelLoss(false, true));
    // The gate refused an automatic attempt because the helper is gone: held. A user's own request
    // is not held (it fails and is reported, as before).
    VERIFY(shouldHoldAfterGateRefusal(true, true));
    VERIFY(!shouldHoldAfterGateRefusal(false, true));
    VERIFY(!shouldHoldAfterGateRefusal(true, false));

    // Order 1: the tunnel loss first (R1a). The probe finds the helper gone and the recovery starts
    // before the redial is decided, so the redial is held.
    {
        HealthCheck health;
        bool isLost = false;
        const bool doesAnswer = false;
        if (shouldStartHelperRecoveryAfterTunnelLoss(false, isLost, doesAnswer)) {
            isLost = true;
            health.onConnectionLost();
        }
        VERIFY(shouldHoldSessionAfterTunnelLoss(true, isHelperRestarting(isLost, false)));
        DeferredAttempt held;
        VERIFY(!held.onAttempt(shouldDeferAutomaticAttempt(true, isLost, false, health.state())));
        // The new instance answers; its restore is required, then confirmed.
        isLost = false;
        VERIFY(!held.takeResume(!shouldDeferAutomaticAttempt(true, isLost, true, health.state())));
        VERIFY(held.takeResume(!shouldDeferAutomaticAttempt(true, false, false, State::kConfirmed)));
        VERIFY(!held.takeResume(true));  // exactly once
    }
    // Order 2: the helper loss first (a failed command noticed it). The probe is not repeated; the
    // tunnel loss of a connecting session (R6a, or a switch: R6b) is held the same way.
    {
        const bool isLost = true;
        VERIFY(!shouldStartHelperRecoveryAfterTunnelLoss(false, isLost, false));
        VERIFY(shouldHoldSessionAfterTunnelLoss(true, isHelperRestarting(isLost, false)));
        DeferredAttempt held;
        VERIFY(!held.onAttempt(shouldDeferAutomaticAttempt(true, isLost, false, State::kRestoring)));
        VERIFY(held.takeResume(!shouldDeferAutomaticAttempt(true, false, false, State::kConfirmed)));
    }
    // The redial was not held (the pipe still answered at the tunnel loss) and the gate is what found
    // the helper gone: that automatic attempt is held instead of ending the session.
    {
        DeferredAttempt held;
        VERIFY(held.onAttempt(shouldDeferAutomaticAttempt(true, false, false, State::kConfirmed)));
        const bool isLostNow = true;  // the gate's refusal probed the helper
        VERIFY(shouldHoldAfterGateRefusal(true, shouldDeferAutomaticAttempt(true, isLostNow, false, State::kRestoring)));
        held.onAttempt(true);
        VERIFY(held.takeResume(true));
    }
    // A disconnect or a newer request meanwhile: nothing resumes.
    {
        DeferredAttempt held;
        held.onAttempt(true);
        held.cancel();
        VERIFY(!held.takeResume(true));
    }
}

// Run #32, N2 (R3, R6a at 0.2 s): a restart while the attempt launches OpenVPN. The launch command
// gets no answer (the pipe lost, then refusals before the restore): that ends the attempt as a tunnel
// loss for the existing hold, not as "A required VPN process could not be started".
void testLaunchDuringHelperRestartIsHeld()
{
    using namespace protection_report;
    // The classification, in the order funcRunOpenVPN applies it.
    VERIFY(classifyLaunchFailure(true, false, false, 0, 2) == LaunchFailure::kStopping);       // shutdown first
    VERIFY(classifyLaunchFailure(true, true, true, 0, 2) == LaunchFailure::kStopping);
    VERIFY(classifyLaunchFailure(false, false, false, 0, 2) == LaunchFailure::kHelperRecovering);
    VERIFY(classifyLaunchFailure(false, false, false, 2, 2) == LaunchFailure::kHelperRecovering);  // not the retry budget
    VERIFY(classifyLaunchFailure(false, true, true, 0, 2) == LaunchFailure::kRejectedConfig);    // genuine config error
    VERIFY(classifyLaunchFailure(false, true, false, 0, 2) == LaunchFailure::kRetry);            // genuine process failure
    VERIFY(classifyLaunchFailure(false, true, false, 1, 2) == LaunchFailure::kRetry);
    VERIFY(classifyLaunchFailure(false, true, false, 2, 2) == LaunchFailure::kGiveUp);

    // R3 as logged: the held attempt resumed after the first restart, then the second restart lost
    // the pipe during its launch (unanswered), then refused it before the restore (unanswered).
    {
        bool isLost = false;
        bool isRestoreRequired = false;
        DeferredAttempt held;
        LaunchOutcome outcome;
        // The first restart's hold is resumed (the existing path).
        held.onAttempt(true);
        VERIFY(held.takeResume(!shouldDeferAutomaticAttempt(true, isLost, isRestoreRequired, State::kConfirmed)));
        // Its launch: the pipe breaks under it (the second restart).
        outcome.onLaunchReply(LaunchReply::kNoAnswer);
        isLost = true;
        VERIFY(classifyLaunchFailure(false, false, false, 0, 2) == LaunchFailure::kHelperRecovering);
        // The connector ended as a tunnel loss: held again (state reconnecting).
        VERIFY(shouldHoldSessionAfterTunnelLoss(true, isHelperRestarting(isLost, isRestoreRequired)));
        VERIFY(!held.onAttempt(shouldDeferAutomaticAttempt(true, isLost, isRestoreRequired, State::kRestoring)));
        // The new instance answers; the restore is still required: not resumed.
        isLost = false;
        isRestoreRequired = true;
        VERIFY(!held.takeResume(!shouldDeferAutomaticAttempt(true, isLost, isRestoreRequired, State::kRestoring)));
        // Restored and confirmed: resumed exactly once.
        isRestoreRequired = false;
        VERIFY(held.takeResume(!shouldDeferAutomaticAttempt(true, isLost, isRestoreRequired, State::kConfirmed)));
        VERIFY(!held.takeResume(true));
        // The resumed launch first ends whatever the lost launch may have started, then launches.
        VERIFY(outcome.needsKillBeforeLaunch());
        outcome.onKillReply(KillReply::kDone);
        VERIFY(!outcome.needsKillBeforeLaunch());
        outcome.onLaunchReply(LaunchReply::kStarted);
        VERIFY(!outcome.needsKillBeforeLaunch());
    }
    // R6a at 0.2 s: the user's own connect (connecting, not automatic). The gate refusal before the
    // restore is the other order: the helper answered at once with a new instance.
    {
        const bool isLost = false;
        const bool isRestoreRequired = true;
        VERIFY(classifyLaunchFailure(false, false, false, 0, 2) == LaunchFailure::kHelperRecovering);
        // A connecting session is held like a connected one.
        VERIFY(shouldHoldSessionAfterTunnelLoss(true, isHelperRestarting(isLost, isRestoreRequired)));
        DeferredAttempt held;
        VERIFY(!held.onAttempt(shouldDeferAutomaticAttempt(true, isLost, isRestoreRequired, State::kRestoring)));
        VERIFY(held.takeResume(!shouldDeferAutomaticAttempt(true, false, false, State::kConfirmed)));
    }
    // Repeated restarts: every unanswered launch is held again; each hold resumes once.
    {
        DeferredAttempt held;
        for (int i = 0; i < 3; ++i) {
            VERIFY(classifyLaunchFailure(false, false, false, 0, 2) == LaunchFailure::kHelperRecovering);
            VERIFY(!held.onAttempt(shouldDeferAutomaticAttempt(true, true, false, State::kRestoring)));
            VERIFY(held.takeResume(!shouldDeferAutomaticAttempt(true, false, false, State::kConfirmed)));
            VERIFY(!held.takeResume(true));
        }
    }
    // A disconnect or a new request while held: nothing resumes. A failed restore: nothing resumes
    // (the reconnection cap ends the session).
    {
        DeferredAttempt held;
        held.onAttempt(true);
        held.cancel();
        VERIFY(!held.takeResume(true));
        DeferredAttempt notRestored;
        notRestored.onAttempt(true);
        VERIFY(!notRestored.takeResume(!shouldDeferAutomaticAttempt(true, false, false, State::kNotConfirmed)));
    }
    // The kill before the next launch is itself unanswered (still restarting): no launch is sent, and
    // the kill is asked again next time.
    {
        LaunchOutcome outcome;
        outcome.onLaunchReply(LaunchReply::kNoAnswer);
        outcome.onKillReply(KillReply::kNoAnswer);
        VERIFY(outcome.needsKillBeforeLaunch());
        outcome.onKillReply(KillReply::kDone);
        VERIFY(!outcome.needsKillBeforeLaunch());
        // A launch with a known outcome (started, or an explicit failure) never asks for a kill.
        LaunchOutcome answered;
        answered.onLaunchReply(LaunchReply::kStarted);
        answered.onLaunchReply(LaunchReply::kFailed);
        VERIFY(!answered.needsKillBeforeLaunch());
    }
}

// Review of 2a44341b, finding 1: only a confirmed cleanup permits a launch; replies that cannot be read
// or say "not done" do not; a termination that did not end the process is not success.
void testLaunchCleanupIsConfirmed()
{
    using namespace protection_report;
    // Replies (the read itself, with real serialized replies, is openvpnlaunch.test.cpp).
    VERIFY(classifyKillReply(false, false, false) == KillReply::kNoAnswer);
    VERIFY(classifyKillReply(true, true, false) == KillReply::kNotDone);   // explicit failure
    VERIFY(classifyKillReply(true, false, true) == KillReply::kNotDone);   // malformed or truncated
    VERIFY(classifyKillReply(true, true, true) == KillReply::kDone);
    VERIFY(classifyLaunchReply(false, false, false, 0, 0) == LaunchReply::kNoAnswer);
    VERIFY(classifyLaunchReply(true, false, true, 50000, 42) == LaunchReply::kUnknown);  // truncated
    VERIFY(classifyLaunchReply(true, true, true, 0, 0) == LaunchReply::kUnknown);        // no port or PID
    VERIFY(classifyLaunchReply(true, true, true, 50000, 0) == LaunchReply::kUnknown);
    VERIFY(classifyLaunchReply(true, true, true, 0, 42) == LaunchReply::kUnknown);
    VERIFY(classifyLaunchReply(true, true, true, 65536, 42) == LaunchReply::kUnknown);
    VERIFY(classifyLaunchReply(true, true, false, 0, 0) == LaunchReply::kFailed);
    // Review of d0b6d0ab, finding 1: a failure with a PID: its process may run; a kill is required first.
    VERIFY(classifyLaunchReply(true, true, false, 0, 42) == LaunchReply::kFailedProcessMayRun);
    {
        LaunchOutcome mayRun;
        mayRun.onLaunchReply(LaunchReply::kFailedProcessMayRun);
        VERIFY(mayRun.needsKillBeforeLaunch());
    }
    // The helper (OpenVPNController::runOpenvpn) after a post-spawn failure reports the PID only while the
    // end is not confirmed: a termination that timed out or was refused keeps it; an exit clears it.
    VERIFY(failedLaunchPid(42, classifyProcessEnd(true, false, true, false)) == 42);   // wait timed out
    VERIFY(failedLaunchPid(42, classifyProcessEnd(true, false, false, false)) == 42);  // TerminateProcess refused
    VERIFY(failedLaunchPid(42, classifyProcessEnd(true, false, true, true)) == 0);     // ended in the wait
    VERIFY(failedLaunchPid(42, classifyProcessEnd(true, true, false, false)) == 0);    // had exited (fatal line)
    // And before it creates a process: an earlier one not confirmed ended blocks the launch.
    VERIFY(!mayLaunchOver(classifyProcessEnd(true, false, true, false)));
    VERIFY(!mayLaunchOver(classifyProcessEnd(true, false, false, false)));
    VERIFY(mayLaunchOver(classifyProcessEnd(true, false, true, true)));
    VERIFY(mayLaunchOver(classifyProcessEnd(false, false, false, false)));
    VERIFY(classifyLaunchReply(true, true, true, 50000, 42) == LaunchReply::kStarted);
    // An unknown launch outcome is kept through every cleanup that is not confirmed.
    LaunchOutcome outcome;
    outcome.onLaunchReply(LaunchReply::kUnknown);
    for (KillReply kill : {KillReply::kNoAnswer, KillReply::kNotDone, KillReply::kNotDone}) {
        outcome.onKillReply(kill);
        VERIFY(outcome.needsKillBeforeLaunch());
    }
    outcome.onKillReply(KillReply::kDone);
    VERIFY(!outcome.needsKillBeforeLaunch());
    // A cleanup the healthy helper answers and does not confirm is an answered failure: retried twice,
    // then an error; never classified as the helper's recovery (no endless hold).
    VERIFY(classifyLaunchFailure(false, true, false, 0, 2) == LaunchFailure::kRetry);
    VERIFY(classifyLaunchFailure(false, true, false, 1, 2) == LaunchFailure::kRetry);
    VERIFY(classifyLaunchFailure(false, true, false, 2, 2) == LaunchFailure::kGiveUp);
    // OpenVPNController::terminateProcess: a timed-out or failed wait, or a failed TerminateProcess, is
    // not an end (before: a timed-out wait returned success).
    VERIFY(classifyProcessEnd(false, false, false, false) == ProcessEnd::kNoProcess);
    VERIFY(classifyProcessEnd(true, true, false, false) == ProcessEnd::kEnded);    // had exited already
    VERIFY(classifyProcessEnd(true, false, true, true) == ProcessEnd::kEnded);
    VERIFY(classifyProcessEnd(true, false, true, false) == ProcessEnd::kNotEnded); // wait timed out or failed
    VERIFY(classifyProcessEnd(true, false, false, false) == ProcessEnd::kNotEnded); // TerminateProcess failed
}

// Review of 2a44341b, finding 2: the connector's reason holds the session even when the check at the
// event finds no restart (the restore completed first); without it, as before.
void testUnansweredReasonSurvivesDelivery()
{
    using namespace protection_report;
    VERIFY(shouldHoldSessionAfterTunnelLoss(true, false, true));   // restore completed first
    VERIFY(shouldHoldSessionAfterTunnelLoss(true, true, true));    // still outstanding
    VERIFY(shouldHoldSessionAfterTunnelLoss(true, true, false));   // F1's tunnel loss
    VERIFY(!shouldHoldSessionAfterTunnelLoss(true, false, false)); // a genuine end
    VERIFY(!shouldHoldSessionAfterTunnelLoss(false, true, true));  // disconnecting or disconnected
    // Finding 3: adapter creation. No answer is the helper's recovery; an answered failure stays an error.
    VERIFY(classifyAdapterSetup(false, false, false) == AdapterSetup::kHelperRecovering);
    VERIFY(classifyAdapterSetup(true, true, false) == AdapterSetup::kFailed);
    VERIFY(classifyAdapterSetup(true, false, true) == AdapterSetup::kFailed);
    VERIFY(classifyAdapterSetup(true, true, true) == AdapterSetup::kCreated);
    // Restore completed first: the attempt is not deferred (the recovery is confirmed) and starts once.
    DeferredAttempt held;
    VERIFY(held.onAttempt(shouldDeferAutomaticAttempt(true, false, false, State::kConfirmed)));
    VERIFY(!held.takeResume(true));
}

// Review round 3, C: A -> B -> C. C answers B's restore (refused there, C's report returned): it is
// retargeted to C at once, not counted against B. A late acknowledgement for B after C was probed does
// not reopen commands; C stays held until its own restore is taken.
void testSecondRestartRetargetsTheNewInstance()
{
    using protection_report::CommandClass;
    VERIFY(protection_report::isRestoreAnsweredByAnotherInstance("B", true, "C"));
    VERIFY(!protection_report::isRestoreAnsweredByAnotherInstance("B", true, "B"));
    VERIFY(!protection_report::isRestoreAnsweredByAnotherInstance("B", false, ""));
    // The engine skips onRestoreResult for it: B's rounds are not spent and no delay is waited.
    protection_report::HealthCheck health;
    health.onInstanceChanged();
    VERIFY(health.restoreDelayMs() == 0);
    // A late B acknowledgement after C was probed.
    protection_report::InstanceGate gate;
    gate.onFirstConnection();
    gate.onProbed(true, "A", false);
    gate.onReconnected();
    gate.onProbed(true, "B", true);
    gate.onReconnected();
    gate.onProbed(true, "C", true);
    VERIFY(!gate.onRestored("B"));
    VERIFY(!gate.allows(CommandClass::kMutating) && gate.isRestoreRequired());
    // Nor while the instance is being asked again.
    protection_report::InstanceGate asking;
    asking.onRestored("A");
    asking.onReconnected();
    VERIFY(!asking.onRestored("A"));
    // C's own restore.
    VERIFY(gate.onRestored("C") && gate.allows(CommandClass::kMutating));
}


// The IPC's binary archive stands in for here by a tagged stream with the same contract: fields in
// call order, a read that fails on a type mismatch or short data (protection_report_io.h does the order).
struct TaggedWriter
{
    std::ostringstream out;
    void put(const std::string &v) { out << 's' << v.size() << ':' << v; }
    void put(bool v) { out << 'b' << (v ? 1 : 0) << ';'; }
    void put(int v) { out << 'i' << v << ';'; }
    void put(const std::vector<uint64_t> &v)
    {
        out << 'v' << v.size() << ';';
        for (uint64_t d : v) {
            out << d << ';';
        }
    }
};
struct TaggedReader
{
    std::istringstream in;
    bool ok = true;
    bool tag(char t)
    {
        char c = 0;
        ok = ok && (in >> c) && c == t;
        return ok;
    }
    void get(std::string &v)
    {
        size_t n = 0;
        char colon = 0;
        if (!tag('s') || !(in >> n >> colon) || colon != ':') {
            ok = false;
            return;
        }
        v.resize(n);
        ok = ok && static_cast<bool>(in.read(&v[0], static_cast<std::streamsize>(n)));
    }
    void get(bool &v)
    {
        int x = 0;
        char semi = 0;
        ok = tag('b') && (in >> x >> semi) && semi == ';';
        v = x != 0;
    }
    void get(int &v)
    {
        char semi = 0;
        ok = tag('i') && (in >> v >> semi) && semi == ';';
    }
    void get(std::vector<uint64_t> &v)
    {
        size_t n = 0;
        char semi = 0;
        if (!tag('v') || !(in >> n >> semi)) {
            ok = false;
            return;
        }
        v.assign(n, 0);
        for (auto &d : v) {
            ok = ok && (in >> d >> semi) && semi == ';';
        }
    }
};
std::string serializeTagged(const ProtectionReport &r)
{
    return protection_report::writeReport(r, [](const auto &...fields) {
        TaggedWriter w;
        (w.put(fields), ...);
        return w.out.str();
    });
}
bool deserializeTagged(const std::string &data, ProtectionReport &r)
{
    return protection_report::readReport(data, r, [](const std::string &d, auto &...fields) {
        TaggedReader rd;
        rd.in.str(d);
        (rd.get(fields), ...);
        return rd.ok;
    });
}

// Review round 4, A1: a report the helper builds after removing the firewall, serialized and read back
// as the client does, then given to the engine's decision (onFirewallOffReport). The firewall's status
// is "off" (1) and its rules "absent" (4): two fields, neither compared with the other's value. Off is
// claimed once while an excluded program still cannot be identified (that keeps its own warning), and
// not again when it is resolved; never for a stale instance, a pending removal, an unreadable status,
// a baseline still in place, another command, a superseded off or a lost or malformed reply.
void testFreshOffReportConfirmsRemovalOnce()
{
    using namespace protection_report;
    const int kFirewallOffCmd = 7;  // any command id: the digest is compared, not interpreted
    Wanted w;                       // what Helper_win recorded: the off it sent, split tunnelling on
    w.isFirewallOn = false;
    w.isSplitTunnelEnabled = true;
    w.digests.assign(kStepCount, 0);
    w.digests[kStepFirewall] = stepDigest(kFirewallOffCmd, "");
    const auto helperReport = [&](const std::string &instance, bool isAppResolved) {
        // As protectionReport() builds it once the removal is done (recordApplied for the off).
        ProtectionReport r;
        r.instanceId = instance;
        r.isKeepingForClient = false;
        r.firewall = kFirewallStatusOff;
        r.firewallRules = static_cast<int>(firewallRulesCheckForStatus(r.firewall, []() { return Check::kVerified; }));
        r.isFirewallWorkPending = false;
        r.isDnsBaselineInPlace = false;
        r.dnsBaselineRules = static_cast<int>(Check::kAbsent);  // DnsFirewall::verifyBaseline when disabled
        r.isSplitTunnelEnabled = r.areSplitTunnelRoutesApplied = true;
        r.areSplitTunnelAppsResolved = isAppResolved;
        r.appliedDigests.assign(kStepCount, 0);
        r.appliedDigests[kStepFirewall] = stepDigest(kFirewallOffCmd, "");
        return r;
    };
    const auto received = [&](const ProtectionReport &sent, ProtectionReport &r) { return deserializeTagged(serializeTagged(sent), r); };
    VERIFY(helperReport("B", false).firewall == 1 && helperReport("B", false).firewallRules == 4);

    FirewallOffConfirmation claim;
    VERIFY(!claim.onRequested(FirewallOffResult::kNotSent));
    ProtectionReport r;
    // Before the restore: the instance keeps this client's firewall.
    ProtectionReport kept = helperReport("B", false);
    kept.isKeepingForClient = true;
    kept.firewall = 0;
    kept.firewallRules = static_cast<int>(Check::kUnknownSet);
    VERIFY(received(kept, r) && !onFirewallOffReport(claim, "B", true, r, w));
    // Removed by the restore, the excluded program still unidentified.
    int offEvents = 0;
    VERIFY(received(helperReport("B", false), r));
    VERIFY(r.firewall == kFirewallStatusOff && r.firewallRules == static_cast<int>(Check::kAbsent));
    offEvents += onFirewallOffReport(claim, "B", true, r, w) ? 1 : 0;
    VERIFY(classify(true, r, w) == Verdict::kIncomplete);  // the overall warning stays
    // Resolved later: no second transition.
    VERIFY(received(helperReport("B", true), r));
    offEvents += onFirewallOffReport(claim, "B", true, r, w) ? 1 : 0;
    VERIFY(classify(true, r, w) == Verdict::kHealthy);
    VERIFY(offEvents == 1 && !claim.isAwaiting());

    const auto rejected = [&](const ProtectionReport &sent, const std::string &current, const Wanted &wanted, bool isLost) {
        FirewallOffConfirmation c;
        c.onRequested(FirewallOffResult::kPending);
        ProtectionReport got;
        const bool hasReport = !isLost && received(sent, got);
        return !onFirewallOffReport(c, current, hasReport, got, wanted);
    };
    VERIFY(rejected(helperReport("C", true), "B", w, false));  // another (newer or stale) instance
    VERIFY(rejected(helperReport("B", true), "", w, false));   // no current instance known yet
    ProtectionReport pendingRemoval = helperReport("B", true);
    pendingRemoval.firewall = 0;
    pendingRemoval.isFirewallWorkPending = true;               // a removal the helper retries
    pendingRemoval.firewallRules = static_cast<int>(firewallRulesCheckForStatus(0, []() { return Check::kVerified; }));
    VERIFY(rejected(pendingRemoval, "B", w, false));
    ProtectionReport unreadable = helperReport("B", true);
    unreadable.firewall = kFirewallStatusUnknown;
    unreadable.firewallRules = static_cast<int>(firewallRulesCheckForStatus(kFirewallStatusUnknown, []() { return Check::kVerified; }));
    VERIFY(unreadable.firewallRules == static_cast<int>(Check::kUnreadable));
    VERIFY(rejected(unreadable, "B", w, false));
    ProtectionReport baseline = helperReport("B", true);
    baseline.isDnsBaselineInPlace = true;
    baseline.dnsBaselineRules = static_cast<int>(Check::kVerified);
    VERIFY(rejected(baseline, "B", w, false));
    ProtectionReport otherCommand = helperReport("B", true);
    otherCommand.appliedDigests[kStepFirewall] = stepDigest(kFirewallOffCmd + 1, "on");  // an older firewallOn
    VERIFY(rejected(otherCommand, "B", w, false));
    Wanted turnedOn = w;
    turnedOn.isFirewallOn = true;
    VERIFY(rejected(helperReport("B", true), "B", turnedOn, false));  // superseded by an on request
    VERIFY(rejected(helperReport("B", true), "B", w, true));          // lost reply
    // A malformed reply (cut short) is no report.
    std::string cut = serializeTagged(helperReport("B", true));
    cut.resize(cut.size() / 2);
    VERIFY(!deserializeTagged(cut, r) && r.instanceId.empty());
}

// Review round 4, A2: a fresh user firewall off that was not sent goes ahead of the restore rounds'
// delays and of the late-restore spacing, once per request; otherwise the spacing is unchanged.
void testFreshRemovalRestoresAheadOfBackoff()
{
    using namespace protection_report;
    Wanted w;
    w.isFirewallOn = true;
    ProtectionReport kept;
    kept.instanceId = "B";
    kept.isKeepingForClient = true;
    kept.firewall = 0;
    // The rounds for B run out (an excluded program that cannot be identified).
    HealthCheck exhausted;
    for (int i = 0; i < 4; ++i) {
        exhausted.onRestoreResult("B", false, true, kept, w);
    }
    const auto checksUntilRestore = [&](HealthCheck &h) {
        int checks = 1;
        while (checks < 20 && h.onReport("A", true, kept, w, true) != HealthCheck::Decision::kRestore) {
            ++checks;
        }
        return checks;
    };
    VERIFY(checksUntilRestore(exhausted) == kChecksBetweenLateRestores);  // as before: 12
    // The user turns the firewall off (refused before the restore): the next check restores, at once.
    w.isFirewallOn = false;
    exhausted.onRemovalRequested();
    VERIFY(exhausted.onReport("A", true, kept, w, true) == HealthCheck::Decision::kRestore);
    VERIFY(exhausted.restoreDelayMs() == 0);
    VERIFY(!exhausted.isRemovalDue());
    exhausted.onRestoreResult("B", false, true, kept, w);  // still refused: back to the spacing
    VERIFY(checksUntilRestore(exhausted) > 1);
    // Within the rounds: no round delay for it either.
    HealthCheck rounds;
    rounds.onRestoreResult("B", false, true, kept, w);
    VERIFY(rounds.restoreDelayMs() == 2000);
    rounds.onRemovalRequested();
    VERIFY(rounds.onReport("A", true, kept, w, true) == HealthCheck::Decision::kRestore);
    VERIFY(rounds.restoreDelayMs() == 0);
    // Not when no report could be read (a lost or unreadable helper is not restored over).
    HealthCheck lost;
    lost.onRemovalRequested();
    VERIFY(lost.onReport("A", false, ProtectionReport(), w, true) == HealthCheck::Decision::kNone);
    VERIFY(lost.isRemovalDue());
}

// Review round 5, 2: the helper's firewallOff, its periodic retry and its report, as process_command
// runs them (runFirewallAction, firewallOff's answer and recorded digest, retryPendingFirewallWork
// with publishCompletedOff, protectionReport), with each baseline sublayer's removal able to fail.
using protection_report::Check;
using protection_report::Wanted;
constexpr int kOnCmd = 10;   // command ids for the digests (their values do not matter here)
constexpr int kOffCmd = 11;
struct OffService {
    FakeHelperFirewallState fw;
    scoped_permits::PendingOffRecord pendingOff;
    std::vector<uint64_t> applied = std::vector<uint64_t>(protection_report::kStepCount, 0);
    std::string offPars = "off-pars";
    std::string onPars = "on-pars";

    uint64_t offDigest() const { return protection_report::stepDigest(kOffCmd, offPars); }
    bool clientOff()  // firewallOff's answer
    {
        fw.clientOff();
        const bool isOff = !fw.work.isPending();
        applied[protection_report::kStepFirewall] = isOff ? offDigest() : 0;
        pendingOff.onOffAnswered(offPars, isOff);
        return isOff;
    }
    void clientOn()
    {
        fw.clientOn();
        pendingOff.onFirewallOn();
        applied[protection_report::kStepFirewall] = protection_report::stepDigest(kOnCmd, onPars);
    }
    void retry()  // retryPendingFirewallWork
    {
        fw.retry();
        if (const auto pars = pendingOff.takeCompleted(fw.work.isPending())) {
            applied[protection_report::kStepFirewall] = protection_report::stepDigest(kOffCmd, *pars);
        }
    }
    ProtectionReport report() const
    {
        ProtectionReport r;
        r.instanceId = "B";
        r.firewall = fw.isFirewallOn ? 0 : protection_report::kFirewallStatusOff;
        r.firewallRules = int(protection_report::firewallRulesCheckForStatus(r.firewall, [] { return Check::kVerified; }));
        r.isFirewallWorkPending = fw.work.isPending();
        r.isDnsBaselineInPlace = false;  // disabled
        r.dnsBaselineRules = int(protection_report::removedRuleSetCheck(fw.work.isBaselineRemovalPending(), true,
                                                                        !fw.isBaselineIn && !fw.isLegacyBaselineIn));
        r.appliedDigests = applied;
        return r;
    }
    Wanted wantedOff() const
    {
        Wanted w;
        w.digests.assign(protection_report::kStepCount, 0);
        w.digests[protection_report::kStepFirewall] = offDigest();
        return w;
    }
};

void testFailedBaselineRemovalKeepsOffPending()
{
    using protection_report::isFirewallRemovalVerified;
    // Before: the main firewall's removal committed, the baseline's failed, and the off answered done
    // with the baseline shown absent and the removal verified.
    for (int failing : {0, 1}) {  // the first version's sublayer, then the current one
        OffService s;
        s.fw.isFirewallOn = true;
        s.fw.isBaselineIn = true;
        s.fw.isLegacyBaselineIn = true;
        (failing == 0 ? s.fw.failNextLegacyRemovals : s.fw.failNextCurrentRemovals) = 2;
        VERIFY(!s.clientOff());                                      // the immediate answer: not off
        VERIFY(!s.fw.isFirewallOn);                                  // the main firewall is gone
        ProtectionReport r = s.report();
        VERIFY(r.isFirewallWorkPending);                             // pending status
        VERIFY(r.dnsBaselineRules == int(Check::kNotRemoved));       // not shown absent
        VERIFY(r.appliedDigests[protection_report::kStepFirewall] == 0);  // not recorded as applied
        VERIFY(!isFirewallRemovalVerified("B", true, r, s.wantedOff()));
        s.retry();                                                   // fails again
        VERIFY(s.fw.work.isPending() && !isFirewallRemovalVerified("B", true, s.report(), s.wantedOff()));
        s.retry();                                                   // succeeds
        VERIFY(!s.fw.isBaselineIn && !s.fw.isLegacyBaselineIn);
        r = s.report();
        VERIFY(!r.isFirewallWorkPending && r.dnsBaselineRules == int(Check::kAbsent));
        VERIFY(r.appliedDigests[protection_report::kStepFirewall] == s.offDigest());  // published
        VERIFY(isFirewallRemovalVerified("B", true, r, s.wantedOff()));
        const int removals = s.fw.baselineRemovals;
        s.applied[protection_report::kStepFirewall] = 7;             // published once: not again
        s.retry();
        VERIFY(s.fw.baselineRemovals == removals && s.applied[protection_report::kStepFirewall] == 7);
    }
    // A superseding on: the retry stops, and no late completion records the old off.
    OffService s;
    s.fw.isLegacyBaselineIn = true;
    s.fw.failNextCurrentRemovals = 5;
    VERIFY(!s.clientOff());
    s.clientOn();
    VERIFY(!s.fw.work.isPending());
    const int removals = s.fw.baselineRemovals;
    s.retry();
    VERIFY(s.fw.baselineRemovals == removals);
    VERIFY(s.applied[protection_report::kStepFirewall] == protection_report::stepDigest(kOnCmd, s.onPars));
    VERIFY(!s.pendingOff.isWaiting());
    // A removal that completes at once is answered off and recorded at once, as before.
    OffService ok;
    VERIFY(ok.clientOff() && isFirewallRemovalVerified("B", true, ok.report(), ok.wantedOff()));
    // A removal of the main firewall that failed and is completed by a retry is recorded then (before,
    // it never was).
    OffService late;
    late.fw.failNextOffs = 1;
    VERIFY(!late.clientOff() && late.fw.isFirewallOn);
    late.retry();
    VERIFY(!late.fw.isFirewallOn && isFirewallRemovalVerified("B", true, late.report(), late.wantedOff()));
}

void testRemovedBaselineIsReadBack()
{
    using protection_report::removedRuleSetCheck;
    VERIFY(removedRuleSetCheck(true, true, true) == Check::kNotRemoved);    // a failed removal, even if read gone
    VERIFY(removedRuleSetCheck(false, false, true) == Check::kUnreadable);  // not known
    VERIFY(removedRuleSetCheck(false, true, false) == Check::kNotRemoved);  // a sublayer still there
    VERIFY(removedRuleSetCheck(false, true, true) == Check::kAbsent);
    // The client's check: anything but absent is not a verified removal.
    ProtectionReport r;
    r.instanceId = "B"; r.firewall = protection_report::kFirewallStatusOff; r.firewallRules = int(Check::kAbsent);
    r.isFirewallWorkPending = false; r.isDnsBaselineInPlace = false;
    Wanted w; w.digests.assign(protection_report::kStepCount, 0); w.digests[protection_report::kStepFirewall] = 9;
    r.appliedDigests = w.digests;
    for (Check c : {Check::kNotRemoved, Check::kUnreadable, Check::kMissing}) {
        r.dnsBaselineRules = int(c);
        VERIFY(!protection_report::isFirewallRemovalVerified("B", true, r, w));
    }
    r.dnsBaselineRules = int(Check::kAbsent);
    VERIFY(protection_report::isFirewallRemovalVerified("B", true, r, w));
}


// Review of 59c7e723: HelperBackend_win's dispatch (protection_report::dispatchCommand) with a simulated
// pipe. A stop seen while the caller waited for the backend's lock, or during the probe of a reopened pipe
// that finds the same instance, sends no launch (kCancelled: not lost, not refused). The gate, a genuine
// replacement, a lost probe, an ordinary launch and a cleanup the stop does not cut are unchanged.
struct DispatchSim
{
    protection_report::InstanceGate gate;
    bool isFirstConnection = true;
    bool isReconnectNext = false;
    bool isProbeLost = false;
    std::string instance = "A";
    bool isStopping = false;
    std::vector<std::string> written;
    std::function<void()> whileWaitingForLock;
    std::function<void()> duringProbe;

    std::string send(const std::string &cmd, protection_report::CommandClass cls, bool isStopAware,
                     protection_report::Dispatch &result, bool &isLost)
    {
        if (whileWaitingForLock) whileWaitingForLock();
        bool isReconnected = false;
        isLost = false;
        return protection_report::dispatchCommand(
            gate, isFirstConnection, false, cls,
            [&](bool &reconnected) {
                reconnected = isReconnectNext;
                isReconnectNext = false;
                return true;
            },
            [&](bool isProbe, bool &lost) {
                if (isProbe) {
                    written.push_back("probe");
                    if (duringProbe) duringProbe();
                    if (isProbeLost) {
                        lost = true;
                        return std::string();
                    }
                    return instance;
                }
                written.push_back(cmd);
                return std::string("reply");
            },
            [&](const std::string &answer, bool lost) { gate.onProbed(!lost && !answer.empty(), answer, false); },
            [&]() { return isStopAware && isStopping; }, isLost, isReconnected, result);
    }
    bool wasWritten(const std::string &cmd) const
    {
        return std::find(written.begin(), written.end(), cmd) != written.end();
    }
};

void testLaunchDispatchStopsBeforeWrite()
{
    using namespace protection_report;
    const auto kMutating = CommandClass::kMutating;
    Dispatch result = Dispatch::kLost;
    bool isLost = false;
    {
        // An ordinary launch: the handshake probe, then the launch.
        DispatchSim sim;
        VERIFY(sim.send("launch", kMutating, true, result, isLost) == "reply");
        VERIFY(result == Dispatch::kSent && !isLost && sim.wasWritten("probe") && sim.wasWritten("launch"));
    }
    {
        // Case 1: the stop arrives while the launch waits for the backend's lock (30 rounds, as reproduced).
        int late = 0;
        for (int round = 0; round < 30; ++round) {
            DispatchSim sim;
            sim.send("query", CommandClass::kQuery, false, result, isLost);  // the handshake is done
            sim.whileWaitingForLock = [&]() { sim.isStopping = true; };
            const std::string answer = sim.send("launch", kMutating, true, result, isLost);
            VERIFY(answer.empty() && result == Dispatch::kCancelled && !isLost);
            late += sim.wasWritten("launch") ? 1 : 0;
        }
        VERIFY(late == 0);
    }
    {
        // Case 2: the stop arrives during the probe of a reopened pipe that finds the same instance.
        int late = 0;
        for (int round = 0; round < 30; ++round) {
            DispatchSim sim;
            sim.send("query", CommandClass::kQuery, false, result, isLost);
            sim.isReconnectNext = true;
            sim.duringProbe = [&]() { sim.isStopping = true; };
            sim.written.clear();
            sim.send("launch", kMutating, true, result, isLost);
            VERIFY(result == Dispatch::kCancelled && !isLost && sim.wasWritten("probe"));
            late += sim.wasWritten("launch") ? 1 : 0;
            // The same instance: no restore needed; the next launch without a stop goes.
            sim.duringProbe = nullptr;
            sim.isStopping = false;
            sim.send("launch", kMutating, true, result, isLost);
            VERIFY(result == Dispatch::kSent && sim.wasWritten("launch") && !sim.gate.isRestoreRequired());
        }
        VERIFY(late == 0);
    }
    {
        // A genuine replacement: refused until restored (the helper's recovery), not taken for a stop.
        DispatchSim sim;
        sim.send("query", CommandClass::kQuery, false, result, isLost);
        sim.isReconnectNext = true;
        sim.instance = "B";
        sim.send("launch", kMutating, true, result, isLost);
        VERIFY(result == Dispatch::kRefused && !sim.wasWritten("launch") && sim.gate.isRestoreRequired());
        VERIFY(sim.gate.onRestored("B"));
        sim.send("launch", kMutating, true, result, isLost);
        VERIFY(result == Dispatch::kSent && sim.wasWritten("launch"));
    }
    {
        // A probe that is lost: lost, not cancelled, even with a stop.
        DispatchSim sim;
        sim.send("query", CommandClass::kQuery, false, result, isLost);
        sim.isReconnectNext = true;
        sim.isProbeLost = true;
        sim.isStopping = true;
        sim.send("launch", kMutating, true, result, isLost);
        VERIFY(result == Dispatch::kLost && isLost && !sim.wasWritten("launch"));
    }
    {
        // The cleanup (executeTaskKill) does not pass a stop: it goes during one.
        DispatchSim sim;
        sim.send("query", CommandClass::kQuery, false, result, isLost);
        sim.isStopping = true;
        sim.send("kill", kMutating, false, result, isLost);
        VERIFY(result == Dispatch::kSent && sim.wasWritten("kill"));
    }
}

int main()
{
    testWindscribeOnlyPermitsNeedKnownPrograms();
    testObsoletePermits();
    testCustomRemotePermits();
    testCtrldBootstrapPermits();
    testRangeContains();
    testNotConnectedRulesCoverWifiRouterAndCloudflare();
    testCustomDnsExclusionOnlyWhileConnected();
    testCtrldKeepsToTheTunnelInProxiedSession();
    testCtrldNeedsConfirmedBlocks();
    testCtrldRulesFollowTheSession();
    testFailedReplacementKeepsWorkingRouterBlock();
    testFirstEnableWithUnreadableAdaptersStillBlocks();
    testResolverChangeOnSameWifiWhileConnected();
    testRemovedExclusionRetriedAfterFailedRebuild();
    testRejectedRequestKeepsOwnersExceptions();
    testBaselineBlocksDnsOnEveryAdapter();
    testBaselineAfterReboot();
    testFirstBaselineInstallFails();
    testStartupVerifiesSavedBaseline();
    testStaleReadyCallbackDoesNotRestoreLan();
    testMigrationKeepsOldBlockUntilNewCommitted();
    testMainFirewallCommitNeedsBothDefaultBlocks();
    testFailedRebuildKeepsSplitTunnelIds();
    testOneFailedDeletionAbortsAndRetries();
    testSplitTunnelNormalCallOrder();
    testModeRefreshKeepsPendingAppRemoval();
    testWithdrawnFailedAdditionIsNotRetried();
    testFailedStatusQueryKeepsChangePending();
    testSplitTunnelFollowsFirewallRebuilds();
    testPartialSublayerRemovalIsAborted();
    testAlwaysOnStartWithUnreadableStatusKeepsDnsBlock();
    testAlwaysOnBlocksAreRestoredWithoutTheApp();
    testRunningClientRestoresItsRulesFirst();
    testFailedClientRequestKeepsTheRestore();
    testClientRequestIsCheckedByWhatIsInForce();
    testRestoreFollowsTheSetting();
    testBootBlocksAreCheckedPerLayer();
    testStartRulesAreCheckedLikeDefaultBlocks();
    testFiltersAreReplacedAllOrNone();
    testFirstSecondsOfWindowsAreClosed();
    testNoErrorRepliesToStrangers();
    testInstallerMustKnowAllStartRules();
    testFailedFirewallOffKeepsDnsBaseline();
    testLocalNetworkOfImportedProfiles();
    testEndpointInTheLocalNetwork();
    testLocalPermitsAreScoped();
    testStoredBootValue();
    testBootSettingOfBothPlaces();
    testOldBootSettingIsMoved();
    testInstallerNeverLosesAKnownOn();
    testUnresolvedMigrationKeepsTheRules();
    testInterruptedBootSettingWrites();
    testMissingBootSettingIsResolvedByTheRulesInPlace();
    testClientSettingSettlesThePendingStart();
    testUnreadableAlwaysOnSettingKeepsSavedRules();
    testFailedBootSettingWriteIsRetried();
    testIpv6UnblockChecksWindowsNotMemory();
    testIpv6PendingUnblockSurvivesSettingsRefresh();
    testIpv6MissingPermitRetriedWithBlockKept();
    testIpv6FinalCheckConfirmsRebuiltBlock();
    testVlessRouteCreationFailureIsReported();
    testOldVlessRouteDeletionIsRetried();
    testMissingGatewayIsNotAnExclusion();
    testConflictingRouteIsNotConfirmed();
    testFailedCleanupWhileDisabledIsRetried();
    testOnLinkRouteOnTunnelDoesNotConfirmExclusion();
    testUnreadableRoutingTableKeepsLoopbackLocal();
    testUnclassifiedAdapterLeavesExclusionUnconfirmed();
    testUnreadableInterfaceStateLeavesSubnetUnrouted();
    testLoopbackRangeNeedsLoopbackPrefix();
    testClientPresenceClassification();
    testStopKeepsProtectionWhileClientMayRun();
    testRestartWithClientKeepsFirewallAndSession();
    testUnknownPresenceNeverEndsTheKeep();
    testAbsentClientEndsKeepWithSessionCleanup();
    testStartWithoutClientCleansUpSession();
    testUnreadableSettingRetryChecksClient();
    testFailedRestoreKeepsWaitingAndFirewallOffEndsKeep();
    testCommandsRefusedWhileKeeping();
    testRestoreSequenceValidation();
    testRestoreFirewallMustBeComplete();
    testRestartedHelperDeletesItsOwnRoutes();
    testRestartedHelperClearsAdoptedRoutesAtSessionEnd();
    testProtectionReportClassification();
    testRestoreRoundsAndLostConnectionGrace();
    testHealthCheckDecisions();
    testCommittedRestoreWithIncompleteReportWarns();
    testUnknownReportsWarnWithinBound();
    testAppliedDigestsMustMatch();
    testInstalledRuleChecks();
    testAlwaysOnGuardsAbsentClientAfterFailedRestore();
    testOwnerBoundPresence();
    testFirewallOffReportsEveryPart();
    testRecordedRouteLookupErrorsKeepTheRecord();
    testRestoreAbortsBeforeFirewallOnFailedPrerequisite();
    testRestoreWithoutFirewallStepKeepsFirewall();
    testInstanceGateRefusesStaleCommands();
    testGoneTunnelIsReplayedDisconnected();
    testOldCleanupNeverRemovesNewSessionsProtection();
    testIgnoredDnsDisableIsNeverReplayed();
    testRecordedFilterSetIsVerifiedExactly();
    testUnresolvedExclusionFailsSplitStep();
    testReconnectWaitsForConfirmedRestore();
    testFirstHandshakeEstablishesTheInstance();
    testUnconfirmedDisplayHasItsOwnDeadline();
    testRecoveryReportsEveryRemovalFailure();
    testUserFirewallOffIsNotTrappedByUnresolvedExclusion();
    testOrdinaryRedialWaitsForRecovery();
    testSecondRestartRetargetsTheNewInstance();
    testFreshOffReportConfirmsRemovalOnce();
    testFreshRemovalRestoresAheadOfBackoff();
    testFailedBaselineRemovalKeepsOffPending();
    testRemovedBaselineIsReadBack();
    testHelperRestartHoldsTheSessionUntilRestored();
    testLaunchDuringHelperRestartIsHeld();
    testLaunchCleanupIsConfirmed();
    testLaunchDispatchStopsBeforeWrite();
    testUnansweredReasonSurvivesDelivery();
    testTransactionOutcomes();
    testLeftoverTransactionIsEndedFirst();
    testSplitFiltersAreReplacedInOneTransaction();
    testFailedEnableIsRetriedAndNeverHalfInstalled();
    testStaleFiltersAreRemovedWhenNotReplaced();
    testFailedReplacementKeepsValidPreviousFilters();
    testWhichPreviousFiltersAreStale();
    testUnknownReplacementIsNotKept();
    testFailedDisableDoesNotRemoveFiltersWantedAgain();
    testExemptionNoLongerWantedDoesNotStayWithKeptFilters();
    testNoExemptionAfterLeavingUdp();
    testUnconfirmedCommitIsReconciled();
    testFailedDisableIsRemovedFirstByTheNextEnable();
    testFailedListChangeIsRetried();
    testObjectsOfAKilledHelperAreReplaced();
    testOnlyExcludedAppsInExclusiveModeAreExempted();
    testExemptionAnswerOnTheWire();
    testExemptionChangesNothingElse();
    testExemptionFollowsRebuildsInTheirTransaction();
    testFailedExemptionKeepsTheExclusions();
    testFailedExemptionChangeIsRetried();
    testExemptionIsReadBack();
    testExemptionAfterAFailedRemoval();
    if (g_failures == 0) {
        printf("All scoped permit tests passed.\n");
    }
    return g_failures;
}
