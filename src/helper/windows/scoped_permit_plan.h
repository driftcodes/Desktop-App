#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "types/ipaddress.h"
#include "../common/dns_filter_ownership.h"
#include "../common/protection_report.h"

// Which program-scoped firewall rules to install, and how the DNS leak filter's rules are replaced,
// kept free of WFP so it can be unit-tested.
namespace scoped_permits {

// FirewallFilter: the "Windscribe programs only" address permits to add. None when Windscribe's
// programs could not be identified: a permit without a program condition applies to every program,
// so falling back to one would reopen exactly the access these permits restrict. The firewall stays
// on without them and the caller reports the failure.
inline std::vector<std::wstring> windscribeOnlyPermits(const std::vector<std::wstring> &ips, size_t knownAppsCount)
{
    if (knownAppsCount == 0) {
        return {};
    }
    return ips;
}

// A permit in the main firewall's sublayer, as far as it matters for rules an earlier version left behind.
struct InstalledPermit
{
    bool isPersistent = false;
    uint8_t weight = 0;
    bool isForPrograms = false;   // has a program condition
    bool isForInterface = false;  // one adapter only (the tunnel's)
    bool isLoopbackOnly = false;
};
// The local network's rule and everything a computer cannot do without (DHCP, loopback, neighbor discovery)
// weigh this or more; the addresses opened one by one weigh less.
constexpr uint8_t kLowestEssentialWeight = 4;
// rules_migration: an address (or everything) opened to every program, for good. Permits that are not
// persistent stay: the user's excluded addresses are among them (an RDP client's, during an update), and
// they are gone with the next start of Windows.
inline bool isObsoletePermit(const InstalledPermit &p)
{
    return p.isPersistent && !p.isForPrograms && !p.isForInterface && !p.isLoopbackOnly && p.weight < kLowestEssentialWeight;
}

// Where a resolver of a local network (a router) can live: private IPv4, link-local, IPv6 ULA and
// link-local.
inline std::vector<types::IpAddressRange> localNetworkRanges()
{
    return {types::IpAddressRange(std::string("10.0.0.0/8")),   types::IpAddressRange(std::string("172.16.0.0/12")),
            types::IpAddressRange(std::string("192.168.0.0/16")), types::IpAddressRange(std::string("169.254.0.0/16")),
            types::IpAddressRange(std::string("fc00::/7")),     types::IpAddressRange(std::string("fe80::/10"))};
}

inline bool rangeContains(const types::IpAddressRange &range, const types::IpAddress &addr)
{
    if (!range.isValid() || !addr.isValid() || range.family() != addr.family()) {
        return false;
    }
    const uint8_t *a = range.address().bytes();
    const uint8_t *b = addr.bytes();
    size_t bits = range.prefixLength();
    for (size_t i = 0; bits > 0; ++i) {
        const size_t take = bits >= 8 ? 8 : bits;
        const uint8_t mask = static_cast<uint8_t>(0xFF << (8 - take));
        if ((a[i] & mask) != (b[i] & mask)) {
            return false;
        }
        bits -= take;
    }
    return true;
}

struct DnsRule
{
    types::IpAddressRange target;
    bool isPermitForApps;  // false: block port 53 for every program; true: permit the listed programs
    // Instead, a rule of dnsProxyRules(): for ctrld only, any port.
    bool isForDnsProxy = false;
    uint64_t interfaceLuid = 0;  // 0: any
};

// The adapter ctrld may use in a session through a proxy: the one of the connected tunnel (its LUID from the connect
// status; 0: not connected, or not known), and only while it is one of Windscribe's adapters that are there. Not any
// adapter with Windscribe's name: another one can be left over, or belong to something else.
inline uint64_t dnsProxyTunnel(uint64_t sessionTunnel, const std::set<uint64_t> &tunnelAdapters)
{
    return tunnelAdapters.count(sessionTunnel) > 0 ? sessionTunnel : 0;
}

// Windscribe's DNS program (ctrld, for a custom connected DNS over HTTPS, TLS or QUIC) in a session through a proxy: it
// has no proxy of its own, so it reaches its server through the tunnel, or not at all. Without this an imported profile
// that does not route the server's address made ctrld ask it directly, from this computer's own address, with the
// firewall off (finding F5 of build #43's live test); also while the tunnel is not up yet. Permitted, in this sublayer
// only: this computer and the tunnel (tunnel: dnsProxyTunnel(); 0: none). A server on the local network is no exception:
// its address says nothing about where it is (the VPN's own DNS server can have it too), and ctrld would ask it outside
// the tunnel.
constexpr size_t kDnsProxyBlockRules = 2;  // everything, IPv4 and IPv6
inline std::vector<DnsRule> dnsProxyRules(bool isProxiedSession, uint64_t tunnel, size_t dnsProxyAppsCount)
{
    if (!isProxiedSession || dnsProxyAppsCount == 0) {
        return {};  // without the program a rule would be everyone's: isDnsProxyRestricted() is false then
    }
    std::vector<DnsRule> rules;
    for (const char *everything : {"0.0.0.0/0", "::/0"}) {
        const types::IpAddressRange range{std::string(everything)};
        rules.push_back(DnsRule{range, false, true, 0});
        if (tunnel != 0) {
            rules.push_back(DnsRule{range, true, true, tunnel});
        }
    }
    rules.push_back(DnsRule{types::IpAddressRange(std::string("127.0.0.0/8")), true, true, 0});
    rules.push_back(DnsRule{types::IpAddressRange(std::string("::1/128")), true, true, 0});
    return rules;
}

// Whether ctrld may be started in a session through a proxy: the program is known, and both of its blocks are installed,
// each in both directions, by the lookup of the filters this instance recorded (blocks: their ids per rule).
inline bool isDnsProxyRestricted(bool isProxiedSession, size_t dnsProxyAppsCount, bool isInPlace, bool isRecorded,
                                 const std::vector<size_t> &blocks, size_t missing, size_t unreadable)
{
    if (!isProxiedSession || dnsProxyAppsCount == 0) {
        return false;
    }
    protection_report::RecordedRuleSet set;
    set.isExpected = isInPlace;
    set.isKnown = isRecorded;
    set.requiredBlockRules = kDnsProxyBlockRules;
    set.blockRuleIds = blocks;
    set.missing = missing;
    set.unreadable = unreadable;
    return protection_report::checkRecordedRuleSet(set) == protection_report::Check::kVerified;
}

// The rules' weights in the DNS filter's sublayer, where the highest matching one decides. ctrld's come first: it is among
// the programs that may use port 53 while not connected.
inline uint8_t dnsRuleWeight(const DnsRule &rule)
{
    return static_cast<uint8_t>((rule.isForDnsProxy ? 9 : 6) + (rule.isPermitForApps ? 1 : 0));
}

// DnsFirewall rules (port 53, UDP and TCP).
// Connected (permitApps false): a block for each adapter DNS server except the excluded ones (the
// custom connected DNS / ctrld upstreams the user chose), as upstream.
// Not connected under a proxy (permitApps true): blocks for every local-network range, so a router
// reached after a network change is covered before anyone has seen its address, plus each adapter DNS
// server outside them. Exclusions do not apply: the custom connected DNS is not in use then (ctrld:
// dnsProxyRules). Each block gets a permit for the permitted programs (Windscribe's
// own and Exclusive-mode excluded apps) when there are any.
inline std::vector<DnsRule> dnsFilterRules(const std::set<types::IpAddress> &servers,
                                           const std::set<types::IpAddress> &excluded, bool permitApps,
                                           size_t permittedAppsCount)
{
    std::vector<types::IpAddressRange> targets;
    if (permitApps) {
        targets = localNetworkRanges();
    }
    for (const auto &server : servers) {
        if (!permitApps && excluded.count(server) > 0) {
            continue;
        }
        bool isCovered = false;
        for (const auto &range : targets) {
            if (range.prefixLength() < (server.isV4() ? 32 : 128) && rangeContains(range, server)) {
                isCovered = true;
                break;
            }
        }
        if (!isCovered) {
            targets.push_back(types::IpAddressRange(server, server.isV4() ? 32 : 128));
        }
    }

    std::vector<DnsRule> rules;
    for (const auto &target : targets) {
        rules.push_back(DnsRule{target, false});
        if (permitApps && permittedAppsCount > 0) {
            rules.push_back(DnsRule{target, true});
        }
    }
    return rules;
}

// The DNS baseline: whenever the main firewall is on (connected, reconnecting, disconnected with
// Always On, and from when Windows loads persistent filters at boot), port 53 (UDP and TCP) is
// blocked for every program, on every interface and to every address. The firewall's LAN permit
// (Allow LAN, and always for imported profiles) would otherwise let any program query a router
// directly, also one no adapter lists any more (e.g. after switching the Wi-Fi's DNS to a public
// one). Being on every interface, it covers adapters it has never seen (one plugged in while
// Windows was off, or later) without having to know about them. Permitted:
// - Windscribe's programs and Exclusive-mode excluded apps (Throne), everywhere;
// - every program over Windscribe's own tunnel adapters (DNS through the VPN) and to loopback
//   (local DNS such as ctrld);
// - every program to the custom connected DNS addresses, while connected (they may be on the LAN).
// Only what holds whatever adapters exist is persistent (the block, the programs' permit, loopback):
// tunnel and custom-DNS permits are not, so a reboot never brings back a stale exception.
enum class BaselineAction {
    kBlock,           // port 53, every program
    kPermitApps,      // Windscribe's programs and excluded apps
    kPermitLoopback,  // every program, to loopback
    kPermitTunnel,    // every program, over a Windscribe tunnel adapter
    kPermitAddress    // every program, to a custom connected DNS address
};

struct BaselineRule
{
    BaselineAction action;
    bool isV6;
    uint64_t interfaceLuid;       // kPermitTunnel only; 0 = every interface
    types::IpAddressRange range;  // kPermitLoopback / kPermitAddress only
    bool isPersistent;
};

inline bool isBlockRule(const BaselineRule &rule)
{
    return rule.action == BaselineAction::kBlock;
}

// WFP weight within the baseline's sublayer: the highest matching filter decides.
inline uint8_t baselineWeight(BaselineAction action)
{
    switch (action) {
    case BaselineAction::kBlock:
        return 6;
    case BaselineAction::kPermitApps:
        return 7;
    case BaselineAction::kPermitLoopback:
    case BaselineAction::kPermitTunnel:
    case BaselineAction::kPermitAddress:
        return 8;
    }
    return 6;
}

inline std::vector<BaselineRule> dnsBaselineRules(const std::set<uint64_t> &tunnelInterfaces,
                                                  const std::set<types::IpAddress> &permittedAddresses,
                                                  size_t permittedAppsCount)
{
    std::vector<BaselineRule> rules;
    for (const bool isV6 : {false, true}) {
        rules.push_back(BaselineRule{BaselineAction::kBlock, isV6, 0, types::IpAddressRange(), true});
        if (permittedAppsCount > 0) {
            rules.push_back(BaselineRule{BaselineAction::kPermitApps, isV6, 0, types::IpAddressRange(), true});
        }
        rules.push_back(BaselineRule{BaselineAction::kPermitLoopback, isV6, 0,
                                     types::IpAddressRange(std::string(isV6 ? "::1/128" : "127.0.0.0/8")), true});
        for (const uint64_t luid : tunnelInterfaces) {
            rules.push_back(BaselineRule{BaselineAction::kPermitTunnel, isV6, luid, types::IpAddressRange(), false});
        }
        for (const auto &addr : permittedAddresses) {
            if (addr.isValid() && addr.isV6() == isV6) {
                rules.push_back(BaselineRule{BaselineAction::kPermitAddress, isV6, 0,
                                             types::IpAddressRange(addr, isV6 ? 128 : 32), false});
            }
        }
    }
    return rules;
}

// Whether a program's DNS to addr over the interface gets through the baseline.
inline bool baselineAllows(const std::vector<BaselineRule> &rules, uint64_t interfaceLuid, const types::IpAddress &addr,
                           bool isPermittedProgram)
{
    int best = -1;
    bool isPermit = true;  // nothing matching: the baseline does not stop it
    for (const auto &rule : rules) {
        if (rule.isV6 != addr.isV6()) {
            continue;
        }
        if (rule.interfaceLuid != 0 && rule.interfaceLuid != interfaceLuid) {
            continue;
        }
        if (rule.range.isValid() && !rangeContains(rule.range, addr)) {
            continue;
        }
        if (rule.action == BaselineAction::kPermitApps && !isPermittedProgram) {
            continue;
        }
        const int weight = baselineWeight(rule.action);
        if (weight > best) {
            best = weight;
            isPermit = rule.action != BaselineAction::kBlock;
        }
    }
    return isPermit;
}

// What persists across a reboot.
inline std::vector<BaselineRule> persistentBaselineRules(const std::vector<BaselineRule> &rules)
{
    std::vector<BaselineRule> persistent;
    for (const auto &rule : rules) {
        if (rule.isPersistent) {
            persistent.push_back(rule);
        }
    }
    return persistent;
}

// What the helper finds about an installed filter, to tell whether the baseline's global blocks are
// really there at service start (a sublayer can exist with other rules in it, e.g. an older
// per-adapter version, or none).
struct InstalledFilter
{
    bool isBlock;
    bool isPersistent;
    bool hasRemotePort53;
    bool hasInterfaceCondition;
    bool hasAddressCondition;
    bool hasAppCondition;
};

inline bool isGlobalBaselineBlock(const InstalledFilter &f)
{
    return f.isBlock && f.isPersistent && f.hasRemotePort53 && !f.hasInterfaceCondition && !f.hasAddressCondition &&
           !f.hasAppCondition;
}

// Service start with the firewall kept from before: keep the saved baseline only if both global
// blocks (IPv4 and IPv6) are verified; otherwise build one, and if that fails too, hold the main
// firewall's LAN permit (without the client's request: remove it) until the baseline gets in.
enum class BaselineAtStart { kKeepSaved, kBuild };

inline BaselineAtStart planBaselineAtStart(bool isV4BlockVerified, bool isV6BlockVerified)
{
    return isV4BlockVerified && isV6BlockVerified ? BaselineAtStart::kKeepSaved : BaselineAtStart::kBuild;
}

// The ready callback restores a held LAN permit only if, when it runs, a request is still held, the
// firewall is on and the baseline is in place now: a callback from an earlier activation must not
// restore the LAN permit of a later one whose baseline failed.
inline bool shouldRestoreLanPermit(bool isRequestHeld, bool isFirewallOn, bool isBaselineInPlaceNow)
{
    return isRequestHeld && isFirewallOn && isBaselineInPlaceNow;
}

// The main firewall's own rebuild (FirewallFilter::on): one transaction, committed only with both
// default blocks (IPv4 and IPv6 block-all) added; otherwise aborted, so the rules in place before
// stay. Missing permits (fail closed) commit but count as incomplete.
struct FirewallApplyPlan
{
    bool commit;
    bool isComplete;  // before the commit's own result
};

// requireComplete (a client's restore after a helper restart): commit only with every requested
// permit in as well. The rules kept from the previous instance (with its permits: the RDP or LAN
// address exclusions, the excluded apps) stay in force rather than be replaced by a set missing one.
inline FirewallApplyPlan planFirewallApply(bool hasBegun, bool isV4BlockAdded, bool isV6BlockAdded,
                                           bool areOtherRulesComplete, bool requireComplete = false)
{
    if (!hasBegun || !isV4BlockAdded || !isV6BlockAdded) {
        return {false, false};
    }
    if (requireComplete && !areOtherRulesComplete) {
        return {false, false};
    }
    return {true, areOtherRulesComplete};
}

// The main firewall's rules as installed now, checked filter by filter against those this helper
// instance's last build added (FirewallFilter::verifyInstalledRules), rather than taken from the
// sublayer's existence: a sublayer can survive with a default block or a permit gone.
enum class RuleSetCheck {
    kVerified,    // every recorded filter is installed, both default blocks among them
    kMissing,     // at least one is gone (or a default block was never recorded)
    kUnreadable,  // a filter could not be looked up: not known to be in place
    kUnknownSet   // rules kept from a previous instance: this one has no record of them
};
struct InstalledRules {
    bool isKnown = false;
    size_t defaultBlocks = 0;  // recorded default-block filters (one per ALE layer and family)
    size_t missing = 0;
    size_t unreadable = 0;
};
inline RuleSetCheck classifyInstalledRules(const InstalledRules &r)
{
    if (!r.isKnown) {
        return RuleSetCheck::kUnknownSet;
    }
    if (r.missing > 0 || r.defaultBlocks < 2) {
        return RuleSetCheck::kMissing;
    }
    return r.unreadable > 0 ? RuleSetCheck::kUnreadable : RuleSetCheck::kVerified;
}

// The default blocks of rules an earlier helper instance built (their filter ids are not known here): one
// unconditional persistent block in each of the four layers, connecting and accepting, IPv4 and IPv6. The
// firewall's sublayer can be there without them, and then nothing is blocked.
struct BootBlockLayer {
    bool isV6 = false;
    bool isFound = false;
    bool isRead = false;  // the layer was listed to its end
    bool isStartRule = false;  // of the rules for the first seconds of Windows (start_rules.h)
};
inline RuleSetCheck classifyBootBlocks(const std::vector<BootBlockLayer> &layers)
{
    RuleSetCheck result = layers.empty() ? RuleSetCheck::kUnreadable : RuleSetCheck::kVerified;
    for (const BootBlockLayer &layer : layers) {
        if (layer.isFound) {
            continue;
        }
        if (layer.isRead) {
            return RuleSetCheck::kMissing;
        }
        result = RuleSetCheck::kUnreadable;
    }
    return result;
}
// Whether a family's default blocks have to be added: only where a layer is known to lack one.
inline bool isBootBlockMissing(const std::vector<BootBlockLayer> &layers, bool isV6)
{
    for (const BootBlockLayer &layer : layers) {
        if (!layer.isStartRule && layer.isV6 == isV6 && layer.isRead && !layer.isFound) {
            return true;
        }
    }
    return false;
}
// The same for the rules of the first seconds, which are replaced as a whole: a layer whose rules are not
// exactly as they must be, or that has none (after an update from a version without them).
inline bool isStartRuleMissing(const std::vector<BootBlockLayer> &layers)
{
    return std::any_of(layers.begin(), layers.end(), [](const BootBlockLayer &layer) {
        return layer.isStartRule && layer.isRead && !layer.isFound;
    });
}

// Filter ids the helper records (to remove those filters later, e.g. the split-tunnel permits for an
// excluded app or IP), changed inside a WFP transaction: if it does not commit, Windows keeps the old
// filters, so the old ids must be kept too, or a later removal misses the permit still in force.
template <typename Ids>
class FilterIdsSnapshot
{
public:
    explicit FilterIdsSnapshot(std::vector<Ids *> lists)
        : lists_(std::move(lists))
    {
        for (Ids *list : lists_) {
            saved_.push_back(*list);
        }
    }
    void rollback()
    {
        for (size_t i = 0; i < lists_.size(); ++i) {
            *lists_[i] = saved_[i];
        }
    }

private:
    std::vector<Ids *> lists_;
    std::vector<Ids> saved_;
};

// Deleting filters by their recorded ids, inside a transaction. A filter that is already gone counts
// as deleted; any other failure makes the whole step fail, so the caller aborts the transaction (the
// commit would otherwise go through with that permit still installed) and keeps the recorded ids.
enum class DeleteResult { kDeleted, kNotFound, kFailed };

template <typename Id, typename DeleteById>
inline bool deleteRecordedFilters(const std::vector<Id> &ids, DeleteById deleteById)
{
    bool isEveryOneGone = true;
    for (const Id &id : ids) {
        if (deleteById(id) == DeleteResult::kFailed) {
            isEveryOneGone = false;
        }
    }
    return isEveryOneGone;
}

// Which programs may be exempted from the split tunnel driver's UDP redirect (udp_redirect_exemption.h):
// only excluded ones, only in Exclusive mode, and all of those asked for or none.
template <typename AppId>
inline bool mayExemptFromUdpRedirect(bool isExclusive, const std::vector<AppId> &excludedApps, const std::vector<AppId> &apps)
{
    if (!isExclusive || apps.empty()) {
        return false;
    }
    for (const AppId &app : apps) {
        if (std::find(excludedApps.begin(), excludedApps.end(), app) == excludedApps.end()) {
            return false;
        }
    }
    return true;
}

// Whether the split tunnel filters in place may stay when the ones that should replace them could not be
// installed. Removing them would send the programs they cover the wrong way at once (Exclusive: into the
// tunnel; Inclusive: outside it), so they stay unless they are stale:
// - the mode changed: they would do the opposite of what is wanted;
// - the redirect target changed (Exclusive: the physical adapter's addresses; Inclusive: the tunnel's
//   addresses or interface): they would bind programs to an address that may be gone;
// - Exclusive, a program is no longer excluded: it would keep bypassing the VPN.
// A program added since is not covered yet, and the request still counts as failed.
template <typename AppId>
inline bool mayKeepSplitTunnelFilters(bool wasExclusive, bool isExclusive, bool isSameTarget,
                                      const std::vector<AppId> &previousApps, const std::vector<AppId> &apps)
{
    if (wasExclusive != isExclusive || !isSameTarget) {
        return false;
    }
    return !isExclusive || std::all_of(previousApps.begin(), previousApps.end(), [&apps](const AppId &app) {
        return std::find(apps.begin(), apps.end(), app) != apps.end();
    });
}

// Removing a sublayer with all its filters (Utils::deleteSublayerAndAllFilters), inside the caller's
// transaction: only if every filter was listed and deleted (or already gone) and then the sublayer
// itself. WFP commits whatever operations did succeed, so a caller that commits after a partial
// removal would leave some of the rules in force while believing them gone: on false it aborts.
template <typename Id, typename DeleteById, typename DeleteSublayer>
inline bool removeSublayerAndFilters(bool areFiltersListed, const std::vector<Id> &filterIds, DeleteById deleteById,
                                     DeleteSublayer deleteSublayer)
{
    if (!areFiltersListed) {
        return false;  // a filter may have been missed
    }
    if (!deleteRecordedFilters(filterIds, deleteById)) {
        return false;  // the sublayer cannot go while one is left
    }
    return deleteSublayer() != DeleteResult::kFailed;
}

// Replacing a set of filters inside the caller's transaction. Windows has no nested transactions, so the
// new ones go in beside the old, and the old ones go only once every new one is in. false: not the whole new
// set and nothing else. The caller may commit either way, never with less than what was there: one that could
// not be added leaves the old set as it was; an old one that could not be deleted stays beside the new set.
template <typename Id, typename AddNew, typename DeleteById>
inline bool replaceFilters(const std::vector<Id> &oldIds, AddNew addNew, DeleteById deleteById)
{
    std::vector<Id> newIds;
    if (!addNew(newIds)) {
        deleteRecordedFilters(newIds, deleteById);
        return false;
    }
    return deleteRecordedFilters(oldIds, deleteById);
}

// Whether what is installed is exactly what belongs there, each filter written out as text, in any order. One
// missing, changed, disabled, doubled or added (a wider permit) is a difference.
inline bool isSameFilterSet(std::vector<std::string> expected, std::vector<std::string> installed)
{
    std::sort(expected.begin(), expected.end());
    std::sort(installed.begin(), installed.end());
    return expected == installed;
}

// firewallOn with the DNS baseline: the baseline goes in first. Without it in place the main firewall
// is turned on without its LAN permit (so the LAN DNS path stays closed), the request counts as
// incomplete for the client, and the LAN permit is added once the baseline is in.
struct FirewallOnPlan
{
    bool holdLanPermit;
    bool isComplete;
};

inline FirewallOnPlan planFirewallOn(bool isBaselineInPlace, bool isFirewallComplete)
{
    return {!isBaselineInPlace, isBaselineInPlace && isFirewallComplete};
}

struct DnsRulePlan
{
    bool canApply;    // false: keep the rules in place
    bool isFallback;  // the adapters could not be read; rules from what is known instead
    std::vector<DnsRule> rules;
};

// Rules for the current adapters. If they cannot be read: while not connected under a proxy, the
// local-network ranges plus the last resolvers known are still blocked (so a first enable never ends
// up with no block at all); while connected, the rules in place stay.
inline DnsRulePlan planDnsRules(bool serversKnown, const std::set<types::IpAddress> &servers,
                                const std::set<types::IpAddress> &lastKnownServers,
                                const std::set<types::IpAddress> &excluded, bool permitApps, size_t permittedAppsCount)
{
    if (serversKnown) {
        return {true, false, dnsFilterRules(servers, excluded, permitApps, permittedAppsCount)};
    }
    if (permitApps) {
        return {true, true, dnsFilterRules(lastKnownServers, excluded, true, permittedAppsCount)};
    }
    return {false, false, {}};
}

// The WFP operations replaceDnsRules needs; DnsFirewall implements it with one transaction.
template <typename Rule>
class RuleStore
{
public:
    virtual ~RuleStore() = default;
    virtual bool begin() = 0;
    virtual bool removeAll() = 0;    // every rule of the sublayer, inside the transaction
    virtual bool ensureSublayer() = 0;
    virtual bool add(const Rule &rule) = 0;
    virtual bool commit() = 0;
    virtual void abort() = 0;
};
using DnsRuleStore = RuleStore<DnsRule>;

inline bool isBlockRule(const DnsRule &rule)
{
    return !rule.isPermitForApps;
}

enum class ReplaceResult {
    kApplied,
    kAppliedWithoutSomePermits,  // every block is in; a permit is missing (fails closed), retry
    kKeptPrevious                // nothing changed: the rules in place before stay in place
};

// Replaces the rules in one transaction. The old rules are removed only if every new block can be
// added and the transaction commits; otherwise it is aborted and the old rules stay. canApply is
// false when there is nothing reliable to apply (see planDnsRules).
template <typename Rule>
inline ReplaceResult replaceDnsRules(RuleStore<Rule> &store, bool canApply, const std::vector<Rule> &rules)
{
    if (!canApply || !store.begin()) {
        return ReplaceResult::kKeptPrevious;
    }
    if (!store.removeAll() || !store.ensureSublayer()) {
        store.abort();
        return ReplaceResult::kKeptPrevious;
    }
    bool isEveryPermitAdded = true;
    for (const auto &rule : rules) {
        if (!store.add(rule)) {
            if (isBlockRule(rule)) {
                store.abort();
                return ReplaceResult::kKeptPrevious;
            }
            isEveryPermitAdded = false;
        }
    }
    if (!store.commit()) {
        store.abort();
        return ReplaceResult::kKeptPrevious;
    }
    return isEveryPermitAdded ? ReplaceResult::kApplied : ReplaceResult::kAppliedWithoutSomePermits;
}

// Whether the filter must be rebuilt for the adapters' current DNS servers: a resolver can change
// without the network changing (DHCP renewal, a manual DNS change on the same Wi-Fi), so the helper
// compares the list itself. Nothing to do when the adapters could not be read.
inline bool dnsServersChanged(bool serversKnown, const std::set<types::IpAddress> &current,
                              const std::set<types::IpAddress> &applied)
{
    return serversKnown && current != applied;
}

// The programs the filter's permits are meant for, against those of the rules actually in place. A
// failed rebuild keeps the old rules, old permits included, so a request for the same list again
// still needs a rebuild until one succeeds.
template <typename Apps>
class PermittedAppsTracker
{
public:
    // Returns true when the rules in place do not match the requested programs.
    bool request(const Apps &apps)
    {
        requested_ = apps;
        return needsRebuild();
    }
    bool needsRebuild() const { return !isApplied_ || !(requested_ == applied_); }
    // Rules for the requested programs were committed.
    void onApplied()
    {
        applied_ = requested_;
        isApplied_ = true;
    }
    // Rules without permits (or none) are in place; any program list differs from them.
    void onNoPermitsInPlace() { isApplied_ = false; }
    const Apps &requested() const { return requested_; }

private:
    Apps requested_ {};
    Apps applied_ {};
    bool isApplied_ = false;
};

// What the DNS leak filter's owner asked for. A request is checked against the owner first, under the
// caller's lock, and only an accepted one changes anything it carries: a connector's request ignored
// while the engine holds the filter cannot swap the owner's custom DNS exceptions either.
class DnsFilterRequests
{
public:
    bool acceptEnable(DnsLeakFilterOwner requester, bool permitApps, const std::set<types::IpAddress> &excluded)
    {
        if (!ownership_.acceptEnable(requester)) {
            return false;
        }
        isWanted_ = true;
        permitApps_ = permitApps;
        excluded_ = excluded;
        return true;
    }
    bool acceptDisable(DnsLeakFilterOwner requester)
    {
        if (!ownership_.acceptDisable(requester)) {
            return false;
        }
        isWanted_ = false;
        return true;
    }

    bool isWanted() const { return isWanted_; }
    bool permitApps() const { return permitApps_; }
    const std::set<types::IpAddress> &excluded() const { return excluded_; }
    const DnsLeakFilterOwnership &ownership() const { return ownership_; }

private:
    DnsLeakFilterOwnership ownership_;
    bool isWanted_ = false;
    bool permitApps_ = false;
    std::set<types::IpAddress> excluded_;
};

// The main firewall's state as read from Windows: a failed query is neither on nor off.
enum class FirewallStatus { kOn, kOff, kUnknown };

// Split-tunnel settings: the mode and the excluded (exclusive mode) programs and addresses.
template <class Apps, class Ips>
struct SplitTunnelState {
    bool isEnabled = false;
    bool isExclusive = false;
    Apps apps {};
    Ips ips {};

    // What the firewall's split-tunnel filters are built from: none while disabled; in inclusive mode
    // one permit for every program, so the lists do not matter.
    SplitTunnelState effective() const
    {
        if (!isEnabled) {
            return SplitTunnelState{};
        }
        if (!isExclusive) {
            SplitTunnelState s;
            s.isEnabled = true;
            return s;
        }
        return *this;
    }
    bool operator==(const SplitTunnelState &o) const
    {
        return isEnabled == o.isEnabled && isExclusive == o.isExclusive && apps == o.apps && ips == o.ips;
    }
    bool operator!=(const SplitTunnelState &o) const { return !(*this == o); }
};

enum class SplitTunnelStep {
    kNothing,      // the filters in place match the latest request
    kFirewallOff,  // the firewall is off, so none are in place; its next build uses the request
    kApply,       // rebuild them from the latest request, in one transaction
    kRetryLater   // they differ, but the firewall's state could not be read: still pending
};

// The split-tunnel filters of the main firewall: the latest settings requested (each setter changes
// its part) apart from what Windows has confirmed (the last committed build). Every attempt builds
// from the latest combined request, so a later call (e.g. the mode refresh that follows an app list
// change) carries an earlier change that failed, withdrawing a change that failed leaves nothing to
// retry, and a change made while the firewall's state is unknown stays pending until it can be read.
template <class State>
class SplitTunnelFilterSync
{
public:
    // The request, to change part of it.
    State &request()
    {
        isWaitingForFirewall_ = false;  // a new request: read the firewall's state again
        return requested_;
    }
    const State &requested() const { return requested_; }
    const State &applied() const { return applied_; }

    bool isInSync() const { return !isDirty_ && applied_ == requested_.effective(); }
    // Whether the periodic retry has anything to do.
    bool isPending() const { return !isInSync() && !isWaitingForFirewall_; }

    SplitTunnelStep step(FirewallStatus status)
    {
        if (isInSync()) {
            return SplitTunnelStep::kNothing;
        }
        if (status == FirewallStatus::kOff) {
            // No firewall, no filters; the next firewall build uses the request (onFirewallRebuilt).
            applied_ = State{};
            isDirty_ = false;
            isWaitingForFirewall_ = true;
            return SplitTunnelStep::kFirewallOff;
        }
        return status == FirewallStatus::kOn ? SplitTunnelStep::kApply : SplitTunnelStep::kRetryLater;
    }

    // The rebuild from requested() committed.
    void onApplied()
    {
        applied_ = requested_.effective();
        isDirty_ = false;
    }
    // A rebuild that did not commit leaves Windows (and applied()) as it was: nothing to record.
    void onFailed() {}
    // Filters recorded as applied were found missing from Windows (FirewallFilter::verifyInstalledRules):
    // no longer in sync, so the retry rebuilds them from the request.
    void onFiltersLost() { isDirty_ = true; }
    // The whole firewall was rebuilt from requested() and committed; isComplete false when a
    // split-tunnel permit could not be added (rebuilt again by the retry).
    void onFirewallRebuilt(bool isComplete)
    {
        applied_ = requested_.effective();
        isDirty_ = !isComplete;
        isWaitingForFirewall_ = false;
    }
    void onFirewallOff()
    {
        applied_ = State{};
        isDirty_ = false;
        isWaitingForFirewall_ = true;
    }

private:
    State requested_ {};
    State applied_ {};
    bool isDirty_ = false;               // the filters in place are incomplete
    bool isWaitingForFirewall_ = false;  // the firewall is off: nothing to retry until it is rebuilt
};

// The Always On ("firewall on boot") setting as saved (boot_setting_store.h reads it). Not recorded:
// nothing is saved, neither on nor off (a fresh install, or a setting that was lost); unreadable: it is
// there but cannot be read or trusted.
enum class RegistryRead { kOk, kNotFound, kFailed };
enum class BootSetting { kEnabled, kDisabled, kUnreadable, kNotRecorded };

// A setting that is not recorded says nothing itself; the firewall's saved rules do. None in place: a
// first use, like "off" (a fresh install must not lock anyone out). Rules in place, or not known: this
// machine was protected and the setting is lost, so it is no reason to remove them ("unreadable").
inline BootSetting resolveNotRecorded(BootSetting read, FirewallStatus status)
{
    if (read != BootSetting::kNotRecorded) {
        return read;
    }
    return status == FirewallStatus::kOff ? BootSetting::kDisabled : BootSetting::kUnreadable;
}

// The client's setFirewallOnBoot: the latest value asked for stays pending until written, retried
// periodically (a reboot meanwhile would otherwise follow the old value), and the client is told.
class BootSettingWrites
{
public:
    void request(bool isEnabled)
    {
        wanted_ = isEnabled;
        isPending_ = true;
    }
    // The value to write now, if any.
    std::optional<bool> next() const { return isPending_ ? std::optional<bool>(wanted_) : std::nullopt; }
    void onWritten(bool isEnabled, bool isWritten)
    {
        if (isWritten && isEnabled == wanted_) {
            isPending_ = false;
        }
    }
    bool isPending() const { return isPending_; }

private:
    bool wanted_ = false;
    bool isPending_ = false;
};

// Whether a Windscribe client (the GUI app, from the helper's own install directory) is running.
// Unknown when the process list cannot be read, or a process of that name cannot have its path read:
// never taken as "absent", which would remove protection a live client may still need.
enum class ClientPresence { kPresent, kAbsent, kUnknown };

enum class ImagePathCheck { kMatches, kOther, kUnreadable };
struct ProcessEntry {
    bool isClientName;      // the client's executable name (case-insensitive)
    ImagePathCheck path;    // its full image path against the helper's install directory
};

inline ClientPresence classifyClientPresence(bool isSnapshotRead, const std::vector<ProcessEntry> &processes)
{
    if (!isSnapshotRead) {
        return ClientPresence::kUnknown;
    }
    bool isUndecided = false;
    for (const auto &process : processes) {
        if (!process.isClientName) {
            continue;
        }
        if (process.path == ImagePathCheck::kMatches) {
            return ClientPresence::kPresent;
        }
        if (process.path == ImagePathCheck::kUnreadable) {
            isUndecided = true;
        }
    }
    return isUndecided ? ClientPresence::kUnknown : ClientPresence::kAbsent;
}

// A process list read to its end: Process32Next stopped because the list ended (ERROR_NO_MORE_FILES),
// not because of an error partway through it, which leaves the rest unread (taken as unknown: a
// client may be among the processes not read).
inline bool isProcessWalkComplete(bool isEndOfList)
{
    return isEndOfList;
}

// The SYSTEM recovery command (-firewall_off): it exits right after, so nothing it claims may be left
// to a retry. Success only with every part removed now: the main firewall, the IPv6 block, the session
// DNS filter, the DNS baseline (only once the firewall is gone) and the split tunnel callout objects.
inline bool isFirewallOffComplete(bool isFirewallOff, bool isIpv6Unblocked, bool isSessionDnsRemoved, bool isBaselineRemoved,
                                  bool isCalloutRemoved)
{
    return isFirewallOff && isIpv6Unblocked && isSessionDnsRemoved && isBaselineRemoved && isCalloutRemoved;
}

// A route recorded as the helper's (IpRoutes' volatile ledger), looked up after a restart. The record
// goes only when the route is known gone or not the recorded one; a lookup that failed otherwise (a
// transient error) keeps it, to be tried again, rather than leave a route this helper created unowned
// (never removed by it).
enum class RecordedRouteLookup { kSameRoute, kOtherRoute, kGone, kFailed };
enum class RecordedRouteAction { kAdopt, kForget, kRetry };
inline RecordedRouteAction planRecordedRoute(RecordedRouteLookup lookup)
{
    switch (lookup) {
    case RecordedRouteLookup::kSameRoute:
        return RecordedRouteAction::kAdopt;
    case RecordedRouteLookup::kOtherRoute:
    case RecordedRouteLookup::kGone:
        return RecordedRouteAction::kForget;
    case RecordedRouteLookup::kFailed:
    default:
        return RecordedRouteAction::kRetry;
    }
}
// Reading the ledger's values one by one: an error on one value is skipped, but a run of errors ends
// the read (a persistent failure must not loop forever), and the read is then incomplete (retried).
constexpr unsigned kMaxConsecutiveLedgerErrors = 8;

// The client that owns the rules: the process that sent this helper (or the previous instance, through
// the volatile record) its commands, by process id and creation time, so a client started later (a new
// session, after the old one crashed) is not taken for the owner of the old session's rules. A record
// whose process is gone, exited, or replaced by another under the same id is "gone"; a check that
// fails otherwise is unknown, never absent. Without a record (no client has sent commands since boot)
// the scan of the install directory's client decides, as before.
enum class OwnerCheck { kNoRecord, kAlive, kGone, kUnreadable };
inline ClientPresence ownerPresence(OwnerCheck owner, ClientPresence scanned)
{
    switch (owner) {
    case OwnerCheck::kAlive:
        return ClientPresence::kPresent;
    case OwnerCheck::kGone:
        return ClientPresence::kAbsent;
    case OwnerCheck::kUnreadable:
        return ClientPresence::kUnknown;
    case OwnerCheck::kNoRecord:
    default:
        return scanned;
    }
}
// A recorded owner against the process now found under its id. isOpened false: no such process
// (isNoSuchProcess) or the open failed for another reason (unreadable).
struct OwnerProcess {
    bool isOpened;
    bool isNoSuchProcess;
    bool isTimesRead;
    bool isCreationTimeEqual;
    bool isRunning;
    ImagePathCheck path;
};
inline OwnerCheck classifyOwner(bool hasRecord, const OwnerProcess &p)
{
    if (!hasRecord) {
        return OwnerCheck::kNoRecord;
    }
    if (!p.isOpened) {
        return p.isNoSuchProcess ? OwnerCheck::kGone : OwnerCheck::kUnreadable;
    }
    if (!p.isTimesRead) {
        return OwnerCheck::kUnreadable;
    }
    if (!p.isCreationTimeEqual || !p.isRunning) {
        return OwnerCheck::kGone;  // exited, or the id now belongs to another process
    }
    if (p.path == ImagePathCheck::kUnreadable) {
        return OwnerCheck::kUnreadable;
    }
    return p.path == ImagePathCheck::kMatches ? OwnerCheck::kAlive : OwnerCheck::kGone;
}

// The Always On setting a clean-up without a client is decided by: the value read from the registry,
// unless a write the client asked for is still pending (the client's latest choice is not known to be
// in force yet; "unresolved", treated like an unreadable setting: nothing is removed).
inline BootSetting effectiveBootSetting(BootSetting read, bool isWritePending)
{
    return isWritePending ? BootSetting::kUnreadable : read;
}

// Helper::runService's release on a stop. A stop requested through the service manager (a restart,
// an upgrade's or an uninstall's stop) while a client may still be running keeps every protection in
// place (the main firewall with its permits, the DNS baseline, the session DNS filter, the IPv6
// block) for the next helper instance; the client restores and confirms them. Windows shutdown, or
// no client running (the app was closed first, as the installer and uninstaller do), releases as
// before.
inline bool keepProtectionAtStop(bool isWindowsShutdown, ClientPresence presence)
{
    return !isWindowsShutdown && presence != ClientPresence::kAbsent;
}

// The helper's main firewall work that waits for a retry (process_command.cpp). The DNS baseline
// goes only once the main firewall is known to be off: with the firewall (and its LAN permit) still
// in force, removing it would let any program reach a router's DNS.
//  - Service start while the Always On setting or the firewall's state cannot be read: nothing is
//    touched (the saved firewall and DNS baseline stay) until both can be.
//  - A removal of the main firewall that failed (firewallOff, or service start with Always On
//    disabled): the firewall and the baseline stay, and the removal is retried.
//  - Service start with Always On disabled while a client is running (or that cannot be ruled out):
//    a helper restart in the client's session. Everything in place is kept for that client ("keep for
//    client") until it restores its state or turns the firewall off; the presence is checked again
//    periodically and only a client found absent ends the keep from the helper's side. Without a
//    client the firewall goes, and with it the session's DNS filter and IPv6 block, which no client
//    owns any more ("session clean-up").
//  - Always On enabled, but its blocks are not in force (no firewall, or one whose default blocks are
//    partly gone): put back by the helper itself, without waiting for the app, and tried again until they
//    are verified ("restore"). What is still in place stays. With no firewall at all and a client that
//    runs (or may), that client gets a short time to restore its own rules first: they hold the permits
//    its session and the user's remote access depend on, which the helper does not know.
// A firewallOff from the client decides afresh. Its firewallOn (runFirewallOn) ends what would remove
// something, but a restore only once the default blocks are read back as installed: the request can fail
// and leave everything as it was, and its client can be gone or hang before it asks again.
class PendingFirewallWork
{
public:
    enum class Action {
        kNone,            // nothing now (keep what is installed)
        kTurnOff,         // remove the main firewall, then report it with onTurnedOff()
        kAdoptBaseline,   // the firewall kept from before: keep (or build) its DNS baseline
        kRemoveBaseline,  // the main firewall is off: the DNS baseline goes too (then any session clean-up due)
        kRetryBaselineRemoval, // a baseline removal that failed, again (nothing else); onBaselineRemoved()
        kRestoreProtection     // Always On without its blocks: put them back (with the DNS baseline), then
                               // report it with onProtectionRestored()
    };
    // What the enforcement of Always On goes by: the default blocks as installed now (they matter only
    // with the firewall on), and the time, for the client's turn.
    struct Enforcement {
        RuleSetCheck blocks = RuleSetCheck::kVerified;
        uint64_t nowMs = 0;
    };
    static constexpr uint64_t kClientTurnMs = 15000;

    // Service start (and its retries): the Always On setting and the firewall's state, each of which
    // may be unreadable; then nothing is touched (the saved firewall and DNS baseline stay). Without
    // the client's presence (as before): no client.
    Action atStart(BootSetting setting, FirewallStatus status)
    {
        return atStart(setting, status, ClientPresence::kAbsent);
    }
    Action atStart(BootSetting setting, FirewallStatus status, ClientPresence presence)
    {
        return atStart(setting, status, presence, Enforcement());
    }
    Action atStart(BootSetting setting, FirewallStatus status, ClientPresence presence, Enforcement now)
    {
        setting = resolveNotRecorded(setting, status);
        if (setting == BootSetting::kUnreadable) {
            if (!isDecisionPending_) {
                // For onClientSetting(): only a client that ran before this start can have a session.
                isClientSeen_ = presence != ClientPresence::kAbsent;
            }
            isDecisionPending_ = true;
            return Action::kNone;
        }
        if (setting == BootSetting::kDisabled) {
            if (presence == ClientPresence::kAbsent) {
                isKeepingForClient_ = false;
                isSessionCleanupDue_ = true;
                return turnOff(true);
            }
            isKeepingForClient_ = true;
            return decide(status);
        }
        return enforce(status, presence, now);
    }
    // The client saved its Always On setting (outside a restore) while the start decision was still
    // pending, because the saved one could not be read or trusted: the client's choice settles it now.
    // On: the rules in place stay. Off: what the start would have done with it, if no client was seen
    // at the start (a boot: no session can own the rules); otherwise the rules stay, and that client
    // removes them itself if it wants to. It is never "kept for" (it would be refused until a restore).
    // On without the blocks: they are put back (that client's firewallOn, usually next, comes first).
    Action onClientSetting(bool isEnabled, FirewallStatus status)
    {
        return onClientSetting(isEnabled, status, Enforcement());
    }
    Action onClientSetting(bool isEnabled, FirewallStatus status, Enforcement now)
    {
        if (!isDecisionPending_ || isKeepingForClient_ || status == FirewallStatus::kUnknown) {
            return Action::kNone;
        }
        if (!isEnabled && !isClientSeen_) {
            return requestTurnOff();
        }
        return isEnabled ? enforce(status, ClientPresence::kPresent, now) : decide(status);
    }
    // The client's firewallOff. A client is here: a clean-up decided earlier without one is
    // superseded (the client owns the session's DNS filter and IPv6 block, through its own commands).
    Action requestTurnOff()
    {
        isSessionCleanupDue_ = false;
        return turnOff(false);
    }
    // The result of a kTurnOff: the baseline goes only with the main firewall.
    Action onTurnedOff(bool isOff)
    {
        if (!isOff) {
            return Action::kNone;  // retried
        }
        isTurnOffPending_ = false;
        isAbsenceTurnOff_ = false;
        return Action::kRemoveBaseline;
    }
    // Review round 5, 2: the result of removing the DNS baseline (both its sublayers, the current and the
    // first version's) after a kRemoveBaseline or kRetryBaselineRemoval. Until it is removed, the work is
    // pending (no removal is reported done, isPending()) and retry() removes it again.
    void onBaselineRemoved(bool isRemoved) { isBaselineRemovalPending_ = !isRemoved; }
    bool isBaselineRemovalPending() const { return isBaselineRemovalPending_; }
    // The result of a kRestoreProtection: whether the default blocks were read back as installed. Until
    // then it is tried again.
    void onProtectionRestored(bool isVerified) { isRestorePending_ = !isVerified; }
    bool isRestorePending() const { return isRestorePending_; }
    // The client's firewallOn, before it is applied: every removal is obsolete. A clean-up decided without
    // a client is superseded: the new client owns what is installed. Whether the protection is in force is
    // not known before onFirewallOnApplied(), so a pending restore and start decision stay until then.
    void onFirewallOn()
    {
        isBaselineRemovalPending_ = false;
        isTurnOffPending_ = false;
        isAbsenceTurnOff_ = false;
        isKeepingForClient_ = false;
        isSessionCleanupDue_ = false;
    }
    // The firewallOn was tried, whatever it answered: what is in force now decides (review of 8643cf94).
    // The default blocks verified: nothing is left to restore, and the client's rules are not touched. Always
    // On enabled (or not known) without that: the helper goes on by itself. The client's turn is not extended
    // by a request that failed; it starts here if none is running. Always On disabled: the client alone
    // decides about its firewall.
    void onFirewallOnApplied(BootSetting setting, FirewallStatus status, Enforcement now)
    {
        isDecisionPending_ = false;
        if (setting == BootSetting::kDisabled || (status == FirewallStatus::kOn && now.blocks == RuleSetCheck::kVerified)) {
            endRestore();
            return;
        }
        isRestorePending_ = true;
        isBaselineKept_ = true;  // the client's request has set the DNS baseline up; not taken over again
        if (!clientTurnStartMs_) {
            clientTurnStartMs_ = now.nowMs;
        }
    }
    // The client restored its state (restoreClientState): the keep ends; what the client asked for
    // is in place now, and no clean-up decided without it applies any more.
    void onRestored()
    {
        isKeepingForClient_ = false;
        if (isAbsenceTurnOff_) {
            isTurnOffPending_ = false;
            isAbsenceTurnOff_ = false;
        }
        isSessionCleanupDue_ = false;
    }
    // A restore whose firewall step did not commit (the rules kept from before are still in force):
    // the keep goes on, and the client retries.
    void keepForClient() { isKeepingForClient_ = true; }
    // The periodic retry, with the setting (effectiveBootSetting: a pending write counts as
    // unreadable), the firewall's state and the client's presence read now (the presence matters only
    // for a decision still pending with Always On disabled).
    Action retry(BootSetting setting, FirewallStatus status)
    {
        return retry(setting, status, ClientPresence::kAbsent);
    }
    Action retry(BootSetting setting, FirewallStatus status, ClientPresence presence)
    {
        return retry(setting, status, presence, Enforcement());
    }
    Action retry(BootSetting setting, FirewallStatus status, ClientPresence presence, Enforcement now)
    {
        if (isTurnOffPending_) {
            if (isAbsenceTurnOff_) {
                // A removal decided by the helper alone (no client): revalidated before every
                // attempt. Only while Always On is still known to be disabled and no client is
                // known to run. Enabled since, or a client back: the removal ends for good and the
                // rules stay (a client back is kept for, to restore its state). Not readable, a write
                // pending, or the presence unknown: nothing now, checked again.
                if (setting == BootSetting::kEnabled || presence == ClientPresence::kPresent) {
                    isTurnOffPending_ = false;
                    isAbsenceTurnOff_ = false;
                    isSessionCleanupDue_ = false;
                    isBaselineRemovalPending_ = false;  // the firewall stays, and its baseline with it
                    isKeepingForClient_ = presence == ClientPresence::kPresent && setting != BootSetting::kEnabled;
                    return Action::kAdoptBaseline;
                }
                if (setting != BootSetting::kDisabled || presence != ClientPresence::kAbsent) {
                    return Action::kNone;
                }
            }
            return Action::kTurnOff;
        }
        if (isRestorePending_) {
            setting = resolveNotRecorded(setting, status);
            if (setting == BootSetting::kEnabled) {
                return enforce(status, presence, now);
            }
            if (setting != BootSetting::kDisabled) {
                return Action::kNone;  // not known now: checked again
            }
            if (status == FirewallStatus::kUnknown) {
                return Action::kNone;  // likewise
            }
            // Turned off since. Without a client: as at a start. Otherwise that client decides about the
            // rules in place; without any, the DNS baseline goes.
            endRestore();
            return presence == ClientPresence::kAbsent ? atStart(setting, status, presence, now) : decide(status);
        }
        if (isDecisionPending_) {
            if (isKeepingForClient_ && setting == BootSetting::kDisabled) {
                return decide(status);
            }
            return atStart(setting, status, presence, now);
        }
        if (isSessionCleanupDue_) {
            // The firewall is off; its baseline removal and the session clean-up after it, again,
            // revalidated like the removal: a client back, or Always On enabled since, supersedes it
            // (what is installed stays); not known either way: nothing now.
            // A baseline removal that failed is retried in any case (the main firewall is off already).
            if (setting == BootSetting::kEnabled || presence == ClientPresence::kPresent) {
                isSessionCleanupDue_ = false;
                return baselineRetry();
            }
            if (setting != BootSetting::kDisabled || presence != ClientPresence::kAbsent) {
                return baselineRetry();
            }
            return Action::kRemoveBaseline;
        }
        return baselineRetry();
    }
    // While keeping for a client: the presence and the Always On setting read now, under the same lock
    // (effectiveBootSetting: a write still pending counts as unreadable). Present or unknown keeps.
    // A client found absent ends the keep:
    //  - Always On disabled: the firewall and the session's rules go (no one owns them any more);
    //  - Always On enabled: nothing is removed or rebuilt (the firewall stays, with its DNS baseline, as on an
    //    ordinary exit in that mode); the keep ends so the next client's commands are taken;
    //  - not readable, or a write pending: nothing changes, and the keep goes on (checked again).
    Action onPresenceChecked(ClientPresence presence, BootSetting setting)
    {
        if (!isKeepingForClient_ || presence != ClientPresence::kAbsent) {
            return Action::kNone;
        }
        if (setting == BootSetting::kEnabled) {
            isKeepingForClient_ = false;
            return Action::kNone;  // everything in place stays
        }
        if (setting != BootSetting::kDisabled) {
            return Action::kNone;
        }
        isSessionCleanupDue_ = true;
        return turnOff(true);
    }
    bool isKeepingForClient() const { return isKeepingForClient_; }
    // The session's DNS filter and IPv6 block are to go (no client owns them), once the main firewall
    // is off. Cleared by onSessionCleanedUp() when the DNS filter's removal committed.
    bool isSessionCleanupDue() const { return isSessionCleanupDue_ && !isTurnOffPending_; }
    void onSessionCleanedUp(bool isDone)
    {
        if (isDone) {
            isSessionCleanupDue_ = false;
        }
    }
    bool isPending() const
    {
        return isTurnOffPending_ || isDecisionPending_ || isSessionCleanupDue_ || isBaselineRemovalPending_ || isRestorePending_;
    }

private:
    Action baselineRetry() const { return isBaselineRemovalPending_ ? Action::kRetryBaselineRemoval : Action::kNone; }

    // fromAbsence: decided by the helper (no client), not asked for by one; see retry().
    Action turnOff(bool fromAbsence)
    {
        isDecisionPending_ = false;
        isTurnOffPending_ = true;
        isAbsenceTurnOff_ = fromAbsence;
        isKeepingForClient_ = false;
        endRestore();
        return Action::kTurnOff;
    }

    void endRestore()
    {
        isRestorePending_ = false;
        isBaselineKept_ = false;
        clientTurnStartMs_.reset();
    }

    // Always On is enabled: the setting is worth something only with its blocks in force, so they, not the
    // sublayer's existence, decide.
    Action enforce(FirewallStatus status, ClientPresence presence, Enforcement now)
    {
        isDecisionPending_ = status == FirewallStatus::kUnknown && !isRestorePending_;
        if (status == FirewallStatus::kUnknown) {
            return Action::kNone;
        }
        isBaselineRemovalPending_ = false;  // the DNS baseline is wanted
        isRestorePending_ = true;
        if (status == FirewallStatus::kOff) {
            if (presence != ClientPresence::kAbsent) {
                if (!clientTurnStartMs_) {
                    clientTurnStartMs_ = now.nowMs;
                }
                if (now.nowMs - *clientTurnStartMs_ < kClientTurnMs) {
                    return Action::kNone;
                }
            }
            return Action::kRestoreProtection;
        }
        if (now.blocks == RuleSetCheck::kMissing) {
            return Action::kRestoreProtection;  // only adds to what is there
        }
        // In force, or not known (then checked again): its DNS baseline is kept or built, once.
        const bool isKeptAlready = isBaselineKept_;
        isBaselineKept_ = true;
        if (now.blocks == RuleSetCheck::kVerified) {
            endRestore();
        }
        return isKeptAlready ? Action::kNone : Action::kAdoptBaseline;
    }

    Action decide(FirewallStatus status)
    {
        isDecisionPending_ = status == FirewallStatus::kUnknown;
        switch (status) {
        case FirewallStatus::kOn:
            isBaselineRemovalPending_ = false;  // the firewall in place keeps (or rebuilds) its baseline
            return Action::kAdoptBaseline;
        case FirewallStatus::kOff:
            return Action::kRemoveBaseline;
        default:
            return Action::kNone;
        }
    }

    bool isDecisionPending_ = false;
    bool isClientSeen_ = false;  // a client ran (or could not be ruled out) at the start whose decision is pending
    bool isTurnOffPending_ = false;
    bool isAbsenceTurnOff_ = false;
    bool isKeepingForClient_ = false;
    bool isSessionCleanupDue_ = false;
    bool isBaselineRemovalPending_ = false;
    bool isRestorePending_ = false;    // Always On is enabled and its blocks are not known to be in force
    bool isBaselineKept_ = false;      // meanwhile: kAdoptBaseline was given
    std::optional<uint64_t> clientTurnStartMs_;
};

// The client's firewallOn, sent alone or as a step of restoreClientState (requireComplete), in its order:
// the DNS baseline first, then the firewall, and only then what still has to be done without the client.
// Any of it can fail, and an exception can end it: what was pending before stays pending then.
// Backend:
//   bool enableBaseline();                                  // whether the DNS baseline is in place
//   Applied apply(bool holdLanPermit, bool requireComplete);
//   void endStartupLanHold();                               // the LAN permit's removal, wanted since a start without the baseline
//   Observed observe();                                     // the setting, the firewall and its default blocks now
struct FirewallOnApplied {
    bool isCommitted;  // the rules in place were replaced; false: they are exactly as before
    bool isComplete;   // committed with every permit asked for
};
struct FirewallOnObserved {
    BootSetting setting;
    FirewallStatus status;
    PendingFirewallWork::Enforcement now;
};
struct FirewallOnResult {
    bool isBaselineInPlace;
    FirewallOnApplied applied;
};
template <class Backend>
FirewallOnResult runFirewallOn(PendingFirewallWork &work, Backend &backend, bool requireComplete)
{
    work.onFirewallOn();
    const bool isBaselineInPlace = backend.enableBaseline();
    const FirewallOnApplied applied = backend.apply(!isBaselineInPlace, requireComplete);
    if (isBaselineInPlace || applied.isCommitted) {
        // Covered by the baseline, or held by the new rules. Otherwise the old rules, LAN permit included,
        // are still there without it, and the permit must still go.
        backend.endStartupLanHold();
    }
    const FirewallOnObserved observed = backend.observe();
    work.onFirewallOnApplied(observed.setting, observed.status, observed.now);
    return {isBaselineInPlace, applied};
}

// Review round 5, 2: the client's firewallOff whose removal (the main firewall, then the DNS baseline)
// did not complete at once. It is recorded as applied (the report's applied digest) when a retry
// completes the removal, once; a firewallOn supersedes it. Before, an off that failed was never
// recorded however its retry ended, and one whose baseline removal failed was recorded at once.
class PendingOffRecord
{
public:
    // The firewallOff's answer: isOff is that nothing of the removal is pending.
    void onOffAnswered(const std::string &pars, bool isOff)
    {
        if (isOff) {
            pars_.reset();
        } else {
            pars_ = pars;
        }
    }
    void onFirewallOn() { pars_.reset(); }
    // After a retry: the parameters to record as applied now, once the removal is no longer pending.
    std::optional<std::string> takeCompleted(bool isRemovalPending)
    {
        if (!pars_ || isRemovalPending) {
            return std::nullopt;
        }
        std::optional<std::string> done = std::move(pars_);
        pars_.reset();
        return done;
    }
    bool isWaiting() const { return pars_.has_value(); }

private:
    std::optional<std::string> pars_;
};

// Commands the helper takes while it keeps a client's protection after a restart: the client must
// restore its state first (restoreClientState), so a command sent before it noticed the restart
// cannot change the new instance's empty state (a firewall rebuilt without the split-tunnel permits,
// say). Read-only queries, the restore itself and the client's firewallOff (the user's mode says off)
// are taken.
enum class CommandKind { kReadOnly, kRestore, kFirewallOff, kMutating };
inline bool isAllowedWhileKeeping(CommandKind kind)
{
    return kind != CommandKind::kMutating;
}

// restoreClientState: the client's state as a list of the existing commands, in this order; each is
// optional. Without a firewall step (the client has not decided its firewall in this session) the
// firewall in place is kept as it is: an empty history is no reason to remove it. The split tunneling settings follow the connect status
// (SplitTunneling::setSettings needs the adapter to build the Exclusive-mode permits) and both come
// before the firewall, which builds its permits from them in one transaction; the session's DNS and
// IPv6 rules follow the firewall, like a connection's.
enum class RestoreStep { kAlwaysOn = 0, kConnectStatus, kSplitTunnel, kFirewall, kSessionDns, kIpv6, kInvalid };
inline bool isValidRestoreSequence(const std::vector<RestoreStep> &steps)
{
    // Any subset in order; none at all is valid too (a client that has sent nothing yet: the keep
    // ends with everything in place as it is, like a restore without a firewall step).
    int last = -1;
    for (RestoreStep step : steps) {
        const int ordinal = static_cast<int>(step);
        if (step == RestoreStep::kInvalid || ordinal <= last) {
            return false;  // unknown, repeated or out of order
        }
        last = ordinal;
    }
    return true;
}

// The DNS baseline is removed only with both its sublayers gone: the current one and the first
// version's (its blocks are the baseline's too). A sublayer delete that fails for another reason than
// "not found" is a failure (removeSublayerWithFilters), not logged and taken for done.
inline bool isBaselineRemovalComplete(bool isLegacyRemoved, bool isCurrentRemoved)
{
    return isLegacyRemoved && isCurrentRemoved;
}
// The result of deleting a sublayer whose filters are all gone: done, or already gone; any other
// error leaves it (the transaction is aborted).
inline bool isSublayerDeleteDone(bool isSuccess, bool isNotFound)
{
    return isSuccess || isNotFound;
}

// The split tunneling settings applied: the state was updated, and while split tunneling is on every
// excluded program that exists was identified (an unresolved one has no permit: a firewall built from
// these settings would replace the kept rules with a set missing it). A program that does not exist is
// skipped, as before (it cannot run). Routes are not permits: they are reported apart
// (areSplitTunnelRoutesApplied) and keep the protection from being confirmed until in place.
inline bool isSplitStepApplied(bool isUpdated, bool isEnabled, bool areAppsResolved)
{
    return isUpdated && (!isEnabled || areAppsResolved);
}

// restoreClientState's outcome. The connect status and split tunneling steps set up what the
// firewall's build takes its split-tunnel permits from: if one of them failed (the split tunnel
// driver did not start, say, so the exclusions never reached the firewall's request), the firewall is not rebuilt; the rules kept from the previous instance (with their
// permits) stay. A firewall step that commits ends the keep: the rules in place are this client's now,
// and the steps after it that failed (the session DNS filter, the IPv6 block) are reported for the
// client to repair with another restore. Only every step done is a complete restore.
struct RestoreOutcome {
    bool shouldRunFirewall;  // only asked before the firewall step
    bool endsKeep;
    bool isComplete;
};
class RestoreProgress
{
public:
    explicit RestoreProgress(bool hasFirewallStep) : hasFirewallStep_(hasFirewallStep) {}
    // Whether the firewall step may replace the rules in place: the steps it builds from (connect
    // status, split tunneling) applied. (Always On is a registry value: its failure does not change
    // what the firewall is built from; it is reported, and retried by the helper.)
    // A removal (firewallOff) does not build anything from them: it runs whatever they returned, so a
    // user's request to turn the firewall off is never held by an exclusion that cannot be identified.
    bool shouldRunFirewall(bool isRemoval = false) const { return isRemoval || arePrerequisitesDone_; }
    void onStep(RestoreStep step, bool isDone)
    {
        areAllDone_ = areAllDone_ && isDone;
        if (step == RestoreStep::kConnectStatus || step == RestoreStep::kSplitTunnel) {
            arePrerequisitesDone_ = arePrerequisitesDone_ && isDone;
        }
        if (step == RestoreStep::kFirewall) {
            isFirewallCommitted_ = isDone;
        }
    }
    RestoreOutcome outcome() const
    {
        const bool endsKeep = !hasFirewallStep_ || isFirewallCommitted_;
        return {arePrerequisitesDone_, endsKeep, endsKeep && areAllDone_};
    }

private:
    bool hasFirewallStep_;
    bool areAllDone_ = true;
    bool arePrerequisitesDone_ = true;
    bool isFirewallCommitted_ = false;
};

// Ipv6Firewall: the IPv6 block (outside the tunnel) requested apart from what is installed. A block
// request rebuilds the rules (tunnel adapter, Allow LAN and split tunneling as they are now); one that
// commits has its blocks in, and may still miss a permit (an excluded app's IPv6, say), which is
// retried while the blocks stay. Lifting it is retried until committed and checked gone; what a
// previous process left installed is unknown, so the first lift always runs. A settings change (split
// tunneling) rebuilds only while the block is wanted: it does not turn a pending lift into a block.
class Ipv6BlockSync
{
public:
    enum class Step { kNothing, kBlock, kUnblock };

    void requestBlock()
    {
        hasRequest_ = true;
        isBlockWanted_ = true;
        isRebuildNeeded_ = true;
    }
    void requestUnblock()
    {
        hasRequest_ = true;
        isBlockWanted_ = false;
    }
    // Split tunneling's mode, apps or addresses changed.
    void onSettingsChanged()
    {
        if (isBlockWanted_) {
            isRebuildNeeded_ = true;
        }
    }

    Step step() const
    {
        if (!hasRequest_) {
            return Step::kNothing;
        }
        if (isBlockWanted_) {
            const bool isDone = installed_ == Installed::kBlocked && !isRebuildNeeded_ && arePermitsComplete_;
            return isDone ? Step::kNothing : Step::kBlock;
        }
        return installed_ == Installed::kUnblocked ? Step::kNothing : Step::kUnblock;
    }
    bool isPending() const { return step() != Step::kNothing; }
    // Whether the installed block may be updated in place (its address filters), rather than rebuilt.
    bool canUpdateInPlace() const { return isBlockWanted_ && installed_ == Installed::kBlocked && !isRebuildNeeded_; }

    // A block rebuild committed with its blocks in; arePermitsComplete false if a permit is missing.
    void onBlockCommitted(bool arePermitsComplete)
    {
        installed_ = Installed::kBlocked;
        isRebuildNeeded_ = false;
        arePermitsComplete_ = arePermitsComplete;
    }
    void onUnblockCommitted() { installed_ = Installed::kUnblocked; }
    // An in-place update that did not commit: the next attempt rebuilds.
    void onUpdateFailed() { isRebuildNeeded_ = true; }
    // An attempt that did not commit leaves the rules (and this) as they were.
    void onFailed() {}
    bool isBlockInstalled() const { return installed_ == Installed::kBlocked; }

private:
    enum class Installed { kUnknown, kBlocked, kUnblocked };
    bool hasRequest_ = false;
    bool isBlockWanted_ = false;
    bool isRebuildNeeded_ = false;
    bool arePermitsComplete_ = true;
    Installed installed_ = Installed::kUnknown;
};

} // namespace scoped_permits
