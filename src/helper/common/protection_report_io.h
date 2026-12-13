#pragma once

#include <string>

#include "protection_report.h"

// The protection report on the wire: the helper writes it (process_command.cpp) and the client reads
// it (Helper_win) field by field in this one order, so the two cannot drift apart. serialize and
// deserialize are the IPC's own (serializeResult; deserializeAnswer / deserializePars), passed in so
// this header needs neither side's IPC code.
namespace protection_report {

template <typename Report, typename Fn>
auto withReportFields(Report &r, Fn &&fn)
{
    return fn(r.instanceId, r.isKeepingForClient, r.firewall, r.areSplitTunnelPermitsInSync,
              r.isFirewallWorkPending, r.isDnsBaselineInPlace, r.isSessionDnsOn, r.isSessionDnsComplete,
              r.sessionDnsOwner, r.isIpv6BlockInstalled, r.isIpv6Pending, r.isSplitTunnelEnabled,
              r.areSplitTunnelAppsResolved, r.areSplitTunnelRoutesApplied, r.firewallRules, r.dnsBaselineRules,
              r.sessionDnsRules, r.ipv6Rules, r.appliedDigests);
}

template <typename Serialize>
std::string writeReport(const ProtectionReport &r, Serialize serialize)
{
    return withReportFields(r, [&](const auto &...fields) { return serialize(fields...); });
}

// deserialize(data, fields...) returns whether every field was read. A report that does not read
// whole, or has no instance id, is no report (it confirms nothing).
template <typename Deserialize>
bool readReport(const std::string &data, ProtectionReport &r, Deserialize deserialize)
{
    r = ProtectionReport();
    if (data.empty()) {
        return false;
    }
    if (!withReportFields(r, [&](auto &...fields) { return static_cast<bool>(deserialize(data, fields...)); })) {
        r = ProtectionReport();
        return false;
    }
    return !r.instanceId.empty();
}

} // namespace protection_report
