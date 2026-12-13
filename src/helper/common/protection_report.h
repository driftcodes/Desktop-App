#pragma once

#include <string>

// What a Windows helper has in place, read from its own state (getProtectionReport), for the client
// to confirm its protection after a helper restart and in its periodic health check rather than
// assume it from what it asked for. Serialized field by field in this order (process_command.cpp,
// Helper_win::getProtectionReport).
struct ProtectionReport
{
    std::string instanceId;
    bool isKeepingForClient = false;          // rules kept from a previous instance, waiting for the restore
    int firewall = 2;                         // scoped_permits::FirewallStatus: 0 on, 1 off, 2 unknown
    bool areSplitTunnelPermitsInSync = false; // the firewall's app and address exclusions match the settings
    bool isFirewallWorkPending = true;        // a removal, decision, LAN hold or session clean-up is pending
    bool isDnsBaselineInPlace = false;
    bool isSessionDnsOn = false;              // the session DNS filter's rules are this instance's
    bool isSessionDnsComplete = false;
    int sessionDnsOwner = 0;                  // DnsLeakFilterOwner
    bool isIpv6BlockInstalled = false;
    bool isIpv6Pending = true;
    bool isSplitTunnelEnabled = false;
    bool areSplitTunnelAppsResolved = false;
    bool areSplitTunnelRoutesApplied = false;
};

namespace protection_report {

// What the client wants in place now.
struct Wanted
{
    bool isFirewallOn = false;
    bool isSplitTunnelEnabled = false;
    bool isSessionDnsOn = false;      // the session DNS filter (a connection, or a proxied session)
    int sessionDnsOwner = 0;          // whose (DnsLeakFilterOwner)
    bool isIpv6Blocked = false;
};

enum class Verdict {
    kHealthy,      // everything wanted is confirmed in place
    kIncomplete,   // something wanted is missing, incomplete, owned by another or still pending
    kUnknown,      // the helper could not read its firewall's state, or gave no report
    kRestoreNeeded // the helper keeps rules for a client to restore (a restart): restore first
};

// The firewall's state as reported: 0 on, 1 off, 2 unknown (scoped_permits::FirewallStatus).
inline Verdict classify(bool hasReport, const ProtectionReport &r, const Wanted &w)
{
    if (!hasReport) {
        return Verdict::kUnknown;
    }
    if (r.isKeepingForClient) {
        return Verdict::kRestoreNeeded;
    }
    if (r.firewall == 2) {
        return Verdict::kUnknown;
    }
    if (w.isFirewallOn) {
        if (r.firewall != 0 || !r.isDnsBaselineInPlace || !r.areSplitTunnelPermitsInSync || r.isFirewallWorkPending) {
            return Verdict::kIncomplete;
        }
    }
    if (w.isSplitTunnelEnabled && (!r.isSplitTunnelEnabled || !r.areSplitTunnelAppsResolved || !r.areSplitTunnelRoutesApplied)) {
        return Verdict::kIncomplete;
    }
    if (w.isSessionDnsOn && (!r.isSessionDnsOn || !r.isSessionDnsComplete || r.sessionDnsOwner != w.sessionDnsOwner)) {
        return Verdict::kIncomplete;
    }
    if (w.isIpv6Blocked && (!r.isIpv6BlockInstalled || r.isIpv6Pending)) {
        return Verdict::kIncomplete;
    }
    return Verdict::kHealthy;
}

// Whether a report that is not healthy calls for a restore now: a new helper instance, rules kept
// for the client, or protection the client wants that is missing (also from the same instance: a BFE
// restart, say, removed the non-persistent permits). An unknown state is retried, not restored over.
inline bool needsRestore(const std::string &knownInstanceId, bool hasReport, const ProtectionReport &r, Verdict verdict)
{
    if (!hasReport) {
        return false;
    }
    if (!knownInstanceId.empty() && r.instanceId != knownInstanceId) {
        return true;
    }
    return verdict == Verdict::kRestoreNeeded || verdict == Verdict::kIncomplete;
}

// The client's restore after a helper restart: a first attempt at once, then three more rounds
// 2, 5 and 10 s apart; after the last one the protection is reported "not confirmed" and no more
// restores are made for that helper instance until its state changes (a healthy report, or another
// instance).
class RestoreRounds
{
public:
    // The delay before the next attempt, in ms; -1 when the rounds are over.
    int nextDelayMs() const
    {
        static const int kDelays[] = {0, 2000, 5000, 10000};
        return failedAttempts_ < 4 ? kDelays[failedAttempts_] : -1;
    }
    void onFailed() { ++failedAttempts_; }
    void reset() { failedAttempts_ = 0; }
    bool isExhausted() const { return nextDelayMs() < 0; }

private:
    int failedAttempts_ = 0;
};

// The client's periodic health check (every 5 s, and at once when the pipe was reconnected): what to
// do with a report. A restore is due at once for another helper instance than the one this client's
// state is in, or one that keeps rules for the client; for missing protection in the same instance
// (a BFE restart, say, removed the non-persistent permits) only when it is still missing at the next
// check, so a rebuild in progress is not taken for a loss. An unknown state is never restored over.
// After the restore rounds for an instance are over, no more restores for it until it is healthy
// again or another instance answers.
class HealthCheck
{
public:
    enum class Decision { kNone, kConfirmed, kRestore };

    // canRestore: the client can restore now (it has finished starting).
    Decision onReport(const std::string &knownInstanceId, bool hasReport, const ProtectionReport &r, const Wanted &w,
                      bool canRestore)
    {
        if (!hasReport) {
            return Decision::kNone;
        }
        const Verdict verdict = classify(true, r, w);
        const bool isOtherInstance = !knownInstanceId.empty() && r.instanceId != knownInstanceId;
        if (verdict == Verdict::kHealthy && !isOtherInstance) {
            incompleteChecks_ = 0;
            rounds_.reset();
            exhaustedInstanceId_.clear();
            return Decision::kConfirmed;
        }
        if (verdict == Verdict::kUnknown) {
            return Decision::kNone;
        }
        const bool isUrgent = isOtherInstance || verdict == Verdict::kRestoreNeeded;
        if (!isUrgent && ++incompleteChecks_ < 2) {
            return Decision::kNone;
        }
        if (!canRestore || r.instanceId == exhaustedInstanceId_) {
            return Decision::kNone;
        }
        return Decision::kRestore;
    }
    // The delay before the restore now due (ms).
    int restoreDelayMs() const { return rounds_.nextDelayMs(); }
    // A restore's result: the delay before the next round, or -1 (succeeded, or the rounds are over:
    // isNotConfirmed() then).
    int onRestoreResult(const std::string &instanceId, bool isRestored)
    {
        incompleteChecks_ = 0;
        if (isRestored) {
            rounds_.reset();
            exhaustedInstanceId_.clear();
            return -1;
        }
        rounds_.onFailed();
        if (rounds_.isExhausted()) {
            exhaustedInstanceId_ = instanceId;
            rounds_.reset();
            return -1;
        }
        return rounds_.nextDelayMs();
    }
    bool isNotConfirmed() const { return !exhaustedInstanceId_.empty(); }

private:
    RestoreRounds rounds_;
    int incompleteChecks_ = 0;
    std::string exhaustedInstanceId_;
};

// The pipe to the helper is lost (it stopped, or hangs): the client keeps trying to reach it for
// this long before it gives up (and exits, as before), so a service restart is not taken for a lost
// service.
constexpr int kLostConnectionGraceMs = 30000;
inline bool shouldGiveUpOnHelper(long long msSinceLost)
{
    return msSinceLost >= kLostConnectionGraceMs;
}

} // namespace protection_report
