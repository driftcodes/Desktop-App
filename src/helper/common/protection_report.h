#pragma once

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

#include "dns_filter_ownership.h"

// What a Windows helper has in place, read from its own state and checked against what Windows has
// installed (getProtectionReport), for the client to confirm its protection after a helper restart and
// in its periodic health check rather than assume it from what it asked for. Serialized field by field
// in this order (process_command.cpp, Helper_win::getProtectionReport).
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
    // Checked against the filters Windows has installed now (protection_report::Check), not the
    // helper's own records alone.
    int firewallRules = 3;                    // the main firewall's filters, one by one
    int dnsBaselineRules = 3;                 // the DNS baseline's global blocks
    int sessionDnsRules = 3;                  // the session DNS filter's blocks
    int ipv6Rules = 3;                        // the IPv6 block
    // For each restorable command (protection_report::Step order): stepDigest() of the parameters
    // this instance last applied completely, 0 if none (or the last one did not apply completely).
    std::vector<uint64_t> appliedDigests;
};

namespace protection_report {

// A rule set checked against what Windows has installed.
enum class Check {
    kVerified = 0,   // in place
    kMissing = 1,    // (partly) gone
    kUnreadable = 2, // could not be read: not known to be in place
    kUnknownSet = 3, // kept from a previous instance: this one has no record of it (or no report field)
    kAbsent = 4,     // not installed, and not expected to be
    kNotRemoved = 5  // no longer expected, but its removal has not completed (still installed, or not known)
};

// Review round 5, 2: a rule set that was turned off (the DNS baseline after the main firewall went),
// checked against Windows rather than taken from the intent: absent only when its removal committed
// and every sublayer it may have used (the current and the first version's) reads back as gone.
inline Check removedRuleSetCheck(bool isRemovalPending, bool isReadable, bool areSublayersGone)
{
    if (isRemovalPending) {
        return Check::kNotRemoved;
    }
    if (!isReadable) {
        return Check::kUnreadable;
    }
    return areSublayersGone ? Check::kAbsent : Check::kNotRemoved;
}

// A count of the block filters a sublayer holds can show a set is gone (none left) but never that it
// is whole: one surviving inbound block says nothing about the outbound one, nor one target about the
// others. So a positive count is "not known to be whole" (kUnknownSet), never kVerified; the helper
// verifies by recorded filter ids instead (checkRecordedRuleSet). Kept for callers that only list.
inline Check checkInstalledBlocks(bool isExpected, bool isReadable, size_t blocks)
{
    if (!isExpected) {
        return Check::kAbsent;
    }
    if (!isReadable) {
        return Check::kUnreadable;
    }
    return blocks > 0 ? Check::kUnknownSet : Check::kMissing;
}

// A rule set checked filter by filter, by the ids this instance recorded when its last rebuild
// committed (not by counting what its sublayer holds: one surviving inbound block says nothing about
// the outbound one, and one surviving target nothing about the others). Each block rule is one
// addFilterV4/V6 call: an outbound (ALE connect) and an inbound (ALE receive/accept) filter.
constexpr size_t kFiltersPerBlockRule = 2;
struct RecordedRuleSet
{
    bool isExpected = false;          // the set should be installed now
    bool isKnown = false;             // this instance built the set in place (and recorded its ids)
    size_t requiredBlockRules = 0;    // block rules the committed plan has (0: a known empty plan)
    std::vector<size_t> blockRuleIds; // committed filter ids per block rule
    size_t missing = 0;               // recorded ids (blocks and permits) Windows does not have
    size_t unreadable = 0;            // recorded ids whose lookup failed
};
inline Check checkRecordedRuleSet(const RecordedRuleSet &s)
{
    if (!s.isExpected) {
        return Check::kAbsent;
    }
    if (!s.isKnown) {
        return Check::kUnknownSet;
    }
    if (s.blockRuleIds.size() != s.requiredBlockRules) {
        return Check::kMissing;
    }
    for (size_t ids : s.blockRuleIds) {
        if (ids != kFiltersPerBlockRule) {
            return Check::kMissing;  // a direction (or family) was never in
        }
    }
    if (s.missing > 0) {
        return Check::kMissing;
    }
    return s.unreadable > 0 ? Check::kUnreadable : Check::kVerified;
}

// The commands a restore replays, in this order (scoped_permits::RestoreStep).
enum Step { kStepAlwaysOn = 0, kStepConnectStatus, kStepSplitTunnel, kStepFirewall, kStepSessionDns, kStepIpv6, kStepCount };

// The identity of a command with its parameters, as both sides see the serialized bytes (FNV-1a);
// never 0, which stands for "none".
inline uint64_t stepDigest(int cmdId, const std::string &pars)
{
    uint64_t h = 1469598103934665603ULL;
    const auto mix = [&h](unsigned char c) {
        h ^= c;
        h *= 1099511628211ULL;
    };
    for (int i = 0; i < 4; ++i) {
        mix(static_cast<unsigned char>((static_cast<uint32_t>(cmdId) >> (8 * i)) & 0xFF));
    }
    for (char c : pars) {
        mix(static_cast<unsigned char>(c));
    }
    return h == 0 ? 1 : h;
}

// What the client wants in place now.
struct Wanted
{
    bool isFirewallOn = false;
    bool isSplitTunnelEnabled = false;
    bool isSessionDnsOn = false;      // the session DNS filter (a connection, or a proxied session)
    int sessionDnsOwner = 0;          // whose (DnsLeakFilterOwner)
    bool isIpv6Blocked = false;
    // stepDigest() of the parameters of each command last sent (Step order), 0 for none.
    std::vector<uint64_t> digests;
};

enum class Verdict {
    kHealthy,      // everything wanted is confirmed in place
    kIncomplete,   // something wanted is missing, incomplete, another's, not what was asked for, or pending
    kUnknown,      // the helper could not read its state, or gave no (or a malformed) report
    kRestoreNeeded // the helper keeps rules for a client to restore (a restart): restore first
};

inline Verdict classify(bool hasReport, const ProtectionReport &r, const Wanted &w)
{
    if (!hasReport || r.instanceId.empty()) {
        return Verdict::kUnknown;
    }
    if (r.isKeepingForClient) {
        return Verdict::kRestoreNeeded;
    }
    if (r.firewall == 2) {
        return Verdict::kUnknown;
    }
    bool isUnreadable = false;
    bool isMissing = false;
    const auto need = [&](int check) {
        if (check == static_cast<int>(Check::kVerified)) {
            return;
        }
        if (check == static_cast<int>(Check::kUnreadable)) {
            isUnreadable = true;
        } else {
            isMissing = true;  // missing, a set this instance did not build, absent, or a value not known
        }
    };
    if (w.isFirewallOn) {
        if (r.firewall != 0 || !r.isDnsBaselineInPlace || !r.areSplitTunnelPermitsInSync || r.isFirewallWorkPending) {
            isMissing = true;
        }
        need(r.firewallRules);
        need(r.dnsBaselineRules);
    }
    if (w.isSplitTunnelEnabled && (!r.isSplitTunnelEnabled || !r.areSplitTunnelAppsResolved || !r.areSplitTunnelRoutesApplied)) {
        isMissing = true;
    }
    if (w.isSessionDnsOn) {
        if (!r.isSessionDnsOn || !r.isSessionDnsComplete || r.sessionDnsOwner != w.sessionDnsOwner) {
            isMissing = true;
        }
        need(r.sessionDnsRules);
    }
    if (w.isIpv6Blocked) {
        if (!r.isIpv6BlockInstalled || r.isIpv6Pending) {
            isMissing = true;
        }
        need(r.ipv6Rules);
    }
    // What is in place must be what this client asked for last, command by command.
    for (size_t i = 0; i < w.digests.size(); ++i) {
        if (w.digests[i] == 0) {
            continue;
        }
        if (i >= r.appliedDigests.size() || r.appliedDigests[i] != w.digests[i]) {
            isMissing = true;
        }
    }
    if (isMissing) {
        return Verdict::kIncomplete;
    }
    return isUnreadable ? Verdict::kUnknown : Verdict::kHealthy;
}

// The client's restore after a helper restart: a first attempt at once, then three more rounds
// 2, 5 and 10 s apart.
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

// What the client shows about the helper's protection (GUI, tray, CLI).
enum class State {
    kConfirmed,     // the last report confirmed everything this client wants
    kRestoring,     // not confirmed: a restore or a re-check is under way
    kNotConfirmed   // not confirmed within the bound (kUnconfirmedChecksToWarn checks, or the restore rounds)
};

// Consecutive checks (every 5 s) without a confirmed report before "not confirmed" is shown: 15 s.
constexpr int kUnconfirmedChecksToWarn = 3;
// After the restore rounds for an instance are over: a restore again every 12 checks (60 s), so a
// partial result can still be repaired.
constexpr int kChecksBetweenLateRestores = 12;

// The client's periodic health check (every 5 s, and at once when the pipe was reconnected): what to
// do with a report. Only a complete, current, verified report confirms the protection; it alone clears
// the warning and resets the restore budget. A missing, malformed or unknown report is not confirmed:
// it counts towards the warning, and is never restored over (that could replace rules that cannot be
// read with an incomplete set). A restore is due at once for another helper instance than the one this
// client's state is in, or one that keeps rules for the client; for missing protection in the same
// instance (a BFE restart, say, removed the non-persistent permits) only when it is still missing at
// the next check, so a rebuild in progress is not taken for a loss.
class HealthCheck
{
public:
    enum class Decision { kNone, kConfirmed, kRestore };

    // canRestore: the client can restore now (it has finished starting).
    Decision onReport(const std::string &knownInstanceId, bool hasReport, const ProtectionReport &r, const Wanted &w,
                      bool canRestore)
    {
        const Verdict verdict = classify(hasReport, r, w);
        const bool isOtherInstance = verdict != Verdict::kUnknown && !knownInstanceId.empty() && r.instanceId != knownInstanceId;
        if (verdict == Verdict::kHealthy && !isOtherInstance) {
            confirm();
            return Decision::kConfirmed;
        }
        onUnconfirmed();
        if (verdict == Verdict::kUnknown) {
            incompleteChecks_ = 0;
            return Decision::kNone;
        }
        const bool isUrgent = isOtherInstance || verdict == Verdict::kRestoreNeeded;
        if (!isUrgent && ++incompleteChecks_ < 2) {
            return Decision::kNone;
        }
        if (!canRestore) {
            return Decision::kNone;
        }
        if (isRemovalDue_) {
            // A user's firewall off the instance refused before this client's restore: the restore
            // that carries it goes now, once per request, whatever the rounds and spacing say.
            isRemovalDue_ = false;
            isImmediate_ = true;
            checksSinceExhausted_ = 0;
            return Decision::kRestore;
        }
        if (!exhaustedInstanceId_.empty() && r.instanceId == exhaustedInstanceId_) {
            // The rounds are over for this instance: a late restore now and then.
            if (++checksSinceExhausted_ < kChecksBetweenLateRestores) {
                return Decision::kNone;
            }
            checksSinceExhausted_ = 0;
        }
        return Decision::kRestore;
    }
    // The delay before the restore now due (ms).
    int restoreDelayMs() const { return isImmediate_ || rounds_.nextDelayMs() < 0 ? 0 : rounds_.nextDelayMs(); }
    // Review round 4, A2: a fresh user firewall off was not sent (refused before the restore). The next
    // check that finds a restore needed restores at once. Bounded: one per request, and only while
    // the helper answers (a lost helper has its own bounded recovery).
    void onRemovalRequested() { isRemovalDue_ = true; }
    bool isRemovalDue() const { return isRemovalDue_; }
    // A restore's result: whether the helper committed it, and the report it returned. Confirmed only
    // if that report is from the same instance and healthy. Returns the delay before the next round,
    // or -1 (confirmed, or the rounds are over: isNotConfirmed() then).
    int onRestoreResult(const std::string &instanceId, bool isCommitted, bool hasReport, const ProtectionReport &r,
                        const Wanted &w)
    {
        incompleteChecks_ = 0;
        isImmediate_ = false;
        if (isCommitted && hasReport && r.instanceId == instanceId && classify(true, r, w) == Verdict::kHealthy) {
            confirm();
            return -1;
        }
        if (!isNotConfirmed_) {
            state_ = State::kRestoring;
        }
        rounds_.onFailed();
        if (rounds_.isExhausted()) {
            exhaustedInstanceId_ = instanceId;
            checksSinceExhausted_ = 0;
            rounds_.reset();
            warn();
            return -1;
        }
        return rounds_.nextDelayMs();
    }
    // Another helper instance answered (it restarted again): what was counted for the old one is void;
    // the warning stays until a report confirms the protection.
    void onInstanceChanged()
    {
        rounds_.reset();
        incompleteChecks_ = 0;
        exhaustedInstanceId_.clear();
        checksSinceExhausted_ = 0;
        if (state_ == State::kConfirmed) {
            state_ = State::kRestoring;
        }
    }
    // The pipe to the helper broke: nothing is confirmed until a report says so again (the display's
    // own deadline turns this into "not confirmed" whether or not a check runs meanwhile).
    void onConnectionLost()
    {
        incompleteChecks_ = 0;
        if (state_ == State::kConfirmed) {
            state_ = State::kRestoring;
        }
    }
    bool isNotConfirmed() const { return isNotConfirmed_; }
    State state() const { return state_; }

private:
    void confirm()
    {
        incompleteChecks_ = 0;
        unconfirmedChecks_ = 0;
        rounds_.reset();
        exhaustedInstanceId_.clear();
        checksSinceExhausted_ = 0;
        isNotConfirmed_ = false;
        state_ = State::kConfirmed;
    }
    void onUnconfirmed()
    {
        if (++unconfirmedChecks_ >= kUnconfirmedChecksToWarn) {
            warn();
        } else if (!isNotConfirmed_) {
            state_ = State::kRestoring;
        }
    }
    void warn()
    {
        isNotConfirmed_ = true;
        state_ = State::kNotConfirmed;
    }

    RestoreRounds rounds_;
    int incompleteChecks_ = 0;
    int unconfirmedChecks_ = 0;
    int checksSinceExhausted_ = 0;
    std::string exhaustedInstanceId_;
    bool isNotConfirmed_ = false;
    bool isRemovalDue_ = false;
    bool isImmediate_ = false;
    State state_ = State::kConfirmed;
};

// The pipe to the helper is lost (it stopped, or hangs): the client keeps trying to reach it for
// this long before it gives up (and exits, as before), so a service restart is not taken for a lost
// service.
constexpr int kLostConnectionGraceMs = 30000;
inline bool shouldGiveUpOnHelper(long long msSinceLost)
{
    return msSinceLost >= kLostConnectionGraceMs;
}

// The client's commands while a helper instance it has not restored its state into answers the pipe
// (HelperBackend_win checks the instance on a reopened pipe before it sends anything): a command that
// would change state there is refused, not sent (the helper may have kept the previous rules, or have
// none; a command built for the previous instance must not be applied to either). Queries and the
// restore itself go. The firewall's removal waits as well: an empty history or a cache reset in the
// client must not turn off rules a new instance kept; the restore carries the latest firewall request
// (recorded before it was refused), so a removal the user asked for is applied by it.
enum class CommandClass { kQuery, kRestore, kFirewallOff, kMutating };
inline bool isSentBeforeRestore(CommandClass c)
{
    return c == CommandClass::kQuery || c == CommandClass::kRestore;
}

// HelperBackend_win's gate, under its lock: a pipe reopened after a broken one is probed for the
// instance (getHelperInstanceId) before any other command goes through it. Another instance than the
// one this client's state was restored into (or first found in), or one that keeps rules for a client,
// needs this client's restore first; until the helper has taken it (onRestored), only the commands
// isSentBeforeRestore() allows are sent. A probe that got no answer is due again; meanwhile nothing
// that changes state is sent.
class InstanceGate
{
public:
    // The first connection of this client: probed as well, before any other command, so the instance
    // this client's state goes to is known from the start (not only from the first periodic report).
    void onFirstConnection()
    {
        isProbeDue_ = true;
        isFirstContact_ = true;
    }
    // A connection made after a broken one.
    void onReconnected()
    {
        isProbeDue_ = true;
        isFirstContact_ = false;
    }
    bool isProbeDue() const { return isProbeDue_; }
    void onProbed(bool isAnswered, const std::string &instanceId, bool isKeepingForClient)
    {
        if (!isAnswered) {
            return;  // still due
        }
        isProbeDue_ = false;
        if (isKeepingForClient) {
            isRestoreRequired_ = true;
        } else if (restoredInstanceId_.empty()) {
            // First contact without kept rules: this client's state starts here. A reconnect before
            // any instance was known (the first probe never answered) cannot tell an instance with
            // this client's state from a replacement: restore first.
            if (isFirstContact_) {
                restoredInstanceId_ = instanceId;
            } else {
                isRestoreRequired_ = true;
            }
        } else if (instanceId != restoredInstanceId_) {
            isRestoreRequired_ = true;
        }
        isFirstContact_ = false;
        lastProbedInstanceId_ = instanceId;
    }
    // This client's state is in instanceId (its restore was taken). Refused (false) for an instance
    // that is not the one the pipe was last found connected to, or while that is being asked again: a
    // late acknowledgement from an instance that has been replaced since must not reopen commands to
    // the new one (review round 3, C).
    bool onRestored(const std::string &instanceId)
    {
        if (isProbeDue_ || (!lastProbedInstanceId_.empty() && instanceId != lastProbedInstanceId_)) {
            return false;
        }
        restoredInstanceId_ = instanceId;
        isRestoreRequired_ = false;
        return true;
    }
    bool allows(CommandClass c) const { return isSentBeforeRestore(c) || (!isProbeDue_ && !isRestoreRequired_); }
    // The instance this client's state is in (empty: none known yet).
    const std::string &restoredInstanceId() const { return restoredInstanceId_; }
    bool isRestoreRequired() const { return isRestoreRequired_ || isProbeDue_; }

private:
    bool isProbeDue_ = false;
    bool isFirstContact_ = false;
    std::string lastProbedInstanceId_;
    bool isRestoreRequired_ = false;
    std::string restoredInstanceId_;
};

// HelperBackend_win::sendCmdLocked, under the backend's lock: connect (or reconnect), the handshake or the
// probe of a reopened pipe, the gate, then the command. Review of 59c7e723: a caller that passes
// isCancelled (the OpenVPN launch) has it checked here, after the reconnect and the probe and immediately
// before the command is written, so a stop seen while waiting for the lock or during the probe sends
// nothing. A command not sent is kCancelled (not kLost, not kRefused): no reply was ever expected, and
// the launch records no outcome for it. A command already written is unchanged.
//  - connect(bool &isReconnected) -> bool;
//  - exchange(bool isProbe, bool &isLost) -> std::string: the probe (getHelperInstanceId) or the command;
//  - onProbeAnswer(const std::string &answer, bool isLost): reads the probe's reply into the gate.
enum class Dispatch { kSent, kLost, kRefused, kCancelled };
template <typename Connect, typename Exchange, typename OnProbeAnswer, typename IsCancelled>
std::string dispatchCommand(InstanceGate &gate, bool &isFirstConnectionOpened, bool isInstanceQuery, CommandClass commandClass,
                            Connect &&connect, Exchange &&exchange, OnProbeAnswer &&onProbeAnswer, IsCancelled &&isCancelled,
                            bool &isLost, bool &isReconnected, Dispatch &result)
{
    result = Dispatch::kLost;
    if (!connect(isReconnected)) {
        isLost = true;
        return std::string();
    }
    if (isFirstConnectionOpened) {
        // The handshake: the first command of this client waits for the instance it goes to.
        isFirstConnectionOpened = false;
        gate.onFirstConnection();
    }
    if (isReconnected) {
        gate.onReconnected();
    }
    if (gate.isProbeDue()) {
        // A reopened pipe: which instance answers it is asked first, under this same lock, so no command
        // built for the previous instance reaches another one.
        if (isInstanceQuery) {
            const std::string answer = exchange(true, isLost);
            onProbeAnswer(answer, isLost);
            result = isLost ? Dispatch::kLost : Dispatch::kSent;
            return answer;
        }
        const std::string probe = exchange(true, isLost);
        onProbeAnswer(probe, isLost);
        if (isLost) {
            return std::string();
        }
    }
    if (!gate.allows(commandClass)) {
        result = Dispatch::kRefused;
        return std::string();
    }
    if (isCancelled()) {
        result = Dispatch::kCancelled;
        return std::string();
    }
    const std::string answer = exchange(false, isLost);
    result = isLost ? Dispatch::kLost : Dispatch::kSent;
    return answer;
}

// What the GUI, tray and CLI show (the frontend's thread, so the engine thread blocking on the helper's
// pipe cannot delay it): the engine's state, escalated to "not confirmed" kNotConfirmedAfterMs after
// protection stopped being confirmed (a lost pipe included), whether or not a check or a report came
// meanwhile. Only the engine's "confirmed" clears it.
constexpr long long kNotConfirmedAfterMs = 15000;
class ProtectionDisplay
{
public:
    // The engine's state (State as int) at nowMs.
    void onEngineState(int engineState, long long nowMs)
    {
        if (engineState == static_cast<int>(State::kConfirmed)) {
            shown_ = State::kConfirmed;
            return;
        }
        if (shown_ == State::kConfirmed) {
            unconfirmedSinceMs_ = nowMs;
        }
        if (engineState == static_cast<int>(State::kNotConfirmed)) {
            shown_ = State::kNotConfirmed;
        } else if (shown_ != State::kNotConfirmed) {
            shown_ = State::kRestoring;
        }
        onTick(nowMs);
    }
    void onTick(long long nowMs)
    {
        if (shown_ == State::kRestoring && nowMs - unconfirmedSinceMs_ >= kNotConfirmedAfterMs) {
            shown_ = State::kNotConfirmed;
        }
    }
    State shown() const { return shown_; }
    // The time to the escalation, for a timer (-1: none due).
    long long msToDeadline(long long nowMs) const
    {
        return shown_ == State::kRestoring ? (std::max)(0LL, unconfirmedSinceMs_ + kNotConfirmedAfterMs - nowMs) : -1;
    }

private:
    State shown_ = State::kConfirmed;
    long long unconfirmedSinceMs_ = 0;
};

// The client's firewallOff and what came back. An empty or malformed answer (the gate refused it, or
// the pipe broke) is "not sent", never "removed"; false from the helper is "pending" (it keeps the
// firewall whole and retries the removal).
enum class FirewallOffResult { kRemoved, kPending, kNotSent };
inline FirewallOffResult firewallOffResult(bool isAnswerParsed, bool isOff)
{
    if (!isAnswerParsed) {
        return FirewallOffResult::kNotSent;
    }
    return isOff ? FirewallOffResult::kRemoved : FirewallOffResult::kPending;
}

// When the engine may say the firewall is off. At once only if the helper removed it; otherwise the
// firewall is reported on (it is), the request stays recorded (the restore carries it to the current
// instance; a pending removal is retried by the helper), and "off" is claimed only once a confirmed
// report of the current instance finds the firewall absent while off is still what the client wants.
// A firewallOn asked meanwhile ends the wait.
class FirewallOffConfirmation
{
public:
    // true: claim "off" now.
    bool onRequested(FirewallOffResult result)
    {
        isAwaiting_ = result != FirewallOffResult::kRemoved;
        return !isAwaiting_;
    }
    // Every health check / restore result while waiting: isRemovalVerified from
    // isFirewallRemovalVerified (the report itself, not the overall protection health, which keeps its
    // own warning for, say, an excluded program it cannot identify). true: claim "off" now (once).
    bool onReport(bool isRemovalVerified, bool isOffWanted)
    {
        if (!isAwaiting_) {
            return false;
        }
        if (!isOffWanted) {
            isAwaiting_ = false;  // turned on again meanwhile: superseded
            return false;
        }
        if (!isRemovalVerified) {
            return false;  // checked again at the next poll
        }
        isAwaiting_ = false;
        return true;
    }
    // An on request supersedes the off waiting for confirmation.
    void onFirewallOnRequested() { isAwaiting_ = false; }
    bool isAwaiting() const { return isAwaiting_; }

private:
    bool isAwaiting_ = false;
};

// Review round 4, A1: the firewall status the report gives for a firewall that is off (FirewallStatus::kOff
// in the helper: its sublayer read back from Windows as not found).
constexpr int kFirewallStatusOff = 1;
constexpr int kFirewallStatusUnknown = 2;

// The report's firewallRules for a firewall status (the helper's firewallRulesCheck): a firewall that
// is off has no rules (absent, not expected); one whose status could not be read, rules unreadable;
// one that is on, checked filter by filter (verify()).
template <typename Verify>
Check firewallRulesCheckForStatus(int status, Verify verify)
{
    if (status == kFirewallStatusOff) {
        return Check::kAbsent;
    }
    if (status == kFirewallStatusUnknown) {
        return Check::kUnreadable;
    }
    return verify();
}

// Review round 4, A1: the current helper instance removed this client's firewall. Checked field by
// field on a report, not on the overall protection verdict: the firewall's own status off (read from
// Windows) with its rules absent, the DNS baseline gone with it, no removal or hold pending, the keep
// for this client ended, and the firewall command this instance last applied completely being the off
// this client last asked for (the same digest). Not for a report of any other instance (a stale one, or
// one that restarted since), nor a missing or malformed report, nor while the client wants it on.
inline bool isFirewallRemovalVerified(const std::string &currentInstanceId, bool hasReport, const ProtectionReport &r,
                                      const Wanted &w)
{
    if (!hasReport || currentInstanceId.empty() || r.instanceId != currentInstanceId || r.isKeepingForClient) {
        return false;
    }
    if (w.isFirewallOn || r.firewall != kFirewallStatusOff || r.firewallRules != static_cast<int>(Check::kAbsent) ||
        r.isFirewallWorkPending) {
        return false;
    }
    if (r.isDnsBaselineInPlace || r.dnsBaselineRules != static_cast<int>(Check::kAbsent)) {
        return false;
    }
    const size_t step = static_cast<size_t>(kStepFirewall);
    if (w.digests.size() <= step || w.digests[step] == 0) {
        return false;
    }
    return r.appliedDigests.size() > step && r.appliedDigests[step] == w.digests[step];
}

// What the engine does with each report it reads (a health check, or a restore's answer) while a
// firewall off waits (Engine::confirmFirewallOffIfDone): true claims "off" now, once.
inline bool onFirewallOffReport(FirewallOffConfirmation &confirmation, const std::string &currentInstanceId,
                                bool hasReport, const ProtectionReport &r, const Wanted &w)
{
    return confirmation.onReport(isFirewallRemovalVerified(currentInstanceId, hasReport, r, w), !w.isFirewallOn);
}

// Review round 5, 1: an on request (the user's, or Automatic mode's) that the helper did not confirm as
// applied completely: its answer was false (absent, partly installed, the DNS baseline or a permit
// missing) or lost (an empty reply). The firewall is then neither claimed on nor guessed off: the app
// keeps what it last established and shows the on as requested, not confirmed; a later firewall update
// that applies completely, or a report that verifies it, confirms it (once); an off request supersedes it.
class FirewallOnConfirmation
{
public:
    // true: claim "on" now.
    bool onRequested(bool isApplied)
    {
        isAwaiting_ = !isApplied;
        return isApplied;
    }
    // A later update of the firewall (a resend, a refresh) that the helper applied completely, or a
    // report while waiting (isOnVerified from isFirewallOnVerified). true: claim "on" now (once).
    bool onConfirmation(bool isOnVerified, bool isOnWanted)
    {
        if (!isAwaiting_) {
            return false;
        }
        if (!isOnWanted) {
            isAwaiting_ = false;  // turned off meanwhile: superseded
            return false;
        }
        if (!isOnVerified) {
            return false;  // checked again
        }
        isAwaiting_ = false;
        return true;
    }
    void onFirewallOffRequested() { isAwaiting_ = false; }
    bool isAwaiting() const { return isAwaiting_; }

private:
    bool isAwaiting_ = false;
};

// Review round 5, 1: the current helper instance has the firewall this client last asked for in place,
// completely: its status on (read from Windows) with every recorded filter installed, the DNS baseline
// in place and verified, nothing pending (no LAN permit held for the baseline, no removal), the keep
// ended, and the firewall command it last applied completely being this client's last firewallOn. The
// split tunneling exclusions are not part of it: the overall protection verdict keeps its own warning.
inline bool isFirewallOnVerified(const std::string &currentInstanceId, bool hasReport, const ProtectionReport &r,
                                 const Wanted &w)
{
    if (!hasReport || currentInstanceId.empty() || r.instanceId != currentInstanceId || r.isKeepingForClient) {
        return false;
    }
    if (!w.isFirewallOn || r.firewall != 0 || r.firewallRules != static_cast<int>(Check::kVerified) ||
        r.isFirewallWorkPending) {
        return false;
    }
    if (!r.isDnsBaselineInPlace || r.dnsBaselineRules != static_cast<int>(Check::kVerified)) {
        return false;
    }
    const size_t step = static_cast<size_t>(kStepFirewall);
    if (w.digests.size() <= step || w.digests[step] == 0) {
        return false;
    }
    return r.appliedDigests.size() > step && r.appliedDigests[step] == w.digests[step];
}

inline bool onFirewallOnReport(FirewallOnConfirmation &confirmation, const std::string &currentInstanceId,
                               bool hasReport, const ProtectionReport &r, const Wanted &w)
{
    return confirmation.onConfirmation(isFirewallOnVerified(currentInstanceId, hasReport, r, w), w.isFirewallOn);
}

// Review round 3, C: a restore's answer from another instance than the one it was built for (that one
// was replaced since; the helper refused it and sent its own report). Not a failed round of the old
// instance: the restore is retargeted at once to the one that answers.
inline bool isRestoreAnsweredByAnotherInstance(const std::string &targetInstanceId, bool hasReport,
                                               const std::string &reportInstanceId)
{
    return hasReport && !reportInstanceId.empty() && reportInstanceId != targetInstanceId;
}

// Review round 3, B: an attempt the connection manager starts on its own (a redial after the connector
// exited, a retry, a failover) waits, before anything reaches the network, while the helper's recovery
// is outstanding: the helper unreachable, a restore required for the instance that answers, or the
// protection not confirmed. A user's connect request is not held (it has the engine's own gates), and
// supersedes a waiting one, as a disconnect cancels it.
inline bool shouldDeferAutomaticAttempt(bool isAutomatic, bool isHelperLost, bool isRestoreRequired, State state)
{
    return isAutomatic && (isHelperLost || isRestoreRequired || state != State::kConfirmed);
}
// Phase 2.1 F1. On Windows the engine learns of a broken helper pipe only when a command fails, and a
// graceful stop of the helper closes the client pipe first and ends OpenVPN last. So the tunnel loss
// usually arrives first, and the redial it caused failed at its DNS-leak step (the helper gone) and
// ended the session. Now the engine checks the helper at the tunnel loss (EngineHook below) and:
//  - the helper does not answer: its recovery starts at once (the same as a failed command);
//  - a session (connected, connecting or reconnecting) whose tunnel ended while the helper restarts is
//    held in reconnecting, its attempt deferred before anything reaches the network, and resumed once
//    the restore is confirmed (DeferredAttempt): the same request, with its proxy;
//  - an automatic attempt the attempt gate refused because the helper is gone (the other order: the
//    gate is what found it) is held the same way instead of ending the session.
// A disconnect, a new request or the shutdown cancels the held attempt (DeferredAttempt::cancel).
inline bool shouldStartHelperRecoveryAfterTunnelLoss(bool isCleanup, bool isAlreadyRecovering, bool doesHelperAnswer)
{
    return !isCleanup && !isAlreadyRecovering && !doesHelperAnswer;
}
// The helper is restarting: its pipe was lost (and not answered since), or a new instance answers and
// this client's restore is still required. Not the plain "protection not confirmed" state.
inline bool isHelperRestarting(bool isHelperLost, bool isRestoreRequired)
{
    return isHelperLost || isRestoreRequired;
}
// The connection manager, at a tunnel loss no stop was requested for.
inline bool shouldHoldSessionAfterTunnelLoss(bool isSessionActive, bool isHelperRestarting)
{
    return isSessionActive && isHelperRestarting;
}
// Review of 2a44341b, finding 2: the connector says it ended because the helper did not answer a step of
// the attempt (IConnection::isEndedByHelperRecovery). That reason travels with the queued event, so it
// counts even when the restore completed before the connection manager handled the event (the check at
// that moment finds no restart). The session is kept in reconnecting either way; its attempt is held
// while the recovery is outstanding and resumed once after it, or, the recovery already confirmed,
// started at once (once). The reconnection cap bounds both.
inline bool shouldHoldSessionAfterTunnelLoss(bool isSessionActive, bool isHelperRestarting, bool isEndedByHelperRecovery)
{
    return isSessionActive && (isHelperRestarting || isEndedByHelperRecovery);
}
// The connection manager, when the attempt gate refuses an attempt.
inline bool shouldHoldAfterGateRefusal(bool isAutomatic, bool isRecoveryOutstanding)
{
    return isAutomatic && isRecoveryOutstanding;
}

// Run #32, N2: a failed OpenVPN launch (OpenVPNConnection::funcRunOpenVPN). The launch command got no
// answer: its pipe was lost, or a restarted helper refused it before this client's restore. That is
// the helper's recovery, not this launch's fault: retrying it at once uses up the attempts while the
// restore is still running (R3, R6a at 0.2 s). The connector then ends as a tunnel loss, which the
// connection manager holds while the helper restarts (shouldHoldSessionAfterTunnelLoss) and resumes
// once after the confirmed restore. An answered failure keeps its handling: a fatal detail (rejected
// directive, options error) ends at once, any other failure is retried a bounded number of times.
enum class LaunchFailure { kStopping, kHelperRecovering, kRejectedConfig, kRetry, kGiveUp };
inline LaunchFailure classifyLaunchFailure(bool isStopping, bool isAnswered, bool hasFatalDetail, int retriesDone,
                                           int maxRetries)
{
    if (isStopping) {
        return LaunchFailure::kStopping;
    }
    if (!isAnswered) {
        return LaunchFailure::kHelperRecovering;
    }
    if (hasFatalDetail) {
        return LaunchFailure::kRejectedConfig;
    }
    return retriesDone >= maxRetries ? LaunchFailure::kGiveUp : LaunchFailure::kRetry;
}
// Review of 2a44341b, finding 1: the helper's reply to executeOpenVPN (success, management port, PID,
// detail), read completely (helper_answer::readComplete) or not.
//  - kNoAnswer: no reply (pipe lost, or refused before this client's restore): the helper's recovery;
//  - kUnknown: a reply that could not be read completely, or "started" without a usable port or PID:
//    OpenVPN may or may not run;
//  - kFailed: a complete reply that says it did not start, with PID 0: nothing was created, or what was
//    created has ended (review of d0b6d0ab, finding 1: the helper reports the PID of a failed launch
//    only while its process may still run);
//  - kFailedProcessMayRun: a complete reply that says it did not start, with a PID: the process created
//    for it was not confirmed ended (a failed message channel or management port, then a termination
//    that failed or timed out). Its detail is kept, and the next launch ends it first;
//  - kStarted: a complete reply with the port and PID.
enum class LaunchReply { kNoAnswer, kUnknown, kFailed, kFailedProcessMayRun, kStarted };
inline LaunchReply classifyLaunchReply(bool isAnswered, bool isComplete, bool isSuccess, unsigned int port,
                                       unsigned long pid)
{
    if (!isAnswered) {
        return LaunchReply::kNoAnswer;
    }
    if (!isComplete) {
        return LaunchReply::kUnknown;
    }
    if (!isSuccess) {
        return pid == 0 ? LaunchReply::kFailed : LaunchReply::kFailedProcessMayRun;
    }
    return port == 0 || port > 65535 || pid == 0 ? LaunchReply::kUnknown : LaunchReply::kStarted;
}
// The helper's reply to executeTaskKill(OpenVPN) (success, exit code, output). Only a complete reply that
// says it succeeded is a confirmed cleanup; an explicit failure (the process could not be opened, ended
// or did not exit in time) and a reply that cannot be read are not.
enum class KillReply { kNoAnswer, kNotDone, kDone };
inline KillReply classifyKillReply(bool isAnswered, bool isComplete, bool isSuccess)
{
    if (!isAnswered) {
        return KillReply::kNoAnswer;
    }
    return isComplete && isSuccess ? KillReply::kDone : KillReply::kNotDone;
}
// Review of d0b6d0ab, finding 2: OpenVPNConnection::funcRunOpenVPN's launch attempts. A stop requested
// at any point prevents another launch: it is checked before the first, after a failed one, and after the
// retry delay (waitRetry returns early on a stop); the launch itself checks again between its cleanup and
// the launch command (openvpn_launch::run). A launch already sent keeps its outcome: started, it belongs
// to the connector's teardown as before. The retries are bounded as before (maxRetries).
struct LaunchTry
{
    bool isStarted = false;
    bool isAnswered = true;
    bool hasFatalDetail = false;
};
enum class LaunchEnd { kStarted, kStopping, kHelperRecovering, kRejectedConfig, kGiveUp };
template <typename IsStopping, typename TryLaunch, typename WaitRetry>
LaunchEnd runLaunchAttempts(IsStopping &&isStopping, TryLaunch &&tryLaunch, WaitRetry &&waitRetry, int maxRetries)
{
    for (int retries = 0;; ++retries) {
        if (isStopping()) {
            return LaunchEnd::kStopping;
        }
        const LaunchTry attempt = tryLaunch();
        if (attempt.isStarted) {
            return LaunchEnd::kStarted;
        }
        switch (classifyLaunchFailure(isStopping(), attempt.isAnswered, attempt.hasFatalDetail, retries, maxRetries)) {
        case LaunchFailure::kStopping:
            return LaunchEnd::kStopping;
        case LaunchFailure::kHelperRecovering:
            return LaunchEnd::kHelperRecovering;
        case LaunchFailure::kRejectedConfig:
            return LaunchEnd::kRejectedConfig;
        case LaunchFailure::kGiveUp:
            return LaunchEnd::kGiveUp;
        case LaunchFailure::kRetry:
            break;
        }
        waitRetry();
    }
}

// A launch whose outcome is not known (no answer, or a reply that could not be read) may have started
// OpenVPN, in a helper instance that then went away (a crash leaves it running; a graceful stop ends it)
// or in this one. That process is ended before the next launch, so no second OpenVPN runs next to it.
// Kept until a kill is confirmed (kDone); no launch is sent before. A kill the helper answered and did
// not confirm fails the launch as an answered failure (bounded by the connector's retries, then an
// error), not as the helper's recovery, so a healthy helper that cannot end the process does not loop.
class LaunchOutcome
{
public:
    void onLaunchReply(LaunchReply reply)
    {
        if (reply == LaunchReply::kNoAnswer || reply == LaunchReply::kUnknown ||
            reply == LaunchReply::kFailedProcessMayRun) {
            isUnknown_ = true;
        }
    }
    bool needsKillBeforeLaunch() const { return isUnknown_; }
    void onKillReply(KillReply reply)
    {
        if (reply == KillReply::kDone) {
            isUnknown_ = false;
        }
    }
    // A connector asked to end its OpenVPN and that was not confirmed (the helper was restarting, or could
    // not end it): it may still run, so the next launch ends it first.
    void onKillUnconfirmed() { isUnknown_ = true; }

private:
    bool isUnknown_ = false;
};

// Review of 2a44341b, finding 3: the helper's reply to createOpenVpnAdapter (success), read completely.
// No reply (pipe lost, or a restarted helper refusing it before this client's restore) is the helper's
// recovery: the attempt ends as a helper-recovery loss (held, resumed once after the confirmed restore),
// not as "adapter not installed". A complete reply that says it failed, or a reply that cannot be read,
// is the adapter error as before. Whatever a creation cut short left behind is removed by the attempt's
// own teardown and, at the latest, by the next creation (the helper deletes a leftover adapter by name
// before it creates one).
enum class AdapterSetup { kCreated, kFailed, kHelperRecovering };
inline AdapterSetup classifyAdapterSetup(bool isAnswered, bool isComplete, bool isSuccess)
{
    if (!isAnswered) {
        return AdapterSetup::kHelperRecovering;
    }
    return isComplete && isSuccess ? AdapterSetup::kCreated : AdapterSetup::kFailed;
}

// Review of 2a44341b, finding 1: OpenVPNController::terminateProcess on the process handle it holds.
// Ended only when the process had exited already or exited after TerminateProcess within the wait; a
// failed TerminateProcess, a wait that timed out or failed is not ended (the handle is kept, so its PID
// cannot be reused, and executeTaskKill falls back to the installed-path check).
enum class ProcessEnd { kNoProcess, kEnded, kNotEnded };
inline ProcessEnd classifyProcessEnd(bool hasHandle, bool hadExited, bool isTerminateOk, bool hasExitedInWait)
{
    if (!hasHandle) {
        return ProcessEnd::kNoProcess;
    }
    if (hadExited) {
        return ProcessEnd::kEnded;
    }
    return isTerminateOk && hasExitedInWait ? ProcessEnd::kEnded : ProcessEnd::kNotEnded;
}
// Review of d0b6d0ab, finding 1. OpenVPNController::runOpenvpn after the process was created and the
// launch failed (message channel, management port): the process is ended on its handle and the reply's
// PID says whether that is confirmed: 0 once ended, the PID while it may still run (the engine then
// requires a confirmed kill before its next launch, LaunchReply::kFailedProcessMayRun).
inline unsigned long failedLaunchPid(unsigned long pid, ProcessEnd end)
{
    return end == ProcessEnd::kNotEnded ? pid : 0;
}
// Before it creates a process: one from an earlier launch that is still held and not confirmed ended
// (its end attempted first) blocks the launch; the handle is never dropped while it may run.
inline bool mayLaunchOver(ProcessEnd previous)
{
    return previous != ProcessEnd::kNotEnded;
}

class DeferredAttempt
{
public:
    // An attempt about to start. true: go on; false: it waits (deferred).
    bool onAttempt(bool shouldDefer)
    {
        isDeferred_ = shouldDefer;
        return !shouldDefer;
    }
    // A check found the recovery done: true once, if an attempt waits (start it now).
    bool takeResume(bool isRecoveryDone)
    {
        if (!isDeferred_ || !isRecoveryDone) {
            return false;
        }
        isDeferred_ = false;
        return true;
    }
    void cancel() { isDeferred_ = false; }
    bool isDeferred() const { return isDeferred_; }

private:
    bool isDeferred_ = false;
};

// What replaces a "connected" / "protected" claim while the protection is not confirmed (the GUI's
// connection badge, the tray tooltip and the CLI's status all use it); nullptr: the claim stands.
inline const char *unconfirmedStatusText(int shownState)
{
    if (shownState == static_cast<int>(State::kRestoring)) {
        return "Restoring protection";
    }
    if (shownState == static_cast<int>(State::kNotConfirmed)) {
        return "Protection not confirmed";
    }
    return nullptr;
}

// A restore the helper took (its keep ended) is not yet a confirmed one: the engine's reconnect of a
// tunnel that did not survive the restart, and its protected status, wait for a complete, current,
// same-instance report (HealthCheck state kConfirmed). Until then the session stays fail-closed (the
// rules in place, no new dial); disconnect and the restore stay available.
class ReconnectAfterRestore
{
public:
    void onTunnelGone() { isPending_ = true; }
    // The protection state now: true when the reconnect is to be made now (once).
    bool onState(State state)
    {
        if (!isPending_ || state != State::kConfirmed) {
            return false;
        }
        isPending_ = false;
        return true;
    }
    // A disconnect or another session start supersedes it.
    void cancel() { isPending_ = false; }
    bool isPending() const { return isPending_; }

private:
    bool isPending_ = false;
};

// What a restore replays for the session DNS filter: the client's own view of whose filter it is
// (the helper's rules, DnsLeakFilterOwnership), kept across helper restarts. An enable or disable is
// recorded only when that owner may make it, whatever the helper answered (ignored, refused before a
// restore, or lost): a late release from a previous connector while the engine holds the filter is
// never recorded, so a fresh helper (with no owner yet) is never told to disable the engine's filter.
class SessionDnsIntent
{
public:
    bool onEnable(DnsLeakFilterOwner requester) { return ownership_.acceptEnable(requester); }
    bool onDisable(DnsLeakFilterOwner requester) { return ownership_.acceptDisable(requester); }
    const DnsLeakFilterOwnership &ownership() const { return ownership_; }

private:
    DnsLeakFilterOwnership ownership_;
};

// The connect status a restore replays: the tunnel recorded as connected is checked first. If its
// adapter is gone (a graceful stop of the helper ended OpenVPN, say), or the index now belongs to
// another adapter, the status is replayed as not connected (the session still in progress), so no rule
// is built for a tunnel that no longer exists; the engine reconnects as it does after any tunnel loss.
inline bool shouldReplayAsDisconnected(bool wasConnected, bool isAdapterPresent, bool isSameAdapter)
{
    return wasConnected && (!isAdapterPresent || !isSameAdapter);
}

} // namespace protection_report
