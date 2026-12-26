#pragma once

#include <cstddef>
#include <string>

#include "helper_answer.h"
#include "../../../../helper/common/protection_report.h"

// Helper_win::executeOpenVPN's sequence (run #32, N2; review of 2a44341b, finding 1), separate from the
// pipe so the tests drive it with the helper's own serialized replies. The caller holds the lock that
// covers the whole sequence.
//  1. An earlier launch's outcome is unknown: executeTaskKill(OpenVPN) first. Only a complete reply that
//     says it succeeded permits the launch; no reply, an explicit failure or a reply that cannot be read
//     stops here (no launch is sent).
//  2. executeOpenVPN, its reply read completely (success, management port, PID, detail). A reply that
//     cannot be read, or "started" without a port or PID, is a failure whose outcome is unknown: the next
//     launch ends whatever it may have started first.
namespace openvpn_launch {

// The success flag is a bool on the wire: one byte, 0 or 1. It is read as that byte, so a reply whose
// byte is anything else is malformed (read as a bool it would assert in Boost's debug check and be an
// invalid bool in a release build).
inline bool readFlag(unsigned char byte, bool &isValid)
{
    isValid = byte == 0 || byte == 1;
    return byte == 1;
}

// The helper's reply to createOpenVpnAdapter (review of 2a44341b, finding 3): no reply is the helper's
// recovery; only a complete reply with a valid flag that says success is a created adapter.
inline protection_report::AdapterSetup readAdapterSetup(const std::string &reply)
{
    unsigned char successByte = 0;
    const auto read = helper_answer::readComplete(reply, successByte);
    bool isFlagValid = false;
    const bool isSuccess = readFlag(successByte, isFlagValid);
    return protection_report::classifyAdapterSetup(read != helper_answer::Read::kEmpty,
                                                   read == helper_answer::Read::kComplete && isFlagValid, isSuccess);
}

// The helper's reply to executeTaskKill (success, exit code, output), the same check for every kill: only a
// complete reply with a valid flag that says success confirms it (Stage 2 review, P2). outExitCode and
// outOutput are set only by a complete reply. The output field is the helper's std::wstring
// (ExecuteCmdResult::output).
inline protection_report::KillReply readKillReply(const std::string &reply, unsigned long &outExitCode, std::wstring &outOutput)
{
    unsigned char successByte = 0;
    unsigned long exitCode = 0;
    std::wstring output;
    const auto read = helper_answer::readComplete(reply, successByte, exitCode, output);
    bool isFlagValid = false;
    const bool isSuccess = readFlag(successByte, isFlagValid);
    const bool isComplete = read == helper_answer::Read::kComplete && isFlagValid;
    outExitCode = isComplete ? exitCode : 0;
    outOutput = isComplete ? output : std::wstring();
    return protection_report::classifyKillReply(read != helper_answer::Read::kEmpty, isComplete, isSuccess);
}

// OpenVPN UDP over SOCKS has a launch command of its own (HelperCommand::executeOpenVPNSocksUdp), which a
// helper of an older version does not know: it answers it with nothing, as a restarted helper does before
// this client's restore. The two are told apart by asking for the instance id afterwards: the same instance
// this client's state is in answers, and takes commands, so it does not know the command. That is an
// answered failure (the connector's bounded retries, then an error), not a recovery to wait for.
// instanceReply: getHelperInstanceId's reply (id, still keeping an earlier client's rules).
// isRestoreRequired: IHelperBackend::isRestoreRequired() after that reply.
inline bool isLaunchCommandUnknown(const std::string &instanceReply, const std::string &restoredInstanceId,
                                   bool isRestoreRequired)
{
    std::string id;
    unsigned char keepingByte = 0;
    const auto read = helper_answer::readComplete(instanceReply, id, keepingByte);
    bool isFlagValid = false;
    const bool isKeeping = readFlag(keepingByte, isFlagValid);
    return read == helper_answer::Read::kComplete && isFlagValid && !isKeeping && !isRestoreRequired && !id.empty() &&
           id == restoredInstanceId;
}

struct Result
{
    bool isKillNeeded = false;
    protection_report::KillReply kill = protection_report::KillReply::kNoAnswer;
    bool isLaunchSent = false;
    // Review of d0b6d0ab, finding 2: a stop was seen before the launch command; none was sent.
    bool isCancelled = false;
    protection_report::LaunchReply launch = protection_report::LaunchReply::kNoAnswer;
    unsigned int port = 0;
    unsigned long pid = 0;
    std::string detail;  // the daemon's fatal text (kFailed, kFailedProcessMayRun)
    std::size_t launchReplySize = 0;

    bool isStarted() const { return isLaunchSent && launch == protection_report::LaunchReply::kStarted; }
    // false: the helper gave no answer to the step that stopped the sequence (its recovery).
    bool isAnswered() const
    {
        if (isCancelled) {
            return true;  // not the helper's recovery: the connector is stopping
        }
        return isLaunchSent ? launch != protection_report::LaunchReply::kNoAnswer
                            : kill != protection_report::KillReply::kNoAnswer;
    }
};

// sendKill() and sendLaunch() return the helper's raw reply (empty: no answer). isCancelled() is the
// connector's stop (review of d0b6d0ab, finding 2): checked before anything is sent and again after the
// (blocking) cleanup, so a stop during either sends no launch. sendLaunch(bool &isNotSent) sets isNotSent
// when it did not write the command because of a stop seen at the last point before it (review of
// 59c7e723). The cleanup (sendKill) is always sent once due: a stop does not cut it.
template <typename IsCancelled, typename SendKill, typename SendLaunch>
Result run(protection_report::LaunchOutcome &outcome, IsCancelled &&isCancelled, SendKill &&sendKill, SendLaunch &&sendLaunch)
{
    Result r;
    if (isCancelled()) {
        r.isCancelled = true;
        return r;
    }
    if (outcome.needsKillBeforeLaunch()) {
        r.isKillNeeded = true;
        unsigned long exitCode = 0;
        std::wstring output;
        r.kill = readKillReply(sendKill(), exitCode, output);
        outcome.onKillReply(r.kill);
        if (outcome.needsKillBeforeLaunch()) {
            return r;
        }
        if (isCancelled()) {
            r.isCancelled = true;  // the cleanup is done and recorded; no launch after a stop
            return r;
        }
    }
    // Review of 59c7e723: the launch command is written only if no stop is seen under the backend's lock,
    // after any reconnect and instance probe. Not written: no outcome is recorded (nothing may have
    // started), and no cleanup is asked for it.
    bool isNotSent = false;
    const std::string reply = sendLaunch(isNotSent);
    if (isNotSent) {
        r.isCancelled = true;
        return r;
    }
    r.isLaunchSent = true;
    r.launchReplySize = reply.size();
    unsigned char successByte = 0;
    unsigned int port = 0;
    unsigned long pid = 0;
    std::string detail;
    const auto read = helper_answer::readComplete(reply, successByte, port, pid, detail);
    bool isFlagValid = false;
    const bool isSuccess = readFlag(successByte, isFlagValid);
    r.launch = protection_report::classifyLaunchReply(read != helper_answer::Read::kEmpty,
                                                      read == helper_answer::Read::kComplete && isFlagValid, isSuccess,
                                                      port, pid);
    outcome.onLaunchReply(r.launch);
    if (r.launch == protection_report::LaunchReply::kStarted) {
        r.port = port;
        r.pid = pid;
    } else if (r.launch == protection_report::LaunchReply::kFailed ||
               r.launch == protection_report::LaunchReply::kFailedProcessMayRun) {
        // The PID of a failed launch is never taken for a live OpenVPN to use; a non-zero one means its
        // process may still run (kFailedProcessMayRun: the next launch ends it first). The daemon's
        // fatal text is kept either way.
        r.detail = detail;
    }
    return r;
}

} // namespace openvpn_launch
