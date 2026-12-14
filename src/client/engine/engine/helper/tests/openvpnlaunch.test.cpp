// Review of 2a44341b, finding 1: Helper_win::executeOpenVPN's cleanup-then-launch sequence
// (openvpn_launch::run, the code Helper_win runs) against replies made by the helper's own
// serializeResult (helper_commands.h, Boost binary archives), including explicit failures, missing,
// malformed, truncated and over-long replies; plus a simulated helper that counts running OpenVPN
// processes, to show no second one starts.
//
// Build (MSVC, see run_openvpnlaunch_win.ps1) or with g++ and Boost.Serialization.

#include <cstdio>
#include <functional>
#include <string>

#include "../openvpn_launch.h"
#include "../../../../../helper/common/helper_commands.h"

using namespace protection_report;

static int g_failures = 0;
#define VERIFY(cond)                                                              \
    do {                                                                          \
        if (!(cond)) {                                                            \
            ++g_failures;                                                         \
            std::printf("  FAIL line %d: %s\n", __LINE__, #cond);                 \
        }                                                                         \
    } while (0)

namespace {

const std::string kNone;  // no answer

std::string launchReply(bool success, unsigned int port, unsigned long pid, const std::string &detail = std::string())
{
    return serializeResult(success, port, pid, detail);
}

std::string killReply(bool success, unsigned long exitCode = 0, const std::wstring &output = std::wstring())
{
    return serializeResult(success, exitCode, output);
}

std::string truncated(const std::string &s, std::size_t keep) { return s.substr(0, keep); }

openvpn_launch::Result launch(LaunchOutcome &outcome, const std::string &kill, const std::string &reply, int *killsSent = nullptr,
                              int *launchesSent = nullptr)
{
    return openvpn_launch::run(
        outcome, []() { return false; },
        [&]() {
            if (killsSent) ++*killsSent;
            return kill;
        },
        [&]() {
            if (launchesSent) ++*launchesSent;
            return reply;
        });
}

// An outcome left unknown by a launch that got no answer.
LaunchOutcome unknownOutcome()
{
    LaunchOutcome outcome;
    launch(outcome, kNone, kNone);
    return outcome;
}

void testLaunchReplies()
{
    const int before = g_failures;
    {
        LaunchOutcome o;
        const auto r = launch(o, kNone, launchReply(true, 50123, 4242));
        VERIFY(r.isStarted() && r.isAnswered());
        VERIFY(r.port == 50123 && r.pid == 4242);
        VERIFY(!o.needsKillBeforeLaunch());
    }
    {
        // Explicit failure with PID 0: nothing created, or what was created has ended. Known; the detail kept.
        LaunchOutcome o;
        const auto r = launch(o, kNone, launchReply(false, 0, 0, "Options error: x"));
        VERIFY(!r.isStarted() && r.isAnswered() && r.launch == LaunchReply::kFailed);
        VERIFY(r.pid == 0 && r.detail == "Options error: x");
        VERIFY(!o.needsKillBeforeLaunch());
    }
    {
        // Review of d0b6d0ab, finding 1: explicit failure with a PID: its process was not confirmed ended
        // (before: taken as ended). The detail is kept, the PID never used, and a kill is required first.
        LaunchOutcome o;
        const auto r = launch(o, kNone, launchReply(false, 0, 77, "Options error: x"));
        VERIFY(!r.isStarted() && r.isAnswered() && r.launch == LaunchReply::kFailedProcessMayRun);
        VERIFY(r.pid == 0 && r.detail == "Options error: x");
        VERIFY(o.needsKillBeforeLaunch());
    }
    {
        LaunchOutcome o;
        const auto r = launch(o, kNone, kNone);
        VERIFY(!r.isStarted() && !r.isAnswered() && r.launch == LaunchReply::kNoAnswer);
        VERIFY(o.needsKillBeforeLaunch());
    }
    {
        // Truncated "started": only the success flag arrived. Before: success with port 0 and PID 0.
        const std::string full = launchReply(true, 50123, 4242);
        for (std::size_t keep = 1; keep < full.size(); ++keep) {
            LaunchOutcome o;
            const auto r = launch(o, kNone, truncated(full, keep));
            VERIFY(!r.isStarted() && r.isAnswered() && r.launch == LaunchReply::kUnknown);
            VERIFY(r.port == 0 && r.pid == 0);
            VERIFY(o.needsKillBeforeLaunch());
        }
    }
    {
        // Truncated detail of a failure: not known either way.
        const std::string full = launchReply(false, 0, 0, "Options error: something long enough");
        LaunchOutcome o;
        const auto r = launch(o, kNone, truncated(full, full.size() - 5));
        VERIFY(r.launch == LaunchReply::kUnknown && o.needsKillBeforeLaunch());
    }
    {
        LaunchOutcome o;
        const auto r = launch(o, kNone, std::string("\x01\xff\xff\xff\xff\xff\xff\xff\x7f garbage", 18));
        VERIFY(!r.isStarted() && r.isAnswered() && r.launch == LaunchReply::kUnknown && o.needsKillBeforeLaunch());
    }
    {
        // The success flag's byte is neither 0 nor 1.
        const std::string ok = launchReply(true, 50123, 4242);
        LaunchOutcome o;
        const auto r = launch(o, kNone, std::string(1, '\x02') + ok.substr(1));
        VERIFY(!r.isStarted() && r.launch == LaunchReply::kUnknown && o.needsKillBeforeLaunch());
    }
    {
        // Trailing bytes after a complete reply: not the reply the helper sends.
        LaunchOutcome o;
        const auto r = launch(o, kNone, launchReply(true, 50123, 4242) + "xx");
        VERIFY(!r.isStarted() && r.launch == LaunchReply::kUnknown && o.needsKillBeforeLaunch());
    }
    {
        // "Started" without a usable port or PID.
        LaunchOutcome a, b, c;
        VERIFY(launch(a, kNone, launchReply(true, 0, 4242)).launch == LaunchReply::kUnknown);
        VERIFY(launch(b, kNone, launchReply(true, 50123, 0)).launch == LaunchReply::kUnknown);
        VERIFY(launch(c, kNone, launchReply(true, 70000, 4242)).launch == LaunchReply::kUnknown);
        VERIFY(a.needsKillBeforeLaunch() && b.needsKillBeforeLaunch() && c.needsKillBeforeLaunch());
    }
    std::printf("%s launch replies (started, failed, missing, truncated, malformed, over-long, no port/PID)\n",
                g_failures == before ? "ok  " : "FAIL");
}

void testCleanupReplies()
{
    const int before = g_failures;
    const std::string started = launchReply(true, 50123, 4242);
    {
        // Confirmed: the launch goes out.
        LaunchOutcome o = unknownOutcome();
        int kills = 0, launches = 0;
        const auto r = launch(o, killReply(true), started, &kills, &launches);
        VERIFY(kills == 1 && launches == 1 && r.isStarted() && r.kill == KillReply::kDone);
        VERIFY(!o.needsKillBeforeLaunch());
    }
    {
        // No answer: no launch; the helper's recovery.
        LaunchOutcome o = unknownOutcome();
        int launches = 0;
        const auto r = launch(o, kNone, started, nullptr, &launches);
        VERIFY(launches == 0 && !r.isLaunchSent && !r.isAnswered() && o.needsKillBeforeLaunch());
    }
    {
        // Explicit failure (serialized success=false): before, any non-empty reply permitted the launch.
        LaunchOutcome o = unknownOutcome();
        int launches = 0;
        const auto r = launch(o, killReply(false, 5, L"could not end"), started, nullptr, &launches);
        VERIFY(launches == 0 && !r.isLaunchSent && r.isAnswered() && r.kill == KillReply::kNotDone);
        VERIFY(o.needsKillBeforeLaunch());
    }
    {
        // Malformed and truncated non-empty replies, including a truncated "success".
        const std::string ok = killReply(true, 0, L"done");
        const std::string replies[] = {std::string("zz"), truncated(ok, 1), truncated(ok, ok.size() - 1), ok + "!",
                                       std::string(1, '\x02') + ok.substr(1)};  // flag byte not 0 or 1
        for (const auto &reply : replies) {
            LaunchOutcome o = unknownOutcome();
            int launches = 0;
            const auto r = launch(o, reply, started, nullptr, &launches);
            VERIFY(launches == 0 && r.isAnswered() && r.kill == KillReply::kNotDone && o.needsKillBeforeLaunch());
        }
    }
    {
        // A non-zero exit code with success (the helper's OpenVPN path leaves it 0; taskkill-style output)
        // is still success: the helper decides success.
        LaunchOutcome o = unknownOutcome();
        VERIFY(launch(o, killReply(true, 128, L"x"), started).isStarted());
    }
    {
        // An outcome known (no earlier unknown launch): no kill is sent.
        LaunchOutcome o;
        int kills = 0;
        launch(o, killReply(false), started, &kills);
        VERIFY(kills == 0);
    }
    std::printf("%s cleanup replies (confirmed, missing, failed, malformed, truncated)\n", g_failures == before ? "ok  " : "FAIL");
}

// A helper that counts the OpenVPN processes it runs: a launch whose reply is lost still started one;
// a kill ends them only when it can (and then says so).
struct SimHelper
{
    int running = 0;
    int maxRunning = 0;
    bool canKill = true;
    bool isLaunchReplyLost = false;
    bool isLaunchReplyTruncated = false;
    // Review of d0b6d0ab, finding 1: the launch fails after the process was created (message channel or
    // management port) and the helper's end of it is confirmed (PID 0 reported) or not (its PID).
    enum class PostSpawn { kNone, kFailEnded, kFailNotEnded } postSpawn = PostSpawn::kNone;
    bool postSpawnDetail = true;  // kFailEnded: an early exit with a fatal line

    std::string kill()
    {
        if (!canKill) {
            return killReply(false, 1, L"did not exit in time");
        }
        running = 0;
        return killReply(true);
    }
    std::string launchOne()
    {
        ++running;
        if (running > maxRunning) maxRunning = running;
        if (postSpawn == PostSpawn::kFailEnded) {
            --running;
            return launchReply(false, 0, 0, postSpawnDetail ? "Options error: x" : "");
        }
        if (postSpawn == PostSpawn::kFailNotEnded) {
            return launchReply(false, 0, 1000 + running);
        }
        const std::string reply = launchReply(true, 50000 + running, 1000 + running);
        if (isLaunchReplyLost) return kNone;
        if (isLaunchReplyTruncated) return truncated(reply, 1);
        return reply;
    }
};

openvpn_launch::Result simLaunch(LaunchOutcome &o, SimHelper &h)
{
    return openvpn_launch::run(o, []() { return false; }, [&]() { return h.kill(); }, [&]() { return h.launchOne(); });
}

void testNoSecondProcess()
{
    const int before = g_failures;
    {
        // A lost reply, then a cleanup that fails twice (answered), then succeeds.
        SimHelper h;
        LaunchOutcome o;
        h.isLaunchReplyLost = true;
        VERIFY(!simLaunch(o, h).isAnswered());
        VERIFY(h.running == 1);
        h.isLaunchReplyLost = false;
        h.canKill = false;
        for (int i = 0; i < 2; ++i) {
            const auto r = simLaunch(o, h);
            VERIFY(!r.isLaunchSent && r.isAnswered());
            VERIFY(h.running == 1);
        }
        h.canKill = true;
        VERIFY(simLaunch(o, h).isStarted());
        VERIFY(h.running == 1);
    }
    {
        // A truncated "started" (the process runs, the reply says nothing usable).
        SimHelper h;
        LaunchOutcome o;
        h.isLaunchReplyTruncated = true;
        VERIFY(simLaunch(o, h).launch == LaunchReply::kUnknown);
        h.isLaunchReplyTruncated = false;
        VERIFY(simLaunch(o, h).isStarted());
        VERIFY(h.running == 1);
    }
    std::printf("%s no second OpenVPN after a lost or truncated launch reply or a failed cleanup\n",
                g_failures == before ? "ok  " : "FAIL");
}

// Review of d0b6d0ab, finding 1, the reviewer's three cases (a management-port failure with a termination
// that timed out or was refused, a message-channel failure with a refused termination): the helper reports
// the failure with the PID of the process it could not end. The connector retries; no second OpenVPN may
// start until a kill is confirmed.
void testPostSpawnFailureNoSecondProcess()
{
    const int before = g_failures;
    for (const char *name : {"management port + termination timeout", "management port + termination refused",
                             "message channel + termination refused"}) {
        SimHelper h;
        LaunchOutcome o;
        h.postSpawn = SimHelper::PostSpawn::kFailNotEnded;
        h.canKill = false;
        const auto first = simLaunch(o, h);
        VERIFY(!first.isStarted() && first.launch == LaunchReply::kFailedProcessMayRun);
        VERIFY(h.running == 1);
        h.postSpawn = SimHelper::PostSpawn::kNone;
        for (int retry = 0; retry < 2; ++retry) {  // the connector's retries
            const auto r = simLaunch(o, h);
            VERIFY(!r.isLaunchSent && r.isAnswered());
        }
        VERIFY(h.running == 1);
        h.canKill = true;  // a later kill succeeds
        VERIFY(simLaunch(o, h).isStarted());
        VERIFY(h.running == 1);
        if (h.maxRunning != 1) {
            std::printf("  case: %s\n", name);
        }
        VERIFY(h.maxRunning == 1);
    }
    {
        // Ended after the failure (an early exit with a fatal line): no kill needed, the detail kept.
        SimHelper h;
        LaunchOutcome o;
        h.postSpawn = SimHelper::PostSpawn::kFailEnded;
        const auto r = simLaunch(o, h);
        VERIFY(r.launch == LaunchReply::kFailed && r.detail == "Options error: x" && !o.needsKillBeforeLaunch());
        VERIFY(classifyLaunchFailure(false, r.isAnswered(), !r.detail.empty(), 0, 2) == LaunchFailure::kRejectedConfig);
        VERIFY(h.running == 0);
    }
    std::printf("%s no second OpenVPN after a launch that failed after its process was created\n",
                g_failures == before ? "ok  " : "FAIL");
}

// Review of d0b6d0ab, finding 2: the connector's loop (protection_report::runLaunchAttempts, which
// OpenVPNConnection::funcRunOpenVPN runs) with the sequence above. A stop prevents every further launch.
struct LoopSim
{
    SimHelper h;
    LaunchOutcome o;
    bool isStopping = false;
    int launchesSent = 0;
    std::function<void()> duringKill;
    std::function<void()> duringWait;

    LaunchEnd loop()
    {
        return runLaunchAttempts(
            [&]() { return isStopping; },
            [&]() {
                const auto r = openvpn_launch::run(
                    o, [&]() { return isStopping; },
                    [&]() {
                        std::string reply = h.kill();
                        if (duringKill) duringKill();
                        return reply;
                    },
                    [&]() {
                        ++launchesSent;
                        return h.launchOne();
                    });
                LaunchTry attempt;
                attempt.isStarted = r.isStarted();
                attempt.isAnswered = r.isAnswered();
                attempt.hasFatalDetail = !r.detail.empty();
                return attempt;
            },
            [&]() {
                if (duringWait) duringWait();
            },
            2);
    }
};

void testStopPreventsLaunch()
{
    const int before = g_failures;
    {
        // A stop before the loop: nothing is sent.
        LoopSim s;
        s.isStopping = true;
        VERIFY(s.loop() == LaunchEnd::kStopping);
        VERIFY(s.launchesSent == 0 && s.h.running == 0);
    }
    {
        // A stop during the cleanup of an earlier unknown launch: the kill is done, no launch follows.
        LoopSim s;
        s.h.isLaunchReplyLost = true;
        simLaunch(s.o, s.h);  // the earlier launch's outcome is unknown; its process runs
        s.h.isLaunchReplyLost = false;
        s.duringKill = [&]() { s.isStopping = true; };
        VERIFY(s.loop() == LaunchEnd::kStopping);
        VERIFY(s.launchesSent == 0);
        VERIFY(s.h.running == 0);           // the old one was ended
        VERIFY(!s.o.needsKillBeforeLaunch());  // and that is recorded
    }
    {
        // A stop during the retry delay after a failed launch: no second launch.
        LoopSim s;
        s.h.postSpawn = SimHelper::PostSpawn::kFailEnded;
        // An ended failure without a fatal line: retried (a fatal line would end at once).
        s.h.postSpawnDetail = false;
        s.duringWait = [&]() { s.isStopping = true; };
        VERIFY(s.loop() == LaunchEnd::kStopping);
        VERIFY(s.launchesSent == 1);
    }
    {
        // Without a stop the same loop retries twice, then gives up (the bounded retries unchanged).
        LoopSim s;
        s.h.postSpawn = SimHelper::PostSpawn::kFailEnded;
        s.h.postSpawnDetail = false;
        VERIFY(s.loop() == LaunchEnd::kGiveUp);
        VERIFY(s.launchesSent == 3);
    }
    {
        // A launch already sent and started keeps its outcome (the connector's teardown owns it).
        LoopSim s;
        s.duringWait = [&]() { s.isStopping = true; };
        VERIFY(s.loop() == LaunchEnd::kStarted);
        VERIFY(s.launchesSent == 1 && s.h.running == 1);
    }
    std::printf("%s a stop before the loop, during the cleanup or during the retry delay launches nothing\n",
                g_failures == before ? "ok  " : "FAIL");
}

// The connector's loop (OpenVPNConnection::funcRunOpenVPN): a cleanup the healthy helper answers and does
// not confirm is an answered failure: retried twice, then an error; never held as the helper's recovery.
void testFailedCleanupIsBounded()
{
    const int before = g_failures;
    SimHelper h;
    LaunchOutcome o;
    h.isLaunchReplyLost = true;
    simLaunch(o, h);
    h.isLaunchReplyLost = false;
    h.canKill = false;
    int retries = 0;
    int launchesTried = 0;
    LaunchFailure last = LaunchFailure::kRetry;
    while (true) {
        const auto r = simLaunch(o, h);
        ++launchesTried;
        VERIFY(!r.isStarted());
        last = classifyLaunchFailure(false, r.isAnswered(), !r.detail.empty(), retries, 2);
        if (last != LaunchFailure::kRetry) break;
        ++retries;
        if (launchesTried > 10) break;
    }
    VERIFY(last == LaunchFailure::kGiveUp);
    VERIFY(launchesTried == 3);
    VERIFY(h.maxRunning == 1);
    std::printf("%s a cleanup the helper cannot do ends in an error after the bounded retries\n",
                g_failures == before ? "ok  " : "FAIL");
}

// Review of 2a44341b, finding 3: createOpenVpnAdapter's reply. Before, no reply read as "not created" and
// the attempt ended with "adapter not installed" even while the helper restarted.
void testAdapterReplies()
{
    const int before = g_failures;
    const std::string created = serializeResult(true);
    VERIFY(openvpn_launch::readAdapterSetup(created) == AdapterSetup::kCreated);
    VERIFY(openvpn_launch::readAdapterSetup(kNone) == AdapterSetup::kHelperRecovering);
    VERIFY(openvpn_launch::readAdapterSetup(serializeResult(false)) == AdapterSetup::kFailed);  // a genuine error
    VERIFY(openvpn_launch::readAdapterSetup(std::string(1, '\x02')) == AdapterSetup::kFailed);
    VERIFY(openvpn_launch::readAdapterSetup(created + "x") == AdapterSetup::kFailed);
    std::printf("%s adapter replies (created, no answer, failed, malformed)\n", g_failures == before ? "ok  " : "FAIL");
}

} // namespace

int main()
{
    testLaunchReplies();
    testCleanupReplies();
    testNoSecondProcess();
    testPostSpawnFailureNoSecondProcess();
    testFailedCleanupIsBounded();
    testStopPreventsLaunch();
    testAdapterReplies();
    if (g_failures) {
        std::printf("%d check(s) failed.\n", g_failures);
        return 1;
    }
    std::printf("All OpenVPN launch tests passed.\n");
    return 0;
}
