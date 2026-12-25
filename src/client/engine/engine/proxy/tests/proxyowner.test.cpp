// Tests for proxy/proxyowner.h (pure, standard library only). VERIFY-style like the other portable
// tests: prints each failure and exits non-zero if any.

#include <cstdio>
#include <cstdlib>

#include "engine/proxy/proxyowner.h"
#include "engine/proxy/proxyudpexemption.h"

namespace {

int g_failures = 0;

void check(bool ok, const char *expr, int line)
{
    if (!ok) {
        std::printf("FAILED line %d: %s\n", line, expr);
        ++g_failures;
    }
}

#define VERIFY(expr) check(!!(expr), #expr, __LINE__)

using namespace proxy_owner;

constexpr std::uint32_t kLoopback = 0x7F000001;   // 127.0.0.1
constexpr std::uint32_t kLoopback2 = 0x7F000002;  // 127.0.0.2

Owner owner(std::uint32_t pid, const std::wstring &path)
{
    Owner o;
    o.pid = pid;
    o.isResolved = true;
    o.path = path;
    return o;
}

Owner unresolved(std::uint32_t pid)
{
    Owner o;
    o.pid = pid;
    return o;
}

void testOwnersOf()
{
    const std::vector<Listener> table = {
        {kLoopback, 2080, 10},    // the proxy
        {0, 2080, 11},            // a wildcard listener on the same port also receives 127.0.0.1
        {kLoopback2, 2080, 12},   // another loopback address: not where 127.0.0.1 lands
        {kLoopback, 2081, 13},    // another port
        {kLoopback, 2080, 10},    // the same process twice (dual sockets)
    };
    VERIFY(ownersOf(table, kLoopback, 2080) == std::vector<std::uint32_t>({10, 11}));
    VERIFY(ownersOf(table, kLoopback2, 2080) == std::vector<std::uint32_t>({11, 12}));
    VERIFY(ownersOf(table, kLoopback, 9999).empty());
    VERIFY(ownersOf({}, kLoopback, 2080).empty());
}

void testNormalizePath()
{
    const std::wstring canonical = normalizePath(L"C:\\Program Files\\Throne\\ThroneCore.exe");
    VERIFY(canonical == L"c:\\program files\\throne\\thronecore.exe");
    VERIFY(normalizePath(L"c:/program files/throne/thronecore.exe") == canonical);
    VERIFY(normalizePath(L"\\\\?\\C:\\Program Files\\Throne\\ThroneCore.EXE") == canonical);
    VERIFY(normalizePath(L"C:\\Program Files\\Throne\\ThroneCore.exe\\") == canonical);
    VERIFY(normalizePath(L"\\\\?\\UNC\\server\\share\\core.exe") == L"\\\\server\\share\\core.exe");
    VERIFY(normalizePath(L"C:\\") == L"c:\\");   // a root keeps its separator
    VERIFY(normalizePath(L"") == L"");
}

void testAssess()
{
    const std::wstring core = L"C:\\Program Files\\Throne\\ThroneCore.exe";
    const std::wstring gui = L"C:\\Program Files\\Throne\\Throne.exe";
    const std::vector<std::wstring> excludedCore = {gui, L"c:/program files/throne/thronecore.exe"};
    const std::vector<std::wstring> excludedGuiOnly = {gui};

    // the core serves the proxy and is excluded (another spelling): warn
    VERIFY(assess({owner(10, core)}, excludedCore) == Verdict::kExcluded);
    // GUI versus core: only the GUI is excluded, the core serves the proxy: no warning
    VERIFY(assess({owner(10, core)}, excludedGuiOnly) == Verdict::kNotExcluded);
    // nothing excluded / exclusion list empty or with blank entries
    VERIFY(assess({owner(10, core)}, {}) == Verdict::kNotExcluded);
    VERIFY(assess({owner(10, core)}, {L""}) == Verdict::kNotExcluded);
    // a different program with a similar name is not a match (no substring matching)
    VERIFY(assess({owner(10, L"D:\\Other\\ThroneCore.exe")}, excludedCore) == Verdict::kNotExcluded);
    VERIFY(assess({owner(10, L"C:\\Program Files\\Throne\\ThroneCore.exe.bak")}, excludedCore) == Verdict::kNotExcluded);
    // no listener (proxy not running, or the table changed meanwhile)
    VERIFY(assess({}, excludedCore) == Verdict::kNoListener);
    // the owner could not be read (access denied, exited): no warning
    VERIFY(assess({unresolved(10)}, excludedCore) == Verdict::kLookupFailed);
    VERIFY(assess({owner(10, L"")}, excludedCore) == Verdict::kLookupFailed);
    // two owners (exact and wildcard listener): warn only when all are excluded
    VERIFY(assess({owner(10, core), owner(11, core)}, excludedCore) == Verdict::kExcluded);
    VERIFY(assess({owner(10, core), owner(11, L"C:\\x\\other.exe")}, excludedCore) == Verdict::kAmbiguous);
    VERIFY(assess({owner(10, core), unresolved(11)}, excludedCore) == Verdict::kAmbiguous);
    VERIFY(assess({owner(10, L"C:\\x\\other.exe"), unresolved(11)}, excludedCore) == Verdict::kAmbiguous);
}

void testOnceGate()
{
    // repeated attempts with the same finding warn once; a different finding warns again
    OnceGate gate;
    VERIFY(gate.firstTime(L"excluded|c:\\a.exe"));
    VERIFY(!gate.firstTime(L"excluded|c:\\a.exe"));
    VERIFY(!gate.firstTime(L"excluded|c:\\a.exe"));
    VERIFY(gate.firstTime(L"excluded|c:\\b.exe"));
    VERIFY(gate.firstTime(L"lookup failed|"));
    VERIFY(!gate.firstTime(L"lookup failed|"));
}

void testLongPathLookupCandidates()
{
    VERIFY(isLongPathLookupCandidate(L"C:\\PROGRA~1\\Throne\\ThroneCore.exe"));
    VERIFY(isLongPathLookupCandidate(L"c:/progra~1/throne/thronecore.exe"));
    // no short-name marker: no file system access
    VERIFY(!isLongPathLookupCandidate(L"C:\\Program Files\\Throne\\ThroneCore.exe"));
    // network and device paths are never touched, even with '~'
    VERIFY(!isLongPathLookupCandidate(L"\\\\server\\share\\PROGRA~1\\core.exe"));
    VERIFY(!isLongPathLookupCandidate(L"\\\\?\\UNC\\server\\share\\CORE~1.EXE"));
    VERIFY(!isLongPathLookupCandidate(L"\\\\?\\C:\\PROGRA~1\\core.exe"));
    VERIFY(!isLongPathLookupCandidate(L"\\\\.\\pipe\\x~1"));
    VERIFY(!isLongPathLookupCandidate(L"relative~1\\core.exe"));
    VERIFY(!isLongPathLookupCandidate(L"C:CORE~1.EXE"));
    VERIFY(!isLongPathLookupCandidate(L""));
}

void testVerdictNames()
{
    VERIFY(std::string(toString(Verdict::kExcluded)) == "excluded");
    VERIFY(std::string(toString(Verdict::kLookupFailed)) == "lookup failed");
}

// --- The local proxy's UDP redirect exemption: when it is asked for and taken back (proxyudpexemption.h).
using State = UdpExemption::State;
using Apps = UdpExemption::Apps;

const Apps kThroneCore = {L"C:\\Throne\\ThroneCore.exe"};

// The helper as the engine sees it. A real one keeps the last list it could apply; script: the next
// answers, before it answers normally again.
struct FakeHelper {
    std::vector<Apps> sent;
    std::vector<State> script;
    Apps inPlace;
    Apps serving = kThroneCore;   // the excluded programs serving the proxy
    int lookups = 0;

    UdpExemption exemption{[this](const Apps &apps) { return answer(apps); },
                           [this]() {
                               ++lookups;
                               return serving;
                           }};

    State answer(const Apps &apps)
    {
        sent.push_back(apps);
        if (!script.empty()) {
            const State state = script.front();
            script.erase(script.begin());
            return state;
        }
        inPlace = apps;
        return apps.empty() ? State::kCleared : State::kApplied;
    }
    int takeSent()
    {
        const int n = static_cast<int>(sent.size());
        sent.clear();
        return n;
    }
    // A UDP attempt that connected with the exemption in place.
    void connectUdp()
    {
        exemption.onAttempt(true);
        exemption.onConnected(State::kApplied);
        takeSent();
    }
};

void testNoExemptionWithoutUdpThroughSocks()
{
    // The option off, OpenVPN TCP, an HTTP proxy, no proxy, WireGuard: no attempt is UDP through SOCKS5.
    // The command is never sent, whatever happens in the session.
    FakeHelper h;
    h.exemption.onAttempt(false);
    h.exemption.onConnected(State::kCleared);
    h.exemption.onSplitTunnelChanged();
    h.exemption.onHelperRestored(false);
    h.exemption.onTunnelLost();
    h.exemption.onAttempt(false);
    h.exemption.onHelperRestored(true);
    h.exemption.onSessionEnded();
    h.exemption.onSplitTunnelChanged();
    VERIFY(h.sent.empty() && h.lookups == 0);
    // UDP through SOCKS5, but the proxy's program is not (known to be) excluded.
    h.serving.clear();
    h.exemption.onAttempt(true);
    h.exemption.onConnected(State::kCleared);
    h.exemption.onSplitTunnelChanged();
    h.exemption.onSessionEnded();
    VERIFY(h.sent.empty() && h.lookups == 2);
    VERIFY(h.exemption.apps().empty() && !h.exemption.isMissing());
}

void testExemptionReportedWithoutBeingWantedIsRemoved()
{
    for (const State reported : {State::kApplied, State::kFailed}) {
        FakeHelper h;
        h.exemption.onAttempt(false);
        VERIFY(h.sent.empty());
        h.exemption.onConnected(reported);
        VERIFY(h.sent == std::vector<Apps>({Apps()}) && h.exemption.state() == State::kCleared);
    }
}

void testExemptionIsSetForTheAttemptAndKeptWhileConnected()
{
    FakeHelper h;
    h.exemption.onAttempt(true);   // returns only once the helper answered: before the proxy is asked
    VERIFY(h.sent == std::vector<Apps>({kThroneCore}) && h.inPlace == kThroneCore);
    VERIFY(h.exemption.state() == State::kApplied && h.exemption.apps() == kThroneCore && !h.exemption.isMissing());
    h.exemption.onConnected(State::kApplied);
    VERIFY(h.takeSent() == 1);
    // A reconnect: what is in place stays until its attempt, which looks the program up again.
    h.exemption.onTunnelLost();
    VERIFY(h.sent.empty() && h.inPlace == kThroneCore);
    const Apps updated = {L"C:\\Throne\\new\\ThroneCore.exe"};
    h.serving = updated;
    h.exemption.onAttempt(true);
    VERIFY(h.sent == std::vector<Apps>({updated}) && h.lookups == 2);
}

void testExemptionIsTakenBack()
{
    // Before the TCP fallback dials, and any other attempt.
    FakeHelper fallback;
    fallback.exemption.onAttempt(true);
    fallback.takeSent();
    fallback.exemption.onAttempt(false);
    VERIFY(fallback.sent == std::vector<Apps>({Apps()}) && fallback.inPlace.empty());
    VERIFY(fallback.exemption.apps().empty() && fallback.exemption.state() == State::kCleared);
    fallback.exemption.onConnected(State::kCleared);
    fallback.exemption.onSessionEnded();
    VERIFY(fallback.takeSent() == 1);   // once is enough
    // Cancel or an error while connecting; a disconnect. Told twice (disconnecting, disconnected).
    for (const bool isConnected : {false, true}) {
        FakeHelper h;
        h.exemption.onAttempt(true);
        if (isConnected) {
            h.exemption.onConnected(State::kApplied);
        }
        h.takeSent();
        h.exemption.onSessionEnded();
        VERIFY(h.sent == std::vector<Apps>({Apps()}) && h.inPlace.empty() && h.exemption.apps().empty());
        h.exemption.onSessionEnded();
        h.exemption.onSplitTunnelChanged();
        VERIFY(h.takeSent() == 1);
    }
    // An attempt whose proxy is not served by an excluded program any more.
    FakeHelper h;
    h.connectUdp();
    h.serving.clear();
    h.exemption.onAttempt(true);
    VERIFY(h.sent == std::vector<Apps>({Apps()}) && h.inPlace.empty());
}

void testSplitTunnelChangeDecidesAgain()
{
    for (const bool isConnected : {false, true}) {
        FakeHelper h;
        h.exemption.onAttempt(true);
        if (isConnected) {
            h.exemption.onConnected(State::kApplied);
        }
        h.takeSent();
        h.serving.clear();                      // taken off the exclusions
        h.exemption.onSplitTunnelChanged();
        VERIFY(h.sent == std::vector<Apps>({Apps()}) && h.inPlace.empty());
        h.takeSent();
        h.serving = kThroneCore;                // and put back
        h.exemption.onSplitTunnelChanged();
        VERIFY(h.sent == std::vector<Apps>({kThroneCore}) && h.inPlace == kThroneCore);
    }
}

void testExemptionNotInPlaceIsTriedOnceMore()
{
    for (const State state : {State::kUnknown, State::kFailed, State::kNotActive, State::kNotExcluded}) {
        FakeHelper h;
        h.script = {state};
        h.exemption.onAttempt(true);
        VERIFY(h.takeSent() == 2 && h.exemption.state() == State::kApplied);

        // Still not: the attempt goes on, and says so.
        FakeHelper failing;
        failing.script = {state, state};
        failing.exemption.onAttempt(true);
        VERIFY(failing.takeSent() == 2 && failing.exemption.state() == state);
        VERIFY(failing.exemption.apps() == kThroneCore && failing.exemption.isMissing());
        // Taken back afterwards whatever the answer was: the helper keeps the request, and would install it
        // with a later redirect.
        failing.exemption.onAttempt(false);
        VERIFY(failing.sent == std::vector<Apps>({Apps()}) && failing.exemption.state() == State::kCleared);
        failing.exemption.onAttempt(false);
        VERIFY(failing.takeSent() == 1);

        // Reported missing with the connected status: one more try, then the session goes on.
        FakeHelper connected;
        connected.exemption.onAttempt(true);
        connected.takeSent();
        connected.exemption.onConnected(state);
        VERIFY(connected.sent == std::vector<Apps>({kThroneCore}) && connected.exemption.state() == State::kApplied);
        connected.takeSent();
        connected.script = {state, state};
        connected.exemption.onConnected(state);
        VERIFY(connected.takeSent() == 1 && connected.exemption.state() == state);
    }
}

void testFailedClearIsTriedAgainAtTheNextEvent()
{
    // Only "cleared" ends it.
    for (const State state : {State::kUnknown, State::kFailed, State::kApplied, State::kNotActive, State::kNotExcluded}) {
        FakeHelper h;
        h.exemption.onAttempt(true);
        h.takeSent();
        h.script = {state};
        h.exemption.onAttempt(false);
        VERIFY(h.takeSent() == 2 && h.inPlace.empty());

        for (int event = 0; event < 4; ++event) {
            FakeHelper left;
            left.exemption.onAttempt(true);
            left.takeSent();
            left.script = {state, state};
            left.exemption.onAttempt(false);     // the attempt goes on
            VERIFY(!left.exemption.isMissing());
            VERIFY(left.sent == std::vector<Apps>({Apps(), Apps()}));
            left.takeSent();
            switch (event) {
            case 0: left.exemption.onAttempt(false); break;
            case 1: left.exemption.onConnected(State::kFailed); break;
            case 2: left.exemption.onSplitTunnelChanged(); break;
            case 3: left.exemption.onSessionEnded(); break;
            }
            VERIFY(left.sent == std::vector<Apps>({Apps()}) && left.inPlace.empty());
        }
    }
}

void testHelperRestartWithASurvivingTunnel()
{
    // The helper was killed, OpenVPN and the tunnel survived: sent again once the new helper took this
    // client's state, with the proxy's program looked up again.
    FakeHelper h;
    h.connectUdp();
    const int lookups = h.lookups;
    h.inPlace.clear();
    h.exemption.onHelperRestored(false);
    VERIFY(h.sent == std::vector<Apps>({kThroneCore}) && h.inPlace == kThroneCore && h.lookups == lookups + 1);
    h.takeSent();
    // Another restart: again. Not in place after a second try: the session goes on.
    h.script = {State::kUnknown, State::kFailed};
    h.exemption.onHelperRestored(false);
    VERIFY(h.takeSent() == 2 && h.exemption.state() == State::kFailed && h.exemption.apps() == kThroneCore);
    // A TCP session gets none.
    FakeHelper tcp;
    tcp.exemption.onAttempt(false);
    tcp.exemption.onConnected(State::kCleared);
    tcp.exemption.onHelperRestored(false);
    VERIFY(tcp.sent.empty());
}

void testHelperRestartThatEndedTheTunnel()
{
    // Nothing for the old session, also when the restore needs another round; the new attempt decides.
    FakeHelper h;
    h.connectUdp();
    h.inPlace.clear();
    h.exemption.onHelperRestored(true);
    h.exemption.onHelperRestored(false);
    VERIFY(h.sent.empty());
    h.exemption.onTunnelLost();
    h.exemption.onHelperRestored(false);
    VERIFY(h.sent.empty());
    h.exemption.onAttempt(true);
    VERIFY(h.sent == std::vector<Apps>({kThroneCore}) && h.inPlace == kThroneCore);
    // A tunnel lost, or replaced by a new attempt, before the restore: not a surviving one either.
    for (const bool isNewAttempt : {false, true}) {
        FakeHelper lost;
        lost.connectUdp();
        if (isNewAttempt) {
            lost.exemption.onAttempt(true);
        } else {
            lost.exemption.onTunnelLost();
        }
        lost.takeSent();
        lost.exemption.onHelperRestored(false);
        VERIFY(lost.sent.empty());
    }
    // Restored while an attempt is on: that attempt has decided, the next one does again.
    h.takeSent();
    h.exemption.onHelperRestored(false);
    VERIFY(h.sent.empty());
    // The user disconnected meanwhile: nothing comes back.
    h.exemption.onSessionEnded();
    h.takeSent();
    h.exemption.onHelperRestored(false);
    VERIFY(h.sent.empty() && h.inPlace.empty());
}

} // namespace

int main()
{
    testOwnersOf();
    testNormalizePath();
    testAssess();
    testOnceGate();
    testLongPathLookupCandidates();
    testVerdictNames();
    testNoExemptionWithoutUdpThroughSocks();
    testExemptionReportedWithoutBeingWantedIsRemoved();
    testExemptionIsSetForTheAttemptAndKeptWhileConnected();
    testExemptionIsTakenBack();
    testSplitTunnelChangeDecidesAgain();
    testExemptionNotInPlaceIsTriedOnceMore();
    testFailedClearIsTriedAgainAtTheNextEvent();
    testHelperRestartWithASurvivingTunnel();
    testHelperRestartThatEndedTheTunnel();
    if (g_failures == 0) {
        std::printf("All proxy owner tests passed.\n");
        return EXIT_SUCCESS;
    }
    std::printf("%d proxy owner test(s) failed.\n", g_failures);
    return EXIT_FAILURE;
}
