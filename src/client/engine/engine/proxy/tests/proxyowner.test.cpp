// Tests for proxy/proxyowner.h (pure, standard library only). VERIFY-style like the other portable
// tests: prints each failure and exits non-zero if any.

#include <cstdio>
#include <cstdlib>

#include "engine/proxy/proxyowner.h"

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

} // namespace

int main()
{
    testOwnersOf();
    testNormalizePath();
    testAssess();
    testOnceGate();
    testLongPathLookupCandidates();
    testVerdictNames();
    if (g_failures == 0) {
        std::printf("All proxy owner tests passed.\n");
        return EXIT_SUCCESS;
    }
    std::printf("%d proxy owner test(s) failed.\n", g_failures);
    return EXIT_FAILURE;
}
