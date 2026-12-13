#pragma once

// Whether the program serving a local SOCKS5 proxy is one that Exclusive split tunneling excludes.
// Windows' split-tunnel driver rebinds every non-TCP socket of an excluded program to the physical
// adapter, which breaks a proxy's UDP relay and its loopback UDP (see docs/fork-windows-build.md), so
// OpenVPN UDP through such a proxy is not expected to work. This is a diagnostic only: the result is
// logged and shown, and never changes the attempt or the exclusions.
//
// Pure (standard library only), unit-tested in proxy/tests/proxyowner.test.cpp. The Windows lookup
// that feeds it is in proxyowner_win.cpp.

#include <cstdint>
#include <cwctype>
#include <set>
#include <string>
#include <vector>

namespace proxy_owner {

// One listening TCP socket: IPv4 address and port in host order, the owning process.
struct Listener {
    std::uint32_t ipv4 = 0;
    std::uint16_t port = 0;
    std::uint32_t pid = 0;
};

// The processes a TCP connection to proxyIpv4:port lands on: listeners on exactly that address, or on
// the wildcard address (0.0.0.0). Sorted, without duplicates.
inline std::vector<std::uint32_t> ownersOf(const std::vector<Listener> &listeners, std::uint32_t proxyIpv4,
                                           std::uint16_t port)
{
    std::set<std::uint32_t> pids;
    for (const Listener &l : listeners) {
        if (l.port == port && (l.ipv4 == proxyIpv4 || l.ipv4 == 0)) {
            pids.insert(l.pid);
        }
    }
    return std::vector<std::uint32_t>(pids.begin(), pids.end());
}

// A path in a form two spellings of the same file compare equal in (case, separators, the \\?\ prefix,
// a trailing separator). Short (8.3) names are expanded by the caller, which can ask the file system.
inline std::wstring normalizePath(std::wstring path)
{
    static const std::wstring kLongPrefix = L"\\\\?\\";
    for (wchar_t &c : path) {
        if (c == L'/') {
            c = L'\\';
        }
    }
    if (path.compare(0, kLongPrefix.size(), kLongPrefix) == 0) {
        path.erase(0, kLongPrefix.size());
        static const std::wstring kUnc = L"UNC\\";
        if (path.compare(0, kUnc.size(), kUnc) == 0) {
            path.replace(0, kUnc.size(), L"\\\\");
        }
    }
    while (path.size() > 3 && path.back() == L'\\') {
        path.pop_back();
    }
    for (wchar_t &c : path) {
        c = static_cast<wchar_t>(std::towlower(static_cast<std::wint_t>(c)));
    }
    return path;
}

// Whether expanding short (8.3) names is worth asking the file system for, which opens each path
// component and can block for a network timeout on a share that is slow or gone. Only a path that
// can contain a short name (a component with '~') and that names a drive letter (not a UNC share or
// device path) qualifies; the caller also checks that the drive is a local fixed disk. Any other path
// is compared as written: at worst an exclusion spelled differently is missed and no notice shows.
inline bool isLongPathLookupCandidate(const std::wstring &path)
{
    if (path.find(L'~') == std::wstring::npos) {
        return false;
    }
    if (path.size() < 3 || path[1] != L':' || (path[2] != L'\\' && path[2] != L'/')) {
        return false;   // UNC (\\server\share), \\?\ and \\.\ forms, relative paths
    }
    const wchar_t drive = path[0];
    return (drive >= L'A' && drive <= L'Z') || (drive >= L'a' && drive <= L'z');
}

enum class Verdict {
    kExcluded,      // every process serving the proxy is an enabled excluded program: warn
    kNotExcluded,   // none is
    kAmbiguous,     // some are, some are not (or could not be identified): no warning, logged
    kNoListener,    // nothing listens there (the proxy is not running, or the table changed)
    kLookupFailed,  // the owners could not be identified (access denied, process gone): no warning
};

struct Owner {
    std::uint32_t pid = 0;
    bool isResolved = false;   // the process's image path was read
    std::wstring path;
};

inline Verdict assess(const std::vector<Owner> &owners, const std::vector<std::wstring> &excludedPaths)
{
    if (owners.empty()) {
        return Verdict::kNoListener;
    }
    std::set<std::wstring> excluded;
    for (const std::wstring &p : excludedPaths) {
        if (!p.empty()) {
            excluded.insert(normalizePath(p));
        }
    }
    int matched = 0;
    int unmatched = 0;
    int unresolved = 0;
    for (const Owner &o : owners) {
        if (!o.isResolved || o.path.empty()) {
            ++unresolved;
        } else if (excluded.count(normalizePath(o.path))) {
            ++matched;
        } else {
            ++unmatched;
        }
    }
    if (matched > 0) {
        return (unmatched == 0 && unresolved == 0) ? Verdict::kExcluded : Verdict::kAmbiguous;
    }
    if (unresolved > 0) {
        return unmatched > 0 ? Verdict::kAmbiguous : Verdict::kLookupFailed;
    }
    return Verdict::kNotExcluded;
}

inline const char *toString(Verdict v)
{
    switch (v) {
    case Verdict::kExcluded: return "excluded";
    case Verdict::kNotExcluded: return "not excluded";
    case Verdict::kAmbiguous: return "ambiguous";
    case Verdict::kNoListener: return "no listener";
    case Verdict::kLookupFailed: return "lookup failed";
    }
    return "unknown";
}

// Repeated attempts (retries, reconnects, the TCP fallback's later UDP attempts) must not repeat the
// warning: it is shown once per distinct finding, keyed by the verdict and the owners' paths.
class OnceGate
{
public:
    // True the first time a key is seen.
    bool firstTime(const std::wstring &key) { return seen_.insert(key).second; }

private:
    std::set<std::wstring> seen_;
};

} // namespace proxy_owner
