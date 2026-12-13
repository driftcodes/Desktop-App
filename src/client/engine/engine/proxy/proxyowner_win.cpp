#include "proxyowner_win.h"

#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>

#include <memory>
#include <vector>

#include <QHostAddress>

namespace proxy_owner {

namespace {

bool readListeners(std::vector<Listener> &out, DWORD &error)
{
    out.clear();
    DWORD size = 0;
    std::vector<unsigned char> buffer;
    // The table can grow between the size query and the read: retry a few times.
    for (int attempt = 0; attempt < 4; ++attempt) {
        error = ::GetExtendedTcpTable(buffer.empty() ? nullptr : buffer.data(), &size, FALSE, AF_INET,
                                      TCP_TABLE_OWNER_PID_LISTENER, 0);
        if (error == NO_ERROR && !buffer.empty()) {
            break;
        }
        if (error != ERROR_INSUFFICIENT_BUFFER && !(error == NO_ERROR && buffer.empty())) {
            return false;
        }
        buffer.resize(size + 1024);
        size = static_cast<DWORD>(buffer.size());
    }
    if (error != NO_ERROR) {
        return false;
    }
    const auto *table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID *>(buffer.data());
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const MIB_TCPROW_OWNER_PID &row = table->table[i];
        Listener l;
        l.ipv4 = ntohl(row.dwLocalAddr);
        l.port = ntohs(static_cast<u_short>(row.dwLocalPort));
        l.pid = row.dwOwningPid;
        out.push_back(l);
    }
    return true;
}

// Expands short (8.3) components so two spellings of one file compare equal. This runs on the engine
// thread while a connection is prepared, so the file system is asked only where it answers quickly:
// a path that can hold a short name, on a local fixed disk (GetDriveTypeW on the drive root reads
// the mount table, not the volume). Network shares, mapped and removable drives, and paths without
// '~' are left as written (see isLongPathLookupCandidate).
std::wstring expanded(std::wstring path)
{
    if (!isLongPathLookupCandidate(path)) {
        return path;
    }
    const wchar_t root[] = {path[0], L':', L'\\', L'\0'};
    if (::GetDriveTypeW(root) != DRIVE_FIXED) {
        return path;
    }
    std::vector<wchar_t> longName(32768);
    const DWORD length = ::GetLongPathNameW(path.c_str(), longName.data(), static_cast<DWORD>(longName.size()));
    if (length > 0 && length < longName.size()) {
        path.assign(longName.data(), length);
    }
    return path;
}

bool imagePath(std::uint32_t pid, std::wstring &path)
{
    struct HandleCloser {
        void operator()(HANDLE h) const { ::CloseHandle(h); }
    };
    std::unique_ptr<void, HandleCloser> process(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!process) {
        return false;
    }
    std::vector<wchar_t> name(32768);
    DWORD length = static_cast<DWORD>(name.size());
    if (!::QueryFullProcessImageNameW(process.get(), 0, name.data(), &length)) {
        return false;
    }
    path.assign(name.data(), length);
    path = expanded(path);
    return true;
}

} // namespace

Finding findProxyOwner(const QString &proxyAddress, quint16 port, const QStringList &excludedFiles)
{
    Finding finding;
    QHostAddress address;
    if (!address.setAddress(proxyAddress) || address.protocol() != QAbstractSocket::IPv4Protocol) {
        finding.detail = "not an IPv4 address";
        return finding;
    }
    const std::uint32_t ipv4 = address.toIPv4Address();

    std::vector<Listener> before;
    DWORD error = NO_ERROR;
    if (!readListeners(before, error)) {
        finding.detail = QString("GetExtendedTcpTable failed (%1)").arg(error);
        return finding;
    }
    const std::vector<std::uint32_t> pids = ownersOf(before, ipv4, port);

    std::vector<Owner> owners;
    for (std::uint32_t pid : pids) {
        Owner o;
        o.pid = pid;
        o.isResolved = imagePath(pid, o.path);
        if (o.isResolved) {
            finding.ownerPaths << QString::fromStdWString(o.path);
        } else {
            finding.detail = QString("could not read the image path of process %1 (%2)").arg(pid).arg(::GetLastError());
        }
        owners.push_back(o);
    }

    // A process that exited between the two reads may have had its id reused by another one: only a
    // stable owner set is trusted.
    std::vector<Listener> after;
    if (!readListeners(after, error)) {
        finding.detail = QString("GetExtendedTcpTable failed (%1)").arg(error);
        return finding;
    }
    if (ownersOf(after, ipv4, port) != pids) {
        finding.verdict = Verdict::kLookupFailed;
        finding.detail = "the processes listening on the proxy port changed during the lookup";
        return finding;
    }

    std::vector<std::wstring> excluded;
    for (const QString &file : excludedFiles) {
        excluded.push_back(expanded(file.toStdWString()));
    }
    finding.verdict = assess(owners, excluded);
    return finding;
}

} // namespace proxy_owner
