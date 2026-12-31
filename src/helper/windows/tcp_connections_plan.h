#pragma once

// Which TCP connections "Terminate Sockets" ends once the VPN is up, and which it must leave alone because the VPN itself
// runs over them. Standard library only, unit-tested in tests/tcpconnections.test.cpp; close_tcp_connections.cpp reads the
// table and ends what this chooses.
//
// Finding F4 of build #43's live test: with a proxy on this computer the VPN's transport is OpenVPN's connection to it and
// the proxy program's own connection to its server. Both of the proxy's ends were terminated right after connecting, so
// OpenVPN reconnected, was connected, was terminated, and so on without end.
//
// The proxy's process is the one that holds the other end of the connection which the OpenVPN process that the helper
// started has to the proxy it was started with: read from the same table as the connections to end, every time. No program
// name, nothing remembered from before (a restarted or replaced proxy, another process id), nothing the user has to list,
// and no matter how many programs listen. Leaving a connection alone is all that it changes; no firewall permit follows.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <vector>

#include "types/ipaddress.h"

namespace tcp_connections {

struct Endpoint
{
    types::IpAddress ip;
    uint16_t port = 0;
    bool operator==(const Endpoint &other) const { return port == other.port && ip == other.ip; }
};

// The states that matter here; the rest are kOther.
enum class State { kListen, kEstablished, kOther };

struct Connection
{
    State state = State::kOther;
    Endpoint local;
    Endpoint remote;
    uint32_t pid = 0;
};

// The OpenVPN process of this session, and the proxy it was started with.
struct SessionProxy
{
    Endpoint proxy;
    uint32_t openVpnPid = 0;
};

struct Transport
{
    enum class Status {
        kNone,          // nothing to protect: no proxy, one on another computer, or OpenVPN is not connected to it now
        kVerified,      // owners and hops are the proxy's
        kUnidentified,  // the proxy is on this computer, but not to be told which process it is
        kAmbiguous,     // it is known, but more than one program behind it could be the VPN's way out
    };
    Status status = Status::kNone;
    std::set<uint32_t> owners;
    std::vector<Connection> hops;  // on this computer: OpenVPN's to the proxy, and one proxy's to the next. Both ends.
};

inline bool isSame(const Connection &a, const Connection &b)
{
    return a.local == b.local && a.remote == b.remote;
}

// None is ended then but ctrld's: whichever is ended could be the VPN's transport, and the connection would never last.
inline bool isCleanupSkipped(Transport::Status status)
{
    return status == Transport::Status::kUnidentified || status == Transport::Status::kAmbiguous;
}

inline bool isOtherEnd(const Connection &a, const Connection &b)
{
    return a.local == b.remote && a.remote == b.local;
}

// Both ends here: loopback, or an own address used for both.
inline bool isWithinThisComputer(const Connection &c)
{
    return c.remote.ip.isLoopbackOrUnspecified() || c.remote.ip == c.local.ip;
}

// Somebody else opened it to c's process, which listens there.
inline bool isAccepted(const Connection &c, const std::vector<Connection> &connections)
{
    for (const Connection &l : connections) {
        if (l.state == State::kListen && l.pid == c.pid && l.local.port == c.local.port) {
            return true;
        }
    }
    return false;
}

// A helper that was restarted does not have the session's OpenVPN process, which can have outlived the previous one. It
// is there if Windscribe's OpenVPN has a connection of its own making to a program here that is not Windscribe's
// (stunnel and wstunnel are): that is a proxy, and nobody knows any more whether it is the session's.
template <typename IsOpenVpn, typename IsOwn>
bool isSessionForgotten(const std::vector<Connection> &connections, IsOpenVpn isOpenVpn, IsOwn isOwn)
{
    for (const Connection &c : connections) {
        if (c.state != State::kEstablished || !isWithinThisComputer(c) || !isOpenVpn(c.pid) || isAccepted(c, connections)) {
            continue;
        }
        bool isToOwnProgram = false;
        for (const Connection &end : connections) {
            isToOwnProgram = isToOwnProgram || (end.state != State::kListen && isOtherEnd(c, end) && isOwn(end.pid));
        }
        if (!isToOwnProgram) {
            return true;
        }
    }
    return false;
}

// connections: of both address families.
inline Transport findTransport(const std::vector<Connection> &connections, const std::optional<SessionProxy> &session)
{
    Transport transport;
    if (!session || session->openVpnPid == 0) {
        return transport;
    }
    const auto nothingToEnd = [](Transport::Status status) {
        Transport t;
        t.status = status;
        return t;
    };
    // The process at the other end. 0 and 4 are Windows itself: a connection whose process is gone, or a driver's.
    const auto addOwnerOf = [&](const Connection &c) {
        for (const Connection &end : connections) {
            if (end.state != State::kListen && isOtherEnd(c, end)) {
                if (end.pid == 0 || end.pid == 4) {
                    return false;
                }
                transport.owners.insert(end.pid);
                transport.hops.push_back(c);
                transport.hops.push_back(end);
                return true;
            }
        }
        return false;
    };
    for (const Connection &c : connections) {
        if (c.state == State::kEstablished && c.pid == session->openVpnPid && c.remote == session->proxy && isWithinThisComputer(c) &&
            !addOwnerOf(c)) {
            return nothingToEnd(Transport::Status::kUnidentified);
        }
    }
    if (transport.owners.empty()) {
        return transport;
    }
    transport.status = Transport::Status::kVerified;

    // A proxy may reach its server through another one on this computer: every connection that it opened to a program here
    // is followed, also when it has some to elsewhere, since those can be for other programs. All of these hops stay.
    const std::set<uint32_t> direct = transport.owners;  // OpenVPN itself is connected to them
    std::set<uint32_t> exits;                            // of the owners, the ones with a connection to elsewhere
    for (size_t known = 0; known != transport.owners.size();) {
        known = transport.owners.size();
        std::vector<Connection> next;
        for (const Connection &c : connections) {
            if (c.state != State::kEstablished || transport.owners.count(c.pid) == 0 || isAccepted(c, connections)) {
                continue;
            }
            if (!isWithinThisComputer(c)) {
                exits.insert(c.pid);
                continue;
            }
            bool isKnownHop = false;
            for (const Connection &hop : transport.hops) {
                isKnownHop = isKnownHop || isSame(hop, c);
            }
            if (!isKnownHop) {
                next.push_back(c);
            }
        }
        for (const Connection &c : next) {
            if (!addOwnerOf(c)) {
                return nothingToEnd(Transport::Status::kAmbiguous);
            }
        }
    }
    // More than one of them reaches the outside: which one carries the VPN is not to be seen in the table. Ending the
    // others' connections could end the VPN, and leaving all of them alone would exempt programs that may have nothing to
    // do with it.
    for (const uint32_t pid : exits) {
        if (exits.size() > 1 && direct.count(pid) == 0) {
            return nothingToEnd(Transport::Status::kAmbiguous);
        }
    }
    return transport;
}

// The VPN's transport: the hops, and the proxy's connections to elsewhere. The one to its server cannot be told from
// those it has for other programs; these programs' own ends, and with them what the proxy does for them, are ended. What
// others opened to the proxy, from this computer or the network, is not transport.
inline bool isTransport(const Connection &c, const Transport &transport, const std::vector<Connection> &connections)
{
    if (transport.status != Transport::Status::kVerified) {
        return false;
    }
    for (const Connection &hop : transport.hops) {
        if (isSame(hop, c)) {
            return true;
        }
    }
    return transport.owners.count(c.pid) > 0 && !isWithinThisComputer(c) && !isAccepted(c, connections);
}

// Indexes of the connections to end. isLocalAddress(ip): see keepLocalSockets; isCtrld, isOwn and isListed(pid): Windscribe's
// DNS program, its other programs, the split tunneling's list, which is of the programs to leave alone (isExclude) or of the only
// ones to consider. The caller reports a cleanup that is skipped (isCleanupSkipped).
template <typename IsLocalAddress, typename IsCtrld, typename IsOwn, typename IsListed>
std::vector<size_t> connectionsToEnd(const std::vector<Connection> &connections, const Transport &transport, bool keepLocalSockets,
                                     bool isExclude, IsLocalAddress isLocalAddress, IsCtrld isCtrld, IsOwn isOwn, IsListed isListed)
{
    std::vector<size_t> result;
    for (size_t i = 0; i < connections.size(); ++i) {
        const Connection &c = connections[i];
        if (c.state == State::kListen || (keepLocalSockets && isLocalAddress(c.remote.ip))) {
            continue;
        }
        if (isCtrld(c.pid)) {
            result.push_back(i);
            continue;
        }
        if (isCleanupSkipped(transport.status) || isTransport(c, transport, connections) || isOwn(c.pid) ||
            isListed(c.pid) == isExclude) {
            continue;
        }
        result.push_back(i);
    }
    return result;
}

} // namespace tcp_connections
