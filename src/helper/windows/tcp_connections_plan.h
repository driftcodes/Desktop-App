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
    };
    Status status = Status::kNone;
    std::set<uint32_t> owners;
    std::vector<Connection> hops;  // on this computer: OpenVPN's to the proxy, and one proxy's to the next. Both ends.
};

inline bool isSame(const Connection &a, const Connection &b)
{
    return a.local == b.local && a.remote == b.remote;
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

// connections: of both address families.
inline Transport findTransport(const std::vector<Connection> &connections, const std::optional<SessionProxy> &session)
{
    Transport transport;
    if (!session || session->openVpnPid == 0) {
        return transport;
    }
    const auto unidentified = [] {
        Transport t;
        t.status = Transport::Status::kUnidentified;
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
            return unidentified();
        }
    }
    if (transport.owners.empty()) {
        return transport;
    }
    transport.status = Transport::Status::kVerified;

    // A proxy that reaches its server through another one on this computer: followed only while none of those found so far
    // has a connection to elsewhere.
    for (size_t known = 0; known != transport.owners.size();) {
        known = transport.owners.size();
        std::vector<Connection> next;
        for (const Connection &c : connections) {
            if (c.state != State::kEstablished || transport.owners.count(c.pid) == 0) {
                continue;
            }
            if (!isWithinThisComputer(c)) {
                return transport;
            }
            bool isKnownHop = false;
            for (const Connection &hop : transport.hops) {
                isKnownHop = isKnownHop || isSame(hop, c);
            }
            // Not one that somebody else opened to it: a listener of its own is at this end then.
            bool isAccepted = false;
            for (const Connection &l : connections) {
                isAccepted = isAccepted || (l.state == State::kListen && l.pid == c.pid && l.local.port == c.local.port);
            }
            if (!isKnownHop && !isAccepted) {
                next.push_back(c);
            }
        }
        for (const Connection &c : next) {
            addOwnerOf(c);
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
    if (transport.owners.count(c.pid) == 0 || isWithinThisComputer(c)) {
        return false;
    }
    for (const Connection &l : connections) {
        if (l.state == State::kListen && l.pid == c.pid && l.local.port == c.local.port) {
            return false;
        }
    }
    return true;
}

// Indexes of the connections to end. isLocalAddress(ip): see keepLocalSockets; isCtrld, isOwn and isListed(pid): Windscribe's
// DNS program, its other programs, the split tunneling's list, which is of the programs to leave alone (isExclude) or of the only
// ones to consider. With a proxy on this computer that could not be identified nothing is ended but ctrld's: whatever is
// ended could be the VPN's transport, and the connection would never last. The caller reports that.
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
        if (transport.status == Transport::Status::kUnidentified || isTransport(c, transport, connections) || isOwn(c.pid) ||
            isListed(c.pid) == isExclude) {
            continue;
        }
        result.push_back(i);
    }
    return result;
}

} // namespace tcp_connections
