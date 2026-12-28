#pragma once

// The SOCKS5 handshake the engine runs against the configured proxy before OpenVPN starts
// (OpenVPNConnection::finishPrepare), so that a wrong proxy type, method or login is a clear error
// instead of an OpenVPN that retries forever.
//
// It offers exactly the one method OpenVPN will use (OpenVPN socks.c): "no authentication" when no
// username is set (OpenVPN then gets no authfile), "username/password" (RFC 1929) when one is set
// (OpenVPN then gets "stdin" and asks the engine for the credentials). For an OpenVPN UDP attempt it
// then asks for a UDP association and checks the relay the way OpenVPN does (IPv4, not 0.0.0.0).
// Pure: bytes in, bytes out.

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace socks5 {

using Bytes = std::vector<std::uint8_t>;

constexpr std::uint8_t kVersion = 0x05;
constexpr std::uint8_t kMethodNoAuth = 0x00;
constexpr std::uint8_t kMethodUserPass = 0x02;
constexpr std::uint8_t kMethodNoneAcceptable = 0xFF;
constexpr std::uint8_t kUserPassVersion = 0x01;
constexpr std::size_t kMaxCredentialLength = 255;
constexpr std::uint8_t kCmdUdpAssociate = 0x03;
constexpr std::uint8_t kAtypIpv4 = 0x01;
constexpr std::uint8_t kAtypDomain = 0x03;
constexpr std::uint8_t kAtypIpv6 = 0x04;

enum class Outcome {
    kPending,           // more bytes are needed
    kOk,                // the handshake (and the UDP association, when asked for) succeeded
    kNotSocks5,         // the reply is not SOCKS5 (e.g. an HTTP proxy answered)
    kMethodRejected,    // the proxy does not accept the one method offered
    kAuthFailed,        // the proxy rejected the username/password
    kBadCredentials,    // the configured credentials cannot be sent (too long)
    kUdpRefused,        // UDP ASSOCIATE was refused (or the reply is malformed)
    kUdpRelayUnusable,  // the relay is not an IPv4 address OpenVPN can send to (0.0.0.0, IPv6, a name, port 0)
};

// The relay address and port from a UDP ASSOCIATE reply (host byte order).
struct UdpRelay
{
    std::uint32_t ipv4 = 0;
    std::uint16_t port = 0;
};

inline const char *toString(Outcome o)
{
    switch (o) {
    case Outcome::kPending: return "pending";
    case Outcome::kOk: return "ok";
    case Outcome::kNotSocks5: return "the reply is not SOCKS5";
    case Outcome::kMethodRejected: return "the proxy does not accept the offered authentication method";
    case Outcome::kAuthFailed: return "the proxy rejected the username/password";
    case Outcome::kBadCredentials: return "the username or password is longer than 255 bytes";
    case Outcome::kUdpRefused: return "the proxy refused UDP ASSOCIATE";
    case Outcome::kUdpRelayUnusable: return "the proxy's UDP relay is not a usable IPv4 address";
    }
    return "unknown";
}

// The method OpenVPN will use, and so the only one offered.
inline std::uint8_t methodFor(bool hasUsername)
{
    return hasUsername ? kMethodUserPass : kMethodNoAuth;
}

inline Bytes greeting(bool hasUsername)
{
    return Bytes{kVersion, 0x01, methodFor(hasUsername)};
}

// Method selection reply: VER, METHOD.
inline Outcome parseMethodReply(const Bytes &reply, std::uint8_t offeredMethod)
{
    if (reply.size() < 2)
        return Outcome::kPending;
    if (reply[0] != kVersion)
        return Outcome::kNotSocks5;
    if (reply[1] != offeredMethod)
        return Outcome::kMethodRejected;
    return Outcome::kOk;
}

// RFC 1929 request: VER=1, ULEN, UNAME, PLEN, PASSWD. Empty when the credentials cannot be sent.
inline Bytes userPassRequest(const std::string &username, const std::string &password)
{
    if (username.empty() || username.size() > kMaxCredentialLength || password.size() > kMaxCredentialLength)
        return Bytes();
    Bytes out;
    out.reserve(3 + username.size() + password.size());
    out.push_back(kUserPassVersion);
    out.push_back(static_cast<std::uint8_t>(username.size()));
    out.insert(out.end(), username.begin(), username.end());
    out.push_back(static_cast<std::uint8_t>(password.size()));
    out.insert(out.end(), password.begin(), password.end());
    return out;
}

// RFC 1929 reply: VER=1, STATUS=0 for success (OpenVPN requires both).
inline Outcome parseUserPassReply(const Bytes &reply)
{
    if (reply.size() < 2)
        return Outcome::kPending;
    if (reply[0] != kUserPassVersion || reply[1] != 0x00)
        return Outcome::kAuthFailed;
    return Outcome::kOk;
}

// UDP ASSOCIATE request: VER, CMD=3, RSV, ATYP=IPv4, DST.ADDR=0.0.0.0, DST.PORT=0 (the client does not
// know its sending address yet), as OpenVPN sends it.
inline Bytes udpAssociateRequest()
{
    return Bytes{kVersion, kCmdUdpAssociate, 0x00, kAtypIpv4, 0, 0, 0, 0, 0, 0};
}

// UDP ASSOCIATE reply: VER, REP, RSV, ATYP, BND.ADDR, BND.PORT. Same rules as OpenVPN (socks.c): the
// reply must succeed and name an IPv4 relay; 0.0.0.0 is rejected. Port 0 cannot be sent to either.
inline Outcome parseUdpAssociateReply(const Bytes &reply, UdpRelay *relay = nullptr)
{
    if (reply.size() < 4)
        return Outcome::kPending;
    if (reply[0] != kVersion || reply[1] != 0x00)
        return Outcome::kUdpRefused;
    if (reply[3] != kAtypIpv4)
        return (reply[3] == kAtypDomain || reply[3] == kAtypIpv6) ? Outcome::kUdpRelayUnusable : Outcome::kUdpRefused;
    if (reply.size() < 10)
        return Outcome::kPending;
    const std::uint32_t ip = (std::uint32_t(reply[4]) << 24) | (std::uint32_t(reply[5]) << 16) |
                             (std::uint32_t(reply[6]) << 8) | std::uint32_t(reply[7]);
    const std::uint16_t port = static_cast<std::uint16_t>((reply[8] << 8) | reply[9]);
    if (ip == 0 || port == 0)
        return Outcome::kUdpRelayUnusable;
    if (relay) {
        relay->ipv4 = ip;
        relay->port = port;
    }
    return Outcome::kOk;
}

// UDP ASSOCIATE reply codes that name a passing condition: general failure (1), network or host
// unreachable (3, 4), connection refused (5), expired (6). Not: not allowed (2), command or address type
// not supported (7, 8), and every code RFC 1928 does not assign.
constexpr std::uint8_t kNoReplyCode = 0xFF;
inline bool isTemporaryUdpReply(std::uint8_t code)
{
    return code == 0x01 || code == 0x03 || code == 0x04 || code == 0x05 || code == 0x06;
}

class Handshake;

// What a probe that ended without a reply (timeout, or the proxy closed or reset the connection) means.
enum class SilentEnd {
    kUnreachable,      // never connected
    kHandshakeFailed,  // connected, but the greeting or login got no answer: not a (working) SOCKS5 proxy
    kUdpUnavailable,   // the login worked; the UDP association got no answer: the proxy cannot carry UDP
};

// Drives the exchange: feed it every received byte; it says what to send next and when it is done.
class Handshake
{
public:
    // probeUdp: after the method (and authentication) step, ask for a UDP association, as OpenVPN
    // does for a UDP connection through the proxy.
    Handshake(const std::string &username, const std::string &password, bool probeUdp = false)
        : username_(username), password_(password), method_(methodFor(!username.empty())), probeUdp_(probeUdp)
    {
    }

    // The first bytes to send.
    Bytes start()
    {
        step_ = Step::kAwaitMethod;
        return greeting(!username_.empty());
    }

    // Received bytes; returns the bytes to send next (possibly none). outcome() tells when it ends.
    Bytes onReceived(const Bytes &data)
    {
        if (outcome_ != Outcome::kPending)
            return Bytes();
        buffer_.insert(buffer_.end(), data.begin(), data.end());

        if (step_ == Step::kAwaitMethod) {
            const Outcome o = parseMethodReply(buffer_, method_);
            if (o == Outcome::kPending)
                return Bytes();
            buffer_.erase(buffer_.begin(), buffer_.begin() + 2);
            if (o != Outcome::kOk) {
                outcome_ = o;
                return Bytes();
            }
            if (method_ == kMethodNoAuth) {
                return afterAuthentication();
            }
            Bytes request = userPassRequest(username_, password_);
            if (request.empty()) {
                outcome_ = Outcome::kBadCredentials;
                return Bytes();
            }
            step_ = Step::kAwaitAuth;
            return request;
        }

        if (step_ == Step::kAwaitAuth) {
            const Outcome o = parseUserPassReply(buffer_);
            if (o == Outcome::kPending)
                return Bytes();
            buffer_.erase(buffer_.begin(), buffer_.begin() + 2);
            if (o != Outcome::kOk) {
                outcome_ = o;
                return Bytes();
            }
            return afterAuthentication();
        }

        if (step_ == Step::kAwaitUdpReply) {
            const Outcome o = parseUdpAssociateReply(buffer_, &relay_);
            if (o != Outcome::kPending) {
                outcome_ = o;
                udpReplyCode_ = buffer_[0] == kVersion ? buffer_[1] : kNoReplyCode;
            }
            return Bytes();
        }
        return Bytes();
    }

    Outcome outcome() const { return outcome_; }
    // Whether the proxy may answer differently later without anything being changed: only a UDP
    // association refused with a code that names a passing condition (RFC 1928). Any other refusal, a
    // malformed reply and an unknown code are not.
    bool isTemporaryFailure() const { return outcome_ == Outcome::kUdpRefused && isTemporaryUdpReply(udpReplyCode_); }
    bool isAwaitingMethod() const { return outcome_ == Outcome::kPending && step_ != Step::kAwaitAuth && step_ != Step::kAwaitUdpReply; }
    bool isDone() const { return outcome_ != Outcome::kPending; }
    // The method (and login) succeeded and the UDP ASSOCIATE reply is awaited.
    bool isAwaitingUdpReply() const { return outcome_ == Outcome::kPending && step_ == Step::kAwaitUdpReply; }
    // The relay of a successful UDP probe (OpenVPN asks for its own association, which may differ).
    UdpRelay udpRelay() const { return relay_; }

private:
    enum class Step { kIdle, kAwaitMethod, kAwaitAuth, kAwaitUdpReply };

    Bytes afterAuthentication()
    {
        if (!probeUdp_) {
            outcome_ = Outcome::kOk;
            return Bytes();
        }
        step_ = Step::kAwaitUdpReply;
        buffer_.clear();   // nothing may precede the reply to a request not yet sent
        return udpAssociateRequest();
    }

    std::string username_;
    std::string password_;
    std::uint8_t method_;
    bool probeUdp_;
    UdpRelay relay_;
    Step step_ = Step::kIdle;
    Outcome outcome_ = Outcome::kPending;
    std::uint8_t udpReplyCode_ = kNoReplyCode;
    Bytes buffer_;
};

// handshake: null for an HTTP proxy (only the TCP connection is checked).
inline SilentEnd silentEnd(bool isConnected, const Handshake *handshake)
{
    if (!isConnected || !handshake)
        return SilentEnd::kUnreachable;
    return handshake->isAwaitingUdpReply() ? SilentEnd::kUdpUnavailable : SilentEnd::kHandshakeFailed;
}

// Whether such an end may pass by itself: no answer in time always; a connection the proxy closed only
// before it answered anything (a proxy that is starting). Closed after the login or the UDP request was
// sent it may as well be a refusal: unknown, so not temporary.
inline bool isTemporarySilentEnd(bool isConnected, const Handshake *handshake, bool isTimeout)
{
    return isTimeout || !isConnected || !handshake || handshake->isAwaitingMethod();
}

} // namespace socks5
