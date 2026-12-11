#pragma once

// The SOCKS5 handshake the engine runs against the configured proxy before OpenVPN starts
// (OpenVPNConnection::finishPrepare), so that a wrong proxy type, method or login is a clear error
// instead of an OpenVPN that retries forever.
//
// It offers exactly the one method OpenVPN will use (OpenVPN socks.c): "no authentication" when no
// username is set (OpenVPN then gets no authfile), "username/password" (RFC 1929) when one is set
// (OpenVPN then gets "stdin" and asks the engine for the credentials). Pure: bytes in, bytes out.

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

enum class Outcome {
    kPending,           // more bytes are needed
    kOk,                // the handshake (and the UDP association, when asked for) succeeded
    kNotSocks5,         // the reply is not SOCKS5 (e.g. an HTTP proxy answered)
    kMethodRejected,    // the proxy does not accept the one method offered
    kAuthFailed,        // the proxy rejected the username/password
    kBadCredentials,    // the configured credentials cannot be sent (too long)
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

// Drives the exchange: feed it every received byte; it says what to send next and when it is done.
class Handshake
{
public:
    Handshake(const std::string &username, const std::string &password)
        : username_(username), password_(password), method_(methodFor(!username.empty()))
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
                outcome_ = Outcome::kOk;
                return Bytes();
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
            outcome_ = o;
            return Bytes();
        }
        return Bytes();
    }

    Outcome outcome() const { return outcome_; }
    bool isDone() const { return outcome_ != Outcome::kPending; }

private:
    enum class Step { kIdle, kAwaitMethod, kAwaitAuth };
    std::string username_;
    std::string password_;
    std::uint8_t method_;
    Step step_ = Step::kIdle;
    Outcome outcome_ = Outcome::kPending;
    Bytes buffer_;
};

} // namespace socks5
