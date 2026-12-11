// Tests for the engine's pure proxy protocol logic:
//   - the SOCKS5 handshake the engine runs before OpenVPN starts (engine/proxy/socks5handshake.h)
//   - the answers to OpenVPN's proxy credential prompts
//     (engine/connectionmanager/connectors/openvpn/proxycredentialprompt.h)
// No external test framework (QtCore only for QString); returns the number of failed checks.
// Portable: runs on Linux too (see docs/fork-handoff.md, section 7).

#include <cstdio>
#include <string>
#include <vector>

#include "engine/connectionmanager/connectors/openvpn/proxycredentialprompt.h"
#include "engine/proxy/socks5handshake.h"

namespace
{

int g_failures = 0;

bool check(bool ok, const char *expr, int line)
{
    if (!ok) {
        ++g_failures;
        printf("FAIL (line %d): %s\n", line, expr);
    }
    return ok;
}

#define VERIFY(expr) check(!!(expr), #expr, __LINE__)

using socks5::Bytes;
using socks5::Outcome;

Bytes bytes(std::initializer_list<int> v)
{
    Bytes out;
    for (int b : v)
        out.push_back(static_cast<std::uint8_t>(b));
    return out;
}

Bytes text(const std::string &s)
{
    return Bytes(s.begin(), s.end());
}

// ---- SOCKS5 handshake -------------------------------------------------------------------------

void testGreetingOffersExactlyTheMethodOpenVpnUses()
{
    VERIFY(socks5::greeting(false) == bytes({0x05, 0x01, 0x00}));
    VERIFY(socks5::greeting(true) == bytes({0x05, 0x01, 0x02}));
}

void testMethodReply()
{
    VERIFY(socks5::parseMethodReply(bytes({0x05}), 0x00) == Outcome::kPending);
    VERIFY(socks5::parseMethodReply(bytes({0x05, 0x00}), 0x00) == Outcome::kOk);
    VERIFY(socks5::parseMethodReply(bytes({0x05, 0x02}), 0x02) == Outcome::kOk);
    VERIFY(socks5::parseMethodReply(bytes({0x05, 0xFF}), 0x00) == Outcome::kMethodRejected);
    VERIFY(socks5::parseMethodReply(bytes({0x05, 0x00}), 0x02) == Outcome::kMethodRejected);   // not what was offered
    VERIFY(socks5::parseMethodReply(bytes({0x05, 0x02}), 0x00) == Outcome::kMethodRejected);
    VERIFY(socks5::parseMethodReply(text("HTTP/1.1 400 Bad Request\r\n"), 0x00) == Outcome::kNotSocks5);
    VERIFY(socks5::parseMethodReply(bytes({0x04, 0x00}), 0x00) == Outcome::kNotSocks5);
}

void testUserPassRequest()
{
    VERIFY(socks5::userPassRequest("ab", "xyz") == bytes({0x01, 0x02, 'a', 'b', 0x03, 'x', 'y', 'z'}));
    VERIFY(socks5::userPassRequest("ab", "") == bytes({0x01, 0x02, 'a', 'b', 0x00}));
    VERIFY(socks5::userPassRequest("", "pw").empty());
    VERIFY(socks5::userPassRequest(std::string(255, 'u'), std::string(255, 'p')).size() == 3 + 255 + 255);
    VERIFY(socks5::userPassRequest(std::string(256, 'u'), "pw").empty());
    VERIFY(socks5::userPassRequest("user", std::string(256, 'p')).empty());
}

void testUserPassReply()
{
    VERIFY(socks5::parseUserPassReply(bytes({0x01})) == Outcome::kPending);
    VERIFY(socks5::parseUserPassReply(bytes({0x01, 0x00})) == Outcome::kOk);
    VERIFY(socks5::parseUserPassReply(bytes({0x01, 0x01})) == Outcome::kAuthFailed);
    VERIFY(socks5::parseUserPassReply(bytes({0x05, 0x00})) == Outcome::kAuthFailed);   // VER must be 1
}

void testHandshakeWithoutCredentials()
{
    socks5::Handshake h("", "");
    VERIFY(h.start() == bytes({0x05, 0x01, 0x00}));
    VERIFY(!h.isDone());
    VERIFY(h.onReceived(bytes({0x05})).empty());   // a split reply
    VERIFY(!h.isDone());
    VERIFY(h.onReceived(bytes({0x00})).empty());
    VERIFY(h.outcome() == Outcome::kOk);
}

void testHandshakeWithCredentials()
{
    socks5::Handshake h("user", "pass");
    VERIFY(h.start() == bytes({0x05, 0x01, 0x02}));
    VERIFY(h.onReceived(bytes({0x05, 0x02})) == bytes({0x01, 0x04, 'u', 's', 'e', 'r', 0x04, 'p', 'a', 's', 's'}));
    VERIFY(!h.isDone());
    VERIFY(h.onReceived(bytes({0x01, 0x00})).empty());
    VERIFY(h.outcome() == Outcome::kOk);
}

void testHandshakeFailures()
{
    {
        socks5::Handshake h("user", "wrong");
        h.start();
        h.onReceived(bytes({0x05, 0x02}));
        h.onReceived(bytes({0x01, 0x01}));
        VERIFY(h.outcome() == Outcome::kAuthFailed);
    }
    {
        // the proxy wants a login, none is configured (OpenVPN would offer only "no authentication")
        socks5::Handshake h("", "");
        h.start();
        h.onReceived(bytes({0x05, 0xFF}));
        VERIFY(h.outcome() == Outcome::kMethodRejected);
    }
    {
        // a login is configured, the proxy picks "no authentication": not what OpenVPN offered
        socks5::Handshake h("user", "pass");
        h.start();
        VERIFY(h.onReceived(bytes({0x05, 0x00})).empty());
        VERIFY(h.outcome() == Outcome::kMethodRejected);
    }
    {
        // an HTTP-only port answers the greeting with HTTP
        socks5::Handshake h("", "");
        h.start();
        h.onReceived(text("HTTP/1.1 400 Bad Request\r\n\r\n"));
        VERIFY(h.outcome() == Outcome::kNotSocks5);
    }
    {
        socks5::Handshake h(std::string(300, 'u'), "pass");
        h.start();
        VERIFY(h.onReceived(bytes({0x05, 0x02})).empty());
        VERIFY(h.outcome() == Outcome::kBadCredentials);
    }
    {
        // nothing more is sent once it is over
        socks5::Handshake h("", "");
        h.start();
        h.onReceived(bytes({0x05, 0xFF}));
        VERIFY(h.onReceived(bytes({0x05, 0x00})).empty());
        VERIFY(h.outcome() == Outcome::kMethodRejected);
    }
}

// ---- OpenVPN proxy credential prompts -----------------------------------------------------------

void testCredentialPrompts()
{
    using proxy_credential_prompt::reply;
    const QString user = "me";
    const QString pass = "se\"cr\\et";

    VERIFY(reply(">PASSWORD:Need 'SOCKS Proxy' username/password", user, pass) == "username \"SOCKS Proxy\" \"me\"\n");
    VERIFY(reply("SUCCESS: 'SOCKS Proxy' username entered, but not yet verified", user, pass) ==
           "password \"SOCKS Proxy\" \"se\\\"cr\\\\et\"\n");
    VERIFY(reply(">PASSWORD:Need 'HTTP Proxy' username/password", user, pass) == "username \"HTTP Proxy\" \"me\"\n");
    VERIFY(reply("SUCCESS: 'HTTP Proxy' username entered, but not yet verified", user, pass) ==
           "password \"HTTP Proxy\" \"se\\\"cr\\\\et\"\n");

    // other prompts and lines are not answered here
    VERIFY(reply(">PASSWORD:Need 'Auth' username/password", user, pass).isEmpty());
    VERIFY(reply("SUCCESS: 'Auth' username entered, but not yet verified", user, pass).isEmpty());
    VERIFY(reply(">PASSWORD:Need 'Private Key' password", user, pass).isEmpty());
    VERIFY(reply(">STATE:1,CONNECTING,,,", user, pass).isEmpty());
}

void testSanitize()
{
    using proxy_credential_prompt::sanitize;
    VERIFY(sanitize("a\r\nb") == "ab");                    // no line breaks: one command per line
    VERIFY(sanitize("a\"b") == "a\\\"b");
    VERIFY(sanitize("a\\b") == "a\\\\b");
    VERIFY(sanitize("a\tb") == "a\\tb");
    VERIFY(proxy_credential_prompt::reply(">PASSWORD:Need 'SOCKS Proxy' username/password", "x\ny", "") ==
           "username \"SOCKS Proxy\" \"xy\"\n");
}

} // namespace

int main()
{
    testGreetingOffersExactlyTheMethodOpenVpnUses();
    testMethodReply();
    testUserPassRequest();
    testUserPassReply();
    testHandshakeWithoutCredentials();
    testHandshakeWithCredentials();
    testHandshakeFailures();
    testCredentialPrompts();
    testSanitize();

    if (g_failures == 0) {
        printf("All proxy protocol tests passed.\n");
    } else {
        printf("%d check(s) failed.\n", g_failures);
    }
    return g_failures;
}
