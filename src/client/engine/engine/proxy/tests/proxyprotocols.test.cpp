// Tests for the engine's pure proxy protocol logic:
//   - the SOCKS5 handshake the engine runs before OpenVPN starts (engine/proxy/socks5handshake.h)
//   - the answers to OpenVPN's proxy credential prompts
//     (engine/connectionmanager/connectors/openvpn/proxycredentialprompt.h)
//   - when a connection through the proxy is tried again by itself (engine/proxy/proxyretry.h), and which
//     connection is the app's own at its start (frontend-common/backend/autoconnect.h)
//   - which proxy carries which protocol, and the move from OpenVPN UDP to TCP (engine/proxy/proxycarriage.h)
// No external test framework (QtCore/QtNetwork for QString/QHostAddress); returns the number of failed checks.
// Portable: runs on Linux too (see docs/fork-handoff.md, section 7).

#include <cstdio>
#include <string>
#include <vector>

#include "engine/connectionmanager/connectors/openvpn/proxycredentialprompt.h"
#include "engine/proxy/proxycarriage.h"
#include "engine/proxy/proxyretry.h"
#include "engine/proxy/socks5handshake.h"
#include "../../../../frontend/frontend-common/backend/autoconnect.h"
#include "../../../../frontend/frontend-common/backend/savedsession.h"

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

// ---- SOCKS5 UDP ASSOCIATE (OpenVPN UDP through the proxy) ----------------------------------------

void testUdpAssociateRequest()
{
    VERIFY(socks5::udpAssociateRequest() == bytes({0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}));
}

void testUdpAssociateReply()
{
    socks5::UdpRelay relay;
    // a valid IPv4 relay (the proxy machine's own address, as Throne answers)
    VERIFY(socks5::parseUdpAssociateReply(bytes({0x05, 0x00, 0x00, 0x01, 192, 168, 31, 155, 0x1F, 0x90}), &relay) == Outcome::kOk);
    VERIFY(relay.ipv4 == ((192u << 24) | (168u << 16) | (31u << 8) | 155u));
    VERIFY(relay.port == 8080);
    // partial replies wait for more
    VERIFY(socks5::parseUdpAssociateReply(bytes({0x05, 0x00, 0x00})) == Outcome::kPending);
    VERIFY(socks5::parseUdpAssociateReply(bytes({0x05, 0x00, 0x00, 0x01, 127, 0, 0})) == Outcome::kPending);
    // refused (REP != 0): "command not supported", "not allowed by ruleset"
    VERIFY(socks5::parseUdpAssociateReply(bytes({0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})) == Outcome::kUdpRefused);
    VERIFY(socks5::parseUdpAssociateReply(bytes({0x05, 0x02, 0x00, 0x01, 1, 2, 3, 4, 0, 53})) == Outcome::kUdpRefused);
    VERIFY(socks5::parseUdpAssociateReply(bytes({0x04, 0x00, 0x00, 0x01, 1, 2, 3, 4, 0, 53})) == Outcome::kUdpRefused);
    // relays OpenVPN cannot use: 0.0.0.0, port 0, IPv6, a host name
    VERIFY(socks5::parseUdpAssociateReply(bytes({0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0x1F, 0x90})) == Outcome::kUdpRelayUnusable);
    VERIFY(socks5::parseUdpAssociateReply(bytes({0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})) == Outcome::kUdpRelayUnusable);
    VERIFY(socks5::parseUdpAssociateReply(bytes({0x05, 0x00, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x1F, 0x90})) ==
           Outcome::kUdpRelayUnusable);
    VERIFY(socks5::parseUdpAssociateReply(bytes({0x05, 0x00, 0x00, 0x03, 9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0x1F, 0x90})) ==
           Outcome::kUdpRelayUnusable);
    VERIFY(socks5::parseUdpAssociateReply(bytes({0x05, 0x00, 0x00, 0x09, 0, 0})) == Outcome::kUdpRefused);   // unknown ATYP
}

void testHandshakeWithUdpProbe()
{
    {
        socks5::Handshake h("", "", true);
        VERIFY(h.start() == bytes({0x05, 0x01, 0x00}));
        // method accepted: the UDP association is asked for next
        VERIFY(h.onReceived(bytes({0x05, 0x00})) == socks5::udpAssociateRequest());
        VERIFY(!h.isDone());
        VERIFY(h.onReceived(bytes({0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1})).empty());
        VERIFY(!h.isDone());
        h.onReceived(bytes({0x04, 0x38}));
        VERIFY(h.outcome() == Outcome::kOk);
        VERIFY(h.udpRelay().port == 1080);
    }
    {
        // with credentials: greeting, RFC 1929, then UDP ASSOCIATE
        socks5::Handshake h("u", "p", true);
        h.start();
        VERIFY(h.onReceived(bytes({0x05, 0x02})) == bytes({0x01, 0x01, 'u', 0x01, 'p'}));
        VERIFY(h.onReceived(bytes({0x01, 0x00})) == socks5::udpAssociateRequest());
        h.onReceived(bytes({0x05, 0x00, 0x00, 0x01, 10, 0, 0, 1, 0x30, 0x39}));
        VERIFY(h.outcome() == Outcome::kOk);
    }
    {
        socks5::Handshake h("", "", true);
        h.start();
        h.onReceived(bytes({0x05, 0x00}));
        h.onReceived(bytes({0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0}));
        VERIFY(h.outcome() == Outcome::kUdpRefused);
    }
    {
        socks5::Handshake h("", "", true);
        h.start();
        h.onReceived(bytes({0x05, 0x00}));
        h.onReceived(bytes({0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0x1F, 0x90}));
        VERIFY(h.outcome() == Outcome::kUdpRelayUnusable);
    }
    {
        // a failed login never reaches the UDP step
        socks5::Handshake h("u", "p", true);
        h.start();
        h.onReceived(bytes({0x05, 0x02}));
        VERIFY(h.onReceived(bytes({0x01, 0x01})).empty());
        VERIFY(h.outcome() == Outcome::kAuthFailed);
    }
    {
        // without the UDP probe (TCP attempts) the handshake ends after the method step
        socks5::Handshake h("", "", false);
        h.start();
        VERIFY(h.onReceived(bytes({0x05, 0x00})).empty());
        VERIFY(h.outcome() == Outcome::kOk);
    }
}

void testSilentEnd()
{
    using socks5::SilentEnd;
    // never connected, or an HTTP proxy (no handshake)
    VERIFY(socks5::silentEnd(false, nullptr) == SilentEnd::kUnreachable);
    socks5::Handshake tcp("", "", false);
    VERIFY(socks5::silentEnd(false, &tcp) == SilentEnd::kUnreachable);
    VERIFY(socks5::silentEnd(true, nullptr) == SilentEnd::kUnreachable);
    // no answer to the greeting
    tcp.start();
    VERIFY(socks5::silentEnd(true, &tcp) == SilentEnd::kHandshakeFailed);
    // no answer to the login: still the handshake, a hard stop
    socks5::Handshake login("u", "p", true);
    login.start();
    login.onReceived(bytes({0x05, 0x02}));
    VERIFY(!login.isAwaitingUdpReply());
    VERIFY(socks5::silentEnd(true, &login) == SilentEnd::kHandshakeFailed);
    // login accepted, no answer to UDP ASSOCIATE: the proxy cannot carry UDP
    login.onReceived(bytes({0x01, 0x00}));
    VERIFY(login.isAwaitingUdpReply());
    VERIFY(socks5::silentEnd(true, &login) == SilentEnd::kUdpUnavailable);
    socks5::Handshake noAuth("", "", true);
    noAuth.start();
    noAuth.onReceived(bytes({0x05, 0x00}));
    VERIFY(socks5::silentEnd(true, &noAuth) == SilentEnd::kUdpUnavailable);
    // a partial UDP reply then silence: still the UDP stage
    noAuth.onReceived(bytes({0x05, 0x00, 0x00}));
    VERIFY(socks5::silentEnd(true, &noAuth) == SilentEnd::kUdpUnavailable);
    // finished handshakes are not awaiting anything
    noAuth.onReceived(bytes({0x01, 127, 0, 0, 1, 0x04, 0x38}));
    VERIFY(noAuth.outcome() == Outcome::kOk);
    VERIFY(!noAuth.isAwaitingUdpReply());
}

// ---- Which proxy carries which protocol ---------------------------------------------------------

void testCanCarry()
{
    using proxy_carriage::canCarry;
    using P = types::Protocol;
    const P tcp(P::OPENVPN_TCP), udp(P::OPENVPN_UDP);
    for (bool flag : {false, true}) {
        VERIFY(canCarry(PROXY_OPTION_HTTP, tcp, flag, true));
        VERIFY(canCarry(PROXY_OPTION_SOCKS, tcp, flag, true));
        VERIFY(canCarry(PROXY_OPTION_SOCKS, tcp, flag, false));       // TCP over an IPv6 proxy is fine
        VERIFY(!canCarry(PROXY_OPTION_HTTP, udp, flag, true));        // HTTP proxies are TCP only
        VERIFY(!canCarry(PROXY_OPTION_NONE, tcp, flag, true));
        VERIFY(!canCarry(PROXY_OPTION_AUTODETECT, tcp, flag, true));
        for (P other : {P(P::WIREGUARD), P(P::IKEV2), P(P::STUNNEL), P(P::WSTUNNEL)}) {
            VERIFY(!canCarry(PROXY_OPTION_SOCKS, other, flag, true));
            VERIFY(!canCarry(PROXY_OPTION_HTTP, other, flag, true));
        }
    }
    VERIFY(canCarry(PROXY_OPTION_SOCKS, udp, true, true));
    VERIFY(!canCarry(PROXY_OPTION_SOCKS, udp, false, true));          // turned off
    VERIFY(!canCarry(PROXY_OPTION_SOCKS, udp, true, false));          // IPv4 relays only
}

void testCarriesUdpAndWalk()
{
    using proxy_carriage::carriesUdp;
    using proxy_carriage::keepsInWalk;
    using P = types::Protocol;
    VERIFY(carriesUdp(PROXY_OPTION_SOCKS, "127.0.0.1", true));
    VERIFY(carriesUdp(PROXY_OPTION_SOCKS, "192.168.1.20", true));
    VERIFY(!carriesUdp(PROXY_OPTION_SOCKS, "::1", true));
    VERIFY(!carriesUdp(PROXY_OPTION_SOCKS, "not-an-ip", true));
    VERIFY(!carriesUdp(PROXY_OPTION_SOCKS, "127.0.0.1", false));
    VERIFY(!carriesUdp(PROXY_OPTION_HTTP, "127.0.0.1", true));

    for (P p : {P(P::WIREGUARD), P(P::IKEV2), P(P::OPENVPN_UDP), P(P::OPENVPN_TCP), P(P::STUNNEL)}) {
        VERIFY(keepsInWalk(false, false, p));   // no proxy: everything
    }
    VERIFY(keepsInWalk(true, false, P(P::OPENVPN_TCP)));
    VERIFY(!keepsInWalk(true, false, P(P::OPENVPN_UDP)));
    VERIFY(keepsInWalk(true, true, P(P::OPENVPN_UDP)));
    VERIFY(!keepsInWalk(true, true, P(P::WIREGUARD)));
    VERIFY(!keepsInWalk(true, true, P(P::STUNNEL)));
}

void testRefusalFor()
{
    // The refusal's wording follows what the proxy carries; the refused attempts are the same.
    using proxy_carriage::refusalFor;
    VERIFY(refusalFor(PROXY_OPTION_SOCKS, true, true) == ConnectError::kProxyRequiresOpenVpn);
    VERIFY(refusalFor(PROXY_OPTION_SOCKS, false, true) == ConnectError::kProxyRequiresTcp);   // flag off
    VERIFY(refusalFor(PROXY_OPTION_SOCKS, true, false) == ConnectError::kProxyRequiresTcp);   // IPv6 proxy
    VERIFY(refusalFor(PROXY_OPTION_HTTP, true, true) == ConnectError::kProxyRequiresTcp);
    VERIFY(refusalFor(PROXY_OPTION_HTTP, false, true) == ConnectError::kProxyRequiresTcp);
    VERIFY(!proxy_carriage::isSocksUdpFailure(ConnectError::kProxyRequiresOpenVpn));
}

void testUdpToTcpPositions()
{
    using proxy_carriage::hasTcpAfter;
    using proxy_carriage::positionBeforeNextTcp;
    using P = types::Protocol;
    const P u(P::OPENVPN_UDP), t(P::OPENVPN_TCP);
    const std::vector<P> walk = {u, u, t, t};
    VERIFY(hasTcpAfter(walk, 0));
    VERIFY(hasTcpAfter(walk, 1));
    VERIFY(hasTcpAfter(walk, 2));
    VERIFY(!hasTcpAfter(walk, 3));
    VERIFY(positionBeforeNextTcp(walk, 0) == 1);   // advancing once reaches index 2 (TCP), the second UDP skipped
    VERIFY(positionBeforeNextTcp(walk, 1) == 1);
    VERIFY(positionBeforeNextTcp(walk, 3) == 3);
    const std::vector<P> udpOnly = {u, u};
    VERIFY(!hasTcpAfter(udpOnly, 0));
    VERIFY(positionBeforeNextTcp(udpOnly, 0) == 0);
    const std::vector<P> tcpFirst = {t, t, u, u};
    VERIFY(!hasTcpAfter(tcpFirst, 2));

    VERIFY(proxy_carriage::isSocksUdpFailure(ConnectError::kSocksUdpUnavailable));
    VERIFY(proxy_carriage::isSocksUdpFailure(ConnectError::kProxiedLookupFailed));
    VERIFY(proxy_carriage::isSocksUdpFailure(ConnectError::kSocksUdpNoResponse));
    VERIFY(!proxy_carriage::isSocksUdpFailure(ConnectError::kProxyUnreachable));
    VERIFY(!proxy_carriage::isSocksUdpFailure(ConnectError::kProxyHandshakeFailed));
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

void testTemporarySocksFailures()
{
    // The UDP refusals that name a passing condition; nothing else, unknown codes included.
    for (int code = 0; code <= 0xFF; ++code) {
        const bool expected = code == 1 || (code >= 3 && code <= 6);
        VERIFY(socks5::isTemporaryUdpReply(static_cast<std::uint8_t>(code)) == expected);
        if (code == 0)
            continue;
        socks5::Handshake h("", "", true);
        h.start();
        h.onReceived(bytes({0x05, 0x00}));
        VERIFY(!h.isTemporaryFailure());
        h.onReceived(bytes({0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0}));
        VERIFY(h.outcome() == Outcome::kUdpRefused);
        VERIFY(h.isTemporaryFailure() == expected);
    }
    // Not a SOCKS5 answer, whatever its second byte says; a success without a usable relay.
    for (const Bytes &reply : {bytes({0x04, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0, 53}), bytes({0x05, 0x00, 0x00, 0x09, 0, 0})}) {
        socks5::Handshake h("", "", true);
        h.start();
        h.onReceived(bytes({0x05, 0x00}));
        h.onReceived(reply);
        VERIFY(h.isDone() && !h.isTemporaryFailure());
    }
    {
        socks5::Handshake h("", "", true);  // the method refused
        h.start();
        h.onReceived(bytes({0x05, 0xFF}));
        VERIFY(h.isDone() && !h.isTemporaryFailure());
    }

    // An end without an answer: silence may pass; a closed connection only before the first answer.
    using socks5::isTemporarySilentEnd;
    VERIFY(isTemporarySilentEnd(false, nullptr, false));
    socks5::Handshake h("u", "p", true);
    h.start();
    VERIFY(isTemporarySilentEnd(true, &h, false));
    VERIFY(isTemporarySilentEnd(true, &h, true));
    h.onReceived(bytes({0x05, 0x02}));                 // the login is sent
    VERIFY(!isTemporarySilentEnd(true, &h, false));
    VERIFY(isTemporarySilentEnd(true, &h, true));
    h.onReceived(bytes({0x01, 0x00}));                 // the UDP request is sent
    VERIFY(!isTemporarySilentEnd(true, &h, false));
    VERIFY(isTemporarySilentEnd(true, &h, true));
}

void testProxyRetryKinds()
{
    using proxy_retry::FailureKind;
    using proxy_retry::kindOf;
    using proxy_retry::Unanswered;
    for (bool reason : {false, true}) {
        const FailureKind byReason = reason ? FailureKind::kTemporary : FailureKind::kPermanent;
        VERIFY(kindOf(ConnectError::kProxyUnreachable, reason) == FailureKind::kTemporary);
        VERIFY(kindOf(ConnectError::kSocksUdpNoResponse, reason) == FailureKind::kTemporary);
        VERIFY(kindOf(ConnectError::kProxyHandshakeFailed, reason) == byReason);
        VERIFY(kindOf(ConnectError::kSocksUdpUnavailable, reason) == byReason);
        VERIFY(kindOf(ConnectError::kProxiedLookupFailed, reason) == byReason);
        VERIFY(kindOf(ConnectError::kRouteLookupFailed, reason) == byReason);
        VERIFY(kindOf(ConnectError::kHostnameNotAllowed, reason) == FailureKind::kNotProxy);
        VERIFY(kindOf(ConnectError::kProxySettingsInvalid, reason) == FailureKind::kPermanent);
        VERIFY(kindOf(ConnectError::kProxyRequiresTcp, reason) == FailureKind::kPermanent);
        VERIFY(kindOf(ConnectError::kProxyRequiresOpenVpn, reason) == FailureKind::kPermanent);
        VERIFY(kindOf(ConnectError::kAuthFailure, reason) == FailureKind::kNotProxy);
        VERIFY(kindOf(ConnectError::kTransientTunnelFailure, reason) == FailureKind::kNotProxy);
        // Only an end before the VPN server's answer, and it changes nothing for any other error.
        VERIFY(kindOf(ConnectError::kTransientTunnelFailure, reason, Unanswered::kNo) == FailureKind::kNotProxy);
        for (Unanswered end : {Unanswered::kReset, Unanswered::kSilence}) {
            VERIFY(kindOf(ConnectError::kTransientTunnelFailure, reason, end) == FailureKind::kTemporary);
            VERIFY(kindOf(ConnectError::kProxyHandshakeFailed, reason, end) == byReason);
            VERIFY(kindOf(ConnectError::kProxySettingsInvalid, reason, end) == FailureKind::kPermanent);
            VERIFY(kindOf(ConnectError::kAuthFailure, reason, end) == FailureKind::kNotProxy);
        }
        VERIFY(kindOf(ConnectError::kReservedEndpoint, reason) == FailureKind::kNotProxy);
        VERIFY(kindOf(ConnectError::kDnsLeakProtectionFailed, reason) == FailureKind::kNotProxy);
    }
}

void testProxyRetrySequence()
{
    using proxy_retry::FailureKind;
    constexpr auto kErr = ConnectError::kProxyUnreachable;
    constexpr int kHour = 3600 * 1000;
    proxy_retry::Sequence s;
    // the user's connect: never
    s.onRequest(false);
    VERIFY(!s.onFailure(kErr, FailureKind::kTemporary, kHour));
    VERIFY(!s.isActive() && !s.wasConnected());
    // the app's start, and a session that was connected
    for (bool isAppStart : {true, false}) {
        s.onRequest(isAppStart);
        if (!isAppStart)
            s.onConnected();
        VERIFY(!s.onFailure(kErr, FailureKind::kPermanent, kHour));
        VERIFY(!s.onFailure(kErr, FailureKind::kNotProxy, kHour));
        VERIFY(!s.isActive());
        for (int wait : {5000, 10000, 20000, 30000, 30000, 30000})
            VERIFY(s.onFailure(kErr, FailureKind::kTemporary, kHour) == wait);
        VERIFY(s.isActive() && s.lastError() == kErr);
        s.onNetworkReturned();
        VERIFY(s.isActive());
        VERIFY(s.onFailure(ConnectError::kSocksUdpNoResponse, FailureKind::kTemporary, 5001) == 5000);
        VERIFY(s.lastError() == ConnectError::kSocksUdpNoResponse);
        // no attempt at or after the deadline
        VERIFY(!s.onFailure(kErr, FailureKind::kTemporary, 10000));
        VERIFY(s.onFailure(kErr, FailureKind::kTemporary, 10001) == 10000);
        VERIFY(!s.onFailure(kErr, FailureKind::kTemporary, -1));
        s.onConnected();
        VERIFY(!s.isActive() && !s.isAppStart() && s.wasConnected());
        VERIFY(s.onFailure(kErr, FailureKind::kTemporary, kHour) == 5000);
        s.onEnded();
        VERIFY(!s.isActive());
        VERIFY(!s.onFailure(kErr, FailureKind::kTemporary, kHour));
    }
    // a new request of the user's forgets both
    s.onRequest(true);
    s.onConnected();
    s.onRequest(false);
    VERIFY(!s.onFailure(kErr, FailureKind::kTemporary, kHour));
}

void testProxyRetryEnds()
{
    using proxy_retry::Change;
    const auto active = [](bool isAppStart) {
        proxy_retry::Sequence s;
        s.onRequest(isAppStart);
        if (!isAppStart)
            s.onConnected();
        s.onFailure(ConnectError::kProxyUnreachable, proxy_retry::FailureKind::kTemporary, 60000);
        return s;
    };
    Change proxy, protocol, mode, profile;
    proxy.isProxyChanged = true;
    protocol.isProtocolChanged = true;
    mode.isFirewallAlwaysOn = false;
    profile.isImportedProfileGone = true;
    for (bool isAppStart : {true, false}) {
        const proxy_retry::Sequence s = active(isAppStart);
        VERIFY(!s.isEndedBy(Change()));
        VERIFY(s.isEndedBy(proxy) && s.isEndedBy(protocol) && s.isEndedBy(profile));
        VERIFY(s.isEndedBy(mode) == isAppStart);
        proxy_retry::Sequence idle;
        idle.onRequest(isAppStart);
        VERIFY(!idle.isEndedBy(proxy) && !idle.isEndedBy(mode));
    }
}

void testAppStartConnect()
{
    using auto_connect::Action;
    using auto_connect::actionFor;
    constexpr auto kSecured = NETWORK_TRUST_SECURED;
    constexpr bool kIn = true;  // connecting is allowed
    VERIFY(actionFor(true, kSecured, kIn, true, true) == Action::kConnect);
    VERIFY(actionFor(false, kSecured, kIn, true, true) == Action::kNone);
    VERIFY(actionFor(true, kSecured, kIn, false, true) == Action::kNone);
    VERIFY(actionFor(true, kSecured, kIn, true, false) == Action::kNone);
    VERIFY(actionFor(true, NETWORK_TRUST_UNSECURED, kIn, true, true) == Action::kNone);
    VERIFY(actionFor(true, NETWORK_TRUST_UNSECURED, kIn, false, false) == Action::kDisconnect);
    VERIFY(actionFor(true, kSecured, false, true, true) == Action::kNone);
    VERIFY(actionFor(true, NETWORK_TRUST_UNSECURED, false, true, false) == Action::kNone);
    {
        // T0 R4: the saved account counts as logged in, the network's detection connects, then the
        // login's error arrives, and a later network change connects again: only the first is the start.
        auto_connect::AppStart start;
        VERIFY(start.takeForAutomaticConnect());
        VERIFY(!start.takeForAutomaticConnect());
    }
    {
        // The user (window, tray, command line) was first, or a connection was completed.
        auto_connect::AppStart start;
        start.onOver();
        VERIFY(!start.takeForAutomaticConnect());
    }
}

void testSavedSession()
{
    using auto_connect::Action;
    const auto connects = [](const saved_session::Tracker &t, LOGIN_STATE state) {
        return auto_connect::actionFor(true, NETWORK_TRUST_SECURED, t.isConnectAllowed(state), true, true) == Action::kConnect;
    };
    constexpr auto kIn = LOGIN_STATE_LOGGED_IN;
    constexpr auto kError = LOGIN_STATE_LOGIN_ERROR;
    {
        // T0 B3, both orders: the saved account is shown, the network changes before or after the error.
        saved_session::Tracker t;
        VERIFY(!t.isConnectAllowed(LOGIN_STATE_LOGGING_IN));
        t.onLoginFinished();
        VERIFY(connects(t, kIn));
        t.onLoginError(true);
        VERIFY(connects(t, kError));
        t.onLoginError(true);  // and again
        VERIFY(connects(t, kError));
        VERIFY(!connects(t, LOGIN_STATE_LOGGING_IN) && !connects(t, LOGIN_STATE_LOGGED_OUT));
    }
    {
        saved_session::Tracker t;  // no saved account: the login failed for lack of connectivity
        t.onLoginError(true);
        VERIFY(!connects(t, kError));
    }
    {
        saved_session::Tracker t;  // rejected, expired, disabled, or any other reason
        t.onLoginFinished();
        t.onLoginError(false);
        VERIFY(!connects(t, kError));
        t.onLoginError(true);      // a later connectivity error does not bring it back
        VERIFY(!connects(t, kError));
        t.onLoginFinished();
        VERIFY(connects(t, kIn));
    }
    {
        saved_session::Tracker t;  // logged out, or the session was deleted
        t.onLoginFinished();
        t.onAccountGone();
        t.onLoginError(true);
        VERIFY(!connects(t, kError));
    }
    {
        saved_session::Tracker t;  // another account's password login that only lacked connectivity
        t.onLoginFinished();
        t.onCredentialsLogin();
        t.onLoginError(true);
        VERIFY(!connects(t, kError));
    }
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
    testUdpAssociateRequest();
    testUdpAssociateReply();
    testHandshakeWithUdpProbe();
    testSilentEnd();
    testCanCarry();
    testCarriesUdpAndWalk();
    testRefusalFor();
    testUdpToTcpPositions();
    testTemporarySocksFailures();
    testProxyRetryKinds();
    testProxyRetrySequence();
    testProxyRetryEnds();
    testAppStartConnect();
    testSavedSession();

    if (g_failures == 0) {
        printf("All proxy protocol tests passed.\n");
    } else {
        printf("%d check(s) failed.\n", g_failures);
    }
    return g_failures;
}
