#pragma once

// Answers OpenVPN's management-interface prompts for the proxy's username and password.
//
// HTTP proxy ("--http-proxy addr port auto"): OpenVPN asks only when the proxy demands it.
// SOCKS5 proxy: the helper passes "--socks-proxy addr port stdin" only when a username is set, and
// OpenVPN then asks before it connects. Either way the prompt comes in two steps:
//   >PASSWORD:Need 'HTTP Proxy' username/password       -> username "HTTP Proxy" "<user>"
//   SUCCESS: 'HTTP Proxy' username entered, but not yet verified -> password "HTTP Proxy" "<pass>"
// (and the same with 'SOCKS Proxy'). The values are escaped for the management command parser; the
// caller must never log the password command.

#include <QString>

namespace proxy_credential_prompt {

// Escaping rules of OpenVPN's management command parser (management-notes.txt, "Command Parsing").
inline QString sanitize(const QString &s)
{
    QString result = s;
    result.remove('\r');
    result.remove('\n');
    result.replace("\\", "\\\\");
    result.replace("\"", "\\\"");
    result.replace("\t", "\\t");
    return result;
}

// The management command that answers serverReply, or an empty string if serverReply is not a
// proxy credential prompt. The command ends with a newline.
inline QString reply(const QString &serverReply, const QString &username, const QString &password)
{
    for (const char *realm : {"HTTP Proxy", "SOCKS Proxy"}) {
        const QString r = QString::fromLatin1(realm);
        if (serverReply.contains("PASSWORD:Need '" + r + "' username/password", Qt::CaseInsensitive)) {
            return "username \"" + r + "\" \"" + sanitize(username) + "\"\n";
        }
        if (serverReply.contains("'" + r + "' username entered, but not yet verified", Qt::CaseInsensitive)) {
            return "password \"" + r + "\" \"" + sanitize(password) + "\"\n";
        }
    }
    return QString();
}

} // namespace proxy_credential_prompt
