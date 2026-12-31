#pragma once

#include <QString>
#include <QStringList>
#include <QUrl>
#include "types/enums.h"
#include "utils/networkingvalidation.h"

// The DNS-over-HTTPS services the app itself asks (wsnet's DnsResolver), for App Internal DNS and for the VPN
// servers that are reached through a proxy. Certificates and addresses were checked against the services with
// the app's own certificate bundle on 2026-12-31 (tools/wsnet-serverapi-tests, dns_tests --live).
namespace encrypted_dns {

struct Server
{
    QString name;
    QString url;
    // Where it is reached without a proxy: its hostname is never looked up. With a proxy the proxy gets the
    // hostname instead.
    QStringList ips;

    bool operator==(const Server &other) const { return url == other.url && ips == other.ips; }
    bool operator!=(const Server &other) const { return !(*this == other); }
};

inline Server cloudflare() { return {"Cloudflare", "https://cloudflare-dns.com/dns-query", {"1.1.1.1", "1.0.0.1"}}; }
inline Server google()     { return {"Google", "https://dns.google/dns-query", {"8.8.8.8", "8.8.4.4"}}; }
inline Server openDns()    { return {"OpenDNS", "https://doh.opendns.com/dns-query", {"208.67.222.222", "208.67.220.220"}}; }
inline Server controlD()   { return {"Control D", "https://freedns.controld.com/p0", {"76.76.2.11", "76.76.10.11"}}; }

// The user's own service: an https address with a hostname (which its certificate is checked against) and the
// IPv4 address it is reached at. Both are asked for, since looking the hostname up would need plain DNS.
inline bool isValidCustomUrl(const QString &url)
{
    if (url.isEmpty() || url.size() > 512 || !NetworkingValidation::isPrintableSingleLineAscii(url)) {
        return false;
    }
    const QUrl parsed(url, QUrl::StrictMode);
    return parsed.isValid() && parsed.scheme() == "https" && parsed.userInfo().isEmpty() && !parsed.hasFragment() &&
           NetworkingValidation::isDomain(parsed.host()) && parsed.port() != 0 && parsed.path().size() > 1;
}
inline bool isValidCustomIp(const QString &ip)
{
    return NetworkingValidation::isIpv4(ip) && !NetworkingValidation::isUnspecifiedIp(ip);
}
inline bool isCustomUsable(const QString &url, const QString &ip) { return isValidCustomUrl(url) && isValidCustomIp(ip); }

inline bool isEncrypted(DNS_POLICY_TYPE policy)
{
    return policy == DNS_TYPE_CLOUDFLARE_ENCRYPTED || policy == DNS_TYPE_GOOGLE_ENCRYPTED || policy == DNS_TYPE_OPEN_DNS_ENCRYPTED ||
           policy == DNS_TYPE_CONTROLD_ENCRYPTED || policy == DNS_TYPE_CUSTOM_ENCRYPTED;
}

// The service of an encrypted App Internal DNS setting; no url: a plain setting, or an incomplete custom one.
inline Server forSetting(DNS_POLICY_TYPE policy, const QString &customUrl, const QString &customIp)
{
    switch (policy) {
    case DNS_TYPE_CLOUDFLARE_ENCRYPTED: return cloudflare();
    case DNS_TYPE_GOOGLE_ENCRYPTED:     return google();
    case DNS_TYPE_OPEN_DNS_ENCRYPTED:   return openDns();
    case DNS_TYPE_CONTROLD_ENCRYPTED:   return controlD();
    case DNS_TYPE_CUSTOM_ENCRYPTED:
        return isCustomUsable(customUrl, customIp) ? Server{QUrl(customUrl).host(), customUrl, {customIp}} : Server();
    default:                            return Server();
    }
}

// Custom is chosen, but its address (URL) or its IP address is missing or not valid: nothing can be asked, and no
// other service is asked in its place.
inline bool isCustomIncomplete(DNS_POLICY_TYPE policy, const QString &customUrl, const QString &customIp)
{
    return policy == DNS_TYPE_CUSTOM_ENCRYPTED && !isCustomUsable(customUrl, customIp);
}

// The service that looks up a VPN server's name through the proxy: always an encrypted one. For a plain setting
// it is the same company's; OS Default names none that could be asked there: Cloudflare, the app's default.
// No url: an incomplete custom one, so the lookup fails (no other service is asked in its place).
inline Server forProxiedLookups(DNS_POLICY_TYPE policy, const QString &customUrl, const QString &customIp)
{
    if (isEncrypted(policy)) {
        return forSetting(policy, customUrl, customIp);
    }
    switch (policy) {
    case DNS_TYPE_OPEN_DNS: return openDns();
    case DNS_TYPE_GOOGLE:   return google();
    case DNS_TYPE_CONTROLD: return controlD();
    default:                return cloudflare();
    }
}

} // namespace encrypted_dns
