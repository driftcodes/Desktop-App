#pragma once

#include <QString>
#include <QStringList>
#include "types/enums.h"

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
};

inline Server cloudflare() { return {"Cloudflare", "https://cloudflare-dns.com/dns-query", {"1.1.1.1", "1.0.0.1"}}; }
inline Server google()     { return {"Google", "https://dns.google/dns-query", {"8.8.8.8", "8.8.4.4"}}; }
inline Server openDns()    { return {"OpenDNS", "https://doh.opendns.com/dns-query", {"208.67.222.222", "208.67.220.220"}}; }
inline Server controlD()   { return {"Control D", "https://freedns.controld.com/p0", {"76.76.2.11", "76.76.10.11"}}; }

// The service that looks up a VPN server's name through the proxy, by the App Internal DNS setting: the same
// company's, encrypted. OS Default names none that could be asked there: Cloudflare, the app's default.
inline Server forProxiedLookups(DNS_POLICY_TYPE policy)
{
    switch (policy) {
    case DNS_TYPE_OPEN_DNS: return openDns();
    case DNS_TYPE_GOOGLE:   return google();
    case DNS_TYPE_CONTROLD: return controlD();
    default:                return cloudflare();
    }
}

} // namespace encrypted_dns
