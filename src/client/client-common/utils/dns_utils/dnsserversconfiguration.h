#pragma once

#include <QStringList>
#include <QMutex>
#include "encrypteddns.h"
#include "types/enums.h"

// singleton, global current DNS-servers configuration
class DnsServersConfiguration
{
public:
    static DnsServersConfiguration &instance()
    {
        static DnsServersConfiguration s;
        return s;
    }

    // if ips is empty, then use default OS DNS
    // sets the DNS servers for all subsequent requests
    // customEncryptedUrl, customEncryptedIp: the server of DNS_TYPE_CUSTOM_ENCRYPTED
    void setDnsServersPolicy(DNS_POLICY_TYPE policy, const QString &customEncryptedUrl = QString(), const QString &customEncryptedIp = QString());

    std::vector<std::string> getCurrentDnsServers() const;

    // The server for the app's own lookups instead of the ones above, when the policy is an encrypted one and
    // the VPN is not connected (then the tunnel's DNS is used, as with the other policies). No url: plain DNS.
    // An incomplete custom server has a url and no address: the lookups fail and nothing is sent.
    encrypted_dns::Server getCurrentEncryptedServer() const;

    // Gives a resolver (wsnet's) both, in this order, so that no lookup in between uses plain DNS that is not
    // (or not yet) the setting's.
    template <typename Resolver>
    void applyTo(Resolver &resolver) const
    {
        const std::vector<std::string> servers = getCurrentDnsServers();
        const encrypted_dns::Server encrypted = getCurrentEncryptedServer();
        std::vector<std::string> ips;
        for (const QString &ip : encrypted.ips) {
            ips.push_back(ip.toStdString());
        }
        if (!encrypted.url.isEmpty()) {
            resolver.setEncryptedServer(encrypted.url.toStdString(), ips);
            resolver.setDnsServers(servers);
        } else {
            resolver.setDnsServers(servers);
            resolver.setEncryptedServer(std::string(), ips);
        }
    }

    // The encrypted service for a lookup through the proxy; no url: none, the custom one is incomplete.
    encrypted_dns::Server serverForProxiedLookups() const;

    // Which setting it is, connected or not: other than before, and what was looked up with it is not used any more.
    QString settingId() const;
    // An encrypted service is selected, connected or not.
    bool isEncryptedSelected() const;

    void setConnectedState(const QStringList &vpnDnsServers);
    void setDisconnectedState();

private:
    QStringList ips;
    DNS_POLICY_TYPE policy_ = DNS_TYPE_CLOUDFLARE;
    QString customEncryptedUrl_;
    QString customEncryptedIp_;

    QStringList vpnDnsServers_;
    bool isConnectedToVpn_ = false;
    mutable QMutex mutex_;

    QStringList dnsPolicyTypeToStringList(DNS_POLICY_TYPE dnsPolicyType);
    std::vector<std::string> toStdVector(const QStringList &list) const;
};
