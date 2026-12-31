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
    void setDnsServersPolicy(DNS_POLICY_TYPE policy);

    std::vector<std::string> getCurrentDnsServers() const;

    // The encrypted service for a lookup through the proxy.
    encrypted_dns::Server serverForProxiedLookups() const;

    void setConnectedState(const QStringList &vpnDnsServers);
    void setDisconnectedState();

private:
    QStringList ips;
    DNS_POLICY_TYPE policy_ = DNS_TYPE_CLOUDFLARE;

    QStringList vpnDnsServers_;
    bool isConnectedToVpn_ = false;
    mutable QMutex mutex_;

    QStringList dnsPolicyTypeToStringList(DNS_POLICY_TYPE dnsPolicyType);
    std::vector<std::string> toStdVector(const QStringList &list) const;
};
