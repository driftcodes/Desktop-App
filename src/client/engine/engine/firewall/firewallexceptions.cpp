#include "firewallexceptions.h"
#include "firewallpolicy.h"
#include "uniqueiplist.h"
#include <QThread>
#include "utils/ws_assert.h"
#include "utils/hardcodedsettings.h"
#include "utils/log/categories.h"
#include "utils/dns_utils/dnsutils.h"
#include "utils/dns_utils/encrypteddns.h"

void FirewallExceptions::setHostIPs(const QSet<QString> &hostIPs)
{
    hostIPs_ = hostIPs;
}

void FirewallExceptions::setProxyIP(const types::ProxySettings &proxySettings)
{
    const QString previousIp = proxyIP_;
    const uint previousPort = proxyPort_;
    if (proxySettings.option() == PROXY_OPTION_NONE) {
        isProxySelected_ = false;
        proxyIP_.clear();
        proxyPort_ = 0;
    } else if (proxySettings.option() == PROXY_OPTION_HTTP || proxySettings.option() == PROXY_OPTION_SOCKS) {
        // A selected proxy keeps the proxied (narrower) exceptions even when its settings are invalid;
        // only an invalid address is not permitted (it is no IP, and the proxy is unusable anyway).
        isProxySelected_ = true;
        if (proxySettings.isValid()) {
            proxyIP_ = proxySettings.address();
            proxyPort_ = proxySettings.getPort();
        } else {
            proxyIP_.clear();
            proxyPort_ = 0;
        }
    } else {
        WS_ASSERT(false);
    }
    if (proxyIP_ != previousIp || proxyPort_ != previousPort) {
        socksRelayPort_ = 0;  // the previous proxy's
    }
}

void FirewallExceptions::setCustomRemoteIp(const QString &remoteIP, bool &bChanged)
{
    if (remoteIP_ != remoteIP) {
        remoteIP_ = remoteIP;
        bChanged = true;
    } else {
        bChanged = false;
    }
}

void FirewallExceptions::setConnectingIp(const QString &connectingIp, bool &bChanged)
{
    if (connectingIp_ != connectingIp) {
        connectingIp_ = connectingIp;
        bChanged = true;
    } else {
        bChanged = false;
    }
}

void FirewallExceptions::setServerTransport(uint port, uint protocol, bool &bChanged)
{
    bChanged = serverPort_ != port || serverProtocol_ != protocol;
    serverPort_ = port;
    serverProtocol_ = protocol;
}

void FirewallExceptions::setCustomRemoteTransport(bool isUsed, uint port, uint protocol, bool &bChanged)
{
    bChanged = isCustomRemoteUsed_ != isUsed || customRemotePort_ != port || customRemoteProtocol_ != protocol;
    isCustomRemoteUsed_ = isUsed;
    customRemotePort_ = port;
    customRemoteProtocol_ = protocol;
}

void FirewallExceptions::setSocksRelayPort(uint port, bool &bChanged)
{
    bChanged = socksRelayPort_ != port;
    socksRelayPort_ = port;
}

void FirewallExceptions::setHostnameLookup(bool isActive, bool &bChanged)
{
    bChanged = isHostnameLookup_ != isActive;
    isHostnameLookup_ = isActive;
}

void FirewallExceptions::setCtrldBootstrap(bool isNeeded, bool &bChanged)
{
    bChanged = isCtrldBootstrap_ != isNeeded;
    isCtrldBootstrap_ = isNeeded;
}

void FirewallExceptions::setDNSServers(const QStringList &ips, bool &bChanged)
{
    if (dnsIps_ != ips) {
        dnsIps_ = ips;
        bChanged = true;
    } else {
        bChanged = false;
    }
}

void FirewallExceptions::setDnsPolicy(DNS_POLICY_TYPE dnsPolicy, const QStringList &encryptedServerIps)
{
    dnsPolicyType_ = dnsPolicy;
    encryptedDnsServerIps_ = encryptedServerIps;
}

void FirewallExceptions::setLocationsPingIps(const QStringList &listIps)
{
    locationsPingIPs_ = listIps;
}

void FirewallExceptions::setCustomConfigPingIps(const QStringList &listIps)
{
    customConfigsPingIPs_ = listIps;
}

void FirewallExceptions::addDnsPolicyServers(UniqueIpList &ipList) const
{
    if (dnsPolicyType_ == DNS_TYPE_OS_DEFAULT) {
        std::vector<std::wstring> listDns = DnsUtils::getOSDefaultDnsServers();
        for (std::vector<std::wstring>::iterator it = listDns.begin(); it != listDns.end(); ++it) {
            ipList.add(QString::fromStdWString(*it));
        }
    } else if (dnsPolicyType_ == DNS_TYPE_OPEN_DNS) {
        for (const QString &s : HardcodedSettings::instance().openDns()) {
            ipList.add(s);
        }
    } else if (dnsPolicyType_ == DNS_TYPE_CLOUDFLARE) {
        for (const QString &s : HardcodedSettings::instance().cloudflareDns()) {
            ipList.add(s);
        }
    } else if (dnsPolicyType_ == DNS_TYPE_GOOGLE) {
        for (const QString &s : HardcodedSettings::instance().googleDns()) {
            ipList.add(s);
        }
    } else if (dnsPolicyType_ == DNS_TYPE_CONTROLD) {
        for (const QString &s : HardcodedSettings::instance().controldDns()) {
            ipList.add(s);
        }
    } else {
        for (const QString &s : encryptedDnsServerIps_) {
            ipList.add(s);
        }
    }
}

void FirewallExceptions::addDnsServers(UniqueIpList &ipList) const
{
    addDnsPolicyServers(ipList);
    addConnectionDnsServers(ipList);
    if (isCtrldBootstrap_ && !isProxySet()) {
        ipList.add(HardcodedSettings::instance().ctrldBootstrapDns());
    }
}

void FirewallExceptions::addConnectionDnsServers(UniqueIpList &ipList) const
{
    for (const QString &s : dnsIps_)
            ipList.add(s);
}

QSet<QString> FirewallExceptions::getIPAddressesForFirewall() const
{
    //WS_ASSERT(QApplication::instance()->thread() == QThread::currentThread());

    UniqueIpList ipList;
    ipList.add("127.0.0.1");

    addDnsServers(ipList);

    for (const QString &s : hostIPs_) {
        if (!s.isEmpty()) {
            ipList.add(s);
        }
    }

    if (!proxyIP_.isEmpty()) {
        ipList.add(proxyIP_);
    }

    if (!remoteIP_.isEmpty()) {
        ipList.add(remoteIP_);
    }

    for (const QString &sl : locationsPingIPs_) {
        if (!sl.isEmpty()) {
            ipList.add(sl);
        }
    }

    for (const QString &sl : customConfigsPingIPs_) {
        if (!sl.isEmpty()) {
            ipList.add(sl);
        }
    }

    return ipList.get();
}

QSet<QString> FirewallExceptions::getIPAddressesForNotConnectedState(bool isAlwaysOnPlus, bool scopeDnsToWindscribe) const
{
    if (isAlwaysOnPlus) {
        return getIPAddressesForFirewallForConnectedState(scopeDnsToWindscribe);
    }
    if (!isProxySet() && !scopeDnsToWindscribe) {
        return getIPAddressesForFirewall();
    }

    UniqueIpList ipList;
    ipList.add("127.0.0.1");
    if (!proxyIP_.isEmpty()) {
        ipList.add(proxyIP_);
    }
    if (!remoteIP_.isEmpty() && !scopeDnsToWindscribe) {
        ipList.add(remoteIP_);
    }
    if (!scopeDnsToWindscribe) {
        addDnsServers(ipList);
    }
    return ipList.get();
}

QSet<QString> FirewallExceptions::getWindscribeOnlyIPAddressesForNotConnectedState(bool isAlwaysOnPlus, bool scopeDnsToWindscribe) const
{
    if (isAlwaysOnPlus || !scopeDnsToWindscribe) {
        return QSet<QString>();
    }
    UniqueIpList ipList;
    addConnectionDnsServers(ipList);
    if (!isProxySet()) {
        addDnsPolicyServers(ipList);
        // Reached directly without a proxy: the API, and the locations' ping targets, measured over HTTP.
        // Not the imported profiles': those are only ever pinged (ping_policy).
        for (const QString &s : hostIPs_) {
            if (!s.isEmpty()) {
                ipList.add(s);
            }
        }
        for (const QString &s : locationsPingIPs_) {
            if (!s.isEmpty()) {
                ipList.add(s);
            }
        }
    }
    return ipList.get();
}

void FirewallExceptions::clearConnectionExceptions()
{
    connectingIp_.clear();
    dnsIps_.clear();
    serverPort_ = 0;
    serverProtocol_ = 0;
    isCustomRemoteUsed_ = false;
    customRemotePort_ = 0;
    customRemoteProtocol_ = 0;
    socksRelayPort_ = 0;
    isHostnameLookup_ = false;
    isCtrldBootstrap_ = false;
}

ScopedEndpoints FirewallExceptions::getScopedEndpoints(bool isVpnConnected, bool isAlwaysOnPlus) const
{
    ScopedEndpoints endpoints;
    endpoints.proxyIp = proxyIP_;
    endpoints.proxyPort = proxyPort_;
    endpoints.proxyRelayPort = socksRelayPort_;
    endpoints.serverPort = serverPort_;
    endpoints.serverProtocol = serverProtocol_;
    // An encrypted policy asks no plain server.
    if (isHostnameLookup_ && !encrypted_dns::isEncrypted(dnsPolicyType_)) {
        UniqueIpList servers;
        addDnsPolicyServers(servers);
        endpoints.dnsServers = firewall_policy::lookupDnsServers(servers.get(), isHostnameLookup_, isVpnConnected, isAlwaysOnPlus);
    }
    if (isCtrldBootstrap_ && !isProxySet() && !isVpnConnected && !isAlwaysOnPlus) {
        endpoints.ctrldBootstrapDns = HardcodedSettings::instance().ctrldBootstrapDns();
    }
    if (isCustomRemoteUsed_ && !remoteIP_.isEmpty() && !isProxySet()) {
        endpoints.customRemoteIp = remoteIP_;
        endpoints.customRemotePort = customRemotePort_;
        endpoints.customRemoteProtocol = customRemoteProtocol_;
    }
    return endpoints;
}

QSet<QString> FirewallExceptions::getIPAddressesForFirewallForConnectedState(bool scopeRemoteToOpenVpn) const
{
    UniqueIpList ipList;
    ipList.add("127.0.0.1");

    if (!proxyIP_.isEmpty()) {
        ipList.add(proxyIP_);
    }

    if (!remoteIP_.isEmpty() && !scopeRemoteToOpenVpn) {
        ipList.add(remoteIP_);
    }

    return ipList.get();
}

const QString& FirewallExceptions::connectingIp() const
{
    return connectingIp_;
}

FirewallExceptions::FirewallExceptions(): dnsPolicyType_(DNS_TYPE_OPEN_DNS)
{

}
