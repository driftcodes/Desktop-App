#include "dnsserversconfiguration.h"
#include "utils/ws_assert.h"
#include "utils/hardcodedsettings.h"
#include "utils/log/logger.h"
#include <QMutexLocker>

void DnsServersConfiguration::setDnsServersPolicy(DNS_POLICY_TYPE policy, const QString &customEncryptedUrl, const QString &customEncryptedIp)
{
    QMutexLocker locker(&mutex_);
    policy_ = policy;
    customEncryptedUrl_ = customEncryptedUrl;
    customEncryptedIp_ = customEncryptedIp;
    ips = dnsPolicyTypeToStringList(policy);
    if (encrypted_dns::isEncrypted(policy))
    {
        // Not a custom server's address: it can identify the user's account with that service.
        const bool isUsable = !encrypted_dns::forSetting(policy, customEncryptedUrl_, customEncryptedIp_).url.isEmpty();
        qCInfo(LOG_BASIC) << "Changed DNS for DnsResolver to DNS over HTTPS, policy" << static_cast<int>(policy)
                          << (isUsable ? "" : "- no usable server address, lookups fail");
    }
    else if (ips.isEmpty())
    {
        qCInfo(LOG_BASIC) << "Changed DNS servers for DnsResolver to OS default";
    }
    else
    {
        qCInfo(LOG_BASIC) << "Changed DNS servers for DnsResolver to:" << ips;
    }
}

std::vector<std::string> DnsServersConfiguration::getCurrentDnsServers() const
{
    QMutexLocker locker(&mutex_);
    if (tunnel_) {
        return toStdVector(vpnDnsServers_);
    }
    if (isConnectedToVpn_) {
    // For windows c-ares library puts the loopback address in low priority and this
    // creates unnecessary delay when executing a dns request
    // As a workaround, we form a list of servers ourselves for a loopback adress, bypassing c-ares.
#ifdef Q_OS_WIN
        if (vpnDnsServers_.size() == 1 && vpnDnsServers_[0].startsWith("127.0.0")) {
            return toStdVector(vpnDnsServers_);
        }
#endif
        return std::vector<std::string>();       // use OS default DNS
    } else {
        return toStdVector(ips);
    }
}

encrypted_dns::Server DnsServersConfiguration::serverForProxiedLookups() const
{
    QMutexLocker locker(&mutex_);
    return encrypted_dns::forProxiedLookups(policy_, customEncryptedUrl_, customEncryptedIp_);
}

encrypted_dns::Server DnsServersConfiguration::getCurrentEncryptedServer() const
{
    QMutexLocker locker(&mutex_);
    if (isConnectedToVpn_ || !encrypted_dns::isEncrypted(policy_)) {
        return encrypted_dns::Server();
    }
    encrypted_dns::Server server = encrypted_dns::forSetting(policy_, customEncryptedUrl_, customEncryptedIp_);
    if (server.url.isEmpty()) {
        server.url = "https://unset.invalid/";  // no address: wsnet sends nothing and the lookup fails
    }
    return server;
}

QString DnsServersConfiguration::settingId() const
{
    QMutexLocker locker(&mutex_);
    if (policy_ != DNS_TYPE_CUSTOM_ENCRYPTED) {
        return QString::number(policy_);
    }
    return QString::number(policy_) + ' ' + customEncryptedUrl_ + ' ' + customEncryptedIp_;
}

bool DnsServersConfiguration::isEncryptedSelected() const
{
    QMutexLocker locker(&mutex_);
    return encrypted_dns::isEncrypted(policy_);
}

std::optional<VpnTunnelAdapter> DnsServersConfiguration::tunnelForLookups() const
{
    QMutexLocker locker(&mutex_);
    return tunnel_;
}

void DnsServersConfiguration::setConnectedState(const QStringList &vpnDnsServers, const std::optional<VpnTunnelAdapter> &tunnel)
{
    QMutexLocker locker(&mutex_);
    vpnDnsServers_ = vpnDnsServers;
    tunnel_ = tunnel;
    isConnectedToVpn_ = true;
}

void DnsServersConfiguration::setDisconnectedState()
{
    QMutexLocker locker(&mutex_);
    vpnDnsServers_.clear();
    tunnel_.reset();
    isConnectedToVpn_ = false;
}

QStringList DnsServersConfiguration::dnsPolicyTypeToStringList(DNS_POLICY_TYPE dnsPolicyType)
{
    if (dnsPolicyType == DNS_TYPE_OS_DEFAULT || encrypted_dns::isEncrypted(dnsPolicyType))
    {
        // return empty list for os default; not used with an encrypted one (getCurrentEncryptedServer)
    }
    else if (dnsPolicyType == DNS_TYPE_OPEN_DNS)
    {
        return HardcodedSettings::instance().openDns();
    }
    else if (dnsPolicyType == DNS_TYPE_CLOUDFLARE)
    {
        return QStringList() << HardcodedSettings::instance().cloudflareDns();
    }
    else if (dnsPolicyType == DNS_TYPE_GOOGLE)
    {
        return QStringList() << HardcodedSettings::instance().googleDns();
    }
    else if (dnsPolicyType == DNS_TYPE_CONTROLD)
    {
        return QStringList() << HardcodedSettings::instance().controldDns();
    }
    else
    {
        WS_ASSERT(false);
    }
    return QStringList();
}

std::vector<std::string> DnsServersConfiguration::toStdVector(const QStringList &list) const
{
    std::vector<std::string> v;
    for (auto &it : list)
        v.push_back(it.toStdString());
    return v;
}
