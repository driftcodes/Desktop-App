#pragma once

#include <QSharedPointer>
#include "scopedendpoints.h"
#include "types/protocol.h"
#include "types/proxysettings.h"

class UniqueIpList;

class FirewallExceptions
{
public:
    FirewallExceptions();

    void setHostIPs(const QSet<QString> &hostIPs);
    void setProxyIP(const types::ProxySettings &proxySettings);

    void setCustomRemoteIp(const QString &remoteIP, bool &bChanged);
    void setConnectingIp(const QString &connectingIp, bool &bChanged);
    // What that server is reached with (firewall_policy::serverTransport).
    void setServerTransport(uint port, uint protocol, bool &bChanged);
    // Whether the current session's OpenVPN connects to the advanced parameters' remote (setCustomRemoteIp)
    // in the place of its server, and with what (firewall_policy::customRemoteTransport).
    void setCustomRemoteTransport(bool isUsed, uint port, uint protocol, bool &bChanged);
    // The UDP relay the selected SOCKS5 proxy opened for the current attempt (0: none), and whether an
    // imported profile's hostname is being looked up.
    void setSocksRelayPort(uint port, bool &bChanged);
    void setHostnameLookup(bool isActive, bool &bChanged);
    // An attempt starts ctrld with an upstream given by hostname. Without a proxy the server it asks for that name is
    // open while not connected (Windows: ScopedEndpoints, for ctrld only). With one it is not: the query would leave
    // outside the proxy; ctrld asks again until it is answered, in the tunnel.
    void setCtrldBootstrap(bool isNeeded, bool &bChanged);
    void setDNSServers(const QStringList &ips, bool &bChanged);

    // encryptedServerIps: the addresses of an encrypted policy's server, permitted in the place of the plain
    // servers (none of which is asked then).
    void setDnsPolicy(DNS_POLICY_TYPE dnsPolicy, const QStringList &encryptedServerIps = QStringList());

    void setLocationsPingIps(const QStringList &listIps);
    void setCustomConfigPingIps(const QStringList &listIps);

    QSet<QString> getIPAddressesForFirewall() const;
    // Loopback, the proxy and, unless scopeRemoteToOpenVpn, the advanced-parameters remote. With it (Windows)
    // the remote is only ever in ScopedEndpoints: for OpenVPN, while a session uses it.
    QSet<QString> getIPAddressesForFirewallForConnectedState(bool scopeRemoteToOpenVpn) const;

    // Whether a proxy (HTTP or SOCKS) carries the app's traffic and its OpenVPN TCP connections.
    // An HTTP/SOCKS proxy is selected, valid or not (an invalid one has no proxy IP but keeps the
    // proxied exceptions: it must not widen the firewall as if no proxy were set).
    bool isProxySet() const { return isProxySelected_; }

    // The exceptions to use while not connected (disconnected, connecting, reconnecting):
    // - Firewall Always On+: only what the connected state allows (as before);
    // - a proxy is set: the API and the OpenVPN TCP connection go through it, so the API hosts and the
    //   ping targets are left out (they are permitted for every program, and a reconnect would reopen
    //   them while the tunnel is down). Kept: loopback, the proxy, the advanced-parameters remote and
    //   the DNS servers. With scopeDnsToWindscribe (Windows) the only DNS servers left are the connection's
    //   own (setDNSServers), in getWindscribeOnlyIPAddressesForNotConnectedState(), and the
    //   advanced-parameters remote is in ScopedEndpoints, for OpenVPN only. The App Internal DNS servers are not opened: nothing the app
    //   does through a proxy asks them (API hosts: cmake/wsnet-patches; imported profiles' hostnames:
    //   CustomConfigLocationInfo::resolveHostnamesThroughProxy);
    // - no proxy, scopeDnsToWindscribe (Windows): only loopback. The DNS servers, the API hosts and the
    //   locations' ping targets are for Windscribe's own programs (below): with the default DNS servers any
    //   program could otherwise reach 1.1.1.1:443 outside the tunnel in Always On;
    // - otherwise: the full list (getIPAddressesForFirewall).
    QSet<QString> getIPAddressesForNotConnectedState(bool isAlwaysOnPlus, bool scopeDnsToWindscribe) const;
    // The addresses only Windscribe's own programs may reach while not connected, with
    // scopeDnsToWindscribe (otherwise none): the connection's DNS servers and, without a proxy, the App Internal DNS
    // servers, the API hosts and the locations' ping targets. This covers measuring them over HTTP. Not an ICMP ping: Windows does not say
    // which program sends one, so it could only be permitted for all (ping_policy).
    QSet<QString> getWindscribeOnlyIPAddressesForNotConnectedState(bool isAlwaysOnPlus, bool scopeDnsToWindscribe) const;

    // Forgets the finished connection's own exceptions: the server it dialed, its DNS servers, the proxy's
    // UDP relay and a hostname lookup.
    void clearConnectionExceptions();

    const QString& connectingIp() const;

    // What the connection itself uses (see ScopedEndpoints). DNS servers only while a hostname is looked up,
    // not connected and not in Always On+: the DNS policy's own, those in the local network (the others
    // have ordinary exceptions).
    ScopedEndpoints getScopedEndpoints(bool isVpnConnected, bool isAlwaysOnPlus) const;

private:
    void addDnsServers(UniqueIpList &ipList) const;
    void addConnectionDnsServers(UniqueIpList &ipList) const;  // ctrld's and the tunnel's
    void addDnsPolicyServers(UniqueIpList &ipList) const;

    QSet<QString> hostIPs_;
    QString proxyIP_;
    uint proxyPort_ = 0;
    uint socksRelayPort_ = 0;
    uint serverPort_ = 0;
    uint serverProtocol_ = 0;
    bool isCustomRemoteUsed_ = false;
    uint customRemotePort_ = 0;
    uint customRemoteProtocol_ = 0;
    bool isHostnameLookup_ = false;
    bool isCtrldBootstrap_ = false;
    bool isProxySelected_ = false;
    QString remoteIP_;
    QStringList locationsPingIPs_;
    QStringList customConfigsPingIPs_;
    QString connectingIp_;
    QStringList dnsIps_;
    DNS_POLICY_TYPE dnsPolicyType_;
    QStringList encryptedDnsServerIps_;

};
