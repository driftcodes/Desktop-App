#pragma once

#include <QSharedPointer>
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
    void setDNSServers(const QStringList &ips, bool &bChanged);

    void setDnsPolicy(DNS_POLICY_TYPE dnsPolicy);

    void setLocationsPingIps(const QStringList &listIps);
    void setCustomConfigPingIps(const QStringList &listIps);

    QSet<QString> getIPAddressesForFirewall() const;
    QSet<QString> getIPAddressesForFirewallForConnectedState() const;

    // Whether a proxy (HTTP or SOCKS) carries the app's traffic and its OpenVPN TCP connections.
    // An HTTP/SOCKS proxy is selected, valid or not (an invalid one has no proxy IP but keeps the
    // proxied exceptions: it must not widen the firewall as if no proxy were set).
    bool isProxySet() const { return isProxySelected_; }

    // The exceptions to use while not connected (disconnected, connecting, reconnecting):
    // - Firewall Always On+: only what the connected state allows (as before);
    // - a proxy is set: the API and the OpenVPN TCP connection go through it, so the API hosts and the
    //   ping targets are left out (they are permitted for every program, and a reconnect would reopen
    //   them while the tunnel is down). Kept: loopback, the proxy, the advanced-parameters remote and
    //   the DNS servers (incl. ControlD): imported hostnames are looked up before dialing, and ctrld
    //   starts before the tunnel is up (API requests no longer resolve locally through a proxy: see
    //   cmake/wsnet-patches). With scopeDnsToWindscribe (Windows) the DNS servers are
    //   returned by getWindscribeOnlyIPAddressesForNotConnectedState() instead, so that only
    //   Windscribe's own programs may reach them, not every program;
    // - otherwise: the full list (getIPAddressesForFirewall).
    QSet<QString> getIPAddressesForNotConnectedState(bool isAlwaysOnPlus, bool scopeDnsToWindscribe) const;
    // The addresses only Windscribe's own programs may reach while not connected: the DNS servers when
    // a proxy is set and scopeDnsToWindscribe; otherwise none.
    QSet<QString> getWindscribeOnlyIPAddressesForNotConnectedState(bool isAlwaysOnPlus, bool scopeDnsToWindscribe) const;

    // Forgets the finished connection's own exceptions: the server it dialed and its DNS servers.
    void clearConnectionExceptions();

    const QString& connectingIp() const;

    // The selected proxy ("" none or invalid) and the one port of it that is used; 0: any (SOCKS5: its
    // UDP relay has a port of its own).
    const QString& proxyIp() const { return proxyIP_; }
    uint proxyEndpointPort() const { return proxyEndpointPort_; }

private:
    void addDnsServers(UniqueIpList &ipList) const;

    QSet<QString> hostIPs_;
    QString proxyIP_;
    uint proxyEndpointPort_ = 0;
    bool isProxySelected_ = false;
    QString remoteIP_;
    QStringList locationsPingIPs_;
    QStringList customConfigsPingIPs_;
    QString connectingIp_;
    QStringList dnsIps_;
    DNS_POLICY_TYPE dnsPolicyType_;

};
