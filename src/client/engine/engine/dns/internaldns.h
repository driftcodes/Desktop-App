#pragma once

#include "types/enginesettings.h"
#include "utils/dns_utils/dnsserversconfiguration.h"
#include "utils/dns_utils/encrypteddns.h"

// App Internal DNS: the DNS servers of the app's own lookups while the VPN is not connected.
namespace internal_dns {

// The setting where it is kept: for the lookups (DnsServersConfiguration) and for the firewall's exceptions.
// Whether the VPN is connected does not matter here, and must not: a change made while connected was once kept
// from DnsServersConfiguration, and the lookups after the disconnect asked the previous provider (review of
// build #43, finding 2). DnsServersConfiguration itself uses the tunnel's DNS while connected.
template <typename FirewallExceptions>
void store(const types::EngineSettings &settings, DnsServersConfiguration &configuration, FirewallExceptions &exceptions)
{
    const DNS_POLICY_TYPE policy = settings.dnsPolicy();
    configuration.setDnsServersPolicy(policy, settings.customEncryptedDnsUrl(), settings.customEncryptedDnsIp());
    exceptions.setDnsPolicy(policy, encrypted_dns::forSetting(policy, settings.customEncryptedDnsUrl(), settings.customEncryptedDnsIp()).ips);
}

// The user changed it. The firewall comes first, its rules for the next start of Windows included: they are made
// from what store() keeps. Then the lookups, which find their new servers permitted. While connected the
// resolver gets the same (the tunnel's DNS) as before.
template <typename FirewallExceptions, typename Resolver, typename UpdateBootFirewall, typename UpdateFirewall>
void change(const types::EngineSettings &settings, DnsServersConfiguration &configuration, FirewallExceptions &exceptions, Resolver &resolver,
            UpdateBootFirewall updateBootFirewall, UpdateFirewall updateFirewall)
{
    store(settings, configuration, exceptions);
    updateBootFirewall();
    updateFirewall();
    configuration.applyTo(resolver);
}

} // namespace internal_dns
