// Link stand-ins for what the OpenVPN connector tests reference but never use on Linux.
#include <cstdlib>
#include <QString>
#include <wsnet/WSNet.h>
std::shared_ptr<wsnet::WSNet> wsnet::WSNet::instance() { abort(); }
#include "utils/utils.h"
QString Utils::redactCredential(const QString &value)
{
    if (value.isEmpty()) {
        return value;
    }
    return (value.size() <= 2 ? QString() : value.left(2)) + "***";
}

#include "utils/dns_utils/dnsutils.h"
std::vector<std::wstring> DnsUtils::getOSDefaultDnsServers() { return {}; }

// firewallpolicy.cpp calls FirewallController (built here since Phase 2.1); its static-IP port list is
// never set by these tests.
#include "api_responses/staticips.h"
QString api_responses::StaticIpPortsVector::getAsStringWithDelimiters() const { return QString(); }
